'use strict';

/**
 * A fake Threatlint web gateway behind fetchImpl, for the desktop's sign-in to Threatlint on the web
 * (web/lib/organization-sign-in): it answers what the desktop asks of the real gateway
 * (gateway/account-routes.cjs, member-routes.cjs, library-routes.cjs) with the same shapes, and
 * records every request. Shared by organization-sign-in-session and desktop-compat.
 *
 *   fakeGateway({ auth0, clock, origin, desktopClientId, organizations, members })
 *     fetch            the fetchImpl: the gateway's origin here, auth0.fetch for the tenant
 *     calls            [{ name, method, path, query, token, headers, body }]
 *     sessions         Map of desktop session token -> { user, expiresAt, company }
 *     failures[name]   (call) => a Response to answer instead (name: config, session, logout,
 *                      organizations, access, library)
 *     delays[name]     a promise the request waits for before it is answered
 *     onRequest        (call, name) called as each request arrives
 *
 * POST /auth/desktop/session checks what the real one checks that matters here: an access token of
 * the desktop client (azp), the org_id membership (members maps org_id to subjects) and that
 * X-Threatlint-Company names the token's organization; 403 otherwise. A session token is 43
 * base64url characters and works only as a bearer. Anything else answers 404.
 */
const crypto = require('node:crypto');

const ORIGIN = 'https://app.example.test';
const DESKTOP_CLIENT_ID = 'fixture-desktop-client';
const ACME = Object.freeze({ slug: 'acme', name: 'Acme', organizationId: 'org_Acme' });

const reply = (status, body, headers = {}) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

function fakeGateway({
  auth0,
  clock = Date.now,
  origin = ORIGIN,
  desktopClientId = DESKTOP_CLIENT_ID,
  organizations = [ACME],
  members = { [ACME.organizationId]: ['oauth2|example|alice'] },
} = {}) {
  const users = new Map();
  const gateway = {
    origin,
    desktopClientId,
    calls: [],
    sessions: new Map(),
    failures: {},
    delays: {},
    onRequest: null,
    organizations,
    members,
  };
  const userFor = (claims, company) => {
    const key = `${claims.sub}|${company?.organizationId || ''}`;
    if (!users.has(key)) users.set(key, crypto.randomUUID());
    // Exactly the keys of the gateway's publicUser (lib/web-auth.cjs).
    return {
      id: users.get(key),
      displayName: 'Alice',
      email: 'alice@example.test',
      ...(company ? { company } : {}),
    };
  };
  const nameOf = (method, pathname) => {
    if (pathname === '/auth/config') return 'config';
    if (pathname === '/auth/desktop/session' && method === 'POST') return 'session';
    if (pathname === '/auth/logout' && method === 'POST') return 'logout';
    if (pathname === '/auth/organizations' && method === 'GET') return 'organizations';
    if (pathname === '/api/access' || pathname.startsWith('/api/access/')) return 'access';
    if (pathname.startsWith('/api/library/')) return 'library';
    return pathname;
  };
  async function gatewayFetch(input, init = {}) {
    const url = new URL(String(input));
    if (url.origin !== origin) return auth0.fetch(input, init);
    const headers = Object.fromEntries(
      Object.entries(init.headers || {}).map(([name, value]) => [name.toLowerCase(), value]),
    );
    const token = (headers.authorization || '').replace(/^Bearer /, '');
    const method = init.method || 'GET';
    const name = nameOf(method, url.pathname);
    const call = {
      name,
      method,
      path: url.pathname,
      query: Object.fromEntries(url.searchParams),
      token,
      headers,
      body: init.body ? JSON.parse(init.body) : null,
    };
    gateway.calls.push(call);
    gateway.onRequest?.(call, name);
    if (gateway.delays[name]) await gateway.delays[name];
    const injected = gateway.failures[name]?.(call);
    if (injected) return injected;
    if (name === 'config')
      return reply(200, {
        provider: 'auth0',
        domain: auth0.configuration.domain,
        clientId: auth0.configuration.clientId,
        desktopClientId: gateway.desktopClientId,
        audience: auth0.configuration.audience,
        redirectUri: `${origin}/`,
        connections: { github: 'github', apple: 'apple' },
        enabledProviders: ['github', 'apple', 'sso'],
      });
    if (name === 'session') {
      let claims;
      try {
        claims = auth0.claimsOf(token);
      } catch {
        return reply(401, { error: 'Sign in to continue' });
      }
      if (claims.azp !== gateway.desktopClientId)
        return reply(403, {
          error: 'Use GitHub, Apple, or an approved enterprise SSO connection.',
        });
      if (claims.org_id && !(gateway.members[claims.org_id] || []).includes(claims.sub))
        return reply(403, { error: 'You are not a member of this organization.' });
      const company = claims.org_id
        ? gateway.organizations.find(item => item.organizationId === claims.org_id)
        : null;
      const slug = headers['x-threatlint-company'];
      if ((slug !== undefined && slug !== company?.slug) || (claims.org_id && !company))
        return reply(403, {
          error: 'Sign in through this company’s Auth0 organization with an authorized membership.',
        });
      const user = userFor(claims, company);
      const sessionToken = crypto.randomBytes(32).toString('base64url');
      const expiresAt = Math.min(claims.exp * 1000, clock() + 7 * 24 * 3600 * 1000);
      gateway.sessions.set(sessionToken, { user, subject: claims.sub, expiresAt, company });
      return reply(200, {
        token: sessionToken,
        expiresAt,
        user,
        role: 'administrator',
        permissions: { read: true, manageMembers: Boolean(company), review: true },
      });
    }
    const session = gateway.sessions.get(token);
    const live = session && session.expiresAt > clock();
    if (name === 'logout') {
      gateway.sessions.delete(token);
      return reply(200, { ok: true });
    }
    if (!live) return reply(401, { error: 'Sign in to continue' });
    const profile = headers['x-threatlint-profile'];
    if (profile !== undefined && profile !== session.user.id)
      return reply(409, {
        error: 'Your active profile changed. Reload this page.',
        code: 'profile_changed',
      });
    if (name === 'organizations')
      return reply(200, {
        organizations: gateway.organizations.filter(company =>
          (gateway.members[company.organizationId] || []).includes(session.subject),
        ),
        managementAvailable: true,
        canCreate: false,
      });
    if (name === 'access')
      return reply(200, {
        role: 'administrator',
        permissions: { read: true, manageMembers: true },
        roles: ['administrator', 'analyst', 'viewer'],
        members: [{ subject: session.subject, role: 'administrator' }],
        path: url.pathname,
        method,
      });
    if (name === 'library' && url.pathname === '/api/library/reports')
      return reply(200, {
        reports: [{ id: 'organization-report', title: 'Organization report' }],
        total: 1,
        company: session.company?.slug || null,
      });
    return reply(404, { error: 'Not found' });
  }
  gateway.fetch = gatewayFetch;
  return gateway;
}

module.exports = { fakeGateway, ORIGIN, DESKTOP_CLIENT_ID, ACME };
