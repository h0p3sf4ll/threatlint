'use strict';

const express = require('express');
const path = require('node:path');
const { requiresAuth } = require('@auth0/auth0-express-api');
const { sessionCookie, clearCookie } = require('../web-auth.cjs');
const { permittedSubject } = require('../auth0-config.cjs');
const { ROLE_CLAIM } = require('../rbac.cjs');
const { unavailable } = require('../auth0-management.cjs');

// Express 5 (send@1) applies dotfiles 'ignore' to the whole absolute path; these files are fixed paths
// inside the install, which may itself sit under a dot directory (for example ~/.local).
const SEND_FILE = { dotfiles: 'allow' };

/**
 * Whether SDK-verified access-token claims are an interactive federated sign-in to this tenant and
 * client: the exact issuer, the client as azp or client_id (never two different ones), a permitted
 * federated subject, no client-credentials grant or delegated actor, and an integer expiry. Pure.
 */
function signInClaimsAccepted(claims, { issuer, clientId }) {
  const authorizedClient = claims.azp ?? claims.client_id;
  return !(
    claims.iss !== issuer ||
    authorizedClient !== clientId ||
    (claims.azp && claims.client_id && claims.azp !== claims.client_id) ||
    !permittedSubject(claims.sub) ||
    claims.gty === 'client-credentials' ||
    claims.act ||
    !Number.isSafeInteger(claims.exp)
  );
}

/**
 * The gateway's account routes, in order: /auth/config, the Auth0 sign-in exchange and session, the
 * desktop app's exchange (POST /auth/desktop/session: a bearer session in the body, never a cookie), logout,
 * organization discovery and creation, invitation acceptance, the /auth 404, the vendor SPA SDK, the
 * sign-in pages (including /invite, where an invitation link lands), the OAuth callback at / and the
 * /c/:slug company entry pages. POST /auth/invitations/accept answers { status: 'accepted', company },
 * { status: 'member', company } for an identity that already belongs to the organization, or
 * { status: 'awaiting_approval' } (lib/invitation-service.cjs); it is limited per profile.
 * createWebApp registers them after /healthz and the /internal block and before the session and RBAC
 * gate. webRoot is the install's web/ folder. A sign-out waits for saved(inEffect, { signOut: true })
 * (web-server.cjs): once the database has it the answer is { ok: true }; otherwise it is still a success, { ok: true, saved: false, warning }, because
 * the session is ended and the cookie goes either way and the browser must go on to end the identity
 * provider's session. A sign-out the database refuses outright changes nothing and is answered 503.
 */
function registerAccountRoutes(
  app,
  {
    webRoot,
    configuration,
    companies,
    access,
    auth,
    organizations,
    invitations,
    auth0Router,
    auth0Client,
    admitSignIn,
    limit,
    activeSession,
    verifiedSession,
    expireTunnels,
    forgetMemberships,
    isClosing,
    saved = async () => null,
    tenantOrigin,
    secure,
    supabaseUsers = null,
    log = line => console.error(line),
    anonymous = {},
  },
) {
  const PUBLIC = path.join(webRoot, 'public');
  app.get('/auth/config', (req, res) => {
    if (req.query.company === undefined) return res.json(configuration);
    const company = companies.get(req.query.company);
    if (!company) return res.status(404).json({ error: 'Company workspace not found' });
    res.json({ ...configuration, company });
  });
  app.get('/auth/session', async (req, res, next) => {
    try {
      const session = await verifiedSession(req);
      if (!session)
        return res
          .set('X-Threatlint-Auth', 'required')
          .status(401)
          .json({ error: 'Sign in to continue' });
      const current = access.permissionsFor(session.user);
      res.json({
        user: session.user,
        web: true,
        role: current.role,
        permissions: current.permissions,
      });
    } catch (error) {
      next(error);
    }
  });
  app.use('/auth', express.json({ limit: '8kb' }));
  /**
   * The Auth0 sign-in exchange both clients share, written once: the access token's claims for the
   * client configuration[client] names (clientId or desktopClientId), a fresh UserInfo, the org_id
   * membership and company mapping (with X-Threatlint-Company), then the session (of kind, when given)
   * and the observed role. finish(req, res, result, current) answers.
   */
  function signInExchange(client, { kind, finish }) {
    return async (req, res, next) => {
      try {
        const claims = req.auth0.user;
        if (
          !signInClaimsAccepted(claims, {
            issuer: `${tenantOrigin}/`,
            clientId: configuration[client],
          })
        ) {
          return res.status(403).json({
            error: 'Use GitHub, Apple, or an approved enterprise SSO connection for Threatlint.',
          });
        }
        const identity = await auth0Client.getUserInfo({
          accessToken: req.auth0.token,
          expectedSubject: claims.sub,
        });
        if (isClosing()) throw unavailable();
        if (identity.sub !== claims.sub)
          return res.status(401).json({ error: 'Auth0 identity could not be verified' });
        const requestedSlug = req.headers['x-threatlint-company'];
        const requestedCompany = requestedSlug === undefined ? null : companies.get(requestedSlug);
        const identityKey = { issuer: claims.iss, subject: claims.sub };
        // Discovery can import an existing pre-added organization only from the tenant's Management API.
        if (
          claims.org_id !== undefined &&
          organizations.available &&
          !(await organizations.member(identityKey, claims.org_id))
        ) {
          return res.status(403).json({ error: 'You are not a member of this organization.' });
        }
        const company =
          claims.org_id === undefined ? null : companies.forOrganization(claims.org_id);
        if (
          (requestedSlug !== undefined &&
            (!requestedCompany ||
              !company ||
              requestedCompany.organizationId !== company.organizationId)) ||
          (claims.org_id !== undefined && !company)
        ) {
          return res.status(403).json({
            error:
              'Sign in through this company’s Auth0 organization with an authorized membership.',
          });
        }
        if (isClosing()) throw unavailable();
        const result = auth.establish(
          {
            issuer: claims.iss,
            subject: claims.sub,
            displayName: identity.name || identity.nickname,
            email: identity.email,
            expiresAt: claims.exp * 1000,
            ...(company ? { company } : {}),
          },
          kind ? { kind } : {},
        );
        const current = access.observe(result.user, {
          issuer: claims.iss,
          subject: claims.sub,
          roles: claims[ROLE_CLAIM],
        });
        // A GitHub sign-in gets a Supabase Auth user in the team library's project
        // (supabase-users.cjs). Sign-in goes on if that fails: the next GitHub sign-in tries again.
        if (supabaseUsers)
          await supabaseUsers
            .ensure({
              subject: claims.sub,
              email: identity.email,
              emailVerified: identity.email_verified,
            })
            .catch(error => log(`${error.message}; it is tried again at the next sign-in.`));
        finish(req, res, result, current);
      } catch (error) {
        if (error.code === 'userinfo_error' || error.name === 'UserInfoError')
          return res
            .status(401)
            .json({ error: 'Auth0 identity could not be verified. Sign in again.' });
        next(error);
      }
    };
  }
  app.post(
    '/auth/session',
    admitSignIn,
    auth0Router,
    requiresAuth({ scopes: 'openid' }),
    signInExchange('clientId', {
      finish(req, res, result, current) {
        // Only the verified issuer + subject determines ownership; email never links profiles.
        auth.logout(req);
        expireTunnels();
        res
          .set('Set-Cookie', sessionCookie(result, { secure }))
          .json({ user: result.user, role: current.role, permissions: current.permissions });
      },
    }),
  );
  // The desktop app's exchange: the same checks for its own Auth0 Native application, answered with a
  // bearer session token in the body. It sets no cookie and leaves the person's browser session alone.
  // Without AUTH0_DESKTOP_CLIENT_ID the route does not exist (404), before any sign-in budget is spent.
  app.post(
    '/auth/desktop/session',
    (_req, res, next) =>
      configuration.desktopClientId
        ? next()
        : res.status(404).json({ error: 'Unknown account route' }),
    admitSignIn,
    auth0Router,
    requiresAuth({ scopes: 'openid' }),
    signInExchange('desktopClientId', {
      kind: 'desktop',
      finish(_req, res, result, current) {
        res.json({
          token: result.token,
          expiresAt: result.expiresAt,
          user: result.user,
          role: current.role,
          permissions: current.permissions,
        });
      },
    }),
  );
  // "Continue as an anonymous user": a temporary personal workspace that needs no account. Offered
  // only when AUTH0_ENABLED_PROVIDERS lists anonymous, never on a company entry point. The global
  // origin check guards it like every other mutation, and it shares the sign-in budget.
  app.post('/auth/anonymous', admitSignIn, (req, res, next) => {
    try {
      if (!configuration.enabledProviders.includes('anonymous'))
        return res.status(404).json({ error: 'Anonymous access is not offered here.' });
      if (req.headers['x-threatlint-company'] !== undefined)
        return res
          .status(403)
          .json({ error: 'Sign in to a company workspace with your organization account.' });
      if (isClosing()) throw unavailable();
      const result = auth.establishAnonymous(anonymous);
      const current = access.observe(result.user, {});
      auth.logout(req);
      expireTunnels();
      res
        .set('Set-Cookie', sessionCookie(result, { secure }))
        .json({ user: result.user, role: current.role, permissions: current.permissions });
    } catch (error) {
      next(error);
    }
  });
  app.post('/auth/logout', async (req, res, next) => {
    try {
      const profile = req.headers['x-threatlint-profile'];
      if (profile !== undefined && activeSession(req)?.user.id !== profile)
        return res.status(409).json({
          error: 'Your active profile changed. Reload this page.',
          code: 'profile_changed',
        });
      // A desktop app session signs out by its bearer and has no cookie to clear.
      const desktop = activeSession(req)?.kind === 'desktop';
      auth.logout(req);
      expireTunnels();
      if (!desktop) res.set('Set-Cookie', clearCookie({ secure }));
      const warning = await saved('You are signed out on this gateway.', { signOut: true });
      res.json(warning ? { ok: true, saved: false, warning } : { ok: true });
    } catch (error) {
      next(error);
    }
  });
  app.get('/auth/organizations', async (req, res, next) => {
    try {
      const session = await verifiedSession(req);
      if (!session)
        return res
          .set('X-Threatlint-Auth', 'required')
          .status(401)
          .json({ error: 'Sign in to continue' });
      if (
        req.headers['x-threatlint-profile'] !== undefined &&
        req.headers['x-threatlint-profile'] !== session.user.id
      )
        return res.status(409).json({
          error: 'Your active profile changed. Reload this page.',
          code: 'profile_changed',
        });
      if (session.user.anonymous)
        return res
          .status(403)
          .json({ error: 'Sign in with an account to use organizations.', code: 'anonymous' });
      if (!organizations.available)
        return res
          .status(503)
          .json({ error: unavailable().message, managementAvailable: false, canCreate: false });
      const available = await organizations.memberships(auth.identity(session.user.id));
      res.json({
        organizations: available,
        managementAvailable: true,
        canCreate: organizations.canCreate && available.length === 0,
      });
    } catch (error) {
      next(error);
    }
  });
  app.post('/auth/organizations', async (req, res, next) => {
    try {
      const session = await verifiedSession(req);
      if (!session)
        return res
          .set('X-Threatlint-Auth', 'required')
          .status(401)
          .json({ error: 'Sign in to continue' });
      if (
        req.headers['x-threatlint-profile'] !== undefined &&
        req.headers['x-threatlint-profile'] !== session.user.id
      )
        return res.status(409).json({
          error: 'Your active profile changed. Reload this page.',
          code: 'profile_changed',
        });
      if (session.user.anonymous)
        return res
          .status(403)
          .json({ error: 'Sign in with an account to use organizations.', code: 'anonymous' });
      if (!limit(req, 'organization-create', session.user.id))
        return res
          .set('Retry-After', '900')
          .status(429)
          .json({ error: 'Too many organization requests. Try again later.' });
      const company = await organizations.create(auth.identity(session.user.id), req.body);
      forgetMemberships();
      res.status(201).json({ organization: company });
    } catch (error) {
      next(error);
    }
  });
  // An invitation link (/invite#t=…) is accepted after the invitee's own personal sign-in: the same
  // checks as POST /auth/session, a fresh UserInfo call for the email and whether it is verified, and
  // the personal session of exactly that identity. There is no unauthenticated invitation route.
  app.post(
    '/auth/invitations/accept',
    admitSignIn,
    auth0Router,
    requiresAuth({ scopes: 'openid' }),
    async (req, res, next) => {
      try {
        const claims = req.auth0.user;
        if (
          !signInClaimsAccepted(claims, {
            issuer: `${tenantOrigin}/`,
            clientId: configuration.clientId,
          })
        )
          return res.status(403).json({
            error: 'Use GitHub, Apple, or an approved enterprise SSO connection for Threatlint.',
          });
        const session = await verifiedSession(req);
        if (!session)
          return res
            .set('X-Threatlint-Auth', 'required')
            .status(401)
            .json({ error: 'Sign in to continue' });
        if (
          req.headers['x-threatlint-profile'] !== undefined &&
          req.headers['x-threatlint-profile'] !== session.user.id
        )
          return res.status(409).json({
            error: 'Your active profile changed. Reload this page.',
            code: 'profile_changed',
          });
        const signedIn = auth.identity(session.user.id);
        if (
          session.user.company ||
          session.user.anonymous ||
          signedIn?.issuer !== claims.iss ||
          signedIn?.subject !== claims.sub
        )
          // The browser keeps the invitation for this answer: signing in again can still accept it.
          return res.status(403).json({
            error: 'Sign in again to accept this invitation.',
            code: 'invitation_sign_in_again',
          });
        if (!limit(req, 'invitation-accept', session.user.id))
          return res
            .set('Retry-After', '900')
            .status(429)
            .json({ error: 'Too many invitation requests. Try again later.' });
        if (!req.body || Object.keys(req.body).some(key => key !== 'token'))
          return res.status(400).json({ error: 'Open the invitation link from your email again.' });
        const identity = await auth0Client.getUserInfo({
          accessToken: req.auth0.token,
          expectedSubject: claims.sub,
        });
        if (isClosing()) throw unavailable();
        if (identity.sub !== claims.sub)
          return res.status(401).json({ error: 'Auth0 identity could not be verified' });
        const result = await organizations.serialize(() =>
          invitations.accept({ issuer: claims.iss, subject: claims.sub }, req.body.token, {
            email: identity.email,
            emailVerified: identity.email_verified,
            provider: claims.sub.split('|')[0],
            displayName: identity.name || identity.nickname,
          }),
        );
        if (result.status === 'awaiting_approval') return res.json({ status: result.status });
        // Either answer opens the organization next, so no cached refusal may stand in its way.
        forgetMemberships();
        res.json({ status: result.status, company: result.company });
      } catch (error) {
        if (error.code === 'userinfo_error' || error.name === 'UserInfoError')
          return res
            .status(401)
            .json({ error: 'Auth0 identity could not be verified. Sign in again.' });
        next(error);
      }
    },
  );
  app.use('/auth', (_req, res) => res.status(404).json({ error: 'Unknown account route' }));
  app.get('/vendor/auth0-spa-js.js', (_req, res) =>
    res.sendFile(
      path.join(webRoot, 'node_modules/@auth0/auth0-spa-js/dist/auth0-spa-js.production.js'),
      SEND_FILE,
    ),
  );
  for (const [url, file] of Object.entries({
    '/login': 'login.html',
    '/login.html': 'login.html',
    '/invite': 'login.html',
    '/login.js': 'login.js',
    '/auth0-client.js': 'auth0-client.js',
    '/login.css': 'login.css',
    '/mark.svg': 'mark.svg',
  })) {
    app.get(url, (req, res) => {
      res.sendFile(path.join(PUBLIC, file), SEND_FILE);
    });
  }
  // Auth0's configured SPA callback is the root URL, including when replacing an existing login.
  app.get('/', (req, res, next) => {
    if (!activeSession(req) || (req.query.state && (req.query.code || req.query.error)))
      return res.sendFile(path.join(PUBLIC, 'login.html'), SEND_FILE);
    next();
  });
  app.get(['/c/:slug', '/c/:slug/', '/c/:slug/login'], (req, res, next) => {
    const company = companies.get(req.params.slug);
    if (!company) return res.status(404).send('Company workspace not found');
    const session = activeSession(req);
    if (session?.user.company?.organizationId !== company.organizationId)
      return res.sendFile(path.join(PUBLIC, 'login.html'), SEND_FILE);
    if (req.path.endsWith('/login')) return res.redirect(`/c/${company.slug}/`);
    req.workbenchPath = '/';
    next();
  });
}

module.exports = { registerAccountRoutes, signInClaimsAccepted };
