'use strict';

// Transport fixtures only: production Auth0 SDK code performs discovery, JWKS signature/claim checks,
// and userinfo subject verification against these responses. No authentication method is mocked.
//
// For a native client (the desktop app's sign-in) the fixture is also the authorization server:
// authorize(url, person) plays the person signing in at the /authorize URL the client built and
// answers the redirect it would send (a code bound to the PKCE challenge, or an error), and
// /oauth/token exchanges that code (checking the code_verifier, the redirect_uri and the client)
// and rotates refresh tokens (each works once); /oauth/revoke records what it revoked.
const crypto = require('node:crypto');

function createAuth0Fixture() {
  const configuration = {
    domain: 'tenant.auth0.test',
    clientId: 'fixture-client',
    audience: 'https://threatlint.dev/api',
  };
  const issuer = `https://${configuration.domain}/`;
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const kid = crypto.randomUUID(),
    jwk = { ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' };
  const identities = new Map(),
    requests = [];
  const codes = new Map(),
    refreshTokens = new Map();
  const server = {
    /** Every /authorize request's parameters, and every token request's form. */
    authorizations: [],
    tokenRequests: [],
    /** The tokens /oauth/revoke was asked to revoke. */
    revoked: [],
    /** failures[name] (token, revoke): a function of the form that may answer a Response instead. */
    failures: {},
    /** delays[name] (token, revoke): a promise the request waits for before it is answered. */
    delays: {},
  };
  function sign(payload) {
    const data = [
      Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url'),
      Buffer.from(JSON.stringify(payload)).toString('base64url'),
    ].join('.');
    return `${data}.${crypto.sign('RSA-SHA256', Buffer.from(data), privateKey).toString('base64url')}`;
  }
  function issue({
    subject = 'oauth2|example|alice',
    email = 'alice@example.test',
    displayName = 'Alice',
    claims = {},
    userInfo,
  } = {}) {
    const at = Math.floor(Date.now() / 1000);
    const payload = {
      iss: issuer,
      sub: subject,
      aud: [configuration.audience, `${issuer}userinfo`],
      azp: configuration.clientId,
      iat: at,
      exp: at + 3600,
      scope: 'openid profile email',
      ...claims,
    };
    const token = sign(payload);
    identities.set(token, userInfo || { sub: payload.sub, name: displayName, email });
    return token;
  }
  /** The claims of a token this fixture signed (no check: the fixture is its only issuer). */
  function claimsOf(token) {
    return JSON.parse(Buffer.from(String(token).split('.')[1] || '', 'base64url').toString());
  }
  /**
   * The person signs in at an /authorize URL: answers the redirect URL with a code, or with
   * error=access_denied when deny is set (and error_description when description is).
   */
  function authorize(url, { subject, email, displayName, deny = false, description } = {}) {
    const params = Object.fromEntries(new URL(url).searchParams);
    server.authorizations.push(params);
    const back = new URL(params.redirect_uri);
    if (params.state !== undefined) back.searchParams.set('state', params.state);
    if (deny) {
      back.searchParams.set('error', 'access_denied');
      if (description) back.searchParams.set('error_description', description);
      return back.href;
    }
    const code = crypto.randomBytes(16).toString('base64url');
    codes.set(code, { ...params, person: { subject, email, displayName } });
    back.searchParams.set('code', code);
    return back.href;
  }
  /**
   * The answer of a grant: an access token for its client, an ID token (with the authorize
   * request's nonce for a code), maybe a refresh token.
   */
  function grant(granted, { code = false } = {}) {
    const { client_id: clientId, scope = '', audience, organization, person } = granted;
    const at = Math.floor(Date.now() / 1000);
    const access = issue({
      ...Object.fromEntries(Object.entries(person).filter(([, value]) => value !== undefined)),
      claims: {
        azp: clientId,
        scope,
        ...(audience ? { aud: [audience, `${issuer}userinfo`] } : {}),
        ...(organization ? { org_id: organization } : {}),
      },
    });
    const body = {
      access_token: access,
      id_token: sign({
        iss: issuer,
        sub: claimsOf(access).sub,
        aud: clientId,
        iat: at,
        exp: at + 3600,
        ...(organization ? { org_id: organization } : {}),
        ...(code && granted.nonce ? { nonce: granted.nonce } : {}),
      }),
      token_type: 'Bearer',
      expires_in: 3600,
      scope,
    };
    if (scope.split(' ').includes('offline_access')) {
      body.refresh_token = `refresh-${crypto.randomBytes(12).toString('base64url')}`;
      refreshTokens.set(body.refresh_token, { state: 'live', granted });
    }
    return body;
  }
  async function tokenEndpoint(form) {
    server.tokenRequests.push(form);
    if (server.delays.token) await server.delays.token;
    const injected = server.failures.token?.(form);
    if (injected) return injected;
    const refused = error => Response.json({ error }, { status: 400 });
    if (form.grant_type === 'authorization_code') {
      const granted = codes.get(form.code);
      codes.delete(form.code);
      if (!granted) return refused('invalid_grant');
      const challenge = crypto
        .createHash('sha256')
        .update(String(form.code_verifier || ''))
        .digest('base64url');
      if (
        granted.code_challenge_method !== 'S256' ||
        challenge !== granted.code_challenge ||
        form.redirect_uri !== granted.redirect_uri ||
        form.client_id !== granted.client_id
      )
        return refused('invalid_grant');
      return Response.json(grant(granted, { code: true }));
    }
    if (form.grant_type === 'refresh_token') {
      const held = refreshTokens.get(form.refresh_token);
      if (!held || held.state !== 'live' || form.client_id !== held.granted.client_id)
        return refused('invalid_grant');
      held.state = 'used';
      return Response.json(grant(held.granted));
    }
    return refused('unsupported_grant_type');
  }
  async function revokeEndpoint(form) {
    if (server.delays.revoke) await server.delays.revoke;
    const injected = server.failures.revoke?.(form);
    if (injected) return injected;
    server.revoked.push(form.token);
    const held = refreshTokens.get(form.token);
    if (held) held.state = 'revoked';
    return new Response(null, { status: 200 });
  }
  async function fetch(input, init = {}) {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    requests.push(url.href);
    if (url.origin !== new URL(issuer).origin)
      throw new Error(`Unexpected Auth0 fixture origin: ${url.origin}`);
    if (url.pathname === '/.well-known/openid-configuration')
      return Response.json({
        issuer,
        authorization_endpoint: `${issuer}authorize`,
        token_endpoint: `${issuer}oauth/token`,
        userinfo_endpoint: `${issuer}userinfo`,
        jwks_uri: `${issuer}.well-known/jwks.json`,
        revocation_endpoint: `${issuer}oauth/revoke`,
        response_types_supported: ['code'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'],
        token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
      });
    if (url.pathname === '/.well-known/jwks.json') return Response.json({ keys: [jwk] });
    if (url.pathname === '/oauth/token' || url.pathname === '/oauth/revoke') {
      const form = Object.fromEntries(new URLSearchParams(String(init.body || '')));
      return url.pathname === '/oauth/token' ? tokenEndpoint(form) : revokeEndpoint(form);
    }
    if (url.pathname === '/userinfo') {
      const headers = new Headers(
        init.headers || (typeof input === 'object' ? input.headers : undefined),
      );
      const token = headers.get('authorization')?.replace(/^Bearer /i, ''),
        user = identities.get(token);
      return user
        ? Response.json(user)
        : Response.json({ error: 'invalid_token' }, { status: 401 });
    }
    throw new Error(`Unexpected Auth0 fixture path: ${url.pathname}`);
  }
  return { configuration, issuer, issue, fetch, requests, authorize, claimsOf, server };
}

module.exports = { createAuth0Fixture };
