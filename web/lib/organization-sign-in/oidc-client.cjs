'use strict';

/**
 * The OAuth client of the desktop app's sign-in to Threatlint on the web (session.cjs): the
 * transport to the Auth0 tenant for the desktop app's Native application, a public client (PKCE, no
 * secret, no SDK). lib/routes/organization-sign-in.cjs builds one per tenant for session.cjs.
 *
 *   createOidcClient({ domain, clientId, fetchImpl, timeoutMs })
 *     -> { authorizationUrl, exchange, refresh, revoke }
 */
const crypto = require('node:crypto');

/** A failure of the OAuth client: kind refused, rate_limited or unavailable, and the error code. */
function oauthFailure(kind, code = '') {
  return Object.assign(new Error(`The identity provider answered ${kind}`), {
    kind,
    code: /^[a-z_]{1,64}$/.test(code) ? code : '',
  });
}

/** Whether two secrets are equal, in time that does not depend on where they differ. */
function sameSecret(given, expected) {
  const a = Buffer.from(String(given ?? ''));
  const b = Buffer.from(String(expected ?? ''));
  return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** The claims of a JWT's payload, read without its signature (see exchange), or null. */
function claimsOf(token) {
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return claims && typeof claims === 'object' && !Array.isArray(claims) ? claims : null;
  } catch {
    return null;
  }
}

/**
 * The OAuth client session.cjs uses: the desktop app's Auth0 Native application, a public client
 * (no secret), against the tenant's /authorize, /oauth/token and /oauth/revoke. The Auth0 SDK's
 * AuthClient is not used: it requires a client secret or key for these calls.
 *
 * - authorizationUrl builds the authorize URL with PKCE S256 (a fresh 32-byte verifier), the state
 *   and nonce the session made, the scope and audience, and the connection or organization.
 * - exchange sends the code with its verifier and redirect_uri. The ID token in the answer comes
 *   straight from the token endpoint over TLS, so its issuer is the tenant's (OpenID Connect Core
 *   3.1.3.7, TLS in place of the signature); its audience must be this client, its nonce the
 *   flow's (compared in constant time) and, for an organization, its org_id that organization.
 *   The access token is what the gateway verifies, with its signature.
 * - refresh uses the rotating refresh token; revoke revokes one (RFC 7009).
 *
 * Every request refuses redirects and has a timeout; a failure never carries the answer's text.
 */
function createOidcClient({ domain, clientId, fetchImpl = globalThis.fetch, timeoutMs = 30_000 }) {
  const origin = `https://${domain}`;
  const issuer = `${origin}/`;

  async function post(pathname, form) {
    const controller = new AbortController();
    // Not unref'd: the request is awaited, and finally clears it.
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      let response, text;
      try {
        response = await fetchImpl(`${origin}${pathname}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: new URLSearchParams(form).toString(),
          redirect: 'error',
          signal: controller.signal,
        });
        text = await response.text();
      } catch {
        throw oauthFailure('unavailable', controller.signal.aborted ? 'timeout' : 'network');
      }
      let body = null;
      try {
        body = text ? JSON.parse(text) : {};
      } catch {
        body = null;
      }
      const code = typeof body?.error === 'string' ? body.error : '';
      if (response.status === 429) throw oauthFailure('rate_limited', code || 'rate_limited');
      if (response.status >= 400 && response.status < 500) throw oauthFailure('refused', code);
      if (!response.ok || !body || typeof body !== 'object')
        throw oauthFailure('unavailable', `http_${response.status}`);
      return body;
    } finally {
      clearTimeout(timer);
    }
  }

  function tokensOf(body) {
    if (typeof body.access_token !== 'string' || !body.access_token)
      throw oauthFailure('unavailable', 'no_access_token');
    const expiresIn = Number.isSafeInteger(body.expires_in) ? body.expires_in : 0;
    return {
      accessToken: body.access_token,
      refreshToken: typeof body.refresh_token === 'string' ? body.refresh_token : '',
      expiresAt: Math.floor(Date.now() / 1000) + expiresIn,
    };
  }

  /** Whether an ID token of the token endpoint's answer is for this client and this flow. */
  function idTokenAccepted(claims, { nonce, organization }) {
    if (!claims || claims.iss !== issuer) return false;
    const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audience.includes(clientId)) return false;
    if (audience.length > 1 && claims.azp !== clientId) return false;
    if (!Number.isSafeInteger(claims.exp) || claims.exp * 1000 <= Date.now()) return false;
    if (!sameSecret(claims.nonce, nonce)) return false;
    return !organization || claims.org_id === organization;
  }

  return {
    async authorizationUrl({
      redirectUri,
      state,
      nonce,
      scope,
      audience,
      connection,
      organization,
    }) {
      const codeVerifier = crypto.randomBytes(32).toString('base64url');
      const url = new URL(`${origin}/authorize`);
      const params = {
        client_id: clientId,
        response_type: 'code',
        redirect_uri: redirectUri,
        scope,
        audience,
        state,
        nonce,
        code_challenge: crypto.createHash('sha256').update(codeVerifier).digest('base64url'),
        code_challenge_method: 'S256',
        connection,
        organization,
      };
      for (const [name, value] of Object.entries(params))
        if (value) url.searchParams.set(name, value);
      return { url: url.href, codeVerifier };
    },
    async exchange({ code, redirectUri, codeVerifier, nonce, organization }) {
      const body = await post('/oauth/token', {
        grant_type: 'authorization_code',
        client_id: clientId,
        code,
        code_verifier: codeVerifier,
        redirect_uri: redirectUri,
      });
      if (!idTokenAccepted(claimsOf(body.id_token), { nonce, organization }))
        throw oauthFailure('refused', 'id_token');
      return tokensOf(body);
    },
    async refresh({ refreshToken }) {
      return tokensOf(
        await post('/oauth/token', {
          grant_type: 'refresh_token',
          client_id: clientId,
          refresh_token: refreshToken,
        }),
      );
    },
    async revoke({ refreshToken }) {
      await post('/oauth/revoke', { client_id: clientId, token: refreshToken });
    },
  };
}

module.exports = { createOidcClient };
