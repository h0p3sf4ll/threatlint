'use strict';

/**
 * The desktop's Threatlint sign-in: the same Auth0 tenant, API audience, providers and claim rules as
 * the web gateway (lib/auth0-config.cjs), done as a native app does it (RFC 8252). The authorization
 * request opens in the system browser with PKCE and a state value, Auth0 sends the code back to
 * threatlint://auth/callback (main.cjs hands that link here), and the code is exchanged here, in the main
 * process. The access token is then verified against the tenant's keys and the API audience
 * (@auth0/auth0-api-js), must pass signInClaimsAccepted exactly as POST /auth/session does, and its
 * subject must match /userinfo. Anonymous workspaces are a gateway feature and are never offered here.
 *
 * The refresh token is kept only when the operating system's keychain can seal it (main.cjs passes the
 * same secret box the shared library uses), in <userData>/account.json; otherwise every launch signs in.
 * Each verified identity gets its own Workbench folder, named by profileId.
 */
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { auth0Configuration, signInClaimsAccepted } = require('../lib/auth0-config.cjs');

const CALLBACK = 'threatlint://auth/callback';
const CALLBACK_LINK = /^threatlint:\/\/auth\/callback\?[^\s]{1,8192}$/i;
const ACCOUNT_FILE = 'account.json';
const SIGN_IN_WAIT_MS = 10 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 10_000;
const PROVIDER_LABELS = Object.freeze({
  github: 'Sign in with GitHub',
  apple: 'Sign in with Apple',
  sso: 'Sign in with company SSO',
});

/** The threatlint://auth/callback?… link in a command line, or null. */
function findAuthCallback(argv = []) {
  return (
    argv.find(arg => typeof arg === 'string' && arg.length < 9000 && CALLBACK_LINK.test(arg)) ||
    null
  );
}

/**
 * The web app's Auth0 settings for the desktop: AUTH0_DESKTOP_CLIENT_ID names a separate native client
 * when the tenant has one, otherwise the web client is used, with threatlint://auth/callback added to its
 * allowed callback URLs. anonymous is dropped from the providers; with nothing else left, GitHub.
 */
function desktopConfiguration(env = process.env) {
  const base = auth0Configuration(
    new URL('https://desktop.threatlint.invalid'),
    { clientId: env.AUTH0_DESKTOP_CLIENT_ID || undefined },
    env,
  );
  const providers = base.enabledProviders.filter(provider => provider !== 'anonymous');
  return {
    ...base,
    redirectUri: CALLBACK,
    enabledProviders: providers.length ? providers : ['github'],
  };
}

/** A stable folder name for one verified identity: never the email, which does not own a profile. */
function profileId(issuer, subject) {
  return crypto.createHash('sha256').update(`${issuer}\n${subject}`).digest('hex').slice(0, 32);
}

function base64url(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function failure(message) {
  return Object.assign(new Error(message), { signIn: true });
}

/** Where one account's Workbench store lives. */
function accountStore(userData, id) {
  return path.join(userData, 'accounts', id, 'workbench');
}

/**
 * The store the desktop used before sign-in (<userData>/workbench) is copied, once, to the first
 * account that signs in on this computer, so its reports and settings are not left behind. The copy
 * goes through a temporary folder and is renamed into place, so a failed copy leaves nothing half
 * done; accounts/local-data.json then records who received it, and no later account gets it. The
 * original folder is never changed or removed. Answers whether this account received the copy.
 */
async function adoptLocalData(userData, id) {
  const accounts = path.join(userData, 'accounts');
  const marker = path.join(accounts, 'local-data.json');
  const legacy = path.join(userData, 'workbench');
  const target = accountStore(userData, id);
  const exists = file =>
    fs.stat(file).then(
      () => true,
      () => false,
    );
  if ((await exists(marker)) || !(await exists(legacy)) || (await exists(target))) return false;
  const staging = `${target}.${process.pid}.copy`;
  await fs.rm(staging, { recursive: true, force: true });
  try {
    await fs.cp(legacy, staging, { recursive: true, errorOnExist: true, force: false });
    await fs.rename(staging, target);
  } catch (error) {
    await fs.rm(staging, { recursive: true, force: true });
    throw error;
  }
  await fs.writeFile(
    marker,
    JSON.stringify({ version: 1, account: id, copiedAt: new Date().toISOString() }),
    { mode: 0o600 },
  );
  return true;
}

function printable(value, max) {
  return typeof value === 'string'
    ? value
        .replace(/[\x00-\x1f\x7f]/g, ' ')
        .trim()
        .replace(/\s+/g, ' ')
        .slice(0, max)
    : '';
}

function createDesktopAccount({
  configuration,
  userData,
  secretBox = null,
  openExternal,
  apiClient = null,
  fetch: fetchImpl = fetch,
  randomBytes = crypto.randomBytes,
  signInWaitMs = SIGN_IN_WAIT_MS,
  log = () => {},
}) {
  const { domain, clientId, audience, redirectUri } = configuration;
  const tenant = `https://${domain}`;
  const file = path.join(userData, ACCOUNT_FILE);
  const verifier =
    apiClient ||
    new (require('@auth0/auth0-api-js').ApiClient)({
      domain,
      audience,
      customFetch: (url, init = {}) =>
        fetchImpl(url, {
          ...init,
          redirect: 'error',
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        }),
    });
  let pending = null;
  let current = null;

  async function request(url, init = {}) {
    let response;
    try {
      response = await fetchImpl(url, {
        ...init,
        redirect: 'error',
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      throw failure('Threatlint could not reach the sign-in service. Check your connection.');
    }
    const body = await response.json().catch(() => ({}));
    return { ok: response.ok, status: response.status, body };
  }

  async function tokens(parameters) {
    const { ok, body } = await request(`${tenant}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: clientId, ...parameters }).toString(),
    });
    if (!ok || typeof body.access_token !== 'string' || !body.access_token)
      throw failure('Sign-in was not completed. Please sign in again.');
    return body;
  }

  /** The gateway's checks, in its order: verified token, accepted claims, matching /userinfo. */
  async function verify(accessToken) {
    let claims;
    try {
      claims = await verifier.verifyAccessToken({ accessToken });
    } catch {
      throw failure('Auth0 identity could not be verified. Sign in again.');
    }
    const scopes = typeof claims.scope === 'string' ? claims.scope.split(' ') : [];
    if (
      !scopes.includes('openid') ||
      !signInClaimsAccepted(claims, { issuer: `${tenant}/`, clientId })
    )
      throw failure('Use GitHub, Apple, or an approved enterprise SSO connection for Threatlint.');
    const { ok, body: identity } = await request(`${tenant}/userinfo`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!ok || identity.sub !== claims.sub)
      throw failure('Auth0 identity could not be verified. Sign in again.');
    const email = printable(identity.email, 254).toLowerCase();
    return {
      id: profileId(claims.iss, claims.sub),
      email,
      displayName: printable(identity.name || identity.nickname, 80) || email,
    };
  }

  async function save(refreshToken) {
    if (!secretBox || typeof refreshToken !== 'string' || !refreshToken) return forget();
    const sealed = await secretBox.encrypt(JSON.stringify({ refreshToken }));
    const temporary = `${file}.${process.pid}.tmp`;
    await fs.writeFile(temporary, JSON.stringify({ version: 1, sealed }), { mode: 0o600 });
    await fs.rename(temporary, file);
  }

  async function forget() {
    await fs.rm(file, { force: true });
  }

  async function saved() {
    if (!secretBox) return null;
    let record;
    try {
      record = JSON.parse(await fs.readFile(file, 'utf8'));
    } catch {
      return null;
    }
    if (record?.version !== 1 || typeof record.sealed !== 'string') return null;
    try {
      const opened = await secretBox.decrypt(record.sealed);
      const text = typeof opened === 'string' ? opened : opened?.text;
      const { refreshToken } = JSON.parse(text);
      return typeof refreshToken === 'string' && refreshToken ? refreshToken : null;
    } catch {
      return null;
    }
  }

  async function establish(body) {
    const user = await verify(body.access_token);
    current = { user, refreshToken: body.refresh_token || null };
    await save(current.refreshToken).catch(error =>
      log(`The sign-in could not be kept for the next launch: ${error.message}`),
    );
    return user;
  }

  return {
    providers: configuration.enabledProviders.map(provider => ({
      provider,
      label: PROVIDER_LABELS[provider],
    })),

    /** The account kept from the last launch, refreshed and verified again, or null. */
    async resume() {
      const refreshToken = await saved();
      if (!refreshToken) return null;
      try {
        const body = await tokens({ grant_type: 'refresh_token', refresh_token: refreshToken });
        return await establish({ ...body, refresh_token: body.refresh_token || refreshToken });
      } catch (error) {
        log(`The saved sign-in was not accepted: ${error.message}`);
        await forget();
        return null;
      }
    },

    /** Opens the provider's sign-in in the system browser and settles with the verified account. */
    async signIn(provider) {
      if (!configuration.enabledProviders.includes(provider))
        throw failure('That sign-in option is not configured for Threatlint.');
      pending?.reject(failure('Sign-in was started again.'));
      const codeVerifier = base64url(randomBytes(32));
      const state = base64url(randomBytes(32));
      const authorize = new URL(`${tenant}/authorize`);
      for (const [name, value] of Object.entries({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: redirectUri,
        audience,
        scope: 'openid profile email offline_access',
        state,
        code_challenge: base64url(crypto.createHash('sha256').update(codeVerifier).digest()),
        code_challenge_method: 'S256',
        ...(provider === 'sso' ? {} : { connection: configuration.connections[provider] }),
      }))
        authorize.searchParams.set(name, value);
      const callback = new Promise((resolve, reject) => {
        const timer = setTimeout(
          () => reject(failure('Sign-in timed out. Please try again.')),
          signInWaitMs,
        );
        pending = {
          state,
          resolve,
          reject,
          settle: () => {
            clearTimeout(timer);
            pending = null;
          },
        };
      });
      try {
        await openExternal(authorize.toString());
      } catch {
        pending?.settle();
        callback.catch(() => {});
        throw failure('Threatlint could not open your browser to sign in.');
      }
      const parameters = await callback;
      return establish(
        await tokens({
          grant_type: 'authorization_code',
          code: parameters.get('code'),
          code_verifier: codeVerifier,
          redirect_uri: redirectUri,
        }),
      );
    },

    /** A threatlint://auth/callback link; true when it answered the sign-in in progress. */
    receiveCallback(link) {
      if (!pending || !findAuthCallback([link])) return false;
      const parameters = new URL(link).searchParams;
      const state = Buffer.from(parameters.get('state') || '');
      const expected = Buffer.from(pending.state);
      // A callback that does not carry this sign-in's state is not ours: it never ends the wait.
      if (state.length !== expected.length || !crypto.timingSafeEqual(state, expected))
        return false;
      const { resolve, reject, settle } = pending;
      settle();
      if (parameters.has('error'))
        reject(
          failure(
            printable(parameters.get('error_description'), 300) ||
              'Sign-in was cancelled or refused.',
          ),
        );
      else if (!parameters.get('code')) reject(failure('The sign-in response is incomplete.'));
      else resolve(parameters);
      return true;
    },

    /** Gives up a sign-in still waiting for its callback. */
    cancel() {
      if (!pending) return;
      const { reject, settle } = pending;
      settle();
      reject(Object.assign(failure('Sign-in was cancelled.'), { cancelled: true }));
    },

    get user() {
      return current?.user || null;
    },

    /** Forgets the kept sign-in, revokes its refresh token, and ends the Auth0 session in the browser. */
    async signOut() {
      const refreshToken = current?.refreshToken;
      current = null;
      await forget();
      if (refreshToken)
        await request(`${tenant}/oauth/revoke`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ client_id: clientId, token: refreshToken }),
        }).catch(error => log(`The refresh token could not be revoked: ${error.message}`));
      const logout = new URL(`${tenant}/v2/logout`);
      logout.searchParams.set('client_id', clientId);
      await openExternal(logout.toString());
    },
  };
}

module.exports = {
  ACCOUNT_FILE,
  accountStore,
  adoptLocalData,
  CALLBACK,
  createDesktopAccount,
  desktopConfiguration,
  findAuthCallback,
  profileId,
};
