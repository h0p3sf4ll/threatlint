'use strict';

/**
 * The desktop app's sign-in to Threatlint on the web: the person signs in with the web app's Auth0
 * tenant in their default browser, the Workbench exchanges the access token at the gateway's
 * POST /auth/desktop/session for a desktop session (a bearer token only this Workbench holds), and
 * an organization sign-in opens the organization's members, roles and report library. Only Node
 * holds a token; status() never carries one.
 *
 * A sign-in (start, or chooseOrganization once signed in) is an OAuth authorization-code flow with
 * PKCE (S256) through the system browser and a loopback redirect (RFC 8252):
 * - a one-shot listener on 127.0.0.1:0, separate from the Workbench's own port, answers only
 *   GET /callback on Host 127.0.0.1:<port> with the expected state (32 random bytes, compared in
 *   constant time) once, then closes; anything else is a 404, a wrong state a 400 that leaves the
 *   flow waiting. Its page holds nothing but "Return to Threatlint" (CSP default-src 'none',
 *   no-store). One flow is pending at a time (a new one cancels the old), for at most 5 minutes.
 * - the authorize request carries a nonce (32 random bytes, which the code exchange's ID token must
 *   carry back), scope openid profile email offline_access, the gateway's audience, the provider's
 *   connection (github, apple; sso lets the tenant choose), and organization=<org_id> for an
 *   organization.
 * - the state names the flow's provider and organization; the gateway session is asked for that
 *   organization (X-Threatlint-Company), and its answer must be for it.
 * - a refused organization (the callback's error=access_denied, or "is not part of the …
 *   organization", during an organization sign-in, or 403 from /auth/desktop/session for one) ends
 *   the gateway session and revokes the refresh token, clears the record and answers signed_out
 *   with notice organization-denied, as the web's login page does.
 *
 * Everything is kept in one file, <storageDir>/organization-sign-in.json, written atomically with
 * mode 0600:
 *
 *   { version: 1, gateway, session: { protection, provider, user: { id, displayName, email },
 *     company: { slug, name, organizationId } | null, role, permissions,
 *     sessionToken, sessionExpiresAt, refreshToken, expired } | null }
 *
 * - the two token fields are sealed by lib/sealed-tokens.cjs (safeStorage ciphertext with a
 *   secretBox, plain without); a safeStorage record is never rewritten in a weaker form, and one
 *   this computer cannot read is the state unreadable until a new sign-in or a sign-out replaces it.
 * - a record of another gateway origin is discarded.
 * - renewal: a session within a minute of expiring, or one the gateway refused (401), is renewed
 *   with the rotating refresh token (one renewal at a time, every caller joins it), and the rotated
 *   token is saved before the new access token is used. A refused refresh token, or none, leaves
 *   the state expired (sign in again). A 429 (Auth0 or the gateway) backs off for a minute and is
 *   never retried in a loop.
 * - a sign-out clears the record first, then ends the gateway session (POST /auth/logout) and
 *   revokes the refresh token; work still in flight (a renewal, a sign-in being completed) can never
 *   undo it: its result is dropped and its new gateway session ended.
 *
 *   createOrganizationSignIn({ storageDir, gateway, oidcFor, openUrl, secretBox, now, log, timings })
 *
 * gateway is a createGatewayClient (gateway-client.cjs) for the gateway origin. oidcFor(settings)
 * answers the OAuth client for { domain, clientId, audience } (oidc-client.cjs, which
 * lib/routes/organization-sign-in.cjs passes): authorizationUrl({ redirectUri, state, nonce,
 * scope, audience, connection?, organization? }) -> { url, codeVerifier }, exchange({ code,
 * redirectUri, codeVerifier, nonce, organization? }) and refresh({ refreshToken }) ->
 * { accessToken, refreshToken, expiresAt }, revoke({ refreshToken }); a failure carries kind
 * refused, rate_limited or unavailable. openUrl(url, tenantHost) opens the authorize URL in the
 * default browser (Electron's main process checks it first). timings (tests): { flowMs, configRetryMs, backoffMs,
 * statusWaitMs, closeWaitMs }.
 *
 * The status (GET /api/organization-sign-in):
 *
 *   { configured, state: off|signed_out|pending|signed_in|expired|unreadable,
 *     user: { displayName, email } | null, company: { slug, name } | null, role, permissions,
 *     notice, protection: safeStorage|file|null, providers }
 *
 * configured is true when the gateway's /auth/config names a desktop client (desktopClientId), or,
 * while that cannot be read, when a sign-in is saved. notice is null or one of NOTICES.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { writeFileAtomic } = require('../atomic-file.cjs');
const { HttpError } = require('../http.cjs');
const { line } = require('../data/library-model.cjs');
const { companyMetadata } = require('../companies.cjs');
const { validDomain, validClientId } = require('../auth0-config.cjs');
const {
  PROTECTIONS,
  secretBoxOf,
  protectionOf,
  readable,
  sealTokens,
  openTokens,
} = require('../sealed-tokens.cjs');
const { GatewayError } = require('./gateway-client.cjs');

const FILE = 'organization-sign-in.json';
const VERSION = 1;
const SCOPE = 'openid profile email offline_access';
const PROVIDERS = Object.freeze(['github', 'apple', 'sso']);
/** A session is renewed when it expires within this long. */
const RENEW_MARGIN_MS = 60_000;
const FLOW_MS = 5 * 60_000;
/** How long a failed (or answered-off) read of the gateway's /auth/config is trusted. */
const CONFIG_RETRY_MS = 60_000;
/** How long a rate-limited renewal waits before it is tried again. */
const BACKOFF_MS = 60_000;
/** How long the status waits for the gateway's /auth/config when it is not known yet. */
const STATUS_WAIT_MS = 3000;
/** How long close() waits for work in flight (a renewal being saved). */
const CLOSE_WAIT_MS = 5000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SESSION_TOKEN = /^[A-Za-z0-9_-]{43}$/;
const ORGANIZATION = /^org_[A-Za-z0-9]{1,128}$/;
const ROLE = /^[a-z][a-z_-]{0,31}$/;
const CONNECTION = /^[A-Za-z0-9._-]{1,128}$/;
const DENIED_DESCRIPTION = /\bis not part of the \S+ organization\b/i;
const NOTICES = Object.freeze({
  organizationDenied: 'organization-denied',
  cancelled: 'cancelled',
  timedOut: 'timed-out',
  failed: 'failed',
  sessionEnded: 'session-ended',
});
const TEXTS = Object.freeze({
  off: 'Signing in to Threatlint on the web is not available for this desktop app.',
  provider: 'Choose a sign-in method this Threatlint offers.',
  signedIn: 'Sign in to Threatlint first.',
  organization: 'Choose one of your organizations.',
  unknownOrganization: 'That organization is not in your list any more. Reload your organizations.',
  browser: 'Your browser could not be opened. Check your default browser and try again.',
  unavailable: 'Threatlint on the web could not be reached. Check your connection and try again.',
});
const PAGE_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'none'",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  Connection: 'close',
});
const PAGES = Object.freeze({
  done: 'Return to Threatlint to continue.',
  stale:
    'This sign-in response is not the one Threatlint is waiting for. Return to Threatlint and sign in again.',
  missing: 'Not found.',
});

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

function signedOutError() {
  return new GatewayError('unauthorized', 'signed_out', 'Not signed in to Threatlint on the web');
}

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : null;

/** Settles when work does, or after ms when it is slower; the timer never outlives the race. */
async function atMost(work, ms) {
  let timer;
  try {
    await Promise.race([
      work,
      new Promise(resolve => {
        timer = setTimeout(resolve, ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Whether two secrets are equal, in time that does not depend on where they differ. */
function sameSecret(given, expected) {
  const a = Buffer.from(String(given));
  const b = Buffer.from(String(expected));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** The desktop sign-in settings of the gateway's /auth/config answer, or null when it offers none. */
function desktopSettingsOf(answer) {
  const body = objectOf(answer) || {};
  if (!validDomain(body.domain) || !validClientId(body.desktopClientId)) return null;
  if (
    typeof body.audience !== 'string' ||
    !body.audience ||
    body.audience.length > 2048 ||
    /[\x00-\x20\x7f]/.test(body.audience)
  )
    return null;
  const named = objectOf(body.connections) || {};
  const connections = {};
  for (const provider of ['github', 'apple'])
    connections[provider] =
      typeof named[provider] === 'string' && CONNECTION.test(named[provider])
        ? named[provider]
        : provider;
  const enabled = Array.isArray(body.enabledProviders) ? body.enabledProviders : [];
  return Object.freeze({
    domain: body.domain.toLowerCase(),
    clientId: body.desktopClientId,
    audience: body.audience,
    connections: Object.freeze(connections),
    providers: Object.freeze(PROVIDERS.filter(provider => enabled.includes(provider))),
  });
}

/** The three company fields, validated, or null. */
function companyOf(value) {
  const company = objectOf(value);
  if (!company) return null;
  try {
    return companyMetadata({
      slug: company.slug,
      name: company.name,
      organizationId: company.organizationId,
    });
  } catch {
    return null;
  }
}

function permissionsOf(value) {
  const permissions = {};
  for (const [name, allowed] of Object.entries(objectOf(value) || {}))
    if (/^[A-Za-z]{1,40}$/.test(name) && typeof allowed === 'boolean') permissions[name] = allowed;
  return permissions;
}

function userOf(value) {
  const user = objectOf(value);
  if (!user || typeof user.id !== 'string' || !UUID.test(user.id)) return null;
  return {
    id: user.id.toLowerCase(),
    displayName: line(user.displayName, 80),
    email: line(user.email, 320),
  };
}

/** The gateway's POST /auth/desktop/session answer, checked; null when it is not one. */
function desktopSessionOf(answer, company) {
  const body = objectOf(answer) || {};
  const user = userOf(body.user);
  if (typeof body.token !== 'string' || !SESSION_TOKEN.test(body.token)) return null;
  if (!Number.isSafeInteger(body.expiresAt) || !user) return null;
  if (typeof body.role !== 'string' || !ROLE.test(body.role)) return null;
  const answered = companyOf(body.user.company);
  if ((answered?.organizationId || null) !== (company?.organizationId || null)) return null;
  return {
    token: body.token,
    expiresAt: body.expiresAt,
    user,
    role: body.role,
    permissions: permissionsOf(body.permissions),
  };
}

function createOrganizationSignIn({
  storageDir,
  gateway,
  oidcFor,
  openUrl,
  secretBox = null,
  now = Date.now,
  log = message => console.error(message),
  timings = {},
} = {}) {
  if (typeof storageDir !== 'string' || !storageDir)
    throw new TypeError('The organization sign-in needs a storage folder');
  if (typeof gateway?.request !== 'function' || typeof gateway.origin !== 'string')
    throw new TypeError('The organization sign-in needs a gateway client');
  if (typeof oidcFor !== 'function')
    throw new TypeError('The organization sign-in needs an OAuth client');
  if (typeof openUrl !== 'function')
    throw new TypeError('The organization sign-in needs a way to open the browser');
  const box = secretBoxOf(secretBox);
  const timing = (name, fallback) =>
    Number.isFinite(timings?.[name]) && timings[name] >= 0 ? timings[name] : fallback;
  const flowMs = timing('flowMs', FLOW_MS);
  const configRetryMs = timing('configRetryMs', CONFIG_RETRY_MS);
  const backoffMs = timing('backoffMs', BACKOFF_MS);
  const statusWaitMs = timing('statusWaitMs', STATUS_WAIT_MS);
  const closeWaitMs = timing('closeWaitMs', CLOSE_WAIT_MS);
  const file = path.join(storageDir, FILE);

  /** The stored record (tokens as stored), or null. */
  let session = null;
  /** The session's plain tokens, once load() has read them; null while unread or unreadable. */
  let tokens = null;
  let unreadable = false;
  let notice = '';
  let loading = null;
  let renewing = null;
  /** The sign-in waiting for its callback, or null. */
  let pending = null;
  /** Sign-ins being completed after their callback (the exchanges in flight). */
  const completing = new Set();
  /** Bumped by every sign-out, cancel and refusal: work started before it never stores a session. */
  let generation = 0;
  let backoffUntil = 0;
  /** The gateway's desktop settings: undefined while unknown, null when it offers none. */
  let settings = undefined;
  let settingsReadAt = -Infinity;
  let settingsFailedAt = -Infinity;
  let settingsLoading = null;
  let oidcCache = null;
  let closed = false;

  read();

  function read() {
    let raw;
    try {
      raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (error) {
      if (error?.code !== 'ENOENT')
        log('Organization sign-in: the saved sign-in file could not be read; starting signed out.');
      return;
    }
    const value = objectOf(raw) || {};
    const stored = storedSession(value.session);
    if (!stored) return;
    if (value.gateway !== gateway.origin) {
      // Another gateway: its sign-in means nothing here.
      writeQuietly();
      return;
    }
    session = stored;
    if (!readable(stored.protection, box)) unreadable = true;
    else if (stored.protection === 'file')
      tokens = { sessionToken: stored.sessionToken, refreshToken: stored.refreshToken };
  }

  /** A stored session record with the fields it needs, or null. */
  function storedSession(value) {
    const stored = objectOf(value);
    if (!stored || !PROTECTIONS.includes(stored.protection)) return null;
    if (!PROVIDERS.includes(stored.provider)) return null;
    const user = userOf(stored.user);
    if (!user) return null;
    const company = stored.company === null ? null : companyOf(stored.company);
    if (stored.company !== null && !company) return null;
    const expired = stored.expired === true;
    if (typeof stored.sessionToken !== 'string' || (!stored.sessionToken && !expired)) return null;
    if (typeof stored.refreshToken !== 'string') return null;
    if (!Number.isSafeInteger(stored.sessionExpiresAt)) return null;
    return {
      protection: stored.protection,
      provider: stored.provider,
      user,
      company,
      role: typeof stored.role === 'string' && ROLE.test(stored.role) ? stored.role : 'viewer',
      permissions: permissionsOf(stored.permissions),
      sessionToken: stored.sessionToken,
      sessionExpiresAt: stored.sessionExpiresAt,
      refreshToken: stored.refreshToken,
      expired,
    };
  }

  /** Writes the file from memory (sync, atomic, 0600). The stored session is written as stored. */
  function write() {
    const content = { version: VERSION, gateway: gateway.origin, session };
    try {
      // After close() a late write (a renewal that outlived it) never creates the folder again.
      if (!closed) fs.mkdirSync(storageDir, { recursive: true, mode: 0o700 });
      writeFileAtomic(file, `${JSON.stringify(content, null, 2)}\n`);
    } catch (error) {
      log(`Organization sign-in: the sign-in file could not be saved (${error?.code || 'error'}).`);
      throw error;
    }
  }

  function writeQuietly() {
    try {
      write();
    } catch {
      /* Logged by write(); memory stays right and the next write tries again. */
    }
  }

  /** Decrypts the stored tokens once. Idempotent; every async method awaits it. */
  function load() {
    loading ||= (async () => {
      const stored = session;
      if (!stored || tokens || unreadable || stored.protection !== 'safeStorage') return;
      let opened;
      try {
        opened = await openTokens(box, stored.protection, {
          sessionToken: stored.sessionToken,
          refreshToken: stored.refreshToken,
        });
      } catch {
        if (session !== stored) return;
        unreadable = true;
        log('Organization sign-in: the saved sign-in could not be decrypted; sign in again.');
        return;
      }
      if (session !== stored) return;
      tokens = opened.tokens;
      // The box's key has rotated: store the tokens again under the new one.
      if (opened.reEncrypt)
        await storeSession({ ...stored, ...tokens }, stored).catch(() =>
          log('Organization sign-in: the saved sign-in could not be encrypted again.'),
        );
    })();
    return loading;
  }

  /**
   * Makes plain the current session: seals its tokens, keeps them in memory and saves the file
   * before anyone uses them. expected is the stored session the store replaces: when another took
   * its place meanwhile (a sign-out), nothing is stored and it throws signed_out. A new sign-in
   * passes none: it replaces whatever is there, unless a sign-out came after startedAt (the
   * generation its flow began in), which it never undoes: then it also throws signed_out.
   */
  async function storeSession(plain, expected, startedAt = generation) {
    const sealed = await sealTokens(box, {
      sessionToken: plain.sessionToken,
      refreshToken: plain.refreshToken,
    });
    if (generation !== startedAt || (expected !== undefined && session !== expected))
      throw signedOutError();
    session = {
      protection: sealed.protection,
      provider: plain.provider,
      user: plain.user,
      company: plain.company,
      role: plain.role,
      permissions: plain.permissions,
      ...sealed.tokens,
      sessionExpiresAt: plain.sessionExpiresAt,
      expired: plain.expired === true,
    };
    tokens = { sessionToken: plain.sessionToken, refreshToken: plain.refreshToken };
    unreadable = false;
    writeQuietly();
  }

  /** Forgets the session here (memory and file) at once; the gateway is told by the caller. */
  function clearSession(withNotice = '') {
    generation++;
    session = null;
    tokens = null;
    unreadable = false;
    renewing = null;
    notice = withNotice;
    writeQuietly();
  }

  /** The session cannot be renewed: kept for its name, with no token, until a new sign-in. */
  function expire(stored) {
    if (session !== stored) return;
    session = { ...stored, sessionToken: '', refreshToken: '', expired: true };
    tokens = { sessionToken: '', refreshToken: '' };
    writeQuietly();
  }

  function configured() {
    if (settings) return true;
    if (settings === null) return false;
    return Boolean(session) && !unreadable;
  }

  function state() {
    if (!configured()) return 'off';
    if (pending) return 'pending';
    if (unreadable) return 'unreadable';
    if (!session) return 'signed_out';
    if (session.expired) return 'expired';
    if (session.sessionExpiresAt <= now() && tokens && !tokens.refreshToken) return 'expired';
    return 'signed_in';
  }

  /** The status from memory. */
  function snapshot() {
    const current = state();
    const shown = session && !unreadable && current !== 'off' ? session : null;
    const live = shown && !shown.expired;
    return {
      configured: configured(),
      state: current,
      user: shown ? { displayName: shown.user.displayName, email: shown.user.email } : null,
      company: shown?.company ? { slug: shown.company.slug, name: shown.company.name } : null,
      role: live ? shown.role : null,
      permissions: live ? { ...shown.permissions } : null,
      notice: notice || null,
      protection: session?.protection || (configured() ? protectionOf(box) : null),
      providers: settings ? [...settings.providers] : [],
    };
  }

  /** Reads the gateway's /auth/config (one read at a time); answers the desktop settings or null. */
  function readSettings() {
    settingsLoading ||= (async () => {
      try {
        const answer = await gateway.request('/auth/config');
        settings = desktopSettingsOf(answer);
        settingsReadAt = now();
        if (!settings)
          log('Organization sign-in: the gateway offers no desktop sign-in (desktopClientId).');
        return settings;
      } catch (error) {
        settingsFailedAt = now();
        log(
          `Organization sign-in: the gateway's settings could not be read (${error?.code || error?.kind || 'error'}).`,
        );
        throw error;
      } finally {
        settingsLoading = null;
      }
    })();
    return settingsLoading;
  }

  /** The settings when known, else a fresh read (a failure throws). */
  async function knownSettings() {
    return settings === undefined ? readSettings() : settings;
  }

  /** Whether the settings are worth reading again now (unknown, or "off" for a while). */
  function settingsStale() {
    if (now() - settingsFailedAt < configRetryMs) return false;
    return settings === undefined || (settings === null && now() - settingsReadAt >= configRetryMs);
  }

  function oidc(current) {
    const key = `${current.domain}|${current.clientId}|${current.audience}`;
    if (oidcCache?.key !== key)
      oidcCache = {
        key,
        client: oidcFor({
          domain: current.domain,
          clientId: current.clientId,
          audience: current.audience,
        }),
      };
    return oidcCache.client;
  }

  /** GET /api/organization-sign-in: from memory, after a short wait for unknown settings. */
  async function status() {
    await load();
    if (settingsStale())
      await atMost(
        readSettings().catch(() => null),
        statusWaitMs,
      );
    return snapshot();
  }

  /** Reads the settings and the saved tokens once the Workbench listens; never throws. */
  async function prepare() {
    await load();
    if (settingsStale()) await readSettings().catch(() => null);
  }

  function page(res, status, text) {
    res.writeHead(status, PAGE_HEADERS);
    res.end(`<!doctype html><meta charset="utf-8"><title>Threatlint</title><p>${text}</p>\n`);
  }

  /** Ends a flow: no longer pending, its timer and listener gone. */
  function endFlow(flow) {
    if (pending === flow) pending = null;
    clearTimeout(flow.timer);
    flow.server.close();
    flow.server.closeIdleConnections?.();
  }

  function onCallback(flow, req, res) {
    let url;
    try {
      url = new URL(req.url, flow.redirectUri);
    } catch {
      return page(res, 404, PAGES.missing);
    }
    if (
      pending !== flow ||
      req.method !== 'GET' ||
      url.pathname !== '/callback' ||
      req.headers.host !== `127.0.0.1:${flow.port}`
    )
      return page(res, 404, PAGES.missing);
    if (!sameSecret(url.searchParams.get('state') || '', flow.state))
      return page(res, 400, PAGES.stale);
    // The one answer this flow takes: it is used up before anything else happens.
    endFlow(flow);
    page(res, 200, PAGES.done);
    const work = complete(flow, url.searchParams)
      .catch(error => {
        if (flow.generation === generation) notice = NOTICES.failed;
        log(`Organization sign-in: the sign-in could not be completed (${reasonOf(error)}).`);
      })
      .finally(() => completing.delete(work));
    completing.add(work);
  }

  function expireFlow(flow) {
    if (pending !== flow) return;
    endFlow(flow);
    notice = NOTICES.timedOut;
  }

  /** Starts a sign-in: listens, builds the authorize URL and opens it. Answers the status. */
  async function begin({ provider, company }) {
    let current;
    try {
      current = await readSettings();
    } catch {
      throw refusal(TEXTS.unavailable, 503, 'gateway_unavailable');
    }
    if (!current) throw refusal(TEXTS.off, 409, 'organization_sign_in_off');
    if (!company && !current.providers.includes(provider))
      throw refusal(TEXTS.provider, 400, 'invalid_provider');
    if (pending) endFlow(pending);
    const server = http.createServer();
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.off('error', reject);
        resolve();
      });
    });
    const port = server.address().port;
    const flow = {
      server,
      port,
      redirectUri: `http://127.0.0.1:${port}/callback`,
      state: crypto.randomBytes(32).toString('base64url'),
      nonce: crypto.randomBytes(32).toString('base64url'),
      provider,
      company,
      settings: current,
      generation,
      timer: null,
    };
    let built;
    try {
      built = await oidc(current).authorizationUrl({
        redirectUri: flow.redirectUri,
        state: flow.state,
        nonce: flow.nonce,
        scope: SCOPE,
        audience: current.audience,
        ...(company
          ? { organization: company.organizationId }
          : provider === 'sso'
            ? {}
            : { connection: current.connections[provider] }),
      });
    } catch (error) {
      server.close();
      log(`Organization sign-in: the sign-in could not be prepared (${reasonOf(error)}).`);
      throw refusal(TEXTS.unavailable, 503, 'gateway_unavailable');
    }
    flow.codeVerifier = built.codeVerifier;
    server.on('request', (req, res) => onCallback(flow, req, res));
    flow.timer = setTimeout(() => expireFlow(flow), flowMs);
    flow.timer.unref?.();
    pending = flow;
    notice = '';
    try {
      await openUrl(built.url, current.domain);
    } catch {
      endFlow(flow);
      notice = NOTICES.failed;
      throw refusal(TEXTS.browser, 502, 'browser_unavailable');
    }
    return snapshot();
  }

  /** The callback of a flow: its code exchanged, then the gateway session established. */
  async function complete(flow, params) {
    const error = params.get('error');
    if (error) {
      if (flow.generation !== generation) return;
      const refused =
        error === 'access_denied' || DENIED_DESCRIPTION.test(params.get('error_description') || '');
      if (flow.company && refused) return denied();
      notice = error === 'access_denied' ? NOTICES.cancelled : NOTICES.failed;
      return;
    }
    const code = params.get('code');
    if (!code) throw new Error('no_code');
    const client = oidc(flow.settings);
    const answer = await client.exchange({
      code,
      redirectUri: flow.redirectUri,
      codeVerifier: flow.codeVerifier,
      nonce: flow.nonce,
      ...(flow.company ? { organization: flow.company.organizationId } : {}),
    });
    let next;
    try {
      next = desktopSessionOf(
        await gateway.request('/auth/desktop/session', {
          method: 'POST',
          token: answer.accessToken,
          headers: flow.company ? { 'X-Threatlint-Company': flow.company.slug } : {},
        }),
        flow.company,
      );
    } catch (failure) {
      revokeQuietly(client, answer.refreshToken);
      if (flow.company && failure instanceof GatewayError && failure.kind === 'forbidden') {
        if (flow.generation === generation) await denied();
        return;
      }
      throw failure;
    }
    if (!next) {
      revokeQuietly(client, answer.refreshToken);
      throw new Error('bad_session');
    }
    // Signed out (or cancelled) while this sign-in was completing, even while its tokens were being
    // sealed: it never takes effect, and its new gateway session ends.
    const dropped = () =>
      endRemotely(client, { sessionToken: next.token, refreshToken: answer.refreshToken || '' });
    if (flow.generation !== generation) return dropped();
    await load();
    const replaced = tokens;
    try {
      await storeSession(
        {
          provider: flow.provider,
          user: next.user,
          company: flow.company,
          role: next.role,
          permissions: next.permissions,
          sessionToken: next.token,
          sessionExpiresAt: next.expiresAt,
          refreshToken: answer.refreshToken || '',
        },
        undefined,
        flow.generation,
      );
    } catch (error) {
      if (error instanceof GatewayError && error.code === 'signed_out') return dropped();
      throw error;
    }
    notice = '';
    backoffUntil = 0;
    // The session it replaces (the personal one, before an organization) ends on the gateway.
    if (replaced?.sessionToken) endRemotely(client, replaced);
  }

  /** A refused organization: ends the gateway session, forgets it here, and says why. */
  async function denied() {
    await load();
    const ending = tokens;
    const current = settings;
    clearSession(NOTICES.organizationDenied);
    if (ending && current) await endRemotely(oidc(current), ending);
  }

  /** Ends a gateway session and revokes its refresh token (best effort, logged without a token). */
  async function endRemotely(client, held) {
    await Promise.all([
      held.sessionToken
        ? gateway
            .request('/auth/logout', { method: 'POST', token: held.sessionToken })
            .catch(error =>
              log(
                `Organization sign-in: the gateway session could not be ended (${reasonOf(error)}).`,
              ),
            )
        : null,
      revokeQuietly(client, held.refreshToken),
    ]);
  }

  function revokeQuietly(client, refreshToken) {
    if (!refreshToken) return Promise.resolve();
    return Promise.resolve()
      .then(() => client.revoke({ refreshToken }))
      .catch(error =>
        log(`Organization sign-in: the refresh token could not be revoked (${reasonOf(error)}).`),
      );
  }

  /** One renewal of the current session (callers go through renewOnce). */
  async function renew() {
    const stored = session;
    const held = tokens;
    if (!stored || !held || stored.expired) throw signedOutError();
    if (!held.refreshToken) {
      expire(stored);
      throw signedOutError();
    }
    if (backoffUntil > now())
      throw new GatewayError(
        'rate_limited',
        'backoff',
        'Too many sign-in renewals; try again soon',
      );
    const current = await knownSettings();
    if (!current) throw new GatewayError('not_found', 'off', TEXTS.off);
    const client = oidc(current);
    let answer;
    try {
      answer = await client.refresh({ refreshToken: held.refreshToken });
    } catch (error) {
      if (error?.kind === 'rate_limited') {
        backoffUntil = now() + backoffMs;
        throw new GatewayError('rate_limited', 'auth0_rate_limited', TEXTS.unavailable);
      }
      if (error?.kind === 'refused') {
        expire(stored);
        throw signedOutError();
      }
      throw new GatewayError('unavailable', 'auth0_unavailable', TEXTS.unavailable);
    }
    if (session !== stored) {
      revokeQuietly(client, answer.refreshToken);
      throw signedOutError();
    }
    // Saved before the new access token is used: the old refresh token no longer works. Dropped
    // (signed_out) when the session was signed out while the box encrypted.
    const rotated = answer.refreshToken || held.refreshToken;
    await storeSession(
      { ...stored, sessionToken: held.sessionToken, refreshToken: rotated },
      stored,
    );
    const saved = session;
    let next;
    try {
      next = desktopSessionOf(
        await gateway.request('/auth/desktop/session', {
          method: 'POST',
          token: answer.accessToken,
          headers: stored.company ? { 'X-Threatlint-Company': stored.company.slug } : {},
        }),
        stored.company,
      );
    } catch (error) {
      if (error instanceof GatewayError && error.kind === 'forbidden' && stored.company) {
        if (session === saved) await denied();
        throw signedOutError();
      }
      if (error instanceof GatewayError && error.kind === 'rate_limited')
        backoffUntil = now() + (error.retryAfter ? error.retryAfter * 1000 : backoffMs);
      throw error;
    }
    if (!next) throw new GatewayError('unavailable', 'bad_session', TEXTS.unavailable);
    if (session !== saved) {
      endRemotely(client, { sessionToken: next.token, refreshToken: '' });
      throw signedOutError();
    }
    await storeSession(
      {
        ...saved,
        user: next.user,
        role: next.role,
        permissions: next.permissions,
        sessionToken: next.token,
        sessionExpiresAt: next.expiresAt,
        refreshToken: rotated,
      },
      saved,
    );
    // The session it replaces ends on the gateway (its refresh token was rotated already).
    if (held.sessionToken)
      endRemotely(client, { sessionToken: held.sessionToken, refreshToken: '' });
    return next.token;
  }

  /** The one renewal in flight, joined by every caller. */
  function renewOnce() {
    renewing ||= renew().finally(() => {
      renewing = null;
    });
    return renewing;
  }

  /**
   * A current gateway session token: the saved one while it is valid for more than a minute, else a
   * renewed one. refused: a token the gateway did not accept; when it is still the current one, it is
   * renewed.
   */
  async function bearer({ refused = null } = {}) {
    await load();
    if (renewing) return renewing;
    if (!session || !tokens || unreadable || session.expired) throw signedOutError();
    const fresh = session.sessionExpiresAt - RENEW_MARGIN_MS > now();
    if (fresh && tokens.sessionToken && (refused === null || refused !== tokens.sessionToken))
      return tokens.sessionToken;
    return renewOnce();
  }

  /** Runs work(token, profile) with a current token, once more renewed when the gateway refuses it. */
  async function withBearer(work) {
    const token = await bearer();
    const profile = session?.user.id;
    if (!profile) throw signedOutError();
    try {
      return await work(token, profile);
    } catch (error) {
      if (!(error instanceof GatewayError) || error.kind !== 'unauthorized') throw error;
      const renewed = await bearer({ refused: token });
      return work(renewed, session?.user.id || profile);
    }
  }

  const profileHeaders = profile => ({ 'X-Threatlint-Profile': profile });

  /** A gateway JSON request as the signed-in person (method, json, query). */
  function request(target, options = {}) {
    return withBearer((token, profile) =>
      gateway.request(target, { ...options, token, headers: profileHeaders(profile) }),
    );
  }

  /** A gateway file download as the signed-in person: { content, contentType, filename }. */
  function download(target) {
    return withBearer((token, profile) =>
      gateway.download(target, { token, headers: profileHeaders(profile) }),
    );
  }

  function requireSignedIn() {
    if (state() !== 'signed_in') throw refusal(TEXTS.signedIn, 409, 'not_signed_in');
  }

  async function start(provider) {
    await load();
    if (typeof provider !== 'string' || !PROVIDERS.includes(provider))
      throw refusal(TEXTS.provider, 400, 'invalid_provider');
    return begin({ provider, company: null });
  }

  /** GET /api/organization-sign-in/organizations: the gateway's answer, as it is. */
  async function organizations() {
    await load();
    requireSignedIn();
    return request('/auth/organizations');
  }

  async function chooseOrganization(organizationId) {
    await load();
    if (typeof organizationId !== 'string' || !ORGANIZATION.test(organizationId))
      throw refusal(TEXTS.organization, 400, 'invalid_organization');
    requireSignedIn();
    const answer = objectOf(await request('/auth/organizations')) || {};
    const listed = Array.isArray(answer.organizations) ? answer.organizations : [];
    const company = companyOf(listed.find(item => item?.organizationId === organizationId));
    if (!company) throw refusal(TEXTS.unknownOrganization, 404, 'organization_not_found');
    return begin({ provider: session.provider, company });
  }

  function cancel() {
    if (pending) endFlow(pending);
    notice = '';
    return snapshot();
  }

  /** Signs out: the record leaves this computer first, then the gateway and Auth0 are told. */
  async function signOut() {
    await load();
    if (pending) endFlow(pending);
    const ending = tokens;
    const current = settings;
    clearSession('');
    if (ending && current) await endRemotely(oidc(current), ending);
    return snapshot();
  }

  /** Whether an organization session is active: the gateway answers /api/access and the library. */
  function active() {
    return !closed && state() === 'signed_in' && Boolean(session?.company);
  }

  /** Resolves once the decryption, the renewal and the sign-ins being completed have finished. */
  function settle() {
    return Promise.allSettled([loading, renewing, ...completing].filter(Boolean)).then(
      () => undefined,
    );
  }

  /** Stops the pending sign-in, waits (bounded) for work in flight, then aborts the gateway client. */
  async function close() {
    if (closed) return;
    closed = true;
    if (pending) endFlow(pending);
    await atMost(settle(), closeWaitMs);
    gateway.close?.();
  }

  return {
    load,
    prepare,
    status,
    snapshot,
    start,
    organizations,
    chooseOrganization,
    cancel,
    signOut,
    active,
    bearer,
    request,
    download,
    settle,
    close,
  };
}

/** What a log line says about an error: its kind and code, never a token or a body. */
function reasonOf(error) {
  return [error?.kind, error?.code].filter(Boolean).join(' ') || error?.name || 'error';
}

module.exports = {
  createOrganizationSignIn,
  desktopSessionOf,
  desktopSettingsOf,
  FILE,
  NOTICES,
  PROVIDERS,
  RENEW_MARGIN_MS,
  SCOPE,
};
