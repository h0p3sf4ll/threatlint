'use strict';

/**
 * The pieces of a GitHub sign-in to the team library's Supabase project that hold no state: PKCE,
 * the attempt's nonce and start id, the authorize URL, the Workbench's one-time start link, the
 * callback's query, the texts of every failure, and who GitHub says signed in. session.cjs keeps the
 * one attempt in memory and drives the flow; lib/routes/github-sign-in.cjs answers the browser.
 *
 * Nothing here reads a clock or a random source of its own: createAttempt takes randomBytes and now,
 * so tests can pin both.
 *
 * - The redirect is always http://127.0.0.1:<port>/auth/github/callback/<nonce>. Supabase accepts an
 *   IP-literal loopback host without an allow-list entry; localhost is a host name, which needs one,
 *   and an unlisted one silently falls back to the Site URL.
 * - Supabase returns no state value of ours, so the nonce in the redirect path is what binds the
 *   callback to this attempt. The verifier never leaves memory and only its S256 challenge is sent.
 * - The authorize URL holds the challenge and the nonce, so it is never opened directly: the browser
 *   is sent to the start link, which answers 302 to it once. Process arguments of the browser launch
 *   (xdg-open on Linux, readable by other users) then hold only a used-up local link.
 * - Who signed in comes from the token answer's user.identities, which Supabase controls; never from
 *   user_metadata, which the person can edit.
 */
const crypto = require('node:crypto');
const { line } = require('../data/library-model.cjs');

/** Supabase forgets a PKCE flow 300 s after /authorize, so a later callback can never finish. */
const ATTEMPT_MS = 5 * 60_000;
/** How long an exchanged sign-in waits for the person to choose Continue. */
const CONFIRM_MS = 2 * 60_000;
/** 16 random bytes, base64url: the nonce and the start id. */
const NONCE = /^[A-Za-z0-9_-]{22}$/;
/** GoTrue's auth_code is a UUID. */
const CODE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A GitHub account number as Supabase stores it (provider_id), within bigint like 0004 checks it. */
const GITHUB_ID = /^[1-9][0-9]{0,18}$/;
/** A GitHub login, lower-cased. */
const LOGIN = /^[a-z0-9](?:[a-z0-9-]{0,38})$/;
/** A code shown in a failure text; anything else is shown as unknown. */
const SHOWN_CODE = /^[a-z0-9_]{1,64}$/;
const ERROR_FIELDS = new Set(['error', 'error_code', 'error_description']);
const MAX_ERROR_FIELD = 500;

const RETRY = 'Try again.';
const TEXTS = Object.freeze({
  cancelled: 'Sign-in was cancelled at GitHub.',
  provider_email_needs_verification: 'Verify your primary email address on GitHub, then try again.',
  signup_disabled: 'This team library is not accepting new sign-ins. Ask the library owner.',
  expired: `The sign-in expired. ${RETRY}`,
  github_off: 'This team library does not offer GitHub sign-in yet. Ask the library owner.',
  identity: 'This sign-in is not a GitHub account Threatlint can use. Try again with GitHub.',
  not_signed_in:
    'Your account can also sign in another way, so the library refuses it. Ask the library owner to remove the other sign-in method.',
  limit: 'The library is not accepting new people today. Try again tomorrow.',
  not_confirmed: `The sign-in was not confirmed in time. ${RETRY}`,
  not_me: 'Sign-in cancelled. Nothing was saved.',
});
/** Codes that mean the flow state is gone: the person simply starts again. */
const EXPIRED = new Set(['expired', 'flow_state_expired', 'flow_state_not_found']);

const base64url = bytes => Buffer.from(bytes).toString('base64url');
const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : null;

function checkPort(port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw new TypeError('A GitHub sign-in needs the Workbench port');
  return port;
}

/**
 * A new attempt: { verifier, challenge, nonce, startId, redirectTo, expiresAt }. The verifier is 32
 * random bytes (43 characters), the challenge base64url(sha256(verifier)); the nonce and the start id
 * are separate 16-byte values, so knowing one says nothing about the other.
 */
function createAttempt({ port, randomBytes = crypto.randomBytes, now = Date.now } = {}) {
  checkPort(port);
  const verifier = base64url(randomBytes(32));
  const challenge = base64url(crypto.createHash('sha256').update(verifier).digest());
  const nonce = base64url(randomBytes(16));
  const startId = base64url(randomBytes(16));
  if (verifier.length !== 43 || !NONCE.test(nonce) || !NONCE.test(startId) || nonce === startId)
    throw new TypeError('The random source did not answer fresh bytes');
  return {
    verifier,
    challenge,
    nonce,
    startId,
    redirectTo: `http://127.0.0.1:${port}/auth/github/callback/${nonce}`,
    expiresAt: now() + ATTEMPT_MS,
  };
}

/**
 * The project's authorize URL for attempt. selectAccount adds prompt=select_account, which Supabase
 * passes on to GitHub, so a second person on this computer picks their own account instead of the
 * browser's current GitHub session being reused silently.
 */
function authorizeUrl(config, attempt, { selectAccount = false } = {}) {
  const query = new URLSearchParams({
    provider: 'github',
    redirect_to: attempt.redirectTo,
    code_challenge: attempt.challenge,
    code_challenge_method: 's256',
  });
  if (selectAccount) query.append('prompt', 'select_account');
  return `${config.url}/auth/v1/authorize?${query}`;
}

/** The Workbench's one-time local link that answers 302 to the authorize URL. */
function startLink(port, startId) {
  return `http://127.0.0.1:${checkPort(port)}/auth/github/start/${startId}`;
}

/**
 * The callback's query (the raw search, with or without its ?): { code } when it is exactly one code
 * of GoTrue's shape; { error: { error, errorCode, description } } when it is a non-empty set of the
 * three error fields; else null. A key given twice, any other key, or a field over 500 characters is
 * null too, so nothing unexpected (an access_token, a state) is ever taken in.
 */
function callbackQuery(rawSearch) {
  const text = typeof rawSearch === 'string' ? rawSearch.replace(/^\?/, '') : '';
  if (!text) return null;
  const params = new URLSearchParams(text);
  const keys = [...params.keys()];
  if (!keys.length || new Set(keys).size !== keys.length) return null;
  if (keys.length === 1 && keys[0] === 'code') {
    const code = params.get('code');
    return CODE.test(code) ? { code } : null;
  }
  if (!keys.every(key => ERROR_FIELDS.has(key))) return null;
  if (keys.some(key => params.get(key).length > MAX_ERROR_FIELD)) return null;
  return {
    error: {
      error: params.get('error') || '',
      errorCode: params.get('error_code') || '',
      description: params.get('error_description') || '',
    },
  };
}

/**
 * { code, message } for a failed sign-in: an error the callback carried ({ error, errorCode }), a
 * GoTrue code of the exchange, or one of the Workbench's own (expired, github_off, identity,
 * not_signed_in, limit, not_confirmed, not_me). Too many requests and a project that cannot be
 * reached keep the email code's texts (session.cjs exchangeFailure). The description GitHub or
 * Supabase sent is never shown: it is text from outside, and the code says enough.
 */
function failureText({ error = '', errorCode = '' } = {}) {
  const code = typeof errorCode === 'string' ? errorCode : '';
  if (!code && error === 'access_denied') return { code: 'cancelled', message: TEXTS.cancelled };
  if (EXPIRED.has(code)) return { code: 'expired', message: TEXTS.expired };
  if (Object.hasOwn(TEXTS, code)) return { code, message: TEXTS[code] };
  const said = code || (typeof error === 'string' ? error : '');
  const shown = SHOWN_CODE.test(said) ? said : 'unknown';
  return { code: shown, message: `The sign-in did not finish (${shown}). ${RETRY}` };
}

/**
 * { githubId, login, name } of the one GitHub identity of a Supabase user (the token answer's user),
 * or null. The identity's id is GitHub's account number (provider_id) and must equal its
 * identity_data.sub; a user with no GitHub identity, or with two, is null. login is GitHub's,
 * lower-cased, or null when it is not a GitHub login; name is one line of at most 80 characters,
 * left out when it holds an @ (an email is not a name to show).
 */
function githubIdentityOf(user) {
  const identities = objectOf(user)?.identities;
  if (!Array.isArray(identities)) return null;
  const github = identities.filter(identity => objectOf(identity)?.provider === 'github');
  if (github.length !== 1) return null;
  const [identity] = github;
  const data = objectOf(identity.identity_data);
  if (typeof identity.id !== 'string' || !GITHUB_ID.test(identity.id)) return null;
  if (!data || data.sub !== identity.id) return null;
  const said = data.preferred_username || data.user_name;
  const login = typeof said === 'string' ? said.toLowerCase() : '';
  // Format characters (bidirectional overrides among them) could reorder the confirmation's text.
  const fullName = data.full_name || data.name;
  const name = line(typeof fullName === 'string' ? fullName.replace(/\p{Cf}/gu, '') : '', 80);
  return {
    githubId: identity.id,
    login: LOGIN.test(login) ? login : null,
    name: name && !name.includes('@') ? name : null,
  };
}

/** Whether url is the project's own /auth/v1/authorize (and nothing else). */
function isAuthorizeUrl(config, url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  return parsed.origin === config?.url && parsed.pathname === '/auth/v1/authorize';
}

module.exports = {
  createAttempt,
  authorizeUrl,
  startLink,
  callbackQuery,
  failureText,
  githubIdentityOf,
  isAuthorizeUrl,
  ATTEMPT_MS,
  CONFIRM_MS,
  NONCE,
  CODE,
  GITHUB_ID,
  LOGIN,
  TEXTS,
};
