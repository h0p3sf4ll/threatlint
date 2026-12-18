'use strict';

/**
 * Azure DevOps "Username and password (Microsoft Entra ID)" sign-in: the OAuth 2.0 resource owner password
 * credentials grant against the customer's own public-client app registration, run only here, in Node.
 *
 * entraAccessToken(row, { fetchImpl?, now? }) -> Promise<{ token, expiresAt }> for a row holding tenantId,
 * clientId, username and password. It posts once to
 * https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token with the Azure DevOps scope and no offline_access, so
 * there is no refresh token. That host is the only one this module calls (an exact-host policy), redirects are
 * refused, the request has a 15 s budget and the answer is capped at 64 KiB.
 *
 * Tokens live only in this process's memory: a cache keyed by the row id and a hash of the sign-in, reused until
 * five minutes before expiry, at most 64 entries (the oldest goes first), and concurrent sign-ins for the same key
 * share one request. clearEntraTokens(rowId?) forgets one row's tokens, or all of them.
 *
 * Failures are HttpErrors with fixed sentences chosen from the numeric error_codes of the answer; the answer's
 * description, the username and the password never reach a message.
 */

const crypto = require('node:crypto');
const { HttpError } = require('./http.cjs');

const ENTRA_HOST = 'login.microsoftonline.com';
const AZURE_DEVOPS_SCOPE = '499b84ac-1321-427f-aa17-267ca6975798/.default';
const REFRESH_MARGIN_MS = 5 * 60_000;
const MAX_ENTRIES = 64;
const MAX_RESPONSE = 64 * 1024;
const TIMEOUT_MS = 15_000;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN =
  /^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const FAILED = 'Microsoft Entra sign-in failed.';
const SENTENCES = [
  [
    [50076, 50079, 50072, 50158],
    'This account requires multi-factor authentication; password sign-in cannot be used. Use a personal access token.',
  ],
  [[53003], 'A Conditional Access policy blocked password sign-in; use a personal access token.'],
  [[50126, 50034], 'Microsoft Entra rejected the username or password.'],
  [[7000218], 'Allow public client flows on the app registration, or use a personal access token.'],
  [[700016], 'The application (client) ID was not found in this directory.'],
  [[90002], 'The directory (tenant) was not found.'],
  [[65001], 'An administrator must grant the app registration access to Azure DevOps.'],
];

const cache = new Map();
const inFlight = new Map();

/** The fixed sentence for an Entra answer's error_codes, or the generic one. */
function entraFailure(codes, status) {
  const list = Array.isArray(codes) ? codes.filter(Number.isInteger) : [];
  const match = SENTENCES.find(([known]) => known.some(code => list.includes(code)));
  return new HttpError(match ? match[1] : FAILED, status >= 500 ? 502 : 400);
}

function tokenUrl(tenantId) {
  if (
    typeof tenantId !== 'string' ||
    !(GUID.test(tenantId) || DOMAIN.test(tenantId) || tenantId === 'organizations')
  )
    throw new HttpError(FAILED, 400);
  const url = new URL(`https://${ENTRA_HOST}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`);
  // The exact-host policy: https, this host, the default port, no credentials.
  if (url.protocol !== 'https:' || url.host !== ENTRA_HOST || url.username || url.password)
    throw new HttpError(FAILED, 400);
  return url.href;
}

async function boundedJson(response) {
  if (Number(response.headers?.get?.('content-length') || 0) > MAX_RESPONSE) return null;
  let text;
  try {
    text = await response.text();
  } catch {
    return null;
  }
  if (Buffer.byteLength(text) > MAX_RESPONSE) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function signIn(row, fetchImpl, now) {
  const url = tokenUrl(row.tenantId);
  if (
    !GUID.test(row.clientId || '') ||
    typeof row.username !== 'string' ||
    !row.username ||
    typeof row.password !== 'string' ||
    !row.password
  )
    throw new HttpError(FAILED, 400);
  const body = new URLSearchParams({
    client_id: row.clientId,
    scope: AZURE_DEVOPS_SCOPE,
    username: row.username,
    password: row.password,
    grant_type: 'password',
  }).toString();
  let response;
  try {
    response = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        'User-Agent': 'ThreatLint',
      },
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch {
    throw new HttpError(FAILED, 502);
  }
  const data = await boundedJson(response);
  if (!response.ok) throw entraFailure(data?.error_codes, response.status);
  const token = data?.access_token;
  const lifetime = Number(data?.expires_in);
  if (
    data?.token_type !== 'Bearer' ||
    typeof token !== 'string' ||
    !/^[\x21-\x7e]{1,8192}$/.test(token) ||
    !Number.isInteger(lifetime) ||
    lifetime < 60 ||
    lifetime > 86_400
  )
    throw new HttpError(FAILED, 502);
  return { token, expiresAt: now() + lifetime * 1000 };
}

function cacheKey(row) {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify([row.id ?? '', row.tenantId, row.clientId, row.username, row.password]))
    .digest('hex');
}

/** { token, expiresAt } for an Entra password row; reused from memory until five minutes before it expires. */
async function entraAccessToken(row, { fetchImpl = globalThis.fetch, now = Date.now } = {}) {
  const key = cacheKey(row || {});
  const cached = cache.get(key);
  if (cached && cached.expiresAt - REFRESH_MARGIN_MS > now())
    return { token: cached.token, expiresAt: cached.expiresAt };
  if (inFlight.has(key)) return inFlight.get(key);
  const work = signIn(row || {}, fetchImpl, now)
    .then(result => {
      cache.delete(key);
      cache.set(key, { ...result, rowId: row.id });
      while (cache.size > MAX_ENTRIES) cache.delete(cache.keys().next().value);
      return { ...result };
    })
    .finally(() => inFlight.delete(key));
  inFlight.set(key, work);
  return work;
}

/** Forget the tokens minted for one row (on removal or a new sign-in), or every token when no row is named. */
function clearEntraTokens(rowId) {
  if (rowId === undefined) {
    cache.clear();
    return;
  }
  for (const [key, entry] of cache) if (entry.rowId === rowId) cache.delete(key);
}

module.exports = {
  entraAccessToken,
  clearEntraTokens,
  entraFailure,
  ENTRA_HOST,
  AZURE_DEVOPS_SCOPE,
};
