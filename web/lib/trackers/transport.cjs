'use strict';

/**
 * The one outbound path of the Issue-management trackers. A caller hands request() a prepare step that
 * returns { url, headers, allows }, where allows is the adapter's host policy for this connection. The step
 * runs, and the URL is checked against the policy, inside the same try as fetch: a URL or header that cannot
 * be built, or a URL outside the policy, ends as the generic 502 below and fetch is never called. Redirects
 * are refused, every request has a 15 s budget, and an answer is capped at MAX_RESPONSE bytes; upstream
 * bodies never reach an error message.
 *
 * A server a user typed (network.custom: GitHub Enterprise Server, GitLab Self-Managed, Bitbucket Data
 * Center, DefectDojo) is looked up before anything is sent, also when a test injects fetch, and refused on
 * a loopback, link-local or unspecified address, and on a private one unless network.allowPrivate
 * (privateHostsAllowed of ../pinned-https.cjs: desktop and local installs yes, the hosted gateway and
 * workers only when the operator allows it). Production then sends it through pinnedFetch, pinned to the
 * addresses it checked, with no redirect and no proxy.
 */
const { lookup: nativeLookup } = require('node:dns');
const { HttpError } = require('../http.cjs');
const { pinnedFetch, resolveHost, privateHostsAllowed } = require('../pinned-https.cjs');
const { activationAuth } = require('../connection-activation.cjs');

const PRIVATE_HOST =
  'This server is on a private network. Private servers can be connected from the desktop app, or when your administrator allows them.';

const MAX_RESPONSE = 4 * 1024 * 1024;

async function responseJson(response) {
  if (Number(response.headers?.get?.('content-length') || 0) > MAX_RESPONSE)
    throw new HttpError('Provider response is too large', 502);
  let body = '';
  if (response.body?.getReader) {
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > MAX_RESPONSE) throw new HttpError('Provider response is too large', 502);
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    body = Buffer.concat(chunks).toString('utf8');
  } else if (typeof response.text === 'function') body = await response.text();
  else return response.json();
  if (Buffer.byteLength(body) > MAX_RESPONSE)
    throw new HttpError('Provider response is too large', 502);
  if (!body.trim()) return {};
  try {
    return JSON.parse(body);
  } catch {
    throw new HttpError('Provider returned an invalid JSON response', 502);
  }
}
async function request(prepare, options = {}, fetchImpl, network = {}) {
  let response;
  try {
    const { url, headers, allows } = prepare();
    const target = new URL(url);
    if (typeof allows !== 'function' || !allows(target)) throw new Error('Outside the host policy');
    const signal = options.signal
      ? AbortSignal.any([AbortSignal.timeout(15_000), options.signal])
      : AbortSignal.timeout(15_000);
    let send = fetchImpl || fetch;
    if (network.custom) {
      const lookup = network.lookup || nativeLookup;
      const allowPrivate = network.allowPrivate ?? privateHostsAllowed();
      // An IPv6 literal is checked as the address itself, without its URL brackets.
      const host = target.hostname.replace(/^\[|\]$/g, '');
      await resolveHost(lookup, host, signal, { allowPrivate, customHost: true });
      if (!fetchImpl)
        send = (address, init) =>
          pinnedFetch(address, init, { lookup, allowPrivate, customHost: true });
    }
    response = await send(url, {
      method: options.method || 'GET',
      headers: {
        ...headers,
        ...(options.body !== undefined
          ? { 'Content-Type': options.contentType || 'application/json' }
          : {}),
      },
      ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
      redirect: 'error',
      signal,
    });
  } catch (error) {
    if (error?.code === 'SCM_PRIVATE_HOST') throw new HttpError(PRIVATE_HOST, 400);
    throw new HttpError(
      'Issue provider request failed or timed out. Check connection settings and provider availability.',
      502,
    );
  }
  if (!response.ok) {
    // An unread answer would hold its socket until the budget ends.
    Promise.resolve(response.body?.cancel?.()).catch(() => {});
    throw Object.assign(
      new HttpError(
        `Issue provider returned HTTP ${response.status}. Check permissions and workflow settings.`,
        response.status === 401 || response.status === 403 ? 403 : 502,
      ),
      { upstreamStatus: response.status },
    );
  }
  const data = await responseJson(response);
  return options.includeHeaders ? { data, headers: response.headers } : data;
}

/** Whether the adapter's policy names this row's host as one a user typed; an unreadable row counts as one. */
function customHost(adapter, connection) {
  try {
    return !!adapter.hosts.custom?.(connection);
  } catch {
    return true;
  }
}
/**
 * The ctx an adapter gets: request(suffix, options) for its own connection only, built with its own URL
 * builder and credential and checked against its own host policy. network = { fetchImpl?, lookup?,
 * allowPrivate?, auth? } (a bare fetch function is accepted as { fetchImpl }); auth, a test seam, replaces
 * the Entra and GitHub App minting of ../connection-activation.cjs. The credential is resolved once per
 * ctx, before the first request and outside its try, so a fixed Microsoft Entra or GitHub App sign-in error
 * reaches the caller as it is.
 */
function contextFor(adapter, connection, network = {}) {
  const options = typeof network === 'function' ? { fetchImpl: network } : network || {};
  const auth = options.auth || activationAuth(options);
  let credential = null;
  const custom = customHost(adapter, connection);
  return Object.freeze({
    async request(suffix, requestOptions = {}) {
      credential ||= Promise.resolve().then(() => adapter.authorization(connection, auth));
      const authorization = await credential;
      return request(
        () => ({
          url: adapter.url(connection, suffix),
          headers: {
            Accept: 'application/json',
            'User-Agent': 'ThreatLint',
            Authorization: authorization,
            ...adapter.extraHeaders,
          },
          allows: url => adapter.hosts.allows(url, connection),
        }),
        requestOptions,
        options.fetchImpl,
        { custom, lookup: options.lookup, allowPrivate: options.allowPrivate },
      );
    },
  });
}

module.exports = { MAX_RESPONSE, PRIVATE_HOST, request, contextFor };
