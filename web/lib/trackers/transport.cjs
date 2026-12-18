'use strict';

/**
 * The one outbound path of the Issue-management trackers. A caller hands request() a prepare step that
 * returns { url, headers, allows }, where allows is the adapter's host policy for this connection. The step runs, and
 * the URL is checked against the policy, inside the same try as fetch: a URL or header that cannot be
 * built, or a URL outside the policy, ends as the generic 502 below and fetch is never called. Redirects
 * are refused, every request has a 15 s budget, and an answer is capped at MAX_RESPONSE bytes; upstream
 * bodies never reach an error message.
 *
 * A self-hosted tracker (hosts.selfHosted, DefectDojo) names its own host, and in a hosted Workbench these
 * requests run in the multi-tenant gateway, so its host gets the source-manager address rule of ../scm.cjs
 * as well: every address the name resolves to is checked before any request, loopback, link-local and
 * unspecified addresses are always refused, and private addresses are refused unless the caller allows
 * them (allowPrivate: the local Workbench does, the gateway only when its operator sets
 * THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1), so one tenant cannot reach the host's network. A refusal for a
 * private address alone gets PRIVATE_HOST_MESSAGE; any other refusal stays the generic 502. The request
 * then goes to the checked addresses only (pinned), so a name cannot rebind between the check and the
 * connect.
 * An injected fetchImpl is a test seam that does no DNS of its own: a literal address and the answers of an
 * injected lookup are still checked before it is called.
 */
const { lookup: nativeLookup } = require('node:dns');
const https = require('node:https');
const { isIP } = require('node:net');
const { Readable } = require('node:stream');
const { HttpError } = require('../http.cjs');
const { publicAddress, reservedAddress } = require('../scm.cjs');

const MAX_RESPONSE = 4 * 1024 * 1024;
const PRIVATE_HOST_MESSAGE =
  'This tracker resolves to a private network address, which this deployment does not allow. Use a publicly reachable URL or the desktop app.';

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
/** Every address the host resolves to, each one checked; throws when any is refused. */
async function checkedAddresses(lookup, hostname, allowPrivate) {
  const host = hostname.replace(/^\[|\]$/g, '');
  const results = isIP(host)
    ? [{ address: host, family: isIP(host) }]
    : await new Promise((resolve, reject) =>
        lookup(host, { all: true, verbatim: true }, (error, value) =>
          error ? reject(error) : resolve(value),
        ),
      );
  if (
    !Array.isArray(results) ||
    !results.length ||
    results.length > 32 ||
    results.some(result => !result || result.family !== isIP(result.address))
  )
    throw new Error('Outside the address rule');
  const refused = results.filter(
    ({ address }) => !publicAddress(address) && (!allowPrivate || reservedAddress(address)),
  );
  if (refused.length)
    throw refused.some(({ address }) => reservedAddress(address))
      ? new Error('Outside the address rule')
      : new HttpError(PRIVATE_HOST_MESSAGE);
  return results.map(({ address, family }) => ({ address, family }));
}
/**
 * fetch for a checked host: HTTPS to the pinned addresses only, no redirects, proxy or agent reuse. A
 * FormData body (a DefectDojo file upload) is encoded first, with its multipart boundary header; the answer
 * can be read once, through body or text().
 */
function pinnedFetch(addresses) {
  return async (urlString, init) => {
    let { body, headers } = init;
    if (body instanceof FormData) {
      const encoded = new Response(body);
      headers = { ...headers, 'Content-Type': encoded.headers.get('content-type') };
      body = Buffer.from(await encoded.arrayBuffer());
    }
    // A sized body, not a chunked one, as fetch would send it.
    if (body != null) headers = { ...headers, 'Content-Length': Buffer.byteLength(body) };
    return new Promise((resolve, reject) => {
      const url = new URL(urlString);
      const upstream = https.request(
        url,
        {
          method: init.method,
          headers,
          signal: init.signal,
          agent: false,
          maxHeaderSize: 16 * 1024,
          lookup(host, options, callback) {
            if (host !== url.hostname.replace(/^\[|\]$/g, ''))
              return callback(new Error('Outside the address rule'));
            if (options?.all) callback(null, addresses);
            else callback(null, addresses[0].address, addresses[0].family);
          },
        },
        answer => {
          const stream = Readable.toWeb(answer);
          resolve({
            ok: answer.statusCode >= 200 && answer.statusCode < 300,
            status: answer.statusCode,
            headers: { get: name => answer.headers[name.toLowerCase()] ?? null },
            body: stream,
            text: () => new Response(stream).text(),
          });
        },
      );
      upstream.once('error', reject);
      upstream.end(body);
    });
  };
}
/**
 * One request to a self-hosted host: every address its name resolves to passes the address rule above, and
 * the request goes to those addresses only (pinnedFetch). The tracker transport below and the Settings →
 * DefectDojo connection (../scanners.cjs) both send through it. An injected fetchImpl is the test seam
 * described at the top: a literal address, and the answers of an injected lookup, are still checked first.
 */
async function selfHostedFetch(url, init, { fetchImpl, lookup, allowPrivate = false } = {}) {
  const { hostname } = new URL(url);
  let send = fetchImpl || fetch;
  // A literal address needs no lookup, so it is checked even behind an injected fetchImpl.
  if (lookup || !fetchImpl || isIP(hostname.replace(/^\[|\]$/g, ''))) {
    const addresses = await checkedAddresses(lookup || nativeLookup, hostname, allowPrivate);
    if (!fetchImpl) send = pinnedFetch(addresses);
  }
  return send(url, init);
}
/**
 * Whether a self-hosted host may be on a private network here: always when the operator sets
 * THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1; otherwise the caller's decision, and by default only in the local
 * Workbench (not in a profile worker of the multi-tenant gateway).
 */
function privateHostsAllowed(override) {
  return (
    process.env.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS === '1' ||
    (override ?? !process.env.THREATLINT_PROFILE_WORKER)
  );
}
async function request(
  prepare,
  options = {},
  fetchImpl,
  { selfHosted = false, lookup, allowPrivate = false } = {},
) {
  let response;
  try {
    const { url, headers, allows } = prepare();
    if (typeof allows !== 'function' || !allows(new URL(url)))
      throw new Error('Outside the host policy');
    const send = selfHosted
      ? (target, init) => selfHostedFetch(target, init, { fetchImpl, lookup, allowPrivate })
      : fetchImpl || fetch;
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
      signal: options.signal
        ? AbortSignal.any([AbortSignal.timeout(15_000), options.signal])
        : AbortSignal.timeout(15_000),
    });
  } catch (error) {
    if (error instanceof HttpError && error.message === PRIVATE_HOST_MESSAGE) throw error;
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

/**
 * The ctx an adapter gets: request(suffix, options) for its own connection only, built with its own URL
 * builder and credential and checked against its own host policy, which is given that connection (only a
 * self-hosted adapter's policy reads it). A self-hosted adapter's host also passes the address rule above;
 * private addresses pass only with allowPrivate (by default only where the operator opted in).
 */
function contextFor(adapter, connection, fetchImpl, { lookup, allowPrivate } = {}) {
  return Object.freeze({
    request: (suffix, options = {}) =>
      request(
        () => ({
          url: adapter.url(connection, suffix),
          headers: {
            Accept: 'application/json',
            'User-Agent': 'ThreatLint',
            Authorization: adapter.authorization(connection),
            ...adapter.extraHeaders,
          },
          allows: url => adapter.hosts.allows(url, connection),
        }),
        options,
        fetchImpl,
        {
          selfHosted: adapter.hosts.selfHosted === true,
          lookup,
          allowPrivate: allowPrivate ?? process.env.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS === '1',
        },
      ),
  });
}

module.exports = {
  MAX_RESPONSE,
  PRIVATE_HOST_MESSAGE,
  request,
  contextFor,
  selfHostedFetch,
  privateHostsAllowed,
};
