'use strict';

/**
 * The one outbound path of the Issue-management trackers. A caller hands request() a prepare step that
 * returns { url, headers, allows }, where allows is the adapter's static host policy. The step runs, and
 * the URL is checked against the policy, inside the same try as fetch: a URL or header that cannot be
 * built, or a URL outside the policy, ends as the generic 502 below and fetch is never called. Redirects
 * are refused, every request has a 15 s budget, and an answer is capped at MAX_RESPONSE bytes; upstream
 * bodies never reach an error message.
 */
const { HttpError } = require('../http.cjs');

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
async function request(prepare, options = {}, fetchImpl = fetch) {
  let response;
  try {
    const { url, headers, allows } = prepare();
    if (typeof allows !== 'function' || !allows(new URL(url)))
      throw new Error('Outside the host policy');
    response = await fetchImpl(url, {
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
  } catch {
    throw new HttpError(
      'Issue provider request failed or timed out. Check connection settings and provider availability.',
      502,
    );
  }
  if (!response.ok)
    throw Object.assign(
      new HttpError(
        `Issue provider returned HTTP ${response.status}. Check permissions and workflow settings.`,
        response.status === 401 || response.status === 403 ? 403 : 502,
      ),
      { upstreamStatus: response.status },
    );
  const data = await responseJson(response);
  return options.includeHeaders ? { data, headers: response.headers } : data;
}

/**
 * The ctx an adapter gets: request(suffix, options) for its own connection only, built with its own URL
 * builder and credential and checked against its own host policy.
 */
function contextFor(adapter, connection, fetchImpl) {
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
          allows: adapter.hosts.allows,
        }),
        options,
        fetchImpl,
      ),
  });
}

module.exports = { MAX_RESPONSE, request, contextFor };
