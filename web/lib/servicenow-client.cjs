'use strict';

/**
 * The ServiceNow HTTP client: one JSON request with a timeout, no redirects and an optional size
 * cap, and the client-credentials token request. servicenow.cjs loads this file on first use.
 */

const { HttpError } = require('./http.cjs');

const HTTP_TIMEOUT_MS = 30_000;

async function requestJson(
  fetchImpl,
  url,
  options,
  signal,
  withHeaders = false,
  maxBytes = Infinity,
  timeoutMs = HTTP_TIMEOUT_MS,
) {
  let response;
  try {
    // redirect: 'error' keeps the bearer token and client secret on the validated instance.
    response = await fetchImpl(url, {
      ...options,
      headers: { Accept: 'application/json', ...options.headers },
      redirect: 'error',
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
        : AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    if (error.name === 'TimeoutError' || error.name === 'AbortError')
      throw new HttpError('ServiceNow request timed out. Narrow the AVIT filters or retry.', 504);
    throw new HttpError(`ServiceNow request failed: ${error.cause?.message || error.message}`, 502);
  }
  if (!response.ok) {
    const hint =
      {
        401: ' Check the client ID and secret.',
        403: ' The OAuth client lacks access to this operation.',
      }[response.status] || '';
    throw Object.assign(new HttpError(`ServiceNow returned HTTP ${response.status}.${hint}`, 502), {
      upstreamStatus: response.status,
    });
  }
  try {
    let data;
    if (Number.isFinite(maxBytes)) {
      if (Number(response.headers?.get?.('content-length') || 0) > maxBytes)
        throw new HttpError('ServiceNow AVIT metrics page is too large', 502);
      if (response.body && Symbol.asyncIterator in response.body) {
        const chunks = [];
        let size = 0;
        for await (const chunk of response.body) {
          size += chunk.length;
          if (size > maxBytes)
            throw new HttpError('ServiceNow AVIT metrics page is too large', 502);
          chunks.push(Buffer.from(chunk));
        }
        data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } else if (typeof response.text === 'function') {
        const body = await response.text();
        if (Buffer.byteLength(body) > maxBytes)
          throw new HttpError('ServiceNow AVIT metrics page is too large', 502);
        data = JSON.parse(body);
      } else data = await response.json(); // test transports may only expose json().
    } else data = await response.json();
    return withHeaders ? { data, headers: response.headers } : data;
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError('ServiceNow returned a non-JSON response', 502);
  }
}

async function accessToken({ instance, clientId, clientSecret }, fetchImpl, signal) {
  const token = (
    await requestJson(
      fetchImpl,
      `${instance}/oauth_token.do`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: clientId,
          client_secret: clientSecret,
        }).toString(),
      },
      signal,
    )
  ).access_token;
  if (typeof token !== 'string' || !token)
    throw new HttpError(
      'ServiceNow did not issue an access token (client-credentials grant may be disabled)',
      502,
    );
  return token;
}

module.exports = { requestJson, accessToken };
