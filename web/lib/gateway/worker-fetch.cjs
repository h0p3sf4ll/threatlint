'use strict';

const http = require('node:http');
const { HttpError } = require('../http.cjs');

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_JSON_BYTES = 16 * 1024 * 1024;

function workerError(message, status, code, extra = {}) {
  return Object.assign(new HttpError(message, status), { code, ...extra });
}

/**
 * One bounded call to a gateway-only endpoint (/internal/...) of a running profile worker, over its
 * private loopback transport: the worker's token and internal Host, nothing from a browser request.
 * The caller holds the worker's lease. The answer may be binary.
 *
 * Fails with an HttpError whose code says why: worker_not_found (404), worker_failed (any other
 * non-2xx, with upstreamStatus), worker_response_too_large (more than maxBytes), worker_timeout (no
 * complete answer within timeoutMs), worker_unreachable, or worker_aborted (signal).
 *
 * @returns {Promise<{ status: number, contentType: string, body: Buffer }>}
 */
function workerFetch(
  worker,
  pathname,
  { method = 'GET', maxBytes = DEFAULT_JSON_BYTES, timeoutMs = DEFAULT_TIMEOUT_MS, signal } = {},
) {
  if (
    typeof pathname !== 'string' ||
    !pathname.startsWith('/internal/') ||
    /[\s\u0000-\u001f\u007f]/.test(pathname)
  )
    return Promise.reject(new TypeError('Only gateway-internal worker paths can be fetched'));
  if (!['GET', 'DELETE'].includes(method))
    return Promise.reject(new TypeError('Worker fetches are GET or DELETE'));
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1)
    return Promise.reject(new TypeError('A positive response size limit is required'));
  if (!Number.isInteger(worker?.port) || !worker.token)
    return Promise.reject(
      workerError('Your profile could not be reached', 502, 'worker_unreachable'),
    );
  if (signal?.aborted)
    return Promise.reject(workerError('The library sync was stopped', 503, 'worker_aborted'));
  return new Promise((resolve, reject) => {
    let settled = false,
      request = null;
    const timer = setTimeout(() => {
      finish(
        workerError(
          `Your profile did not answer within ${Math.round(timeoutMs / 1000)} s`,
          504,
          'worker_timeout',
        ),
      );
    }, timeoutMs);
    const onAbort = () =>
      finish(workerError('The library sync was stopped', 503, 'worker_aborted'));
    signal?.addEventListener('abort', onAbort, { once: true });
    function finish(error, value) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      if (error) {
        request?.destroy();
        reject(error);
      } else resolve(value);
    }
    const tooLarge = () =>
      workerError(
        `Your profile's answer is larger than the ${maxBytes} byte limit`,
        502,
        'worker_response_too_large',
      );
    request = http.request(
      {
        hostname: '127.0.0.1',
        port: worker.port,
        path: pathname,
        method,
        headers: {
          Host: `127.0.0.1:${worker.workerPort}`,
          'x-threatlint-worker': worker.token,
        },
      },
      response => {
        const declared = Number(response.headers['content-length']);
        if (Number.isFinite(declared) && declared > maxBytes) {
          response.resume();
          finish(tooLarge());
          return;
        }
        let size = 0;
        const chunks = [];
        response.on('data', chunk => {
          size += chunk.length;
          if (size > maxBytes) {
            finish(tooLarge());
            return;
          }
          chunks.push(chunk);
        });
        response.on('error', () =>
          finish(
            workerError('Your profile closed the connection early', 502, 'worker_unreachable'),
          ),
        );
        response.on('end', () => {
          const status = response.statusCode;
          if (status === 404)
            return finish(workerError('Not found in your profile', 404, 'worker_not_found'));
          if (status < 200 || status >= 300)
            return finish(
              workerError(`Your profile answered HTTP ${status}`, 502, 'worker_failed', {
                upstreamStatus: status,
              }),
            );
          finish(null, {
            status,
            contentType: String(response.headers['content-type'] || ''),
            body: Buffer.concat(chunks),
          });
        });
      },
    );
    request.on('error', () =>
      finish(workerError('Your profile could not be reached', 502, 'worker_unreachable')),
    );
    request.end();
  });
}

/** workerFetch for a JSON answer: the parsed value, or worker_invalid_response. */
async function workerJson(worker, pathname, options = {}) {
  const { body } = await workerFetch(worker, pathname, options);
  try {
    return JSON.parse(body.toString('utf8'));
  } catch {
    throw workerError('Your profile returned an invalid response', 502, 'worker_invalid_response');
  }
}

module.exports = { workerFetch, workerJson, DEFAULT_TIMEOUT_MS };
