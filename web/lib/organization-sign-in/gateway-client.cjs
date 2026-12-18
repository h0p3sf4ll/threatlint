'use strict';

/**
 * The desktop Workbench's client of the Threatlint web gateway, used only from Node: the page never
 * sees a token. It speaks to one gateway origin through fetch, and to nothing else.
 *
 *   gatewayConfig(env)  which gateway: { url } (an origin), or { error }. THREATLINT_GATEWAY_URL,
 *                       then gatewayUrl in ~/.threatlint/org.json, then the installer's bundled
 *                       org.json (org-config.cjs), else DEFAULT_GATEWAY. https only; http only for a
 *                       loopback host (tests). Never a setup-link setting, so a link from a web page
 *                       can never point the Workbench at another gateway.
 *   createGatewayClient({ url, fetchImpl, timeoutMs })
 *     request(path, { method, token, json, headers, query })  -> the answer's JSON (null when empty)
 *     download(path, { token, headers })                      -> { content, contentType, filename }
 *     close()                                                  aborts every request in flight
 *
 * A request carries Authorization: Bearer only with a token (never a token in a URL), refuses
 * redirects, has a timeout (30 s) and reads at most 64 MiB of answer. A failure is a GatewayError
 * with a kind (what the caller does about it):
 *
 *   unauthorized   401: the session token is not accepted (renew once and retry)
 *   forbidden      403 (the gateway's refusal: not a member, a company mismatch, a desktop route)
 *   not_found      404 (also: the gateway offers no desktop sign-in)
 *   rate_limited   429; retryAfter is the Retry-After seconds when the gateway sent them
 *   refused        any other 4xx
 *   unavailable    network error, timeout, 5xx, redirect, an answer that is not JSON or too large
 *
 * Its message is the gateway's own error text, cut to 300 characters and redacted (never a token);
 * code is the gateway's code when it gave one.
 */
const { orgValue } = require('../org-config.cjs');
const { LOOPBACK_HOSTS } = require('../http.cjs');

const URL_ENV = 'THREATLINT_GATEWAY_URL';
const DEFAULT_GATEWAY = 'https://app.threatlint.dev';
const URL_NAME = `the Threatlint gateway URL (${URL_ENV} or gatewayUrl in org.json)`;
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_ANSWER_BYTES = 64 * 1024 * 1024;
const DETAIL_CHARS = 300;
const PATH = /^\/[A-Za-z0-9_.~%/-]*$/;
const SECRET_SHAPES = [
  /eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g,
  /("(?:access_token|refresh_token|id_token|token)"\s*:\s*")[^"]*"/g,
];

class GatewayError extends Error {
  /** kind: one of the kinds above; code: the gateway's code ('' when it gave none); status: HTTP. */
  constructor(kind, code, message, { status = 0, retryAfter = 0 } = {}) {
    super(message);
    this.name = 'GatewayError';
    this.kind = kind;
    this.code = code;
    this.status = status;
    if (retryAfter) this.retryAfter = retryAfter;
  }
}

/** text without the request's secrets or anything shaped like a token, at most 300 characters. */
function redacted(text, secrets) {
  let out = String(text || '');
  for (const secret of secrets)
    if (typeof secret === 'string' && secret.length >= 6)
      out = out.split(secret).join('[REDACTED]');
  for (const shape of SECRET_SHAPES)
    out = out.replace(shape, (match, prefix) =>
      typeof prefix === 'string' ? `${prefix}[REDACTED]"` : '[REDACTED]',
    );
  // The Workbench's shared redaction of model and GitHub tokens (loaded with the first failure).
  const { redactSecrets } = require('../pipeline.cjs');
  return redactSecrets(out.slice(0, DETAIL_CHARS * 2)).slice(0, DETAIL_CHARS);
}

/** { url } of a valid gateway URL (its origin), or { error }. */
function gatewayOrigin(value) {
  const refused = problem => ({ error: `Check ${URL_NAME}: ${problem}.` });
  if (/[\s?#]/.test(value) || value.length > 2000)
    return refused('it must be the gateway address alone, such as https://app.example.test');
  let url;
  try {
    url = new URL(value);
  } catch {
    return refused('it is not a URL');
  }
  const loopback = LOOPBACK_HOSTS.has(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))
    return refused('it must start with https://');
  if (url.username || url.password) return refused('it must not carry a user name or password');
  if (url.pathname !== '/' || url.search || url.hash)
    return refused('it must be the gateway address alone, with no path');
  return { url: url.origin };
}

/** The gateway this Workbench signs in to: { url }, or { error } when the setting is not valid. */
function gatewayConfig(env = process.env) {
  const value = String(env[URL_ENV] || '').trim() || orgValue('gatewayUrl');
  return gatewayOrigin(value || DEFAULT_GATEWAY);
}

/** The answer's bytes, at most limit (a GatewayError past it). */
async function readBody(response, limit) {
  const declared = Number(response.headers?.get?.('content-length'));
  const tooLarge = () =>
    new GatewayError('unavailable', 'answer_too_large', 'The gateway answer was too large', {
      status: response.status,
    });
  if (Number.isFinite(declared) && declared > limit) throw tooLarge();
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > limit) throw tooLarge();
  return bytes;
}

function parseJson(bytes) {
  if (!bytes.length) return { ok: true, value: null };
  try {
    return { ok: true, value: JSON.parse(bytes.toString('utf8')) };
  } catch {
    return { ok: false, value: null };
  }
}

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : {};

function kindOf(status) {
  if (status === 401) return 'unauthorized';
  if (status === 403) return 'forbidden';
  if (status === 404) return 'not_found';
  if (status === 429) return 'rate_limited';
  if (status >= 400 && status < 500) return 'refused';
  return 'unavailable';
}

/** The GatewayError of an answer that is not a success. */
function failureOf(response, bytes, secrets) {
  const status = response.status;
  const body = objectOf(parseJson(bytes).value);
  const code =
    typeof body.code === 'string' && /^[a-z0-9_]{1,64}$/.test(body.code) ? body.code : '';
  const said = typeof body.error === 'string' ? redacted(body.error, secrets).trim() : '';
  const seconds = Number(response.headers?.get?.('retry-after'));
  return new GatewayError(kindOf(status), code, said || `The gateway answered ${status}`, {
    status,
    retryAfter: Number.isSafeInteger(seconds) && seconds > 0 ? seconds : 0,
  });
}

/** The file name of an attachment answer, else fallback. */
function filenameOf(disposition, fallback) {
  const match = /filename="([^"\\/]{1,200})"/.exec(String(disposition || ''));
  return match ? match[1] : fallback;
}

function queryString(query) {
  if (!query) return '';
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query))
    if (typeof value === 'string') params.append(name, value);
  const text = params.toString();
  return text ? `?${text}` : '';
}

function createGatewayClient({
  url,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  let origin;
  try {
    origin = new URL(url).origin;
  } catch {
    throw new TypeError('The gateway client needs the gateway URL');
  }
  if (typeof fetchImpl !== 'function') throw new TypeError('The gateway client needs fetch');
  // close() aborts every request still in flight, so none outlives the Workbench's shutdown.
  const shutdown = new AbortController();

  /** One request; resolves with { response, bytes } for a 2xx answer, else throws a GatewayError. */
  async function send(target, { method = 'GET', token, json, headers = {}, query } = {}) {
    if (typeof target !== 'string' || !PATH.test(target) || target.includes('..'))
      throw new TypeError('A gateway path is required');
    const sent = { Accept: 'application/json', ...headers };
    if (token) sent.Authorization = `Bearer ${token}`;
    if (json !== undefined) sent['Content-Type'] = 'application/json';
    const known = [token];
    if (shutdown.signal.aborted)
      throw new GatewayError('unavailable', 'closed', 'The gateway client is closing');
    const controller = new AbortController();
    const stop = () => controller.abort();
    shutdown.signal.addEventListener('abort', stop, { once: true });
    // Not unref'd: the request is awaited, and finally clears it, so it never outlives the request.
    const timer = setTimeout(stop, timeoutMs);
    try {
      let response;
      try {
        response = await fetchImpl(`${origin}${target}${queryString(query)}`, {
          method,
          headers: sent,
          body: json === undefined ? undefined : JSON.stringify(json),
          redirect: 'error',
          signal: controller.signal,
        });
      } catch {
        if (shutdown.signal.aborted)
          throw new GatewayError('unavailable', 'closed', 'The gateway client is closing');
        const timedOut = controller.signal.aborted;
        throw new GatewayError(
          'unavailable',
          timedOut ? 'timeout' : 'network',
          timedOut ? 'The gateway did not answer in time' : 'The gateway could not be reached',
        );
      }
      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel?.().catch(() => {});
        throw new GatewayError('unavailable', 'redirect', 'The gateway answered with a redirect', {
          status: response.status,
        });
      }
      let bytes;
      try {
        bytes = await readBody(response, MAX_ANSWER_BYTES);
      } catch (error) {
        if (error instanceof GatewayError) throw error;
        throw new GatewayError(
          'unavailable',
          controller.signal.aborted ? 'timeout' : 'network',
          'The gateway answer was cut off',
          { status: response.status },
        );
      }
      if (response.status < 200 || response.status >= 300) throw failureOf(response, bytes, known);
      return { response, bytes };
    } finally {
      clearTimeout(timer);
      shutdown.signal.removeEventListener('abort', stop);
    }
  }

  async function request(target, options = {}) {
    const { bytes } = await send(target, options);
    const parsed = parseJson(bytes);
    if (!parsed.ok)
      throw new GatewayError('unavailable', 'not_json', 'The gateway answer was not JSON');
    return parsed.value;
  }

  async function download(target, options = {}) {
    const { response, bytes } = await send(target, { ...options, method: 'GET' });
    return {
      content: bytes,
      contentType: response.headers.get('content-type') || 'application/octet-stream',
      filename: filenameOf(
        response.headers.get('content-disposition'),
        target.split('/').pop() || 'report',
      ),
    };
  }

  return { origin, request, download, close: () => shutdown.abort() };
}

module.exports = {
  createGatewayClient,
  gatewayConfig,
  gatewayOrigin,
  GatewayError,
  DEFAULT_GATEWAY,
  URL_ENV,
};
