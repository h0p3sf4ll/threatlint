'use strict';

/**
 * A small Supabase client for the shared report library, used only from Node: the page never sees a
 * token or the key. It speaks to one project (config.cjs) through fetch, and to nothing else:
 *
 * - auth(path)     /auth/v1<path> (GoTrue), with X-Supabase-Api-Version 2024-01-01 so errors carry a
 *                  string code (else the x-sb-error-code header);
 * - rpc(name)      POST /rest/v1/rpc/<name> (PostgREST);
 * - rest(path)     /rest/v1<path> (PostgREST);
 * - upload, download, moveObject, removeObjects (0001 projects)
 *                  objects of the threatlint-reports bucket (Storage).
 *
 * Every request carries the apikey header, adds Authorization: Bearer only with a token, refuses
 * redirects, has a timeout (30 s; an upload or a remote procedure 30 s plus 1 s per 128 KiB it sends,
 * at most 10 min; a download 2 min) and reads at most 64 MiB of answer.
 *
 * A failure is a SupabaseError with a kind (what the caller does about it) and a code (the service's
 * own, when it gave one):
 *
 *   unauthorized   the token is not accepted: refresh once and retry
 *   forbidden      42501 or 403, Storage AccessDenied: the caller may not do this
 *   refused        this request's data was refused (P0001, 22xxx, 23xxx; Storage EntityTooLarge,
 *                  InvalidMimeType, InvalidKey): retrying the same data cannot help
 *   not_found      no such object, row or function
 *   rate_limited   429 and the services' rate-limit codes
 *   auth           any other GoTrue answer, with its code kept (otp_expired, otp_disabled, …)
 *   unavailable    network error, timeout, 5xx, redirect, an answer that is not JSON or too large;
 *                  also 57014 (the statement timeout cancelled the call, which load can cause) and
 *                  55P03 (a lock wait outlasted lock_timeout: another publish of the same member,
 *                  or of the same report id, held it), so the same request is tried again later,
 *                  never refused for good (the repository decides whether it is one report's);
 *                  and Storage's Duplicate (409: the name exists, and an upload never replaces it)
 *
 * Storage answers most errors with HTTP 400 and the real status in its body, so a Storage answer is
 * classified by its body (statusCode, code or error), never by the HTTP status alone. A refusal raised
 * by the library's own SQL as '<code>: <text>' (P0001, and not_member with 42501) keeps that code and
 * that text as the message. Messages never echo a token or the key: what the service said is kept,
 * cut to 300 characters and redacted, as error.detail.
 */

const BUCKET = 'threatlint-reports';
const API_VERSION = '2024-01-01';
const MAX_ANSWER_BYTES = 64 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30_000;
const DOWNLOAD_TIMEOUT_MS = 2 * 60_000;
const UPLOAD_MAX_TIMEOUT_MS = 10 * 60_000;
/** An upload or a remote procedure is given its base timeout plus one second per 128 KiB it sends. */
const UPLOAD_BYTES_PER_SECOND = 128 * 1024;
const REMOVE_CHUNK = 1000;
const DETAIL_CHARS = 300;

const PATH = /^(?:\/[A-Za-z0-9_.-]+)*\/?$/;
const RPC_NAME = /^[a-z_][a-z0-9_]{0,62}$/;
const OBJECT_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$/;
const SQL_STATE = /^[0-9A-Z]{5}$/;
/** An archive name: archive/<plan id>/ and the object name it was moved from (migration 0002). */
const ARCHIVE_PREFIX = /^archive\/[0-9]{1,18}\//;
/** '<code>: <text>' as the library's SQL raises a refusal; the code may carry ':<detail>'. */
const RAISED = /^([a-z][a-z0-9_]{0,63}(?::[A-Za-z0-9_]{1,64})?): ?([\s\S]*)$/;
const GOTRUE_UNAUTHORIZED = new Set(['bad_jwt', 'no_authorization']);
const RATE_LIMIT_CODES = new Set(['over_email_send_rate_limit', 'over_request_rate_limit']);
const POSTGREST_UNAUTHORIZED = new Set(['PGRST301', 'PGRST302', 'PGRST303']);
const STORAGE_REFUSED = new Set(['EntityTooLarge', 'InvalidMimeType', 'InvalidKey']);
/** SQLSTATEs of a call the database cancelled for time (statement or lock timeout): try again. */
const POSTGRES_RETRYABLE = new Set(['57014', '55P03']);
const SECRET_SHAPES = [
  /eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g,
  /sb_(?:secret|publishable)_[A-Za-z0-9_-]+/g,
  /("(?:access_token|refresh_token|provider_token|provider_refresh_token|token|token_hash)"\s*:\s*")[^"]*"/g,
];

class SupabaseError extends Error {
  /**
   * kind: one of the kinds above; code: the service's code ('' when it gave none); status: the HTTP
   * status (0 without an answer); detail: what the service said, cut and redacted.
   */
  constructor(kind, code, message, { status = 0, detail = '' } = {}) {
    super(message);
    this.name = 'SupabaseError';
    this.kind = kind;
    this.code = code;
    this.status = status;
    if (detail) this.detail = detail;
  }
}

/** text without the key, the request's secrets or anything shaped like a token, at most 300 characters. */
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

function objectName(name) {
  const segments = typeof name === 'string' ? name.split('/') : [];
  if (!segments.length || !segments.every(segment => OBJECT_SEGMENT.test(segment)))
    throw new TypeError('A shared library object name is required');
  if (segments.some(segment => segment === '..' || segment === '.'))
    throw new TypeError('A shared library object name is required');
  return segments.map(encodeURIComponent).join('/');
}

/** An object name a move takes into the archive: archive/<plan id>/<a live object name>. */
function archiveName(name) {
  const prefix = typeof name === 'string' ? ARCHIVE_PREFIX.exec(name) : null;
  if (!prefix || ARCHIVE_PREFIX.test(name.slice(prefix[0].length)))
    throw new TypeError('A shared library archive name is required');
  objectName(name.slice(prefix[0].length));
  return name;
}

/**
 * Whether error says the project lacks a function (PostgREST PGRST202): the library has applied
 * migration 0001 only, so the caller falls back to what 0001 offers.
 */
function missingFunction(error) {
  return error instanceof SupabaseError && error.kind === 'not_found' && error.code === 'PGRST202';
}

function queryString(query) {
  if (!query) return '';
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query))
    if (value !== undefined && value !== null) params.append(name, String(value));
  const text = params.toString();
  return text ? `?${text}` : '';
}

/** The answer's bytes, at most limit (a SupabaseError past it). */
async function readBody(response, limit) {
  const declared = Number(response.headers?.get?.('content-length'));
  const tooLarge = () =>
    new SupabaseError(
      'unavailable',
      'answer_too_large',
      'The shared library answer was too large',
      {
        status: response.status,
      },
    );
  if (Number.isFinite(declared) && declared > limit) throw tooLarge();
  if (!response.body) return Buffer.alloc(0);
  if (typeof response.body.getReader !== 'function') {
    const whole = Buffer.from(await response.arrayBuffer());
    if (whole.length > limit) throw tooLarge();
    return whole;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel().catch(() => {});
      throw tooLarge();
    }
    chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
  }
  return Buffer.concat(chunks, size);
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
const stringOf = value => (typeof value === 'string' ? value : '');

/** { kind, code, message } of a GoTrue error answer. */
function authFailure(status, body, header) {
  const code =
    stringOf(body.code) || stringOf(body.error_code) || header || stringOf(body.error) || '';
  if (status === 429 || RATE_LIMIT_CODES.has(code))
    return { kind: 'rate_limited', code: code || 'rate_limited' };
  if (status >= 500) return { kind: 'unavailable', code: code || `http_${status}` };
  if (GOTRUE_UNAUTHORIZED.has(code) || (status === 401 && !code))
    return { kind: 'unauthorized', code: code || 'unauthorized' };
  return { kind: 'auth', code: code || `http_${status}` };
}

/** { kind, code, text } of a PostgREST error answer; text is a raised refusal's own message. */
function restFailure(status, body) {
  const sqlCode = stringOf(body.code);
  const message = stringOf(body.message);
  const raised = RAISED.exec(message);
  if (POSTGREST_UNAUTHORIZED.has(sqlCode)) return { kind: 'unauthorized', code: sqlCode };
  if (sqlCode === '42501')
    return raised
      ? { kind: 'forbidden', code: raised[1], text: raised[2] }
      : { kind: 'forbidden', code: sqlCode };
  if (sqlCode === 'P0001')
    return raised
      ? { kind: 'refused', code: raised[1], text: raised[2] }
      : { kind: 'refused', code: sqlCode };
  if (POSTGRES_RETRYABLE.has(sqlCode)) return { kind: 'unavailable', code: sqlCode };
  if (/^2[23][0-9A-Z]{3}$/.test(sqlCode)) return { kind: 'refused', code: sqlCode };
  if (status === 401) return { kind: 'unauthorized', code: sqlCode || 'http_401' };
  if (status === 403) return { kind: 'forbidden', code: sqlCode || 'http_403' };
  if (status === 404) return { kind: 'not_found', code: sqlCode || 'http_404' };
  if (status === 429) return { kind: 'rate_limited', code: sqlCode || 'http_429' };
  if ((status === 400 || status === 409) && SQL_STATE.test(sqlCode) && !sqlCode.startsWith('PGRST'))
    return { kind: 'refused', code: sqlCode };
  return { kind: 'unavailable', code: sqlCode || `http_${status}` };
}

/** { kind, code } of a Storage error answer, from its body first: Storage sends most errors as 400. */
function storageFailure(status, body) {
  const name = stringOf(body.code) || stringOf(body.error);
  const inner = Number(body.statusCode) || 0;
  if (name === 'InvalidJWT') return { kind: 'unauthorized', code: name };
  if (name === 'AccessDenied') return { kind: 'forbidden', code: name };
  if (STORAGE_REFUSED.has(name)) return { kind: 'refused', code: name };
  if (name === 'NoSuchKey') return { kind: 'not_found', code: name };
  if (name === 'SlowDown') return { kind: 'rate_limited', code: name };
  const effective = inner || status;
  if (effective === 401) return { kind: 'unauthorized', code: name || 'http_401' };
  if (effective === 403) return { kind: 'forbidden', code: name || 'http_403' };
  if (effective === 404) return { kind: 'not_found', code: name || 'http_404' };
  if (effective === 413) return { kind: 'refused', code: 'EntityTooLarge' };
  if (effective === 415) return { kind: 'refused', code: 'InvalidMimeType' };
  if (effective === 429 || status === 429)
    return { kind: 'rate_limited', code: name || 'http_429' };
  return { kind: 'unavailable', code: name || `http_${effective}` };
}

const SERVICE_NAMES = { auth: 'sign-in service', rest: 'database', storage: 'file storage' };

/** The SupabaseError of an answer that is not a success. */
function failureOf(service, response, bytes, secrets) {
  const status = response.status;
  const parsed = parseJson(bytes);
  const body = objectOf(parsed.value);
  const header = response.headers?.get?.('x-sb-error-code') || '';
  const failure =
    service === 'auth'
      ? authFailure(status, body, header)
      : service === 'rest'
        ? restFailure(status, body)
        : storageFailure(status, body);
  const detail = redacted(bytes.toString('utf8'), secrets);
  const said = failure.text ? redacted(failure.text, secrets).trim() : '';
  const message =
    said ||
    `The shared library ${SERVICE_NAMES[service]} answered ${status}${failure.code ? ` (${failure.code})` : ''}`;
  return new SupabaseError(failure.kind, failure.code, message, { status, detail });
}

/**
 * The client of one Supabase project: url is its origin and key its publishable key (config.cjs).
 * fetchImpl is the only way out to the network; timeoutMs is the default per-request timeout.
 */
function createSupabaseClient({
  url,
  key,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  let origin;
  try {
    origin = new URL(url).origin;
  } catch {
    throw new TypeError('The shared library client needs the project URL');
  }
  if (typeof key !== 'string' || !key) throw new TypeError('The shared library client needs a key');
  if (typeof fetchImpl !== 'function') throw new TypeError('The shared library client needs fetch');
  // close() aborts every request still in flight, so none outlives the Workbench's shutdown.
  const shutdown = new AbortController();

  /**
   * One request. service is auth, rest or storage; target the path under the origin. Resolves with
   * { status, bytes, headers } for a 2xx answer, else throws a SupabaseError.
   */
  async function request(
    service,
    target,
    { method = 'GET', headers = {}, body, token, secrets = [], timeout = timeoutMs } = {},
  ) {
    const sent = { apikey: key, ...headers };
    if (token) sent.Authorization = `Bearer ${token}`;
    if (service === 'auth') sent['X-Supabase-Api-Version'] = API_VERSION;
    const known = [key, token, ...secrets];
    if (shutdown.signal.aborted)
      throw new SupabaseError('unavailable', 'closed', 'The shared library is closing');
    const controller = new AbortController();
    const stop = () => controller.abort();
    shutdown.signal.addEventListener('abort', stop, { once: true });
    // Not unref'd: the request is awaited, and finally clears it, so it never outlives the request.
    const timer = setTimeout(stop, timeout);
    try {
      let response;
      try {
        response = await fetchImpl(`${origin}${target}`, {
          method,
          headers: sent,
          body,
          redirect: 'error',
          signal: controller.signal,
        });
      } catch (error) {
        if (shutdown.signal.aborted)
          throw new SupabaseError('unavailable', 'closed', 'The shared library is closing');
        const timedOut = controller.signal.aborted;
        throw new SupabaseError(
          'unavailable',
          timedOut ? 'timeout' : 'network',
          timedOut
            ? `The shared library ${SERVICE_NAMES[service]} did not answer in time`
            : `The shared library ${SERVICE_NAMES[service]} could not be reached`,
          { detail: timedOut ? '' : redacted(error?.cause?.code || error?.message, known) },
        );
      }
      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel?.().catch(() => {});
        throw new SupabaseError(
          'unavailable',
          'redirect',
          `The shared library ${SERVICE_NAMES[service]} answered with a redirect`,
          { status: response.status },
        );
      }
      let bytes;
      try {
        bytes = await readBody(response, MAX_ANSWER_BYTES);
      } catch (error) {
        if (error instanceof SupabaseError) throw error;
        if (shutdown.signal.aborted)
          throw new SupabaseError('unavailable', 'closed', 'The shared library is closing');
        throw new SupabaseError(
          'unavailable',
          controller.signal.aborted ? 'timeout' : 'network',
          `The shared library ${SERVICE_NAMES[service]} answer was cut off`,
          { status: response.status },
        );
      }
      if (response.status < 200 || response.status >= 300)
        throw failureOf(service, response, bytes, known);
      return { status: response.status, bytes, headers: response.headers };
    } finally {
      clearTimeout(timer);
      shutdown.signal.removeEventListener('abort', stop);
    }
  }

  /** A 2xx answer's JSON (null when empty), or unavailable bad_json. */
  function jsonOf(service, answer) {
    const parsed = parseJson(answer.bytes);
    if (!parsed.ok)
      throw new SupabaseError(
        'unavailable',
        'bad_json',
        `The shared library ${SERVICE_NAMES[service]} answered with something that is not JSON`,
        { status: answer.status },
      );
    return parsed.value;
  }

  function checkPath(path) {
    if (typeof path !== 'string' || !PATH.test(path) || path.split('/').includes('..'))
      throw new TypeError('A shared library request path is required');
    return path;
  }

  function jsonRequest(json) {
    return json === undefined
      ? {}
      : { body: JSON.stringify(json), headers: { 'Content-Type': 'application/json' } };
  }

  /** A GoTrue call: /auth/v1<path>. Secrets in json (refresh_token, token) are kept out of errors. */
  async function auth(path, { method = 'POST', json, token, query } = {}) {
    const target = `/auth/v1${checkPath(path)}${queryString(query)}`;
    const { body, headers } = jsonRequest(json);
    const secrets = [json?.refresh_token, json?.token, json?.email];
    const answer = await request('auth', target, {
      method,
      body,
      headers: { Accept: 'application/json', ...headers },
      token,
      secrets,
    });
    return { status: answer.status, json: jsonOf('auth', answer) };
  }

  /** A PostgREST call: /rest/v1<path>. prefer is the Prefer header. */
  async function rest(path, { method = 'GET', token, query, prefer, json } = {}) {
    const target = `/rest/v1${checkPath(path)}${queryString(query)}`;
    const { body, headers } = jsonRequest(json);
    const answer = await request('rest', target, {
      method,
      body,
      headers: { Accept: 'application/json', ...headers, ...(prefer ? { Prefer: prefer } : {}) },
      token,
    });
    return { status: answer.status, json: jsonOf('rest', answer) };
  }

  /** The timeout of a request that sends bytes: the base plus 1 s per 128 KiB, at most 10 min. */
  const sendingTimeout = bytes =>
    Math.min(UPLOAD_MAX_TIMEOUT_MS, timeoutMs + Math.ceil(bytes / UPLOAD_BYTES_PER_SECOND) * 1000);

  /**
   * A remote procedure: POST /rest/v1/rpc/<name> with args as named arguments; resolves its JSON. A
   * large body (a publish carries every finding of its report) gets the time to be sent.
   */
  async function rpc(name, args = {}, { token } = {}) {
    if (typeof name !== 'string' || !RPC_NAME.test(name))
      throw new TypeError('A shared library function name is required');
    const body = JSON.stringify(args ?? {});
    const answer = await request('rest', `/rest/v1/rpc/${name}`, {
      method: 'POST',
      body,
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      token,
      timeout: sendingTimeout(Buffer.byteLength(body)),
    });
    return jsonOf('rest', answer);
  }

  /**
   * Stores buffer as object name of the bucket. An existing name is never replaced unless upsert:
   * Storage answers Duplicate (unavailable, code Duplicate), and the caller decides what it means.
   */
  async function upload(name, buffer, { token, contentType, upsert = false } = {}) {
    if (!Buffer.isBuffer(buffer)) throw new TypeError('An upload needs binary content');
    if (typeof contentType !== 'string' || !contentType)
      throw new TypeError('An upload needs a content type');
    const timeout = sendingTimeout(buffer.length);
    await request('storage', `/storage/v1/object/${BUCKET}/${objectName(name)}`, {
      method: 'POST',
      body: buffer,
      headers: {
        'Content-Type': contentType,
        'x-upsert': upsert ? 'true' : 'false',
        'Cache-Control': 'max-age=0',
      },
      token,
      timeout,
    });
  }

  /** The bytes of object name of the bucket. */
  async function download(name, { token } = {}) {
    const answer = await request(
      'storage',
      `/storage/v1/object/authenticated/${BUCKET}/${objectName(name)}`,
      { method: 'GET', token, timeout: Math.max(timeoutMs, DOWNLOAD_TIMEOUT_MS) },
    );
    return answer.bytes;
  }

  /**
   * Moves the object named from to the name to in the bucket (Storage's move: the stored bytes are
   * kept). from is a live object name and to an archive name; the project decides whether it may.
   */
  async function moveObject(from, to, { token } = {}) {
    if (typeof from !== 'string' || ARCHIVE_PREFIX.test(from))
      throw new TypeError('A shared library object name is required');
    objectName(from);
    archiveName(to);
    await request('storage', '/storage/v1/object/move', {
      method: 'POST',
      body: JSON.stringify({ bucketId: BUCKET, sourceKey: from, destinationKey: to }),
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      token,
    });
  }

  /**
   * Deletes the objects with exactly these names (Storage matches each prefix as a whole name), at
   * most 1000 a request. Names that do not exist are ignored by Storage. Only for a project with
   * migration 0001 alone: from 0002 on, the project keeps every file and this removes nothing.
   */
  async function removeObjects(names, { token } = {}) {
    const list = [...new Set(Array.isArray(names) ? names : [])];
    for (const name of list) objectName(name);
    for (let start = 0; start < list.length; start += REMOVE_CHUNK) {
      await request('storage', `/storage/v1/object/${BUCKET}`, {
        method: 'DELETE',
        body: JSON.stringify({ prefixes: list.slice(start, start + REMOVE_CHUNK) }),
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        token,
      });
    }
  }

  /** Aborts every request in flight; later requests fail at once as unavailable (closed). */
  function close() {
    shutdown.abort();
  }

  return { origin, auth, rpc, rest, upload, download, moveObject, removeObjects, close };
}

module.exports = {
  createSupabaseClient,
  SupabaseError,
  missingFunction,
  BUCKET,
  MAX_ANSWER_BYTES,
  UPLOAD_MAX_TIMEOUT_MS,
};
