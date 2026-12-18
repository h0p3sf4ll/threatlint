'use strict';

/**
 * The report library behind /api/library/* on the desktop Workbench while the person is signed in to
 * an organization (session.cjs active()): the organization's library on the gateway, read with the
 * desktop session. Otherwise the library it wraps answers (the Team library's switch, or the local
 * library), so signing in or out needs no restart. Each call decides again.
 *
 *   createOrganizationLibrary({ local, signIn, log }) -> { list, findings, facets, get, file, remove }
 *
 * The gateway's answers have its shape (gateway/library-routes.cjs) and its role checks apply
 * (a delete needs review there). When the gateway cannot be reached (offline, a 5xx, a timeout), a
 * read answers from local with notice OFFLINE; a report local does not hold answers 503
 * library_unavailable then, not "not found". When the session ends during the read, local answers as
 * for a person who is not signed in. A 4xx of the gateway passes through with its own text. A delete
 * that cannot reach the gateway is 503 library_unavailable. Publishing desktop reports into the
 * organization library is not offered.
 */
const model = require('../data/library-model.cjs');
const { HttpError } = require('../http.cjs');
const { GatewayError } = require('./gateway-client.cjs');

const UNAVAILABLE =
  'The report library is unavailable right now. Try again shortly; if it keeps failing, ask the administrator to check the library database.';
const OFFLINE =
  'Your organization’s library could not be reached; showing reports saved on this computer.';
const OFFLINE_ELSEWHERE =
  'Your organization’s library could not be reached, and this report is not saved on this computer. Try again when you are back online.';
const NOT_FOUND = 'Report not found in the library';

const unavailable = () =>
  Object.assign(new HttpError(UNAVAILABLE, 503), { code: 'library_unavailable' });
const elsewhere = () =>
  Object.assign(new HttpError(OFFLINE_ELSEWHERE, 503), { code: 'library_unavailable' });

/** The gateway's own refusal of the request (4xx, not the session's): passed through. */
function answered(error) {
  return (
    error instanceof GatewayError &&
    ['forbidden', 'not_found', 'refused'].includes(error.kind) &&
    error.code !== 'desktop_route'
  );
}

/** The query's string values (what the gateway's filters read). */
function queryOf(query) {
  const out = {};
  for (const [name, value] of Object.entries(query || {}))
    if (typeof value === 'string') out[name] = value;
  return out;
}

function createOrganizationLibrary({
  local,
  signIn,
  log = message => console.error(message),
} = {}) {
  if (typeof local?.list !== 'function')
    throw new TypeError('The organization library needs the local report library');
  if (typeof signIn?.active !== 'function')
    throw new TypeError('The organization library needs the organization sign-in');

  /**
   * A gateway read: its answer; local's when the session ended meanwhile; offline() when the
   * gateway cannot be reached; the gateway's own 4xx as an HttpError.
   */
  async function read(work, offline, signedOut) {
    try {
      return await work();
    } catch (error) {
      if (answered(error))
        throw Object.assign(new HttpError(error.message, error.status), {
          ...(error.code ? { code: error.code } : {}),
        });
      if (error instanceof HttpError) throw error;
      if (!signIn.active()) return signedOut();
      log(
        `Organization library: answering from this computer (${[error?.kind, error?.code].filter(Boolean).join(' ') || 'error'}).`,
      );
      return offline();
    }
  }

  /** A local read while offline; a report this computer does not hold is OFFLINE_ELSEWHERE (503). */
  async function offlineRead(work) {
    try {
      return await work();
    } catch (error) {
      if (error?.status === 404 && error.message === NOT_FOUND) throw elsewhere();
      throw error;
    }
  }

  const path = (id, format) =>
    `/api/library/reports/${encodeURIComponent(model.reportIdOf(id))}${format ? `/${model.formatOf(format)}` : ''}`;

  async function list(query) {
    if (!signIn.active()) return local.list(query);
    return read(
      () => signIn.request('/api/library/reports', { query: queryOf(query) }),
      async () => ({ ...(await local.list(query)), notice: OFFLINE }),
      () => local.list(query),
    );
  }

  async function findings(query) {
    if (!signIn.active()) return local.findings(query);
    return read(
      () => signIn.request('/api/library/findings', { query: queryOf(query) }),
      async () => ({ ...(await local.findings(query)), notice: OFFLINE }),
      () => local.findings(query),
    );
  }

  async function facets() {
    if (!signIn.active()) return local.facets();
    return read(
      () => signIn.request('/api/library/facets'),
      async () => ({ ...(await local.facets()), notice: OFFLINE }),
      () => local.facets(),
    );
  }

  async function get(id) {
    if (!signIn.active()) return local.get(id);
    const target = path(id);
    return read(
      () => signIn.request(target),
      () => offlineRead(async () => ({ ...(await local.get(id)), notice: OFFLINE })),
      () => local.get(id),
    );
  }

  /**
   * { content, contentType, filename } from the gateway, or local's file. The type is the library's
   * own for the format (never the gateway's header, never HTML), as the gateway's library sends.
   */
  async function file(id, format) {
    if (!signIn.active()) return local.file(id, format);
    const target = path(id, format);
    const contentType = model.CONTENT_TYPES[model.formatOf(format)];
    return read(
      async () => ({ ...(await signIn.download(target)), contentType }),
      () => offlineRead(() => local.file(id, format)),
      () => local.file(id, format),
    );
  }

  async function remove(id) {
    if (!signIn.active()) return local.remove(id);
    const target = path(id);
    try {
      return await signIn.request(target, { method: 'DELETE' });
    } catch (error) {
      if (answered(error))
        throw Object.assign(new HttpError(error.message, error.status), {
          ...(error.code ? { code: error.code } : {}),
        });
      if (error instanceof HttpError) throw error;
      log(
        `Organization library: a delete failed (${[error?.kind, error?.code].filter(Boolean).join(' ') || 'error'}).`,
      );
      throw unavailable();
    }
  }

  return { list, findings, facets, get, file, remove };
}

module.exports = { createOrganizationLibrary, OFFLINE_NOTICE: OFFLINE, OFFLINE_ELSEWHERE };
