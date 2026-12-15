'use strict';

/**
 * The report library behind /api/library/* on the desktop Workbench (lib/routes/library.cjs): the
 * team's shared library while the member is active (signed in, a member, consent answered), the
 * local library otherwise. Each call decides again, so signing in or out needs no restart.
 *
 *   createLibrarySwitch({ local, shared, log }) -> { list, findings, facets, get, file, remove }
 *
 * Every method is async and takes what the local library's does (the raw query, an id, a format).
 * Shared answers have the gateway's shape (gateway/library-routes.cjs), list() with unpublished: the
 * member's own reports the library refused or could not copy. Like the gateway, list, findings and
 * facets first let the member's reports catch up (a bounded pass), urgently when a request names a
 * report the shared library does not hold yet.
 *
 * When a shared read (list, findings, facets, get, file) cannot reach the project (offline, a 5xx,
 * a timeout), the local library answers instead: every report stamped as the member's own (owner,
 * mine) so the page keeps its shared rendering, plus notice. When the member stops being active
 * during the read (the project refused the refresh, which signs out, or the membership is gone), the
 * local library answers as it does for a member who is not signed in.
 * remove() is shared only: unreachable, it answers 503 library_unavailable. A 4xx HttpError (a bad
 * query, an unknown report, another member's report) passes through; anything else is 503
 * library_unavailable, logged without a token.
 *
 * shared is the publisher (publisher.cjs) or a stand-in with its methods: active(), user(),
 * viewer(), repository, refresh({ urgent }), holds(id), unpublished(), released().
 */
const model = require('../data/library-model.cjs');
const { HttpError } = require('../http.cjs');
const { SupabaseError } = require('./client.cjs');

const UNAVAILABLE =
  'The report library is unavailable right now. Try again shortly; if it keeps failing, ask the administrator to check the library database.';
const OFFLINE = 'The shared library could not be reached; showing reports saved on this computer.';
const NOT_FOUND = 'Report not found in the library';
/** SupabaseError kinds that are answers about the request, not about reaching the project. */
const ANSWERED = new Set(['refused', 'not_found']);

const unavailable = () =>
  Object.assign(new HttpError(UNAVAILABLE, 503), { code: 'library_unavailable' });
const notFound = () => new HttpError(NOT_FOUND, 404);

/** Whether a shared call failed because the project could not be reached or used right now. */
function unreachable(error) {
  return error instanceof SupabaseError && !ANSWERED.has(error.kind);
}

/** A 4xx of this Workbench's own (never a Supabase answer's status). */
function clientError(error) {
  return (
    !(error instanceof SupabaseError) &&
    Number.isInteger(error?.status) &&
    error.status >= 400 &&
    error.status < 500
  );
}

/** What a log line says about an error: its kind and code, never a token or a body. */
function reasonOf(error) {
  if (error instanceof SupabaseError) return `${error.kind} ${error.code}`.trim();
  return error?.code || error?.name || 'error';
}

function createLibrarySwitch({ local, shared, log = message => console.error(message) } = {}) {
  if (typeof local?.list !== 'function')
    throw new TypeError('The library switch needs the local report library');
  if (typeof shared?.active !== 'function')
    throw new TypeError('The library switch needs the shared library');

  /** The member a shared call runs for, or null (the local library answers). */
  function member() {
    if (!shared.active()) return null;
    const user = shared.user();
    return user?.id ? user : null;
  }

  function failure(error) {
    if (clientError(error)) return error;
    log(`Shared library: a library request failed (${reasonOf(error)}).`);
    return unavailable();
  }

  /**
   * A shared read. When it fails because the member is no longer active (the project refused the
   * refresh, which signs out, or the membership is gone), signedOut() answers: the local library, as
   * for a member who is not signed in. When the project cannot be reached, offline() answers from the
   * local library with the notice.
   */
  async function sharedRead(work, offline, signedOut) {
    try {
      return await work();
    } catch (error) {
      if (!clientError(error) && !shared.active()) {
        log(`Shared library: signed out during a request; answering from this computer.`);
        return signedOut();
      }
      if (!unreachable(error)) throw failure(error);
      log(`Shared library: answering from this computer (${reasonOf(error)}).`);
      return offline();
    }
  }

  const owner = user => ({ id: user.id, name: user.name });
  const ownReport = (report, user) => ({ ...report, owner: owner(user), mine: true });
  const ownFinding = (finding, user) => ({
    ...finding,
    report: { ...finding.report, owner: owner(user), mine: true },
  });

  async function list(query) {
    const user = member();
    if (!user) return local.list(query);
    const filters = model.parseReportFilters(query);
    return sharedRead(
      async () => {
        await shared.refresh();
        return {
          ...(await shared.repository.list(shared.viewer(), filters)),
          unpublished: shared.unpublished(),
        };
      },
      () => {
        const answer = local.list(query);
        return {
          ...answer,
          reports: answer.reports.map(report => ownReport(report, user)),
          unpublished: shared.unpublished(),
          notice: OFFLINE,
        };
      },
      () => local.list(query),
    );
  }

  async function findings(query) {
    const user = member();
    if (!user) return local.findings(query);
    const filters = model.parseFindingFilters(query);
    return sharedRead(
      async () => {
        // A report just saved here, for example by a scan import, is published before the answer.
        const urgent = Boolean(filters.report) && !(await shared.holds(filters.report));
        await shared.refresh({ urgent });
        return shared.repository.findings(shared.viewer(), filters);
      },
      () => {
        const answer = local.findings(query);
        return {
          ...answer,
          findings: answer.findings.map(finding => ownFinding(finding, user)),
          notice: OFFLINE,
        };
      },
      () => local.findings(query),
    );
  }

  async function facets() {
    if (!member()) return local.facets();
    return sharedRead(
      async () => {
        await shared.refresh();
        return shared.repository.facets(shared.viewer());
      },
      () => ({ ...local.facets(), notice: OFFLINE }),
      () => local.facets(),
    );
  }

  async function get(id) {
    const user = member();
    if (!user) return local.get(id);
    const reportId = model.reportIdOf(id);
    return sharedRead(
      async () => {
        let report = await shared.repository.get(shared.viewer(), reportId);
        if (!report) {
          // Perhaps just saved on this computer and not published yet.
          await shared.refresh({ urgent: true });
          report = await shared.repository.get(shared.viewer(), reportId);
        }
        if (!report) throw notFound();
        return report;
      },
      () => ({ ...ownReport(local.get(reportId), user), notice: OFFLINE }),
      () => local.get(reportId),
    );
  }

  /** { content, contentType, filename } of a shared file, or the local { path, contentType, filename }. */
  async function file(id, format) {
    if (!member()) return local.file(id, format);
    const wanted = model.formatOf(format);
    const reportId = model.reportIdOf(id);
    return sharedRead(
      async () => {
        const found = await shared.repository.artifact(shared.viewer(), reportId, wanted);
        if (found) return found;
        if (!(await shared.holds(reportId))) throw notFound();
        throw new HttpError(`This report has no ${model.FORMAT_NAMES[wanted]} version`, 404);
      },
      () => local.file(reportId, wanted),
      () => local.file(reportId, wanted),
    );
  }

  /**
   * Deletes the member's own shared report (a tombstone; its files go best effort), then this
   * installation's copy when it holds one. Another member's report: 403 library_delete_forbidden.
   */
  async function remove(id) {
    if (!member()) return local.remove(id);
    const reportId = model.reportIdOf(id);
    let removed;
    try {
      removed = await shared.repository.remove(shared.viewer(), reportId);
    } catch (error) {
      throw failure(error);
    }
    if (!removed) throw notFound();
    try {
      local.remove(reportId);
    } catch (error) {
      if (error?.status !== 404)
        log(
          `Shared library: this computer's copy of report ${reportId} could not be deleted (${reasonOf(error)}).`,
        );
    }
    // Members over a quota of the library may publish again.
    shared.released();
    return { ok: true };
  }

  return { list, findings, facets, get, file, remove };
}

module.exports = { createLibrarySwitch, OFFLINE_NOTICE: OFFLINE, UNAVAILABLE };
