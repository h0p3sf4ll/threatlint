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
 * a timeout, or a token or permission refusal while the member still counts as active), the local
 * library answers instead: every report stamped as the member's own (owner, mine) so the page keeps
 * its shared rendering, plus notice OFFLINE. A report this computer does not hold (another member's,
 * or one saved on another computer) answers 503 library_unavailable with OFFLINE_ELSEWHERE then, not
 * "not found". When the member stops being active during the read (the project refused the refresh,
 * which signs out, or the membership is gone), the local library answers as it does for a member who
 * is not signed in; when the project ended the sign-in (shared.notice() is set), that answer, and
 * every later one until they sign in again, carries notice SIGNED_OUT.
 * While active, list() and findings() carry a notice when reports saved here before the member chose
 * "share only new reports" are not shared (shared.unshared()), since the team library lists none of
 * them. The member's own report that this computer no longer holds (deleted here, still shared) opens
 * from the team library: its previewUrl is the library's and its sessionId null.
 * remove() is shared only: unreachable, it answers 503 library_unavailable. A 4xx HttpError (a bad
 * query, an unknown report, another member's report) passes through; anything else is 503
 * library_unavailable, logged without a token.
 *
 * shared is the publisher (publisher.cjs) or a stand-in with its methods: active(), user(),
 * viewer(), repository, refresh({ urgent }), holds(id), unpublished(), released(), and optionally
 * unshared() (a count) and notice() (why the project signed the member out, or ''). local is the
 * local library (report-library.cjs); its optional holds(id) says whether this computer holds a report.
 */
const model = require('../data/library-model.cjs');
const { HttpError } = require('../http.cjs');
const { SupabaseError } = require('./client.cjs');

const UNAVAILABLE =
  'The report library is unavailable right now. Try again shortly; if it keeps failing, ask the administrator to check the library database.';
const OFFLINE = 'The shared library could not be reached; showing reports saved on this computer.';
const OFFLINE_ELSEWHERE =
  'The team library could not be reached, and this report is not saved on this computer. Try again when you are back online.';
const SIGNED_OUT =
  'You were signed out of the team library; showing reports saved on this computer. Sign in again in Settings → General → Team library.';
const NOT_FOUND = 'Report not found in the library';
const LOCAL_READER = /^\/api\/report\//;
/** SupabaseError kinds that are answers about the request, not about reaching the project. */
const ANSWERED = new Set(['refused', 'not_found']);

const unavailable = () =>
  Object.assign(new HttpError(UNAVAILABLE, 503), { code: 'library_unavailable' });
const notFound = () => new HttpError(NOT_FOUND, 404);
const elsewhere = () =>
  Object.assign(new HttpError(OFFLINE_ELSEWHERE, 503), { code: 'library_unavailable' });

/** The notice of a shared answer that leaves out the member's reports that are not shared. */
function unsharedNotice(count) {
  const one = count === 1;
  return `${one ? '1 report' : `${count} reports`} saved on this computer before you signed in ${one ? 'is' : 'are'} not shared, so ${one ? 'it is' : 'they are'} not listed here. Sign out to see ${one ? 'it' : 'them'}, or share ${one ? 'it' : 'them'} in Settings → General → Team library.`;
}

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

  /** SIGNED_OUT when the project ended the member's sign-in, else nothing: for a local answer. */
  function signedOutNotice() {
    let said = '';
    try {
      said = typeof shared.notice === 'function' ? shared.notice() : '';
    } catch {
      said = '';
    }
    return said ? { notice: SIGNED_OUT } : {};
  }

  /** A local answer for a member who is not (or no longer) signed in: with SIGNED_OUT when due. */
  const localAnswer = answer => ({ ...answer, ...signedOutNotice() });

  /** Whether this computer holds report id (a local library without holds() is trusted). */
  function here(id) {
    if (typeof local.holds !== 'function') return true;
    try {
      return local.holds(id) === true;
    } catch {
      return false;
    }
  }

  /**
   * The member's own report as the team library has it, unlinked from this computer when it no
   * longer holds the report (deleted here, still shared): it opens from the team library.
   */
  function detach(item) {
    if (!item || item.mine !== true) return item;
    const linked =
      Boolean(item.sessionId) ||
      (typeof item.previewUrl === 'string' && LOCAL_READER.test(item.previewUrl));
    if (!linked || here(item.id)) return item;
    return {
      ...item,
      previewUrl: `/api/library/reports/${encodeURIComponent(item.id)}`,
      ...(Object.hasOwn(item, 'sessionId') ? { sessionId: null } : {}),
    };
  }

  /** The unshared notice when reports saved here are left out of the team library's answer. */
  function unsharedOf() {
    let count = 0;
    try {
      count = typeof shared.unshared === 'function' ? Number(shared.unshared()) : 0;
    } catch {
      count = 0;
    }
    return Number.isSafeInteger(count) && count > 0 ? { notice: unsharedNotice(count) } : {};
  }

  /** A local read while offline; a report this computer does not hold is OFFLINE_ELSEWHERE (503). */
  function offlineRead(read) {
    try {
      return read();
    } catch (error) {
      if (error?.status === 404 && error.message === NOT_FOUND) throw elsewhere();
      throw error;
    }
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
    if (!user) return localAnswer(local.list(query));
    const filters = model.parseReportFilters(query);
    return sharedRead(
      async () => {
        await shared.refresh();
        const answer = await shared.repository.list(shared.viewer(), filters);
        return {
          ...answer,
          ...(Array.isArray(answer?.reports) ? { reports: answer.reports.map(detach) } : {}),
          unpublished: shared.unpublished(),
          ...unsharedOf(),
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
      () => localAnswer(local.list(query)),
    );
  }

  async function findings(query) {
    const user = member();
    if (!user) return localAnswer(local.findings(query));
    const filters = model.parseFindingFilters(query);
    return sharedRead(
      async () => {
        // A report just saved here, for example by a scan import, is published before the answer.
        const urgent = Boolean(filters.report) && !(await shared.holds(filters.report));
        await shared.refresh({ urgent });
        const answer = await shared.repository.findings(shared.viewer(), filters);
        return {
          ...answer,
          ...(Array.isArray(answer?.findings)
            ? {
                findings: answer.findings.map(finding =>
                  finding?.report ? { ...finding, report: detach(finding.report) } : finding,
                ),
              }
            : {}),
          ...unsharedOf(),
        };
      },
      () => {
        const answer = local.findings(query);
        return {
          ...answer,
          findings: answer.findings.map(finding => ownFinding(finding, user)),
          notice: OFFLINE,
        };
      },
      () => localAnswer(local.findings(query)),
    );
  }

  async function facets() {
    if (!member()) return localAnswer(local.facets());
    return sharedRead(
      async () => {
        await shared.refresh();
        return shared.repository.facets(shared.viewer());
      },
      () => ({ ...local.facets(), notice: OFFLINE }),
      () => localAnswer(local.facets()),
    );
  }

  async function get(id) {
    const user = member();
    if (!user) return localAnswer(local.get(id));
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
        return detach(report);
      },
      () => offlineRead(() => ({ ...ownReport(local.get(reportId), user), notice: OFFLINE })),
      () => localAnswer(local.get(reportId)),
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
      () => offlineRead(() => local.file(reportId, wanted)),
      () => local.file(reportId, wanted),
    );
  }

  /**
   * Deletes the member's own shared report (a tombstone; its files move to the library's archive,
   * best effort), then this installation's copy when it holds one. Another member's report: 403
   * library_delete_forbidden.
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

module.exports = {
  createLibrarySwitch,
  OFFLINE_NOTICE: OFFLINE,
  OFFLINE_ELSEWHERE,
  SIGNED_OUT_NOTICE: SIGNED_OUT,
  UNAVAILABLE,
  unsharedNotice,
};
