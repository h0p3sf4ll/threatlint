'use strict';

/**
 * The report library behind /api/library/* on the desktop Workbench (lib/routes/library.cjs): the
 * team's shared library while the member is active (signed in, a member, consent answered), the
 * local library otherwise. Each call decides again, so signing in or out needs no restart.
 *
 *   createLibrarySwitch({ local, shared, log }) -> { list, findings, facets, get, file, remove,
 *                                                    edition, editionOf }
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
 * them. With here=1 in the query, list() and findings() answer from this computer instead: every report
 * saved here, shared or not, so that nobody has to sign out to see one. Each is marked here: true with
 * no owner (on a store that others have used it may be theirs), and nothing is shared by it. get() and
 * file() answer such a report from this computer too, marked the same way, once the team library has
 * said that it does not have it.
 * The member's own report that this computer no longer holds (deleted here, still shared) opens
 * from the team library: its previewUrl is the library's and its sessionId null.
 * remove() is shared only: unreachable, it answers 503 library_unavailable. A 4xx HttpError (a bad
 * query, an unknown report, another member's report) passes through; anything else is 503
 * library_unavailable, logged without a token.
 *
 * shared is the publisher (publisher.cjs) or a stand-in with its methods: active(), user(),
 * viewer(), repository, refresh({ urgent }), holds(id), unpublished(), released(), and optionally
 * unshared() (a count) and notice() (why the project signed the member out, or ''). local is the
 * local library (report-library.cjs); its optional holds(id) says whether this computer holds a report.
 *
 * Organizations (a 0004 project). shared.organization(), when it is there, answers undefined while the
 * above applies (0001, the email code, signed out), null while no organization is open, or the open
 * one's target (publish-target.cjs). shared then also has waitingFor(org), lostAccess(target) and
 * whileNotDelivered(id, work), which runs work while that report is not on its way there.
 * - Every answer carries organization: { id, name } of the library it is for, or null for a local one.
 *   With none open the local library answers, without a notice: the person's own work, never a report
 *   that was made for an organization.
 * - A read keeps the target it started with. When another organization or person is open once it
 *   ends, it is 409 organization_changed, never what was read. Signed out by then, the local library
 *   answers, with organization null.
 * - not_member is no outage: one sync confirms it. Access lost: the local library answers with a notice
 *   that says so, and a report it does not list is 403 not_member. Not confirmed: 503, which says so
 *   when the sync confirmed the access instead. Any other refusal of the person's role is 403. A 403
 *   that the project's functions did not raise (a proxy's, say) is an outage.
 * - This computer adds only the person's own reports for this organization that its library does not
 *   have yet, each marked waiting: true. All of them when the project cannot be reached, with a notice
 *   that this is not the whole library (each answer is waiting: true itself then, also an empty one);
 *   one of them when the library does not have the report asked for.
 *   list() and findings() say in a notice when some wait because the library does not take them now.
 *   While the project is not reached, any other report is 503.
 * - remove() follows the role (any report for an administrator or analyst), and removes this computer's
 *   copy only when it is stamped for this person and organization, also when the library answers that
 *   it does not have the report: one that still waits, or one whose deletion was not answered. It waits
 *   while that very report is on its way, which would otherwise arrive afterwards and stay, and never for
 *   the delivery of others.
 * - DELETE has to name the library the page means: organization=<id>, or organization=none for a page
 *   that was loaded with none open. When that is not so (any more), or nothing is named, it is 409
 *   organization_changed, and nothing is deleted. Only where no organization can be open (0001, the
 *   email code, signed out) may it be left out.
 * - edition(id) is a report of the open organization with its version, to work on (working-copies.cjs):
 *   { organization, version, report }; editionOf(id) only says which version there is now, null for none.
 *   Neither is answered from this computer: with none open it is 409, and offline 503.
 */
const model = require('../data/library-model.cjs');
const { HttpError } = require('../http.cjs');
const { NOT_A_MEMBER, organizationChanged } = require('../organization-data/refusals.cjs');
const { SupabaseError } = require('./client.cjs');
const { confirmedAgain, organizationFailure, isNamed } = require('./organizations.cjs');

const UNAVAILABLE =
  'The report library is unavailable right now. Try again shortly; if it keeps failing, ask the administrator to check the library database.';
const OFFLINE = 'The shared library could not be reached; showing reports saved on this computer.';
const OFFLINE_ELSEWHERE =
  'The team library could not be reached, and this report is not saved on this computer. Try again when you are back online.';
const SIGNED_OUT =
  'You were signed out of the team library; showing reports saved on this computer. Sign in again in Settings → General → Team library.';
const NOT_FOUND = 'Report not found in the library';
const LOCAL_READER = /^\/api\/report\//;
/** The refusals that one sync has to confirm: the membership or the sign-in may be over. */
const ACCESS_OVER = new Set([...NOT_A_MEMBER, 'not_signed_in']);
/**
 * Why reports wait (publisher.cjs waiting()) when more than the next pass is needed. A refused report
 * is not among them: list() names it, with its own reason, as unpublished.
 */
const REASONS = Object.freeze({
  viewer: () => 'you are a viewer there now',
  suspended: name => `${name} is suspended`,
  paused: name => `GitHub could not confirm that you are still a member of ${name}`,
  full: name => `the library of ${name} is full, or your own limit is reached`,
});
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
  return `${one ? '1 report' : `${count} reports`} saved on this computer before you signed in ${one ? 'is' : 'are'} not shared, so ${one ? 'it is' : 'they are'} not listed here. Choose On this computer to see ${one ? 'it' : 'them'}, or share ${one ? 'it' : 'them'} in Settings → General → Team library.`;
}

const offlineNotice = name =>
  `${name} cannot be reached. Showing only your reports that wait on this computer to be delivered to it.`;

/** The notice of an organization's answer while reports for it wait here for a reason, or ''. */
function waitingNotice(name, waiting) {
  if (!waiting || !Object.hasOwn(REASONS, waiting.reason)) return '';
  const some = waiting.count === 1 ? '1 report waits' : `${waiting.count} reports wait`;
  return `${some} on this computer to be delivered to ${name}: ${REASONS[waiting.reason](name)}.`;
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

  /** The open organization's target, null with none open, undefined where none can be. */
  const organization = () =>
    typeof shared.organization === 'function' ? shared.organization() : undefined;

  /**
   * A local answer for a member who is not (or no longer) signed in: with SIGNED_OUT when due. For a
   * person who is signed in and has no organization open, it says that instead.
   */
  const localAnswer = answer =>
    organization() === null
      ? { ...answer, organization: null }
      : { ...answer, ...signedOutNotice() };

  /** Whether this computer holds report id (a local library without holds() is trusted). */
  function here(id, which) {
    if (typeof local.holds !== 'function') return true;
    try {
      return local.holds(id, which) === true;
    } catch {
      return false;
    }
  }

  /**
   * The member's own report as the team library has it, unlinked from this computer when it no
   * longer holds the report (deleted here, still shared): it opens from the team library. open is the
   * organization whose library has it, if any.
   */
  function detach(item, open) {
    if (!item || item.mine !== true) return item;
    const linked =
      Boolean(item.sessionId) ||
      (typeof item.previewUrl === 'string' && LOCAL_READER.test(item.previewUrl));
    if (!linked || here(item.id, open && { stamp: open.stamp })) return item;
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

  /** The member asks for what this computer holds, not for the team library. */
  const wantsHere = query => String(query?.here ?? '') === '1';
  const savedHere = report => ({ ...report, owner: null, mine: null, here: true });

  // ── An organization's library ───────────────────────────────────────────────

  const refused = (message, status, code) =>
    Object.assign(new HttpError(message, status), { code });

  const named = open => ({ organization: { id: open.org, name: open.name } });

  /** The answer of a refusal that is about the person's place in the organization (organizations.cjs). */
  const refusalOf = (error, open) => organizationFailure(error, { name: open.name });

  /** The same once a sync has confirmed that they lost it, whichever refusal told. */
  const goneFrom = open => refusalOf({ kind: 'forbidden', code: 'not_member' }, open);

  /** The person's reports for open that wait here, as the local library is asked for them. */
  const waitingFor = open => ({ stamp: open.stamp, waiting: true });

  const waitingReport = (open, report) => ({ ...ownReport(report, open.reader), waiting: true });
  const waitingFinding = (open, finding) => ({
    ...finding,
    report: waitingReport(open, finding.report),
  });

  /** read(which), about the waiting report id; none() is thrown when it is not one. */
  function ofWaiting(open, id, read, none) {
    if (!local.holds(id, waitingFor(open))) throw none();
    return read(waitingFor(open));
  }

  const offlineElsewhere = open => () =>
    refused(
      `${open.name} cannot be reached, so this report cannot be opened. Try again when you are back online.`,
      503,
      'library_unavailable',
    );

  /** The notice key of a list for open while reports wait for a reason. */
  function waitingNoticeOf(open) {
    const notice = waitingNotice(open.name, shared.waitingFor(open.org));
    return notice ? { notice } : {};
  }

  /**
   * A read of open's library, as the header says. ended() is the local library's own answer, for when
   * the organization is not open any more, and dress adds what is said beside it (a file has no place
   * for that).
   */
  async function organizationRead(
    open,
    { work, offline, ended, dress = (answer, said) => ({ ...answer, ...said }) },
  ) {
    const closedMeanwhile = () => {
      // Another organization, "Not now" or another person: what was read is not for this page.
      if (organization() !== undefined) throw organizationChanged();
      log('Shared library: signed out during a request; answering from this computer.');
      return dress(ended(), { ...signedOutNotice(), organization: null });
    };
    let answer;
    try {
      answer = await work();
    } catch (error) {
      if (!open.isOpen()) return closedMeanwhile();
      if (error instanceof HttpError) throw error;
      if (ACCESS_OVER.has(error?.code)) return withoutAccess(error);
      if (error?.kind === 'forbidden') {
        const refusal = refusalOf(error, open);
        // Any other 403 is not the project's word on the person: a web filter's, for example.
        if (refusal.code !== 'library_unavailable') throw refusal;
      }
      if (!unreachable(error)) throw failure(error);
      log(`Shared library: answering from this computer (${reasonOf(error)}).`);
      return offline();
    }
    return open.isOpen() ? answer : closedMeanwhile();

    async function withoutAccess(error) {
      const said = await shared.lostAccess(open);
      if (said !== 'lost') {
        if (!open.isOpen()) return closedMeanwhile();
        if (said === 'kept') throw confirmedAgain();
        // The project could not say: neither "removed" nor "offline".
        throw shared.pausedRefusal?.(open) ?? failure(error);
      }
      // Something else may have been opened since.
      if (organization()) return closedMeanwhile();
      const gone = goneFrom(open);
      try {
        return dress(ended(), { notice: gone.message, organization: null });
      } catch (missing) {
        throw missing?.status === 404 ? gone : missing;
      }
    }
  }

  function organizationList(open, query) {
    const filters = model.parseReportFilters(query);
    return organizationRead(open, {
      work: async () => {
        await shared.refresh();
        const answer = await open.repository.list(open.context, filters);
        return {
          ...answer,
          reports: answer.reports.map(report => detach(report, open)),
          unpublished: shared.unpublished(),
          ...waitingNoticeOf(open),
          ...named(open),
        };
      },
      offline: () => {
        const answer = local.list(query, waitingFor(open));
        return {
          ...answer,
          reports: answer.reports.map(report => waitingReport(open, report)),
          unpublished: shared.unpublished(),
          waiting: true,
          notice: offlineNotice(open.name),
          ...named(open),
        };
      },
      ended: () => local.list(query),
    });
  }

  function organizationFindings(open, query) {
    const filters = model.parseFindingFilters(query);
    const { report: id } = filters;
    const holds = () => open.repository.exists(open.context, id);
    const fromHere = which => {
      const answer = local.findings(query, which);
      return {
        ...answer,
        findings: answer.findings.map(finding => waitingFinding(open, finding)),
        ...named(open),
      };
    };
    return organizationRead(open, {
      work: async () => {
        // A report just saved here, for example by a scan import, is published before the answer.
        const held = !id || (await holds());
        await shared.refresh({ urgent: !held });
        if (!held && !(await holds())) return ofWaiting(open, id, fromHere, notFound);
        const answer = await open.repository.findings(open.context, filters);
        return {
          ...answer,
          findings: answer.findings.map(finding => ({
            ...finding,
            report: detach(finding.report, open),
          })),
          ...waitingNoticeOf(open),
          ...named(open),
        };
      },
      offline: () => ({
        ...(id
          ? ofWaiting(open, id, fromHere, offlineElsewhere(open))
          : fromHere(waitingFor(open))),
        waiting: true,
        notice: offlineNotice(open.name),
      }),
      ended: () => local.findings(query),
    });
  }

  function organizationFacets(open) {
    return organizationRead(open, {
      work: async () => {
        await shared.refresh();
        return { ...(await open.repository.facets(open.context)), ...named(open) };
      },
      offline: () => ({
        ...local.facets(waitingFor(open)),
        waiting: true,
        notice: offlineNotice(open.name),
        ...named(open),
      }),
      ended: () => local.facets(),
    });
  }

  function organizationGet(open, id) {
    const fromHere = which => ({ ...waitingReport(open, local.get(id, which)), ...named(open) });
    return organizationRead(open, {
      work: async () => {
        let report = await open.repository.get(open.context, id);
        if (!report && local.holds(id, waitingFor(open))) {
          // Just saved on this computer and not published yet.
          await shared.refresh({ urgent: true });
          report = await open.repository.get(open.context, id);
        }
        return report
          ? { ...detach(report, open), ...named(open) }
          : ofWaiting(open, id, fromHere, notFound);
      },
      offline: () => ofWaiting(open, id, fromHere, offlineElsewhere(open)),
      ended: () => local.get(id),
    });
  }

  function organizationFile(open, id, format) {
    const fromHere = which => local.file(id, format, which);
    return organizationRead(open, {
      work: async () => {
        const found = await open.repository.artifact(open.context, id, format);
        if (found) return found;
        if (!(await open.repository.exists(open.context, id)))
          return ofWaiting(open, id, fromHere, notFound);
        throw new HttpError(`This report has no ${model.FORMAT_NAMES[format]} version`, 404);
      },
      offline: () => ofWaiting(open, id, fromHere, offlineElsewhere(open)),
      ended: () => local.file(id, format),
      dress: file => file,
    });
  }

  /** read(open) from the open organization's own library; nothing on this computer stands in for it. */
  async function organizationOnly(read) {
    const open = organization();
    if (!open) throw organizationChanged();
    const answer = await organizationRead(open, {
      work: () => read(open),
      offline: () => {
        throw offlineElsewhere(open)();
      },
      ended: () => {
        throw notFound();
      },
    });
    return { ...answer, ...named(open) };
  }
  const edition = id =>
    organizationOnly(async open => {
      const found = await open.repository.edition(open.context, id);
      if (!found) throw notFound();
      return { ...found, report: detach(found.report, open) };
    });
  const editionOf = id =>
    organizationOnly(async open => ({
      version: await open.repository.versionOf(open.context, id),
    }));

  async function organizationRemove(open, id) {
    let removed;
    try {
      removed = await open.repository.remove(open.context, id);
    } catch (error) {
      if (error instanceof HttpError) throw error;
      log(`Shared library: a report could not be deleted (${reasonOf(error)}).`);
      if (!ACCESS_OVER.has(error?.code)) throw refusalOf(error, open);
      const said = await shared.lostAccess(open);
      if (said === 'lost') throw goneFrom(open);
      if (said === 'kept') throw confirmedAgain();
      // Not confirmed. A sign-in that ended with it is said as one.
      throw organization() === undefined
        ? refusalOf(new SupabaseError('unavailable', 'signed_out', 'Not signed in'), open)
        : (shared.pausedRefusal?.(open) ?? unavailable());
    }
    // Not in the library (any more): the person's own copy for it is all there is, else 404.
    if (!removed) local.remove(id, { stamp: open.stamp });
    else removeCopy(id, { stamp: open.stamp });
    // Members over a quota of the library may publish again.
    shared.released(open.scope);
    return { ok: true, ...named(open) };
  }

  /** Deletes this computer's copy of a report that was deleted from the library; best effort. */
  function removeCopy(id, which) {
    try {
      local.remove(id, which);
    } catch (error) {
      if (error?.status !== 404)
        log(
          `Shared library: this computer's copy of report ${id} could not be deleted (${reasonOf(error)}).`,
        );
    }
  }

  // ── The library routes' methods ─────────────────────────────────────────────

  async function list(query) {
    const open = organization();
    if (open) return organizationList(open, query);
    const user = member();
    if (!user) return localAnswer(local.list(query));
    if (wantsHere(query)) {
      const answer = local.list(query);
      return { ...answer, reports: answer.reports.map(savedHere) };
    }
    const filters = model.parseReportFilters(query);
    return sharedRead(
      async () => {
        await shared.refresh();
        const answer = await shared.repository.list(shared.viewer(), filters);
        return {
          ...answer,
          ...(Array.isArray(answer?.reports)
            ? { reports: answer.reports.map(report => detach(report)) }
            : {}),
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
    const open = organization();
    if (open) return organizationFindings(open, query);
    const user = member();
    if (!user) return localAnswer(local.findings(query));
    if (wantsHere(query)) {
      const answer = local.findings(query);
      return {
        ...answer,
        findings: answer.findings.map(finding => ({
          ...finding,
          report: savedHere(finding.report),
        })),
      };
    }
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
    const open = organization();
    if (open) return organizationFacets(open);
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
    const open = organization();
    if (open) return organizationGet(open, model.reportIdOf(id));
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
        if (report) return detach(report);
        // Saved here and not shared: the cards of On this computer lead here.
        if (here(reportId)) return savedHere(local.get(reportId));
        throw notFound();
      },
      () => offlineRead(() => ({ ...ownReport(local.get(reportId), user), notice: OFFLINE })),
      () => localAnswer(local.get(reportId)),
    );
  }

  /** { content, contentType, filename } of a shared file, or the local { path, contentType, filename }. */
  async function file(id, format) {
    const open = organization();
    if (open) return organizationFile(open, model.reportIdOf(id), model.formatOf(format));
    if (!member()) return local.file(id, format);
    const wanted = model.formatOf(format);
    const reportId = model.reportIdOf(id);
    return sharedRead(
      async () => {
        const found = await shared.repository.artifact(shared.viewer(), reportId, wanted);
        if (found) return found;
        if (!(await shared.holds(reportId))) {
          if (here(reportId)) return local.file(reportId, wanted);
          throw notFound();
        }
        throw new HttpError(`This report has no ${model.FORMAT_NAMES[wanted]} version`, 404);
      },
      () => offlineRead(() => local.file(reportId, wanted)),
      () => local.file(reportId, wanted),
    );
  }

  /**
   * Deletes the member's own shared report (a tombstone; its files go best effort), then this
   * installation's copy when it holds one. Another member's report: 403 library_delete_forbidden.
   */
  async function remove(id, query) {
    const open = organization();
    if (!isNamed(query?.organization, open && open.org))
      throw refused(
        'The open organization has changed. Nothing was deleted. Load the page again.',
        409,
        'organization_changed',
      );
    if (open) {
      const reportId = model.reportIdOf(id);
      const answer = await shared.whileNotDelivered(reportId, () =>
        organizationRemove(open, reportId),
      );
      // Nothing runs any more once the app closes.
      if (answer.skipped) throw unavailable();
      return answer;
    }
    if (open === null) return { ...local.remove(id), organization: null };
    if (!member()) return local.remove(id);
    const reportId = model.reportIdOf(id);
    let removed;
    try {
      removed = await shared.repository.remove(shared.viewer(), reportId);
    } catch (error) {
      throw failure(error);
    }
    if (!removed) throw notFound();
    removeCopy(reportId);
    // Members over a quota of the library may publish again.
    shared.released();
    return { ok: true };
  }

  return { list, findings, facets, get, file, remove, edition, editionOf };
}

module.exports = {
  createLibrarySwitch,
  OFFLINE_NOTICE: OFFLINE,
  OFFLINE_ELSEWHERE,
  SIGNED_OUT_NOTICE: SIGNED_OUT,
  UNAVAILABLE,
  unsharedNotice,
  waitingNotice,
  offlineNotice,
};
