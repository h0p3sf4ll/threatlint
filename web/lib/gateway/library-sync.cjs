'use strict';

const crypto = require('node:crypto');
const {
  LibraryRejection,
  REPORT_ID,
  FORMATS,
  FORMAT_NAMES,
  libraryScope,
  libraryOwner,
  normalizePublishedReport,
  line,
  ownLine,
  ownCopy,
  sizeText,
  isDataError,
  dataRejection,
} = require('../data/library-model.cjs');
const { workerFetch, workerJson } = require('./worker-fetch.cjs');

const DEFAULTS = Object.freeze({
  throttleMs: 3000,
  urgentFloorMs: 2000,
  intervalMs: 60_000,
  waitMs: 4000,
  closeWaitMs: 5000,
  maxReportsPerPass: 50,
  passBudgetMs: 120_000,
  sweepConcurrency: 3,
  retryBaseMs: 60_000,
  retryMaxMs: 60 * 60_000,
  quotaRetryMs: 10 * 60_000,
  quotaProbesPerPass: 5,
  uploadWatchMs: 10 * 60_000,
  maxManifestEntries: 10_000,
  maxArtifactBytes: 32 * 1024 * 1024,
  manifestBytes: 8 * 1024 * 1024,
  reportBytes: 16 * 1024 * 1024,
  timeoutMs: 30_000,
});
/** The "unpublished" notice: at most this many entries, titles and reasons at most this long. */
const UNPUBLISHED = Object.freeze({ entries: 20, title: 200, reason: 300 });
const QUOTA_CODE = 'library_quota_exceeded';
/** Quotas no new report can fit while they are full (each report counts one against them). */
const COUNT_QUOTAS = new Set(['ownerReports', 'scopeReports']);
/** Upload states that change again soon: a refresh waits for a pass that may bring the next one. */
const UPLOAD_IN_FLIGHT = new Set(['pending', 'uploading']);
/** Refusals the owner is not told about: AVIT batch reports are kept only in ServiceNow on purpose. */
const SILENT_CODES = new Set(['library_report_avit']);
/** Reports in a row whose own library calls failed (perReport) before a pass ends as for an outage. */
const OWN_FAILURES_PER_PASS = 2;

/** Settles with work, or after ms when work is slower; the timer never outlives the race. */
async function atMost(work, ms) {
  let timer;
  try {
    await Promise.race([
      work,
      new Promise(resolve => {
        // Not unref'd: the caller awaits this bound (finally clears it), so the process waits for it.
        timer = setTimeout(resolve, ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function changedWhileCopied(message) {
  return Object.assign(new Error(message), { code: 'worker_changed' });
}

/**
 * The manifest as Map<id, { version, title }>; title is '' from a worker that sends none. The version
 * is read as the library stores a report's (line(), 128 characters). The map lasts one pass: what a
 * refusal or failure keeps of an entry for later passes is copied then (remember).
 */
function manifestEntries(value, max) {
  if (!value || typeof value !== 'object' || !Array.isArray(value.reports))
    throw new LibraryRejection('The profile sent an invalid report manifest');
  const entries = new Map();
  for (const item of value.reports.slice(0, max)) {
    const version = line(item?.version, 128);
    if (typeof item?.id === 'string' && REPORT_ID.test(item.id) && version)
      entries.set(item.id, { version, title: line(item.title, UNPUBLISHED.title) });
  }
  return entries;
}

function artifactMetadata(value, format) {
  const entry = value?.[format];
  if (entry === undefined || entry === null) return null;
  if (
    !Number.isSafeInteger(entry.size) ||
    entry.size < 0 ||
    (entry.sha256 !== undefined && !/^[0-9a-f]{64}$/.test(entry.sha256))
  )
    throw new LibraryRejection(
      `The profile described the ${FORMAT_NAMES[format]} file incorrectly`,
    );
  return { size: entry.size, sha256: entry.sha256 || null };
}

/** "Your profile did not answer" → "your profile did not answer", for the middle of a sentence. */
const lowerFirst = text => text.charAt(0).toLowerCase() + text.slice(1);

/**
 * A refusal's reason for its owner: as the library gave it for a report it does not hold, and as
 * "Not updated: …" for a new version of one it holds (the library still lists the earlier version).
 */
function refusalReason(refusal) {
  if (!refusal.held) return refusal.reason;
  return `Not updated: ${lowerFirst(refusal.reason.replace(/^Not published:\s*/, ''))}`;
}

/**
 * Copies signed-in members' reports from their profile workers into the shared report library.
 *
 * The gateway pulls (workers cannot reach it): GET /internal/library/manifest lists { id, version,
 * title }; each report whose version the library does not hold is fetched with its files and
 * upserted with the scope and owner of the gateway's session user, never anything the worker says
 * about either.
 *
 * - A worker is never started to sync: workers.leaseIfReady(userId) leases only a running one.
 * - Syncs of one member run one at a time; refresh() (before list, findings and facets) starts at
 *   most one every throttleMs per member and waits at most waitMs for it. A refresh the throttle
 *   turns away schedules one trailing pass at the end of the window, so the library catches up with
 *   the worker a few seconds after the member's last request. While a report of the member has a
 *   ServiceNow upload in flight (pending or uploading, first seen at most uploadWatchMs ago), a
 *   refresh waits (at most waitMs) for a pass at most urgentFloorMs after the last one, so the
 *   answer that follows a change of upload status carries it. refresh(user, { urgent }) is for a
 *   request that names a report the library does not hold yet: after any pass in flight it starts
 *   one more, at most one every urgentFloorMs per member.
 * - start() syncs every running worker each intervalMs, sweepConcurrency members at a time;
 *   beforeRetire(user, worker) syncs a worker that is about to be retired for idleness. Only an idle
 *   retirement runs it: a worker retired to make room for another member (capacity) is not synced
 *   first, and its reports are published once the member's profile runs again (their next sign-in).
 *   One pass of one member takes at most maxReportsPerPass reports and about passBudgetMs; the rest
 *   wait for the next pass. A member whose pass is still running when the next sweep comes is not
 *   queued again, so a slow worker holds one lane for at most passBudgetMs while the others go on
 *   every intervalMs.
 * - What the sync keeps between passes (ids, titles, versions and reasons of refused, failing and
 *   uploading reports) is bounded text of its own (library-model.cjs ownLine and ownCopy), never a
 *   view into a worker's answer.
 * - A report version the library refuses (invalid, too large, over a quota, data the database
 *   cannot store, another member's id, AVIT) is remembered per scope and version and not fetched
 *   again; a quota refusal is retried after quotaRetryMs or after a report of that scope is deleted
 *   (released). While a member or the library is at its report-count quota, reports the library
 *   does not hold yet are not fetched at all (none could fit); updates of reports it holds still
 *   are. A byte or finding quota refuses only the report that does not fit: smaller ones listed
 *   after it are still fetched and published, at most quotaProbesPerPass new reports a pass until
 *   quotaRetryMs has passed or a report of the scope is deleted (the rest wait for the next pass),
 *   so a worker cannot make the gateway download report after report that cannot fit.
 * - A version that fails (timeout, bad answer, a file that changed while it was copied) is retried by
 *   the next pass, then after retryBaseMs, doubling up to retryMaxMs. Any other library error ends the
 *   pass (the library is down: the next pass retries every report), unless the library marks it
 *   perReport: a failure of that report's own calls (the team library's upload or publish of it timed
 *   out or failed), which is counted against the report like a worker's and the pass goes on. Two
 *   such reports in a row end the pass all the same: that is more likely the library than the reports.
 * - exclusive(userId, work) runs work on the member's chain, after any sync of theirs in flight and
 *   before the next (the team library's sweep of unused files, which must not race a publish).
 * - unpublished(user) lists the signed-in member's own refused and repeatedly failing reports: "Not
 *   published: …" for a report the library does not hold, "Not updated: …" for a new version of one
 *   it holds (it still lists the earlier version).
 * - Every failure is logged with the member's profile id and the report id, never a path or token.
 */
function createLibrarySync({
  library,
  workers,
  fetchJson = workerJson,
  fetchBinary = workerFetch,
  canPublish = () => true,
  now = Date.now,
  log = message => console.error(message),
  ...options
} = {}) {
  if (typeof library?.upsert !== 'function' || typeof library.versions !== 'function')
    throw new TypeError('The library sync needs a report library');
  const settings = { ...DEFAULTS, ...options };
  const supported =
    typeof workers?.leaseIfReady === 'function' && typeof workers.runningIds === 'function';
  const members = new Map();
  const controller = new AbortController();
  /** The periodic sweep: members waiting for a lane ({ id, done }), and id → its sweep's promise. */
  const queue = [];
  const swept = new Map();
  let timer = null,
    closed = false,
    lanes = 0;

  function member(id) {
    let entry = members.get(id);
    if (!entry) {
      entry = {
        chain: Promise.resolve(),
        lastStarted: -Infinity,
        lastUrgent: -Infinity,
        pending: null,
        /**
         * id → { scope, version, title, reason, code, held, at, retryAt } (retryAt null: for good;
         * held: the library holds an earlier version).
         */
        refused: new Map(),
        /** id → { scope, version, title, reason, count, held, at, retryAt }. */
        failures: new Map(),
        /**
         * { scope, until, error } while the member or scope is at a report-count quota (error: the
         * refusal), so no new report can fit.
         */
        quotaFull: null,
        /** { scope, until } after a byte or finding quota refused a report of the member. */
        quotaTight: null,
        /** id → { scope, since } of reports whose published version has an upload in flight. */
        inFlight: new Map(),
        /** The trailing pass waiting for its time, joined by refreshes until it starts. */
        soon: null,
      };
      members.set(id, entry);
    }
    return entry;
  }

  /** Runs work after the member's earlier sync or deletion, whatever its outcome. */
  function serialized(id, work) {
    const entry = member(id);
    const result = entry.chain.then(() => (closed ? { skipped: 'closed' } : work()));
    entry.chain = result.catch(() => {});
    return result;
  }

  const request = { signal: controller.signal, timeoutMs: settings.timeoutMs };

  function tooLarge() {
    return new LibraryRejection(
      `Not published: the report is too large for the library (its findings come to more than ${sizeText(settings.reportBytes)}). It stays in your own Workbench; import the scan in smaller parts to share it.`,
      'library_report_too_large',
    );
  }

  async function publishOne(context, worker, id, version, entry, call) {
    const { user, scope, owner } = context;
    const base = `/internal/library/report/${encodeURIComponent(id)}`;
    let payload;
    try {
      payload = await fetchJson(worker, base, { ...call(), maxBytes: settings.reportBytes });
    } catch (error) {
      // Larger than the library takes: the same version would be too large on every pass.
      if (error.code === 'worker_response_too_large') throw tooLarge();
      throw error;
    }
    const report = normalizePublishedReport(payload?.report, id);
    context.title ||= ownLine(report.title, UNPUBLISHED.title);
    const artifacts = {};
    for (const format of FORMATS) {
      const described = artifactMetadata(payload?.artifacts, format);
      if (!described) {
        if (format === 'md') throw new LibraryRejection('The report has no Markdown file');
        continue;
      }
      if (described.size > settings.maxArtifactBytes) {
        const message = `the ${FORMAT_NAMES[format]} file is ${described.size} bytes, over the ${settings.maxArtifactBytes} byte limit`;
        if (format === 'md')
          throw new LibraryRejection(`Not published: ${message}`, 'library_artifact_too_large');
        log(
          `Report library: report ${id} of profile ${user.id} is published without its ${FORMAT_NAMES[format]} file: ${message}.`,
        );
        continue;
      }
      let file;
      try {
        file = await fetchBinary(worker, `${base}/${format}`, {
          ...call(),
          maxBytes: Math.max(1, described.size),
        });
      } catch (error) {
        if (error.code === 'worker_not_found' && format !== 'md') continue;
        throw error;
      }
      // A file that changed between the description and the download is fetched again next time.
      if (file.body.length !== described.size)
        throw changedWhileCopied(`the ${FORMAT_NAMES[format]} file changed while it was copied`);
      if (
        described.sha256 &&
        crypto.createHash('sha256').update(file.body).digest('hex') !== described.sha256
      )
        throw changedWhileCopied(`the ${FORMAT_NAMES[format]} file does not match its checksum`);
      artifacts[format] = file.body;
    }
    const result = await library.upsert(scope, owner, report, artifacts);
    entry.refused.delete(id);
    entry.failures.delete(id);
    if (result.status === 'published' && UPLOAD_IN_FLIGHT.has(report.upload?.state)) {
      const watched = entry.inFlight.get(id);
      entry.inFlight.set(ownCopy(id), {
        scope,
        since: watched?.scope === scope ? watched.since : now(),
      });
    } else entry.inFlight.delete(id);
    return { ...result, version };
  }

  /**
   * What a refusal or failure keeps of report id's version (item: its manifest entry with held, whether
   * the library holds an earlier version) and of the error: strings of their own, so an entry kept
   * pass after pass never holds a worker's answer.
   */
  function remember(map, scope, item, title, error, fields) {
    map.set(ownCopy(item.id), {
      scope,
      version: ownCopy(item.version),
      title: ownLine(title, UNPUBLISHED.title),
      reason: ownLine(error.message, UNPUBLISHED.reason),
      held: item.held === true,
      at: now(),
      ...fields,
    });
  }

  /** Remembers that the version of report item.id was refused (until retryAt, or for good when null). */
  function refuse(entry, scope, item, title, error, retryAt = null) {
    entry.failures.delete(item.id);
    entry.inFlight.delete(item.id);
    remember(entry.refused, scope, item, title, error, { code: error.code, retryAt });
  }

  /** Counts a failure of the version of report item.id and sets when the next pass may try it again. */
  function fail(entry, scope, item, title, error) {
    const previous = entry.failures.get(item.id);
    const count =
      previous?.scope === scope && previous.version === item.version ? previous.count + 1 : 1;
    // The first failure is retried by the next pass; each further one waits twice as long.
    const wait =
      count < 2 ? 0 : Math.min(settings.retryMaxMs, settings.retryBaseMs * 2 ** (count - 2));
    // A quota refusal that was due again and failed this time is now a failure, not both.
    entry.refused.delete(item.id);
    remember(entry.failures, scope, item, title, error, { count, retryAt: now() + wait });
  }

  /** Whether version of report id stays refused now (a due quota refusal is tried again). */
  function stillRefused(entry, scope, id, version) {
    const refusal = entry.refused.get(id);
    if (!refusal) return false;
    if (refusal.scope !== scope || refusal.version !== version) {
      entry.refused.delete(id);
      return false;
    }
    return refusal.retryAt === null || now() < refusal.retryAt;
  }

  /** Whether version of report id failed recently enough to wait for a later pass. */
  function backingOff(entry, scope, id, version) {
    const failure = entry.failures.get(id);
    if (!failure) return false;
    if (failure.scope !== scope || failure.version !== version) {
      entry.failures.delete(id);
      return false;
    }
    return now() < failure.retryAt;
  }

  /**
   * Forgets refusals, failures and uploads in flight of reports the worker no longer lists or of
   * another scope.
   */
  function forgetGone(entry, scope, manifest) {
    for (const records of [entry.refused, entry.failures, entry.inFlight])
      for (const [id, record] of records)
        if (record.scope !== scope || !manifest.has(id)) records.delete(id);
    for (const name of ['quotaFull', 'quotaTight'])
      if (entry[name] && (entry[name].scope !== scope || now() >= entry[name].until))
        entry[name] = null;
  }

  /** One sync pass of user's worker. The caller holds the worker's lease (or the retirement slot). */
  async function syncWorker(user, worker) {
    const outcome = { published: 0, unchanged: 0, refused: 0, failed: 0, deferred: 0 };
    if (!(await canPublish(user))) return { ...outcome, skipped: 'not-permitted' };
    const scope = libraryScope(user);
    const owner = libraryOwner(user);
    const entry = member(user.id);
    // Each worker call is bounded by its own timeout and by what is left of the pass.
    const deadline = now() + settings.passBudgetMs;
    const call = () => ({
      signal: controller.signal,
      timeoutMs: Math.min(settings.timeoutMs, Math.max(1000, deadline - now())),
    });
    let manifest;
    try {
      manifest = manifestEntries(
        await fetchJson(worker, '/internal/library/manifest', {
          ...call(),
          maxBytes: settings.manifestBytes,
        }),
        settings.maxManifestEntries,
      );
    } catch (error) {
      // A worker image from before the shared library has no manifest: nothing to publish.
      if (error.code === 'worker_not_found') return { ...outcome, skipped: 'unsupported' };
      throw error;
    }
    forgetGone(entry, scope, manifest);
    const known = await library.versions(scope, user.id);
    const changed = [];
    for (const [id, item] of manifest) {
      const held = known.get(id);
      if (held === item.version || held === 'deleted') {
        entry.refused.delete(id);
        entry.failures.delete(id);
        if (held === 'deleted') entry.inFlight.delete(id);
        outcome.unchanged++;
      } else if (stillRefused(entry, scope, id, item.version)) outcome.refused++;
      else if (backingOff(entry, scope, id, item.version)) outcome.deferred++;
      else changed.push({ id, ...item, held: held !== undefined });
    }
    let probes = 0,
      ownFailures = 0;
    for (const [index, item] of changed.entries()) {
      if (closed || controller.signal.aborted) break;
      if (index >= settings.maxReportsPerPass || now() >= deadline) {
        outcome.deferred += changed.length - index;
        break;
      }
      const { id, version } = item;
      // At a report-count quota: a report the library does not hold yet would only be refused again.
      if (!item.held && entry.quotaFull) {
        refuse(entry, scope, item, item.title, entry.quotaFull.error, entry.quotaFull.until);
        outcome.refused++;
        continue;
      }
      // Near a byte or finding quota: a few new reports a pass are tried, the rest wait.
      if (!item.held && entry.quotaTight && probes++ >= settings.quotaProbesPerPass) {
        outcome.deferred++;
        continue;
      }
      const context = { user, scope, owner, title: item.title };
      try {
        const result = await publishOne(context, worker, id, version, entry, call);
        if (result.status === 'published') outcome.published++;
        else outcome.unchanged++;
        ownFailures = 0;
      } catch (error) {
        if (error.code === 'worker_aborted') break;
        if (error.code === 'worker_not_found') {
          // Deleted in the worker after its manifest was read.
          outcome.unchanged++;
          continue;
        }
        // A data error (SQLSTATE class 22) is this report's, not a database outage.
        const refusal = error.rejected ? error : isDataError(error) ? dataRejection(error) : null;
        // A library (database) failure ends the pass: the next pass retries every report. A failure
        // the library marks perReport (this report's own call timed out or failed) is this report's.
        const own = !refusal && error.perReport === true;
        if (!refusal && !own && !String(error.code || '').startsWith('worker_')) throw error;
        ownFailures = own ? ownFailures + 1 : 0;
        if (refusal?.code === QUOTA_CODE) {
          const until = now() + settings.quotaRetryMs;
          // No new report fits a full report-count quota; a smaller one may fit a byte or finding
          // quota, so only this report waits.
          if (COUNT_QUOTAS.has(refusal.quota)) entry.quotaFull = { scope, until, error: refusal };
          else entry.quotaTight = { scope, until };
          refuse(entry, scope, item, context.title, refusal, until);
          outcome.refused++;
        } else if (refusal) {
          refuse(entry, scope, item, context.title, refusal);
          outcome.refused++;
        } else {
          fail(entry, scope, item, context.title, error);
          outcome.failed++;
        }
        log(
          `Report library: report ${id} of profile ${user.id} was not published: ${(refusal || error).message}`,
        );
        // Two reports in a row failing on their own calls is more likely the library than the
        // reports (an outage that answers 5xx or nothing): the pass ends, as for a library failure.
        if (ownFailures >= OWN_FAILURES_PER_PASS) throw error;
      }
    }
    return outcome;
  }

  async function syncLeased(id, sessionUser) {
    const lease = workers.leaseIfReady(id);
    if (!lease) return { skipped: 'not-running' };
    try {
      const user = sessionUser || lease.user;
      if (user?.id !== id) return { skipped: 'unknown-member' };
      return await syncWorker(user, lease.worker);
    } finally {
      lease.release();
    }
  }

  /**
   * Starts (or joins) a sync of the member's worker if it is already running. Throttled to one start
   * every throttleMs unless force. Never rejects: a failure is logged and answered as { failed }.
   */
  function syncMember(id, sessionUser, { force = false } = {}) {
    if (!supported || closed) return Promise.resolve({ skipped: 'unsupported' });
    const entry = member(id);
    if (entry.pending) return entry.pending;
    if (!force && now() - entry.lastStarted < settings.throttleMs)
      return Promise.resolve({ skipped: 'throttled' });
    entry.lastStarted = now();
    const run = serialized(id, () => syncLeased(id, sessionUser))
      .catch(error => {
        // close() stopped it: the next gateway syncs this member again.
        if (error.code === 'worker_aborted') return { skipped: 'closed' };
        log(`Report library: the reports of profile ${id} could not be synced: ${error.message}`);
        return { failed: true };
      })
      .finally(() => {
        if (entry.pending === run) entry.pending = null;
      });
    entry.pending = run;
    return run;
  }

  /**
   * For a request that names a report the library does not hold yet: once the pass in flight (which
   * may have read the manifest before the report existed) ends, one more pass, at most one every
   * urgentFloorMs, so such requests cannot hammer the worker.
   */
  async function syncUrgently(user) {
    const entry = member(user.id);
    if (entry.pending) await entry.pending;
    if (closed || now() - entry.lastUrgent < settings.urgentFloorMs)
      return entry.pending || { skipped: 'throttled' };
    entry.lastUrgent = now();
    return syncMember(user.id, user, { force: true });
  }

  /** Resolves after ms (at once when ms <= 0), or as soon as the sync is closed. */
  function pause(ms) {
    if (!(ms > 0) || closed) return Promise.resolve();
    return new Promise(resolve => {
      const done = () => {
        clearTimeout(timer);
        controller.signal.removeEventListener('abort', done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      controller.signal.addEventListener('abort', done);
    });
  }

  /**
   * One pass of the member's worker once any pass in flight has ended and floorMs has passed since
   * the last one started; every caller until it starts joins it, so the worker is read at most once
   * per floorMs however many requests come.
   */
  function syncSoon(user, floorMs) {
    const entry = member(user.id);
    if (!entry.soon) {
      const soon = (async () => {
        try {
          if (entry.pending) await entry.pending;
          await pause(entry.lastStarted + floorMs - now());
        } finally {
          if (entry.soon === soon) entry.soon = null;
        }
        return syncMember(user.id, user, { force: true });
      })();
      entry.soon = soon;
    }
    return entry.soon;
  }

  /** Whether a report of the member had an upload in flight at its last pass, recently enough. */
  function watchingUpload(entry) {
    for (const watched of entry.inFlight.values())
      if (now() - watched.since < settings.uploadWatchMs) return true;
    return false;
  }

  /**
   * Before an answer: sync the session user's running worker, waiting at most waitMs. urgent: the
   * request names a report the library does not hold yet (see syncUrgently). While an upload of the
   * member is in flight the answer waits for a pass at most urgentFloorMs after the last one; a
   * throttled refresh otherwise answers at once and leaves a trailing pass for the end of the window.
   */
  async function refresh(user, { urgent = false } = {}) {
    if (!supported || closed || !user?.id) return;
    const entry = member(user.id);
    let work;
    if (urgent) work = syncUrgently(user);
    else if (watchingUpload(entry)) work = syncSoon(user, settings.urgentFloorMs);
    else if (!entry.pending && now() - entry.lastStarted < settings.throttleMs) {
      // Throttled: answer from the library as it is; the trailing pass catches up after the window.
      syncSoon(user, settings.throttleMs).catch(() => {});
      return;
    } else work = syncMember(user.id, user);
    await atMost(work, settings.waitMs);
  }

  /** Takes members off the sweep queue one at a time until it is empty (or the sync is closed). */
  async function sweepLane() {
    try {
      while (!closed && queue.length) {
        const { id, done } = queue.shift();
        try {
          await syncMember(id);
        } finally {
          swept.delete(id);
          done();
        }
      }
    } finally {
      lanes--;
    }
  }

  /**
   * Syncs every running worker, sweepConcurrency members at a time; resolves once each has been
   * synced. A member still queued or syncing from an earlier sweep is not queued again (this sweep
   * waits for that sync), so a member whose pass takes its whole budget holds one lane, never the
   * next sweep: the other lanes keep syncing everyone else every intervalMs.
   */
  function syncRunning() {
    if (!supported || closed) return Promise.resolve();
    const runs = [];
    for (const id of workers.runningIds()) {
      let run = swept.get(id);
      if (!run) {
        run = new Promise(done => queue.push({ id, done }));
        swept.set(id, run);
      }
      runs.push(run);
    }
    while (lanes < Math.max(1, settings.sweepConcurrency) && queue.length) {
      lanes++;
      sweepLane().catch(error => log(`Report library: the periodic sync failed: ${error.message}`));
    }
    return Promise.all(runs).then(() => {});
  }

  /**
   * The signed-in member's own reports the library refused or could not copy repeatedly, newest
   * first: [{ id, title, reason }], at most 20. Never another member's. The reason of a new version
   * of a report the library holds says "Not updated" (refusalReason), not "Not published".
   */
  function unpublished(user) {
    const entry = typeof user?.id === 'string' ? members.get(user.id) : null;
    if (!entry) return [];
    let scope;
    try {
      scope = libraryScope(user);
    } catch {
      return [];
    }
    const items = [];
    for (const [id, refusal] of entry.refused)
      if (refusal.scope === scope && !SILENT_CODES.has(refusal.code))
        items.push({ id, title: refusal.title, reason: refusalReason(refusal), at: refusal.at });
    for (const [id, failure] of entry.failures)
      if (failure.scope === scope && failure.count >= 2)
        items.push({
          id,
          title: failure.title,
          reason: `${failure.held ? 'Not updated' : 'Not published'} yet: ${lowerFirst(failure.reason)}. The library tries again later.`,
          at: failure.at,
        });
    return items
      .sort((a, b) => b.at - a.at || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      .slice(0, UNPUBLISHED.entries)
      .map(({ id, title, reason }) => ({
        id,
        title: line(title, UNPUBLISHED.title) || 'Untitled report',
        reason: line(reason, UNPUBLISHED.reason),
      }));
  }

  /**
   * A report of scope was deleted: every member over a quota there publishes again at their next
   * sync instead of waiting for quotaRetryMs.
   */
  function released(scope) {
    for (const entry of members.values()) {
      if (entry.quotaFull?.scope === scope) entry.quotaFull = null;
      if (entry.quotaTight?.scope === scope) entry.quotaTight = null;
      for (const refusal of entry.refused.values())
        if (refusal.scope === scope && refusal.code === QUOTA_CODE) refusal.retryAt = -Infinity;
    }
  }

  /**
   * profile-workers.cjs calls this with the user and worker it is about to retire for idleness; the
   * worker stays up until the returned promise settles (or the manager's own timeout).
   */
  function beforeRetire(user, worker) {
    if (closed || typeof user?.id !== 'string') return Promise.resolve();
    return serialized(user.id, () => syncWorker(user, worker)).catch(error =>
      log(
        `Report library: the reports of profile ${user.id} could not be synced before it stopped: ${error.message}`,
      ),
    );
  }

  /** Best effort: deletes the owner's own worker copy of a report, if that worker is running. */
  function deleteLocal(user, id) {
    if (!supported || closed || !REPORT_ID.test(String(id))) return Promise.resolve(false);
    return serialized(user.id, async () => {
      const lease = workers.leaseIfReady(user.id);
      if (!lease) return false;
      try {
        await fetchBinary(lease.worker, `/internal/library/report/${encodeURIComponent(id)}`, {
          ...request,
          method: 'DELETE',
          maxBytes: 64 * 1024,
        });
        return true;
      } finally {
        lease.release();
      }
    }).catch(error => {
      if (error.code === 'worker_not_found') return false;
      log(
        `Report library: profile ${user.id}'s own copy of report ${id} could not be deleted: ${error.message}`,
      );
      return false;
    });
  }

  function start() {
    if (!supported || closed || timer || !(settings.intervalMs > 0)) return;
    timer = setInterval(() => {
      syncRunning().catch(error =>
        log(`Report library: the periodic sync failed: ${error.message}`),
      );
    }, settings.intervalMs);
    timer.unref?.();
  }

  /** Stops the timer, aborts worker calls in flight and waits (bounded) for running syncs. */
  async function close() {
    if (closed) return;
    closed = true;
    if (timer) clearInterval(timer);
    controller.abort();
    // Members still waiting for a sweep lane are not synced; their sweep settles now.
    for (const { id, done } of queue.splice(0)) {
      swept.delete(id);
      done();
    }
    await atMost(
      Promise.allSettled([...members.values()].map(entry => entry.chain)),
      settings.closeWaitMs,
    );
  }

  /**
   * Runs work on the member's chain: after their sync in flight, before the next one. Once closed it
   * is not run ({ skipped: 'closed' }); a failure of work rejects (the chain goes on).
   */
  function exclusive(id, work) {
    if (typeof id !== 'string' || !id)
      return Promise.reject(new TypeError('exclusive needs an id'));
    return serialized(id, work);
  }

  return {
    refresh,
    syncMember,
    syncRunning,
    syncWorker,
    beforeRetire,
    deleteLocal,
    exclusive,
    unpublished,
    released,
    start,
    close,
  };
}

module.exports = { createLibrarySync, SYNC_DEFAULTS: DEFAULTS, UNPUBLISHED };
