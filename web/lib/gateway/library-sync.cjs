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
} = require('../data/library-model.cjs');
const { workerFetch, workerJson } = require('./worker-fetch.cjs');

const DEFAULTS = Object.freeze({
  throttleMs: 15_000,
  intervalMs: 60_000,
  waitMs: 4000,
  closeWaitMs: 5000,
  maxReportsPerPass: 50,
  maxManifestEntries: 10_000,
  maxArtifactBytes: 32 * 1024 * 1024,
  manifestBytes: 4 * 1024 * 1024,
  reportBytes: 16 * 1024 * 1024,
  timeoutMs: 30_000,
});

/** Settles with work, or after ms when work is slower; the timer never outlives the race. */
async function atMost(work, ms) {
  let timer;
  try {
    await Promise.race([
      work,
      new Promise(resolve => {
        timer = setTimeout(resolve, ms);
        timer.unref?.();
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function changedWhileCopied(message) {
  return Object.assign(new Error(message), { code: 'worker_changed' });
}

function manifestEntries(value, max) {
  if (!value || typeof value !== 'object' || !Array.isArray(value.reports))
    throw new LibraryRejection('The profile sent an invalid report manifest');
  const entries = new Map();
  for (const item of value.reports.slice(0, max)) {
    const version =
      typeof item?.version === 'string' || typeof item?.version === 'number'
        ? String(item.version).slice(0, 128)
        : '';
    if (typeof item?.id === 'string' && REPORT_ID.test(item.id) && version)
      entries.set(item.id, version);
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

/**
 * Copies signed-in members' reports from their profile workers into the shared report library.
 *
 * The gateway pulls (workers cannot reach it): GET /internal/library/manifest lists { id, version };
 * each report whose version the library does not hold is fetched with its files and upserted with
 * the scope and owner of the gateway's session user, never anything the worker says about either.
 *
 * - A worker is never started to sync: workers.leaseIfReady(userId) leases only a running one.
 * - Syncs of one member run one at a time; refresh() (before list, findings and facets) starts at
 *   most one every throttleMs per member and waits at most waitMs for it.
 * - start() syncs every running worker each intervalMs; beforeRetire(user, worker) syncs a worker that
 *   is about to be retired for idleness.
 * - Reports a worker sends that are refused (invalid, too large, AVIT, another member's id) are
 *   remembered per version and not fetched again.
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
  let timer = null,
    closed = false,
    sweeping = null;

  function member(id) {
    let entry = members.get(id);
    if (!entry) {
      entry = {
        chain: Promise.resolve(),
        lastStarted: -Infinity,
        pending: null,
        refused: new Map(),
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

  async function publishOne(user, scope, owner, worker, id, version, entry) {
    const base = `/internal/library/report/${encodeURIComponent(id)}`;
    const payload = await fetchJson(worker, base, { ...request, maxBytes: settings.reportBytes });
    const report = normalizePublishedReport(payload?.report, id);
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
          ...request,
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
    return { ...result, version };
  }

  /** One sync pass of user's worker. The caller holds the worker's lease (or the retirement slot). */
  async function syncWorker(user, worker) {
    const outcome = { published: 0, unchanged: 0, refused: 0, failed: 0, deferred: 0 };
    if (!(await canPublish(user))) return { ...outcome, skipped: 'not-permitted' };
    const scope = libraryScope(user);
    const owner = libraryOwner(user);
    const entry = member(user.id);
    let manifest;
    try {
      manifest = manifestEntries(
        await fetchJson(worker, '/internal/library/manifest', {
          ...request,
          maxBytes: settings.manifestBytes,
        }),
        settings.maxManifestEntries,
      );
    } catch (error) {
      // A worker image from before the shared library has no manifest: nothing to publish.
      if (error.code === 'worker_not_found') return { ...outcome, skipped: 'unsupported' };
      throw error;
    }
    const known = await library.versions(scope, user.id);
    const changed = [];
    for (const [id, version] of manifest) {
      const held = known.get(id);
      if (held === version || held === 'deleted') outcome.unchanged++;
      else if (entry.refused.get(id) === version) outcome.refused++;
      else changed.push([id, version]);
    }
    for (const [index, [id, version]] of changed.entries()) {
      if (closed || controller.signal.aborted) break;
      if (index >= settings.maxReportsPerPass) {
        outcome.deferred = changed.length - index;
        break;
      }
      try {
        const result = await publishOne(user, scope, owner, worker, id, version, entry);
        if (result.status === 'published') outcome.published++;
        else outcome.unchanged++;
      } catch (error) {
        if (error.code === 'worker_aborted') break;
        if (error.code === 'worker_not_found') {
          // Deleted in the worker after its manifest was read.
          outcome.unchanged++;
          continue;
        }
        // A library (database) failure ends the pass: the next pass retries every report.
        if (!error.rejected && !String(error.code || '').startsWith('worker_')) throw error;
        if (error.rejected) {
          entry.refused.set(id, version);
          outcome.refused++;
        } else outcome.failed++;
        log(
          `Report library: report ${id} of profile ${user.id} was not published: ${error.message}`,
        );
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

  /** Before a list answer: sync the session user's running worker, waiting at most waitMs. */
  async function refresh(user) {
    if (!supported || closed || !user?.id) return;
    await atMost(syncMember(user.id, user), settings.waitMs);
  }

  /** Syncs every running worker, one member after another. */
  function syncRunning() {
    if (!supported || closed) return Promise.resolve();
    if (!sweeping)
      sweeping = (async () => {
        for (const id of workers.runningIds()) {
          if (closed) break;
          await syncMember(id);
        }
      })().finally(() => {
        sweeping = null;
      });
    return sweeping;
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
    await atMost(
      Promise.allSettled([...members.values()].map(entry => entry.chain)),
      settings.closeWaitMs,
    );
  }

  return { refresh, syncMember, syncRunning, syncWorker, beforeRetire, deleteLocal, start, close };
}

module.exports = { createLibrarySync, SYNC_DEFAULTS: DEFAULTS };
