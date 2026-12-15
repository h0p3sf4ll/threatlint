'use strict';

/**
 * Publishes the signed-in member's reports to the team's shared library with the web gateway's own
 * sync (gateway/library-sync.cjs), unchanged: the member is its only "worker", and the worker calls
 * are in-process calls to this Workbench's local library (lib/report-library.cjs).
 *
 *   library     the Supabase repository (repository.cjs): upsert, versions
 *   workers     one member: leaseIfReady(uid) leases this Workbench only while the member is active
 *               (signed in, a member, consent answered); runningIds() is [uid] then, else []
 *   fetchJson   /internal/library/manifest is localLibrary.manifest({ since: shareFrom }), so a
 *               report saved before the consent is shared only when the member said so;
 *               /internal/library/report/:id is localLibrary.published(id)
 *   fetchBinary /internal/library/report/:id/:format reads localLibrary.bytes(id, format).path
 *   canPublish  active()
 *   user        { id: uid, name, email, company: { organizationId: 'org_shared' } }, so libraryScope
 *               is org:org_shared and libraryOwner the member
 *
 * A 404 of the local library is worker_not_found, an answer over maxBytes worker_response_too_large,
 * anything else worker_failed: the codes library-sync.cjs reads from a worker. Everything else (AVIT
 * reports never listed, refusals remembered per version, unpublished reasons, quota probes, retry
 * back-off, refresh throttling and urgent passes) is library-sync.cjs's.
 *
 * Passes run:
 * - after changed() (a saved report or a scan import), debounced (debounceMs); the pass is repeated
 *   (at most twice more) when the one it joined read the manifest before the change;
 * - every intervalMs, with the membership re-read every membershipMs (each interval while the
 *   sign-in has no membership answer yet) and the stale-object sweep every sweepMs;
 * - when the member becomes active (signed in and consent answered), and on syncNow().
 * The outcome of the last complete pass is lastSync() ({ at, published, unchanged, refused, failed }).
 * Nothing runs before start(); close() stops the timers and waits (bounded) for a pass in flight.
 */
const fs = require('node:fs');
const { HttpError } = require('../http.cjs');
const { createLibrarySync } = require('../gateway/library-sync.cjs');
const { SCOPE } = require('./repository.cjs');
const { SupabaseError } = require('./client.cjs');

const ORGANIZATION = 'org_shared';
/** The member's "worker": this Workbench. library-sync.cjs only hands it back to fetchJson/fetchBinary. */
const LOCAL = Object.freeze({ local: true });
const DEFAULTS = Object.freeze({
  debounceMs: 2000,
  intervalMs: 60_000,
  sweepMs: 10 * 60_000,
  membershipMs: 10 * 60_000,
});
/** Passes after a change: the first, and at most this many more when one joined an older pass. */
const CATCH_UP_PASSES = 3;
const MANIFEST = '/internal/library/manifest';
const REPORT = /^\/internal\/library\/report\/([^/]+)(?:\/([^/]+))?$/;

function workerError(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}
const notFound = () => workerError('Not found', 404, 'worker_not_found');
const tooLarge = () =>
  workerError('The report is larger than the library takes', 502, 'worker_response_too_large');
const stopped = () => workerError('The library sync was stopped', 503, 'worker_aborted');

/** A local library failure as library-sync.cjs reads a worker's: 404 is worker_not_found. */
function workerFailure(error) {
  if (typeof error?.code === 'string' && error.code.startsWith('worker_')) return error;
  if (error?.status === 404 || error?.code === 'ENOENT') return notFound();
  return workerError('This Workbench could not read the report', 502, 'worker_failed');
}

/** The id and format of an /internal/library/report path, or null. */
function reportPath(pathname) {
  const match = REPORT.exec(String(pathname));
  if (!match) return null;
  try {
    return {
      id: decodeURIComponent(match[1]),
      format: match[2] === undefined ? null : decodeURIComponent(match[2]),
    };
  } catch {
    return null;
  }
}

/** Why an error happened, for a log line: its kind and code, never a token or a body. */
function reasonOf(error) {
  return [error?.kind, error?.code].filter(Boolean).join(' ') || error?.message || 'error';
}

function createSharedPublisher({
  session,
  repository,
  localLibrary,
  now = Date.now,
  log = message => console.error(message),
  timings = {},
  syncOptions = {},
} = {}) {
  if (typeof session?.member !== 'function' || typeof session.status !== 'function')
    throw new TypeError('The shared library publisher needs the member session');
  if (typeof repository?.upsert !== 'function')
    throw new TypeError('The shared library publisher needs the Supabase repository');
  if (typeof localLibrary?.manifest !== 'function')
    throw new TypeError('The shared library publisher needs the local report library');
  const settings = { ...DEFAULTS, ...timings };
  /** Changes seen (changed()), and how many of them the last manifest read already included. */
  let changes = 0,
    included = 0;
  let lastSync = null,
    lastSweep = -Infinity,
    lastMembership = -Infinity,
    wasActive = false;
  let debounce = null,
    interval = null,
    unsubscribe = null,
    started = false,
    closed = false;
  /** The catch-up in flight (changed(), syncNow(), an interval or becoming active), joined by the rest. */
  let catchingUp = null;
  let membershipCheck = null;

  /** The signed-in member as library-sync.cjs's session user, or null. */
  function user() {
    const member = session.member();
    if (!member) return null;
    return {
      id: member.id,
      name: member.name,
      displayName: member.name,
      email: member.email,
      company: { organizationId: ORGANIZATION },
    };
  }

  /** Signed in as a member, with the consent question answered. */
  function active() {
    return !closed && session.status().active === true && Boolean(session.member());
  }

  /**
   * The repository's viewer: the member and this installation. Signed out meanwhile (a refresh the
   * project refused ends the session in the middle of a request), it is the session's own signed_out
   * error, as every other step of a shared call answers it.
   */
  function viewer() {
    const member = session.member();
    if (!member?.id)
      throw new SupabaseError('unavailable', 'signed_out', 'Not signed in to the shared library');
    return { id: member.id, origin: session.origin() };
  }

  const workers = {
    leaseIfReady(id) {
      const current = user();
      if (!current || current.id !== id || !active()) return null;
      return { worker: LOCAL, user: current, release() {} };
    },
    runningIds() {
      const current = user();
      return current && active() ? [current.id] : [];
    },
  };

  async function fetchJson(_worker, pathname, { maxBytes = Infinity, signal } = {}) {
    if (signal?.aborted) throw stopped();
    let value;
    try {
      if (pathname === MANIFEST) {
        const since = session.shareFrom();
        included = changes;
        // Unanswered consent shares nothing (canPublish refuses first; this is the second lock).
        value = Number.isFinite(since) ? localLibrary.manifest({ since }) : { reports: [] };
      } else {
        const target = reportPath(pathname);
        if (!target || target.format !== null) throw notFound();
        value = localLibrary.published(target.id);
      }
    } catch (error) {
      throw workerFailure(error);
    }
    // The answer as the gateway would read it from a worker: JSON, and no larger than it takes.
    const text = JSON.stringify(value);
    if (Buffer.byteLength(text, 'utf8') > maxBytes) throw tooLarge();
    return JSON.parse(text);
  }

  async function fetchBinary(
    _worker,
    pathname,
    { method = 'GET', maxBytes = Infinity, signal } = {},
  ) {
    if (signal?.aborted) throw stopped();
    const target = reportPath(pathname);
    if (!target) throw notFound();
    if (method === 'DELETE') {
      if (target.format !== null) throw notFound();
      try {
        localLibrary.remove(target.id);
      } catch (error) {
        throw workerFailure(error);
      }
      return { status: 200, contentType: 'application/json', body: Buffer.from('{"ok":true}') };
    }
    if (target.format === null) throw notFound();
    let body, contentType;
    try {
      const file = localLibrary.bytes(target.id, target.format);
      contentType = file.contentType;
      const { size } = await fs.promises.stat(file.path);
      if (size > maxBytes) throw tooLarge();
      body = await fs.promises.readFile(file.path);
    } catch (error) {
      throw workerFailure(error);
    }
    if (body.length > maxBytes) throw tooLarge();
    return { status: 200, contentType, body };
  }

  const sync = createLibrarySync({
    library: repository,
    workers,
    fetchJson,
    fetchBinary,
    canPublish: () => active(),
    now,
    log,
    ...syncOptions,
  });

  /** Keeps the outcome of a complete pass for the status answer. */
  function record(outcome) {
    if (!outcome || typeof outcome.published !== 'number') return;
    lastSync = {
      at: now(),
      published: outcome.published,
      unchanged: outcome.unchanged,
      refused: outcome.refused,
      failed: outcome.failed,
    };
  }

  /** Re-reads membership when it is due (force: now); a failure is logged and tried again later. */
  function checkMembership(force = false) {
    if (closed || membershipCheck) return membershipCheck || Promise.resolve();
    const { state } = session.status();
    if (state !== 'signed_in' && state !== 'not_member') return Promise.resolve();
    const unknown = state === 'signed_in' && !session.member();
    if (!force && !unknown && now() - lastMembership < settings.membershipMs)
      return Promise.resolve();
    lastMembership = now();
    membershipCheck = Promise.resolve()
      .then(() => session.checkMembership())
      .catch(error => log(`Shared library: membership could not be checked (${reasonOf(error)}).`))
      .finally(() => {
        membershipCheck = null;
      });
    return membershipCheck;
  }

  /** Removes the member's stale objects at most every sweepMs; failures are logged. */
  async function sweepIfDue() {
    if (closed || !active() || now() - lastSweep < settings.sweepMs) return;
    lastSweep = now();
    try {
      const removed = await repository.sweep();
      if (removed) log(`Shared library: ${removed} stale file(s) were removed.`);
    } catch (error) {
      log(`Shared library: stale files could not be removed yet (${reasonOf(error)}).`);
    }
  }

  /**
   * Passes until one has read the manifest after the last change (at most CATCH_UP_PASSES): a pass
   * already in flight, which this joins, may have read it before. Never rejects.
   */
  function catchUp() {
    if (catchingUp) return catchingUp;
    catchingUp = (async () => {
      let outcome = null;
      for (let pass = 0; pass < CATCH_UP_PASSES && active(); pass++) {
        const current = user();
        const wanted = changes;
        outcome = await sync.syncMember(current.id, current, { force: true });
        record(outcome);
        if (included >= wanted || outcome?.skipped || outcome?.failed) break;
      }
      await sweepIfDue();
      return outcome;
    })()
      .catch(error => {
        log(`Shared library: the reports could not be published (${reasonOf(error)}).`);
        return { failed: true };
      })
      .finally(() => {
        catchingUp = null;
      });
    return catchingUp;
  }

  /** A report was saved or changed: a pass after debounceMs of quiet. */
  function changed() {
    changes++;
    if (!started || closed || !active()) return;
    if (debounce) clearTimeout(debounce);
    debounce = setTimeout(() => {
      debounce = null;
      void catchUp();
    }, settings.debounceMs);
    debounce.unref?.();
  }

  /** POST /api/shared-library/sync: a pass now (not awaited by the route). */
  function syncNow() {
    changes++;
    if (!started || closed || !active()) return Promise.resolve(null);
    return catchUp();
  }

  async function tick() {
    if (closed) return;
    await checkMembership();
    if (active()) await catchUp();
  }

  /** Session changes: becoming active starts a pass; signing out forgets the last pass. */
  function onStatus(status) {
    if (status.state === 'signed_out' || status.state === 'code_sent') lastSync = null;
    const isActive = status.active === true;
    if (isActive && !wasActive) changed();
    wasActive = isActive;
  }

  /** Reads the saved sign-in, checks membership, then starts the interval and the first pass. */
  async function start() {
    if (started || closed) return;
    started = true;
    unsubscribe = session.onChange(onStatus);
    interval = setInterval(() => void tick(), settings.intervalMs);
    interval.unref?.();
    try {
      await session.load();
    } catch (error) {
      log(`Shared library: the saved sign-in could not be read (${reasonOf(error)}).`);
    }
    await checkMembership(true);
    wasActive = active();
    if (wasActive) changed();
  }

  async function close() {
    if (closed) return;
    closed = true;
    if (debounce) clearTimeout(debounce);
    if (interval) clearInterval(interval);
    debounce = interval = null;
    unsubscribe?.();
    await sync.close();
  }

  return {
    active,
    user,
    viewer,
    repository,
    /** Before a library answer: a bounded pass (gateway refreshFor); urgent for an id not held yet. */
    refresh: ({ urgent = false } = {}) => {
      const current = user();
      return current && active() ? sync.refresh(current, { urgent }) : Promise.resolve();
    },
    /** Whether the shared library holds a live report with this id. */
    holds: id => repository.exists(SCOPE, id),
    unpublished: () => sync.unpublished(user()),
    released: () => sync.released(SCOPE),
    lastSync: () => (lastSync ? { ...lastSync } : null),
    changed,
    syncNow,
    start,
    close,
  };
}

module.exports = { createSharedPublisher, PUBLISHER_DEFAULTS: DEFAULTS, ORGANIZATION };
