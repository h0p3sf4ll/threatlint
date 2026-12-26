'use strict';

/**
 * Publishes the signed-in member's reports to the team's shared library with the web gateway's own
 * sync (gateway/library-sync.cjs), unchanged: the member is its only "worker", and the worker calls
 * are in-process calls to this Workbench's local library (lib/report-library.cjs).
 *
 * Where to is a target (publish-target.cjs): the members' library of migration 0001, which the next
 * part describes, or the organizations of a 0004 project, which the last part does.
 *
 *   library     the Supabase repository (repository.cjs): upsert, versions
 *   workers     one member: leaseIfReady(uid) leases this Workbench only while the member is active
 *               (signed in, a member, consent answered); runningIds() is [uid] then, else []
 *   fetchJson   /internal/library/manifest is localLibrary.manifest({ since: shareFrom, also }),
 *               so a report saved before the consent is shared only when the member said so; also
 *               is what the team library holds for the member (below), so a report saved earlier
 *               that they did share keeps being published in its later versions;
 *               /internal/library/report/:id is localLibrary.published(id)
 *   fetchBinary /internal/library/report/:id/:format reads localLibrary.bytes(id, format).path
 *   canPublish  publishing(): signed in, a member, consent answered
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
 *   (at most twice more) when the one it joined read the manifest before the change, and a change
 *   made while the catch-up sweeps gets passes once the sweep is done;
 * - every intervalMs, with the membership re-read every membershipMs (each interval while the
 *   sign-in has no membership answer yet; a GitHub sign-in on a 0004 project, status membership
 *   'none', has none to wait for, so its sync_me runs every membershipMs only) and the stale-object sweep
 *   every sweepMs, on the member's sync chain (library-sync exclusive()) so it never runs beside a
 *   pass of theirs;
 * - when the member becomes active (signed in and consent answered), when the consent is widened to
 *   reports saved earlier, and on syncNow().
 * The outcome of the last complete pass to the team library is lastSync() ({ at, published, unchanged, refused, failed }).
 * unshared() counts the reports saved here before "share only new reports" was answered, or before
 * the member's latest sign-in, that the team library does not hold for them: they are never
 * published, so the switch says why the team library does not list them. A report the member
 * shared earlier (before signing out and in again, say) is listed there already and never counted:
 * the last read of the member's versions (each pass makes one) says which those are; until the first
 * one, every report saved before is counted. On a store someone else has used (the session's status
 * restricted) it is always 0: those reports can never be shared from it.
 * Such a report shared earlier is still the member's in the team library, so the manifest keeps
 * listing it (a later version, with a PDF made since or a finding edited, is published as at any
 * other time): a new sign-in narrows what is shared next, never what was shared. A pass reads the
 * member's versions before its manifest when no pass has read them yet for this member and reports
 * saved before shareFrom are here, so the first pass after a launch or a sign-in already lists them.
 * On a 0004 project (organizations given, and the stored sign-in's schema):
 * - Reading and publishing are apart. reading() is that an organization is open. Reports go to every
 *   organization the person may write to (organizations.cjs mayDeliver()), open or not, one pass after
 *   the other, each only when a report stamped for that person and organization is not there yet, or
 *   has changed since.
 * - A pass keeps the target it was leased with. Its manifest lists only the reports with that stamp,
 *   and the stamp of each is read again right before its upload. A switch changes nothing for it; a
 *   new sign-in, a lost membership, a viewer's role or a suspension ends it with worker_aborted, and
 *   nothing is held against a report.
 * - A report is never delivered and deleted at once (inTurn()): one that is on its way when it is
 *   deleted would otherwise arrive afterwards and stay. Only that report waits, never its pass: the
 *   upload finds it gone from this computer, and the pass goes on with the next one.
 * - What a library holds, as each pass reads and publishes it, is kept in the reports
 *   (report-library.cjs markDelivered()), so what waits here is known without asking the project.
 *   waiting() answers it for the page: [{ id, name|null, count, reason }], one for each organization
 *   the signed-in person has undelivered reports for. reason: 'not_member' (removed, left, or invited
 *   again), 'paused' (GitHub does not confirm the membership now), 'viewer', 'suspended', 'full' (a
 *   quota refused one), 'refused' (its library takes none of them), 'offline', or 'sending': they go
 *   with one of the next passes.
 * - Passes start whenever anything about the organizations changes (organizations.onChange), beside
 *   changed(), syncNow() and the interval.
 * - A publish refused as suspended or forbidden makes organizations.deliveryRefused read what is true
 *   now. not_member goes to organizations.lostAccess through the repository's onNotMember.
 * - The sweep does not need publishing, nor an organization that is open, only one that is not paused:
 *   files left behind count toward the person's limit for good. Each run cleans the open organization
 *   and one more, the one that waited longest, of those they are in and those they left
 *   (PersonRecord.left), each at most every sweepMs. One they left goes from that list once it has
 *   no stale file LEFT_MS later.
 * Nothing runs before start(); close() stops the timers and waits (each bounded by closeWaitMs) for
 * start()'s work, a membership check, a catch-up with its sweep, and the passes in flight.
 */
const fs = require('node:fs');
const { HttpError } = require('../http.cjs');
const { createLibrarySync, SYNC_DEFAULTS } = require('../gateway/library-sync.cjs');
const { SCOPE } = require('./repository.cjs');
const { createPublishTargets, passId, ORGANIZATION } = require('./publish-target.cjs');
const { SupabaseError } = require('./client.cjs');

const DEFAULTS = Object.freeze({
  debounceMs: 2000,
  intervalMs: 60_000,
  sweepMs: 10 * 60_000,
  membershipMs: 10 * 60_000,
  /** How long close() waits for each piece of work in flight (library-sync.cjs waits as long). */
  closeWaitMs: SYNC_DEFAULTS.closeWaitMs,
});
/** Passes after a change: the first, and at most this many more when one joined an older pass. */
const CATCH_UP_PASSES = 3;
/** Nothing is uploaded after a loss, and the project lists a stale file an hour after it was written. */
const LEFT_MS = 65 * 60_000;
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

/** Settles when work does, or after ms when it is slower; the timer never outlives the race. */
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

function createSharedPublisher({
  session,
  repository,
  localLibrary,
  organizations = null,
  organizationRepository = null,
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
  const targets = createPublishTargets({
    session,
    repository,
    localLibrary,
    organizations,
    organizationRepository,
  });
  /** Changes seen (changed()), and how many of them the last manifest of each place included. */
  let changes = 0;
  const included = new Map();
  /** The outcome of the last complete pass to the team library. */
  let lastSync = null;
  let lastSweep = -Infinity,
    lastMembership = -Infinity,
    wasActive = false;
  let debounce = null,
    interval = null,
    unsubscribe = null,
    unsubscribeOrganizations = null,
    started = false,
    closed = false;
  /** The catch-up in flight (changed(), syncNow(), an interval or becoming active), joined by the rest. */
  let catchingUp = null;
  let membershipCheck = null;
  /** start()'s work (the saved sign-in, the first membership check), awaited by close(). */
  let starting = null;
  /** The shareFrom of the last status seen: a consent widened later starts a pass. */
  let sharedFrom = null;
  /**
   * The ids of the reports the team library held for a member at the last read of their versions
   * (a pass's), and those published since: { memberId, ids }. Kept over a sign-out, so a member who
   * signs in again is not told that reports they shared are not shared. An organization's are kept in
   * the reports.
   */
  let held = null;
  /**
   * The versions heldEarlier read before a pass's manifest ({ scope, ownerId, known }), which that
   * pass's own read of them, right after the manifest, takes instead of asking the library again:
   * a pass asks the team library for them once, as it always did.
   */
  let prefetched = null;
  /** Why an organization's library refused reports, by id: 'full' (a quota) or 'refused'. */
  const refusals = new Map();
  /** While a delivery is written into the reports: that is no change to publish. */
  let noting = false;
  /** When each organization is next swept, by the sign-in and its id. */
  const swept = new Map();
  /** Work beside the passes that runs now (a sweep, a question), each at most once, by its name. */
  const beside = new Map();
  /** The last delivery or deletion of each report that has one now, by report id (inTurn()). */
  const turns = new Map();

  /** Who reads the library the page shows, as library-sync.cjs's session user, or null. */
  const user = () => targets.reading()?.user ?? null;

  /** Whether reports may be published now, to the team library or to any organization. */
  const publishing = () => !closed && targets.publishing().length > 0;

  /** The library is the team's: a 0001 member who publishes, or an organization that is open. */
  function reading() {
    const target = closed ? null : targets.reading();
    return target?.kind === 'organization' || target?.canPublish() === true;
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

  /** The target passes with this user.id may publish to now, or null. */
  const find = id => (closed ? null : targets.find(id));

  const workers = {
    leaseIfReady(id) {
      const target = find(id);
      // The "worker" is this Workbench: library-sync.cjs only hands it back to fetchJson/fetchBinary.
      return target && { worker: target, user: target.user, release() {} };
    },
    runningIds: () => (closed ? [] : targets.publishing().map(target => target.user.id)),
  };

  /** The library of the pass that publishes or reads versions as this owner in scope. */
  function passTarget(scope, ownerId) {
    const target = scope === SCOPE ? targets.members(ownerId) : find(ownerId);
    if (!target) throw stopped();
    return target;
  }

  /**
   * The ids the team library holds for the signed-in member, when the manifest starts after the
   * first report could have been saved (since > 0): the reports saved before since among them were
   * shared by an earlier answer, so they stay listed. Read from the library first when no pass has
   * read it yet for this member and this computer holds reports saved before since (the pass then
   * takes that read as its own, so it still asks the library once); else null. An organization's
   * stamps say what was made for it, so nothing is asked for one.
   */
  async function heldEarlier(target, since) {
    if (target.kind !== 'member' || !Number.isFinite(since) || since <= 0) return null;
    const member = session.member();
    if (!member) return null;
    if (held?.memberId !== member.id) {
      if (typeof localLibrary.countBefore !== 'function' || localLibrary.countBefore(since) === 0)
        return null;
      // A library error ends the pass here, as the pass's own read of the versions would.
      const known = await library.versions(SCOPE, member.id);
      prefetched = { scope: SCOPE, ownerId: member.id, known };
    }
    return held?.memberId === member.id && held.ids.size ? held.ids : null;
  }

  async function fetchJson(target, pathname, { maxBytes = Infinity, signal } = {}) {
    if (signal?.aborted) throw stopped();
    // Only the pass that read them may take them: an earlier pass that ended before its own read
    // leaves nothing for this one.
    if (pathname === MANIFEST) prefetched = null;
    const also = pathname === MANIFEST ? await heldEarlier(target, session.shareFrom()) : null;
    if (signal?.aborted) throw stopped();
    let value;
    try {
      if (pathname === MANIFEST) {
        included.set(target.place, changes);
        value = target.manifest(also);
      } else {
        const wanted = reportPath(pathname);
        if (!wanted || wanted.format !== null) throw notFound();
        value = localLibrary.published(wanted.id);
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

  /** What a refused publish to target's organization says about the organization or the report. */
  function noteRefusal(target, id, error) {
    if (target.kind !== 'organization') return;
    const { pin, org } = target.context;
    if (error.rejected)
      refusals.set(id, error.code === 'library_quota_exceeded' ? 'full' : 'refused');
    else if (!(error instanceof SupabaseError)) return;
    else if (error.code === 'suspended' || error.code === 'forbidden')
      void once('reading why a publish was refused', target.place, () =>
        organizations.deliveryRefused(org, pin, error.code),
      );
    else if (error.code === 'not_signed_in')
      void once('a sync after a refusal', target.place, () => session.syncMe());
  }

  /** Keeps in the reports what target's organization holds: known maps an id to its version there. */
  function noteDelivered(target, known) {
    noting = true;
    try {
      localLibrary.markDelivered(target.stamp, known);
    } catch (error) {
      // Kept in memory, unless the history has no room for it: then, or after a restart, the next pass finds
      // out again.
      log(`Shared library: what was delivered could not be saved (${reasonOf(error)}).`);
    } finally {
      noting = false;
    }
  }

  /**
   * Runs work called what for place beside the passes, or joins the one that runs for it. A failure is
   * logged; never rejects. close() waits for it.
   */
  function once(what, place, work) {
    if (closed) return Promise.resolve();
    const key = `${what}|${place}`;
    if (!beside.has(key))
      beside.set(
        key,
        Promise.resolve()
          .then(work)
          .catch(error => log(`Shared library: ${what} failed (${reasonOf(error)}).`))
          .finally(() => beside.delete(key)),
      );
    return beside.get(key);
  }

  /** Runs work on report id after its delivery or deletion that runs now, whatever its outcome. */
  function inTurn(id, work) {
    const run = (turns.get(id) ?? Promise.resolve()).then(work);
    const tail = run
      .catch(() => {})
      .then(() => {
        if (turns.get(id) === tail) turns.delete(id);
      });
    turns.set(id, tail);
    return run;
  }

  /** Publishes one report of a pass, and keeps what its library has then. */
  async function deliver(scope, owner, report, artifacts) {
    const target = passTarget(scope, owner?.id);
    // The last lock: whatever listed it, a report goes only where its own stamp says.
    if (!target.allows(report.id)) {
      log(`Shared library: report ${report.id} is not for this organization: not published.`);
      throw notFound();
    }
    let result;
    try {
      result = await target.upsert(scope, owner, report, artifacts);
    } catch (error) {
      noteRefusal(target, report.id, error);
      throw error;
    }
    if (target.kind === 'organization') {
      refusals.delete(report.id);
      const version = result.status === 'deleted' ? 'deleted' : report.version;
      noteDelivered(target, new Map([[report.id, version]]));
    }
    // The pass read the versions before it published: the library holds this one now too.
    else if (held && held.memberId === owner?.id) held.ids.add(report.id);
    return result;
  }

  /** The repository as library-sync.cjs uses it, noting what each read of the versions says. */
  const library = {
    upsert: (scope, owner, report, artifacts) =>
      inTurn(report.id, () => deliver(scope, owner, report, artifacts)),
    async versions(scope, ownerId) {
      const early = prefetched;
      prefetched = null;
      // Read for this pass's manifest a moment ago: nothing was published since.
      if (early && early.scope === scope && early.ownerId === ownerId) return early.known;
      const target = passTarget(scope, ownerId);
      const known = await target.versions();
      if (target.kind === 'organization') noteDelivered(target, known);
      else held = { memberId: ownerId, ids: new Set(known.keys()) };
      return known;
    },
  };

  const sync = createLibrarySync({
    library,
    workers,
    fetchJson,
    fetchBinary,
    canPublish: ({ id }) => find(id) !== null,
    now,
    log,
    closeWaitMs: settings.closeWaitMs,
    ...syncOptions,
  });

  /**
   * How many reports this computer holds that are never shared: saved before the member answered
   * "share only new reports", or before their latest sign-in, and not held by the team library for
   * them (AVIT batch reviews are never listed). 0 unless active, and 0 on a store someone else has
   * used (status restricted, sharing-rule.cjs): those reports can never be shared from it, so
   * nothing offers to share them. Always 0 on a 0004 project: waiting() counts there.
   */
  function unshared() {
    if (!publishing() || targets.person() || session.status().restricted === true) return 0;
    const since = session.shareFrom();
    if (!Number.isFinite(since) || since <= 0) return 0;
    const member = session.member();
    // A report the library holds for this member (in any version, or deleted by them) was shared.
    const except = held && member && held.memberId === member.id ? held.ids : null;
    try {
      if (typeof localLibrary.countBefore === 'function')
        return localLibrary.countBefore(since, except ? { except } : {});
      const recent = new Set(localLibrary.manifest({ since }).reports.map(report => report.id));
      return localLibrary
        .manifest()
        .reports.filter(report => !recent.has(report.id) && !except?.has(report.id)).length;
    } catch {
      return 0;
    }
  }

  /** The reports of the signed-in person that wait here, by organization (see the header). */
  function waiting() {
    const who = closed ? null : targets.person();
    if (!who) return [];
    const here = localLibrary.waiting({ project: organizations.project, githubId: who.githubId });
    const { entries = [], lost = null } = organizations.record() || {};
    return [...here].map(([org, ids]) => ({
      id: org,
      name: [...entries, lost].find(entry => entry?.id === org)?.name ?? null,
      count: ids.length,
      reason: reasonToWait(org, ids),
    }));
  }

  function reasonToWait(org, ids) {
    const entry = organizations.memberships().find(({ id }) => id === org);
    // Before the project has ever answered, one that is not listed is not a lost one.
    if (!entry) return organizations.record()?.syncedAt ? 'not_member' : 'offline';
    if (entry.paused) return 'paused';
    if (entry.role === 'viewer') return 'viewer';
    if (entry.suspended) return 'suspended';
    if (ids.some(id => refusals.get(id) === 'full')) return 'full';
    if (ids.every(id => refusals.has(id))) return 'refused';
    return organizations.block()?.state === 'offline' ? 'offline' : 'sending';
  }

  /**
   * Keeps the outcome of a complete pass to the team library for the status answer. What an
   * organization has not got yet is waiting().
   */
  function record(outcome, target) {
    if (target.kind === 'organization' || typeof outcome?.published !== 'number') return;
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
    const { state, membership } = session.status();
    if (state !== 'signed_in' && state !== 'not_member') return Promise.resolve();
    // Membership that does not apply (a 0004 project) is known, not waited for at every interval.
    const unknown = state === 'signed_in' && !session.member() && membership !== 'none';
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

  /**
   * Removes the member's stale objects at most every sweepMs; failures are logged. The sweep runs on
   * the member's sync chain, never beside a pass of theirs: a pass that re-uploads and publishes a
   * version whose earlier files the sweep has listed as unused would otherwise lose them to it.
   */
  async function sweepIfDue() {
    if (targets.person()) return sweepOrganizations();
    if (closed || !publishing() || now() - lastSweep < settings.sweepMs) return;
    const { id } = user();
    lastSweep = now();
    try {
      const removed = await sync.exclusive(id, () =>
        publishing() ? repository.sweep() : { skipped: 'inactive' },
      );
      if (typeof removed === 'number' && removed)
        log(`Shared library: ${removed} stale file(s) were removed.`);
    } catch (error) {
      log(`Shared library: stale files could not be removed yet (${reasonOf(error)}).`);
    }
  }

  /**
   * One run of the sweep of a person on a 0004 project, whatever is open (see the header): the open
   * organization, and the one other that waited longest, each when it is due.
   */
  function sweepOrganizations() {
    return once('a clean-up', '', async () => {
      const pin = session.pin();
      const kept = pin && organizations.record();
      if (!kept) return;
      const isMember = entry => entry.accepted && !entry.paused;
      const joined = kept.entries.filter(isMember).map(entry => entry.id);
      const opened = organizations.active()?.id;
      const open = joined.includes(opened) ? opened : null;
      const placeOf = org => `${pin.epoch}|${org}`;
      const next = org => swept.get(placeOf(org)) ?? -Infinity;
      const isDue = org => now() >= next(org);
      const left = new Map(kept.left.map(item => [item.id, item.at]));
      const others = [...new Set([...joined, ...left.keys()])]
        .filter(org => org !== open && isDue(org))
        .sort((a, b) => (next(a) < next(b) ? -1 : next(a) > next(b) ? 1 : 0));
      const chosen = [...(open && isDue(open) ? [open] : []), ...others.slice(0, 1)];
      for (const org of chosen) {
        swept.set(placeOf(org), now() + settings.sweepMs);
        try {
          await sync.exclusive(passId(pin.userId, org), () => sweepOne(pin, org, left.get(org)));
        } catch (error) {
          if (closed || !session.isCurrent(pin)) return;
          log(`Shared library: stale files could not be removed yet (${reasonOf(error)}).`);
        }
      }
    });
  }

  /**
   * Removes the person's stale files in org. leftAt is when they left it, or undefined: long enough
   * after that, with no stale file listed, the organization goes from their list.
   */
  async function sweepOne(pin, org, leftAt) {
    const { listed, removed } = await organizationRepository.sweep(pin, org);
    if (removed) log(`Shared library: ${removed} stale file(s) were removed.`);
    if (leftAt === undefined || listed || now() - leftAt <= LEFT_MS) return;
    session.updateOrganizationRecord(pin, kept => ({
      ...kept,
      // Left again meanwhile, it has another time and stays.
      left: kept.left.filter(item => item.id !== org || item.at !== leftAt),
    }));
  }

  /**
   * Passes to every target with something to publish, one after the other, until each has read its
   * manifest after the last change (at most CATCH_UP_PASSES): a pass already in flight, which this
   * joins, may have read it before. Never rejects.
   */
  async function passes() {
    let outcome = null;
    /** The places whose pass did not run or failed: the next interval tries them again. */
    const ended = new Set();
    // Against the changes as they are now: one made during a pass (whose debounce joined this
    // catch-up) needs a pass that read the manifest after it.
    const isBehind = ({ place }) => !ended.has(place) && (included.get(place) ?? -1) < changes;
    for (let pass = 0; pass < CATCH_UP_PASSES && !closed; pass++) {
      const due = targets
        .publishing()
        .filter(target => (pass === 0 || isBehind(target)) && target.hasNews());
      for (const target of due) {
        const { user: member, place } = target;
        outcome = await sync.syncMember(member.id, member, { force: true });
        record(outcome, target);
        if (outcome?.skipped || outcome?.failed) ended.add(place);
      }
      if (!due.length) break;
    }
    return outcome;
  }

  /**
   * The passes, then the sweep when it is due. A change made while the sweep runs (Sync now, or a
   * saved report's debounce) joins this catch-up after its passes ended, so it gets passes of its
   * own once the sweep is done; the sweep is not due again then, so this ends.
   */
  function catchUp() {
    if (catchingUp) return catchingUp;
    catchingUp = (async () => {
      let outcome = await passes();
      const seen = changes;
      await sweepIfDue();
      if (changes !== seen && publishing()) outcome = await passes();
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
    if (noting) return;
    changes++;
    if (!started || closed || !publishing()) return;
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
    if (!started || closed || !publishing()) return Promise.resolve(null);
    return catchUp();
  }

  async function tick() {
    if (closed) return;
    await checkMembership();
    if (publishing()) await catchUp();
    else await sweepIfDue();
  }

  /**
   * Session changes: becoming active starts a pass, and so does a consent widened to reports saved
   * earlier ("Share them too"); signing out forgets the last pass.
   */
  function onStatus(status) {
    if (status.state === 'signed_out' || status.state === 'code_sent') lastSync = null;
    const isActive = status.active === true;
    const from = isActive ? session.shareFrom() : null;
    const widened = isActive && wasActive && Number.isFinite(sharedFrom) && from < sharedFrom;
    if ((isActive && !wasActive) || widened) changed();
    wasActive = isActive;
    sharedFrom = Number.isFinite(from) ? from : null;
  }

  /** Reads the saved sign-in, checks membership, then starts the interval and the first pass. */
  function start() {
    if (started || closed) return starting || Promise.resolve();
    started = true;
    unsubscribe = session.onChange(onStatus);
    interval = setInterval(() => void tick(), settings.intervalMs);
    interval.unref?.();
    starting = (async () => {
      try {
        await session.load();
      } catch (error) {
        log(`Shared library: the saved sign-in could not be read (${reasonOf(error)}).`);
      }
      await checkMembership(true);
      if (closed) return;
      // Only now: the first pass waits for the project's word on the organizations.
      unsubscribeOrganizations = organizations?.onChange(changed);
      if (targets.person()) changed();
      wasActive = session.status().active === true && publishing();
      sharedFrom = wasActive && Number.isFinite(session.shareFrom()) ? session.shareFrom() : null;
      if (wasActive) changed();
    })();
    return starting;
  }

  /**
   * Stops the timers, then waits (each at most closeWaitMs) for the work in flight: start()'s, a
   * membership check, a catch-up with its sweep, the turns of reports, and library-sync's chains.
   */
  async function close() {
    if (closed) return;
    closed = true;
    if (debounce) clearTimeout(debounce);
    if (interval) clearInterval(interval);
    debounce = interval = null;
    unsubscribe?.();
    unsubscribeOrganizations?.();
    const inFlight = [
      starting,
      membershipCheck,
      catchingUp,
      ...beside.values(),
      ...turns.values(),
    ].filter(Boolean);
    await Promise.all([atMost(Promise.allSettled(inFlight), settings.closeWaitMs), sync.close()]);
  }

  return {
    reading,
    publishing,
    user,
    viewer,
    repository,
    /** The open organization's target (publish-target.cjs), null, or undefined on 0001. */
    organization: () => (closed ? undefined : targets.organization()),
    waiting,
    /** Before a library answer: a bounded pass (gateway refreshFor); urgent for an id not held yet. */
    refresh: ({ urgent = false } = {}) => {
      const target = closed ? null : targets.reading();
      return target?.canPublish() && target.hasNews()
        ? sync.refresh(target.user, { urgent })
        : Promise.resolve();
    },
    /** Whether the shared library holds a live report with this id. */
    holds: id => repository.exists(SCOPE, id),
    /** Runs work, which deletes report id, while it is not delivered. Not run once this is closed. */
    whileNotDelivered: (id, work) => inTurn(id, () => (closed ? { skipped: 'closed' } : work())),
    unshared,
    unpublished: () => sync.unpublished(user()),
    released: (scope = SCOPE) => sync.released(scope),
    /** The last complete pass to the team library (0001). */
    lastSync: () => lastSync,
    changed,
    syncNow,
    start,
    close,
  };
}

module.exports = { createSharedPublisher, PUBLISHER_DEFAULTS: DEFAULTS, ORGANIZATION };
