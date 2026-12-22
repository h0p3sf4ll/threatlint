'use strict';

/**
 * The signed-in person's organizations on a 0004 project (deploy/supabase/organizations-contract.md
 * §6): what the Workbench knows of them, and the steps the person takes: create, accept, decline,
 * open, leave and "Not now". The rules by which a step or a sync changes what this computer keeps are
 * organization-state.cjs; the sign-in, the file and the queue are session.cjs. Everything here is off
 * (block() is null, a step answers 409) with the email code and on a 0001 project.
 *
 *   block()     the status's `organization`, from memory, or null:
 *               { state, screen, active: { id, slug, name, role } | null, list: [entry], canCreate,
 *                 notNow, lost: { id, name|null } | null, sharing, earlier, waiting, stranded,
 *                 syncedAt: ms | null }
 *               state is 'checking' (the project has not answered yet and nothing is cached), 'ready',
 *               or 'offline' (the last sync or check did not get an answer; the rest is what was known
 *               before). screen is what the page opens by itself, only once the project has answered
 *               in this launch. An entry's addedBy is null until then. sharing is 'later' while an
 *               organization is open, and the three counts are 0: reports come with a later version
 *   active()    the open organization { id, slug, name, role }, or null
 *   record()    the person's record (organization-state.cjs PersonRecord), a frozen copy, or null
 *
 * Steps. Each checks the sign-in, waits for its turn in the session's queue, calls the project, saves
 * the record, then syncs once so the status shows what the project has now. When that last sync fails
 * the step still succeeded, and the state is 'offline'. A step whose sign-in was replaced meanwhile
 * changes nothing and answers not_signed_in. Refusals are HttpErrors by organizationFailure(), or the
 * session's own 500 not_saved: the project may have done the step then, and trying again is safe.
 *
 * - An answer that never came (a timeout, the network, a 5xx) may still have had its effect. create()
 *   is asked once more with the same request id, which the project answers with the same organization;
 *   the others sync and compare: the step succeeded when the project shows what was wanted.
 * - create() and accept() also open the organization. When only that call fails, a created one is open
 *   here all the same (another device starts elsewhere), and an accepted one waits in the chooser.
 * - leave() saves the wish before it asks the project (PersonRecord.leaving), so leaving is never told
 *   as a loss, also when its outcome is learned later: at another sync, a second leave(), the next
 *   sign-in or the next start. When the wish cannot be saved the project is not asked.
 * - A refusal that says the list here is old (not_member, not_accepted, ...) syncs before it is
 *   answered, so the status read after it is right. Only a sync decides that access was lost:
 *   lostAccess(org, pin) does that for a refusal met anywhere else, and says what came out of it.
 * - A sync writes an event at the project that stays for good, so the page does not cause many:
 *   refresh() syncs when the last answer is over 5 minutes old, and refresh({ check: true }) only
 *   confirms the open organization (confirmAccess) by a read that writes no event, at most every 50
 *   seconds however many tabs ask. While the project answers but what it says cannot be kept (the
 *   sign-in file cannot be saved), the page's checks and refused calls sync every 5 minutes at most.
 * - retrySoon (an invitation the project could not bind yet) syncs again after 3, 8, 20 and 60
 *   seconds, then stops until the project says it is done or the person signs in again.
 *
 * What is kept in memory belongs to one sign-in (the pin's epoch) and is dropped, with its timer, as
 * soon as that sign-in is replaced or cleared, and at close(). Work that runs after an await asks
 * isCurrent(pin) first. Never call a function of this module from inside session.exclusive(): the
 * steps, refresh() and lostAccess() wait for that queue.
 */
const { HttpError } = require('../http.cjs');
const { SupabaseError } = require('./client.cjs');
const { TEXTS, UNAVAILABLE } = require('./session.cjs');
const state = require('./organization-state.cjs');

const TIMINGS = Object.freeze({
  /** After an answer with retrySoon: one more sync after each of these. */
  retryMs: Object.freeze([3000, 8000, 20_000, 60_000]),
  /** refresh() syncs when the last answer is older than this. */
  staleMs: 5 * 60_000,
  /** confirmAccess() asks at most once in this long. */
  checkMs: 50_000,
});
/** A report id nobody has: threatlint_id_taken only has to say whether the caller is a member. */
const CHECK_ID = 'membership-check';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Control, separator and invisible format characters: the project refuses a name with one. */
const HIDDEN = /[\p{Cc}\p{Cf}\u2028\u2029]/u;
const MAX_LIMIT_TEXT = 200;
/** Refusals after which the list here may be old, or the sign-in over: a sync says. */
const OLD_LIST = new Set([
  'not_signed_in',
  'not_member',
  'not_accepted',
  'forbidden',
  'not_found',
  'conflict',
]);
const NOT_A_MEMBER = new Set(['not_member', 'not_accepted']);

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

const signedOut = () => new SupabaseError('unavailable', 'signed_out', 'Not signed in');
const isSignedOut = error => error instanceof SupabaseError && error.code === 'signed_out';

/**
 * The code of a refusal that the project's functions raised, or ''. The sign-in service has codes of
 * its own, and one of them is 'conflict' too.
 */
const raisedCode = error =>
  error?.kind === 'forbidden' || error?.kind === 'refused' ? error.code : '';

/** Whether the project may have done what was asked although no answer says so. */
const unclear = error =>
  error instanceof SupabaseError && error.kind === 'unavailable' && !isSignedOut(error);

/** Why something failed, for a log line: its kind and code, never a token, a name or a body. */
const reasonOf = error => [error?.kind, error?.code].filter(Boolean).join(' ') || 'error';

/** The project's own sentence of a limit refusal, on one line and capped, or ''. */
function limitText(error) {
  const text = String(error.message || '')
    .replace(/[\p{Cc}\u2028\u2029]/gu, ' ')
    .replace(/\p{Cf}/gu, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toWellFormed();
  // The client's own message, when the refusal had no sentence (client.cjs failureOf).
  if (/^The shared library \S.* answered \d+/.test(text)) return '';
  return [...text].slice(0, MAX_LIMIT_TEXT).join('').trim();
}

/**
 * The HttpError for a failed call of an organization or member function: the one table of the
 * contract's codes. step is the step's name ('create', 'accept', 'decline', 'add', ...), name the
 * organization's name as this computer knows it, login the username the step was about. The code of a
 * raised refusal decides, not the client's kind: a raised not_found arrives as kind 'refused'. Text of
 * the project is shown only for a limit, whose number only the project knows. An HttpError is
 * answered as it is.
 */
function organizationFailure(error, { step = '', name = null, login = null } = {}) {
  if (error instanceof HttpError) return error;
  const org = name || 'this organization';
  const Org = name || 'This organization';
  if (isSignedOut(error)) return refusal('Signed out: sign in again.', 409, 'not_signed_in');
  if (error?.kind === 'rate_limited') return refusal(TEXTS.rate_limited(), 429, 'rate_limited');
  switch (raisedCode(error)) {
    case 'not_signed_in':
      return refusal('Signed out: sign in again.', 409, 'not_signed_in');
    case 'not_member':
      return refusal(
        `You no longer have access to ${org}. Reports saved on this computer are unchanged.`,
        403,
        'not_member',
      );
    case 'not_accepted':
      return refusal(`Accept the invitation to ${org} first.`, 409, 'not_accepted');
    case 'forbidden':
      return step === 'accept'
        ? refusal(
            `This invitation is no longer valid: the person who added you is no longer an administrator of ${org}. Ask ${org} to add you again.`,
            409,
            'invitation_ended',
          )
        : refusal(`Your role in ${org} does not allow this.`, 403, 'forbidden');
    case 'invalid':
      return step === 'create'
        ? refusal('Enter a name of 1 to 80 characters.', 400, 'invalid_name')
        : refusal('Enter a GitHub username, such as octocat.', 400, 'invalid_login');
    case 'not_found':
      return refusal('That is no longer there. The list has been updated.', 404, 'not_found');
    case 'conflict':
      return step === 'decline'
        ? refusal(`You are already a member of ${org}. Use Leave instead.`, 409, 'already_accepted')
        : refusal(
            `${login ? `@${login}` : 'This person'} is already in ${org}, or already added.`,
            409,
            'already_member',
          );
    case 'limit':
      return refusal(
        limitText(error) ||
          `${Org} has reached a limit. Try again later, or ask the library owner.`,
        409,
        'limit',
      );
    case 'last_admin':
      return refusal(
        `You are ${name ? `${name}'s` : "this organization's"} only administrator. Make someone else an administrator first.`,
        409,
        'last_admin',
      );
    case 'suspended':
      return refusal(
        `${Org} is suspended by the library owner. You can read its reports; new reports stay on this computer.`,
        409,
        'suspended',
      );
  }
  return refusal(UNAVAILABLE, 503, 'library_unavailable');
}

/**
 * The organizations of session (createSharedSession), asked for through client. timers is
 * { setTimeout, clearTimeout }, timings some of TIMINGS; tests pass both.
 */
function createOrganizations({
  session,
  client,
  now = Date.now,
  timers = { setTimeout, clearTimeout },
  log = message => console.error(message),
  timings = {},
} = {}) {
  if (typeof session?.exclusive !== 'function' || typeof session.onSynced !== 'function')
    throw new TypeError('The organizations need the member session');
  if (typeof client?.rpc !== 'function')
    throw new TypeError('The organizations need a Supabase client');
  const settings = { ...TIMINGS, ...timings };
  const listeners = new Set();
  /** Steps, checks and refreshes that run now, for settle(). */
  const running = new Set();
  let closed = false;
  /** What this launch knows for one sign-in (viewOf), or null. */
  let view = null;
  /** What the change listeners were last told, as text. */
  let told = '';

  // ── What is known ─────────────────────────────────────────────────────────────────────────────

  /** The memory of the sign-in who, new when it is another one than before. */
  function viewOf(who) {
    if (view?.epoch === who.epoch) return view;
    forget();
    view = {
      epoch: who.epoch,
      /** The project answered a sync in this launch. */
      answered: false,
      offline: false,
      /** When the project last answered a sync that could not be kept, null when it was or did not. */
      unkeptAt: null,
      canCreate: false,
      /** Who added the person, by organization: the record does not keep it. */
      addedBy: new Map(),
      /** Grows with each outcome of a sync, so a slower check does not overrule a newer one. */
      outcomes: 0,
      retrySoon: false,
      retries: 0,
      timer: null,
      /** The last confirmAccess(): { org, at, work }, work while it runs. */
      check: null,
      refreshing: null,
      /** lostAccess() in flight, by organization. */
      losing: new Map(),
    };
    return view;
  }

  function stopRetry() {
    if (view?.timer) timers.clearTimeout(view.timer);
    if (view) view.timer = null;
  }

  function forget() {
    stopRetry();
    view = null;
  }

  /** The sign-in on a 0004 project, or null: nothing here applies without one. */
  function person() {
    const who = session.pin();
    return who && session.schema() === '0004' ? who : null;
  }

  function record() {
    const who = person();
    return who ? session.organizationRecord(who) : null;
  }

  const acceptedIn = (kept, org) =>
    kept?.entries.find(entry => entry.id === org && entry.accepted) || null;

  function activeOf(kept) {
    const entry = kept?.active ? acceptedIn(kept, kept.active) : null;
    return entry && { id: entry.id, slug: entry.slug, name: entry.name, role: entry.role };
  }

  const active = () => activeOf(record());

  function block() {
    const who = person();
    if (!who) return null;
    const kept = session.organizationRecord(who);
    const known = viewOf(who);
    let current = known.answered || kept?.syncedAt ? 'ready' : 'checking';
    if (known.offline) current = 'offline';
    const open = activeOf(kept);
    return {
      state: current,
      screen: known.answered
        ? state.screenOf({ state: current, record: kept, canCreate: known.canCreate })
        : null,
      active: open,
      list: (kept?.entries || []).map(entry => ({
        ...entry,
        addedBy: known.addedBy.get(entry.id) || null,
      })),
      canCreate: known.canCreate,
      notNow: kept?.notNow === true,
      lost: kept?.lost || null,
      sharing: open ? 'later' : null,
      earlier: 0,
      waiting: 0,
      stranded: 0,
      syncedAt: kept?.syncedAt || null,
    };
  }

  /** Tells the listeners when the block says anything else than before (a new syncedAt is nothing). */
  function changed() {
    if (closed) return;
    const next = block();
    const text = JSON.stringify(next && { ...next, syncedAt: null });
    if (text === told) return;
    told = text;
    for (const listener of [...listeners]) {
      try {
        listener(next);
      } catch (error) {
        log(`Shared library: an organization listener failed (${error?.name || 'error'}).`);
      }
    }
  }

  // ── After a sync ──────────────────────────────────────────────────────────────────────────────

  /** One more sync after the next of retryMs; the timer never keeps the process alive. */
  function retryLater(who, known) {
    if (closed || known.timer || known.retries >= settings.retryMs.length) return;
    const timer = timers.setTimeout(() => {
      if (known.timer === timer) known.timer = null;
      if (closed || !session.isCurrent(who)) return;
      void track(session.syncMe()).catch(error => sayFailed('another sync', error));
    }, settings.retryMs[known.retries++]);
    timer?.unref?.();
    known.timer = timer;
  }

  const sayFailed = (what, error) =>
    log(`Shared library: ${what} for organizations failed (${reasonOf(error)}).`);

  /**
   * The outcome of a sync, told by the session inside its queue, before it tells its status
   * listeners. The record is saved first: when it cannot be, the last one stays and counts as old.
   */
  function synced({ answer, error }, who) {
    const known = viewOf(who);
    known.outcomes++;
    const listed = answer?.organizations;
    // An answer without a list says nothing about the person's organizations.
    let failed = Boolean(error) || !Array.isArray(listed);
    if (!failed) {
      try {
        session.updateOrganizationRecord(who, kept =>
          state.personRecordAfterSync(kept, answer, { now: now() }),
        );
      } catch (reason) {
        sayFailed('saving a sync', reason);
        failed = true;
      }
    }
    known.offline = failed;
    known.unkeptAt = failed && !error ? now() : null;
    if (failed) {
      if (known.retrySoon) retryLater(who, known);
      return;
    }
    known.answered = true;
    known.canCreate = answer.canCreate === true;
    known.addedBy = new Map(state.entriesFrom(listed).map(entry => [entry.id, entry.addedBy]));
    known.retrySoon = answer.retrySoon === true;
    if (known.retrySoon) retryLater(who, known);
    else {
      stopRetry();
      known.retries = 0;
    }
  }

  // ── Steps ─────────────────────────────────────────────────────────────────────────────────────

  function track(work) {
    running.add(work);
    const done = () => running.delete(work);
    work.then(done, done);
    return work;
  }

  const call = (who, name, args) =>
    session.withTokenFor(who, token => client.rpc(name, args, { token }));

  /** The sign-in a step is for, or the refusal every step has in common. */
  async function requirePerson() {
    if (session.method !== 'github')
      throw refusal(TEXTS.wrong_method(session.method), 409, 'wrong_method');
    await session.load();
    if (closed) throw refusal(UNAVAILABLE, 503, 'library_unavailable');
    const who = session.pin();
    if (!who) throw refusal('Sign in to the shared library first.', 409, 'not_signed_in');
    if (session.schema() !== '0004')
      throw refusal('This team library has no organizations.', 409, 'no_organizations');
    return who;
  }

  function requireOrganization(org) {
    if (typeof org !== 'string' || !state.ORG_ID.test(org))
      throw refusal('Choose an organization from the list.', 400, 'invalid_organization');
    return org;
  }

  /**
   * Runs work(turn) as the step called name in who's queue, then the sync that shows what the project
   * has now, unless work ended with one. turn is { sync, call(function, args) }. org is the
   * organization the step is about, title its name when this computer has none for it.
   */
  function run(who, { step, org = null, title = null }, work) {
    let called = title;
    const queued = session.exclusive(who, async turn => {
      const entry = session.organizationRecord(who)?.entries.find(item => item.id === org);
      called = entry?.name || title;
      let fresh = false;
      const sync = async () => {
        fresh = false;
        const answer = await turn.sync();
        fresh = true;
        return answer;
      };
      const quietly = () =>
        fresh ? null : sync().catch(error => sayFailed(`the sync after ${step}`, error));
      try {
        await work({
          sync,
          call: (name, args) => {
            fresh = false;
            return call(who, name, args);
          },
        });
      } catch (error) {
        if (OLD_LIST.has(raisedCode(error))) await quietly();
        if (!session.isCurrent(who)) throw signedOut();
        throw error;
      }
      await quietly();
      // Replaced or signed out during a sync: the status is not this person's any more.
      if (!session.isCurrent(who)) throw signedOut();
    });
    return track(
      queued.catch(error => {
        const failure = organizationFailure(error, { step, name: called });
        if (failure.code === 'library_unavailable') sayFailed(step, error);
        throw failure;
      }),
    );
  }

  /**
   * What send() answers. When its answer is lost, one sync, and what shown(answer) finds in it; the
   * first failure again when it finds nothing or the project cannot be reached.
   */
  async function answered(turn, send, shown) {
    try {
      return await send();
    } catch (error) {
      if (!unclear(error)) throw error;
      let answer = null;
      try {
        answer = await turn.sync();
      } catch {
        throw error;
      }
      const found = Array.isArray(answer?.organizations) && shown(answer);
      if (!found) throw error;
      return found;
    }
  }

  const rowOf = (answer, org) =>
    answer.organizations.find(row => row?.id === org && row.accepted === true);

  /** The valid, accepted entry of a call's row; a project that answers another one failed. */
  function entryOf(row, org = row?.id) {
    const entry = state.entryFrom(row);
    if (!entry?.accepted || entry.id !== org)
      throw new SupabaseError('unavailable', 'bad_answer', 'The project named no organization');
    return entry;
  }

  /** Opens org at the project; the entry it answers. The project's lastOrgId says that it is open. */
  async function openAtProject(turn, org) {
    const row = await answered(
      turn,
      () => turn.call('threatlint_open_organization', { p_org: org }),
      answer => answer.lastOrgId === org && rowOf(answer, org),
    );
    return entryOf(row, org);
  }

  const update = (who, change) => session.updateOrganizationRecord(who, change);

  async function open(org) {
    const who = await requirePerson();
    requireOrganization(org);
    return run(who, { step: 'open', org }, async turn => {
      const entry = await openAtProject(turn, org);
      update(who, kept => state.opened(kept, entry));
    });
  }

  /**
   * request is the page's UUID for this attempt: the same one again, also in a later call, answers
   * the organization it made before.
   */
  async function create({ name, request } = {}) {
    const who = await requirePerson();
    const title = typeof name === 'string' ? name.trim() : '';
    if (!title || [...title].length > 80 || HIDDEN.test(title) || !title.isWellFormed())
      throw refusal('Enter a name of 1 to 80 characters.', 400, 'invalid_name');
    if (typeof request !== 'string' || !UUID.test(request))
      throw refusal('Try to create the organization again.', 400, 'invalid_request');
    return run(who, { step: 'create', title }, async turn => {
      const args = { p_name: title, p_request: request.toLowerCase() };
      const send = () => turn.call('threatlint_create_organization', args);
      const row = await send().catch(error => {
        if (!unclear(error)) throw error;
        return send();
      });
      const entry = entryOf(row);
      update(who, kept => state.opened(kept, entry));
      await turn.call('threatlint_open_organization', { p_org: entry.id }).catch(error => {
        if (!session.isCurrent(who)) throw error;
        sayFailed('opening a new organization', error);
      });
    });
  }

  async function accept(org) {
    const who = await requirePerson();
    requireOrganization(org);
    return run(who, { step: 'accept', org }, async turn => {
      const row = await answered(
        turn,
        () => turn.call('threatlint_accept_organization', { p_org: org }),
        answer => rowOf(answer, org),
      );
      const accepted = entryOf(row, org);
      const entry = await openAtProject(turn, org).catch(error => {
        if (!session.isCurrent(who)) throw error;
        sayFailed('opening an accepted organization', error);
        return null;
      });
      // Saved once: kept as accepted before that call ended, it would show the chooser meanwhile.
      update(who, kept => (entry ? state.opened(kept, entry) : state.joined(kept, accepted)));
    });
  }

  const goneFrom = org => answer => !answer.organizations.some(row => row?.id === org);

  /** not_member means that the invitation has ended already, which is what the person wants. */
  async function decline(org) {
    const who = await requirePerson();
    requireOrganization(org);
    return run(who, { step: 'decline', org }, async turn => {
      await answered(
        turn,
        () => turn.call('threatlint_decline_organization', { p_org: org }),
        goneFrom(org),
      ).catch(error => {
        if (raisedCode(error) !== 'not_member') throw error;
      });
      update(who, kept => ({
        ...(kept || state.emptyRecord()),
        entries: (kept?.entries || []).filter(entry => entry.id !== org),
      }));
    });
  }

  /**
   * The person ends their membership themselves: no loss is shown and nothing else is opened. When an
   * earlier try had an outcome nobody learned, not_member means that it worked.
   */
  async function leave(org) {
    const who = await requirePerson();
    requireOrganization(org);
    return run(who, { step: 'leave', org }, async turn => {
      const kept = session.organizationRecord(who);
      const tried = Boolean(kept?.leaving.some(item => item.id === org));
      update(who, record => state.leaving(record, org, { now: now() }));
      try {
        await answered(
          turn,
          () => turn.call('threatlint_leave_organization', { p_org: org }),
          goneFrom(org),
        );
      } catch (error) {
        if (unclear(error) || !session.isCurrent(who)) throw error;
        if (!tried || error.code === 'last_admin') stays(who, org);
        if (!tried || error.code !== 'not_member') throw error;
      }
      update(who, record => state.endedHere(record, org, { now: now() }));
    });
  }

  /** The project refused to let who leave org, so a later loss of it is one. */
  function stays(who, org) {
    try {
      update(who, kept => state.notLeaving(kept, org));
    } catch (error) {
      sayFailed('saving a refused leave', error);
    }
  }

  /** Nothing of the project's changes, so nothing is asked of it: this also works offline. */
  async function notNow() {
    const who = await requirePerson();
    return track(
      session
        .exclusive(who, () => void update(who, kept => state.notNow(kept)))
        .catch(error => {
          throw organizationFailure(error, { step: 'not-now' });
        }),
    );
  }

  // ── Reading again ─────────────────────────────────────────────────────────────────────────────

  /** Whether at is too long ago. A time from the future: the clock was set back. */
  function isOld(at) {
    const age = now() - at;
    return age < 0 || age > settings.staleMs;
  }

  /** Whether the project answered a short while ago and it could not be kept: asking again waits. */
  const isUnkept = known => known.unkeptAt !== null && !isOld(known.unkeptAt);

  /** Whether the last answer is missing or too old. */
  function isStale(who) {
    const known = viewOf(who);
    if (isUnkept(known)) return false;
    const { syncedAt = 0 } = session.organizationRecord(who) || {};
    return known.offline || !known.answered || isOld(syncedAt);
  }

  /**
   * For the page's focus (and, with check, its minute): see the header. A sync or check that fails
   * is not a failure of refresh(): the status says 'offline'.
   */
  async function refresh({ check = false } = {}) {
    const who = await requirePerson();
    if (check === true) return confirmAccess();
    if (!isStale(who)) return;
    const known = viewOf(who);
    known.refreshing ||= track(
      session
        // Asked again in its turn: a sync queued before it may just have answered.
        .exclusive(who, turn => (isStale(who) ? turn.sync() : null))
        .catch(error => sayFailed('a refresh', error))
        .finally(() => {
          known.refreshing = null;
        }),
    );
    await known.refreshing;
  }

  /**
   * Confirms the membership of the open organization by a read that writes no event, at most once
   * every checkMs. A refusal goes to lostAccess(); no answer makes the state 'offline', and the first
   * answer after that syncs. Never fails.
   */
  async function confirmAccess() {
    const who = person();
    const org = active()?.id;
    if (!who || !org || closed) return;
    const known = viewOf(who);
    const last = known.check?.org === org ? known.check : null;
    if (last?.work) return last.work;
    const age = last ? now() - last.at : -1;
    if (age >= 0 && age < settings.checkMs) return;
    const check = { org, at: now(), work: null };
    known.check = check;
    check.work = track(
      askAccess(who, known, org)
        .catch(error => sayFailed('a membership check', error))
        .finally(() => {
          check.work = null;
        }),
    );
    await check.work;
  }

  async function askAccess(who, known, org) {
    const before = known.outcomes;
    try {
      await call(who, 'threatlint_id_taken', { p_org: org, p_id: CHECK_ID });
    } catch (error) {
      if (!session.isCurrent(who)) return;
      if (NOT_A_MEMBER.has(error?.code)) await lostAccess(org, who);
      // Its own refusal of the account: the sync signs out, as at any other time.
      else if (error?.code === 'not_signed_in') await session.syncMe();
      else {
        sayFailed('a membership check', error);
        // Not when a sync has answered since this was sent.
        if (known.outcomes === before) Object.assign(known, { offline: true, unkeptAt: null });
        changed();
      }
      return;
    }
    if (session.isCurrent(who) && known.offline && !isUnkept(known)) await session.syncMe();
  }

  /**
   * A call refused who as no member of org: one sync decides, for however many calls were refused
   * together. Answers 'lost' (the project no longer lists it: the record says so, with the notice if
   * it was open and the person did not leave it themselves), 'kept' (it still does), or 'unknown' (the
   * project could not be asked, its answer could not be kept, or who is not signed in any more). Never
   * fails, and never awaited inside session.exclusive().
   */
  function lostAccess(org, who = person()) {
    if (closed || !who || !session.isCurrent(who)) return Promise.resolve('unknown');
    const known = viewOf(who);
    const asked = known.losing.get(org);
    if (asked) return asked;
    const isGone = () => {
      const kept = session.organizationRecord(who);
      return Boolean(kept) && kept.active !== org && !acceptedIn(kept, org);
    };
    const work = track(
      session
        .exclusive(who, async turn => {
          if (isGone()) return 'lost';
          if (isUnkept(known)) return 'unknown';
          await turn.sync();
          if (!session.isCurrent(who) || known.offline) return 'unknown';
          return isGone() ? 'lost' : 'kept';
        })
        .catch(error => {
          sayFailed('confirming a lost access', error);
          return 'unknown';
        })
        .finally(() => known.losing.delete(org)),
    );
    known.losing.set(org, work);
    return work;
  }

  // ── Life ──────────────────────────────────────────────────────────────────────────────────────

  session.onSynced(synced);
  session.onPerson(forget);
  // Every change of the sign-in or of a record is told by the session.
  session.onChange(changed);

  /** listener(block | null) whenever the block changes, other than its syncedAt alone. */
  function onChange(listener) {
    if (typeof listener !== 'function') throw new TypeError('A listener is required');
    listeners.add(listener);
    return () => listeners.delete(listener);
  }

  /** Resolves once the steps and checks that run now have ended; never rejects. */
  const settle = () => Promise.allSettled([...running]).then(() => undefined);

  /**
   * No further step, check or timer. A step already running goes on, and may save its record until
   * the session is closed: settle() waits for it.
   */
  function close() {
    closed = true;
    stopRetry();
    listeners.clear();
  }

  return {
    block,
    active,
    record,
    refresh,
    confirmAccess,
    create,
    accept,
    decline,
    open,
    leave,
    notNow,
    lostAccess,
    onChange,
    settle,
    close,
  };
}

module.exports = { createOrganizations, organizationFailure, ORGANIZATION_TIMINGS: TIMINGS };
