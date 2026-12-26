'use strict';

/**
 * The signed-in person's organizations on a 0004 project (deploy/supabase/organizations-contract.md
 * §6): what the Workbench knows of them, and the steps the person takes: create, accept, decline,
 * open, leave, delete and "Not now". The rules by which a step or a sync changes what this computer keeps are
 * organization-state.cjs; the sign-in, the file and the queue are session.cjs. Everything here is off
 * (block() is null, a step answers 409) with the email code and on a 0001 project.
 *
 *   block()     the status's `organization`, from memory, or null:
 *               { state, screen, active: { id, slug, name, role, lasting, paused } | null, startRefused
 *                 (why nothing may be started in the open one, as the page says it, or null),
 *                 list: [entry], canCreate, notNow, lost: { id, name|null } | null, githubAccess,
 *                 githubRefused, paused: [{ id, name }], syncedAt: ms | null }
 *               state is 'checking' (the project has not answered yet and nothing is cached), 'ready',
 *               or 'offline' (the last sync or check did not get an answer; the rest is what was known
 *               before). screen is what the page opens by itself, only once the project has answered
 *               in this launch. An entry's addedBy is null until then. A role is the one that counts
 *               now: 'viewer' after deliveryRefused() while the new one cannot be saved. githubAccess,
 *               githubRefused and paused are about access through a GitHub organization (below)
 *   active()    the open organization { id, slug, name, role, lasting, paused }, or null
 *   memberships()  the accepted entries, each with the role that counts now
 *   record()    the person's record (organization-state.cjs PersonRecord), a frozen copy, or null
 *
 * Work and its reports belong to the organization that is open when the work starts. workContext() is
 * what that work keeps (report-writer.cjs): { project, githubId, org }, or null with none open. It
 * refuses a viewer, a suspended organization, and a page that names another organization than the one
 * open now, or none at all (isNamed() below): what it told the person about where the results go is not
 * true any more. scope() is the same answer without the refusals: whose items this computer shows now
 * (work-scope.cjs). mayDeliver(org, pin) says whether that person may publish to org now, open or not:
 * accepted there, as an administrator or analyst, and org is not suspended. endsWork(scope) says that
 * work which runs for scope must stop, because the same person may not write there any more. A sign-out,
 * another person or another organization says nothing about that work, so it runs on. All only read
 * what this computer knows: the project decides again at each publish.
 *
 * Access through a GitHub organization (github-access.cjs). An entry's lasting is false for a membership
 * that exists only through it, whose administrators may not do everything. It is paused while GitHub
 * does not confirm it: the project refuses the person as a stranger until then, but nothing is lost. A
 * paused organization stays open: nothing new starts there and nothing is published to it, work that
 * runs goes on, and its reports wait. lostAccess() answers 'unknown' for it, without a sync while
 * the last answer is under 5 minutes old, unless that sync did not look at GitHub and one may look
 * now (access.isDue()), and pausedRefusal(org) is the refusal to show then, or null.
 * The block's paused names all of them, also one with no entry here. githubAccess is how the last look
 * at GitHub went in this launch: 'ok', 'unavailable' (an organization may be missing here because of
 * it), 'absent' (the project has no access through GitHub), or null before the first one. githubRefused
 * lists why the project let the person in nowhere new although GitHub said yes: 'full', 'limit', 'invited'.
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
 * - deleteOrganization() ends the organization for everyone. For this computer it is a leave(), and it
 *   shares its code: the person chose it, so it is no loss.
 * - leave() saves the wish before it asks the project (PersonRecord.leaving), so leaving is never told
 *   as a loss, also when its outcome is learned later: at another sync, a second leave(), the next
 *   sign-in or the next start. When the wish cannot be saved the project is not asked.
 * - A refusal that says the list here is old (not_member, not_accepted, ...) syncs before it is
 *   answered, so the status read after it is right. Only a sync decides that access was lost:
 *   lostAccess(org, pin) does that for a refusal met anywhere else, and says what came out of it.
 * - The syncs of a step do not look at GitHub first, which could take seconds; refresh() and lostAccess()
 *   do, and the person's own click looks for new organizations too. A step that is refused because the
 *   membership is paused, while nobody looked, has lostAccess() look, and is tried once more when that
 *   confirms the membership. By then the step has changed nothing: the project refused its first call,
 *   and a wish to leave was taken back. A step that opens an organization is not tried again when the
 *   open one changed meanwhile, as by another window's later step: 409 organization_changed.
 * - A sync writes an event at the project that stays for good, so the page does not cause many:
 *   refresh() syncs when the last answer is over 5 minutes old, refresh({ now: true }), for the
 *   person's own click, also when it is not, at most every 15 seconds, and refresh({ check: true }) only
 *   confirms the open organization (confirmAccess) by a read that writes no event, at most every 50
 *   seconds however many tabs ask, and syncs only when that says something new. While the project
 *   answers but what it says cannot be kept (the sign-in file cannot be saved), the page's checks and
 *   refused calls sync every 5 minutes at most.
 * - retrySoon (an invitation the project could not bind yet) syncs again after 3, 8, 20 and 60
 *   seconds, then stops until the project says it is done or the person signs in again.
 *
 * What is kept in memory belongs to one sign-in (the pin's epoch) and is dropped, with its timer, as
 * soon as that sign-in is replaced or cleared, and at close(). Work that runs after an await asks
 * isCurrent(pin) first. Never call a function of this module from inside session.exclusive(): the
 * steps, refresh() and lostAccess() wait for that queue.
 */
const { HttpError } = require('../http.cjs');
const { NOT_A_MEMBER } = require('../organization-data/refusals.cjs');
const { SupabaseError } = require('./client.cjs');
const { TEXTS, UNAVAILABLE } = require('./session.cjs');
const state = require('./organization-state.cjs');
const { viewerText } = require('../permissions.cjs');

const TIMINGS = Object.freeze({
  /** After an answer with retrySoon: one more sync after each of these. */
  retryMs: Object.freeze([3000, 8000, 20_000, 60_000]),
  /** refresh() syncs when the last answer is older than this. */
  staleMs: 5 * 60_000,
  /** refresh({ now: true }) syncs whatever the age of the last answer, at most once in this long. */
  forceMs: 15_000,
  /** confirmAccess() asks at most once in this long. */
  checkMs: 50_000,
});
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Control, separator and invisible format characters: the project refuses a name with one. */
const HIDDEN = /[\p{Cc}\p{Cf}\u2028\u2029]/u;
const MAX_LIMIT_TEXT = 200;
/** The roles that start work, whose reports are the organization's. */
const WRITERS = new Set(['administrator', 'analyst']);
/** Refusals after which the list here may be old, or the sign-in over: a sync says. */
const OLD_LIST = new Set([
  'not_signed_in',
  'not_member',
  'not_accepted',
  'forbidden',
  'not_found',
  'conflict',
]);
/** The steps that open the organization they are about. */
const OPENING = new Set(['open', 'accept']);
/** Refusals of a leave or a delete that say that no earlier try has ended the organization either. */
const STILL_THERE = new Set(['last_admin', 'forbidden']);

const acceptedIn = (kept, org) =>
  kept?.entries.find(entry => entry.id === org && entry.accepted) || null;

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

/** The refusal of a call that the project refused as a stranger's, once lostAccess() answered 'kept'. */
const confirmedAgain = () =>
  refusal('Your access was confirmed again just now. Try again.', 503, 'library_unavailable');

const suspendedText = name =>
  `${name} is suspended by the library owner. You can read its reports, but you cannot start anything new there until that ends.`;

const pausedText = name =>
  `GitHub could not confirm that you are still a member of ${name}. Until it does, you cannot start anything new there, and your reports for it wait on this computer. Try again shortly.`;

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

/** The project's refusal of what only an administrator who was added directly may do. */
const isNotLasting = error =>
  /^you are an administrator through GitHub\b/.test(String(error.message || ''));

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
        `You no longer have access to ${org}. What you made for it stays there.`,
        403,
        'not_member',
      );
    case 'not_accepted':
      return refusal(`Accept the invitation to ${org} first.`, 409, 'not_accepted');
    case 'forbidden':
      if (isNotLasting(error))
        return refusal(
          `You are an administrator of ${org} through GitHub. Only an administrator who was added to ${org} directly can do this.`,
          403,
          'not_lasting',
        );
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
      return refusal(suspendedText(Org), 409, 'suspended');
  }
  return refusal(UNAVAILABLE, 503, 'library_unavailable');
}

/**
 * The organizations of session (createSharedSession), asked for through client. timers is
 * { setTimeout, clearTimeout }, timings some of TIMINGS; tests pass both. access says how the look at
 * GitHub went (github-access.cjs createGithubAccessCheck).
 */
function createOrganizations({
  session,
  client,
  access = null,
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
  /** The project's host, as a report's stamp names it. */
  const { project } = session.status();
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
      /** When the person last had the project asked at once (refresh({ now: true })), or null. */
      forcedAt: null,
      /** lostAccess() in flight, by organization. */
      losing: new Map(),
      /** The organizations that refused the person's role, while the new role cannot be saved here. */
      roleRefused: new Set(),
      /** The paused memberships that the last answer named, or null before one. */
      paused: null,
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

  /** The accepted entries of who's record. */
  function memberships(who = person()) {
    const kept = who && session.organizationRecord(who);
    if (!kept) return [];
    const { roleRefused } = viewOf(who);
    return kept.entries
      .filter(entry => entry.accepted)
      .map(entry => (roleRefused.has(entry.id) ? { ...entry, role: 'viewer' } : entry));
  }

  function active() {
    const who = person();
    const org = who && session.organizationRecord(who)?.active;
    const entry = org ? memberships(who).find(({ id }) => id === org) : null;
    if (!entry) return null;
    const { id, slug, name, role, lasting, paused } = entry;
    return { id, slug, name, role, lasting, paused };
  }

  const isPaused = (org, who = person()) =>
    Boolean(who) && acceptedIn(session.organizationRecord(who), org)?.paused === true;

  function pausedRefusal(org) {
    return isPaused(org)
      ? refusal(pausedText(acceptedIn(record(), org).name), 409, 'paused')
      : null;
  }

  function mayDeliver(org, who = person()) {
    if (closed || !who) return false;
    const entry = memberships(who).find(({ id }) => id === org);
    return Boolean(entry) && WRITERS.has(entry.role) && !entry.suspended && !entry.paused;
  }

  /** Whose items this computer shows now: the person in the open organization, or null for own work. */
  function scope() {
    const open = active();
    return open ? Object.freeze({ project, githubId: person().githubId, org: open.id }) : null;
  }

  function endsWork(work) {
    const who = person();
    if (closed || !who || work.project !== project || work.githubId !== who.githubId) return false;
    if (isPaused(work.org, who)) return false;
    return Boolean(session.organizationRecord(who)) && !mayDeliver(work.org, who);
  }

  /** Why the person may start nothing in the open organization, or null: they may, or none is open. */
  function startRefusal(open) {
    if (!open || mayDeliver(open.id)) return null;
    if (open.paused) return pausedRefusal(open.id);
    return WRITERS.has(open.role)
      ? refusal(suspendedText(open.name), 409, 'suspended')
      : refusal(viewerText(open.name), 403, 'viewer');
  }

  /** named is what the page that starts the work names, null when it names nothing; undefined without a page. */
  function workContext(named) {
    const open = active();
    // A script, or a page loaded before the project said that it has organizations.
    if (named === null && person())
      throw refusal(
        'This request does not say which organization its results are for. Nothing was started. Load the page again, or send the id of the open organization, or "none", as organization.',
        409,
        'organization_changed',
      );
    if (named !== undefined && !isNamed(named, person() ? (open?.id ?? null) : undefined))
      throw refusal(
        'The open organization has changed. Nothing was started. Load the page again.',
        409,
        'organization_changed',
      );
    const refused = startRefusal(open);
    if (refused) throw refused;
    return scope();
  }

  function block() {
    const who = person();
    if (!who) return null;
    const kept = session.organizationRecord(who);
    const known = viewOf(who);
    let current = known.answered || kept?.syncedAt ? 'ready' : 'checking';
    if (known.offline) current = 'offline';
    const roles = new Map(memberships(who).map(({ id, role }) => [id, role]));
    const paused =
      known.paused ||
      (kept?.entries || []).filter(entry => entry.paused).map(({ id, name }) => ({ id, name }));
    return {
      state: current,
      screen: known.answered
        ? state.screenOf({
            state: current,
            record: kept,
            canCreate: known.canCreate,
            paused: paused.length,
          })
        : null,
      active: active(),
      startRefused: startRefusal(active())?.message ?? null,
      list: (kept?.entries || []).map(entry => ({
        ...entry,
        role: roles.get(entry.id) ?? entry.role,
        addedBy: known.addedBy.get(entry.id) || null,
      })),
      canCreate: known.canCreate,
      notNow: kept?.notNow === true,
      lost: kept?.lost || null,
      githubAccess: access?.state(who) ?? null,
      githubRefused: access?.refused(who) ?? [],
      paused,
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

  /**
   * The project refused who's publish to org with code ('forbidden' or 'suspended'): one sync reads
   * the new role or the suspension. While its answers cannot be kept here, this asks for no further
   * one, and a refused role counts as 'viewer' until an answer is saved.
   */
  async function deliveryRefused(org, who, code) {
    if (closed || !session.isCurrent(who)) return;
    const known = viewOf(who);
    if (!isUnkept(known)) await track(session.syncMe());
    if (code !== 'forbidden' || !session.isCurrent(who) || known.unkeptAt === null) return;
    known.roleRefused.add(org);
    changed();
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
    known.roleRefused.clear();
    known.canCreate = answer.canCreate === true;
    known.paused = state.pausedFrom(answer.paused);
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
    const openNow = () => session.organizationRecord(who)?.active ?? null;
    let openBefore = null;
    const attempt = async turn => {
      const entry = session.organizationRecord(who)?.entries.find(item => item.id === org);
      called = entry?.name || title;
      let fresh = false;
      const sync = async () => {
        fresh = false;
        const answer = await turn.sync({ githubAccess: 'none' });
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
        openBefore = openNow();
        throw (raisedCode(error) === 'not_member' && pausedRefusal(org)) || error;
      }
      await quietly();
      // Replaced or signed out during a sync: the status is not this person's any more.
      if (!session.isCurrent(who)) throw signedOut();
    };
    const queued = session.exclusive(who, attempt).catch(async error => {
      if (error?.code !== 'paused' || !access?.isDue(who)) throw error;
      // Outside the queue: it waits for its own turn there.
      const said = await lostAccess(org, who);
      if (said === 'kept')
        return session.exclusive(who, turn => {
          if (OPENING.has(step) && ![openBefore, org].includes(openNow()))
            throw refusal(
              `The open organization has changed meanwhile, so ${called} was not opened. Load the page again.`,
              409,
              'organization_changed',
            );
          return attempt(turn);
        });
      if (!session.isCurrent(who)) throw signedOut();
      throw said === 'lost' ? new SupabaseError('forbidden', 'not_member', 'Not confirmed') : error;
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

  /** A paused membership is not in the list, and has not ended. */
  const goneFrom = org => answer =>
    ![...answer.organizations, ...state.pausedFrom(answer.paused)].some(row => row?.id === org);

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

  async function leave(org) {
    const who = await requirePerson();
    requireOrganization(org);
    return end(who, org, { step: 'leave', method: 'threatlint_leave_organization' });
  }

  /**
   * Deletes the open organization for everyone; the project refuses anyone but an administrator. name
   * is what the person typed to confirm it: the organization's own name.
   */
  async function deleteOrganization({ organization, name } = {}) {
    const who = await requirePerson();
    const org = requireOrganization(organization);
    const confirm = () => {
      const open = active();
      if (open?.id !== org)
        throw refusal(
          'Another organization is open now. Load the page again.',
          409,
          'organization_changed',
        );
      if (typeof name !== 'string' || name.trim().normalize() !== open.name.normalize())
        throw refusal(`Enter ${open.name} to delete it.`, 400, 'name_differs');
    };
    return end(who, org, {
      step: 'delete',
      method: 'threatlint_delete_organization',
      confirm,
    });
  }

  /**
   * The person ends org for themselves with this function of the project: no loss is shown and nothing
   * else is opened. When an earlier try had an outcome nobody learned, not_member means that it
   * worked, unless a sync says that the membership is only paused. confirm() may refuse in the step's
   * own turn, before anything is saved or asked.
   */
  function end(who, org, { step, method, confirm = () => {} }) {
    return run(who, { step, org }, async turn => {
      confirm();
      const kept = session.organizationRecord(who);
      const tried = Boolean(kept?.leaving.some(item => item.id === org));
      update(who, record => state.leaving(record, org, { now: now() }));
      try {
        await answered(turn, () => turn.call(method, { p_org: org }), goneFrom(org));
      } catch (error) {
        if (unclear(error) || !session.isCurrent(who)) throw error;
        if (!tried || STILL_THERE.has(error.code)) stays(who, org);
        if (!tried || error.code !== 'not_member') throw error;
        await turn.sync().catch(reason => sayFailed('a sync before an end', reason));
        if (isPaused(org, who)) {
          stays(who, org);
          throw error;
        }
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

  /** Whether at is longer ago than ms. A time from the future: the clock was set back. */
  function isOld(at, ms = settings.staleMs) {
    const age = now() - at;
    return age < 0 || age > ms;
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
   * For the page's focus (with check, its minute; with now, the person's own click): see the header. A
   * sync or check that fails is not a failure of refresh(): the status says 'offline'. One that is not
   * its turn yet waits for a refresh that runs, and leaves the status's syncedAt to say how old it is.
   */
  async function refresh({ check = false, now: atOnce = false } = {}) {
    const who = await requirePerson();
    if (check === true) return confirmAccess();
    const known = viewOf(who);
    const forced =
      atOnce === true && (known.forcedAt === null || isOld(known.forcedAt, settings.forceMs));
    if (forced) {
      known.forcedAt = now();
      // One that runs already looks at GitHub less far than the person's own click.
      await known.refreshing;
      if (!session.isCurrent(who)) return;
    }
    if (!forced && !known.refreshing && !isStale(who)) return;
    known.refreshing ||= track(
      session
        // Asked again in its turn: a sync queued before it may just have answered.
        .exclusive(who, turn =>
          forced || isStale(who) ? turn.sync({ githubAccess: forced ? 'all' : 'mine' }) : null,
        )
        .catch(error => sayFailed('a refresh', error))
        .finally(() => {
          known.refreshing = null;
        }),
    );
    await known.refreshing;
  }

  /**
   * Confirms the membership of the open organization by a read that writes no event, at most once
   * every checkMs. A refusal goes to lostAccess(); no answer makes the state 'offline'. The first
   * answer after that syncs, and so does one with another role or suspension than is known here, or for
   * an organization that is paused here. Never fails.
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
    let answer;
    try {
      answer = await call(who, 'threatlint_organization_state', { p_org: org });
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
    if (!session.isCurrent(who) || isUnkept(known)) return;
    const { role, suspended, paused } = acceptedIn(session.organizationRecord(who), org) || {};
    const isNews =
      state.ROLES.includes(answer?.role) &&
      (answer.role !== role || (answer.suspended === true) !== suspended || paused);
    if (known.offline || isNews) await session.syncMe();
  }

  /**
   * A call refused who as no member of org: one sync decides, for however many calls were refused
   * together. Answers 'lost' (the project no longer lists it: the record says so, with the notice if
   * it was open and the person did not leave it themselves), 'kept' (it still does), or 'unknown' (the
   * membership is paused, the project could not be asked, its answer could not be kept, or who is not
   * signed in any more). Never fails, and never awaited inside session.exclusive().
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
          const { syncedAt } = session.organizationRecord(who) || {};
          if (isPaused(org, who) && !isOld(syncedAt) && !access?.isDue(who)) return 'unknown';
          await turn.sync({ githubAccess: 'mine' });
          if (!session.isCurrent(who) || known.offline || isPaused(org, who)) return 'unknown';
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
    project,
    memberships,
    mayDeliver,
    endsWork,
    scope,
    workContext,
    pausedRefusal,
    deliveryRefused,
    refresh,
    confirmAccess,
    create,
    accept,
    decline,
    open,
    leave,
    deleteOrganization,
    notNow,
    lostAccess,
    onChange,
    settle,
    close,
  };
}

/**
 * Whether what a page names (an organization's id, or 'none' when it shows none) is what is open now:
 * an id, null with none open, or undefined where none can be open (0001, the email code, signed out).
 * Only there a page may name nothing.
 */
const isNamed = (named, open) =>
  (named ?? (open === undefined ? 'none' : null)) === (open ?? 'none');

module.exports = {
  createOrganizations,
  organizationFailure,
  confirmedAgain,
  isNamed,
  ORGANIZATION_TIMINGS: TIMINGS,
};
