'use strict';

/**
 * The member's sign-in to the shared report library through Supabase Auth, the tokens it gives,
 * membership of the library, and the consent to share. Only Node holds a token; status() never
 * carries one, nor anything of a sign-in in progress but its one-time local start link.
 *
 * The project's sign-in method (config.signIn, config.cjs) picks one of two ways in:
 * - 'email' (the default): an emailed one-time code (requestCode, verifyCode), the 0001 library's
 *   sign-in. The GitHub steps answer 409 wrong_method.
 * - 'github': GitHub through Supabase's PKCE flow with a loopback redirect (github-sign-in.cjs).
 *   startGitHubSignIn arms one attempt, and reopenGitHubSignIn opens its start link again while it
 *   is unused; the Workbench's start route hands the browser on once (takeStart), its callback
 *   route takes the attempt (takeAttempt) and completeGitHubSignIn exchanges the code. The exchanged sign-in is only held, in memory, until the person confirms
 *   it is their account in the Workbench (confirmGitHubSignIn): Supabase does not bind a flow to a
 *   browser, so anyone who learns an attempt could otherwise deliver their own sign-in to it. Then
 *   threatlint_sync_me() says which library the project runs (below). The email steps answer 409
 *   wrong_method.
 *
 * Everything is kept in one file, <storageDir>/shared-library.json (never in THREATLINT_HOME, so the
 * desktop app and `npm start` never share a refresh token), written atomically with mode 0600:
 *
 *   { version: 2, origin, project, bannerDismissed, consent: { "<host>|<uid>": shareFrom },
 *     welcomedProject: "<host>" | null,
 *     session: { protection, email, userId, refreshToken, accessToken, expiresAt, member } | null,
 *     githubSession: { protection, userId, githubId, login, name, schema, refreshToken,
 *                      accessToken, expiresAt, member } | null,
 *     organizations?: { "<host>|<GitHub number>": PersonRecord },
 *     organizationEnded?: "<host>",
 *     githubSessionPaused?: true }
 *
 * - session is the email sign-in, githubSession the GitHub one; each mode uses its own. Version 1
 *   files (no welcomedProject, no githubSession) read as version 2. An older build reads only
 *   session, so it can never take a GitHub sign-in for an email one.
 * - Email mode does not use githubSession, welcomedProject or organizations and writes them back
 *   exactly as it found them, so a developer who switches back and forth keeps both sign-ins. It marks the file
 *   githubSessionPaused while it holds a GitHub sign-in: nobody shows as signed in meanwhile, so when
 *   GitHub mode takes that sign-in up again it narrows its person's consent to that moment, as at a
 *   new sign-in. A verified email sign-in of another user replaces a GitHub sign-in it holds (the
 *   sharing rule counts and lists it, and it is ended at the project), as any new sign-in replaces
 *   the one before; a linked member's own is kept.
 * - GitHub mode clears a saved email sign-in on its first load, keeping origin, consent and the
 *   banner, and ends it at the project in the background (logout?scope=local with its access token
 *   as saved, best effort, never a refresh first): an email session's user id may not be the GitHub
 *   account's, and it has no GitHub account number. It is cleared before the project answers: an
 *   app that quits meanwhile must not leave it for email mode to take up with its earlier answer.
 * - A Workbench with no team library this launch (no project, or settings that are not valid) marks
 *   a saved GitHub sign-in githubSessionPaused too, once it listens (session-file.cjs
 *   pauseStoredGitHubSession): nobody shows as signed in then either.
 * - githubSession stores no email: the GitHub account number (githubId, from the token answer's
 *   identities, never user_metadata), the login and the name. schema is what the project answered:
 *   '0004' (threatlint_sync_me exists: organizations, no library membership in this version, so the
 *   library stays on this computer), '0001' (the members table decides, as for email), or null (not
 *   known yet: the publisher's membership checks ask again).
 * - organizations is what each person of a 0004 project chose on this computer, and what the last
 *   sync listed for them (organization-state.cjs; organizations.cjs runs the steps). It is read before
 *   anything else of the file is judged, so it outlives a sign-out and a change of project. It never
 *   holds a token, an email or a key, and is left out while it is empty. An older build drops it: this
 *   computer then asks again.
 * - organizationEnded is the project that ended a sign-in, not the person, while they had an
 *   organization open here: nobody is signed in, and the work that goes on may still be meant for it
 *   (knowsPerson()). It goes at a new sign-in, a sign-out, or Continue without signing in. An older
 *   build drops it.
 * - welcomedProject is the project whose welcome dialog was answered (Continue without signing in,
 *   or a sign-in): it is shown once per project.
 * - protection 'safeStorage': the two token fields hold base64 ciphertext of the secretBox Electron
 *   passes in. 'sealed' (no secretBox, as under npm start, or one that could not encrypt a new
 *   sign-in, such as a locked keychain): the tokens are encryptedRefreshToken and
 *   encryptedAccessToken instead, sealed (secret-box.cjs, store 'shared-library', record the user id,
 *   bound to the project) under the secrets.key of the storage folder, which it shares with the
 *   integrations registry there. 'file': plain tokens an older build saved in session; they are read
 *   once and stored again sealed (or under the secretBox). A file that says safeStorage or sealed is
 *   never rewritten in a weaker form: without its key, or when decryption fails, the sign-in is
 *   unreadable, the state is signed_out with a notice, and the ciphertext stays until a new sign-in
 *   or a sign-out replaces it. Nobody shows as signed in then, so that person's shareFrom is saved
 *   as PAUSED_CONSENT (later than any report) until a launch reads the sign-in again and moves it
 *   to that moment, as at a new sign-in (below).
 * - member is the last membership answer: { name, email }, false (not a member) or null (unknown, or
 *   not applicable on a 0004 project).
 * - A refresh token is rotated at each refresh: the one before it, reused, is answered with the
 *   current pair, and an older one is refused (refresh_token_already_used), which ends nothing at the
 *   project (deploy/supabase/README.md, Phase 0 check 14). So one refresh runs at a time (every caller
 *   joins it) and the rotated pair is saved before the new access token is used. A refresh refused
 *   with a code after which the saved refresh token never works again (SESSION_GONE) signs out on
 *   this computer only, with no logout; a network error, a timeout or a 5xx never does.
 * - A change of project (config.host differs from project) discards both sign-ins; consent is kept
 *   per project and user.
 * - origin is this installation's random UUID: a shared report keeps its local reference only on the
 *   installation that published it.
 * - Consent widens only by an explicit answer and narrows at each new sign-in: "share existing
 *   reports too" sets shareFrom to 0, and "only new" keeps the shareFrom already saved. A new sign-in
 *   (a verified email code, or a GitHub sign-in the person confirmed; never a refresh or a restart)
 *   moves that person's shareFrom up to the moment of the sign-in, so reports saved while they were
 *   signed out (anonymous use, or someone else's sign-in) are never published without an answer.
 *   Taking up a stored sign-in that a launch could not read, or a GitHub sign-in that was paused
 *   (above), narrows it the same way.
 * - The sharing rule (sharing-rule.cjs) keeps who has signed in with this store in a file of its own,
 *   <storageDir>/shared-library-people.json, which an older build never rewrites. Once someone else
 *   has used the store it is restricted for good: "share existing reports too" answers 409
 *   earlier_reports_not_yours, and status.restricted is true. The rule is applied at each new
 *   sign-in and each consent answer, in both modes; never at a restart, so an upgrade changes
 *   nothing. GitHub mode also records the user of an email sign-in it ends.
 * - A sign-in whose membership read failed (a network blip) reads it once more after about a second;
 *   until membership is known the status says so (notice NOTICES.checking).
 * - A store started for one session is dropped when the session changed meanwhile (a sign-out while
 *   the box was encrypting), and so is a confirmed GitHub sign-in a sign-out or a new start
 *   overtook, so a sign-out is never undone. A sign-out clears only the sign-in it began with: a
 *   new one stored while the project was ending that one stays. settle() waits for the
 *   decryption, the refresh and the best-effort sign-outs in flight; after close() a late write
 *   never creates the storage folder again.
 *
 * The person (GitHub mode). What the project answers for one person must never be taken for another's,
 * nor for the same person's later sign-in: pin() names the stored sign-in, isCurrent(pin) says whether
 * it still is the one, and everything that runs after an await for a 0004 project is asked again with
 * the pin (withTokenFor does it before the token is used, before the retry, and after the answer).
 * exclusive(pin, work) is the one queue of a sign-in: every sync and every organization step runs in
 * it, one after the other, so an older sync answer never undoes a newer step. The rules that keep it
 * from waiting for itself:
 * - work gets a turn whose sync() runs a sync inside the queue. Every other way to a sync (syncMe,
 *   checkMembership, a confirmation) waits for its own turn, so work never awaits one of those.
 * - A refresh, or a 0001 library call, that finds the 0001 library gone asks for a sync and never
 *   waits for it: the call itself may be running in the queue, and the sync may need that refresh.
 * - A failed piece of work fails its caller only. The next one runs.
 * - A new sign-in has a queue of its own, so it never waits for the last person's slow request.
 *
 * Before a sync the person's membership of GitHub organizations may have to be looked at
 * (github-access.cjs, set by beforeSync()). syncNow(), which every sync runs, awaits that work first, so
 * it follows the queue's rules too: it never calls exclusive(), syncMe() or lostAccess(), bounds its own
 * time, and a failure of it is logged and changes nothing about the sync. githubAccess says how far it
 * looks: 'all' (a confirmed sign-in, the person's own refresh), 'mine' (every other sync), or 'none'
 * (the syncs inside an organization step, which someone waits for): then it only notes that nobody looked.
 *
 * GitHub sign-in in memory: at most one attempt (5 minutes: Supabase forgets the flow then), deleted
 * by takeAttempt before anything is awaited so two callbacks can never both exchange it; at most one
 * exchanged sign-in waiting for confirmation (2 minutes, then ended at the project). A new start
 * replaces both; a cancel also stops a start still reading the settings. The first answer to the
 * confirmation decides, and while Continue is carried out the status shows the sign-in finishing,
 * not the question. The project's sign-in settings are read once per launch before the first start, so
 * a project without GitHub answers 409 github_off at once instead of a five-minute wait.
 *
 * Failures the sign-in routes answer are HttpErrors with a code and the texts in TEXTS (email) and
 * github-sign-in.cjs TEXTS (GitHub).
 *
 * forgetStoredSession(storageDir) (session-file.cjs, re-exported here) clears the saved email
 * sign-in in the file without a session object: the desktop's store fold-back uses it before the
 * Workbench starts.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { writeFileAtomic } = require('../atomic-file.cjs');
const { HttpError } = require('../http.cjs');
const { line } = require('../data/library-model.cjs');
const { SupabaseError } = require('./client.cjs');
const secrets = require('../secret-box.cjs');
const { FILE, forgetStoredSession } = require('./session-file.cjs');
const {
  entriesOf,
  readPeople,
  writePeople,
  withEntries,
  applySharingRule,
} = require('./sharing-rule.cjs');
const { adoptedProfile, UNKNOWN_PROFILE } = require('./legacy-profile.cjs');
const {
  readOrganizations,
  boundPeople,
  personKey,
  atNewSignIn,
} = require('./organization-state.cjs');
const {
  createAttempt,
  authorizeUrl,
  startLink,
  failureText,
  githubIdentityOf,
  ATTEMPT_MS,
  CONFIRM_MS,
  NONCE,
  GITHUB_ID,
  LOGIN,
} = require('./github-sign-in.cjs');

/** The other file in the storage folder that may hold values sealed under its secrets.key. */
const REGISTRY_FILE = 'integration-management.json';
const STORE = 'shared-library';
const VERSION = 2;
/** An access token is refreshed when it expires within this long. */
const REFRESH_MARGIN_MS = 60_000;
/**
 * The shareFrom of a person whose stored sign-in a launch could not read: later than any report,
 * so nothing saved meanwhile is shared on their earlier answer. The launch that reads the sign-in
 * again replaces it with that moment.
 */
const PAUSED_CONSENT = Number.MAX_SAFE_INTEGER;
/** The project's sign-in settings are a quick read the person waits on before their browser opens. */
const SETTINGS_TIMEOUT_MS = 10_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/;
const CODE = /^\d{6,10}$/;
/**
 * Refresh answers after which the saved refresh token never works again: sign out locally and never
 * retry. refresh_token_already_used ends nothing at the project (Phase 0 check 14): the session goes
 * on for whoever holds its current token.
 * validation_failed is GoTrue's answer to a refresh token this project never issued.
 */
const SESSION_GONE = new Set([
  'refresh_token_already_used',
  'refresh_token_not_found',
  'session_not_found',
  'session_expired',
  'user_banned',
  'user_not_found',
  'validation_failed',
]);
const NOTICES = Object.freeze({
  unreadable: 'The saved sign-in could not be read on this computer; sign in again.',
  signedOut: 'Signed out: sign in again.',
  checking: 'Checking your membership of the library…',
  checkingAccount: 'Checking your account…',
});
/** After a sign-in whose membership read failed, it is read once more after this long. */
const MEMBERSHIP_RETRY_MS = 1000;
const UNAVAILABLE =
  'The shared library could not be reached. Check your connection and try again shortly.';
const TEXTS = Object.freeze({
  otp_disabled: email =>
    `${email} has no account in this library. Ask the library owner to add you.`,
  signup_disabled: () =>
    'Your account is not confirmed yet. Ask the library owner to confirm it (Add user with Auto Confirm).',
  otp_expired: () =>
    'The code is wrong or has expired, or a mail link scanner used it. Request a new code.',
  rate_limited: () => 'Too many requests; wait a minute and try again.',
  not_member: email =>
    `Signed in as ${email}, but you are not a member of this library yet. Ask the library owner to add you.`,
  wrong_method: method =>
    method === 'github'
      ? 'This team library signs in with GitHub.'
      : 'This team library signs in with an email code.',
  nothing_to_confirm: () =>
    'There is no GitHub sign-in waiting to be confirmed. Start again in Threatlint.',
  invalid_confirmation: () => 'Answer whether to continue as this GitHub account.',
  earlier_reports_not_yours: () =>
    'Reports saved on this computer before you signed in stay on this computer, because someone else has used Threatlint here.',
  not_saved: () =>
    'This change could not be saved on this computer. Free some disk space, or check that Threatlint may write to its data folder, then try again.',
  not_protected: () =>
    'You could not be signed in, because this computer’s protected storage could not save the sign-in. Unlock your keychain or keyring, check that Threatlint may write to its data folder, then try again.',
  // Also the GitHub sign-in's text when the code could not be exchanged (exchangeFailure).
  library_unavailable: () => UNAVAILABLE,
});

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

/** The HttpError a sign-in route answers for a failed Supabase call. */
function signInFailure(error, email) {
  if (!(error instanceof SupabaseError)) return error;
  if (error.kind === 'rate_limited') return refusal(TEXTS.rate_limited(), 429, 'rate_limited');
  if (error.kind === 'auth' && error.code === 'otp_disabled')
    return refusal(TEXTS.otp_disabled(email), 403, 'otp_disabled');
  if (error.kind === 'auth' && error.code === 'signup_disabled')
    return refusal(TEXTS.signup_disabled(), 403, 'signup_disabled');
  if (error.kind === 'auth' && error.code === 'otp_expired')
    return refusal(TEXTS.otp_expired(), 400, 'otp_expired');
  if (error.kind === 'auth' && error.code === 'email_address_not_authorized')
    return refusal(
      `The library cannot send email to ${email} yet: its project needs its own mail server (custom SMTP). Ask the library owner.`,
      403,
      error.code,
    );
  if (error.kind === 'auth' || error.kind === 'refused')
    return refusal(
      `The sign-in was refused (${error.code || 'unknown reason'}). Request a new code and try again.`,
      400,
      error.code || 'sign_in_refused',
    );
  return refusal(TEXTS.library_unavailable(), 503, 'library_unavailable');
}

/**
 * { code, message } for a failed PKCE exchange: GoTrue's code when it gave one. Too many requests
 * and a project that cannot be reached say what they say for the email code (TEXTS), one text each.
 */
function exchangeFailure(error) {
  const unreachable = { code: 'library_unavailable', message: TEXTS.library_unavailable() };
  if (!(error instanceof SupabaseError)) return unreachable;
  if (error.kind === 'rate_limited') return { code: 'rate_limited', message: TEXTS.rate_limited() };
  if (error.kind === 'unavailable' && error.code !== 'bad_session') return unreachable;
  return failureText({ errorCode: error.code });
}

function signedOutError() {
  return new SupabaseError('unavailable', 'signed_out', 'Not signed in to the shared library');
}

/** Why something failed, for a log line: its kind and code, never a token, a URL or a body. */
function reasonOf(error) {
  return [error?.kind, error?.code].filter(Boolean).join(' ') || 'error';
}

function emailOf(value) {
  const email = typeof value === 'string' ? value.trim() : '';
  if (email.length > 320 || !EMAIL.test(email))
    throw refusal('Enter your email address.', 400, 'invalid_email');
  return email;
}

/**
 * Whether reading the 0001 library's members says that this library is not there any more: 0004 moves
 * its table away (404), and a project may refuse what is left of it (42501).
 */
function libraryGone(error) {
  return (
    error instanceof SupabaseError &&
    (error.kind === 'not_found' || (error.kind === 'forbidden' && error.code === '42501'))
  );
}

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : null;

/** value and everything in it, frozen. */
function frozen(value) {
  if (value && typeof value === 'object') Object.values(Object.freeze(value)).forEach(frozen);
  return value;
}

/** The stored membership answer: { name, email }, false or null. */
function memberOf(value) {
  if (value === false) return false;
  const member = objectOf(value);
  return member ? { name: line(member.name, 80), email: line(member.email, 320) } : null;
}

/**
 * The member's session with the library's project. config is sharedLibraryConfig()'s { url, key,
 * host, signIn }; client a createSupabaseClient for it; secretBox Electron's { encrypt(text) ->
 * base64, decrypt(base64) -> text }, or null (tokens are then sealed under storageDir's secrets.key).
 * The file is read when the session is created; load() decrypts its tokens (every async method waits
 * for it).
 *
 * GitHub mode only: openExternal(link) opens the one-time start link in the system browser
 * (Electron; without it the page offers the link itself), at the start and again when the person
 * asks while the link is unused (reopenGitHubSignIn); focus() brings the Workbench window to
 * the front when an exchanged sign-in waits for the person. Both modes: adoptedFrom is the id (32
 * hex) of the 18 December per-account folder this store was adopted from
 * (desktop/store-migration.cjs), 'unknown' (legacy-profile.cjs UNKNOWN_PROFILE: adopted from such a
 * folder whose id is not known), or null; the sharing rule then lets only that folder's GitHub
 * account share reports saved before its sign-in (sharing-rule.cjs). A folder id is kept in the
 * people file the first time it is given, and used when a later launch passes null (its fold-back
 * failed, so it could not tell). randomBytes and timers ({ setTimeout, clearTimeout }) are injected
 * by tests.
 */
function createSharedSession({
  config,
  storageDir,
  client,
  secretBox = null,
  now = Date.now,
  log = message => console.error(message),
  membershipRetryMs = MEMBERSHIP_RETRY_MS,
  openExternal = null,
  focus = null,
  adoptedFrom = null,
  randomBytes = crypto.randomBytes,
  timers = { setTimeout, clearTimeout },
} = {}) {
  if (typeof config?.host !== 'string' || !config.host)
    throw new TypeError('The shared library session needs its project');
  if (typeof storageDir !== 'string' || !storageDir)
    throw new TypeError('The shared library session needs a storage folder');
  if (typeof client?.auth !== 'function' || typeof client.rest !== 'function')
    throw new TypeError('The shared library session needs a Supabase client');
  const method = config.signIn === 'github' ? 'github' : 'email';
  /** The file's field that holds this mode's sign-in. */
  const FIELD = method === 'github' ? 'githubSession' : 'session';
  const box =
    secretBox && typeof secretBox.encrypt === 'function' && typeof secretBox.decrypt === 'function'
      ? secretBox
      : null;
  /** What the desktop said about this store's 18 December folder this launch. */
  const adoptedOption = adoptedProfile(adoptedFrom);
  const file = path.join(storageDir, FILE);
  const listeners = new Set();
  // The folder's key is created by the first seal only when nothing sealed is there: the registry's
  // file, or a session of ours still readable (an unreadable one is being replaced).
  const sealedBox = secrets.createSecretBox(storageDir, {
    hasSealedData: () =>
      (active()?.protection === 'sealed' && !unreadable) || registryHasSealedData(),
  });

  /**
   * What the file holds. session and githubSession are stored records (tokens as stored). In GitHub
   * mode session is an email sign-in waiting to be ended; in email mode githubSession,
   * welcomedProject and organizations are whatever the file held, written back unchanged.
   */
  const saved = {
    origin: null,
    project: config.host,
    bannerDismissed: false,
    consent: {},
    welcomedProject: null,
    session: null,
    githubSession: null,
    organizations: undefined,
    organizationEnded: undefined,
  };
  /** The session's plain tokens, once load() has read them; null while unread or unreadable. */
  let tokens = null;
  let pendingEmail = '';
  let notice = '';
  /** True when the stored session cannot be read here; it stays stored until replaced. */
  let unreadable = false;
  /** True while the file is there but could not be read: who is signed in is not known. */
  let fileUnread = false;
  let refreshing = null;
  let loading = null;
  let closed = false;

  // GitHub sign-in, in memory only.
  /**
   * The one attempt: { verifier, challenge, nonce, startId, redirectTo, expiresAt, port, startUsed,
   * opened, selectAccount, generation, timer }. Memory only.
   */
  let attempt = null;
  /** Bumped by a start and a sign-out: an exchange that finishes after either is ended, not offered. */
  let generation = 0;
  /** { expiresAt, opened } while a callback's code is being exchanged. */
  let completing = null;
  /**
   * An exchanged sign-in waiting for the person: { plain, identity, expiresAt, opened, accepted,
   * timer }. accepted once they chose Continue, until it is stored and checked.
   */
  let pending = null;
  /** The last GitHub sign-in failure { code, message }, until the next start or sign-in. */
  let lastError = null;
  /** True once the project's settings said GitHub is on (read once per launch). */
  let githubOffered = false;
  /** How many organizations the last 0004 sync listed, or null. */
  let organizations = null;
  /** The queue of the current sign-in (exclusive): { epoch, tail }, tail settling with its last work. */
  let queue = { epoch: 0, tail: Promise.resolve() };
  /** The sync by which this membership check asked again which library the project runs, or null. */
  let schemaAsked = null;
  /** Told of each sync's outcome (onSynced), and of a sign-in stored or cleared (onPerson). */
  const syncListeners = new Set();
  const personListeners = new Set();
  /** What syncNow() awaits before it asks the project (beforeSync), or null. */
  let accessCheck = null;
  /** together(): how many calls of it run, and whether one of them had something to tell. */
  let holding = 0;
  let untold = false;
  /** The attempts takeAttempt handed out, each completed once. */
  const handedOut = new WeakSet();
  /** Best-effort sign-outs (and the email sign-in's clean-up) in flight, awaited by settle(). */
  const background = new Set();
  /**
   * The person's sign-outs still being carried out. Until one clears the store, the stored sign-in
   * still shows as signed in, so a Continue it overtook waits for it before answering.
   */
  const signingOut = new Set();
  /**
   * How many new sign-ins (not refreshes) were stored this launch. A sign-out clears the store only
   * when none was stored since it began: one made while the project was slow to end the old sign-in
   * (another tab, or the API) is the person's later choice.
   */
  let signIns = 0;
  /**
   * The people file as this session knows it (sharing-rule.cjs): { people, restricted, adoptedFrom }.
   * Memory is never behind the file: a write that failed is tried again with what memory holds, and
   * restricted never turns false again. It holds only what a readable file said and what the rule
   * decided: a file that cannot be read for the moment is peopleUnreadable, which is never saved.
   */
  let sharing = { people: [], restricted: false, adoptedFrom: null };
  /**
   * The people file could not be read at the last look (an I/O error that may pass): the store
   * counts as restricted until a look succeeds, but nothing is saved because of it.
   */
  let peopleUnreadable = false;

  takeUpPeople();
  read();

  /** This mode's stored sign-in record, or null. */
  function active() {
    return saved[FIELD];
  }

  function read() {
    let raw;
    try {
      raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        fileUnread = true;
        log('Shared library: the saved sign-in file could not be read; starting signed out.');
      }
      return;
    }
    const value = objectOf(raw) || {};
    if (typeof value.origin === 'string' && UUID.test(value.origin))
      saved.origin = value.origin.toLowerCase();
    saved.bannerDismissed = value.bannerDismissed === true;
    for (const [key, shareFrom] of Object.entries(objectOf(value.consent) || {}))
      if (Number.isSafeInteger(shareFrom) && shareFrom >= 0) saved.consent[key] = shareFrom;
    if (method === 'github')
      saved.welcomedProject =
        typeof value.welcomedProject === 'string' && value.welcomedProject.length <= 300
          ? value.welcomedProject
          : null;
    else if (value.welcomedProject !== undefined) saved.welcomedProject = value.welcomedProject;
    // Before the returns below: the next write would lose it for a person who is signed out.
    saved.organizations =
      method === 'github' ? readOrganizations(value.organizations) : value.organizations;
    if (typeof value.organizationEnded === 'string' && value.organizationEnded.length <= 300)
      saved.organizationEnded = value.organizationEnded;
    const email = storedSession(value.session);
    // Email mode keeps the GitHub sign-in as the file had it, without reading it.
    const github =
      method === 'github'
        ? storedGitHubSession(value.githubSession)
        : (value.githubSession ?? null);
    if (!email && !github) return;
    if (value.project !== config.host) {
      // Another project: its sign-ins mean nothing here. Consent stays, keyed by project and user.
      writeQuietly();
      return;
    }
    saved.session = email;
    saved.githubSession = github;
    if (method === 'email' && github && value.githubSessionPaused !== true)
      // Said in the file at once: reports saved from now on are not that GitHub person's.
      writeQuietly();
    else if (method === 'github' && github && value.githubSessionPaused === true) {
      // Email mode ran since this GitHub sign-in was last used, and the Workbench showed nobody
      // signed in meanwhile: what was saved then is shared only by an explicit answer, as after a
      // sign-out and a new sign-in. The write drops the mark.
      narrowConsent(github.userId);
      writeQuietly();
    }
    const session = active();
    if (!session) return;
    if (session.protection === 'safeStorage' && !box) {
      unreadable = true;
      notice = NOTICES.unreadable;
      pauseUnreadable(session);
      return;
    }
    // A sign-in that an earlier launch could not read is taken up again (load() pauses it once
    // more if this launch cannot read it either).
    resumePaused(session);
    if (session.protection === 'file')
      tokens = { refreshToken: session.refreshToken, accessToken: session.accessToken };
  }

  function registryHasSealedData() {
    try {
      return fs
        .readFileSync(path.join(storageDir, REGISTRY_FILE), 'utf8')
        .includes(`"${secrets.PREFIX}`);
    } catch {
      return false;
    }
  }

  const sealing = userId => ({
    box: sealedBox,
    store: STORE,
    recordKey: userId,
    context: [['project', config.host]],
  });

  /** The plain tokens of a 'sealed' record; throws the fixed secret-box message when they cannot be opened. */
  function openSealed(session) {
    return {
      refreshToken: secrets.readSecret(session, 'refreshToken', sealing(session.userId)),
      accessToken: secrets.readSecret(session, 'accessToken', sealing(session.userId)),
    };
  }

  /** The two sealed token fields of plain (an empty access token is left out). */
  function sealTokens(plain) {
    const options = sealing(plain.userId);
    const record = secrets.sealInto({}, 'refreshToken', plain.refreshToken, options);
    return plain.accessToken
      ? secrets.sealInto(record, 'accessToken', plain.accessToken, options)
      : record;
  }

  /** The token fields of a stored record, as stored, when they are there; else null. */
  function storedTokens(session) {
    const sealed = session.protection === 'sealed';
    const [refreshField, accessField] = sealed
      ? ['encryptedRefreshToken', 'encryptedAccessToken']
      : ['refreshToken', 'accessToken'];
    if (typeof session[refreshField] !== 'string' || !session[refreshField]) return null;
    if (typeof session[accessField] !== 'string' && !(sealed && session[accessField] === undefined))
      return null;
    return {
      [refreshField]: session[refreshField],
      ...(session[accessField] === undefined ? {} : { [accessField]: session[accessField] }),
    };
  }

  /** A stored email session record with the fields it needs, or null. */
  function storedSession(value) {
    const session = objectOf(value);
    if (!session) return null;
    if (!['safeStorage', 'sealed', 'file'].includes(session.protection)) return null;
    if (typeof session.userId !== 'string' || !UUID.test(session.userId)) return null;
    const stored = storedTokens(session);
    if (!stored) return null;
    return {
      protection: session.protection,
      email: line(session.email, 320),
      userId: session.userId.toLowerCase(),
      ...stored,
      expiresAt: Number.isSafeInteger(session.expiresAt) ? session.expiresAt : 0,
      member: memberOf(session.member),
    };
  }

  /**
   * A stored GitHub session record with the fields it needs, or null. No build ever saved GitHub
   * tokens in plain text, so only safeStorage and sealed are read.
   */
  function storedGitHubSession(value) {
    const session = objectOf(value);
    if (!session) return null;
    if (!['safeStorage', 'sealed'].includes(session.protection)) return null;
    if (typeof session.userId !== 'string' || !UUID.test(session.userId)) return null;
    if (typeof session.githubId !== 'string' || !GITHUB_ID.test(session.githubId)) return null;
    const stored = storedTokens(session);
    if (!stored) return null;
    const name = line(session.name, 80);
    return {
      protection: session.protection,
      userId: session.userId.toLowerCase(),
      githubId: session.githubId,
      login: typeof session.login === 'string' && LOGIN.test(session.login) ? session.login : null,
      name: name || null,
      schema: session.schema === '0001' || session.schema === '0004' ? session.schema : null,
      ...stored,
      expiresAt: Number.isSafeInteger(session.expiresAt) ? session.expiresAt : 0,
      member: memberOf(session.member),
    };
  }

  /**
   * Writes the file from memory (sync, atomic, 0600). The stored sessions are written as stored.
   * Throws the HttpError 500 not_saved, once the reason is logged.
   */
  function write() {
    const content = {
      version: VERSION,
      origin: saved.origin,
      project: config.host,
      bannerDismissed: saved.bannerDismissed,
      consent: saved.consent,
      welcomedProject: saved.welcomedProject,
      session: saved.session,
      githubSession: saved.githubSession,
      // Email mode has what the file held; undefined is left out of the JSON.
      organizations:
        method === 'github' && !Object.keys(saved.organizations || {}).length
          ? undefined
          : saved.organizations,
      organizationEnded: saved.organizationEnded,
      // Email mode keeps a GitHub sign-in it does not use, and says so: GitHub mode then narrows that
      // person's consent when it takes the sign-in up again (read()).
      ...(method === 'email' && saved.githubSession ? { githubSessionPaused: true } : {}),
    };
    try {
      // After close() a late write (a refresh that outlived it) never creates the folder again.
      if (!closed) fs.mkdirSync(storageDir, { recursive: true, mode: 0o700 });
      writeFileAtomic(file, `${JSON.stringify(content, null, 2)}\n`);
      fileUnread = false;
    } catch (error) {
      log(`Shared library: the sign-in file could not be saved (${error?.code || 'error'}).`);
      throw refusal(TEXTS.not_saved(), 500, 'not_saved');
    }
  }

  /** Sets one field of saved and writes the file; when that fails, memory is as before and this throws. */
  function saveField(field, value) {
    const before = saved[field];
    saved[field] = value;
    try {
      write();
    } catch (error) {
      saved[field] = before;
      throw error;
    }
  }

  function writeQuietly() {
    try {
      write();
    } catch {
      /* Logged by write(); memory stays right and the next write tries again. */
    }
  }

  // ── The sharing rule (sharing-rule.cjs) ──────────────────────────────────────────────────────

  /**
   * The people file read again (it is the record that outlives a downgrade, and another Workbench
   * on this store may have written it), joined with what this session already knows and the folder
   * id the desktop gave. While it cannot be read, memory alone (file.readable is false, and the file
   * is never written over).
   */
  function peopleNow() {
    const file = readPeople(storageDir);
    peopleUnreadable = !file.readable;
    const base = file.readable ? file : { people: [], restricted: false, adoptedFrom: null };
    const joined = withEntries(base, sharing.people);
    return {
      people: joined.people,
      restricted: joined.restricted || sharing.restricted,
      // The first id kept stays; UNKNOWN_PROFILE is never kept (it names no folder).
      adoptedFrom:
        base.adoptedFrom ||
        sharing.adoptedFrom ||
        (adoptedOption === UNKNOWN_PROFILE ? null : adoptedOption),
      file,
    };
  }

  /**
   * Keeps next in memory and saves it when the file holds anything else (so a write that failed
   * earlier is made now); a failure is logged, memory kept. A file that could not be read is never
   * written over.
   */
  function savePeople({ file }, next) {
    sharing = {
      people: next.people,
      restricted: next.restricted,
      adoptedFrom: next.adoptedFrom ?? null,
    };
    if (!file.readable) return;
    const same =
      file.restricted === sharing.restricted &&
      file.adoptedFrom === sharing.adoptedFrom &&
      JSON.stringify(file.people) === JSON.stringify(sharing.people);
    if (same) return;
    try {
      // After close() a late write never creates the storage folder again.
      writePeople(storageDir, sharing, { createFolder: !closed });
    } catch (error) {
      log(`Shared library: the people file could not be saved (${error?.code || 'error'}).`);
    }
  }

  /**
   * The people file as it is when the session is made. No rule runs at a start (an upgrade changes
   * nothing); the one thing saved is a folder id the desktop gives for the first time, so that a
   * later launch whose fold-back fails (it then cannot tell) still applies rule (c).
   */
  function takeUpPeople() {
    const current = peopleNow();
    if (!current.file.readable) return;
    if (current.adoptedFrom !== current.file.adoptedFrom) savePeople(current, current);
    else
      sharing = {
        people: current.people,
        restricted: current.restricted,
        adoptedFrom: current.adoptedFrom,
      };
  }

  /** Whether reports saved before a sign-in stay here: restricted, or the people file unreadable now. */
  function restrictedNow() {
    return sharing.restricted || peopleUnreadable;
  }

  /**
   * The 18 December folder this store was adopted from, for rule (c): what the desktop said this
   * launch, else what the people file kept. Two different ids (no fold-back makes them) count as
   * a folder that is not known, which restricts every sign-in.
   */
  function adoptedNow(current = sharing) {
    if (adoptedOption === UNKNOWN_PROFILE) return UNKNOWN_PROFILE;
    if (adoptedOption && current.adoptedFrom && adoptedOption !== current.adoptedFrom)
      return UNKNOWN_PROFILE;
    return adoptedOption || current.adoptedFrom || null;
  }

  /** The users of this project the sign-in file's consent names (each key is <host>|<user id>). */
  function consentUsers() {
    const prefix = `${config.host}|`;
    return Object.keys(saved.consent)
      .filter(key => key.startsWith(prefix))
      .map(key => key.slice(prefix.length));
  }

  /**
   * Applies the sharing rule for person ({ userId, githubId: null for an email sign-in }) and saves
   * the people file when it changed: at a new sign-in (record: the person is listed; otherUsers
   * adds the users of the sign-ins it replaces, others the entries of a replaced sign-in that would
   * otherwise be forgotten) or at a consent answer. Answers whether the store is restricted now.
   */
  function applyRule(person, { record, otherUsers = [], others = [] }) {
    const current = peopleNow();
    const next = applySharingRule(current, {
      person,
      otherUsers: [...consentUsers(), ...otherUsers],
      others,
      adoptedFrom: adoptedNow(current),
      record,
    });
    if (next.reasons.length)
      log(
        `Shared library: reports saved on this computer before a sign-in stay on it from now on (${next.reasons.join(', ')}).`,
      );
    savePeople(current, next);
    return restrictedNow();
  }

  /**
   * Lists people in the people file without applying the rule: the user of an email sign-in that
   * GitHub mode ends, who is otherwise forgotten with it.
   */
  function notePeople(entries) {
    const current = peopleNow();
    const next = withEntries(current, entries);
    if (next.overflow && !current.restricted)
      log(
        'Shared library: reports saved on this computer before a sign-in stay on it from now on (too_many_people).',
      );
    savePeople(current, next);
  }

  /**
   * The person of an email sign-in of userId, as the sharing rule names them. A GitHub sign-in this
   * store keeps for the same user (a linked member: one Supabase user) names their GitHub account,
   * so the entry it recorded counts as theirs (rule a); an email sign-in is still no GitHub sign-in
   * for an adopted store (rule c).
   */
  function emailPerson(userId) {
    const github = storedGitHubSession(saved.githubSession);
    return {
      userId,
      githubId: null,
      linkedGitHubId: github && github.userId === userId ? github.githubId : null,
    };
  }

  /** The person of the stored sign-in, as the sharing rule names them. */
  function storedPerson() {
    const session = active();
    return method === 'github'
      ? { userId: session.userId, githubId: session.githubId }
      : emailPerson(session.userId);
  }

  /** Moves userId's consent up to now: what was saved before is shared only by an explicit answer. */
  function narrowConsent(userId) {
    const key = `${config.host}|${String(userId).toLowerCase()}`;
    if (!Object.hasOwn(saved.consent, key)) return;
    saved.consent[key] =
      saved.consent[key] === PAUSED_CONSENT ? now() : Math.max(saved.consent[key], now());
  }

  /**
   * A new sign-in of person is being stored: a verified email code, or a GitHub sign-in the person
   * confirmed. A refresh or a restart is not one. Runs just before the store writes the sign-in
   * file, so the narrowed consent is saved with the new sign-in. The rule records the person, and
   * the store is restricted when someone else has used it (the users of the sign-ins this one
   * replaces count). Then this person's consent moves up to now: reports saved while they were
   * signed out wait for an explicit answer.
   *
   * Email mode keeps a GitHub sign-in it does not use, for a switch back to GitHub mode. One of
   * someone else is replaced like any other sign-in: listed, counted, cleared in the same write and
   * ended at the project. Kept, a switch back would take it up again without a sign-in, so that
   * person's earlier answer would publish what this one saves. A GitHub sign-in of the same user (a
   * linked member) stays: this sign-in narrows its consent too, which is the same key.
   */
  function signedInHere(person) {
    const userId = String(person.userId).toLowerCase();
    const replaced = (method === 'github' ? [saved.session, saved.githubSession] : [saved.session])
      .filter(Boolean)
      .map(record => record.userId);
    const github = method === 'email' ? storedGitHubSession(saved.githubSession) : null;
    const othersGitHub = github && github.userId !== userId ? github : null;
    if (othersGitHub) replaced.push(othersGitHub.userId);
    applyRule(person, {
      record: true,
      otherUsers: replaced,
      others: othersGitHub ? entriesOf(othersGitHub) : [],
    });
    if (othersGitHub) {
      saved.githubSession = null;
      endStoredSignIn(othersGitHub, 'the GitHub sign-in');
    }
    if (method === 'github') {
      // They start with the chooser, not with the notice of an earlier loss.
      const key = personKey(config.host, person.githubId);
      const record = atNewSignIn(saved.organizations?.[key]);
      if (record) saved.organizations = { ...saved.organizations, [key]: record };
    }
    narrowConsent(userId);
  }

  /** text decrypted by the box; a box may answer { text, reEncrypt } when its key has rotated. */
  async function opened(ciphertext) {
    const answer = await box.decrypt(ciphertext);
    if (typeof answer === 'string') return { text: answer, reEncrypt: false };
    if (typeof answer?.text === 'string')
      return { text: answer.text, reEncrypt: answer.reEncrypt === true };
    throw new TypeError('The secret box answered no text');
  }

  /** The stored session cannot be read here: signed out with a notice, the ciphertext kept. */
  function cannotDecrypt() {
    unreadable = true;
    notice = NOTICES.unreadable;
    log('Shared library: the saved sign-in could not be decrypted; sign in again.');
    pauseUnreadable(active());
    emit();
  }

  /**
   * A stored sign-in this launch cannot read (no keychain, or one that refuses it): the Workbench
   * shows nobody signed in, so what is saved meanwhile may be anyone's. Its person's shareFrom is
   * set to PAUSED_CONSENT and saved at once; the launch that reads the sign-in again moves it to
   * that moment (resumePaused), so what was saved meanwhile is shared only by an explicit answer,
   * as after a sign-out and a new sign-in. consent is a field every build keeps when it writes the
   * file, and an older build reads the paused value as an answer that shares nothing yet.
   */
  function pauseUnreadable(session) {
    const key = session ? `${config.host}|${session.userId}` : '';
    if (!key || !Object.hasOwn(saved.consent, key) || saved.consent[key] === PAUSED_CONSENT) return;
    saved.consent[key] = PAUSED_CONSENT;
    writeQuietly();
  }

  /** The stored sign-in can be read here again: a shareFrom paused meanwhile starts now. */
  function resumePaused(session) {
    if (saved.consent[`${config.host}|${session.userId}`] !== PAUSED_CONSENT) return;
    narrowConsent(session.userId);
    writeQuietly();
  }

  /** Stores the session again in the current protection (a rotated key, or legacy plain tokens). */
  function storeAgain(session) {
    return storeSession({ ...session, ...tokens }, session).catch(() =>
      log('Shared library: the saved sign-in could not be encrypted again.'),
    );
  }

  /** Decrypts the stored tokens once. Idempotent; every async method awaits it. */
  function load() {
    loading ||= (async () => {
      if (method === 'github' && saved.session) endEmailSession(saved.session);
      const session = active();
      if (!session || unreadable) return;
      // Plain tokens an older build saved: stored again sealed (or under the secretBox), once.
      if (session.protection === 'file') return storeAgain(session);
      if (tokens) return;
      if (session.protection === 'sealed') {
        try {
          tokens = openSealed(session);
        } catch {
          cannotDecrypt();
        }
        return;
      }
      let refresh, access;
      try {
        refresh = await opened(session.refreshToken);
        access = session.accessToken
          ? await opened(session.accessToken)
          : { text: '', reEncrypt: false };
      } catch {
        if (active() === session) cannotDecrypt();
        return;
      }
      if (active() !== session) return;
      tokens = { refreshToken: refresh.text, accessToken: access.text };
      // The box's key has rotated: store the tokens again under the new one.
      if (refresh.reEncrypt || access.reEncrypt) await storeAgain(session);
    })();
    return loading;
  }

  /** Runs work in the background (never rejects), so settle() can wait for it. */
  function inBackground(work) {
    const running = Promise.resolve()
      .then(work)
      .catch(() => {})
      .finally(() => background.delete(running));
    background.add(running);
    return running;
  }

  /** Ends a session at the project (logout?scope=local), best effort and in the background. */
  function endAtProject(accessToken) {
    if (typeof accessToken !== 'string' || !accessToken) return;
    inBackground(() =>
      client
        .auth('/logout', { query: { scope: 'local' }, token: accessToken })
        .catch(error =>
          log(`Shared library: a sign-in could not be ended at the project (${reasonOf(error)}).`),
        ),
    );
  }

  /**
   * The access token of a stored record as saved (never refreshed first: a copied store may hold a
   * refresh token already used elsewhere), or '' when it cannot be read here.
   */
  async function savedAccessToken(record) {
    try {
      if (record.protection === 'file') return record.accessToken || '';
      if (record.protection === 'sealed') return openSealed(record).accessToken || '';
      if (box && record.accessToken) return (await opened(record.accessToken)).text;
    } catch {
      // Unreadable here: there is nothing to end, only to clear.
    }
    return '';
  }

  /** Ends a stored sign-in (what: its name in the log) at the project, best effort, in the background. */
  function endStoredSignIn(record, what) {
    return inBackground(async () => {
      const token = await savedAccessToken(record);
      if (token)
        await client
          .auth('/logout', { query: { scope: 'local' }, token })
          .catch(error =>
            log(`Shared library: ${what} could not be ended at the project (${reasonOf(error)}).`),
          );
    });
  }

  /**
   * GitHub mode found a saved email sign-in: it is cleared at once, then ended at the project with
   * its access token as saved, in the background. Origin, consent and the banner stay. Cleared
   * first, because GitHub mode shows nobody signed in by email: kept while the project answers (up
   * to the client's time limit), an app that quits meanwhile would leave it saved, and the next
   * email-mode launch would take it up with its earlier answer and publish what was saved here since
   * (a GitHub member's reports, or anonymous ones) as that member's.
   */
  function endEmailSession(record) {
    // The sharing rule still knows someone signed in here by email once the sign-in is gone.
    notePeople(entriesOf({ userId: record.userId }));
    if (saved.session === record) {
      saved.session = null;
      writeQuietly();
    }
    endStoredSignIn(record, 'the email sign-in');
  }

  /**
   * The protection and token fields of plain, to store in place of replaced (undefined: a new
   * sign-in). A box that cannot encrypt (a locked keychain, say) must not keep the person out: the
   * tokens are sealed then, as without a box. Only a record under the box is never replaced by a
   * sealed one: that throws, and the record stays.
   */
  async function protect(plain, replaced) {
    if (box)
      try {
        const refreshToken = await box.encrypt(plain.refreshToken);
        const accessToken = await box.encrypt(plain.accessToken);
        if (typeof refreshToken !== 'string' || typeof accessToken !== 'string')
          throw new TypeError('The secret box answered no ciphertext');
        return { protection: 'safeStorage', fields: { refreshToken, accessToken } };
      } catch (error) {
        if (replaced?.protection === 'safeStorage') throw error;
        log(
          `Shared library: the system's protected storage could not encrypt the sign-in (${error?.code || error?.name || 'error'}); sealing it with this folder's key.`,
        );
      }
    try {
      return { protection: 'sealed', fields: sealTokens(plain) };
    } catch (error) {
      if (replaced !== undefined) throw error;
      log(`Shared library: the sign-in could not be sealed (${error?.code || 'error'}).`);
      throw refusal(TEXTS.not_protected(), 500, 'not_protected');
    }
  }

  /**
   * Makes plain the current session: encrypts its tokens (protect), keeps them in memory,
   * and saves the file before anyone uses them. Saving may fail (logged); memory is updated anyway,
   * because the old refresh token is refused after the next rotation. expected is the stored session
   * the store replaces (a refresh's, a re-encryption's): when another took its place while the box
   * was encrypting (a sign-out), nothing is stored and it throws signed_out. What it carries over
   * besides the tokens (carried) is read at that same moment, so nothing that a sync recorded while
   * the box was encrypting is undone. A new sign-in passes none: it replaces whatever is there.
   * stillWanted, when given, is asked at the same moment: a confirmed GitHub sign-in that a
   * sign-out or a new start overtook while the box was encrypting answers false, so it is never
   * stored after the person's later choice. beforeStore, when given, runs once nothing can stop the
   * store any more, before the record replaces the stored one and the file is written (a new
   * sign-in's sharing rule, whose narrowed consent goes in that write).
   */
  async function storeSession(plain, expected, stillWanted = null, beforeStore = null) {
    const { protection, fields: sealedTokens } = await protect(plain, expected);
    if (expected !== undefined && active() !== expected) throw signedOutError();
    if (stillWanted && !stillWanted()) throw signedOutError();
    if (expected) plain = { ...plain, ...carried(expected) };
    const record =
      method === 'github'
        ? {
            protection,
            userId: plain.userId,
            githubId: plain.githubId,
            login: plain.login ?? null,
            name: plain.name ?? null,
            schema: plain.schema ?? null,
            ...sealedTokens,
            expiresAt: plain.expiresAt,
            member: plain.member ?? null,
          }
        : {
            protection,
            email: plain.email,
            userId: plain.userId,
            ...sealedTokens,
            expiresAt: plain.expiresAt,
            member: plain.member ?? null,
          };
    beforeStore?.();
    if (expected === undefined) signIns++;
    saved[FIELD] = record;
    tokens = { refreshToken: plain.refreshToken, accessToken: plain.accessToken };
    unreadable = false;
    if (expected === undefined && method === 'github') {
      // The last person's refresh in flight answers nothing for this one, who must not wait for it.
      refreshing = null;
      schemaAsked = null;
      saved.organizationEnded = undefined;
      tellPerson();
    }
    writeQuietly();
  }

  /** byProject: the project ended the sign-in, and the person did not ask for it. */
  function clearSession(withNotice = '', { byProject = false } = {}) {
    // Email mode leaves it as it was found, like the other GitHub fields.
    if (method === 'github') {
      if (!byProject) saved.organizationEnded = undefined;
      else if (organizationRecord(pin())?.active) saved.organizationEnded = config.host;
    }
    saved[FIELD] = null;
    tokens = null;
    unreadable = false;
    refreshing = null;
    notice = withNotice;
    organizations = null;
    tellPerson();
    writeQuietly();
    emit();
  }

  /** The state of the stored sign-in alone: signed_in, not_member or signed_out. */
  function storedState() {
    const session = active();
    if (session && !unreadable) return session.member === false ? 'not_member' : 'signed_in';
    return 'signed_out';
  }

  /** The attempt while it has not expired. */
  function liveAttempt() {
    return attempt && attempt.expiresAt > now() ? attempt : null;
  }

  /** The exchanged sign-in while it waits for the person's answer. */
  function waitingPending() {
    return pending && !pending.accepted && pending.expiresAt > now() ? pending : null;
  }

  /**
   * The sign-in the person confirmed, while it is being stored and the project asked which library
   * it runs: the question is answered, so it is no longer asked (a reload or a second tab shows the
   * sign-in finishing, not the question again).
   */
  function finishingPending() {
    return pending?.accepted ? pending : null;
  }

  function state() {
    if (method === 'github') {
      // The question wins over the stored sign-in: the person sees it even while someone is signed in.
      if (waitingPending()) return 'confirming';
      if (liveAttempt() || completing || finishingPending()) return 'signing_in';
      return storedState();
    }
    const stored = storedState();
    if (stored === 'signed_in') return 'signed_in';
    return pendingEmail ? 'code_sent' : stored;
  }

  function member() {
    const session = active();
    if (!session || unreadable || !objectOf(session.member)) return null;
    // On a 0004 project (or one not known yet) there is no library membership in this version.
    if (method === 'github' && session.schema !== '0001') return null;
    return { id: session.userId, name: session.member.name, email: session.member.email };
  }

  function consentKey() {
    const session = active();
    return session && !unreadable ? `${config.host}|${session.userId}` : null;
  }

  function shareFrom() {
    const key = consentKey();
    return key && Object.hasOwn(saved.consent, key) ? saved.consent[key] : null;
  }

  function emailStatus() {
    const current = state();
    const user = member();
    const answered = shareFrom() !== null;
    const session = active() && !unreadable ? active() : null;
    // Signed in, but the membership is not known yet (its read failed): say so.
    const said = notice || (current === 'signed_in' && !user ? NOTICES.checking : '');
    return {
      configured: true,
      project: config.host,
      state: current,
      email: pendingEmail && current === 'code_sent' ? pendingEmail : session?.email || '',
      user: current === 'signed_in' ? user : null,
      ...(current === 'signed_in' && user && !answered ? { consent: { needed: true } } : {}),
      restricted: restrictedNow(),
      active: current === 'signed_in' && Boolean(user) && answered,
      bannerDismissed: saved.bannerDismissed,
      ...(said ? { notice: said } : {}),
      protection: active()?.protection || (box ? 'safeStorage' : 'sealed'),
    };
  }

  /**
   * What the status says about a stored GitHub sign-in that is still being checked. On a 0004 project
   * nothing: the page says what the status's organization means.
   */
  function accountNotice(record, stored) {
    if (stored !== 'signed_in') return '';
    if (record.schema === null) return NOTICES.checkingAccount;
    if (record.schema === '0004') return '';
    return record.member === null ? NOTICES.checking : '';
  }

  /**
   * The GitHub mode's status. Never a token, the verifier, the challenge, the nonce, the start id
   * (but inside the one-time start link), a code or the authorize URL.
   */
  function githubStatus() {
    const current = state();
    const stored = storedState();
    const record = stored === 'signed_out' ? null : active();
    const user = stored === 'signed_in' ? member() : null;
    const answered = shareFrom() !== null;
    const schema = record ? record.schema : null;
    const waiting = waitingPending();
    const trying = liveAttempt();
    // A code being exchanged, or a confirmed sign-in being stored and checked: nothing to answer.
    const finishing = waiting ? null : completing || finishingPending();
    const said = notice || (record ? accountNotice(record, stored) : '');
    const signIn = trying
      ? {
          expiresAt: trying.expiresAt,
          opened: trying.opened,
          link: trying.startUsed ? null : startLink(trying.port, trying.startId),
        }
      : finishing
        ? {
            expiresAt: finishing.expiresAt,
            opened: finishing.opened,
            link: null,
            finishing: true,
          }
        : null;
    return {
      configured: true,
      project: config.host,
      method: 'github',
      state: current,
      schema,
      ...(schema === '0004' ? { membership: 'none' } : {}),
      person: record ? { githubId: record.githubId, login: record.login, name: record.name } : null,
      welcome: current === 'signed_out' && saved.welcomedProject !== config.host,
      ...(signIn ? { signIn } : {}),
      ...(waiting
        ? {
            confirm: {
              githubId: waiting.identity.githubId,
              login: waiting.identity.login,
              name: waiting.identity.name,
              expiresAt: waiting.expiresAt,
            },
          }
        : {}),
      ...(lastError ? { error: { ...lastError } } : {}),
      user,
      ...(current === 'signed_in' && user && !answered ? { consent: { needed: true } } : {}),
      restricted: restrictedNow(),
      // Publishing follows the stored sign-in, so a sign-in in progress never pauses or ends it.
      active: stored === 'signed_in' && schema === '0001' && Boolean(user) && answered,
      bannerDismissed: saved.bannerDismissed,
      ...(current === 'signed_out' && saved.organizationEnded === config.host
        ? { organizationEnded: true }
        : {}),
      ...(said ? { notice: said } : {}),
      protection: record?.protection || (box ? 'safeStorage' : 'sealed'),
      ...(schema === '0004' && organizations !== null ? { organizations } : {}),
    };
  }

  function status() {
    return method === 'github' ? githubStatus() : emailStatus();
  }

  function emit() {
    if (closed) return;
    if (holding) {
      untold = true;
      return;
    }
    const snapshot = status();
    for (const listener of [...listeners]) {
      try {
        listener(snapshot);
      } catch (error) {
        log(`Shared library: a status listener failed: ${error?.message || error}`);
      }
    }
  }

  /** Runs work (synchronous) and tells the status listeners once, after it, whatever it changed. */
  function together(work) {
    holding++;
    try {
      return work();
    } finally {
      holding--;
      if (!holding && untold) {
        untold = false;
        emit();
      }
    }
  }

  /** Tells listeners (synchronous) something; one that fails is logged and stops no other. */
  function tell(told, what, ...args) {
    for (const listener of [...told]) {
      try {
        listener(...args);
      } catch (error) {
        log(`Shared library: ${what} failed (${error?.code || error?.name || 'error'}).`);
      }
    }
  }

  const tellPerson = () => tell(personListeners, 'a sign-in listener');

  function subscribe(told, listener) {
    if (typeof listener !== 'function') throw new TypeError('A listener is required');
    told.add(listener);
    return () => told.delete(listener);
  }

  // ── The person, their queue and their organization record (GitHub mode) ───────────────────────

  /**
   * Who the stored sign-in is, { userId, githubId, epoch }, or null: in email mode, signed out, when
   * the sign-in cannot be read here, and once closed. epoch counts the sign-ins stored this launch, so
   * the same person's next sign-in is another one.
   */
  function pin() {
    const session = active();
    if (method !== 'github' || closed || !session || unreadable) return null;
    return Object.freeze({
      userId: session.userId,
      githubId: session.githubId,
      epoch: signIns,
    });
  }

  function isCurrent(who) {
    const current = pin();
    return Boolean(
      current &&
      who &&
      current.epoch === who.epoch &&
      current.userId === who.userId &&
      current.githubId === who.githubId,
    );
  }

  function requireCurrent(who) {
    if (!isCurrent(who)) throw signedOutError();
  }

  /**
   * withToken for the sign-in who names, and no other: signed_out when it is not the current one
   * before the token is used, before the retry with a refreshed token, or once the project answered
   * (also with a refusal, which then is not this person's).
   */
  async function withTokenFor(who, work) {
    requireCurrent(who);
    let answer;
    try {
      answer = await withToken(token => {
        requireCurrent(who);
        return work(token);
      });
    } catch (error) {
      requireCurrent(who);
      throw error;
    }
    requireCurrent(who);
    return answer;
  }

  /**
   * Runs work(turn) after everything queued before it for this sign-in, and answers what it does.
   * signed_out, without running it, when the sign-in is replaced or gone before its turn.
   * turn.sync({ githubAccess }) is a sync inside this turn; work must not await any other sync, nor
   * exclusive().
   */
  function exclusive(who, work) {
    if (!isCurrent(who)) return Promise.reject(signedOutError());
    if (queue.epoch !== who.epoch) queue = { epoch: who.epoch, tail: Promise.resolve() };
    const running = queue.tail.then(() => {
      requireCurrent(who);
      return work({ sync: options => syncNow(who, options) });
    });
    // The tail never rejects: a failed piece of work must not stop the ones after it.
    queue.tail = running.then(
      () => undefined,
      () => undefined,
    );
    return running;
  }

  /** The person's organization record as saved, a frozen copy, or null (none, or not current). */
  function organizationRecord(who) {
    if (!who || !isCurrent(who)) return null;
    const record = saved.organizations?.[personKey(config.host, who.githubId)];
    return record ? frozen(structuredClone(record)) : null;
  }

  /**
   * Replaces the person's record with change(record | null), saves it and tells the listeners. When
   * it cannot be saved, memory keeps the record before it and this throws, so what the Workbench
   * shows is always what a restart shows. Answers the new record (a frozen copy).
   */
  function updateOrganizationRecord(who, change) {
    requireCurrent(who);
    const key = personKey(config.host, who.githubId);
    const next = change(organizationRecord(who));
    saveField('organizations', boundPeople({ ...saved.organizations, [key]: next }, key));
    emit();
    return organizationRecord(who);
  }

  /** Which library the project runs, as the stored sign-in knows it: '0001', '0004' or null. */
  function schema() {
    return pin() ? active().schema : null;
  }

  /**
   * Whether this computer knows whose work is done here: which library the project runs and, on a
   * 0004 project, what the person has open. It does not in GitHub mode while the file or the stored
   * sign-in cannot be read here, before the project has said which library it runs, while there is no
   * record of the person's organizations (it could not be saved, or no sync listed them), nor after
   * the project ended the sign-in with an organization open (organizationEnded).
   */
  function knowsPerson() {
    if (method !== 'github') return true;
    if (fileUnread) return false;
    const session = active();
    if (!session) return saved.organizationEnded !== config.host;
    // An unreadable sign-in has no pin, so no record either.
    return session.schema === '0001' || Boolean(session.schema && organizationRecord(pin()));
  }

  /** The session of a verify, PKCE or refresh answer, or a SupabaseError when it is not one. */
  function sessionOf(answer, email) {
    const body = objectOf(answer) || {};
    const user = objectOf(body.user) || {};
    if (
      typeof body.access_token !== 'string' ||
      !body.access_token ||
      typeof body.refresh_token !== 'string' ||
      !body.refresh_token ||
      typeof user.id !== 'string' ||
      !UUID.test(user.id)
    )
      throw new SupabaseError('unavailable', 'bad_session', 'The sign-in answer had no session');
    const expiresAt = Number.isSafeInteger(body.expires_at)
      ? body.expires_at * 1000
      : now() + (Number.isSafeInteger(body.expires_in) ? body.expires_in : 3600) * 1000;
    return {
      email: line(user.email, 320) || email,
      userId: user.id.toLowerCase(),
      refreshToken: body.refresh_token,
      accessToken: body.access_token,
      expiresAt,
    };
  }

  /** The fields a stored record carries over a refresh or a re-encryption, besides its tokens. */
  function carried(session) {
    return method === 'github'
      ? {
          githubId: session.githubId,
          login: session.login,
          name: session.name,
          schema: session.schema,
          member: session.member,
        }
      : { email: session.email, member: session.member };
  }

  /** The membership row of the signed-in user: { name, email }, or false when there is none. */
  async function readMembership(token, userId) {
    const answer = await client.rest('/threatlint_members', {
      token,
      query: { select: 'user_id,display_name,email', user_id: `eq.${userId}` },
    });
    const row = Array.isArray(answer.json) ? objectOf(answer.json[0]) : null;
    if (!row || String(row.user_id || '').toLowerCase() !== userId) return false;
    return { name: line(row.display_name, 80) || 'Member', email: line(row.email, 320) };
  }

  /** Records changes to the current session's record (when it is still that user's). */
  function recordChanges(userId, changes) {
    const session = active();
    if (!session || session.userId !== userId) return;
    const before = JSON.stringify(session);
    Object.assign(session, changes);
    if (JSON.stringify(session) !== before) {
      writeQuietly();
      emit();
    }
  }

  /** Records a membership answer for the current session (when it is still that user's). */
  function recordMembership(userId, membership) {
    recordChanges(userId, { member: membership });
  }

  /** One refresh of the current session (callers go through refreshOnce). */
  async function refresh() {
    const session = active();
    const current = tokens;
    if (!session || !current) throw signedOutError();
    let answer;
    try {
      answer = await client.auth('/token', {
        query: { grant_type: 'refresh_token' },
        json: { refresh_token: current.refreshToken },
      });
    } catch (error) {
      if (error instanceof SupabaseError && error.kind === 'auth' && SESSION_GONE.has(error.code)) {
        if (active() === session) clearSession(NOTICES.signedOut, { byProject: true });
        throw signedOutError();
      }
      throw error;
    }
    if (active() !== session) throw signedOutError();
    const next = sessionOf(answer.json, session.email);
    if (next.userId !== session.userId) throw signedOutError();
    // Saved before the new access token is used: the old refresh token only gives back this pair,
    // and is refused after the next rotation. Dropped (signed_out) when the session was signed out
    // while the box encrypted.
    await storeSession(next, session);
    // Only the 0001 library has a membership to re-read; a 0004 sync is the publisher's to make.
    if (method === 'email' || session.schema === '0001')
      try {
        recordMembership(next.userId, await readMembership(next.accessToken, next.userId));
      } catch (error) {
        log(`Shared library: membership could not be read after a refresh (${reasonOf(error)}).`);
        if (libraryGone(error)) askSchemaAgain(pin());
      }
    return next.accessToken;
  }

  /** The one refresh in flight, joined by every caller. */
  function refreshOnce() {
    if (!refreshing) {
      const running = refresh().finally(() => {
        // Not a later one: a sign-out or a new sign-in forgets this refresh while it runs.
        if (refreshing === running) refreshing = null;
      });
      refreshing = running;
    }
    return refreshing;
  }

  /**
   * A current access token: the saved one while it is valid for more than a minute, else a fresh one.
   * refused: a token Supabase did not accept; when it is still the current one, it is refreshed.
   */
  async function accessToken({ refused = null } = {}) {
    await load();
    if (refreshing) return refreshing;
    if (!active() || !tokens || unreadable) throw signedOutError();
    const fresh = active().expiresAt - REFRESH_MARGIN_MS > now();
    if (fresh && tokens.accessToken && (refused === null || refused !== tokens.accessToken))
      return tokens.accessToken;
    return refreshOnce();
  }

  /** Runs work(token) with a current token, and once more with a refreshed one when it is refused. */
  async function withToken(work) {
    const token = await accessToken();
    try {
      return await work(token);
    } catch (error) {
      if (!(error instanceof SupabaseError) || error.kind !== 'unauthorized') throw error;
      return work(await accessToken({ refused: token }));
    }
  }

  /**
   * withToken for the 0001 library's calls. One that the project does not know (PGRST202) may mean
   * that its owner moved to organizations while this person was signed in: the project is asked.
   */
  async function withLibraryToken(work) {
    const who = pin();
    try {
      return await withToken(work);
    } catch (error) {
      if (error instanceof SupabaseError && error.code === 'PGRST202') askSchemaAgain(who);
      throw error;
    }
  }

  /**
   * Syncs, at most once per membership check, when a 0001 project may have become a 0004 one, and
   * answers that sync. Only the check waits for it; a refresh or a library call that found out never
   * does (see the queue's rules in the header). The schema stays as it was when the sync fails.
   */
  function askSchemaAgain(who) {
    if (!schemaAsked && isCurrent(who) && active().schema === '0001') {
      const asked = sync(who);
      schemaAsked = asked;
      inBackground(() =>
        asked.catch(error =>
          log(`Shared library: the project could not be asked again (${reasonOf(error)}).`),
        ),
      );
    }
    return schemaAsked;
  }

  /** Refuses a step of the other sign-in method. */
  function requireMethod(wanted) {
    if (method !== wanted) throw refusal(TEXTS.wrong_method(method), 409, 'wrong_method');
  }

  /**
   * Reads the membership of a just-stored sign-in, once more after a moment when the read fails (a
   * network blip); then the publisher's checks take over.
   */
  async function readMembershipAfterSignIn(userId, read) {
    for (let turn = 0; turn < 2; turn++) {
      if (active()?.userId !== userId) return;
      try {
        recordMembership(userId, await read());
        return;
      } catch (error) {
        log(
          `Shared library: membership could not be read after sign-in (${reasonOf(error)})${turn ? '' : '; trying again'}.`,
        );
        if (!turn) await new Promise(resolve => setTimeout(resolve, membershipRetryMs));
      }
    }
  }

  async function requestCode(email) {
    requireMethod('email');
    await load();
    const address = emailOf(email);
    try {
      await client.auth('/otp', { json: { email: address, create_user: false } });
    } catch (error) {
      throw signInFailure(error, address);
    }
    pendingEmail = address;
    notice = '';
    emit();
    return status();
  }

  async function verifyCode(email, code) {
    requireMethod('email');
    await load();
    const address = emailOf(email);
    const digits = typeof code === 'string' ? code.trim() : '';
    if (!CODE.test(digits))
      throw refusal('Enter the 6 to 10 digit code from the email.', 400, 'invalid_code');
    let next;
    try {
      const answer = await client.auth('/verify', {
        json: { type: 'email', email: address, token: digits },
      });
      next = sessionOf(answer.json, address);
    } catch (error) {
      throw signInFailure(error, address);
    }
    // A new sign-in replaces any other, also one this computer could not read; the sharing rule
    // records it and narrows this member's consent in the same write.
    await storeSession({ ...next, member: null }, undefined, null, () =>
      signedInHere(emailPerson(next.userId)),
    );
    pendingEmail = '';
    notice = '';
    await readMembershipAfterSignIn(next.userId, () =>
      readMembership(next.accessToken, next.userId),
    );
    emit();
    if (active()?.member === false) throw refusal(TEXTS.not_member(next.email), 403, 'not_member');
    return status();
  }

  // ── GitHub sign-in ────────────────────────────────────────────────────────────────────────────

  function arm(ms, fire) {
    const timer = timers.setTimeout(fire, ms);
    timer?.unref?.();
    return timer;
  }

  function dropAttempt() {
    if (!attempt) return;
    timers.clearTimeout(attempt.timer);
    attempt = null;
  }

  /**
   * Drops the exchanged sign-in: one nobody confirmed is ended at the project here. A confirmed one
   * being stored is only forgotten (a start or a sign-out moves the generation on first): its
   * confirmation then refuses to store it and ends it itself, or, when it was stored already, the
   * stored sign-in is what a sign-out ends.
   */
  function dropPending() {
    if (!pending) return;
    if (!pending.accepted) {
      timers.clearTimeout(pending.timer);
      endAtProject(pending.plain.accessToken);
    }
    pending = null;
  }

  function expireAttempt(expired) {
    if (attempt !== expired) return;
    attempt = null;
    lastError = failureText({ errorCode: 'expired' });
    emit();
  }

  function expirePending(expired) {
    if (pending !== expired || expired.accepted) return;
    pending = null;
    endAtProject(expired.plain.accessToken);
    lastError = failureText({ errorCode: 'not_confirmed' });
    emit();
  }

  /** A timing-safe comparison of a 22-character secret from a URL with ours. */
  function sameSecret(given, expected) {
    if (typeof given !== 'string' || !NONCE.test(given)) return false;
    return crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected));
  }

  /**
   * Whether anyone has signed in to the team library with this store: then GitHub is asked to show
   * its account picker, so the next person does not get the browser's current GitHub account.
   */
  function storeHoldsIdentity() {
    return (
      Boolean(saved.session || saved.githubSession || adoptedNow()) ||
      Object.keys(saved.consent).length > 0 ||
      sharing.people.length > 0 ||
      restrictedNow()
    );
  }

  /**
   * Reads the project's sign-in settings once per launch: a project without GitHub answers 409
   * github_off. When they cannot be read the sign-in goes ahead; the browser then shows Supabase's
   * own error, and the attempt expires.
   */
  async function checkGitHubOffered() {
    if (githubOffered) return;
    let answer;
    try {
      answer = await client.auth('/settings', { method: 'GET', timeout: SETTINGS_TIMEOUT_MS });
    } catch (error) {
      log(
        `Shared library: the sign-in settings could not be read (${reasonOf(error)}); starting anyway.`,
      );
      return;
    }
    if (objectOf(objectOf(answer.json)?.external)?.github !== true) {
      const failure = failureText({ errorCode: 'github_off' });
      throw refusal(failure.message, 409, failure.code);
    }
    githubOffered = true;
  }

  /**
   * Starts a GitHub sign-in for the Workbench listening on port: replaces any attempt and any
   * sign-in waiting for confirmation (which is ended at the project), and opens the start link in
   * the browser when there is an opener. Answers the status (state signing_in, signIn).
   */
  async function startGitHubSignIn({ port } = {}) {
    requireMethod('github');
    if (!Number.isInteger(port) || port < 1 || port > 65535)
      throw new TypeError('A GitHub sign-in needs the Workbench port');
    await load();
    const turn = ++generation;
    lastError = null;
    try {
      await checkGitHubOffered();
    } catch (error) {
      // A later start, a cancel or a sign-out took over while the settings were read: theirs stands.
      if (turn !== generation) return status();
      lastError = { code: error.code || 'github_off', message: error.message };
      emit();
      throw error;
    }
    // A later start, a cancel or a sign-out took over while the settings were read.
    if (turn !== generation) return status();
    dropAttempt();
    dropPending();
    const next = {
      ...createAttempt({ port, randomBytes, now }),
      port,
      startUsed: false,
      opened: false,
      selectAccount: storeHoldsIdentity(),
      generation: turn,
      timer: null,
    };
    next.timer = arm(ATTEMPT_MS, () => expireAttempt(next));
    attempt = next;
    emit();
    if (typeof openExternal === 'function') {
      next.opened = await openStart(next);
      emit();
    }
    return status();
  }

  /** Opens the attempt's start link with the opener: whether it did. Logs never hold the link. */
  async function openStart(current) {
    try {
      return (await openExternal(startLink(current.port, current.startId))) !== false;
    } catch (error) {
      log(`Shared library: the browser could not be opened (${error?.code || 'error'}).`);
      return false;
    }
  }

  /**
   * Opens the sign-in's start link in the browser again, for a browser that was launched but never
   * loaded it (the page offers this while the link stays unused). Only the live attempt's own link,
   * through the same opener; nothing once the link is used or the attempt is over, nor without an
   * opener (npm start: the page holds the link). It arms nothing and leaves the deadline as it was.
   * A failure leaves opened false, so the page offers the link to copy instead.
   */
  async function reopenGitHubSignIn() {
    requireMethod('github');
    const current = liveAttempt();
    if (!current || current.startUsed || typeof openExternal !== 'function') return status();
    const opened = await openStart(current);
    // A later start or a cancel meanwhile: that attempt's own record is the one that counts.
    if (attempt === current) {
      current.opened = opened;
      emit();
    }
    return status();
  }

  /**
   * Cancels the sign-in in progress: the attempt, or a start still reading the project's settings
   * (which then arms nothing and opens no browser). A code being exchanged, or a confirmed sign-in
   * being stored, is not stopped: the exchange, or the person's Continue, decides.
   */
  function cancelGitHubSignIn() {
    requireMethod('github');
    if (!completing && !finishingPending()) {
      dropAttempt();
      generation++;
      lastError = null;
    }
    emit();
    return status();
  }

  /**
   * The start route's step, synchronous: the authorize URL for the attempt's start id, once, or
   * null (a wrong, used or expired id, or none).
   */
  function takeStart(startId) {
    if (method !== 'github') return null;
    const current = liveAttempt();
    if (!current || current.startUsed || !sameSecret(startId, current.startId)) return null;
    current.startUsed = true;
    emit();
    return authorizeUrl(config, current, { selectAccount: current.selectAccount });
  }

  /**
   * The start route's answer to a refused id, synchronous: whether it is the live attempt's own
   * start link, already used: most likely a second tab of the same sign-in (Open it again while the
   * browser was only slow). The route tells it to finish in the other tab if the person opened
   * one, and otherwise to cancel in Threatlint and start again.
   */
  function startTaken(startId) {
    if (method !== 'github') return false;
    const current = liveAttempt();
    return Boolean(current && current.startUsed && sameSecret(startId, current.startId));
  }

  /**
   * The callback route's step, synchronous: the attempt of this nonce, taken (no second callback
   * finds it), or null. A wrong nonce keeps the attempt. The browser always passes the start link
   * first, so a callback before it was used is refused too.
   */
  function takeAttempt(nonce) {
    if (method !== 'github') return null;
    const current = liveAttempt();
    if (!current || !current.startUsed || !sameSecret(nonce, current.nonce)) return null;
    timers.clearTimeout(current.timer);
    attempt = null;
    const handed = Object.freeze({
      verifier: current.verifier,
      expiresAt: current.expiresAt,
      opened: current.opened,
      generation: current.generation,
    });
    handedOut.add(handed);
    return handed;
  }

  /**
   * Finishes an attempt takeAttempt answered with the callback's outcome (callbackQuery's answer;
   * null for a query that was not one). A code is exchanged; the sign-in is then held until the
   * person confirms it (nothing is stored, nobody is recorded, sync_me is not called). Answers
   * { ok: true, login, githubId } or { ok: false, code, message }.
   */
  async function completeGitHubSignIn(handed, outcome) {
    requireMethod('github');
    if (!handedOut.has(handed))
      throw new TypeError('Only an attempt that takeAttempt answered can be completed');
    handedOut.delete(handed);
    const entry = { expiresAt: handed.expiresAt, opened: handed.opened };
    completing = entry;
    emit();
    try {
      return await exchange(handed, outcome, entry);
    } finally {
      if (completing === entry) {
        completing = null;
        emit();
      }
    }
  }

  async function exchange(handed, outcome, entry) {
    const failed = failure => {
      if (completing === entry) completing = null;
      if (handed.generation === generation) lastError = failure;
      log(`Shared library: the GitHub sign-in did not finish (${failure.code}).`);
      emit();
      return { ok: false, code: failure.code, message: failure.message };
    };
    if (typeof outcome?.code !== 'string')
      return failed(
        outcome?.error ? failureText(outcome.error) : failureText({ errorCode: 'bad_callback' }),
      );
    let plain, identity;
    try {
      const answer = await client.auth('/token', {
        query: { grant_type: 'pkce' },
        json: { auth_code: outcome.code, code_verifier: handed.verifier },
      });
      plain = sessionOf(answer.json, '');
      identity = githubIdentityOf(objectOf(answer.json)?.user);
    } catch (error) {
      log(`Shared library: the GitHub sign-in code could not be exchanged (${reasonOf(error)}).`);
      return failed(exchangeFailure(error));
    }
    if (!identity) {
      endAtProject(plain.accessToken);
      return failed(failureText({ errorCode: 'identity' }));
    }
    if (closed || handed.generation !== generation) {
      // A newer sign-in (or a sign-out) came meanwhile: this one is ended, never offered.
      endAtProject(plain.accessToken);
      if (completing === entry) completing = null;
      emit();
      return { ok: false, ...failureText({ errorCode: 'replaced' }) };
    }
    if (completing === entry) completing = null;
    dropPending();
    const waiting = {
      plain,
      identity,
      expiresAt: now() + CONFIRM_MS,
      opened: handed.opened,
      accepted: false,
      timer: null,
    };
    waiting.timer = arm(CONFIRM_MS, () => expirePending(waiting));
    pending = waiting;
    lastError = null;
    try {
      focus?.();
    } catch (error) {
      log(`Shared library: the window could not be brought forward (${error?.code || 'error'}).`);
    }
    emit();
    return { ok: true, login: identity.login, githubId: identity.githubId };
  }

  /**
   * The person's answer to "Continue as @login?". false ends the exchanged sign-in at the project and
   * stores nothing; the stored sign-in, if any, is unchanged. true stores it (replacing any other),
   * applies the sharing rule, and asks the project which library it runs (sync_me, or the members
   * row on a 0001 project). Answers the status.
   *
   * The first answer decides: another one while Continue is being carried out (a second tab, or a
   * page reloaded with the question on it) changes nothing and is answered with the status, which
   * shows the sign-in finishing. A sign-out or a new start made meanwhile wins over Continue: a
   * sign-in not stored yet is then never stored, and is ended at the project.
   */
  async function confirmGitHubSignIn(accept) {
    requireMethod('github');
    if (typeof accept !== 'boolean')
      throw refusal(TEXTS.invalid_confirmation(), 400, 'invalid_confirmation');
    await load();
    const current = pending;
    if (current?.accepted) return status();
    if (current && current.expiresAt <= now()) expirePending(current);
    if (!current || pending !== current)
      throw refusal(TEXTS.nothing_to_confirm(), 409, 'nothing_to_confirm');
    timers.clearTimeout(current.timer);
    if (!accept) {
      pending = null;
      endAtProject(current.plain.accessToken);
      lastError = failureText({ errorCode: 'not_me' });
      emit();
      return status();
    }
    current.accepted = true;
    const turn = generation;
    const wanted = () => generation === turn;
    const { plain, identity } = current;
    // The welcome dialog was answered by signing in.
    saved.welcomedProject = config.host;
    emit();
    try {
      // The sharing rule records the person and narrows their consent in the store's own write.
      await storeSession(
        { ...plain, ...identity, schema: null, member: null },
        undefined,
        wanted,
        () => signedInHere({ userId: plain.userId, githubId: identity.githubId }),
      );
    } catch (error) {
      if (pending === current) pending = null;
      endAtProject(plain.accessToken);
      // A sign-out or a new start came while the box was encrypting: the person's later choice stands.
      if (!wanted()) return overtaken();
      emit();
      throw error;
    }
    lastError = null;
    notice = '';
    organizations = null;
    // Signed out since it was stored (the sign-out ended it at the project): nothing to ask.
    if (active()?.userId === plain.userId)
      try {
        await sync(pin(), { atSignIn: true, githubAccess: 'all' });
      } catch (error) {
        // The project could not be reached: signed in, its schema unknown until a later check.
        log(`Shared library: the account could not be checked after sign-in (${reasonOf(error)}).`);
      }
    if (pending === current) pending = null;
    if (!wanted()) return overtaken();
    emit();
    return status();
  }

  /**
   * The answer of a Continue that a sign-out or a new start overtook. A sign-out still ending the
   * stored sign-in at the project is waited for: until it clears the store, the status would show
   * that account as signed in, which is not the person's latest choice. That sign-out tells the
   * listeners itself; after a new start the status is told here.
   */
  async function overtaken() {
    if (signingOut.size) await Promise.allSettled([...signingOut]);
    else emit();
    return status();
  }

  /** Signs out locally after the project refused this GitHub account (code: a failureText code). */
  function refuseAccount(userId, code) {
    const session = active();
    if (!session || session.userId !== userId) return;
    const token = tokens?.accessToken;
    lastError = failureText({ errorCode: code });
    clearSession('', { byProject: true });
    endAtProject(token);
  }

  /** The work of beforeSync(), as far as githubAccess says. Never fails. */
  async function lookAtAccess(who, githubAccess) {
    if (!accessCheck) return;
    try {
      await accessCheck(who, githubAccess);
    } catch (error) {
      log(`Shared library: the work before a sync failed (${reasonOf(error)}).`);
    }
  }

  /**
   * One threatlint_sync_me() for the stored GitHub sign-in of who, inside its queue (exclusive), and
   * what its answer means:
   * 200 is a 0004 project (person recorded, the organization count kept, no library membership);
   * 404 PGRST202 a 0001 project (the members row decides); 403 not_signed_in (another sign-in
   * method on the account) signs out locally, and so does 400 limit (no new people today) at a
   * sign-in or while the schema is not known: a person the project knows already stays signed in;
   * a person whose GitHub account number is not the identity's is refused. Anything else (network,
   * 5xx, timeout) throws, and the schema stays as it was. On a 0004 project the outcome, { answer } or
   * { error }, goes to the onSynced listeners before the status listeners are told, once, of both.
   * Answers the sync answer, or null. signed_out when who was replaced meanwhile: nothing is kept.
   * githubAccess ('all', 'mine' or 'none') is for the work that goes before it (see the header).
   */
  async function syncNow(who, { atSignIn = false, githubAccess = 'mine' } = {}) {
    const { userId } = who;
    await lookAtAccess(who, githubAccess);
    let value;
    try {
      value = await withTokenFor(who, token => client.rpc('threatlint_sync_me', {}, { token }));
    } catch (error) {
      requireCurrent(who);
      if (!(error instanceof SupabaseError)) throw error;
      if (error.kind === 'not_found' && error.code === 'PGRST202') {
        recordChanges(userId, { schema: '0001' });
        const read = () => withTokenFor(who, token => readMembership(token, userId));
        if (atSignIn) await readMembershipAfterSignIn(userId, read);
        else recordMembership(userId, await read());
        return null;
      }
      if (error.kind === 'forbidden' && error.code === 'not_signed_in') {
        refuseAccount(userId, 'not_signed_in');
        return null;
      }
      const newcomer = atSignIn || active().schema === null;
      if (error.kind === 'refused' && error.code === 'limit' && newcomer) {
        refuseAccount(userId, 'limit');
        return null;
      }
      if (active().schema === '0004')
        together(() => {
          tell(syncListeners, 'a sync listener', { error }, who);
          emit();
        });
      throw error;
    }
    const session = active();
    const answer = objectOf(value);
    const person = objectOf(answer?.person);
    if (!person || String(person.githubId) !== session.githubId) {
      log('Shared library: the project named another GitHub account than the sign-in did.');
      refuseAccount(userId, 'identity');
      return null;
    }
    const said = typeof person.login === 'string' ? person.login.toLowerCase() : '';
    together(() => {
      organizations = Array.isArray(answer.organizations) ? answer.organizations.length : 0;
      recordChanges(userId, {
        schema: '0004',
        member: null,
        login: LOGIN.test(said) ? said : session.login,
      });
      tell(syncListeners, 'a sync listener', { answer }, who);
      emit();
    });
    return answer;
  }

  /**
   * syncNow after everything queued for this sign-in. A sign-in replaced or ended meanwhile answers
   * null: what the project said, or refused, was for the one before.
   */
  async function sync(who, options) {
    try {
      return await exclusive(who, () => syncNow(who, options));
    } catch (error) {
      if (!isCurrent(who)) return null;
      throw error;
    }
  }

  /**
   * threatlint_sync_me() for the stored GitHub sign-in (see syncNow); null when signed out. Never
   * awaited by work that runs in exclusive(): that has its turn's sync().
   */
  async function syncMe() {
    requireMethod('github');
    await load();
    const who = pin();
    return who ? sync(who) : null;
  }

  /** The welcome dialog was answered (Continue without signing in): never shown again for this project. */
  function markWelcomed() {
    requireMethod('github');
    saved.welcomedProject = config.host;
    lastError = null;
    saveField('organizationEnded', undefined);
    emit();
    return status();
  }

  // ── Both methods ──────────────────────────────────────────────────────────────────────────────

  /**
   * Re-reads membership: the member ({ id, name, email }) or null; throws when it cannot be read. A
   * GitHub sign-in on a 0004 project, or one whose project is not known yet, syncs instead; so does
   * one whose 0001 library is not there any more, once, and the answer says which library it is now.
   */
  async function checkMembership() {
    await load();
    const session = active();
    if (!session || unreadable) return null;
    if (method === 'email') {
      const membership = await withToken(token => readMembership(token, session.userId));
      recordMembership(session.userId, membership);
      return member();
    }
    const who = pin();
    schemaAsked = null;
    if (session.schema === '0001')
      try {
        const read = token => readMembership(token, who.userId);
        recordMembership(who.userId, await withTokenFor(who, read));
      } catch (error) {
        if (!libraryGone(error)) throw error;
        // The token refresh of that read may have asked already: one sync answers for both.
        await askSchemaAgain(who);
      }
    else await sync(who);
    return member();
  }

  /** Signs out (see signOutNow), known to a Continue it overtakes while it runs. */
  function signOut() {
    const running = signOutNow();
    signingOut.add(running);
    const done = () => signingOut.delete(running);
    running.then(done, done);
    return running;
  }

  /**
   * Ends any GitHub sign-in in progress and the stored sign-in, here and at the project. A new
   * sign-in stored while the project was ending this one stays: it came after the sign-out.
   */
  async function signOutNow() {
    await load();
    pendingEmail = '';
    if (method === 'github') {
      // Signing out also ends a sign-in in progress: the person chose to be signed out.
      generation++;
      dropAttempt();
      dropPending();
      lastError = null;
    }
    const session = active();
    if (!session) {
      notice = '';
      if (method === 'github' && saved.organizationEnded) {
        saved.organizationEnded = undefined;
        writeQuietly();
      }
      emit();
      return status();
    }
    const began = signIns;
    if (!unreadable && tokens) {
      let token = tokens.accessToken;
      try {
        if (refreshing || session.expiresAt - REFRESH_MARGIN_MS <= now())
          token = await refreshOnce();
      } catch {
        // Gone already (signed out locally by the refresh) or unreachable: nothing more to end.
        token = null;
      }
      if (token && active())
        await client
          .auth('/logout', { query: { scope: 'local' }, token })
          .catch(error =>
            log(
              `Shared library: sign-out could not reach the project (${error?.code || 'error'}).`,
            ),
          );
    }
    if (signIns !== began) {
      // Signed in again while the project answered: the old sign-in is gone, the new one is kept.
      emit();
      return status();
    }
    clearSession('');
    return status();
  }

  function consent(shareExisting) {
    const key = consentKey();
    if (!key || !member())
      throw refusal('Sign in to the shared library first.', 409, 'not_signed_in');
    if (typeof shareExisting !== 'boolean')
      throw refusal('Answer whether to share existing reports.', 400, 'invalid_consent');
    // The sharing rule is applied at every answer, so a store that someone else used (an older
    // build's sign-in, an adopted folder) is found out before anything saved earlier is shared.
    const wasRestricted = restrictedNow();
    if (applyRule(storedPerson(), { record: false }) && shareExisting) {
      if (!wasRestricted) emit();
      throw refusal(TEXTS.earlier_reports_not_yours(), 409, 'earlier_reports_not_yours');
    }
    // Consent widens only by an explicit answer: "only new" after an earlier answer keeps that
    // answer's shareFrom. Each new sign-in narrows it (signedInHere). An answer that cannot be saved
    // shares nothing.
    const earlier = Object.hasOwn(saved.consent, key) ? saved.consent[key] : now();
    saveField('consent', { ...saved.consent, [key]: shareExisting ? 0 : earlier });
    emit();
    return status();
  }

  function dismissBanner() {
    saved.bannerDismissed = true;
    write();
    emit();
    return status();
  }

  function origin() {
    if (!saved.origin) {
      saved.origin = crypto.randomUUID();
      writeQuietly();
    }
    return saved.origin;
  }

  const onChange = listener => subscribe(listeners, listener);

  /**
   * listener({ answer } | { error }, pin) after each sync of a 0004 project, synchronously and inside
   * the queue: it must not wait for another sync.
   */
  const onSynced = listener => subscribe(syncListeners, listener);

  /**
   * work(pin, githubAccess) is awaited before each sync, inside the queue (see the header). There is
   * one such work: a later call replaces it.
   */
  function beforeSync(work) {
    if (typeof work !== 'function') throw new TypeError('The work before a sync is a function');
    accessCheck = work;
  }

  /** listener() as soon as a GitHub sign-in is stored or the stored sign-in is cleared. */
  const onPerson = listener => subscribe(personListeners, listener);

  /**
   * Resolves once the decryption, the refresh and the best-effort sign-outs in flight (if any) have
   * finished; never rejects.
   */
  function settle() {
    return Promise.allSettled([loading, refreshing, ...background].filter(Boolean)).then(
      () => undefined,
    );
  }

  function close() {
    closed = true;
    listeners.clear();
    syncListeners.clear();
    personListeners.clear();
    if (attempt) timers.clearTimeout(attempt.timer);
    if (pending) timers.clearTimeout(pending.timer);
  }

  return {
    method,
    load,
    status,
    signedIn: () => !closed && storedState() === 'signed_in',
    requestCode,
    verifyCode,
    startGitHubSignIn,
    reopenGitHubSignIn,
    cancelGitHubSignIn,
    takeStart,
    startTaken,
    takeAttempt,
    completeGitHubSignIn,
    confirmGitHubSignIn,
    syncMe,
    markWelcomed,
    signOut,
    accessToken,
    withToken: method === 'github' ? withLibraryToken : withToken,
    withTokenFor,
    pin,
    isCurrent,
    exclusive,
    schema,
    knowsPerson,
    organizationRecord,
    updateOrganizationRecord,
    onSynced,
    beforeSync,
    onPerson,
    checkMembership,
    member,
    origin,
    shareFrom,
    consent,
    dismissBanner,
    onChange,
    settle,
    close,
  };
}

module.exports = {
  createSharedSession,
  forgetStoredSession,
  TEXTS,
  NOTICES,
  UNAVAILABLE,
  FILE,
  VERSION,
  REFRESH_MARGIN_MS,
  PAUSED_CONSENT,
  SETTINGS_TIMEOUT_MS,
};
