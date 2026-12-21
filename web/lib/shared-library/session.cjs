'use strict';

/**
 * The member's sign-in to the shared report library: an email one-time code through Supabase Auth,
 * the tokens it gives, membership of the library, and the consent to share. Only Node holds a token;
 * status() never carries one.
 *
 * Everything is kept in one file, <storageDir>/shared-library.json (never in THREATLINT_HOME, so the
 * desktop app and `npm start` never share a refresh token), written atomically with mode 0600:
 *
 *   { version: 1, origin, project, bannerDismissed, consent: { "<host>|<uid>": shareFrom },
 *     session: { protection, email, userId, refreshToken, accessToken, expiresAt, member } | null }
 *
 * - protection 'safeStorage': the two token fields hold base64 ciphertext of the secretBox Electron
 *   passes in. 'sealed' (no secretBox, as under npm start): the tokens are encryptedRefreshToken and
 *   encryptedAccessToken instead, sealed (secret-box.cjs, store 'shared-library', record the user id,
 *   bound to the project) under the secrets.key of the storage folder, which it shares with the
 *   integrations registry there. 'file': plain tokens an older build saved; they are read once and
 *   stored again sealed (or under the secretBox). A file that says safeStorage or sealed is never
 *   rewritten in a weaker form: without its key, or when decryption fails, the sign-in is unreadable,
 *   the state is signed_out with a notice, and the ciphertext stays until a new sign-in or a sign-out
 *   replaces it.
 * - member is the last membership answer: { name, email }, false (not a member) or null (unknown).
 * - A refresh token is single use (Supabase revokes the whole session when one is reused), so one
 *   refresh runs at a time (every caller joins it) and the rotated pair is saved before the new access
 *   token is used. A refresh refused with a code that means the session is gone signs out locally.
 * - A change of project (config.host differs from project) discards the session; consent is kept per
 *   project and user.
 * - origin is this installation's random UUID: a shared report keeps its local reference only on the
 *   installation that published it.
 * - Consent can only widen: once answered, "share existing reports too" sets shareFrom to 0, and
 *   "only new" keeps the shareFrom already saved, so no report that was shared drops out.
 * - A sign-in whose membership read failed (a network blip) reads it once more after about a second;
 *   until membership is known the status says so (notice NOTICES.checking).
 * - A store started for one session is dropped when the session changed meanwhile (a sign-out while
 *   the box was encrypting), so a sign-out is never undone. settle() waits for the decryption and the
 *   refresh in flight; after close() a late write never creates the storage folder again.
 *
 * Failures the sign-in routes answer are HttpErrors with a code and the texts in TEXTS.
 *
 * forgetStoredSession(storageDir) (session-file.cjs, re-exported here) clears the saved sign-in in
 * the file without a session object: the desktop's store fold-back uses it before the Workbench
 * starts.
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

/** The other file in the storage folder that may hold values sealed under its secrets.key. */
const REGISTRY_FILE = 'integration-management.json';
const STORE = 'shared-library';
const VERSION = 1;
/** An access token is refreshed when it expires within this long. */
const REFRESH_MARGIN_MS = 60_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/;
const CODE = /^\d{6,10}$/;
/** Refresh answers that mean the session is gone: sign out locally and never retry. */
const SESSION_GONE = new Set([
  'refresh_token_already_used',
  'refresh_token_not_found',
  'session_not_found',
  'session_expired',
  'user_banned',
  'user_not_found',
]);
const NOTICES = Object.freeze({
  unreadable: 'The saved sign-in could not be read on this computer; sign in again.',
  signedOut: 'Signed out: sign in again.',
  checking: 'Checking your membership of the library…',
});
/** After a sign-in whose membership read failed, it is read once more after this long. */
const MEMBERSHIP_RETRY_MS = 1000;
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
});
const UNAVAILABLE =
  'The shared library could not be reached. Check your connection and try again shortly.';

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
  return refusal(UNAVAILABLE, 503, 'library_unavailable');
}

function signedOutError() {
  return new SupabaseError('unavailable', 'signed_out', 'Not signed in to the shared library');
}

function emailOf(value) {
  const email = typeof value === 'string' ? value.trim() : '';
  if (email.length > 320 || !EMAIL.test(email))
    throw refusal('Enter your email address.', 400, 'invalid_email');
  return email;
}

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : null;

/**
 * The member's session with the library's project. config is sharedLibraryConfig()'s { url, key,
 * host }; client a createSupabaseClient for it; secretBox Electron's { encrypt(text) -> base64,
 * decrypt(base64) -> text }, or null (tokens are then sealed under storageDir's secrets.key). The file
 * is read when the session is created; load() decrypts its tokens (every async method waits for it).
 */
function createSharedSession({
  config,
  storageDir,
  client,
  secretBox = null,
  now = Date.now,
  log = message => console.error(message),
  membershipRetryMs = MEMBERSHIP_RETRY_MS,
} = {}) {
  if (typeof config?.host !== 'string' || !config.host)
    throw new TypeError('The shared library session needs its project');
  if (typeof storageDir !== 'string' || !storageDir)
    throw new TypeError('The shared library session needs a storage folder');
  if (typeof client?.auth !== 'function' || typeof client.rest !== 'function')
    throw new TypeError('The shared library session needs a Supabase client');
  const box =
    secretBox && typeof secretBox.encrypt === 'function' && typeof secretBox.decrypt === 'function'
      ? secretBox
      : null;
  const file = path.join(storageDir, FILE);
  const listeners = new Set();
  // The folder's key is created by the first seal only when nothing sealed is there: the registry's
  // file, or a session of ours still readable (an unreadable one is being replaced).
  const sealedBox = secrets.createSecretBox(storageDir, {
    hasSealedData: () =>
      (saved.session?.protection === 'sealed' && !unreadable) || registryHasSealedData(),
  });

  /** What the file holds, minus the session; session is its stored record (tokens as stored). */
  const saved = {
    origin: null,
    project: config.host,
    bannerDismissed: false,
    consent: {},
    session: null,
  };
  /** The session's plain tokens, once load() has read them; null while unread or unreadable. */
  let tokens = null;
  let pendingEmail = '';
  let notice = '';
  /** True when the stored session cannot be read here; it stays stored until replaced. */
  let unreadable = false;
  let refreshing = null;
  let loading = null;
  let closed = false;

  read();

  function read() {
    let raw;
    try {
      raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (error) {
      if (error?.code !== 'ENOENT')
        log('Shared library: the saved sign-in file could not be read; starting signed out.');
      return;
    }
    const value = objectOf(raw) || {};
    if (typeof value.origin === 'string' && UUID.test(value.origin))
      saved.origin = value.origin.toLowerCase();
    saved.bannerDismissed = value.bannerDismissed === true;
    for (const [key, shareFrom] of Object.entries(objectOf(value.consent) || {}))
      if (Number.isSafeInteger(shareFrom) && shareFrom >= 0) saved.consent[key] = shareFrom;
    const session = storedSession(value.session);
    if (!session) return;
    if (value.project !== config.host) {
      // Another project: its sign-in means nothing here. Consent stays, keyed by project and user.
      writeQuietly();
      return;
    }
    saved.session = session;
    if (session.protection === 'safeStorage' && !box) {
      unreadable = true;
      notice = NOTICES.unreadable;
    } else if (session.protection === 'file')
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

  /** A stored session record with the fields it needs, or null. */
  function storedSession(value) {
    const session = objectOf(value);
    if (!session) return null;
    if (!['safeStorage', 'sealed', 'file'].includes(session.protection)) return null;
    if (typeof session.userId !== 'string' || !UUID.test(session.userId)) return null;
    const sealed = session.protection === 'sealed';
    const [refreshField, accessField] = sealed
      ? ['encryptedRefreshToken', 'encryptedAccessToken']
      : ['refreshToken', 'accessToken'];
    if (typeof session[refreshField] !== 'string' || !session[refreshField]) return null;
    if (typeof session[accessField] !== 'string' && !(sealed && session[accessField] === undefined))
      return null;
    const member = objectOf(session.member);
    return {
      protection: session.protection,
      email: line(session.email, 320),
      userId: session.userId.toLowerCase(),
      [refreshField]: session[refreshField],
      ...(session[accessField] === undefined ? {} : { [accessField]: session[accessField] }),
      expiresAt: Number.isSafeInteger(session.expiresAt) ? session.expiresAt : 0,
      member:
        session.member === false
          ? false
          : member
            ? { name: line(member.name, 80), email: line(member.email, 320) }
            : null,
    };
  }

  /** Writes the file from memory (sync, atomic, 0600). The stored session is written as stored. */
  function write() {
    const content = {
      version: VERSION,
      origin: saved.origin,
      project: config.host,
      bannerDismissed: saved.bannerDismissed,
      consent: saved.consent,
      session: saved.session,
    };
    try {
      // After close() a late write (a refresh that outlived it) never creates the folder again.
      if (!closed) fs.mkdirSync(storageDir, { recursive: true, mode: 0o700 });
      writeFileAtomic(file, `${JSON.stringify(content, null, 2)}\n`);
    } catch (error) {
      log(`Shared library: the sign-in file could not be saved (${error?.code || 'error'}).`);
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
    emit();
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
      const session = saved.session;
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
        if (saved.session === session) cannotDecrypt();
        return;
      }
      if (saved.session !== session) return;
      tokens = { refreshToken: refresh.text, accessToken: access.text };
      // The box's key has rotated: store the tokens again under the new one.
      if (refresh.reEncrypt || access.reEncrypt) await storeAgain(session);
    })();
    return loading;
  }

  /**
   * Makes plain the current session: encrypts its tokens when there is a box, keeps them in memory,
   * and saves the file before anyone uses them. Saving may fail (logged); memory is updated anyway,
   * because a rotated refresh token is the only one that still works. expected is the stored session
   * the store replaces (a refresh's, a re-encryption's): when another took its place while the box
   * was encrypting (a sign-out), nothing is stored and it throws signed_out. A new sign-in passes
   * none: it replaces whatever is there.
   */
  async function storeSession(plain, expected) {
    const record = {
      protection: box ? 'safeStorage' : 'sealed',
      email: plain.email,
      userId: plain.userId,
      ...(box
        ? {
            refreshToken: await box.encrypt(plain.refreshToken),
            accessToken: await box.encrypt(plain.accessToken),
          }
        : sealTokens(plain)),
      expiresAt: plain.expiresAt,
      member: plain.member ?? null,
    };
    if (box && (typeof record.refreshToken !== 'string' || typeof record.accessToken !== 'string'))
      throw new TypeError('The secret box answered no ciphertext');
    if (expected !== undefined && saved.session !== expected) throw signedOutError();
    saved.session = record;
    tokens = { refreshToken: plain.refreshToken, accessToken: plain.accessToken };
    unreadable = false;
    writeQuietly();
  }

  function clearSession(withNotice = '') {
    saved.session = null;
    tokens = null;
    unreadable = false;
    refreshing = null;
    notice = withNotice;
    writeQuietly();
    emit();
  }

  function state() {
    if (saved.session && !unreadable) {
      if (saved.session.member === false) return pendingEmail ? 'code_sent' : 'not_member';
      return 'signed_in';
    }
    return pendingEmail ? 'code_sent' : 'signed_out';
  }

  function member() {
    const session = saved.session;
    if (!session || unreadable || !objectOf(session.member)) return null;
    return { id: session.userId, name: session.member.name, email: session.member.email };
  }

  function consentKey() {
    return saved.session && !unreadable ? `${config.host}|${saved.session.userId}` : null;
  }

  function shareFrom() {
    const key = consentKey();
    return key && Object.hasOwn(saved.consent, key) ? saved.consent[key] : null;
  }

  function status() {
    const current = state();
    const user = member();
    const answered = shareFrom() !== null;
    const session = saved.session && !unreadable ? saved.session : null;
    // Signed in, but the membership is not known yet (its read failed): say so.
    const said = notice || (current === 'signed_in' && !user ? NOTICES.checking : '');
    return {
      configured: true,
      project: config.host,
      state: current,
      email: pendingEmail && current === 'code_sent' ? pendingEmail : session?.email || '',
      user: current === 'signed_in' ? user : null,
      ...(current === 'signed_in' && user && !answered ? { consent: { needed: true } } : {}),
      active: current === 'signed_in' && Boolean(user) && answered,
      bannerDismissed: saved.bannerDismissed,
      ...(said ? { notice: said } : {}),
      protection: saved.session?.protection || (box ? 'safeStorage' : 'sealed'),
    };
  }

  function emit() {
    if (closed) return;
    const snapshot = status();
    for (const listener of [...listeners]) {
      try {
        listener(snapshot);
      } catch (error) {
        log(`Shared library: a status listener failed: ${error?.message || error}`);
      }
    }
  }

  /** The session of a verify or refresh answer, or a SupabaseError when it is not one. */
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

  /** Records a membership answer for the current session (when it is still that user's). */
  function recordMembership(userId, membership) {
    const session = saved.session;
    if (!session || session.userId !== userId) return;
    const before = JSON.stringify(session.member);
    session.member = membership;
    if (JSON.stringify(membership) !== before) {
      writeQuietly();
      emit();
    }
  }

  /** One refresh of the current session (callers go through refreshOnce). */
  async function refresh() {
    const session = saved.session;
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
        if (saved.session === session) clearSession(NOTICES.signedOut);
        throw signedOutError();
      }
      throw error;
    }
    if (saved.session !== session) throw signedOutError();
    const next = sessionOf(answer.json, session.email);
    if (next.userId !== session.userId) throw signedOutError();
    // Saved before the new access token is used: the old refresh token no longer works. Dropped
    // (signed_out) when the session was signed out while the box encrypted.
    await storeSession({ ...next, email: session.email, member: session.member }, session);
    try {
      recordMembership(next.userId, await readMembership(next.accessToken, next.userId));
    } catch (error) {
      log(
        `Shared library: membership could not be read after a refresh (${error?.code || error?.kind || 'error'}).`,
      );
    }
    return next.accessToken;
  }

  /** The one refresh in flight, joined by every caller. */
  function refreshOnce() {
    refreshing ||= refresh().finally(() => {
      refreshing = null;
    });
    return refreshing;
  }

  /**
   * A current access token: the saved one while it is valid for more than a minute, else a fresh one.
   * refused: a token Supabase did not accept; when it is still the current one, it is refreshed.
   */
  async function accessToken({ refused = null } = {}) {
    await load();
    if (refreshing) return refreshing;
    if (!saved.session || !tokens || unreadable) throw signedOutError();
    const fresh = saved.session.expiresAt - REFRESH_MARGIN_MS > now();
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

  async function requestCode(email) {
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
    // A new sign-in replaces any other, also one this computer could not read.
    await storeSession({ ...next, member: null });
    pendingEmail = '';
    notice = '';
    // A failed read (a network blip) is tried once more; then the publisher's checks take over.
    for (let attempt = 0; attempt < 2; attempt++) {
      if (saved.session?.userId !== next.userId) break;
      try {
        recordMembership(next.userId, await readMembership(next.accessToken, next.userId));
        break;
      } catch (error) {
        log(
          `Shared library: membership could not be read after sign-in (${error?.code || error?.kind || 'error'})${attempt ? '' : '; trying again'}.`,
        );
        if (!attempt) await new Promise(resolve => setTimeout(resolve, membershipRetryMs));
      }
    }
    emit();
    if (saved.session?.member === false)
      throw refusal(TEXTS.not_member(next.email), 403, 'not_member');
    return status();
  }

  /** Re-reads membership: the member ({ id, name, email }) or null; throws when it cannot be read. */
  async function checkMembership() {
    await load();
    const session = saved.session;
    if (!session || unreadable) return null;
    const membership = await withToken(token => readMembership(token, session.userId));
    recordMembership(session.userId, membership);
    return member();
  }

  async function signOut() {
    await load();
    pendingEmail = '';
    const session = saved.session;
    if (!session) {
      notice = '';
      emit();
      return status();
    }
    if (!unreadable && tokens) {
      let token = tokens.accessToken;
      try {
        if (refreshing || session.expiresAt - REFRESH_MARGIN_MS <= now())
          token = await refreshOnce();
      } catch {
        // Gone already (signed out locally by the refresh) or unreachable: nothing more to end.
        token = null;
      }
      if (token && saved.session)
        await client
          .auth('/logout', { query: { scope: 'local' }, token })
          .catch(error =>
            log(
              `Shared library: sign-out could not reach the project (${error?.code || 'error'}).`,
            ),
          );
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
    // Consent only widens: "only new" after an earlier answer keeps that answer's shareFrom.
    if (shareExisting) saved.consent[key] = 0;
    else if (!Object.hasOwn(saved.consent, key)) saved.consent[key] = now();
    write();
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

  function onChange(listener) {
    if (typeof listener !== 'function') throw new TypeError('A listener is required');
    listeners.add(listener);
    return () => listeners.delete(listener);
  }

  /** Resolves once the decryption and the refresh in flight (if any) have finished, never rejects. */
  function settle() {
    return Promise.allSettled([loading, refreshing].filter(Boolean)).then(() => undefined);
  }

  function close() {
    closed = true;
    listeners.clear();
  }

  return {
    load,
    status,
    requestCode,
    verifyCode,
    signOut,
    accessToken,
    withToken,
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
  FILE,
  REFRESH_MARGIN_MS,
};
