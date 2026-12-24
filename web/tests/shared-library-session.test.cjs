'use strict';

/**
 * Feature: a member signs in to the shared library with an email code, and the session keeps its
 * tokens safe, fresh and single-use (web/lib/shared-library/session.cjs).
 *
 * Supabase is a fake behind fetchImpl: it issues numbered token pairs, rotates refresh tokens once,
 * and answers the membership table. No scenario reaches the network.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { createSupabaseClient } = require('../lib/shared-library/client.cjs');
const {
  createSharedSession,
  forgetStoredSession,
  TEXTS,
  NOTICES,
} = require('../lib/shared-library/session.cjs');
const {
  hasStoredSession,
  pauseStoredGitHubSession,
} = require('../lib/shared-library/session-file.cjs');
const { sealedSessionTokens } = require('./helpers/supabase-fake.cjs');

const HOST = 'abcdefghijklmnopqrst.supabase.co';
const CONFIG = Object.freeze({
  url: `https://${HOST}`,
  key: 'sb_publishable_example',
  host: HOST,
});
const ALICE = '11111111-1111-4111-8111-111111111111';
const EMAIL = 'alice@example.com';
const CODE = '12345678';
const HOUR = 3600;

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-shared-session-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

const reply = (status, body, headers = {}) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

/**
 * A fake Supabase project. Token pairs are numbered (access-N, refresh-N); a refresh token works
 * once. members maps user id to its membership row. fail(name) may return a Response to answer
 * instead (name: otp, verify, token, logout, members). clock() is the fake's own now in seconds.
 */
function fakeSupabase({
  members = { [ALICE]: { display_name: 'Alice', email: EMAIL } },
  clock,
} = {}) {
  const fake = {
    calls: [],
    issued: 0,
    refreshTokens: new Map(),
    rejected: new Set(),
    members,
    failures: {},
    /** Called when a request with an access token arrives (to check what was saved by then). */
    onToken: null,
    expiresIn: HOUR,
    /** delays[name]: a promise the request waits for before it is answered (a slow project). */
    delays: {},
  };
  const pair = () => {
    fake.issued++;
    const n = fake.issued;
    fake.refreshTokens.set(`refresh-${n}`, 'live');
    return {
      access_token: `access-${n}`,
      refresh_token: `refresh-${n}`,
      token_type: 'bearer',
      expires_in: fake.expiresIn,
      expires_at: Math.floor(clock() / 1000) + fake.expiresIn,
      user: { id: ALICE, email: EMAIL },
    };
  };
  fake.fetchImpl = async (url, init) => {
    const target = new URL(url);
    const body = init.body ? JSON.parse(init.body) : null;
    const token = (init.headers.Authorization || '').replace(/^Bearer /, '');
    const name =
      {
        '/auth/v1/otp': 'otp',
        '/auth/v1/verify': 'verify',
        '/auth/v1/token': 'token',
        '/auth/v1/logout': 'logout',
        '/rest/v1/threatlint_members': 'members',
      }[target.pathname] || target.pathname;
    fake.calls.push({ name, url, method: init.method, body, token, headers: init.headers });
    if (fake.delays[name]) await fake.delays[name];
    if (token) fake.onToken?.(token, name);
    const injected = fake.failures[name]?.(body);
    if (injected) return injected;
    if (name === 'otp') return reply(200, {});
    if (name === 'verify')
      return body.token === CODE
        ? reply(200, pair())
        : reply(403, { code: 'otp_expired', message: 'Token has expired or is invalid' });
    if (name === 'token') {
      const state = fake.refreshTokens.get(body.refresh_token);
      if (state === 'used')
        return reply(400, { code: 'refresh_token_already_used', message: 'Already Used' });
      if (state !== 'live') return reply(400, { code: 'refresh_token_not_found' });
      fake.refreshTokens.set(body.refresh_token, 'used');
      return reply(200, pair());
    }
    if (name === 'logout') return new Response(null, { status: 204 });
    if (name === 'members') {
      if (fake.rejected.has(token)) return reply(401, { code: 'PGRST301', message: 'JWT expired' });
      const id = target.searchParams.get('user_id').replace(/^eq\./, '');
      const row = fake.members[id];
      return reply(200, row ? [{ user_id: id, ...row }] : []);
    }
    return reply(404, { message: 'unknown' });
  };
  return fake;
}

/** A secretBox that "encrypts" reversibly and records its use; broken() makes decryption fail. */
function fakeBox() {
  const box = {
    encrypted: [],
    decrypted: [],
    broken: false,
    rotate: false,
    /** A promise each encryption waits for (a slow safeStorage), and how many are waiting. */
    gate: null,
    waiting: 0,
    async encrypt(text) {
      box.encrypted.push(text);
      if (box.gate) {
        box.waiting++;
        await box.gate;
      }
      return Buffer.from(`sealed:${text}`).toString('base64');
    },
    async decrypt(base64) {
      const text = Buffer.from(base64, 'base64').toString();
      if (box.broken || !text.startsWith('sealed:')) throw new Error('cannot decrypt');
      box.decrypted.push(text.slice(7));
      return box.rotate ? { text: text.slice(7), reEncrypt: true } : text.slice(7);
    },
  };
  return box;
}

function setup(t, { members, secretBox = null, storageDir = temporary(t), config = CONFIG } = {}) {
  let time = 1_765_700_000_000;
  const clock = () => time;
  const fake = fakeSupabase({ members, clock });
  const logs = [];
  const make = (options = {}) =>
    createSharedSession({
      config,
      storageDir,
      client: createSupabaseClient({ url: config.url, key: config.key, fetchImpl: fake.fetchImpl }),
      secretBox,
      now: clock,
      log: message => logs.push(message),
      ...options,
    });
  return {
    fake,
    logs,
    storageDir,
    file: path.join(storageDir, 'shared-library.json'),
    session: make(),
    make,
    advance: ms => {
      time += ms;
    },
    clock,
  };
}

const saved = file => JSON.parse(fs.readFileSync(file, 'utf8'));

const sealedTokens = file => sealedSessionTokens(file, HOST);

async function signedIn(t, options) {
  const context = setup(t, options);
  await context.session.requestCode(EMAIL);
  await context.session.verifyCode(EMAIL, CODE);
  return context;
}

/** A promise and the function that resolves it. */
function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

/** Lets pending callbacks run until check() holds (at most 200 turns of the event loop). */
async function until(check) {
  for (let turn = 0; turn < 200 && !check(); turn++)
    await new Promise(resolve => setImmediate(resolve));
  assert.ok(check(), 'the awaited step happened');
}

async function rejection(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail('expected a refusal');
}

describe('Feature: requesting a sign-in code', () => {
  it('Scenario: Given an email when a code is requested then the project is asked without creating a user and the state is code_sent', async t => {
    const { fake, session } = setup(t);
    assert.equal(session.status().state, 'signed_out');
    const status = await session.requestCode(` ${EMAIL} `);
    assert.deepEqual(fake.calls[0].body, { email: EMAIL, create_user: false });
    assert.equal(fake.calls[0].headers['X-Supabase-Api-Version'], '2024-01-01');
    assert.equal(status.state, 'code_sent');
    assert.equal(status.email, EMAIL);
  });

  it('Scenario: Given an email with no account, an unconfirmed account or too many requests when a code is requested then each answers its own text and code', async t => {
    for (const [answer, status, code, text] of [
      [
        reply(422, { code: 'otp_disabled', message: 'Signups not allowed for otp' }),
        403,
        'otp_disabled',
        TEXTS.otp_disabled(EMAIL),
      ],
      [reply(422, { code: 'signup_disabled' }), 403, 'signup_disabled', TEXTS.signup_disabled()],
      [
        reply(429, { code: 'over_email_send_rate_limit' }),
        429,
        'rate_limited',
        TEXTS.rate_limited(),
      ],
      [reply(400, { code: 'over_request_rate_limit' }), 429, 'rate_limited', TEXTS.rate_limited()],
      [reply(503, { message: 'down' }), 503, 'library_unavailable', null],
    ]) {
      const { fake, session } = setup(t);
      fake.failures.otp = () => answer;
      const error = await rejection(session.requestCode(EMAIL));
      assert.equal(error.status, status, code);
      assert.equal(error.code, code);
      if (text) assert.equal(error.message, text);
      assert.equal(session.status().state, 'signed_out');
    }
  });

  it('Scenario: Given something that is not an email when a code is requested then it is refused before Supabase is asked', async t => {
    const { fake, session } = setup(t);
    for (const value of ['', 'alice', 'a b@example.com', `${'a'.repeat(400)}@example.com`, 42]) {
      const error = await rejection(session.requestCode(value));
      assert.equal(error.code, 'invalid_email');
    }
    assert.equal(fake.calls.length, 0);
  });
});

describe('Feature: signing in with the code', () => {
  it('Scenario: Given the right code when verified then the member is signed in, the pair is saved at mode 0600, and the status carries no token', async t => {
    const { fake, session, file } = await signedIn(t);
    const status = session.status();
    assert.equal(status.state, 'signed_in');
    assert.deepEqual(status.user, { id: ALICE, name: 'Alice', email: EMAIL });
    assert.deepEqual(status.consent, { needed: true });
    assert.equal(status.active, false);
    assert.equal(status.protection, 'sealed');
    assert.equal(JSON.stringify(status).includes('access-1'), false);
    assert.equal(JSON.stringify(status).includes('refresh-1'), false);
    assert.deepEqual(fake.calls[1].body, { type: 'email', email: EMAIL, token: CODE });
    const stored = saved(file);
    assert.equal(stored.version, 2);
    assert.equal(stored.project, HOST);
    assert.equal(stored.githubSession, null, 'an email sign-in is never a GitHub one');
    assert.equal(stored.welcomedProject, null);
    assert.equal(stored.session.protection, 'sealed');
    for (const token of ['access-1', 'refresh-1'])
      assert.equal(fs.readFileSync(file, 'utf8').includes(token), false);
    assert.deepEqual(sealedTokens(file), { refreshToken: 'refresh-1', accessToken: 'access-1' });
    assert.equal(stored.session.userId, ALICE);
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    assert.deepEqual(session.member(), { id: ALICE, name: 'Alice', email: EMAIL });
    // The membership read carried the new token.
    assert.equal(fake.calls.at(-1).name, 'members');
    assert.equal(fake.calls.at(-1).token, 'access-1');
  });

  it('Scenario: Given a wrong or expired code when verified then the scanner-aware text is answered and nothing is saved', async t => {
    const { session, file } = setup(t);
    await session.requestCode(EMAIL);
    const error = await rejection(session.verifyCode(EMAIL, '99999999'));
    assert.equal(error.code, 'otp_expired');
    assert.equal(error.message, TEXTS.otp_expired());
    assert.equal(fs.existsSync(file) ? saved(file).session : null, null);
    assert.equal(session.status().state, 'code_sent');
  });

  it('Scenario: Given a code that is not 6 to 10 digits when verified then it is refused before Supabase is asked', async t => {
    const { fake, session } = setup(t);
    for (const code of ['12345', '12345678901', 'abcdef', '', null]) {
      const error = await rejection(session.verifyCode(EMAIL, code));
      assert.equal(error.code, 'invalid_code');
    }
    assert.equal(fake.calls.length, 0);
  });

  it('Scenario: Given a signed-in user with no membership row when verified then not_member is answered and the state is not_member', async t => {
    const { session } = setup(t, { members: {} });
    await session.requestCode(EMAIL);
    const error = await rejection(session.verifyCode(EMAIL, CODE));
    assert.equal(error.status, 403);
    assert.equal(error.code, 'not_member');
    assert.equal(error.message, TEXTS.not_member(EMAIL));
    const status = session.status();
    assert.equal(status.state, 'not_member');
    assert.equal(status.user, null);
    assert.equal(status.active, false);
    assert.equal(session.member(), null);
  });

  it('Scenario: Given the membership read fails once right after the code is verified, when signing in, then it is read again after a moment and the member is asked the consent question', async t => {
    const { fake, make, logs } = setup(t);
    const session = make({ membershipRetryMs: 5 });
    let failures = 1;
    fake.failures.members = () => (failures-- > 0 ? reply(503, { message: 'down' }) : null);
    await session.requestCode(EMAIL);
    const status = await session.verifyCode(EMAIL, CODE);
    assert.equal(fake.calls.filter(call => call.name === 'members').length, 2);
    assert.equal(status.state, 'signed_in');
    assert.deepEqual(status.user, { id: ALICE, name: 'Alice', email: EMAIL });
    assert.deepEqual(status.consent, { needed: true });
    assert.equal(status.notice, undefined);
    assert.match(logs[0], /trying again/);
  });

  it('Scenario: Given the membership read fails twice after the code is verified, when signing in, then it is signed in with the membership unknown, and the status says it is being checked', async t => {
    const { fake, make } = setup(t);
    const session = make({ membershipRetryMs: 5 });
    fake.failures.members = () => reply(503, { message: 'down' });
    await session.requestCode(EMAIL);
    const status = await session.verifyCode(EMAIL, CODE);
    assert.equal(fake.calls.filter(call => call.name === 'members').length, 2);
    assert.equal(status.state, 'signed_in');
    assert.equal(status.user, null);
    assert.equal(status.active, false);
    assert.equal(status.notice, NOTICES.checking);
    assert.equal(NOTICES.checking, 'Checking your membership of the library…');
    delete fake.failures.members;
    await session.checkMembership();
    assert.equal(session.status().notice, undefined);
    assert.deepEqual(session.status().consent, { needed: true });
  });

  it('Scenario: Given a membership added later when membership is checked then the state flips to signed_in, and a removal flips it back', async t => {
    const { fake, session } = setup(t, { members: {} });
    await session.requestCode(EMAIL);
    await rejection(session.verifyCode(EMAIL, CODE));
    const changes = [];
    session.onChange(status => changes.push(status.state));
    fake.members[ALICE] = { display_name: 'Alice', email: EMAIL };
    assert.deepEqual(await session.checkMembership(), { id: ALICE, name: 'Alice', email: EMAIL });
    assert.equal(session.status().state, 'signed_in');
    delete fake.members[ALICE];
    assert.equal(await session.checkMembership(), null);
    assert.equal(session.status().state, 'not_member');
    assert.deepEqual(changes, ['signed_in', 'not_member']);
  });

  it('Scenario: Given a hostile display name when membership is read then it is one bounded line', async t => {
    const { session } = await signedIn(t, {
      members: { [ALICE]: { display_name: `Al\u0000ice\n${'x'.repeat(200)}`, email: EMAIL } },
    });
    const { name } = session.member();
    assert.ok(name.length <= 80);
    assert.equal(/[\u0000-\u001f]/.test(name), false);
  });
});

describe('Feature: access tokens stay fresh through one refresh at a time', () => {
  it('Scenario: Given a token valid for more than a minute when asked then it is used as is', async t => {
    const { fake, session, advance } = await signedIn(t);
    advance((HOUR - 61) * 1000);
    assert.equal(await session.accessToken(), 'access-1');
    assert.equal(fake.calls.filter(call => call.name === 'token').length, 0);
  });

  it('Scenario: Given a token about to expire and five concurrent callers when asked then one refresh runs, all get the new token, and it was saved before its first use', async t => {
    const { fake, session, advance, file } = await signedIn(t);
    advance((HOUR - 30) * 1000);
    const seenOnDisk = [];
    fake.onToken = token => {
      if (token === 'access-2') seenOnDisk.push(sealedTokens(file).refreshToken);
    };
    const tokens = await Promise.all(Array.from({ length: 5 }, () => session.accessToken()));
    assert.deepEqual(tokens, Array(5).fill('access-2'));
    const refreshes = fake.calls.filter(call => call.name === 'token');
    assert.equal(refreshes.length, 1);
    assert.deepEqual(refreshes[0].body, { refresh_token: 'refresh-1' });
    assert.equal(new URL(refreshes[0].url).searchParams.get('grant_type'), 'refresh_token');
    // The membership read after the refresh used access-2, and the file held refresh-2 by then.
    assert.ok(seenOnDisk.length >= 1);
    assert.deepEqual([...new Set(seenOnDisk)], ['refresh-2']);
    assert.equal(sealedTokens(file).accessToken, 'access-2');
  });

  it('Scenario: Given a token the database refused when the work is retried then it is refreshed once, and a refusal of an old token does not refresh again', async t => {
    const { fake, session } = await signedIn(t);
    fake.rejected.add('access-1');
    assert.deepEqual(await session.checkMembership(), { id: ALICE, name: 'Alice', email: EMAIL });
    assert.equal(fake.calls.filter(call => call.name === 'token').length, 1);
    assert.equal(await session.accessToken({ refused: 'access-1' }), 'access-2');
    assert.equal(fake.calls.filter(call => call.name === 'token').length, 1);
  });

  it('Scenario: Given a refresh token used elsewhere when a refresh is refused then the session signs out locally with a notice and is never retried', async t => {
    const { fake, session, advance, file } = await signedIn(t);
    fake.refreshTokens.set('refresh-1', 'used');
    advance(HOUR * 1000);
    const error = await rejection(session.accessToken());
    assert.equal(error.kind, 'unavailable');
    assert.equal(error.code, 'signed_out');
    const status = session.status();
    assert.equal(status.state, 'signed_out');
    assert.equal(status.notice, NOTICES.signedOut);
    assert.equal(saved(file).session, null);
    await rejection(session.accessToken());
    assert.equal(fake.calls.filter(call => call.name === 'token').length, 1);
  });

  it('Scenario: Given each code that means the session is gone when a refresh is refused then it signs out', async t => {
    for (const code of [
      'refresh_token_not_found',
      'session_not_found',
      'session_expired',
      'user_banned',
      'user_not_found',
      // GoTrue's answer for a refresh token another project issued.
      'validation_failed',
    ]) {
      const { fake, session, advance } = await signedIn(t);
      fake.failures.token = () => reply(400, { code });
      advance(HOUR * 1000);
      await rejection(session.accessToken());
      assert.equal(session.status().state, 'signed_out', code);
    }
  });

  it('Scenario: Given the project cannot be reached when a refresh is needed then the session is kept and the error is unavailable', async t => {
    const { fake, session, advance } = await signedIn(t);
    fake.failures.token = () => reply(502, { message: 'bad gateway' });
    advance(HOUR * 1000);
    const error = await rejection(session.accessToken());
    assert.equal(error.kind, 'unavailable');
    assert.equal(session.status().state, 'signed_in');
    delete fake.failures.token;
    assert.equal(await session.accessToken(), 'access-2');
  });
});

describe('Feature: signing out', () => {
  it('Scenario: Given a fresh token when signing out then logout?scope=local is called with it and the session leaves the file', async t => {
    const { fake, session, file } = await signedIn(t);
    const status = await session.signOut();
    const logout = fake.calls.find(call => call.name === 'logout');
    assert.equal(new URL(logout.url).searchParams.get('scope'), 'local');
    assert.equal(logout.token, 'access-1');
    assert.equal(status.state, 'signed_out');
    assert.equal(status.notice, undefined);
    assert.equal(saved(file).session, null);
  });

  it('Scenario: Given an expired token when signing out then it refreshes first and logs out with the new token', async t => {
    const { fake, session, advance } = await signedIn(t);
    advance(HOUR * 1000 + 1);
    await session.signOut();
    const names = fake.calls.map(call => call.name);
    assert.deepEqual(names.slice(-3), ['token', 'members', 'logout']);
    assert.equal(fake.calls.at(-1).token, 'access-2');
  });

  it('Scenario: Given an expired token whose session is already gone when signing out then no logout is sent and the file is cleared', async t => {
    const { fake, session, advance, file } = await signedIn(t);
    fake.failures.token = () => reply(400, { code: 'session_not_found' });
    advance(HOUR * 1000 + 1);
    const status = await session.signOut();
    assert.equal(
      fake.calls.some(call => call.name === 'logout'),
      false,
    );
    assert.equal(status.state, 'signed_out');
    assert.equal(status.notice, undefined);
    assert.equal(saved(file).session, null);
  });

  it('Scenario: Given the project is unreachable when signing out then the session still leaves this computer', async t => {
    const { fake, session, file } = await signedIn(t);
    fake.failures.logout = () => reply(503, {});
    await session.signOut();
    assert.equal(saved(file).session, null);
  });
});

describe('Feature: a sign-out is never undone by work still in flight', () => {
  it('Scenario: Given a refresh whose box is still encrypting when the member signs out, then the sign-out stands in memory and on disk, and the caller waiting for a token gets signed_out', async t => {
    const box = fakeBox();
    const { fake, session, advance, file } = await signedIn(t, { secretBox: box });
    // The token is still fresh, so the sign-out sends its (slow) logout without refreshing first.
    const logout = deferred();
    fake.delays.logout = logout.promise;
    const signingOut = session.signOut();
    await until(() => fake.calls.some(call => call.name === 'logout'));
    // Meanwhile the token falls due: a publish refreshes it, and safeStorage is slow to encrypt.
    advance(HOUR * 1000);
    const sealed = deferred();
    box.gate = sealed.promise;
    const token = session.accessToken().then(
      value => ({ value }),
      error => ({ error }),
    );
    await until(() => box.waiting > 0);
    logout.resolve();
    assert.equal((await signingOut).state, 'signed_out');
    sealed.resolve();
    const { value, error } = await token;
    assert.equal(value, undefined);
    assert.equal(error.code, 'signed_out');
    assert.equal(session.status().state, 'signed_out');
    assert.equal(saved(file).session, null);
    assert.equal(session.member(), null);
    await rejection(session.accessToken());
  });

  it('Scenario: Given the project is slow to end a sign-out, when the member signs in again with a code meanwhile (another tab), then once the project answers, the new sign-in stays signed in and stored', async t => {
    const { fake, session, file } = await signedIn(t);
    const logout = deferred();
    fake.delays.logout = logout.promise;
    const signingOut = session.signOut();
    await until(() => fake.calls.some(call => call.name === 'logout'));
    delete fake.delays.logout;
    await session.requestCode(EMAIL);
    assert.equal((await session.verifyCode(EMAIL, CODE)).state, 'signed_in');
    logout.resolve();
    const out = await signingOut;
    assert.equal(out.state, 'signed_in', 'the sign-out answers what is stored now');
    assert.equal(session.status().state, 'signed_in');
    assert.equal(sealedTokens(file).refreshToken, 'refresh-2');
    assert.equal(await session.accessToken(), 'access-2');
    const ended = fake.calls.filter(call => call.name === 'logout').map(call => call.token);
    assert.deepEqual(ended, ['access-1'], 'only the old sign-in was ended');
  });

  it('Scenario: Given a refresh in flight when settle() is awaited then it resolves only once the rotated pair is saved', async t => {
    const { fake, session, advance, file } = await signedIn(t);
    advance(HOUR * 1000);
    const answer = deferred();
    fake.delays.token = answer.promise;
    const pending = session.accessToken();
    await until(() => fake.calls.some(call => call.name === 'token'));
    let settled = false;
    const settling = session.settle().then(() => {
      settled = true;
    });
    for (let turn = 0; turn < 20; turn++) await new Promise(resolve => setImmediate(resolve));
    assert.equal(settled, false);
    answer.resolve();
    await settling;
    assert.equal(sealedTokens(file).refreshToken, 'refresh-2');
    assert.equal(await pending, 'access-2');
    // Nothing in flight: it resolves at once.
    await session.settle();
  });

  it('Scenario: Given the session was closed and its folder removed when a refresh still in flight finishes, then the folder is not created again and the failed save is logged', async t => {
    const { fake, session, advance, storageDir, logs } = await signedIn(t);
    advance(HOUR * 1000);
    const answer = deferred();
    fake.delays.token = answer.promise;
    const pending = session.accessToken();
    await until(() => fake.calls.some(call => call.name === 'token'));
    session.close();
    fs.rmSync(storageDir, { recursive: true, force: true });
    answer.resolve();
    assert.equal(await pending, 'access-2');
    assert.equal(fs.existsSync(storageDir), false);
    assert.ok(logs.some(line => /could not be saved \(ENOENT\)/.test(line)));
  });
});

describe('Feature: the saved file across restarts, projects and protection', () => {
  it('Scenario: Given a saved sign-in when the Workbench starts again then it is signed in with the saved token and member', async t => {
    const { make, fake } = await signedIn(t);
    const again = make();
    assert.equal(again.status().state, 'signed_in');
    assert.deepEqual(again.member(), { id: ALICE, name: 'Alice', email: EMAIL });
    const calls = fake.calls.length;
    assert.equal(await again.accessToken(), 'access-1');
    assert.equal(fake.calls.length, calls);
  });

  it('Scenario: Given a saved sign-in of another project when the session starts then it is discarded, and consent is kept per project and user', async t => {
    const first = await signedIn(t);
    first.session.consent(false);
    const before = saved(first.file).consent;
    const otherHost = 'bbbbbbbbbbbbbbbbbbbb.supabase.co';
    const other = first.make({
      config: { url: `https://${otherHost}`, key: CONFIG.key, host: otherHost },
    });
    assert.equal(other.status().state, 'signed_out');
    assert.equal(other.status().project, otherHost);
    const stored = saved(first.file);
    assert.equal(stored.session, null);
    assert.equal(stored.project, otherHost);
    assert.deepEqual(stored.consent, before);
    assert.deepEqual(Object.keys(before), [`${HOST}|${ALICE}`]);
  });

  it('Scenario: Given a secretBox when signed in then the file holds only ciphertext, and a restart decrypts it', async t => {
    const box = fakeBox();
    const { file, make, session } = await signedIn(t, { secretBox: box });
    const text = fs.readFileSync(file, 'utf8');
    for (const token of ['access-1', 'refresh-1']) assert.equal(text.includes(token), false);
    assert.equal(saved(file).session.protection, 'safeStorage');
    assert.equal(session.status().protection, 'safeStorage');
    const again = make();
    assert.equal(await again.accessToken(), 'access-1');
    assert.deepEqual(box.decrypted, ['refresh-1', 'access-1']);
  });

  it('Scenario: Given a box whose key has rotated when the saved sign-in is read then it is encrypted again', async t => {
    const box = fakeBox();
    const { make } = await signedIn(t, { secretBox: box });
    box.rotate = true;
    box.encrypted.length = 0;
    const again = make();
    await again.load();
    assert.deepEqual(box.encrypted.sort(), ['access-1', 'refresh-1']);
  });

  for (const [protection, options, lose, recover] of [
    [
      'safeStorage',
      () => ({ secretBox: fakeBox() }),
      box => (box.broken = true),
      box => (box.broken = false),
    ],
    [
      'sealed',
      () => ({}),
      (_, storageDir) => fs.rmSync(path.join(storageDir, 'secrets.key')),
      () => {},
    ],
  ])
    it(`Scenario: Given a ${protection} file that cannot be decrypted when the session loads then it is signed out with a notice, the ciphertext stays, and a new sign-in replaces it`, async t => {
      const { secretBox } = options();
      const { make, file, storageDir, logs } = await signedIn(t, { secretBox });
      lose(secretBox, storageDir);
      const stored = saved(file).session;
      const again = make();
      await again.load();
      const status = again.status();
      assert.equal(status.state, 'signed_out');
      assert.equal(status.notice, NOTICES.unreadable);
      assert.ok(
        logs.includes('Shared library: the saved sign-in could not be decrypted; sign in again.'),
      );
      await rejection(again.accessToken());
      assert.deepEqual(saved(file).session, stored);
      recover(secretBox);
      await again.requestCode(EMAIL);
      await again.verifyCode(EMAIL, CODE);
      assert.equal(again.status().state, 'signed_in');
      assert.equal(again.status().notice, undefined);
      assert.equal(saved(file).session.protection, protection);
      assert.equal(await again.accessToken(), 'access-2');
    });

  for (const [what, encrypt] of [
    ['refuses to encrypt', () => Promise.reject(new Error('The keychain is locked'))],
    ['answers no ciphertext', async () => undefined],
  ])
    it(`Scenario: Given protected storage that ${what} when a member signs in then they are signed in with sealed tokens, and a restart opens them`, async t => {
      const secretBox = { ...fakeBox(), encrypt };
      const { file, make, session, logs } = await signedIn(t, { secretBox });
      assert.equal(session.status().state, 'signed_in');
      assert.equal(saved(file).session.protection, 'sealed');
      assert.notEqual(sealedTokens(file).refreshToken, '');
      assert.match(logs.join('\n'), /could not encrypt the sign-in/);
      const restarted = make();
      await restarted.start?.();
      assert.notEqual(await restarted.accessToken(), '');
    });

  it('Scenario: Given neither protected storage nor a key to seal with when a member signs in then the refusal names the storage, not the connection', async t => {
    const secretBox = { ...fakeBox(), encrypt: () => Promise.reject(new Error('locked')) };
    const { session, storageDir, file } = setup(t, { secretBox });
    fs.mkdirSync(path.join(storageDir, 'secrets.key'));
    await session.requestCode(EMAIL);
    const { status, code, message } = await rejection(session.verifyCode(EMAIL, CODE));
    assert.deepEqual([status, code, message], [500, 'not_protected', TEXTS.not_protected()]);
    assert.notEqual(session.status().state, 'signed_in');
    assert.equal(fs.existsSync(file) && Boolean(saved(file).session), false);
  });

  it('Scenario: Given plain tokens an older build saved when the session loads then they are stored again sealed and it stays signed in without asking the project', async t => {
    const { make, file, fake } = await signedIn(t);
    const { email, userId, expiresAt, member } = saved(file).session;
    const legacy = {
      protection: 'file',
      email,
      userId,
      refreshToken: 'refresh-1',
      accessToken: 'access-1',
      expiresAt,
      member,
    };
    fs.writeFileSync(file, JSON.stringify({ ...saved(file), session: legacy }));
    const calls = fake.calls.length;
    const again = make();
    assert.equal(await again.accessToken(), 'access-1');
    assert.equal(saved(file).session.protection, 'sealed');
    assert.equal(fs.readFileSync(file, 'utf8').includes('refresh-1'), false);
    assert.deepEqual(sealedTokens(file), { refreshToken: 'refresh-1', accessToken: 'access-1' });
    assert.equal(fake.calls.length, calls);
  });

  it('Scenario: Given a safeStorage file and no secretBox when the session starts then it is signed out with a notice and the ciphertext is never rewritten in a weaker form', async t => {
    const box = fakeBox();
    const { make, file } = await signedIn(t, { secretBox: box });
    const sealed = saved(file).session;
    const plain = make({ secretBox: null });
    assert.equal(plain.status().state, 'signed_out');
    assert.equal(plain.status().notice, NOTICES.unreadable);
    plain.dismissBanner();
    plain.origin();
    assert.deepEqual(saved(file).session, sealed);
    assert.equal(saved(file).bannerDismissed, true);
  });

  it('Scenario: Given an unreadable or malformed file when the session starts then it starts signed out', async t => {
    const storageDir = temporary(t);
    fs.writeFileSync(path.join(storageDir, 'shared-library.json'), '{not json');
    const { session, logs } = setup(t, { storageDir });
    assert.equal(session.status().state, 'signed_out');
    assert.equal(logs.length, 1);
    fs.writeFileSync(
      path.join(storageDir, 'shared-library.json'),
      JSON.stringify({ project: HOST, session: { protection: 'file', userId: 'not-a-uuid' } }),
    );
    assert.equal(setup(t, { storageDir }).session.status().state, 'signed_out');
  });
});

describe('Feature: the version 2 file keeps what the GitHub sign-in wrote', () => {
  /** A GitHub sign-in as a build in GitHub mode writes it (sealed tokens are opaque here). */
  const GITHUB_SESSION = Object.freeze({
    protection: 'sealed',
    userId: '33333333-3333-4333-8333-333333333333',
    githubId: '583231',
    login: 'octocat',
    name: 'The Octocat',
    schema: '0004',
    encryptedRefreshToken: 'opaque-sealed-refresh',
    encryptedAccessToken: 'opaque-sealed-access',
    expiresAt: 1_765_703_600_000,
    member: null,
  });

  it('Scenario: Given a version 1 file with a sign-in and consent when an upgraded build reads it then it is still signed in with its consent, and the next write is version 2 with no GitHub sign-in', async t => {
    const { file, session, make } = await signedIn(t);
    session.consent(false);
    session.close();
    const { githubSession, welcomedProject, ...v1 } = saved(file);
    assert.equal(githubSession, null);
    assert.equal(welcomedProject, null);
    fs.writeFileSync(file, `${JSON.stringify({ ...v1, version: 1 }, null, 2)}\n`);
    const upgraded = make();
    const status = upgraded.status();
    assert.equal(status.state, 'signed_in');
    assert.equal(status.active, true, 'the consent is kept');
    assert.deepEqual(upgraded.member(), { id: ALICE, name: 'Alice', email: EMAIL });
    assert.equal(await upgraded.accessToken(), 'access-1');
    upgraded.dismissBanner();
    const stored = saved(file);
    assert.equal(stored.version, 2);
    assert.equal(stored.githubSession, null);
    assert.equal(stored.welcomedProject, null);
    assert.deepEqual(stored.session, v1.session);
    assert.deepEqual(stored.consent, v1.consent);
  });

  /** A version 2 file holding githubSession and an answered welcome, as GitHub mode leaves it. */
  const withGitHubSession = (file, githubSession) =>
    fs.writeFileSync(
      file,
      `${JSON.stringify({
        version: 2,
        origin: null,
        project: HOST,
        bannerDismissed: false,
        consent: {},
        welcomedProject: HOST,
        session: null,
        githubSession,
      })}\n`,
    );

  it('Scenario: Given a linked member’s GitHub sign-in and an answered welcome in the file when the email mode signs in, writes and signs out then both are kept byte for byte, never used, and the file says email mode holds a GitHub sign-in it does not use', async t => {
    const context = setup(t);
    const linked = { ...GITHUB_SESSION, userId: ALICE, githubId: '1000001', login: 'alice-acme' };
    withGitHubSession(context.file, linked);
    const session = context.make();
    assert.equal(session.status().state, 'signed_out', 'the email mode never uses it');
    assert.equal(saved(context.file).githubSessionPaused, true, 'said at once');
    await session.requestCode(EMAIL);
    await session.verifyCode(EMAIL, CODE);
    assert.equal(session.status().restricted, false, 'her GitHub account is hers');
    session.consent(true);
    session.dismissBanner();
    assert.deepEqual(saved(context.file).githubSession, linked);
    assert.equal(saved(context.file).welcomedProject, HOST);
    await session.signOut();
    await session.settle();
    const stored = saved(context.file);
    assert.equal(stored.session, null);
    assert.deepEqual(stored.githubSession, linked);
    assert.equal(stored.githubSessionPaused, true);
    assert.equal(stored.welcomedProject, HOST);
    assert.equal(stored.version, 2);
    assert.equal(
      context.fake.calls.filter(call => call.name === 'logout').length,
      1,
      'only her email sign-in was ended',
    );
  });

  it('Scenario: Given another user’s GitHub sign-in in the file when a member signs in with a code then it is replaced as any sign-in is: cleared in the same write, both people listed, the store restricted, and the welcome kept', async t => {
    const context = setup(t);
    withGitHubSession(context.file, GITHUB_SESSION);
    const session = context.make();
    await session.requestCode(EMAIL);
    const status = await session.verifyCode(EMAIL, CODE);
    assert.equal(status.restricted, true);
    await session.settle();
    const stored = saved(context.file);
    assert.equal(stored.githubSession, null);
    assert.equal(stored.githubSessionPaused, undefined);
    assert.equal(stored.welcomedProject, HOST);
    assert.equal(stored.session.userId, ALICE);
    assert.deepEqual(saved(path.join(context.storageDir, 'shared-library-people.json')), {
      version: 1,
      people: ['github:583231', `user:${GITHUB_SESSION.userId}`, `user:${ALICE}`],
      restricted: true,
    });
    // Its tokens cannot be opened here (opaque): nothing was sent to end it.
    assert.deepEqual(
      context.fake.calls.map(call => call.name),
      ['otp', 'verify', 'members'],
    );
  });

  it('Scenario: Given a GitHub sign-in in the file when forgetStoredSession clears the email sign-in then every other field is kept', async t => {
    const { file, storageDir, session } = await signedIn(t);
    session.close();
    fs.writeFileSync(
      file,
      `${JSON.stringify({ ...saved(file), welcomedProject: HOST, githubSession: GITHUB_SESSION }, null, 2)}\n`,
    );
    const before = saved(file);
    assert.equal(forgetStoredSession(storageDir), true);
    assert.deepEqual(saved(file), { ...before, session: null });
  });
});

describe('Feature: origin, consent and the banner', () => {
  it('Scenario: Given a new installation when its origin is asked twice and after a restart then it is one random UUID', async t => {
    const { session, make, file } = setup(t);
    const origin = session.origin();
    assert.match(origin, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.equal(session.origin(), origin);
    assert.equal(make().origin(), origin);
    assert.equal(saved(file).origin, origin);
  });

  it('Scenario: Given a signed-in member when consent is answered then shareFrom is now or 0, the session is active, and it is kept per project and user', async t => {
    const { session, clock, make } = await signedIn(t);
    assert.equal(session.shareFrom(), null);
    const status = session.consent(false);
    assert.equal(session.shareFrom(), clock());
    assert.equal(status.active, true);
    assert.equal(Object.hasOwn(status, 'consent'), false);
    session.consent(true);
    assert.equal(session.shareFrom(), 0);
    assert.equal(make().shareFrom(), 0);
  });

  it('Scenario: Given consent was answered when it is answered again then it only widens: "only new" never moves shareFrom forward, so no report that was shared drops out', async t => {
    const { session, clock, advance, make } = await signedIn(t);
    session.consent(false);
    const first = clock();
    advance(60_000);
    session.consent(false);
    assert.equal(session.shareFrom(), first);
    session.consent(true);
    assert.equal(session.shareFrom(), 0);
    advance(60_000);
    const status = session.consent(false);
    assert.equal(session.shareFrom(), 0);
    assert.equal(status.active, true);
    assert.equal(make().shareFrom(), 0);
  });

  it('Scenario: Given the file cannot be saved, when consent is answered, then the answer is refused in plain words and nothing is shared by it; tried again once it can be, it holds', async t => {
    const { session, clock, file } = await signedIn(t);
    const refusedFor = (shareExisting, shareFrom) => {
      const rename = t.mock.method(fs, 'renameSync', () => {
        throw Object.assign(new Error('full'), { code: 'ENOSPC' });
      });
      assert.throws(() => session.consent(shareExisting), {
        status: 500,
        code: 'not_saved',
        message: TEXTS.not_saved(),
      });
      rename.mock.restore();
      assert.equal(session.shareFrom(), shareFrom);
      assert.equal(session.status().active, shareFrom !== null);
    };
    refusedFor(true, null);
    refusedFor(false, null);
    assert.deepEqual(session.status().consent, { needed: true });
    session.consent(false);
    refusedFor(true, clock());
    session.consent(true);
    assert.equal(session.shareFrom(), 0);
    assert.deepEqual(Object.values(saved(file).consent), [0]);
  });

  it('Scenario: Given no sign-in or a non-boolean answer when consent is given then it is refused', async t => {
    const { session } = setup(t);
    assert.equal(
      (await rejection(Promise.resolve().then(() => session.consent(true)))).code,
      'not_signed_in',
    );
    const member = await signedIn(t);
    assert.equal(
      (await rejection(Promise.resolve().then(() => member.session.consent('yes')))).code,
      'invalid_consent',
    );
  });

  it('Scenario: Given the banner when it is dismissed then it stays dismissed after a restart and listeners hear of it', async t => {
    const { session, make } = setup(t);
    const heard = [];
    const unsubscribe = session.onChange(status => heard.push(status.bannerDismissed));
    session.dismissBanner();
    unsubscribe();
    session.dismissBanner();
    assert.deepEqual(heard, [true]);
    assert.equal(make().status().bannerDismissed, true);
  });
});

describe('Feature: each new sign-in narrows the member’s consent and is recorded for the sharing rule', () => {
  const peopleOf = storageDir => path.join(storageDir, 'shared-library-people.json');

  it('Scenario: Given a member who shared everything, when they sign in again with a code, then their consent moves up to that sign-in, the people file lists them once at mode 0600, and the store is not restricted', async t => {
    const { session, clock, advance, storageDir } = await signedIn(t);
    session.consent(true);
    assert.equal(session.shareFrom(), 0);
    advance(60_000);
    await session.requestCode(EMAIL);
    const status = await session.verifyCode(EMAIL, CODE);
    assert.equal(session.shareFrom(), clock(), 'reports saved while signed out wait for an answer');
    assert.equal(status.active, true, 'the question is not asked again');
    assert.equal(status.restricted, false);
    assert.deepEqual(saved(peopleOf(storageDir)), {
      version: 1,
      people: [`user:${ALICE}`],
      restricted: false,
    });
    if (process.platform !== 'win32')
      assert.equal(fs.statSync(peopleOf(storageDir)).mode & 0o777, 0o600);
    // The narrowed consent was saved with the new sign-in, in the same write.
    assert.equal(
      saved(path.join(storageDir, 'shared-library.json')).consent[`${HOST}|${ALICE}`],
      clock(),
    );
  });

  it('Scenario: Given a member who shared only new reports, when they sign in again later, then shareFrom moves up to the sign-in and never back, and widening is still their choice', async t => {
    const { session, clock, advance, make } = await signedIn(t);
    session.consent(false);
    const answered = clock();
    advance(60_000);
    await session.requestCode(EMAIL);
    await session.verifyCode(EMAIL, CODE);
    const signedInAt = clock();
    assert.ok(signedInAt > answered);
    assert.equal(session.shareFrom(), signedInAt);
    advance(60_000);
    session.consent(false);
    assert.equal(session.shareFrom(), signedInAt, '"only new" keeps the sign-in time');
    session.consent(true);
    assert.equal(session.shareFrom(), 0);
    assert.equal(make().shareFrom(), 0);
  });

  it('Scenario: Given a member signed in with an answer, when the Workbench restarts and the token is refreshed, then the consent is not narrowed and the people file is not written', async t => {
    const { session, advance, make, fake, storageDir } = await signedIn(t);
    session.consent(true);
    const people = fs.readFileSync(peopleOf(storageDir), 'utf8');
    // An atomic write would replace the file: a new inode.
    const before = fs.statSync(peopleOf(storageDir)).ino;
    advance(HOUR * 1000);
    const again = make();
    assert.equal(await again.accessToken(), 'access-2');
    assert.equal(fake.calls.filter(call => call.name === 'token').length, 1, 'it was refreshed');
    assert.equal(again.shareFrom(), 0);
    assert.equal(again.status().active, true);
    assert.equal(fs.readFileSync(peopleOf(storageDir), 'utf8'), people);
    assert.equal(fs.statSync(peopleOf(storageDir)).ino, before);
  });

  it('Scenario: Given today’s member and their version 1 file with no people file, when an upgraded build reads it, refreshes and is answered "only new" again, then their sign-in and consent are unchanged and no people file is made', async t => {
    const { session, file, make, advance, storageDir } = await signedIn(t);
    session.consent(true);
    session.close();
    const { githubSession: _github, welcomedProject: _welcomed, ...v1 } = saved(file);
    fs.writeFileSync(file, `${JSON.stringify({ ...v1, version: 1 }, null, 2)}\n`);
    fs.rmSync(peopleOf(storageDir));
    advance(HOUR * 1000);
    const upgraded = make();
    const status = upgraded.status();
    assert.equal(status.state, 'signed_in');
    assert.equal(status.active, true);
    assert.equal(status.restricted, false);
    assert.equal(await upgraded.accessToken(), 'access-2');
    upgraded.consent(false);
    assert.equal(upgraded.shareFrom(), 0, 'an earlier "share everything" still stands');
    assert.equal(fs.existsSync(peopleOf(storageDir)), false);
  });

  it('Scenario: Given a signed-in user who is not a member, when they sign in with a code, then they are recorded all the same', async t => {
    const { session, storageDir } = setup(t, { members: {} });
    await session.requestCode(EMAIL);
    await rejection(session.verifyCode(EMAIL, CODE));
    assert.deepEqual(saved(peopleOf(storageDir)).people, [`user:${ALICE}`]);
  });
});

describe('Feature: the desktop clears a saved sign-in before the Workbench starts', () => {
  it('Scenario: Given a signed-in member with consent and a dismissed banner when forgetStoredSession runs then only the sign-in is cleared, the file stays 0600, and a restart is signed out', async t => {
    const { session, file, storageDir, make } = await signedIn(t);
    session.consent(true);
    session.dismissBanner();
    session.close();
    // A field a newer build added is kept too.
    fs.writeFileSync(
      file,
      `${JSON.stringify({ ...saved(file), future: { kept: true } }, null, 2)}\n`,
    );
    const before = saved(file);
    assert.notEqual(before.session, null);
    // The read-only check the desktop makes first says the same, and changes nothing.
    assert.equal(hasStoredSession(storageDir), true);
    assert.deepEqual(saved(file), before);
    assert.equal(forgetStoredSession(storageDir), true);
    assert.deepEqual(saved(file), { ...before, session: null });
    assert.equal(fs.readFileSync(file, 'utf8').endsWith('}\n'), true);
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    const restarted = make();
    assert.equal(restarted.status().state, 'signed_out');
    assert.equal(restarted.status().bannerDismissed, true);
    assert.equal(forgetStoredSession(storageDir), false, 'nothing is left to clear');
    assert.equal(hasStoredSession(storageDir), false);
  });

  it('Scenario: Given no file, a malformed file, a file without a session, a folder or a link in its place when hasStoredSession or forgetStoredSession runs then it answers false and changes nothing', t => {
    const cases = {
      'no file': null,
      malformed: '{"session":',
      'no session': JSON.stringify({ version: 1, origin: null, session: null }),
      'not an object': JSON.stringify(['session']),
      folder: 'folder',
      ...(process.platform === 'win32' ? {} : { link: 'link' }),
    };
    for (const [name, content] of Object.entries(cases)) {
      const storageDir = temporary(t);
      const file = path.join(storageDir, 'shared-library.json');
      const target = path.join(temporary(t), 'elsewhere.json');
      fs.writeFileSync(target, JSON.stringify({ session: { refreshToken: 'fixture' } }));
      if (content === 'folder') fs.mkdirSync(file);
      else if (content === 'link') fs.symlinkSync(target, file);
      else if (content !== null) fs.writeFileSync(file, content);
      const before = content && content !== 'folder' ? fs.readFileSync(file, 'utf8') : null;
      assert.equal(hasStoredSession(storageDir), false, name);
      assert.equal(forgetStoredSession(storageDir), false, name);
      if (before !== null) assert.equal(fs.readFileSync(file, 'utf8'), before, name);
      assert.deepEqual(
        JSON.parse(fs.readFileSync(target, 'utf8')),
        { session: { refreshToken: 'fixture' } },
        name,
      );
    }
    assert.equal(forgetStoredSession(path.join(temporary(t), 'missing')), false);
  });

  it('Scenario: Given a GitHub sign-in in the file when pauseStoredGitHubSession runs then it is marked paused once, every other field is kept byte for byte, and the file stays 0600; given no GitHub sign-in, a folder or a link, it answers false and changes nothing', t => {
    const storageDir = temporary(t);
    const file = path.join(storageDir, 'shared-library.json');
    const content = {
      version: 2,
      origin: '6f1c2d3e-4b5a-4c6d-8e7f-8091a2b3c4d5',
      project: HOST,
      bannerDismissed: true,
      consent: { [`${HOST}|${ALICE}`]: 0 },
      welcomedProject: HOST,
      session: null,
      githubSession: { protection: 'sealed', userId: ALICE, githubId: '583231' },
      laterField: { kept: true },
    };
    fs.writeFileSync(file, JSON.stringify(content));
    assert.equal(pauseStoredGitHubSession(storageDir), true);
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), {
      ...content,
      githubSessionPaused: true,
    });
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    const marked = fs.readFileSync(file, 'utf8');
    assert.equal(pauseStoredGitHubSession(storageDir), false, 'marked already');
    assert.equal(fs.readFileSync(file, 'utf8'), marked);

    const cases = {
      'no file': null,
      malformed: '{"githubSession":',
      'no GitHub sign-in': JSON.stringify({ version: 2, session: null, githubSession: null }),
      'not an object': JSON.stringify(['githubSession']),
      folder: 'folder',
      ...(process.platform === 'win32' ? {} : { link: 'link' }),
    };
    for (const [name, value] of Object.entries(cases)) {
      const other = temporary(t);
      const where = path.join(other, 'shared-library.json');
      const target = path.join(temporary(t), 'elsewhere.json');
      fs.writeFileSync(target, JSON.stringify({ githubSession: { userId: ALICE } }));
      if (value === 'folder') fs.mkdirSync(where);
      else if (value === 'link') fs.symlinkSync(target, where);
      else if (value !== null) fs.writeFileSync(where, value);
      const before = value && value !== 'folder' ? fs.readFileSync(where, 'utf8') : null;
      assert.equal(pauseStoredGitHubSession(other), false, name);
      if (before !== null) assert.equal(fs.readFileSync(where, 'utf8'), before, name);
      assert.deepEqual(
        JSON.parse(fs.readFileSync(target, 'utf8')),
        { githubSession: { userId: ALICE } },
        name,
      );
    }
    assert.equal(pauseStoredGitHubSession(path.join(temporary(t), 'missing')), false);
  });

  it(
    'Scenario: Given a sign-in file that cannot be read when hasStoredSession or forgetStoredSession runs then it throws, so the desktop tries again instead of taking it for no sign-in',
    {
      skip:
        process.platform === 'win32' || process.getuid?.() === 0
          ? 'needs POSIX permissions that apply to this user'
          : false,
    },
    t => {
      const storageDir = temporary(t);
      const file = path.join(storageDir, 'shared-library.json');
      const content = `${JSON.stringify({ version: 1, session: { refreshToken: 'fixture' } })}\n`;
      fs.writeFileSync(file, content, { mode: 0o600 });
      fs.chmodSync(file, 0o000);
      try {
        assert.throws(() => hasStoredSession(storageDir), { code: 'EACCES' });
        assert.throws(() => forgetStoredSession(storageDir), { code: 'EACCES' });
      } finally {
        fs.chmodSync(file, 0o600);
      }
      assert.equal(fs.readFileSync(file, 'utf8'), content);
    },
  );
});
