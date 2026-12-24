'use strict';

/**
 * Feature: a member signs in to the team library with GitHub, confirms it is their account in the
 * Workbench, and the session learns which library the project runs (web/lib/shared-library/
 * session.cjs in GitHub mode, the v2 sign-in file, the people file of the sharing rule, and the
 * email mode's care for it). The sharing rule's own scenarios are shared-library-sharing-rule.test.cjs.
 *
 * The project is the local stub of helpers/supabase-auth-stub.cjs (real HTTP on 127.0.0.1). The
 * browser's part is played without the Workbench's routes, exactly as they will call the session:
 * takeStart, then the stub's /authorize, then takeAttempt and completeGitHubSignIn with the
 * callback's query. One scenario serves the two routes from a stand-in server to drive the stub's
 * own browser (browse). Timers of the attempt and the confirmation are fakes the tests fire.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { createSupabaseClient } = require('../lib/shared-library/client.cjs');
const {
  createSharedSession,
  forgetStoredSession,
  NOTICES,
  SETTINGS_TIMEOUT_MS,
} = require('../lib/shared-library/session.cjs');
const {
  createAttempt,
  callbackQuery,
  isAuthorizeUrl,
  ATTEMPT_MS,
  CONFIRM_MS,
  TEXTS,
} = require('../lib/shared-library/github-sign-in.cjs');
const { opened, emptyRecord } = require('../lib/shared-library/organization-state.cjs');
const { createSharedPublisher } = require('../lib/shared-library/publisher.cjs');
const { pauseStoredGitHubSession } = require('../lib/shared-library/session-file.cjs');
const { FILE: PEOPLE_FILE, MAX_PEOPLE } = require('../lib/shared-library/sharing-rule.cjs');
const { createSecretBox, readSecret } = require('../lib/secret-box.cjs');
const {
  startSupabaseAuthStub,
  githubIdentity,
  challengeOf,
  OCTOCAT,
  ALICE_GITHUB,
  HOST,
  PROVIDER_TOKEN,
  PROVIDER_REFRESH_TOKEN,
} = require('./helpers/supabase-auth-stub.cjs');

const PORT = 41234;
const START = 1_765_700_000_000;

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-github-session-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

/** Timers the test fires: fire(ms) runs every armed timer of at most ms, in the order armed. */
function fakeTimers() {
  const armed = new Set();
  return {
    armed,
    setTimeout(fire, ms) {
      const timer = { fire, ms, unref: () => timer };
      armed.add(timer);
      return timer;
    },
    clearTimeout(timer) {
      armed.delete(timer);
    },
    fire(ms) {
      for (const timer of [...armed])
        if (timer.ms <= ms) {
          armed.delete(timer);
          timer.fire();
        }
    },
  };
}

/** A random source that answers 1, 2, 3, ... in every byte of each call, so each value differs. */
function countingBytes() {
  let call = 0;
  return size => Buffer.alloc(size, ++call);
}

/** Waits (real time) until check() is true: for a request to reach the stub, for example. */
async function until(check, what, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (!check()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

/**
 * A secretBox like fakeBox whose encryption can be held: hold() answers { release, entered }, and
 * entered resolves once an encryption is waiting at the gate.
 */
function gatedBox() {
  const box = fakeBox();
  let gate = null;
  let arrived = () => {};
  return {
    hold() {
      let open;
      gate = new Promise(resolve => {
        open = resolve;
      });
      const entered = new Promise(resolve => {
        arrived = resolve;
      });
      return {
        entered,
        release() {
          gate = null;
          open();
        },
      };
    },
    async encrypt(text) {
      if (gate) {
        arrived();
        await gate;
      }
      return box.encrypt(text);
    },
    decrypt: box.decrypt,
  };
}

/** A secretBox that "encrypts" reversibly. */
function fakeBox() {
  return {
    async encrypt(text) {
      return Buffer.from(`sealed:${text}`).toString('base64');
    },
    async decrypt(base64) {
      const text = Buffer.from(base64, 'base64').toString();
      if (!text.startsWith('sealed:')) throw new Error('cannot decrypt');
      return text.slice(7);
    },
  };
}

/**
 * A GitHub-mode session against a fresh stub. options: stub (the stub's options), session (more
 * createSharedSession options), storageDir, fetchImpl (wraps the stub's).
 */
async function setup(t, { stub: stubOptions, session: options = {}, storageDir, fetchImpl } = {}) {
  const stub = await startSupabaseAuthStub(t, stubOptions);
  let time = START;
  const clock = () => time;
  stub.now = clock;
  const timers = fakeTimers();
  const logs = [];
  const directory = storageDir || temporary(t);
  const authCalls = [];
  const sessions = [];
  const make = (more = {}) => {
    const client = createSupabaseClient({
      url: stub.url,
      key: stub.key,
      fetchImpl: fetchImpl ? fetchImpl(stub) : stub.fetchImpl,
    });
    const auth = client.auth;
    client.auth = (route, given) => {
      authCalls.push({ route, options: given });
      return auth(route, given);
    };
    const session = createSharedSession({
      config: stub.config,
      storageDir: directory,
      client,
      now: clock,
      log: message => logs.push(message),
      timers,
      membershipRetryMs: 5,
      ...options,
      ...more,
    });
    sessions.push(session);
    return session;
  };
  t.after(async () => {
    for (const session of sessions) {
      await session.settle();
      session.close();
    }
  });
  return {
    stub,
    logs,
    timers,
    authCalls,
    storageDir: directory,
    file: path.join(directory, 'shared-library.json'),
    session: make(),
    make,
    clock,
    advance: ms => {
      time += ms;
    },
  };
}

const saved = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const callsNamed = (stub, name) => stub.calls.filter(call => call.name === name);
const bearer = call => String(call.headers.authorization || '').replace(/^Bearer /, '');

/** The start id of the status's start link. */
const startIdOf = status => new URL(status.signIn.link).pathname.split('/').pop();

/**
 * The browser and the two routes, without HTTP on the Workbench's side: takeStart, the stub's
 * /authorize as outcome's account (or { error }), then takeAttempt and completeGitHubSignIn with
 * the callback's query. Answers { done, url, location }.
 */
async function browserLeg(session, stub, outcome = { user: OCTOCAT }) {
  const url = session.takeStart(startIdOf(session.status()));
  assert.ok(url, 'the start link gave the authorize URL');
  const authorized = await stub.authorize(url, outcome);
  assert.equal(authorized.status, 302);
  const location = new URL(authorized.location);
  const handed = session.takeAttempt(location.pathname.split('/').pop());
  assert.ok(handed, 'the callback found its attempt');
  const done = await session.completeGitHubSignIn(handed, callbackQuery(location.search));
  return { done, url, location };
}

/** Starts, browses and confirms: a stored GitHub sign-in as user. */
async function signedIn(context, user = OCTOCAT) {
  await context.session.startGitHubSignIn({ port: PORT });
  const { done } = await browserLeg(context.session, context.stub, { user });
  assert.equal(done.ok, true, JSON.stringify(done));
  return context.session.confirmGitHubSignIn(true);
}

async function rejection(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail('expected a refusal');
}

/** The sealed tokens of the stored GitHub sign-in in file. */
function sealedGitHubTokens(file) {
  const { githubSession } = saved(file);
  const options = {
    box: createSecretBox(path.dirname(file), { hasSealedData: () => true }),
    store: 'shared-library',
    recordKey: githubSession.userId,
    context: [['project', HOST]],
  };
  return {
    refreshToken: readSecret(githubSession, 'refreshToken', options),
    accessToken: readSecret(githubSession, 'accessToken', options),
  };
}

/** Every file under directory, as text. */
function everyFile(directory) {
  const texts = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true, recursive: true }))
    if (entry.isFile())
      texts.push(fs.readFileSync(path.join(entry.parentPath || entry.path, entry.name), 'latin1'));
  return texts.join('\n');
}

describe('Feature: starting, cancelling and expiring a GitHub sign-in', () => {
  it('Scenario: Given GitHub mode, when a sign-in starts, then the settings are read with GET and a 10 s timeout, the state is signing_in with the unused start link, and the status holds nothing of the attempt', async t => {
    const { session, stub, authCalls } = await setup(t);
    assert.equal(session.status().state, 'signed_out');
    assert.equal(session.status().welcome, true);
    const status = await session.startGitHubSignIn({ port: PORT });
    assert.deepEqual(authCalls[0], {
      route: '/settings',
      options: { method: 'GET', timeout: SETTINGS_TIMEOUT_MS },
    });
    assert.equal(SETTINGS_TIMEOUT_MS, 10_000);
    assert.equal(callsNamed(stub, 'settings')[0].method, 'GET');
    assert.equal(status.method, 'github');
    assert.equal(status.state, 'signing_in');
    assert.equal(status.welcome, false);
    assert.equal(status.signIn.opened, false, 'npm start opens nothing itself');
    assert.equal(status.signIn.expiresAt, START + ATTEMPT_MS);
    assert.match(
      status.signIn.link,
      /^http:\/\/127\.0\.0\.1:41234\/auth\/github\/start\/[A-Za-z0-9_-]{22}$/,
    );
    // What the start link leads to: none of it is in the status, before or after it was used.
    const url = session.takeStart(startIdOf(status));
    const query = new URL(url).searchParams;
    const nonce = query.get('redirect_to').split('/').pop();
    for (const snapshot of [status, session.status()]) {
      const text = JSON.stringify(snapshot);
      for (const secret of [url, query.get('code_challenge'), nonce, query.get('redirect_to')])
        assert.equal(text.includes(secret), false);
    }
    assert.equal(session.status().signIn.link, null, 'a used start link is not offered again');
  });

  it('Scenario: Given an opener, when a sign-in starts, then it opens exactly the start link; and when the opener fails, then opened is false and the log holds no link', async t => {
    const opened = [];
    const { session } = await setup(t, {
      session: { openExternal: async link => opened.push(link) },
    });
    const status = await session.startGitHubSignIn({ port: PORT });
    assert.deepEqual(opened, [status.signIn.link]);
    assert.equal(status.signIn.opened, true);
    const failing = await setup(t, {
      session: {
        openExternal: async () => {
          throw Object.assign(new Error('no browser for http://127.0.0.1/auth'), {
            code: 'ENOENT',
          });
        },
      },
    });
    const refused = await failing.session.startGitHubSignIn({ port: PORT });
    assert.equal(refused.signIn.opened, false);
    assert.equal(refused.state, 'signing_in');
    assert.equal(failing.logs.join('\n').includes('127.0.0.1'), false);
    assert.match(failing.logs.join('\n'), /browser could not be opened \(ENOENT\)/);
  });

  it('Scenario: Given an opener and an unused start link, when the person asks to open it again, then the same link is opened again and the deadline stays; once the link is used, nothing more is opened', async t => {
    const opened = [];
    const { session, stub, advance } = await setup(t, {
      session: { openExternal: async link => opened.push(link) },
    });
    const started = await session.startGitHubSignIn({ port: PORT });
    advance(12_000);
    const again = await session.reopenGitHubSignIn();
    assert.deepEqual(opened, [started.signIn.link, started.signIn.link]);
    assert.equal(again.state, 'signing_in');
    assert.equal(again.signIn.opened, true);
    assert.equal(again.signIn.link, started.signIn.link);
    assert.equal(again.signIn.expiresAt, started.signIn.expiresAt, 'no new deadline');
    assert.equal(session.startTaken(startIdOf(again)), false, 'not used yet');
    assert.ok(session.takeStart(startIdOf(again)), 'the link still works once');
    assert.equal(session.startTaken(startIdOf(again)), true, 'a second tab of this sign-in');
    assert.equal(session.startTaken('A'.repeat(22)), false, 'another id is not');
    const used = await session.reopenGitHubSignIn();
    assert.equal(opened.length, 2, 'a used link is not opened again');
    assert.equal(used.signIn.link, null);
    assert.equal(callsNamed(stub, 'settings').length, 1, 'the project is not asked again');
    session.cancelGitHubSignIn();
    assert.equal(session.startTaken(startIdOf(again)), false, 'once the attempt is over');
  });

  it('Scenario: Given the opener fails when the link is opened again, then opened is false, the attempt stays, and the log holds no link', async t => {
    let fails = false;
    const { session, logs } = await setup(t, {
      session: {
        openExternal: async () => {
          if (fails)
            throw Object.assign(new Error('no browser for http://127.0.0.1/auth'), {
              code: 'ENOENT',
            });
          return true;
        },
      },
    });
    const started = await session.startGitHubSignIn({ port: PORT });
    fails = true;
    const again = await session.reopenGitHubSignIn();
    assert.equal(again.state, 'signing_in');
    assert.equal(again.signIn.opened, false, 'the page offers the link to copy instead');
    assert.equal(again.signIn.link, started.signIn.link);
    assert.equal(logs.join('\n').includes('127.0.0.1'), false);
    assert.match(logs.join('\n'), /browser could not be opened \(ENOENT\)/);
    const refused = await (async () => {
      fails = false;
      return session.reopenGitHubSignIn();
    })();
    assert.equal(refused.signIn.opened, true, 'a later open that works says so');
  });

  it('Scenario: Given no sign-in in progress, a cancelled or expired one, or no opener, when the person asks to open the link again, then nothing is opened and the status is answered as it is', async t => {
    const opened = [];
    const { session, advance } = await setup(t, {
      session: { openExternal: async link => opened.push(link) },
    });
    assert.equal((await session.reopenGitHubSignIn()).state, 'signed_out');
    await session.startGitHubSignIn({ port: PORT });
    session.cancelGitHubSignIn();
    assert.equal((await session.reopenGitHubSignIn()).state, 'signed_out');
    await session.startGitHubSignIn({ port: PORT });
    advance(5 * 60_000 + 1);
    assert.equal((await session.reopenGitHubSignIn()).signIn, undefined);
    assert.equal(opened.length, 2, 'only the two starts opened the browser');
    const bare = await setup(t);
    const started = await bare.session.startGitHubSignIn({ port: PORT });
    const again = await bare.session.reopenGitHubSignIn();
    assert.equal(again.signIn.opened, false);
    assert.equal(again.signIn.link, started.signIn.link);
  });

  it('Scenario: Given the link is being opened again, when a new sign-in starts meanwhile, then the new attempt keeps its own opened', async t => {
    let release;
    let calls = 0;
    const { session } = await setup(t, {
      session: {
        openExternal: async () => {
          calls += 1;
          if (calls !== 2) return true;
          await new Promise(resolve => {
            release = resolve;
          });
          return false;
        },
      },
    });
    const first = await session.startGitHubSignIn({ port: PORT });
    const reopening = session.reopenGitHubSignIn();
    await new Promise(resolve => setImmediate(resolve));
    const second = await session.startGitHubSignIn({ port: PORT });
    assert.notEqual(second.signIn.link, first.signIn.link);
    release();
    const answered = await reopening;
    assert.equal(answered.signIn.link, second.signIn.link);
    assert.equal(answered.signIn.opened, true, 'the first attempt’s failed open changes nothing');
  });

  it('Scenario: Given an attempt, when another starts, then the first start id and nonce are refused and the second works', async t => {
    const { session } = await setup(t);
    const first = await session.startGitHubSignIn({ port: PORT });
    const second = await session.startGitHubSignIn({ port: PORT });
    assert.notEqual(startIdOf(first), startIdOf(second));
    assert.equal(session.takeStart(startIdOf(first)), null);
    assert.ok(session.takeStart(startIdOf(second)));
  });

  it('Scenario: Given an attempt, when it is cancelled, then the state is signed_out and its start link is refused', async t => {
    const { session } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    const cancelled = session.cancelGitHubSignIn();
    assert.equal(cancelled.state, 'signed_out');
    assert.equal(cancelled.signIn, undefined);
    assert.equal(cancelled.error, undefined);
    assert.equal(session.takeStart(startIdOf(status)), null);
  });

  it('Scenario: Given an attempt, when 5 minutes pass, then it expires with its text, its links are refused, and the next start clears the error', async t => {
    const { session, stub, timers, advance } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(startIdOf(status));
    const authorized = await stub.authorize(url);
    const nonce = new URL(authorized.location).pathname.split('/').pop();
    const heard = [];
    session.onChange(snapshot => heard.push(snapshot.state));
    advance(ATTEMPT_MS);
    timers.fire(ATTEMPT_MS);
    const expired = session.status();
    assert.equal(expired.state, 'signed_out');
    assert.deepEqual(expired.error, { code: 'expired', message: TEXTS.expired });
    assert.deepEqual(heard, ['signed_out']);
    assert.equal(session.takeAttempt(nonce), null);
    const again = await session.startGitHubSignIn({ port: PORT });
    assert.equal(again.error, undefined);
  });

  it('Scenario: Given an attempt whose time is up but whose timer has not fired, when its links arrive, then they are refused', async t => {
    const { session, stub, advance } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(startIdOf(status));
    const nonce = new URL((await stub.authorize(url)).location).pathname.split('/').pop();
    advance(ATTEMPT_MS);
    assert.equal(session.takeAttempt(nonce), null);
    assert.equal(session.status().state, 'signed_out');
  });

  it('Scenario: Given a project without GitHub, when a sign-in starts, then it is 409 github_off with its text and no attempt is armed', async t => {
    const { session, stub } = await setup(t, { stub: { github: false } });
    const error = await rejection(session.startGitHubSignIn({ port: PORT }));
    assert.equal(error.status, 409);
    assert.equal(error.code, 'github_off');
    assert.equal(error.message, TEXTS.github_off);
    const status = session.status();
    assert.equal(status.state, 'signed_out');
    assert.deepEqual(status.error, { code: 'github_off', message: TEXTS.github_off });
    // Not remembered as off: the owner may turn GitHub on, and the next start asks again.
    stub.github = true;
    assert.equal((await session.startGitHubSignIn({ port: PORT })).state, 'signing_in');
    assert.equal(callsNamed(stub, 'settings').length, 2);
  });

  it('Scenario: Given the settings cannot be read, when a sign-in starts, then it goes ahead and the failure is logged; once read, they are not read again this launch', async t => {
    let reachable = false;
    const { session, stub, logs } = await setup(t, {
      fetchImpl: stub => async (url, init) => {
        if (!reachable && String(url).endsWith('/auth/v1/settings'))
          throw new TypeError('fetch failed');
        return stub.fetchImpl(url, init);
      },
    });
    assert.equal((await session.startGitHubSignIn({ port: PORT })).state, 'signing_in');
    assert.match(
      logs.join('\n'),
      /settings could not be read \(unavailable network\); starting anyway/,
    );
    reachable = true;
    await session.startGitHubSignIn({ port: PORT });
    await session.startGitHubSignIn({ port: PORT });
    assert.equal(callsNamed(stub, 'settings').length, 1);
  });

  it('Scenario: Given email mode, when a GitHub step is asked for, then it is 409 wrong_method; and given GitHub mode, the email steps are', async t => {
    const { stub, make } = await setup(t);
    const email = make({ config: { url: stub.url, key: stub.key, host: HOST, signIn: 'email' } });
    for (const step of [
      () => email.startGitHubSignIn({ port: PORT }),
      () => email.reopenGitHubSignIn(),
      () => email.cancelGitHubSignIn(),
      () => email.confirmGitHubSignIn(true),
      () => email.markWelcomed(),
      () => email.syncMe(),
    ]) {
      const error = await rejection(Promise.resolve().then(step));
      assert.equal(error.status, 409);
      assert.equal(error.code, 'wrong_method');
      assert.equal(error.message, 'This team library signs in with an email code.');
    }
    assert.equal(email.takeStart('A'.repeat(22)), null);
    assert.equal(email.startTaken('A'.repeat(22)), false);
    assert.equal(email.takeAttempt('A'.repeat(22)), null);
    assert.equal(email.status().method, undefined, 'the email status is unchanged');
    const github = make();
    for (const step of [
      () => github.requestCode('alice@example.com'),
      () => github.verifyCode('alice@example.com', '12345678'),
    ]) {
      const error = await rejection(Promise.resolve().then(step));
      assert.equal(error.code, 'wrong_method');
      assert.equal(error.message, 'This team library signs in with GitHub.');
    }
    assert.equal(callsNamed(stub, 'settings').length, 0, 'nothing was asked of the project');
  });
});

describe('Feature: the start link and the callback each work once', () => {
  it('Scenario: Given an attempt, when its start link is used, then the project’s authorize URL comes back once, and a wrong id is refused without losing the attempt', async t => {
    const { session, stub } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    assert.equal(session.takeStart('B'.repeat(22)), null);
    assert.equal(session.takeStart('not a start id'), null);
    assert.equal(session.takeStart(undefined), null);
    const url = session.takeStart(startIdOf(status));
    assert.equal(isAuthorizeUrl(stub.config, url), true);
    assert.equal(new URL(url).searchParams.get('code_challenge_method'), 's256');
    assert.equal(session.takeStart(startIdOf(status)), null, 'used once');
  });

  it('Scenario: Given a used start link, when callbacks arrive, then a wrong nonce is refused with a timing-safe compare and keeps the attempt, the right one takes it once', async t => {
    const { session, stub } = await setup(t);
    const compare = t.mock.method(crypto, 'timingSafeEqual');
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(startIdOf(status));
    const nonce = new URL(new URL(url).searchParams.get('redirect_to')).pathname.split('/').pop();
    const calls = compare.mock.callCount();
    assert.equal(session.takeAttempt('C'.repeat(22)), null);
    assert.ok(compare.mock.callCount() > calls, 'crypto.timingSafeEqual compared the nonce');
    assert.equal(session.status().state, 'signing_in', 'a wrong nonce keeps the attempt');
    const handed = session.takeAttempt(nonce);
    assert.ok(handed);
    assert.equal(session.takeAttempt(nonce), null, 'taken once');
    assert.equal(Object.isFrozen(handed), true);
    assert.equal(JSON.stringify(handed).includes(nonce), false, 'the nonce is not handed on');
    // The verifier the session exchanges is the challenge's.
    const done = await session.completeGitHubSignIn(handed, {
      code: stub.mint({ challenge: new URL(url).searchParams.get('code_challenge') }),
    });
    assert.equal(done.ok, true);
    assert.equal(
      challengeOf(callsNamed(stub, 'token:pkce')[0].body.code_verifier),
      new URL(url).searchParams.get('code_challenge'),
    );
  });

  it('Scenario: Given an attempt whose start link was never used, when its nonce arrives, then it is refused and the attempt stays: the browser always passes the start link first', async t => {
    // The same random source twice: the test knows the nonce without the start link.
    const { session } = await setup(t, { session: { randomBytes: countingBytes() } });
    const { nonce } = createAttempt({ port: PORT, randomBytes: countingBytes(), now: () => START });
    const status = await session.startGitHubSignIn({ port: PORT });
    assert.equal(session.takeAttempt(nonce), null);
    assert.equal(session.status().state, 'signing_in');
    assert.ok(session.takeStart(startIdOf(status)));
    assert.ok(session.takeAttempt(nonce), 'after the start link, the same nonce is taken');
  });

  it('Scenario: Given the project is slow to exchange, when two callbacks with the right nonce arrive together, then exactly one exchange is made', async t => {
    const { session, stub } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(startIdOf(status));
    const authorized = await stub.authorize(url);
    const location = new URL(authorized.location);
    const nonce = location.pathname.split('/').pop();
    const held = stub.hold('token:pkce');
    const first = session.takeAttempt(nonce);
    const finishing = session.completeGitHubSignIn(first, callbackQuery(location.search));
    assert.equal(session.takeAttempt(nonce), null, 'the second callback finds nothing');
    const during = session.status();
    assert.equal(during.state, 'signing_in');
    assert.equal(during.signIn.finishing, true);
    assert.equal(session.cancelGitHubSignIn().state, 'signing_in', 'cancel waits for the exchange');
    held.release();
    assert.equal((await finishing).ok, true);
    assert.equal(callsNamed(stub, 'token:pkce').length, 1);
    assert.equal(session.status().state, 'confirming');
  });

  it('Scenario: Given an attempt, when it is completed twice or with an attempt it never handed out, then it is refused', async t => {
    const { session, stub } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(startIdOf(status));
    const location = new URL((await stub.authorize(url)).location);
    const handed = session.takeAttempt(location.pathname.split('/').pop());
    assert.equal(
      (await session.completeGitHubSignIn(handed, callbackQuery(location.search))).ok,
      true,
    );
    await assert.rejects(
      session.completeGitHubSignIn(handed, callbackQuery(location.search)),
      TypeError,
    );
    assert.equal(callsNamed(stub, 'token:pkce').length, 1);
    await assert.rejects(
      session.completeGitHubSignIn({ verifier: 'x' }, { code: crypto.randomUUID() }),
      TypeError,
    );
  });

  it('Scenario: Given nobody has signed in with this store, when the start link is used, then GitHub is not asked for its account picker; given someone has, then it is', async t => {
    const fresh = await setup(t);
    let status = await fresh.session.startGitHubSignIn({ port: PORT });
    let url = new URL(fresh.session.takeStart(startIdOf(status)));
    assert.equal(url.searchParams.has('prompt'), false);
    const used = await setup(t);
    await signedIn(used);
    await used.session.signOut();
    // The consent of a 0001 member, or a GitHub sign-in on record: someone has used this store.
    fs.writeFileSync(
      used.file,
      JSON.stringify({ ...saved(used.file), consent: { [`${HOST}|${OCTOCAT.userId}`]: 0 } }),
    );
    const again = used.make();
    status = await again.startGitHubSignIn({ port: PORT });
    url = new URL(again.takeStart(startIdOf(status)));
    assert.equal(url.searchParams.get('prompt'), 'select_account');
    const adopted = await setup(t, { session: { adoptedFrom: 'a'.repeat(32) } });
    status = await adopted.session.startGitHubSignIn({ port: PORT });
    url = new URL(adopted.session.takeStart(startIdOf(status)));
    assert.equal(url.searchParams.get('prompt'), 'select_account', 'an adopted store was used');
  });
});

describe('Feature: an exchanged sign-in waits for the person to confirm it is their account', () => {
  it('Scenario: Given the browser returns with a code, when it is exchanged, then the person is asked "Continue as @octocat?", the window is brought forward, and nothing is stored or asked of the library', async t => {
    let focused = 0;
    const { session, stub, file } = await setup(t, { session: { focus: () => focused++ } });
    await session.startGitHubSignIn({ port: PORT });
    const { done } = await browserLeg(session, stub);
    assert.deepEqual(done, { ok: true, login: 'octocat', githubId: '583231' });
    const status = session.status();
    assert.equal(status.state, 'confirming');
    assert.deepEqual(status.confirm, {
      githubId: '583231',
      login: 'octocat',
      name: 'The Octocat',
      expiresAt: START + CONFIRM_MS,
    });
    assert.equal(status.person, null);
    assert.equal(status.signIn, undefined);
    assert.equal(focused, 1);
    assert.equal(fs.existsSync(file), false, 'nothing is written before Continue');
    assert.equal(callsNamed(stub, 'sync_me').length, 0);
    const exchange = callsNamed(stub, 'token:pkce')[0];
    assert.equal(exchange.headers.apikey, stub.key);
    assert.equal(exchange.headers['x-supabase-api-version'], '2024-01-01');
    assert.deepEqual(Object.keys(exchange.body).sort(), ['auth_code', 'code_verifier']);
  });

  it('Scenario: Given a sign-in waiting, when the person chooses Not me, then it is ended at the project with its own token, nothing is stored, and the text says so', async t => {
    const { session, stub, file } = await setup(t);
    await session.startGitHubSignIn({ port: PORT });
    await browserLeg(session, stub);
    const status = await session.confirmGitHubSignIn(false);
    await session.settle();
    assert.equal(status.state, 'signed_out');
    assert.deepEqual(status.error, {
      code: 'not_me',
      message: 'Sign-in cancelled. Nothing was saved.',
    });
    assert.deepEqual(stub.logouts, ['stub-access-1']);
    assert.equal(callsNamed(stub, 'logout')[0].query.scope, 'local');
    assert.equal(fs.existsSync(file), false);
    const again = await rejection(session.confirmGitHubSignIn(true));
    assert.equal(again.status, 409);
    assert.equal(again.code, 'nothing_to_confirm');
  });

  it('Scenario: Given a sign-in waiting, when 2 minutes pass, then it is ended at the project, the text says it was not confirmed, and Continue is too late', async t => {
    const { session, stub, timers, advance } = await setup(t);
    await session.startGitHubSignIn({ port: PORT });
    await browserLeg(session, stub);
    advance(CONFIRM_MS);
    timers.fire(CONFIRM_MS);
    await session.settle();
    assert.deepEqual(session.status().error, {
      code: 'not_confirmed',
      message: 'The sign-in was not confirmed in time. Try again.',
    });
    assert.deepEqual(stub.logouts, ['stub-access-1']);
    assert.equal((await rejection(session.confirmGitHubSignIn(true))).code, 'nothing_to_confirm');
  });

  it('Scenario: Given octocat is signed in and starts again, when another GitHub account delivers a code minted for octocat’s challenge, then it only waits for confirmation: the stored sign-in, the file and the library are untouched, and Not me ends it', async t => {
    const context = await setup(t);
    const { session, stub, file } = context;
    await signedIn(context);
    const before = fs.readFileSync(file, 'utf8');
    const syncs = callsNamed(stub, 'sync_me').length;
    const status = await session.startGitHubSignIn({ port: PORT });
    // Someone who learned the attempt signs in at GitHub as themselves with octocat's challenge
    // and delivers the code to octocat's callback.
    const url = session.takeStart(startIdOf(status));
    const authorized = await stub.authorize(url, { user: ALICE_GITHUB });
    const location = new URL(authorized.location);
    const handed = session.takeAttempt(location.pathname.split('/').pop());
    const done = await session.completeGitHubSignIn(handed, callbackQuery(location.search));
    assert.equal(done.login, 'alice-acme');
    const waiting = session.status();
    assert.equal(waiting.state, 'confirming');
    assert.equal(waiting.confirm.login, 'alice-acme');
    assert.deepEqual(waiting.person, { githubId: '583231', login: 'octocat', name: 'The Octocat' });
    assert.equal(fs.readFileSync(file, 'utf8'), before);
    assert.equal(callsNamed(stub, 'sync_me').length, syncs);
    const pendingToken = [...stub.tokens].find(([, user]) => user === ALICE_GITHUB)[0];
    const after = await session.confirmGitHubSignIn(false);
    await session.settle();
    assert.equal(after.state, 'signed_in');
    assert.equal(after.person.login, 'octocat');
    assert.deepEqual(stub.logouts, [pendingToken]);
    assert.equal(fs.readFileSync(file, 'utf8'), before);
  });

  it('Scenario: Given a code minted for another challenge (blind injection), when it is exchanged, then the project refuses the verifier and nothing is stored', async t => {
    const { session, stub, file } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(startIdOf(status));
    const nonce = new URL(new URL(url).searchParams.get('redirect_to')).pathname.split('/').pop();
    const forged = stub.mint({
      challenge: challengeOf('another verifier entirely'),
      user: ALICE_GITHUB,
    });
    const done = await session.completeGitHubSignIn(session.takeAttempt(nonce), { code: forged });
    assert.deepEqual(done, {
      ok: false,
      code: 'bad_code_verifier',
      message: 'The sign-in did not finish (bad_code_verifier). Try again.',
    });
    const after = session.status();
    assert.equal(after.state, 'signed_out');
    assert.equal(after.error.code, 'bad_code_verifier');
    assert.equal(fs.existsSync(file), false);
  });

  it('Scenario: Given GitHub or Supabase answers the callback with an error, when it arrives, then each has its own text, the description is never shown, and nothing is exchanged', async t => {
    for (const [error, code, message] of [
      ['cancel', 'cancelled', TEXTS.cancelled],
      ['unverified', 'provider_email_needs_verification', TEXTS.confirmation_sent],
      [
        'unverified_no_email',
        'provider_email_needs_verification',
        TEXTS.provider_email_needs_verification,
      ],
      ['signup_disabled', 'signup_disabled', TEXTS.signup_disabled],
      [
        'server_error',
        'unexpected_failure',
        'The sign-in did not finish (unexpected_failure). Try again.',
      ],
    ]) {
      const { session, stub } = await setup(t);
      await session.startGitHubSignIn({ port: PORT });
      const { done } = await browserLeg(session, stub, { error });
      assert.deepEqual(done, { ok: false, code, message }, error);
      const status = session.status();
      assert.deepEqual(status.error, { code, message });
      assert.equal(JSON.stringify(status).includes('script'), false);
      assert.equal(callsNamed(stub, 'token:pkce').length, 0);
    }
  });

  it('Scenario: Given an account that is not one GitHub identity, when its code is exchanged, then the new session is ended at the project and the text says it cannot be used', async t => {
    const { session, stub, file } = await setup(t);
    const twice = {
      ...OCTOCAT,
      identities: [githubIdentity(OCTOCAT), githubIdentity(ALICE_GITHUB)],
    };
    await session.startGitHubSignIn({ port: PORT });
    const { done } = await browserLeg(session, stub, { user: twice });
    await session.settle();
    assert.equal(done.code, 'identity');
    assert.equal(session.status().error.message, TEXTS.identity);
    assert.deepEqual(stub.logouts, ['stub-access-1']);
    assert.equal(fs.existsSync(file), false);
  });

  it('Scenario: Given user_metadata that names another GitHub account, when the code is exchanged, then the identity’s own account is asked about', async t => {
    const { session, stub } = await setup(t);
    const spoofed = {
      ...OCTOCAT,
      userMetadata: { provider_id: '1', sub: '1', user_name: 'admin', preferred_username: 'admin' },
    };
    await session.startGitHubSignIn({ port: PORT });
    await browserLeg(session, stub, { user: spoofed });
    assert.deepEqual(session.status().confirm.githubId, '583231');
    assert.equal(session.status().confirm.login, 'octocat');
  });

  it('Scenario: Given a callback whose query was not one, when it is completed, then the attempt is gone and the text says it did not finish', async t => {
    const { session } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(startIdOf(status));
    const nonce = new URL(new URL(url).searchParams.get('redirect_to')).pathname.split('/').pop();
    const done = await session.completeGitHubSignIn(session.takeAttempt(nonce), null);
    assert.equal(done.code, 'bad_callback');
    assert.equal(session.status().state, 'signed_out');
    assert.equal(session.status().error.code, 'bad_callback');
  });

  it('Scenario: Given an exchange in flight, when a new sign-in starts, then the late result is ended at the project and never offered', async t => {
    const { session, stub } = await setup(t);
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(startIdOf(status));
    const location = new URL((await stub.authorize(url)).location);
    const held = stub.hold('token:pkce');
    const finishing = session.completeGitHubSignIn(
      session.takeAttempt(location.pathname.split('/').pop()),
      callbackQuery(location.search),
    );
    await session.startGitHubSignIn({ port: PORT });
    held.release();
    assert.equal((await finishing).code, 'replaced');
    await session.settle();
    assert.equal(session.status().state, 'signing_in', 'the new attempt stands');
    assert.deepEqual(stub.logouts, ['stub-access-1']);
  });
});

describe('Feature: Continue stores the sign-in and asks the project which library it runs', () => {
  it('Scenario: Given a 0004 project, when the person continues, then they are signed in with no library membership to check and nothing said about it (the page says what the organizations mean), and the library stays on this computer', async t => {
    const context = await setup(t);
    const status = await signedIn(context);
    const { stub, file } = context;
    assert.equal(status.state, 'signed_in');
    assert.equal(status.schema, '0004');
    assert.equal(status.membership, 'none');
    assert.equal(status.notice, undefined);
    assert.equal(NOTICES.organizationsLater, undefined);
    assert.deepEqual(status.person, { githubId: '583231', login: 'octocat', name: 'The Octocat' });
    assert.equal(status.organizations, 0);
    assert.equal(status.user, null);
    assert.equal(status.consent, undefined);
    assert.equal(status.active, false);
    assert.equal(status.welcome, false);
    assert.equal(context.session.member(), null);
    const syncs = callsNamed(stub, 'sync_me');
    assert.equal(syncs.length, 1);
    assert.equal(bearer(syncs[0]), 'stub-access-1');
    assert.deepEqual(syncs[0].body, {});
    const stored = saved(file);
    assert.equal(stored.version, 2);
    assert.equal(stored.welcomedProject, HOST);
    assert.equal(stored.session, null);
    assert.deepEqual(Object.keys(stored.githubSession), [
      'protection',
      'userId',
      'githubId',
      'login',
      'name',
      'schema',
      'encryptedRefreshToken',
      'encryptedAccessToken',
      'expiresAt',
      'member',
    ]);
    assert.equal(stored.githubSession.schema, '0004');
    assert.equal(stored.githubSession.githubId, '583231');
    assert.equal(stored.githubSession.userId, OCTOCAT.userId);
    assert.equal(JSON.stringify(stored).includes(OCTOCAT.email), false, 'no email is stored');
  });

  it('Scenario: Given a 0001 project and a linked member, when the person continues, then the members row decides, the consent question is asked, and consent makes the library active', async t => {
    const context = await setup(t, { stub: { syncMe: 'missing' } });
    const status = await signedIn(context, ALICE_GITHUB);
    assert.equal(status.state, 'signed_in');
    assert.equal(status.schema, '0001');
    assert.equal(status.membership, undefined);
    assert.deepEqual(status.user, {
      id: ALICE_GITHUB.userId,
      name: 'Alice',
      email: 'alice@example.com',
    });
    assert.deepEqual(status.consent, { needed: true });
    assert.equal(status.active, false);
    assert.equal(status.notice, undefined);
    const members = callsNamed(context.stub, 'members');
    assert.equal(members.length, 1);
    assert.equal(members[0].query.user_id, `eq.${ALICE_GITHUB.userId}`);
    const consented = context.session.consent(false);
    assert.equal(consented.active, true);
    assert.deepEqual(context.session.member(), status.user);
  });

  it('Scenario: Given a 0001 project and an account that is not a member, when the person continues, then they are signed in as not_member', async t => {
    const context = await setup(t, { stub: { syncMe: 'missing' } });
    const status = await signedIn(context);
    assert.equal(status.state, 'not_member');
    assert.equal(status.schema, '0001');
    assert.equal(status.user, null);
    assert.equal(status.active, false);
    assert.deepEqual(status.person.login, 'octocat');
  });

  for (const [mode, code, message] of [
    ['two_identities', 'not_signed_in', TEXTS.not_signed_in],
    ['limit', 'limit', TEXTS.limit],
  ])
    it(`Scenario: Given sync_me refuses the account (${mode}), when the person continues, then it is signed out locally with the text for it`, async t => {
      const context = await setup(t, { stub: { syncMe: mode } });
      const status = await signedIn(context);
      await context.session.settle();
      assert.equal(status.state, 'signed_out');
      assert.deepEqual(status.error, { code, message });
      assert.equal(saved(context.file).githubSession, null);
      assert.deepEqual(context.stub.logouts, ['stub-access-1']);
      assert.equal(callsNamed(context.stub, 'logout')[0].query.scope, 'local');
    });

  it('Scenario: Given the project cannot answer sync_me, when the person continues, then they stay signed in while the account is checked, and a later check finds the schema', async t => {
    const context = await setup(t, { stub: { syncMe: 'down' } });
    const status = await signedIn(context);
    assert.equal(status.state, 'signed_in');
    assert.equal(status.schema, null);
    assert.equal(status.notice, 'Checking your account…');
    assert.equal(status.membership, undefined);
    assert.equal(saved(context.file).githubSession.schema, null);
    assert.equal(context.session.knowsPerson(), false, 'it may have organizations');
    context.stub.syncMe = '0004';
    assert.equal(await context.session.checkMembership(), null);
    assert.equal(context.session.status().schema, '0004');
    assert.equal(context.session.knowsPerson(), false, 'nothing says which one is open');
    context.session.updateOrganizationRecord(context.session.pin(), () => emptyRecord());
    assert.equal(context.session.knowsPerson(), true);
    assert.equal(context.session.status().membership, 'none');
    context.stub.syncMe = 'missing';
    const restarted = context.make();
    assert.equal(restarted.status().schema, '0004', 'the schema is kept in the file');
  });

  it('Scenario: Given sync_me answers for another GitHub account, when the person continues, then the sign-in is refused and signed out', async t => {
    const context = await setup(t);
    context.stub.syncPerson = () => ({ githubId: 1000001, login: 'alice-acme', name: 'Alice' });
    const status = await signedIn(context);
    assert.equal(status.state, 'signed_out');
    assert.equal(status.error.code, 'identity');
    assert.equal(saved(context.file).githubSession, null);
  });

  it('Scenario: Given sync_me names the login differently, when the person continues, then the project’s login is shown', async t => {
    const context = await setup(t);
    context.stub.syncPerson = account => ({
      githubId: Number(account.githubId),
      login: 'OctoCat-Renamed',
      name: account.name,
    });
    const status = await signedIn(context);
    assert.equal(status.person.login, 'octocat-renamed');
    assert.equal(saved(context.file).githubSession.login, 'octocat-renamed');
  });

  it('Scenario: Given someone is signed in, when another account is confirmed, then it replaces the stored sign-in', async t => {
    const context = await setup(t, { stub: { syncMe: 'missing' } });
    await signedIn(context);
    const status = await signedIn(context, ALICE_GITHUB);
    assert.equal(status.person.login, 'alice-acme');
    assert.equal(saved(context.file).githubSession.userId, ALICE_GITHUB.userId);
  });
});

describe('Feature: the person’s latest choice wins over a sign-in still finishing', () => {
  it('Scenario: Given octocat is signed in and Continue is storing alice’s sign-in (the secretBox still encrypting), when the person signs out, then the sign-out answers signed_out at once, alice’s sign-in is never stored, and both are ended at the project', async t => {
    const box = gatedBox();
    const context = await setup(t, { stub: { syncMe: 'missing' }, session: { secretBox: box } });
    const { session, stub, file } = context;
    await signedIn(context, OCTOCAT);
    await session.startGitHubSignIn({ port: PORT });
    const { done } = await browserLeg(session, stub, { user: ALICE_GITHUB });
    assert.equal(done.ok, true);
    const held = box.hold();
    const confirming = session.confirmGitHubSignIn(true);
    await held.entered;
    const out = await session.signOut();
    assert.equal(out.state, 'signed_out');
    assert.equal(out.person, null);
    assert.equal(out.confirm, undefined);
    assert.equal(out.signIn, undefined);
    held.release();
    const after = await confirming;
    assert.equal(after.state, 'signed_out', 'the sign-out is not undone');
    assert.equal(after.person, null);
    assert.equal(after.error, undefined);
    await session.settle();
    assert.equal(session.status().state, 'signed_out');
    assert.equal(saved(file).githubSession, null);
    // octocat's by the sign-out, alice's because it was never stored.
    assert.deepEqual([...stub.logouts].sort(), ['stub-access-1', 'stub-access-2']);
    assert.equal(
      callsNamed(stub, 'sync_me').filter(call => bearer(call) === 'stub-access-2').length,
      0,
      'nothing is asked of the library for the dropped sign-in',
    );
    // A restart has no sign-in either.
    assert.equal(context.make({ secretBox: box }).status().state, 'signed_out');
  });

  it('Scenario: Given octocat is signed in and Continue is storing alice’s sign-in, when the person signs out and Continue is refused while the sign-out is still ending octocat at the project, then Continue answers signed_out and no event shows octocat signed in again', async t => {
    const box = gatedBox();
    const context = await setup(t, { stub: { syncMe: 'missing' }, session: { secretBox: box } });
    const { session, stub, file } = context;
    await signedIn(context, OCTOCAT);
    await session.startGitHubSignIn({ port: PORT });
    assert.equal((await browserLeg(session, stub, { user: ALICE_GITHUB })).done.ok, true);
    const events = [];
    session.onChange(status => events.push(status.state));
    const storing = box.hold();
    const confirming = session.confirmGitHubSignIn(true);
    await storing.entered;
    const ending = stub.hold('logout');
    const signingOut = session.signOut();
    await until(() => callsNamed(stub, 'logout').length === 1, 'octocat’s logout');
    // The store refuses alice's sign-in while octocat's is still stored, being ended at the project.
    storing.release();
    await new Promise(resolve => setImmediate(resolve));
    ending.release();
    const [out, after] = await Promise.all([signingOut, confirming]);
    assert.equal(out.state, 'signed_out');
    assert.equal(after.state, 'signed_out', 'Continue answers the person’s later choice');
    assert.equal(after.person, null);
    assert.equal(after.error, undefined);
    assert.deepEqual(events, ['signing_in', 'signed_out'], 'octocat is not shown signed in again');
    await session.settle();
    assert.equal(saved(file).githubSession, null);
    assert.deepEqual([...stub.logouts].sort(), ['stub-access-1', 'stub-access-2']);
  });

  it('Scenario: Given Continue stored alice’s sign-in and the project is still asked which library it runs, when the person signs out and the project answers while the sign-out is still ending alice’s sign-in, then Continue answers signed_out', async t => {
    const context = await setup(t);
    const { session, stub, file } = context;
    await session.startGitHubSignIn({ port: PORT });
    assert.equal((await browserLeg(session, stub, { user: ALICE_GITHUB })).done.ok, true);
    const asking = stub.hold('sync_me');
    const confirming = session.confirmGitHubSignIn(true);
    await until(() => callsNamed(stub, 'sync_me').length === 1, 'the sync_me call');
    const ending = stub.hold('logout');
    const signingOut = session.signOut();
    await until(() => callsNamed(stub, 'logout').length === 1, 'alice’s logout');
    asking.release();
    // The project's answer is taken while alice's sign-in is still stored, being ended.
    await until(() => session.status().schema === '0004', 'the project’s answer');
    await new Promise(resolve => setImmediate(resolve));
    ending.release();
    const [out, after] = await Promise.all([signingOut, confirming]);
    assert.equal(out.state, 'signed_out');
    assert.equal(after.state, 'signed_out', 'Continue answers the person’s later choice');
    assert.equal(after.person, null);
    await session.settle();
    assert.equal(session.status().state, 'signed_out');
    assert.equal(saved(file).githubSession, null);
    assert.deepEqual(stub.logouts, ['stub-access-1']);
  });

  it('Scenario: Given octocat signs out while the project is slow to end his sign-in, when alice starts, signs in in the browser and continues meanwhile (another tab), then once the project answers octocat’s sign-out, alice stays signed in, stored, and her sign-in is not ended at the project', async t => {
    const context = await setup(t);
    const { session, stub, file } = context;
    await signedIn(context, OCTOCAT);
    const ending = stub.hold('logout');
    const signingOut = session.signOut();
    await until(() => callsNamed(stub, 'logout').length === 1, 'octocat’s logout');
    const alice = await signedIn(context, ALICE_GITHUB);
    assert.equal(alice.state, 'signed_in');
    assert.equal(alice.person.githubId, ALICE_GITHUB.githubId);
    ending.release();
    const out = await signingOut;
    assert.equal(out.state, 'signed_in', 'the sign-out answers what is stored now');
    assert.equal(out.person.githubId, ALICE_GITHUB.githubId);
    await session.settle();
    assert.equal(session.status().person.githubId, ALICE_GITHUB.githubId);
    assert.equal(saved(file).githubSession.githubId, ALICE_GITHUB.githubId);
    assert.deepEqual(stub.logouts, ['stub-access-1'], 'only octocat’s sign-in was ended');
    assert.equal(context.make().status().person.githubId, ALICE_GITHUB.githubId, 'after a restart');
  });

  it('Scenario: Given Continue is storing a sign-in (the secretBox still encrypting), when a new sign-in starts, then the new attempt stands and the confirmed sign-in is never stored but ended at the project', async t => {
    const box = gatedBox();
    const context = await setup(t, { session: { secretBox: box } });
    const { session, stub, file } = context;
    await session.startGitHubSignIn({ port: PORT });
    assert.equal((await browserLeg(session, stub)).done.ok, true);
    const held = box.hold();
    const confirming = session.confirmGitHubSignIn(true);
    await held.entered;
    const restarted = await session.startGitHubSignIn({ port: PORT });
    assert.equal(restarted.state, 'signing_in');
    assert.ok(restarted.signIn.link);
    held.release();
    const after = await confirming;
    assert.equal(after.state, 'signing_in');
    assert.equal(after.signIn.link, restarted.signIn.link, 'the new attempt is untouched');
    assert.equal(after.person, null);
    await session.settle();
    assert.equal(fs.existsSync(file) ? saved(file).githubSession : null, null);
    assert.deepEqual(stub.logouts, ['stub-access-1']);
    assert.ok(session.takeStart(startIdOf(after)), 'the new start link still works');
  });

  it('Scenario: Given the first start of a launch is still reading the project’s settings, when the person cancels, then that start arms nothing and opens no browser, and the next start works', async t => {
    const opened = [];
    const { session, stub } = await setup(t, {
      session: { openExternal: async link => opened.push(link) },
    });
    const held = stub.hold('settings');
    const starting = session.startGitHubSignIn({ port: PORT });
    await until(() => callsNamed(stub, 'settings').length === 1, 'the settings read');
    const cancelled = session.cancelGitHubSignIn();
    assert.equal(cancelled.state, 'signed_out');
    held.release();
    const status = await starting;
    assert.equal(status.state, 'signed_out', 'the cancel stands');
    assert.equal(status.signIn, undefined);
    assert.deepEqual(opened, [], 'no browser was opened after the cancel');
    const next = await session.startGitHubSignIn({ port: PORT });
    assert.equal(next.state, 'signing_in');
    assert.deepEqual(opened, [next.signIn.link]);
    assert.equal(callsNamed(stub, 'settings').length, 1, 'the settings were read once');
  });

  it('Scenario: Given a project without GitHub whose settings are still being read, when the person cancels, then the start answers the status without an error', async t => {
    const { session, stub } = await setup(t, { stub: { github: false } });
    const held = stub.hold('settings');
    const starting = session.startGitHubSignIn({ port: PORT });
    await until(() => callsNamed(stub, 'settings').length === 1, 'the settings read');
    session.cancelGitHubSignIn();
    held.release();
    const status = await starting;
    assert.equal(status.state, 'signed_out');
    assert.equal(status.error, undefined);
  });

  it('Scenario: Given the person chose Continue and the project is still asked which library it runs, when the status is read (a reload or a second tab), then it shows the sign-in finishing, not the question, and another answer, Continue or Not me, changes nothing and is answered with that status', async t => {
    const context = await setup(t);
    const { session, stub } = context;
    await session.startGitHubSignIn({ port: PORT });
    assert.equal((await browserLeg(session, stub)).done.ok, true);
    const states = [];
    session.onChange(status => states.push(status.state));
    const held = stub.hold('sync_me');
    const confirming = session.confirmGitHubSignIn(true);
    await until(() => callsNamed(stub, 'sync_me').length === 1, 'the sync_me call');
    assert.deepEqual(
      states,
      ['signing_in'],
      'the answer was shown as taken before the project answered',
    );
    const during = session.status();
    assert.equal(during.state, 'signing_in');
    assert.equal(during.confirm, undefined, 'the question is not asked again');
    assert.equal(during.signIn.finishing, true);
    assert.equal(during.signIn.link, null);
    assert.equal(during.signIn.opened, false);
    assert.equal(typeof during.signIn.expiresAt, 'number');
    assert.equal(session.cancelGitHubSignIn().state, 'signing_in', 'cancel waits for Continue');
    const again = await session.confirmGitHubSignIn(true);
    assert.equal(again.state, 'signing_in');
    const notMe = await session.confirmGitHubSignIn(false);
    assert.equal(notMe.state, 'signing_in');
    assert.equal(notMe.error, undefined);
    held.release();
    const after = await confirming;
    assert.equal(after.state, 'signed_in');
    assert.equal(after.schema, '0004');
    assert.equal(after.signIn, undefined);
    await session.settle();
    assert.deepEqual(stub.logouts, [], 'the later Not me ended nothing');
    assert.equal(callsNamed(stub, 'sync_me').length, 1);
    assert.equal(states.at(-1), 'signed_in');
  });
});

describe('Feature: a 0004 project has no library membership to wait for', () => {
  it('Scenario: Given a member signed in to a 0004 project, when the publisher runs three intervals, then sync_me is called once (at its start) and never again within its membership period, and the checking notice never shows', async t => {
    const context = await setup(t);
    await signedIn(context);
    const syncs = () => callsNamed(context.stub, 'sync_me').length;
    assert.equal(syncs(), 1, 'the sync of the confirmation');
    const notices = [];
    context.session.onChange(status => notices.push(status.notice));
    const repository = { upsert: async () => {}, versions: async () => [] };
    const localLibrary = { manifest: () => ({ reports: [] }) };
    // Every interval reads the status: counting the reads proves each interval ran.
    let reads = 0;
    const counted = {
      ...context.session,
      status: () => {
        reads++;
        return context.session.status();
      },
    };
    // The interval is node:test's fake; the publisher's clock stands still, so a membership period
    // (10 minutes) never passes.
    t.mock.timers.enable({ apis: ['setInterval'] });
    const intervalMs = 60_000;
    const publisher = createSharedPublisher({
      session: counted,
      repository,
      localLibrary,
      now: context.clock,
      log: message => context.logs.push(message),
      timings: { intervalMs, debounceMs: 600_000, sweepMs: 3_600_000 },
    });
    t.after(() => publisher.close());
    await publisher.start();
    assert.equal(syncs(), 2, 'start checks once');
    for (let pass = 0; pass < 3; pass++) {
      const before = reads;
      t.mock.timers.tick(intervalMs);
      // A sync_me the interval started would reach the stub within this wait.
      await new Promise(resolve => setTimeout(resolve, 30));
      assert.ok(reads > before, `interval ${pass + 1} ran`);
    }
    assert.equal(syncs(), 2, 'no interval asked again');
    await publisher.close();
    assert.equal(context.session.status().membership, 'none');
    assert.equal(notices.includes(NOTICES.checking), false);
    assert.equal(context.session.status().notice, undefined);
  });
});

describe('Feature: the v2 file keeps tokens sealed and nothing of the attempt', () => {
  it('Scenario: Given no secretBox, when signed in, then the tokens are sealed under the store’s key, and a restart is signed in without asking the project', async t => {
    const context = await setup(t);
    await signedIn(context);
    const text = fs.readFileSync(context.file, 'utf8');
    for (const token of ['stub-access-1', 'stub-refresh-1'])
      assert.equal(text.includes(token), false);
    assert.deepEqual(sealedGitHubTokens(context.file), {
      refreshToken: 'stub-refresh-1',
      accessToken: 'stub-access-1',
    });
    if (process.platform !== 'win32') assert.equal(fs.statSync(context.file).mode & 0o777, 0o600);
    const calls = context.stub.calls.length;
    const again = context.make();
    assert.equal(again.status().state, 'signed_in');
    assert.equal(again.status().schema, '0004');
    assert.equal(await again.accessToken(), 'stub-access-1');
    assert.equal(context.stub.calls.length, calls);
  });

  it('Scenario: Given a secretBox, when signed in, then the file holds only its ciphertext and a restart decrypts it', async t => {
    const context = await setup(t, { session: { secretBox: fakeBox() } });
    await signedIn(context);
    const stored = saved(context.file).githubSession;
    assert.equal(stored.protection, 'safeStorage');
    assert.equal(fs.readFileSync(context.file, 'utf8').includes('stub-refresh-1'), false);
    assert.equal(await context.make().accessToken(), 'stub-access-1');
    // Without the box (npm start reading the desktop's store) it cannot be read, and stays.
    const plain = context.make({ secretBox: null });
    assert.equal(plain.status().state, 'signed_out');
    assert.equal(plain.status().notice, NOTICES.unreadable);
    assert.equal(plain.knowsPerson(), false, 'an organization may be open there');
    assert.deepEqual(saved(context.file).githubSession, stored);
  });

  it('Scenario: Given a sign-in file that is damaged, when it is read, then who is signed in is not known until the file is written again; without a file nobody is', async t => {
    const context = await setup(t);
    assert.equal(context.session.knowsPerson(), true);
    fs.writeFileSync(context.file, '{ "version": 2,');
    const session = context.make();
    assert.equal(session.status().state, 'signed_out');
    assert.equal(session.knowsPerson(), false);
    session.dismissBanner();
    assert.equal(session.knowsPerson(), true);
  });

  it('Scenario: Given a whole sign-in, when every file in the store and every log line is read, then none holds the verifier, the nonce, the start id, the code or GitHub’s own tokens', async t => {
    const context = await setup(t);
    const status = await context.session.startGitHubSignIn({ port: PORT });
    const startId = startIdOf(status);
    const { url, location } = await browserLeg(context.session, context.stub);
    await context.session.confirmGitHubSignIn(true);
    await context.session.settle();
    const exchange = callsNamed(context.stub, 'token:pkce')[0].body;
    const secrets = [
      exchange.code_verifier,
      exchange.auth_code,
      location.pathname.split('/').pop(),
      startId,
      new URL(url).searchParams.get('code_challenge'),
      PROVIDER_TOKEN,
      PROVIDER_REFRESH_TOKEN,
    ];
    const files = everyFile(context.storageDir);
    const logs = context.logs.join('\n');
    const answer = JSON.stringify(context.session.status());
    for (const secret of secrets) {
      assert.equal(files.includes(secret), false, `${secret} is in a file`);
      assert.equal(logs.includes(secret), false, `${secret} is in a log line`);
      assert.equal(answer.includes(secret), false, `${secret} is in the status`);
    }
  });
});

describe('Feature: each mode keeps the other’s sign-in as the rules say', () => {
  it('Scenario: Given a saved email sign-in, when GitHub mode first loads, then that session is ended at the project with its saved token, never refreshed, and cleared, while origin, consent and the banner stay', async t => {
    const context = await setup(t);
    const { stub, file } = context;
    stub.tokens.set('email-access-1', ALICE_GITHUB);
    const origin = crypto.randomUUID();
    const consent = { [`${HOST}|${ALICE_GITHUB.userId}`]: 0 };
    fs.writeFileSync(
      file,
      `${JSON.stringify({
        version: 1,
        origin,
        project: HOST,
        bannerDismissed: true,
        consent,
        session: {
          protection: 'file',
          email: 'alice@example.com',
          userId: ALICE_GITHUB.userId,
          refreshToken: 'email-refresh-1',
          accessToken: 'email-access-1',
          expiresAt: 0,
          member: { name: 'Alice', email: 'alice@example.com' },
        },
      })}\n`,
    );
    const session = context.make();
    assert.equal(session.status().state, 'signed_out', 'an email sign-in is no GitHub sign-in');
    await session.load();
    await session.settle();
    assert.deepEqual(stub.logouts, ['email-access-1']);
    assert.equal(callsNamed(stub, 'token:refresh_token').length, 0);
    const stored = saved(file);
    assert.equal(stored.session, null);
    assert.equal(stored.githubSession, null);
    assert.equal(stored.origin, origin);
    assert.deepEqual(stored.consent, consent);
    assert.equal(stored.bannerDismissed, true);
    assert.equal(stored.version, 2);
  });

  it('Scenario: Given a sealed email sign-in, when GitHub mode loads, then its sealed access token is opened for the logout and the sign-in is cleared', async t => {
    const { fakeSupabase, CODE } = require('./helpers/supabase-fake.cjs');
    const context = await setup(t);
    const project = fakeSupabase();
    const email = createSharedSession({
      config: { url: project.url, key: 'sb_publishable_example', host: HOST },
      storageDir: context.storageDir,
      client: createSupabaseClient({
        url: project.url,
        key: 'sb_publishable_example',
        fetchImpl: project.fetchImpl,
      }),
      log: () => {},
    });
    await email.requestCode('alice@example.com');
    await email.verifyCode('alice@example.com', CODE);
    email.close();
    const token = sealedTokenOfEmail(context.file);
    const session = context.make();
    await session.load();
    await session.settle();
    const logout = callsNamed(context.stub, 'logout');
    assert.equal(logout.length, 1);
    assert.equal(bearer(logout[0]), token);
    assert.equal(saved(context.file).session, null);
  });

  it('Scenario: Given a GitHub sign-in and an answered welcome, when email mode writes the file, then both are kept byte for byte with a mark that it holds a sign-in it does not use, and GitHub mode is signed in again afterwards, its consent narrowed to that moment and the mark gone', async t => {
    const context = await setup(t, { stub: { syncMe: 'missing' } });
    await signedIn(context, ALICE_GITHUB);
    context.session.consent(true);
    const before = fs.readFileSync(context.file, 'utf8');
    const email = context.make({ config: { ...context.stub.config, signIn: 'email' } });
    assert.equal(email.status().state, 'signed_out');
    email.dismissBanner();
    email.origin();
    const after = fs.readFileSync(context.file, 'utf8');
    const tail = text =>
      text.slice(text.indexOf('"welcomedProject"')).replace(/,\s*"githubSessionPaused": true/, '');
    assert.notEqual(after, before, 'the email mode wrote the file');
    assert.equal(tail(after), tail(before));
    assert.equal(saved(context.file).githubSessionPaused, true);
    assert.equal(saved(context.file).bannerDismissed, true);
    context.advance(60_000);
    const github = context.make();
    assert.equal(github.status().state, 'signed_in');
    assert.equal(github.status().person.login, ALICE_GITHUB.login);
    assert.equal(
      github.shareFrom(),
      context.clock(),
      'what was saved meanwhile waits for an answer',
    );
    assert.equal(saved(context.file).githubSessionPaused, undefined);
  });

  it('Scenario: Given a version 1 file with a member’s consent, when GitHub mode reads it, then it is version 2 with no GitHub sign-in, the welcome, and the consent kept', async t => {
    const context = await setup(t);
    const consent = { [`${HOST}|${ALICE_GITHUB.userId}`]: 1_700_000_000_000 };
    fs.writeFileSync(
      context.file,
      JSON.stringify({
        version: 1,
        origin: null,
        project: HOST,
        bannerDismissed: true,
        consent,
        session: null,
      }),
    );
    const session = context.make();
    const status = session.status();
    assert.equal(status.state, 'signed_out');
    assert.equal(status.welcome, true, 'the email banner is not the welcome dialog');
    session.markWelcomed();
    const stored = saved(context.file);
    assert.equal(stored.version, 2);
    assert.deepEqual(stored.consent, consent);
    assert.equal(stored.githubSession, null);
    assert.equal(stored.welcomedProject, HOST);
  });

  it('Scenario: Given a GitHub sign-in of another project, when the session starts, then it is discarded, in either mode', async t => {
    const context = await setup(t);
    await signedIn(context);
    const otherHost = 'bbbbbbbbbbbbbbbbbbbb.supabase.co';
    const other = context.make({
      config: {
        url: `https://${otherHost}`,
        key: context.stub.key,
        host: otherHost,
        signIn: 'email',
      },
    });
    assert.equal(other.status().project, otherHost);
    const stored = saved(context.file);
    assert.equal(stored.githubSession, null);
    assert.equal(stored.project, otherHost);
  });
});

describe('Feature: the sign-in file keeps each person’s organizations', () => {
  const KEY = `${HOST}|${OCTOCAT.githubId}`;
  /** Acme as the project lists it for octocat. */
  const ACME = Object.freeze({
    id: 'org_acme',
    slug: 'acme',
    name: 'Acme',
    role: 'viewer',
    accepted: true,
    opened: true,
    createdAt: '2026-12-01T09:00:00+00:00',
    addedAt: '2026-12-02T09:00:00+00:00',
    addedBy: { githubId: 9919, login: 'alice' },
  });

  /** A signed-in octocat with Acme open. */
  async function withRecord(t) {
    const context = await setup(t);
    await signedIn(context);
    context.session.updateOrganizationRecord(context.session.pin(), record => opened(record, ACME));
    assert.equal(saved(context.file).organizations[KEY].active, 'org_acme');
    return context;
  }

  for (const [how, act, known] of [
    ['nothing is done', () => {}, false],
    ['the banner is dismissed', session => session.dismissBanner(), false],
    ['the person signs out', session => session.signOut(), true],
    ['Continue without signing in is chosen', session => session.markWelcomed(), true],
    [
      'the person signs in and has nothing open',
      async (session, context) => {
        await signedIn({ ...context, session });
        session.updateOrganizationRecord(session.pin(), () => emptyRecord());
      },
      true,
    ],
  ])
    it(`Scenario: Given the project ended the sign-in with Acme open, when Threatlint restarts and ${how}, then whose work is done here is ${known ? '' : 'not '}known, also after the next restart`, async t => {
      const context = await withRecord(t);
      const { session, stub } = context;
      assert.equal(session.knowsPerson(), true);
      stub.refreshTokens.clear();
      await rejection(session.accessToken({ refused: await session.accessToken() }));
      assert.equal(session.status().state, 'signed_out');
      assert.equal(session.knowsPerson(), false);
      await context.make({ config: { ...stub.config, signIn: 'email' } }).signOut();
      const again = context.make();
      assert.equal(again.status().organizationEnded, true, 'email mode leaves it as it was');
      assert.equal(again.knowsPerson(), false);
      await act(again, context);
      assert.equal(again.knowsPerson(), known);
      assert.equal(context.make().knowsPerson(), known);
    });

  it('Scenario: Given nothing was open, when the project ends the sign-in, then own work goes on', async t => {
    const context = await withRecord(t);
    const { session, stub } = context;
    session.updateOrganizationRecord(session.pin(), () => emptyRecord());
    stub.refreshTokens.clear();
    await rejection(session.accessToken({ refused: await session.accessToken() }));
    assert.equal(session.status().state, 'signed_out');
    assert.equal(session.knowsPerson(), true);
  });

  it('Scenario: Given an open organization, when the person signs out, then the record stays and nobody reads it; when they sign in again, then it is theirs', async t => {
    const context = await withRecord(t);
    const { organizations } = saved(context.file);
    const who = context.session.pin();
    await context.session.signOut();
    assert.deepEqual(saved(context.file).organizations, organizations);
    assert.equal(context.session.organizationRecord(who), null);
    await signedIn(context, ALICE_GITHUB);
    assert.equal(context.session.organizationRecord(context.session.pin()), null, 'not Alice’s');
    await signedIn(context);
    assert.equal(context.session.organizationRecord(context.session.pin()).active, 'org_acme');
  });

  it('Scenario: Given an open organization, when the person signs out, the Workbench starts again and something writes the file, then the record is still there, and theirs at the next sign-in', async t => {
    const context = await withRecord(t);
    const { organizations } = saved(context.file);
    await context.session.signOut();
    context.session = context.make();
    context.session.dismissBanner();
    assert.equal(saved(context.file).bannerDismissed, true);
    assert.equal(saved(context.file).githubSession, null);
    assert.deepEqual(saved(context.file).organizations, organizations);
    await signedIn(context);
    assert.equal(context.session.organizationRecord(context.session.pin()).active, 'org_acme');
  });

  it('Scenario: Given a record, when the store is used for another project, then it is kept under its own project', async t => {
    const context = await withRecord(t);
    const { organizations } = saved(context.file);
    const host = 'bbbbbbbbbbbbbbbbbbbb.supabase.co';
    const other = context.make({ config: { ...context.stub.config, host } });
    other.markWelcomed();
    assert.equal(other.pin(), null);
    assert.equal(saved(context.file).project, host);
    assert.deepEqual(saved(context.file).organizations, organizations);
  });

  it('Scenario: Given a record, or a field this version cannot read, when email mode writes the file, forgetStoredSession clears it or the sign-in is paused, then the field is as it was found', async t => {
    const context = await withRecord(t);
    const { organizations } = saved(context.file);
    const email = context.make({ config: { ...context.stub.config, signIn: 'email' } });
    email.dismissBanner();
    assert.equal(email.pin(), null, 'the email code has no organizations');
    assert.equal(email.schema(), null);
    assert.equal(saved(context.file).githubSessionPaused, true);
    assert.deepEqual(saved(context.file).organizations, organizations);
    fs.writeFileSync(context.file, JSON.stringify({ ...saved(context.file), session: {} }));
    forgetStoredSession(context.storageDir);
    assert.equal(saved(context.file).session, null, 'the email sign-in was cleared');
    assert.deepEqual(saved(context.file).organizations, organizations);
    const { githubSessionPaused: _mark, ...running } = saved(context.file);
    fs.writeFileSync(context.file, JSON.stringify(running));
    pauseStoredGitHubSession(context.storageDir);
    assert.equal(saved(context.file).githubSessionPaused, true);
    assert.deepEqual(saved(context.file).organizations, organizations);
    const later = { ...saved(context.file), organizations: ['of a later version'] };
    fs.writeFileSync(context.file, JSON.stringify(later));
    context.make({ config: { ...context.stub.config, signIn: 'email' } }).origin();
    assert.deepEqual(saved(context.file).organizations, ['of a later version']);
    assert.equal(context.make().pin()?.githubId, OCTOCAT.githubId, 'GitHub mode ignores it');
  });

  it('Scenario: Given an older build that wrote the file without the field, when GitHub mode reads it, then the person is signed in and only asked again', async t => {
    const context = await withRecord(t);
    const { organizations: _dropped, ...older } = saved(context.file);
    fs.writeFileSync(context.file, JSON.stringify(older));
    const session = context.make();
    assert.equal(session.status().state, 'signed_in');
    assert.equal(session.schema(), '0004');
    assert.equal(session.organizationRecord(session.pin()), null);
  });

  it('Scenario: Given a record that cannot be saved, when it is changed, then the change is refused and memory keeps the record before it', async t => {
    const context = await withRecord(t);
    const { session } = context;
    const who = session.pin();
    const events = [];
    session.onChange(() => events.push('change'));
    t.mock.method(fs, 'renameSync', () => {
      throw Object.assign(new Error('disk full'), { code: 'ENOSPC' });
    });
    assert.throws(
      () => session.updateOrganizationRecord(who, record => ({ ...record, active: null })),
      { status: 500, code: 'not_saved' },
    );
    t.mock.restoreAll();
    assert.equal(session.organizationRecord(who).active, 'org_acme');
    assert.deepEqual(events, []);
    assert.throws(() => {
      session.organizationRecord(who).entries.push({});
    }, TypeError);
  });
});

describe('Feature: a 0001 project that its owner moves to organizations while a member is signed in', () => {
  /** Alice, a member of the 0001 project, whose project is then migrated. */
  async function migrated(t) {
    const context = await setup(t, { stub: { syncMe: 'missing' } });
    await signedIn(context, ALICE_GITHUB);
    assert.equal(context.session.schema(), '0001');
    context.stub.syncMe = '0004';
    return Object.assign(context, { syncs: () => callsNamed(context.stub, 'sync_me').length });
  }
  const GONE = [
    { status: 404, body: { code: 'PGRST205', message: 'no such table' } },
    { status: 403, body: { code: '42501', message: 'permission denied' } },
  ];

  for (const gone of GONE)
    it(`Scenario: Given the members table answers ${gone.status} ${gone.body.code}, when the membership is checked, then one sync says it is a 0004 project now, without signing in again`, async t => {
      const context = await migrated(t);
      const before = context.syncs();
      context.stub.failures.members = () => gone;
      assert.equal(await context.session.checkMembership(), null);
      assert.equal(context.syncs(), before + 1);
      assert.equal(context.session.schema(), '0004');
      assert.equal(context.session.status().state, 'signed_in');
      assert.equal(saved(context.file).githubSession.schema, '0004');
    });

  it('Scenario: Given library calls the project does not know any more, when several fail between two checks, then one background sync is made; the calls themselves still fail', async t => {
    const context = await migrated(t);
    const { session } = context;
    const before = context.syncs();
    const unknown = () =>
      Promise.reject(
        new (require('../lib/shared-library/client.cjs').SupabaseError)(
          'not_found',
          'PGRST202',
          'no such function',
        ),
      );
    context.stub.failures.sync_me = () => ({ status: 503, body: { message: 'down' } });
    for (let turn = 0; turn < 3; turn++)
      assert.equal((await rejection(session.withToken(unknown))).code, 'PGRST202');
    await session.settle();
    assert.equal(context.syncs(), before + 1, 'once until the next membership check');
    assert.equal(session.schema(), '0001', 'unchanged when the sync fails');
    delete context.stub.failures.sync_me;
    await session.checkMembership();
    await rejection(session.withToken(unknown));
    await session.settle();
    assert.equal(context.syncs(), before + 2);
    assert.equal(session.schema(), '0004');
  });

  it('Scenario: Given a token refresh whose encryption is slow, when a sync meanwhile finds a 0004 project, then the refresh keeps what the sync recorded, here and in the file', async t => {
    const box = gatedBox();
    const context = await setup(t, {
      stub: { syncMe: 'missing' },
      session: { secretBox: box },
    });
    await signedIn(context, ALICE_GITHUB);
    const { session, stub } = context;
    assert.equal(session.schema(), '0001');
    stub.syncMe = '0004';
    const answer = stub.hold('sync_me');
    const before = callsNamed(stub, 'sync_me').length;
    const syncing = session.syncMe();
    await until(() => callsNamed(stub, 'sync_me').length === before + 1, 'the sync');
    context.advance(3600 * 1000);
    const encryption = box.hold();
    const refreshing = session.accessToken();
    await encryption.entered;
    answer.release();
    await syncing;
    assert.equal(session.schema(), '0004');
    encryption.release();
    assert.equal(await refreshing, 'stub-access-2');
    assert.equal(session.schema(), '0004');
    const { githubSession } = saved(context.file);
    assert.deepEqual([githubSession.schema, githubSession.member], ['0004', null]);
    assert.equal(githubSession.login, ALICE_GITHUB.login);
  });

  it('Scenario: Given the access token also has to be refreshed, when the refresh and the membership check both find the members table gone, then one sync answers for both, also when it fails', async t => {
    for (const fails of [false, true]) {
      const context = await migrated(t);
      const { session, stub } = context;
      stub.failures.members = () => GONE[0];
      if (fails) stub.failures.sync_me = () => ({ status: 503, body: { message: 'down' } });
      context.advance(2 * 60 * 60_000);
      const before = context.syncs();
      if (fails) assert.equal((await rejection(session.checkMembership())).kind, 'unavailable');
      else assert.equal(await session.checkMembership(), null);
      await session.settle();
      assert.equal(context.syncs(), before + 1);
      assert.equal(session.schema(), fails ? '0001' : '0004');
    }
  });

  it('Scenario: Given the access token also has to be refreshed, when the refresh finds the members table gone while a sync waits for it, then neither waits for the other', async t => {
    const context = await migrated(t);
    const { session } = context;
    context.stub.failures.members = () => GONE[0];
    context.advance(2 * 60 * 60_000);
    let timer;
    const late = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('deadlock')), 5000);
    });
    try {
      await Promise.race([Promise.all([session.syncMe(), session.checkMembership()]), late]);
      await Promise.race([session.settle(), late]);
    } finally {
      clearTimeout(timer);
    }
    assert.equal(callsNamed(context.stub, 'token:refresh_token').length, 1);
    assert.equal(session.schema(), '0004');
    assert.equal(session.status().state, 'signed_in');
  });
});

describe('Feature: a refresh signs out only when the session is gone', () => {
  it('Scenario: Given the project cannot be reached or answers 503 when a refresh is needed, then the GitHub sign-in is kept', async t => {
    let offline = false;
    const context = await setup(t, {
      fetchImpl: stub => async (url, init) => {
        if (offline) throw new TypeError('fetch failed');
        return stub.fetchImpl(url, init);
      },
    });
    await signedIn(context);
    context.advance(3600 * 1000);
    offline = true;
    assert.equal((await rejection(context.session.accessToken())).kind, 'unavailable');
    assert.equal(context.session.status().state, 'signed_in');
    offline = false;
    context.stub.failures['token:refresh_token'] = () => ({
      status: 503,
      body: { message: 'down' },
      headers: {},
    });
    assert.equal((await rejection(context.session.accessToken())).kind, 'unavailable');
    assert.equal(context.session.status().state, 'signed_in');
    delete context.stub.failures['token:refresh_token'];
    assert.equal(await context.session.accessToken(), 'stub-access-2');
    assert.equal(
      callsNamed(context.stub, 'members').length,
      0,
      'a 0004 refresh reads no membership',
    );
    assert.equal(saved(context.file).githubSession.githubId, '583231', 'the account is kept');
  });

  for (const code of ['refresh_token_already_used', 'validation_failed'])
    it(`Scenario: Given a refresh answered ${code}, then the GitHub sign-in is signed out with the notice`, async t => {
      const context = await setup(t);
      await signedIn(context);
      context.advance(3600 * 1000);
      context.stub.failures['token:refresh_token'] = () => ({
        status: 400,
        body: { code, message: 'gone' },
        headers: { 'x-sb-error-code': code },
      });
      await rejection(context.session.accessToken());
      const status = context.session.status();
      assert.equal(status.state, 'signed_out');
      assert.equal(status.notice, NOTICES.signedOut);
      assert.equal(saved(context.file).githubSession, null);
    });

  it('Scenario: Given a 0001 GitHub sign-in, when it is refreshed, then its membership is read again', async t => {
    const context = await setup(t, { stub: { syncMe: 'missing' } });
    await signedIn(context, ALICE_GITHUB);
    const reads = callsNamed(context.stub, 'members').length;
    context.advance(3600 * 1000);
    assert.equal(await context.session.accessToken(), 'stub-access-2');
    assert.equal(callsNamed(context.stub, 'members').length, reads + 1);
  });
});

describe('Feature: the welcome dialog is answered once per project', () => {
  it('Scenario: Given GitHub mode, when Continue without signing in is chosen, then the welcome is gone for this project, also after a restart, and back for another project', async t => {
    const context = await setup(t);
    assert.equal(context.session.status().welcome, true);
    const status = context.session.markWelcomed();
    assert.equal(status.welcome, false);
    assert.equal(context.make().status().welcome, false);
    const otherHost = 'bbbbbbbbbbbbbbbbbbbb.supabase.co';
    const other = context.make({
      config: {
        url: `https://${otherHost}`,
        key: context.stub.key,
        host: otherHost,
        signIn: 'github',
      },
    });
    assert.equal(other.status().welcome, true);
  });

  it('Scenario: Given a confirmed sign-in, when the person signs out, then they are signed out locally with the logout sent, and the welcome does not return', async t => {
    const context = await setup(t);
    await signedIn(context);
    const status = await context.session.signOut();
    assert.equal(status.state, 'signed_out');
    assert.equal(status.welcome, false);
    assert.equal(status.person, null);
    assert.equal(status.notice, undefined);
    assert.deepEqual(context.stub.logouts, ['stub-access-1']);
    assert.equal(saved(context.file).githubSession, null);
  });

  it('Scenario: Given a sign-in waiting for confirmation, when the person signs out, then it is ended too', async t => {
    const context = await setup(t);
    await context.session.startGitHubSignIn({ port: PORT });
    await browserLeg(context.session, context.stub);
    await context.session.signOut();
    await context.session.settle();
    assert.equal(context.session.status().state, 'signed_out');
    assert.deepEqual(context.stub.logouts, ['stub-access-1']);
  });
});

describe('Feature: the people file records each GitHub sign-in the person confirmed', () => {
  const peopleOf = context => path.join(context.storageDir, PEOPLE_FILE);
  const octocatEntries = [`github:${OCTOCAT.githubId}`, `user:${OCTOCAT.userId}`];

  it('Scenario: Given a sign-in waiting for confirmation, refused with Not me or left to expire, then nobody is recorded; given Continue, then the GitHub account and the user are, at mode 0600, once however often they sign in', async t => {
    const context = await setup(t);
    const { session, stub, timers, advance } = context;
    await session.startGitHubSignIn({ port: PORT });
    await browserLeg(session, stub);
    assert.equal(session.status().state, 'confirming');
    assert.equal(fs.existsSync(peopleOf(context)), false, 'a waiting sign-in is nobody yet');
    await session.confirmGitHubSignIn(false);
    await session.startGitHubSignIn({ port: PORT });
    await browserLeg(session, stub);
    advance(CONFIRM_MS);
    timers.fire(CONFIRM_MS);
    assert.equal(fs.existsSync(peopleOf(context)), false, 'nor is one never confirmed');

    const status = await signedIn(context);
    assert.equal(status.restricted, false);
    assert.deepEqual(saved(peopleOf(context)), {
      version: 1,
      people: octocatEntries,
      restricted: false,
    });
    if (process.platform !== 'win32')
      assert.equal(fs.statSync(peopleOf(context)).mode & 0o777, 0o600);
    await session.signOut();
    assert.equal((await signedIn(context)).restricted, false);
    assert.deepEqual(saved(peopleOf(context)).people, octocatEntries);
  });

  it('Scenario: Given only the people file says someone has used this store, when a sign-in starts, then GitHub is asked for its account picker', async t => {
    const context = await setup(t);
    fs.writeFileSync(
      peopleOf(context),
      JSON.stringify({ version: 1, people: octocatEntries, restricted: false }),
    );
    const session = context.make();
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = new URL(session.takeStart(startIdOf(status)));
    assert.equal(url.searchParams.get('prompt'), 'select_account');
  });

  it('Scenario: Given 19 people listed, when octocat confirms, then the file keeps 20, the store is restricted, and it stays so after a sign-out, a restart and octocat’s next sign-in', async t => {
    const context = await setup(t, { stub: { syncMe: 'missing' } });
    const others = Array.from(
      { length: MAX_PEOPLE - 1 },
      (_, n) => `github:${String(2_000_000 + n)}`,
    );
    fs.writeFileSync(
      peopleOf(context),
      JSON.stringify({ version: 1, people: others, restricted: false }),
    );
    const status = await signedIn(context);
    assert.equal(status.restricted, true);
    assert.deepEqual(saved(peopleOf(context)), {
      version: 1,
      people: [...others, `github:${OCTOCAT.githubId}`],
      restricted: true,
    });
    await context.session.signOut();
    // Everyone else is forgotten: restricted stays all the same.
    fs.writeFileSync(
      peopleOf(context),
      JSON.stringify({ version: 1, people: octocatEntries, restricted: true }),
    );
    const restarted = context.make();
    assert.equal(restarted.status().restricted, true);
    context.session = restarted;
    assert.equal((await signedIn(context)).restricted, true);
    assert.equal(saved(peopleOf(context)).restricted, true);
  });

  it('Scenario: Given a saved email sign-in, when GitHub mode ends it, then its user is recorded: the linked member’s GitHub sign-in is still theirs alone, another account’s is not', async t => {
    const emailSession = userId => ({
      protection: 'file',
      email: 'alice@example.com',
      userId,
      refreshToken: 'email-refresh-1',
      accessToken: 'email-access-1',
      expiresAt: 0,
      member: { name: 'Alice', email: 'alice@example.com' },
    });
    const write = context =>
      fs.writeFileSync(
        context.file,
        JSON.stringify({
          version: 1,
          origin: null,
          project: HOST,
          bannerDismissed: false,
          consent: {},
          session: emailSession(ALICE_GITHUB.userId),
        }),
      );
    const linked = await setup(t, { stub: { syncMe: 'missing' } });
    linked.stub.tokens.set('email-access-1', ALICE_GITHUB);
    write(linked);
    linked.session = linked.make();
    await linked.session.load();
    await linked.session.settle();
    assert.equal(saved(linked.file).session, null);
    assert.deepEqual(saved(peopleOf(linked)).people, [`user:${ALICE_GITHUB.userId}`]);
    assert.equal((await signedIn(linked, ALICE_GITHUB)).restricted, false);

    const other = await setup(t);
    other.stub.tokens.set('email-access-1', ALICE_GITHUB);
    write(other);
    other.session = other.make();
    await other.session.load();
    await other.session.settle();
    assert.equal((await signedIn(other, OCTOCAT)).restricted, true);
  });
});

describe('Feature: the stub’s browser signs in through the two routes', () => {
  /** A stand-in for the Workbench's start and callback routes, calling the session as they will. */
  async function standIn(t, session) {
    const seen = [];
    const server = http.createServer(async (req, res) => {
      const url = new URL(req.url, 'http://127.0.0.1');
      seen.push({ path: url.pathname, headers: req.headers });
      const start = /^\/auth\/github\/start\/([^/]+)$/.exec(url.pathname);
      const callback = /^\/auth\/github\/callback\/([^/]+)$/.exec(url.pathname);
      if (start) {
        const to = session.takeStart(start[1]);
        res.writeHead(to ? 302 : 404, to ? { location: to } : {});
        return res.end();
      }
      const handed = callback && session.takeAttempt(callback[1]);
      if (!handed) {
        res.writeHead(404);
        return res.end();
      }
      const outcome = callbackQuery(url.search);
      const done = await session.completeGitHubSignIn(handed, outcome);
      res.writeHead(outcome ? 200 : 400, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(done));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise(resolve => server.close(resolve)));
    return { port: server.address().port, seen };
  }

  it('Scenario: Given a stand-in Workbench, when the browser follows the start link, then it is sent on once, signs in at the stub, and arrives cross-site at the callback with the Workbench’s own Host', async t => {
    const context = await setup(t);
    const { port, seen } = await standIn(t, context.session);
    const status = await context.session.startGitHubSignIn({ port });
    const result = await context.stub.browse(status.signIn.link);
    assert.equal(result.start.status, 302);
    assert.equal(isAuthorizeUrl(context.stub.config, result.start.location), true);
    assert.equal(result.authorize.status, 302);
    assert.equal(result.callback.status, 200);
    assert.deepEqual(JSON.parse(result.callback.body), {
      ok: true,
      login: 'octocat',
      githubId: '583231',
    });
    const arrival = seen.at(-1);
    assert.equal(arrival.headers.host, `127.0.0.1:${port}`);
    assert.equal(arrival.headers['sec-fetch-site'], 'cross-site');
    assert.equal(
      context.stub.authorizations[0].redirectTo.startsWith(
        `http://127.0.0.1:${port}/auth/github/callback/`,
      ),
      true,
    );
    assert.equal(context.session.status().state, 'confirming');
    const again = await context.stub.browse(status.signIn.link);
    assert.equal(again.start.status, 404, 'the start link works once');
    assert.equal(again.authorize, undefined);
  });
});

/** The access token of the sealed email sign-in in file. */
function sealedTokenOfEmail(file) {
  const { session } = saved(file);
  return readSecret(session, 'accessToken', {
    box: createSecretBox(path.dirname(file), { hasSealedData: () => true }),
    store: 'shared-library',
    recordKey: session.userId,
    context: [['project', HOST]],
  });
}
