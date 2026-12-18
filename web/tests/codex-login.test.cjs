'use strict';

// The Settings sign-in for the Codex CLI (lib/codex-login.cjs): `codex login --device-auth` run as a
// child, its prompt read into an allowlisted address and a format-checked code, and its outcome
// confirmed with `codex login status`. Every child here is a fake from spawnImpl and every login
// check a fake status: no test starts codex.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const { describe, it } = require('node:test');
const {
  createCodexLogin,
  verificationUrl,
  userCode,
  parsePrompt,
} = require('../lib/codex-login.cjs');
const codex = require('../lib/codex.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const DEVICE_URL = 'https://auth.openai.com/codex/device';
const AWAIT =
  'Open the sign-in page, sign in with your ChatGPT account and enter the code below. Continue only if you started this sign-in here. The code expires in 15 minutes.';
const CANCELLED =
  'Codex sign-in cancelled. Starting a sign-in signs out any earlier Codex login, so sign in again before using Codex.';
const SIGNED_OUT = { installed: true, loggedIn: false, source: null };
const SIGNED_IN = { installed: true, loggedIn: true, source: 'Codex login (ChatGPT)' };
const BLUE = '\x1b[94m';
const GRAY = '\x1b[90m';
const RESET = '\x1b[0m';

/** The prompt Codex 0.179 prints on stdout, colour codes included. */
function prompt({ url = DEVICE_URL, code = 'ABCD-EFGH', eol = '\n', welcome = '' } = {}) {
  return (
    [
      '',
      `Welcome to Codex [v${GRAY}0.179.0${RESET}]${welcome}`,
      `${GRAY}OpenAI's command-line coding agent${RESET}`,
      '',
      'Follow these steps to sign in with ChatGPT using device code authorization:',
      '',
      '1. Open this link in your browser and sign in to your account',
      `   ${BLUE}${url}${RESET}`,
      '',
      `2. Enter this one-time code ${GRAY}(expires in 15 minutes)${RESET}`,
      `   ${BLUE}${code}${RESET}`,
      '',
      `Continue only if you started this login in Codex. If a website or another person gave you this code, cancel.${RESET}`,
      '',
    ].join(eol) + eol
  );
}

/** A stand-in child: kill records the signal and closes it, as an ended process would. */
function fakeChild() {
  const child = new EventEmitter();
  child.pid = 4242;
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.signals = [];
  child.kill = signal => {
    child.signals.push(signal);
    setImmediate(() => child.emit('close', null));
    return true;
  };
  child.exit = (code, stderr = '') => {
    if (stderr) child.stderr.write(stderr);
    setImmediate(() => child.emit('close', code));
  };
  return child;
}

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

async function until(condition, ms = 3000) {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error('condition not met in time');
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

/**
 * A manager with fake children and a fake login check. statuses are answered in order, the last
 * one repeating. Teardown ends any sign-in still running, so codex.activity is clear for the next.
 */
function fixture(t, { statuses = [SIGNED_OUT, SIGNED_IN], env = {}, ...options } = {}) {
  const children = [];
  const checks = [];
  const queue = [...statuses];
  const manager = createCodexLogin({
    env,
    codexPath: '/fake/codex',
    status: async request => {
      checks.push(request);
      return typeof queue[0] === 'function'
        ? queue.shift()()
        : queue.length > 1
          ? queue.shift()
          : queue[0];
    },
    spawnImpl: (file, args, spawnOptions) => {
      const child = fakeChild();
      children.push({ file, args, options: spawnOptions, child });
      return child;
    },
    timeoutMs: 5000,
    promptTimeoutMs: 2000,
    ...options,
  });
  t.after(async () => {
    manager.close();
    await until(() => !manager.active);
  });
  const child = () => children.at(-1).child;
  const settled = () => until(() => !manager.active);
  /** Starts a sign-in and waits until the prompt is shown. */
  async function awaiting(text = prompt()) {
    await manager.start();
    await until(() => children.length > 0);
    child().stdout.write(text);
    await until(() => manager.view().state !== 'starting');
    return manager.view();
  }
  return { manager, children, checks, child, settled, awaiting };
}

describe('Feature: the device prompt is read into an allowlisted address and a checked code', () => {
  for (const eol of ['\n', '\r\n']) {
    it(`Scenario: Given the coloured Codex prompt with ${JSON.stringify(eol)} line ends, when it is read, then the view waits for approval with the device address and the code and nothing else`, async t => {
      const f = fixture(t);
      const view = await f.awaiting(prompt({ eol }));
      assert.deepEqual(view, {
        state: 'awaiting_sign_in',
        message: AWAIT,
        verificationUrl: DEVICE_URL,
        userCode: 'ABCD-EFGH',
      });
    });
  }

  it('Scenario: Given the prompt split mid-line and inside a multibyte character, when the chunks arrive, then the view waits for approval only once the address and the code lines are complete', async t => {
    const f = fixture(t);
    await f.manager.start();
    await until(() => f.children.length > 0);
    const bytes = Buffer.from(prompt({ welcome: ' — ✓' }));
    const dash = bytes.indexOf(Buffer.from('—'));
    const code = bytes.indexOf(Buffer.from('ABCD-EFGH'));
    for (const chunk of [bytes.subarray(0, dash + 1), bytes.subarray(dash + 1, code + 4)]) {
      f.child().stdout.write(chunk);
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(f.manager.view().state, 'starting');
    }
    f.child().stdout.write(bytes.subarray(code + 4));
    await until(() => f.manager.view().state !== 'starting');
    assert.equal(f.manager.view().state, 'awaiting_sign_in');
    assert.equal(f.manager.view().userCode, 'ABCD-EFGH');
  });

  it('Scenario: Given the verification address table, when each value is checked, then only the device page is accepted', () => {
    assert.equal(verificationUrl(DEVICE_URL), DEVICE_URL);
    for (const value of [
      'http://auth.openai.com/codex/device',
      'https://auth.openai.com.evil.test/codex/device',
      'https://user:pass@auth.openai.com/codex/device',
      'https://auth.openai.com:8443/codex/device',
      'https://auth.openai.com/codex/device/x',
      'https://auth.openai.com/codex/device?user_code=X',
      'https://auth.openai.com/codex/device#x',
      'javascript:alert(1)',
      'https://auth.openai.com/codex/device and approve',
      '',
      undefined,
    ])
      assert.equal(verificationUrl(value), '', String(value));
  });

  it('Scenario: Given the one-time code table, when each value is checked, then only codes of letters, digits and single hyphens are accepted, case kept', () => {
    for (const value of ['ABCD-EFGH', 'ABCD1234', 'abcd-efgh-ijkl'])
      assert.equal(userCode(value), value);
    for (const value of [
      '<b>ABCD</b>',
      'ABCD EFGH',
      'ABCD--EFGH',
      'ABCDE',
      'ABCDEFGHIJKL-ABCDEFGHIJKL-ABCDEFG',
      'ÄBCD-EFGH',
      DEVICE_URL,
      '2. Enter this one-time code',
      undefined,
    ])
      assert.equal(userCode(value), '', String(value));
  });

  it('Scenario: Given partial prompt lines, when they are read, then the prompt is pending until a code follows the address', () => {
    assert.deepEqual(parsePrompt(['Welcome to Codex']), {});
    assert.deepEqual(parsePrompt(['1. Open this link', `   ${BLUE}${DEVICE_URL}${RESET}`, '']), {});
    assert.deepEqual(parsePrompt([DEVICE_URL, '', '2. Enter this one-time code', '  ABCD-EFGH']), {
      url: DEVICE_URL,
      code: 'ABCD-EFGH',
    });
    assert.deepEqual(parsePrompt([DEVICE_URL, '', 'ABCD-EFGH']), {
      url: DEVICE_URL,
      code: 'ABCD-EFGH',
    });
    assert.deepEqual(parsePrompt([DEVICE_URL, '2. Enter this one-time code', '<b>x</b>']), {
      invalid: true,
    });
  });
});

describe('Feature: a prompt Threatlint does not recognise stops the sign-in', () => {
  it('Scenario: Given an address outside the allowlist, when the prompt arrives, then Codex is stopped and the view fails as unreadable with no address or code', async t => {
    const f = fixture(t);
    await f.manager.start();
    await until(() => f.children.length > 0);
    f.child().stdout.write(prompt({ url: 'https://auth.openai.com.evil.test/codex/device' }));
    await f.settled();
    assert.deepEqual(f.child().signals, ['SIGTERM']);
    const view = f.manager.view();
    assert.equal(view.state, 'failed');
    assert.equal(view.reason, 'unreadable');
    assert.equal('verificationUrl' in view || 'userCode' in view, false);
  });

  it('Scenario: Given more than 16 KiB of output, when it arrives, then Codex is stopped and the sign-in fails', async t => {
    const f = fixture(t);
    await f.manager.start();
    await until(() => f.children.length > 0);
    f.child().stdout.write('x'.repeat(16385));
    await f.settled();
    assert.deepEqual(f.child().signals, ['SIGTERM']);
    assert.deepEqual([f.manager.view().state, f.manager.view().reason], ['failed', 'unreadable']);
  });

  it('Scenario: Given no prompt within the prompt limit, when the limit passes, then Codex is stopped and the sign-in fails as unreadable', async t => {
    const f = fixture(t, { promptTimeoutMs: 20 });
    await f.manager.start();
    await f.settled();
    assert.deepEqual(f.child().signals, ['SIGTERM']);
    assert.deepEqual([f.manager.view().state, f.manager.view().reason], ['failed', 'unreadable']);
  });
});

describe('Feature: the outcome comes from Codex and is confirmed by its login status', () => {
  it('Scenario: Given an approved code, when Codex exits 0 and its status reports a login, then the view is ready with the source and no address or code', async t => {
    const f = fixture(t);
    await f.awaiting();
    f.child().exit(0);
    await f.settled();
    assert.deepEqual(f.manager.view(), {
      state: 'ready',
      message: 'Signed in with your Codex login (ChatGPT). No API key is copied into Threatlint.',
      source: 'Codex login (ChatGPT)',
    });
    assert.deepEqual(f.checks, [{ codexPath: '/fake/codex' }, { codexPath: '/fake/codex' }]);
  });

  it('Scenario: Given Codex exits 0, when its status reports no login, then the sign-in fails', async t => {
    const f = fixture(t, { statuses: [SIGNED_OUT] });
    await f.awaiting();
    f.child().exit(0);
    await f.settled();
    assert.deepEqual(f.manager.view(), {
      state: 'failed',
      reason: 'error',
      message: 'Codex sign-in did not complete. Try again.',
    });
  });

  for (const [stderr, reason, message] of [
    [
      'Error logging in: device auth timed out after 15 minutes',
      'expired',
      'The code expired before it was approved. Press Sign in to Codex for a new code.',
    ],
    [
      'Error logging in: device auth failed with status 403 Forbidden sk-secret-0001',
      'denied',
      'The sign-in was not approved. Press Sign in to Codex to try again.',
    ],
    [
      'Error logging in: device code login is not enabled for this Codex server. Use the browser login or verify the server URL.',
      'disabled',
      'Device code sign-in is turned off for this ChatGPT account. Turn on device code login in ChatGPT security settings (a workspace admin controls it for workspace accounts), then try again.',
    ],
    [
      'ChatGPT login is disabled. Use API key login instead.',
      'disabled',
      'Your Codex configuration does not allow ChatGPT sign-in. Ask your administrator.',
    ],
    [
      'Login is restricted to a specific workspace, but the token did not include an chatgpt_account_id claim.',
      'denied',
      'This Codex login is limited to one ChatGPT workspace. Sign in with an account in that workspace.',
    ],
    [
      'Error logging in: something new sk-secret-0001',
      'error',
      'Codex sign-in did not complete. Try again.',
    ],
  ]) {
    it(`Scenario: Given Codex exits 1 with a stderr phrase for ${reason}, when the sign-in ends, then the view shows "${message.slice(0, 40)}…" and none of stderr`, async t => {
      const f = fixture(t);
      await f.awaiting();
      f.child().exit(1, `${stderr}\nsk-secret-0001\n`);
      await f.settled();
      assert.deepEqual(f.manager.view(), { state: 'failed', reason, message });
      assert.equal(JSON.stringify(f.manager.view()).includes('sk-secret'), false);
    });
  }

  for (const [env, message] of [
    [
      { THREATLINT_PROFILE_WORKER: '1' },
      'This Codex CLI cannot sign in with a code. Ask your administrator to update Codex in the Threatlint web image.',
    ],
    [{}, 'Update the Codex CLI, then try again.'],
  ]) {
    it(`Scenario: Given a ${env.THREATLINT_PROFILE_WORKER ? 'web' : 'desktop'} runtime, when Codex exits 2 (no device sign-in), then the sign-in fails as unsupported with that runtime's wording`, async t => {
      const f = fixture(t, { env });
      await f.manager.start();
      await until(() => f.children.length > 0);
      f.child().exit(2);
      await f.settled();
      assert.deepEqual(f.manager.view(), { state: 'failed', reason: 'unsupported', message });
    });
  }

  it("Scenario: Given a waiting sign-in, when Threatlint's own deadline passes, then Codex is stopped and the code has expired", async t => {
    const f = fixture(t, { timeoutMs: 40 });
    await f.awaiting();
    await f.settled();
    assert.deepEqual(f.child().signals, ['SIGTERM']);
    assert.deepEqual([f.manager.view().state, f.manager.view().reason], ['failed', 'expired']);
  });
});

describe('Feature: one sign-in at a time, and only when asked to replace a login', () => {
  it('Scenario: Given two starts at once, when both run, then exactly one child is spawned and the other start is refused with 409', async t => {
    const f = fixture(t);
    const results = await Promise.allSettled([f.manager.start(), f.manager.start()]);
    assert.deepEqual(
      results.map(result => result.status),
      ['fulfilled', 'rejected'],
    );
    assert.equal(results[1].reason.status, 409);
    assert.equal(results[1].reason.message, 'A Codex sign-in is already in progress.');
    assert.equal(f.children.length, 1);
    await assert.rejects(f.manager.start(), { status: 409 });
  });

  it('Scenario: Given Codex is already signed in, when a start does not ask to replace it, then it is refused with codex_signed_in and nothing is spawned; with replace it spawns', async t => {
    const f = fixture(t, { statuses: [SIGNED_IN] });
    await assert.rejects(f.manager.start(), {
      status: 409,
      code: 'codex_signed_in',
      message:
        'Codex is already signed in. Signing in again signs out the current Codex login first. Continue?',
    });
    assert.equal(f.children.length, 0);
    assert.equal(f.manager.active, false);
    await f.manager.start({ replace: true });
    assert.equal(f.children.length, 1);
  });

  for (const [check, answer] of [
    ['reports it could not tell', () => ({ ...SIGNED_OUT, unknown: true })],
    [
      'fails',
      () => {
        throw new Error('codex login status timed out');
      },
    ],
  ])
    it(`Scenario: Given the login check ${check}, when a start does not ask to replace a login, then it is refused with codex_signed_in and nothing is spawned; with replace it spawns`, async t => {
      const f = fixture(t, { statuses: [answer, answer] });
      await assert.rejects(f.manager.start(), {
        status: 409,
        code: 'codex_signed_in',
        message:
          'Threatlint could not confirm whether Codex is signed in. Signing in again signs out any current Codex login first. Continue?',
      });
      assert.equal(f.children.length, 0);
      assert.equal(f.manager.active, false);
      await f.manager.start({ replace: true });
      assert.equal(f.children.length, 1);
    });

  it('Scenario: Given a cancel while the login is being checked, when the check answers, then nothing is spawned', async t => {
    const held = deferred();
    const f = fixture(t, { statuses: [() => held.promise] });
    const started = f.manager.start();
    assert.equal(f.manager.active, true);
    f.manager.cancel();
    held.resolve(SIGNED_OUT);
    assert.equal((await started).state, 'cancelled');
    assert.equal(f.children.length, 0);
    assert.equal(f.manager.active, false);
  });

  it('Scenario: Given a waiting sign-in, when it is cancelled, then Codex is killed, the view says cancelled and the later close changes nothing', async t => {
    const f = fixture(t);
    await f.awaiting();
    assert.deepEqual(f.manager.cancel(), { state: 'cancelled', message: CANCELLED });
    assert.deepEqual(f.child().signals, ['SIGTERM']);
    await f.settled();
    assert.deepEqual(f.manager.view(), { state: 'cancelled', message: CANCELLED });
    assert.deepEqual(f.manager.cancel(), { state: 'cancelled', message: CANCELLED });
  });

  it('Scenario: Given a cancelled sign-in whose Codex has not closed yet, when a start is asked for, then it is refused with 409 saying the sign-in is still stopping, and a start after it closes spawns', async t => {
    const f = fixture(t, { statuses: [SIGNED_OUT] });
    await f.awaiting();
    f.manager.cancel();
    assert.equal(f.manager.active, true);
    await assert.rejects(f.manager.start(), {
      status: 409,
      message: 'The cancelled Codex sign-in is still stopping. Try again in a moment.',
    });
    assert.equal(f.children.length, 1);
    await f.settled();
    await f.manager.start();
    assert.equal(f.children.length, 2);
  });

  it('Scenario: Given a waiting sign-in, when the Workbench closes, then Codex is killed, the manager is idle and a later start gets 503', async t => {
    const f = fixture(t);
    await f.awaiting();
    f.manager.close();
    assert.deepEqual(f.child().signals, ['SIGTERM']);
    await f.settled();
    assert.equal(f.manager.active, false);
    assert.deepEqual(f.manager.view(), { state: 'idle', message: '' });
    await assert.rejects(f.manager.start(), { status: 503 });
  });

  for (const [env, message] of [
    [
      { THREATLINT_PROFILE_WORKER: '1' },
      'Codex CLI is not installed in your profile runtime. Ask your administrator to rebuild it from the Threatlint web image.',
    ],
    [{}, 'Codex CLI is not installed. Install Codex, then sign in again.'],
  ]) {
    it(`Scenario: Given no Codex executable in a ${env.THREATLINT_PROFILE_WORKER ? 'web' : 'desktop'} runtime, when a sign-in starts, then it is refused with 412 and nothing is spawned`, async t => {
      const f = fixture(t, { env, codexPath: null });
      await assert.rejects(f.manager.start(), { status: 412, message });
      assert.equal(f.children.length, 0);
      assert.equal(f.manager.active, false);
    });
  }

  it('Scenario: Given five starts within 15 minutes, when a sixth is asked for, then it is refused with 429 until the window has passed', async t => {
    let clock = 1_000_000;
    const f = fixture(t, { statuses: [SIGNED_OUT], now: () => clock });
    for (let index = 0; index < 5; index++) {
      await f.manager.start();
      f.manager.cancel();
      await f.settled();
    }
    await assert.rejects(f.manager.start(), {
      status: 429,
      message: 'Too many Codex sign-in attempts. Wait a few minutes, then try again.',
    });
    assert.equal(f.children.length, 5);
    clock += 15 * 60_000;
    await f.manager.start();
    assert.equal(f.children.length, 6);
  });

  it('Scenario: Given a Codex review running, when a sign-in starts, then it is refused with 409; given a sign-in, when a review starts, then it is refused before spawning', async t => {
    const f = fixture(t);
    codex.activity.runs++;
    try {
      await assert.rejects(f.manager.start(), {
        status: 409,
        message: 'A Codex review is running. Wait for it to finish, then sign in.',
      });
    } finally {
      codex.activity.runs--;
    }
    assert.equal(f.children.length, 0);
    await f.awaiting();
    await assert.rejects(
      codex.runCodex({
        systemPrompt: 'fixture',
        userMessage: 'fixture',
        repoPath: os.tmpdir(),
        codexPath: '/fake/codex',
        spawnImpl: () => assert.fail('a review spawned during a sign-in'),
      }),
      /^Error: Codex sign-in is in progress in Settings\. Finish or cancel it, then retry\.$/,
    );
    f.manager.cancel();
    await f.settled();
    assert.equal(codex.activity.signIn, false);
  });
});

describe('Feature: a sign-in waits for every review in the Workbench, not only a running Codex child', () => {
  const REVIEWING = {
    status: 409,
    message: 'A Codex review is running. Wait for it to finish, then sign in.',
  };

  it('Scenario: Given a review set between items (no Codex child running), when a sign-in starts, then it is refused with 409 before the login check and nothing is spawned', async t => {
    let active = true;
    const f = fixture(t, { reviewsActive: () => active });
    assert.equal(codex.activity.runs, 0);
    await assert.rejects(f.manager.start(), REVIEWING);
    assert.deepEqual(f.checks, []);
    assert.equal(f.children.length, 0);
    assert.equal(f.manager.active, false);
    active = false;
    await f.manager.start();
    assert.equal(f.children.length, 1);
  });

  for (const [what, begin, end] of [
    [
      'a Codex review',
      () => {
        codex.activity.runs++;
      },
      () => {
        codex.activity.runs--;
      },
    ],
    ['a review set', state => (state.active = true), state => (state.active = false)],
  ])
    it(`Scenario: Given ${what} that starts while the login is being checked, when the check answers, then the start is refused with 409 and nothing is spawned`, async t => {
      const state = { active: false };
      const f = fixture(t, {
        reviewsActive: () => state.active,
        statuses: [
          () => {
            begin(state);
            return SIGNED_OUT;
          },
        ],
      });
      try {
        await assert.rejects(f.manager.start(), REVIEWING);
      } finally {
        end(state);
      }
      assert.equal(f.checks.length, 1);
      assert.equal(f.children.length, 0);
      assert.equal(f.manager.active, false);
      assert.deepEqual(f.manager.view(), { state: 'idle', message: '' });
    });
});

describe('Feature: the Codex child is started with its own login arguments and a minimal environment', () => {
  it('Scenario: Given a profile environment, when a sign-in starts, then Codex runs `login --device-auth` from HOME with stdin ignored and only allowlisted variables', async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-codex-login-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const env = {
      HOME: root,
      PATH: process.env.PATH,
      CODEX_HOME: path.join(root, '.codex'),
      HTTPS_PROXY: 'http://proxy.test:3128',
      THREATLINT_WORKER_TOKEN: 'synthetic-worker-token',
      OPENAI_API_KEY: 'synthetic-openai-key',
      ANTHROPIC_API_KEY: 'synthetic-anthropic-key',
    };
    const f = fixture(t, { env });
    await f.manager.start();
    const [spawned] = f.children;
    assert.equal(spawned.file, '/fake/codex');
    assert.deepEqual(spawned.args, ['login', '--device-auth']);
    assert.equal(spawned.options.cwd, root);
    assert.equal(spawned.options.stdio[0], 'ignore');
    assert.equal(spawned.options.windowsHide, true);
    assert.equal(spawned.options.env.CODEX_HOME, env.CODEX_HOME);
    assert.equal(spawned.options.env.HOME, root);
    assert.equal(spawned.options.env.HTTPS_PROXY, env.HTTPS_PROXY);
    for (const name of ['THREATLINT_WORKER_TOKEN', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY'])
      assert.equal(name in spawned.options.env, false, name);
  });

  it('Scenario: Given a CODEX_HOME that does not exist yet, when a sign-in starts, then it is created privately before Codex is spawned', async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-codex-login-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const home = path.join(root, 'profile', '.codex');
    let existed = null;
    const f = fixture(t, {
      env: { HOME: root, CODEX_HOME: home },
      spawnImpl: () => {
        existed = fs.existsSync(home);
        return fakeChild();
      },
    });
    await f.manager.start();
    assert.equal(existed, true);
    if (process.platform !== 'win32') assert.equal(fs.statSync(home).mode & 0o777, 0o700);
    f.manager.cancel();
  });

  it('Scenario: Given an injected spawn, when a sign-in is cancelled, then only the fake kill runs and process.kill is never called', async t => {
    const f = fixture(t);
    await f.awaiting();
    const kill = t.mock.method(process, 'kill', () => assert.fail('process.kill was called'));
    f.manager.cancel();
    await f.settled();
    assert.equal(kill.mock.callCount(), 0);
    assert.deepEqual(f.child().signals, ['SIGTERM']);
  });
});

describe('Feature: the Settings routes answer the sign-in view and nothing else', () => {
  function integration(children) {
    return {
      env: {},
      codexPath: '/fake/codex',
      status: async () => SIGNED_OUT,
      spawnImpl: () => {
        const child = fakeChild();
        children.push(child);
        return child;
      },
    };
  }

  it('Scenario: Given a Workbench, when the page starts, polls and cancels a sign-in, then each answer holds only the view keys and a cross-site start is refused', async t => {
    const children = [];
    const harness = await startWorkbench(t, {
      integrations: { codexLogin: integration(children) },
    });
    assert.deepEqual((await harness.api('/api/codex/login')).body, {
      state: 'idle',
      message: '',
    });
    const crossSite = await harness.request(
      'POST',
      '/api/codex/login',
      {},
      { Origin: 'https://evil.test' },
    );
    assert.equal(crossSite.status, 403);
    assert.equal(children.length, 0);
    const started = await harness.api('/api/codex/login', {});
    assert.equal(started.status, 200);
    assert.deepEqual(Object.keys(started.body).sort(), ['message', 'state']);
    await until(() => children.length === 1);
    children[0].stdout.write(prompt());
    let polled;
    for (let attempt = 0; attempt < 200; attempt++) {
      polled = (await harness.api('/api/codex/login')).body;
      if (polled.state === 'awaiting_sign_in') break;
      await new Promise(resolve => setTimeout(resolve, 5));
    }
    assert.deepEqual(polled, {
      state: 'awaiting_sign_in',
      message: AWAIT,
      verificationUrl: DEVICE_URL,
      userCode: 'ABCD-EFGH',
    });
    const cancelled = await harness.request('DELETE', '/api/codex/login');
    assert.deepEqual(cancelled.body, { state: 'cancelled', message: CANCELLED });
    assert.deepEqual(children[0].signals, ['SIGTERM']);
  });

  it('Scenario: Given a Workbench with other review work running and no Codex child, when the page starts a sign-in, then it is refused with 409 and nothing is spawned', async t => {
    const children = [];
    let active = true;
    const harness = await startWorkbench(t, {
      integrations: { codexLogin: integration(children) },
      runtimeScanner: {
        get active() {
          return active;
        },
        close: async () => {},
      },
    });
    const refused = await harness.api('/api/codex/login', {});
    assert.equal(refused.status, 409);
    assert.equal(
      refused.body.error,
      'A Codex review is running. Wait for it to finish, then sign in.',
    );
    assert.equal(children.length, 0);
    active = false;
    assert.equal((await harness.api('/api/codex/login', {})).status, 200);
    await until(() => children.length === 1);
    await harness.request('DELETE', '/api/codex/login');
  });

  it('Scenario: Given a profile worker waiting for approval with no socket open, when the gateway probes its activity, then the worker reports busy until the sign-in ends', async t => {
    const children = [];
    const token = 'synthetic-codex-worker-token';
    const harness = await startWorkbench(t, {
      integrations: { codexLogin: integration(children) },
      env: { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
    });
    const worker = { 'x-threatlint-worker': token };
    const probe = async () =>
      (await harness.api('/internal/activity', undefined, worker)).body.busy;
    assert.equal(await probe(), false);
    assert.equal((await harness.api('/api/codex/login', {}, worker)).status, 200);
    await until(() => children.length === 1);
    children[0].stdout.write(prompt());
    assert.equal(await probe(), true);
    await harness.request('DELETE', '/api/codex/login', undefined, worker);
    await until(() => children[0].signals.length > 0);
    let busy = true;
    for (let attempt = 0; attempt < 200 && busy; attempt++) {
      busy = await probe();
      if (busy) await new Promise(resolve => setTimeout(resolve, 5));
    }
    assert.equal(busy, false);
  });
});
