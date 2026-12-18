'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const fs = require('node:fs');
const os = require('node:os');
const { superviseChild, awakeTimer, withTreeKill } = require('../lib/child-lifecycle.cjs');
const { runCodex } = require('../lib/codex.cjs');
const { runClaudeCode } = require('../lib/claude-code.cjs');
const avit = require('../lib/python-cli.cjs');
const tick = () => new Promise(resolve => setImmediate(resolve));

function child() {
  const process = new EventEmitter();
  Object.assign(process, {
    pid: 12345,
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    signals: [],
  });
  process.kill = signal => {
    process.signals.push(signal);
    return true;
  };
  return process;
}

for (const [name, run] of [
  ['Codex', runCodex],
  ['Claude Code', runClaudeCode],
]) {
  test(`${name} cancellation retains inputs and waits for confirmed child close`, async () => {
    const process = child(),
      controller = new AbortController();
    let resource,
      settled = false;
    const pending = run({
      systemPrompt: 'fixture',
      userMessage: 'fixture',
      repoPath: os.tmpdir(),
      codexPath: '/fake/codex',
      claudePath: '/fake/claude',
      signal: controller.signal,
      images: [{ name: 'fixture.png', data: Buffer.from('synthetic fixture').toString('base64') }],
      spawnImpl: (_file, args) => {
        resource = args[args.indexOf(name === 'Codex' ? '--image' : '--system-prompt-file') + 1];
        return process;
      },
    });
    const checked = assert.rejects(pending, /cancelled/).then(() => {
      settled = true;
    });
    controller.abort();
    await tick();
    assert.deepEqual(process.signals, ['SIGTERM']);
    assert.equal(settled, false);
    assert.ok(fs.existsSync(resource));
    process.emit('close', null);
    await checked;
    assert.equal(fs.existsSync(resource), false);
  });
}

test('Python scanner subprocess cancellation waits for close before cleanup can run', async t => {
  t.mock.method(avit, 'python', () => '/fake/python');
  const process = child(),
    controller = new AbortController();
  let settled = false;
  const pending = avit.runCli(['dojo', 'checkout', 'DOJO-1'], {
    signal: controller.signal,
    spawnImpl: () => process,
  });
  const checked = assert.rejects(pending, /cancelled/).then(() => {
    settled = true;
  });
  controller.abort();
  await tick();
  assert.equal(settled, false);
  process.emit('close', null);
  await checked;
});

test('timeout escalates TERM to KILL but does not claim exit until close', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'] });
  const process = child();
  let settled = false;
  const pending = new Promise((resolve, reject) =>
    superviseChild(process, {
      timeoutMs: 10,
      killGraceMs: 5,
      timeoutMessage: 'fixture timeout',
      startMessage: 'fixture start error',
      resolve,
      reject,
      onClose: (_code, finish) => finish(null, 'done'),
    }),
  );
  const checked = assert.rejects(pending, /fixture timeout/).then(() => {
    settled = true;
  });
  t.mock.timers.tick(10);
  assert.deepEqual(process.signals, ['SIGTERM']);
  t.mock.timers.tick(5);
  assert.deepEqual(process.signals, ['SIGTERM', 'SIGKILL']);
  await Promise.resolve();
  assert.equal(settled, false);
  process.emit('close', null);
  await checked;
});

test('spawn failure without a pid rejects promptly and removes timers', async () => {
  const process = child();
  delete process.pid;
  const pending = new Promise((resolve, reject) =>
    superviseChild(process, {
      timeoutMs: 10000,
      timeoutMessage: 'timeout',
      startMessage: 'fixture failed to start',
      resolve,
      reject,
      onClose: () => assert.fail('no child'),
    }),
  );
  process.emit('error', new Error('credentials must not be echoed'));
  await assert.rejects(pending, error => {
    assert.match(error.message, /fixture failed to start/);
    // The command never ran, so nothing it would have changed was changed.
    assert.equal(error.notStarted, true);
    return true;
  });
});

test('an error after the child started is not marked as never started', async () => {
  const process = child();
  const pending = new Promise((resolve, reject) =>
    superviseChild(process, {
      timeoutMs: 10000,
      killGraceMs: 1,
      timeoutMessage: 'timeout',
      startMessage: 'fixture failed after start',
      resolve,
      reject,
      onClose: (_code, finish) => finish(null, 'done'),
    }),
  );
  process.emit('error', new Error('pipe broke'));
  process.emit('close', null);
  await assert.rejects(pending, error => {
    assert.match(error.message, /fixture failed after start/);
    assert.equal(error.notStarted, undefined);
    return true;
  });
});

// Advances mocked time the way real time passes: one interval tick at a time.
function awake(t, ms, step) {
  for (let done = 0; done < ms; done += step) t.mock.timers.tick(step);
}

test('time asleep does not count toward a limit, so waking does not expire it', t => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: 1_000_000 });
  let expired = 0;
  awakeTimer(60_000, () => {
    expired++;
  }); // ticks every 5 s
  awake(t, 30_000, 5_000); // 30 s awake
  t.mock.timers.setTime(Date.now() + 3_600_000); // the laptop sleeps for an hour
  t.mock.timers.tick(5_000); // first tick after waking
  assert.equal(expired, 0, 'the hour asleep was not counted');
  awake(t, 25_000, 5_000); // 30 more seconds awake reach the 60 s limit
  assert.equal(expired, 1);
});

test('an awake limit still expires on time', t => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: 1_000_000 });
  let expired = 0;
  const cancel = awakeTimer(1_000, () => {
    expired++;
  }); // ticks every 100 ms
  awake(t, 900, 100);
  assert.equal(expired, 0);
  awake(t, 100, 100);
  assert.equal(expired, 1);
  cancel();
});

/** Runs action with process.platform reading as `platform`, then restores it. */
function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

test('Given a POSIX child with a tree kill, when it is killed, then its process group is signalled, and when that fails its own kill runs', t => {
  const process_ = child();
  withTreeKill(process_);
  const kill = t.mock.method(process, 'kill', () => true);
  onPlatform('linux', () => process_.kill('SIGTERM'));
  assert.deepEqual(kill.mock.calls[0].arguments, [-12345, 'SIGTERM']);
  assert.deepEqual(process_.signals, []);
  kill.mock.mockImplementation(() => {
    throw Object.assign(new Error('no such process'), { code: 'ESRCH' });
  });
  onPlatform('linux', () => process_.kill('SIGKILL'));
  assert.deepEqual(process_.signals, ['SIGKILL']);
});

test('Given a child with no process id, when its tree kill runs, then only its own kill is used', t => {
  const process_ = child();
  process_.pid = undefined;
  withTreeKill(process_);
  const kill = t.mock.method(process, 'kill', () => assert.fail('process.kill was called'));
  process_.kill('SIGTERM');
  assert.equal(kill.mock.callCount(), 0);
  assert.deepEqual(process_.signals, ['SIGTERM']);
});
