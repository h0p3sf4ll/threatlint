'use strict';

/**
 * Feature: a profile worker starts no login shell.
 *
 * A worker's HOME is its profile directory, the home its agents and CLIs also use, so the shell
 * start-up files there (.zshenv, .zprofile, .zshrc, .zlogin, .zlogout) must never run. The worker
 * entry extends PATH without the login-shell probe before it loads server.js, so createWorkbench's
 * own call finds PATH already extended and starts nothing.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { fork, spawnSync } = require('node:child_process');
const { profileEnvironment } = require('../lib/profile-workers.cjs');

const WEB = path.resolve(__dirname, '..');
const WORKER = path.join(WEB, 'profile-worker.cjs');
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'fish', 'false']);

function temporaryFolder(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
}

/**
 * The child program: the real worker entry, with server.js, lib/system-env.cjs and lib/seal-at-start.cjs
 * replaced (for the worker's own requires only) by fakes that record what the entry asks of them, in order.
 */
function harness() {
  const real = file => JSON.stringify(fs.realpathSync(file));
  return [
    "const fs = require('node:fs');",
    "const Module = require('node:module');",
    `const WORKER = ${real(WORKER)};`,
    `const SERVER = ${real(path.join(WEB, 'server.js'))};`,
    `const SYSTEM_ENV = ${real(path.join(WEB, 'lib', 'system-env.cjs'))};`,
    `const SEAL_AT_START = ${real(path.join(WEB, 'lib', 'seal-at-start.cjs'))};`,
    'const events = [];',
    'const systemEnv = {',
    '  extendPath(env, platform, options) {',
    "    events.push({ event: 'extendPath', processEnv: env === process.env, platform, options: options ?? null });",
    '    return env.PATH;',
    '  },',
    "  prepareProcess() { events.push({ event: 'prepareProcess' }); },",
    '};',
    'const sealAtStart = {',
    "  sealSecretsAtStart() { events.push({ event: 'seal secrets' }); return { sealed: [], cli: Promise.resolve(0) }; },",
    '};',
    'const workbench = {',
    "  server: { listen(port, host, done) { events.push({ event: 'listen' }); done(); }, address: () => ({ port: 1 }) },",
    '  close: async () => {},',
    '};',
    'const load = Module._load;',
    'Module._load = function (request, parent, isMain) {',
    '  if (parent && parent.filename === WORKER) {',
    '    const file = Module._resolveFilename(request, parent, isMain);',
    "    if (file === SERVER) { events.push({ event: 'require server.js' }); return workbench; }",
    '    if (file === SYSTEM_ENV) return systemEnv;',
    '    if (file === SEAL_AT_START) return sealAtStart;',
    '  }',
    '  return load.apply(this, arguments);',
    '};',
    "process.on('exit', () => fs.writeSync(1, JSON.stringify(events) + '\\n'));",
    'require(WORKER);',
  ].join('\n');
}

describe('Feature: a profile worker starts no login shell', () => {
  it('Scenario: Given the worker entry with fake server.js, system-env and seal-at-start modules when it boots then it extends PATH without the login shell before it loads server.js, and seals secrets after listen', t => {
    const dir = temporaryFolder(t, 'threatlint-worker-entry-');
    const home = path.join(dir, 'home');
    fs.mkdirSync(home);
    const program = path.join(dir, 'harness.cjs');
    fs.writeFileSync(program, harness());
    const env = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      THREATLINT_WORKER_TOKEN: 'a'.repeat(64),
    };
    for (const name of ['NODE_TEST_CONTEXT', 'THREATLINT_WORKER_STDIN', 'PORT']) delete env[name];
    const child = spawnSync(process.execPath, [program], {
      cwd: dir,
      env,
      encoding: 'utf8',
      timeout: 60_000,
      windowsHide: true,
    });
    assert.equal(child.status, 0, `harness failed: ${child.stderr || child.error}`);
    const events = JSON.parse(child.stdout.trim().split('\n').at(-1));
    assert.deepEqual(events, [
      {
        event: 'extendPath',
        processEnv: true,
        platform: process.platform,
        options: { loginShell: false },
      },
      { event: 'require server.js' },
      { event: 'listen' },
      { event: 'seal secrets' },
    ]);
  });

  it(
    'Scenario: Given a real worker booted with THREATLINT_TEST_PROCESS_LOG set on macOS or Linux when it is ready and closed then its log names no shell',
    {
      skip:
        process.platform === 'win32'
          ? 'the login-shell probe never runs on Windows, so there is nothing to hold here'
          : false,
    },
    async t => {
      const guard = globalThis[Symbol.for('threatlint.tests.no-child-process')];
      if (!guard?.preloaded) {
        t.skip('the child-process guard must be preloaded (npm test) to log the worker calls');
        return;
      }
      const dir = temporaryFolder(t, 'threatlint-worker-shell-');
      const home = path.join(dir, 'home');
      fs.mkdirSync(home);
      const log = path.join(dir, 'process-log.jsonl');
      const child = fork(WORKER, [], {
        cwd: home,
        env: {
          ...profileEnvironment(home),
          THREATLINT_WORKER_TOKEN: crypto.randomBytes(32).toString('hex'),
          TEMP: os.tmpdir(),
          TMP: os.tmpdir(),
          TMPDIR: os.tmpdir(),
          THREATLINT_TEST_PROCESS_LOG: log,
        },
        silent: true,
        windowsHide: true,
        execArgv: [],
      });
      let output = '';
      child.stdout.on('data', data => (output += data));
      child.stderr.on('data', data => (output += data));
      const exited = new Promise(resolve => child.once('exit', resolve));
      t.after(async () => {
        if (child.exitCode === null && child.signalCode === null) child.kill();
        await exited;
      });
      // Ready, or why not: the log is read either way, so a worker that could not boot because the
      // guard refused its login shell is reported by the shell it named.
      const message = await new Promise(resolve => {
        const timeout = setTimeout(() => resolve(new Error(`worker not ready: ${output}`)), 15_000);
        child.once('message', value => {
          clearTimeout(timeout);
          resolve(value);
        });
        exited.then(() => {
          clearTimeout(timeout);
          resolve(new Error(`worker exited before readiness: ${output}`));
        });
      });
      // Only a ready worker is told to close; any other message leaves it to t.after. The no-op
      // callback takes a send that fails because the worker has just gone (its channel closed).
      if (message?.type === 'ready') {
        child.send({ action: 'close' }, () => {});
        await exited;
      }
      const entries = fs.existsSync(log)
        ? fs
            .readFileSync(log, 'utf8')
            .split('\n')
            .filter(Boolean)
            .map(line => JSON.parse(line))
        : [];
      // The guard names every program a call would run, a login shell among them (shell-words.cjs).
      const shells = entries.filter(entry => entry.programs.some(name => SHELLS.has(name)));
      assert.deepEqual(shells, []);
      if (message instanceof Error) throw message;
      assert.equal(message.type, 'ready', output);
    },
  );
});
