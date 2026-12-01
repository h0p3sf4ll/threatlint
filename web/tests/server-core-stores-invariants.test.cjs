'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const { PassThrough, Writable } = require('node:stream');
const { createAuth } = require('../lib/web-auth.cjs');
const { createAccessControl } = require('../lib/rbac.cjs');
const { createCompanies } = require('../lib/companies.cjs');
const { createOrganizationService } = require('../lib/organization-service.cjs');
const { profileEnvironment } = require('../lib/profile-workers.cjs');
const { FIELDS } = require('../lib/aws-parameters.cjs');

const ISSUER = 'https://tenant.auth0.test/';
const COMPANY = { slug: 'acme-team', name: 'Acme', organizationId: 'org_Acme123' };
const PROFILE_WORKERS = require.resolve('../lib/profile-workers.cjs');
const AWS_PARAMETERS = require.resolve('../lib/aws-parameters.cjs');
// A store's temporary file is "<store file>.<random UUID>.tmp".
const TEMPORARY_SUFFIX = /^\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/;

function temporaryDirectory(t, prefix) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  return root;
}

function withEnvironment(t, values) {
  const previous = Object.fromEntries(Object.keys(values).map(name => [name, process.env[name]]));
  const apply = entries => {
    for (const [name, value] of Object.entries(entries)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  };
  apply(values);
  t.after(() => apply(previous));
}

function filesUnder(root) {
  return fs
    .readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile())
    .map(entry => path.join(entry.parentPath ?? entry.path, entry.name));
}

/** Loads a fresh copy of a module while child_process methods are replaced by fakes. */
function loadWithChildProcess(modulePath, fakes) {
  const cached = require.cache[modulePath];
  const originals = Object.fromEntries(Object.keys(fakes).map(name => [name, childProcess[name]]));
  delete require.cache[modulePath];
  Object.assign(childProcess, fakes);
  try {
    return require(modulePath);
  } finally {
    Object.assign(childProcess, originals);
    if (cached) require.cache[modulePath] = cached;
    else delete require.cache[modulePath];
  }
}

/**
 * Opens the four gateway stores in `root`. Each entry names the file it owns and a write that
 * changes it through the public API; every call writes a new record.
 */
function gatewayStores(root) {
  let serial = 0;
  const expiresAt = Date.now() + 60_000;
  const auth = createAuth({ directory: root });
  const access = createAccessControl({ directory: root, adminSubjects: [], issuer: ISSUER });
  const member = () => ({
    id: crypto.randomUUID(),
    displayName: 'Alice',
    email: 'a@example.test',
    company: COMPANY,
  });
  const companies = createCompanies({ directory: root, companies: [] });
  const management = {
    connections: ['con_Fixture'],
    async listUserOrganizations() {
      return [];
    },
    async getOrganizationByName() {
      throw new Error('stop after the journal entry');
    },
  };
  const organizations = createOrganizationService({
    directory: root,
    issuer: ISSUER,
    companies,
    management,
    grantCreator: async () => {},
  });
  const subject = () => `github|user${++serial}`;
  return [
    {
      name: 'identities',
      file: path.join(root, 'identities.json'),
      write: async () => {
        auth.establish({ issuer: ISSUER, subject: subject(), expiresAt, email: 'a@example.test' });
      },
    },
    {
      name: 'access',
      file: path.join(access.scopeDirectory(member()), 'access.json'),
      write: async () => {
        access.observe(member(), { issuer: ISSUER, subject: subject(), roles: ['analyst'] });
      },
    },
    {
      name: 'organizations',
      file: path.join(root, 'organizations.json'),
      write: async () => {
        const id = ++serial;
        const organizationId = `org_T${id}`;
        companies.remember({ slug: `team-${id}`, name: `Team ${id}`, organizationId });
      },
    },
    {
      name: 'organization-operations',
      file: path.join(root, 'organization-operations.json'),
      // The journal entry is saved before the remote lookup, which this fake then stops.
      write: async () => {
        const input = { name: 'Team', idempotencyKey: crypto.randomUUID() };
        await assert.rejects(
          organizations.create({ issuer: ISSUER, subject: subject() }, input),
          /stop after the journal entry/,
        );
      },
    },
  ];
}

/** Replaces fs methods for the length of `action`, then restores them. */
async function withFs(replacements, action) {
  const originals = Object.fromEntries(Object.keys(replacements).map(name => [name, fs[name]]));
  Object.assign(fs, replacements);
  try {
    return await action();
  } finally {
    Object.assign(fs, originals);
  }
}

describe('Feature: gateway stores are written atomically and privately', () => {
  it(
    'Scenario: Given each gateway store, when it is written, then the data goes to a new ' +
      'temporary file beside it that is then renamed over the store file',
    async t => {
      const root = temporaryDirectory(t, 'threatlint-core-stores-');
      for (const store of gatewayStores(root)) {
        await store.write();
        const calls = [];
        const { writeFileSync, renameSync } = fs;
        await withFs(
          {
            writeFileSync(file, data, options) {
              calls.push({ op: 'write', file: String(file), options });
              return writeFileSync.call(fs, file, data, options);
            },
            renameSync(from, to) {
              calls.push({ op: 'rename', from: String(from), to: String(to) });
              return renameSync.call(fs, from, to);
            },
          },
          store.write,
        );
        const mine = calls.filter(call => (call.file ?? call.to).startsWith(store.file));
        assert.equal(mine.length, 2, store.name);
        const [write, rename] = mine;
        assert.equal(write.op, 'write', store.name);
        const suffix = write.file.slice(store.file.length);
        assert.match(suffix, TEMPORARY_SUFFIX, store.name);
        assert.equal(write.options.flag, 'wx', store.name);
        assert.equal(write.options.mode, 0o600, store.name);
        assert.deepEqual(rename, { op: 'rename', from: write.file, to: store.file }, store.name);
        assert.doesNotThrow(() => JSON.parse(fs.readFileSync(store.file, 'utf8')), store.name);
      }
      assert.deepEqual(
        filesUnder(root).filter(file => file.endsWith('.tmp')),
        [],
      );
    },
  );

  it(
    'Scenario: Given each gateway store already written, when the rename of a later write ' +
      'fails, then the error surfaces, the store file is unchanged and no temporary file remains',
    async t => {
      const root = temporaryDirectory(t, 'threatlint-core-rename-');
      for (const store of gatewayStores(root)) {
        await store.write();
        const before = fs.readFileSync(store.file);
        const { renameSync } = fs;
        await withFs(
          {
            renameSync(from, to) {
              if (String(to) !== store.file) return renameSync.call(fs, from, to);
              throw Object.assign(new Error('injected rename failure'), { code: 'EIO' });
            },
          },
          () => assert.rejects(store.write(), /injected rename failure/, store.name),
        );
        assert.deepEqual(fs.readFileSync(store.file), before, store.name);
        const siblings = fs.readdirSync(path.dirname(store.file));
        assert.deepEqual(
          siblings.filter(name => name.endsWith('.tmp')),
          [],
          store.name,
        );
      }
    },
  );

  // The four gateway stores set a mode before Phase 3, so a volume that refuses chmod (EPERM on a
  // CIFS mount owned by another uid) still fails their writes, and now nothing is written.
  it(
    'Scenario: Given each gateway store already written on a POSIX platform, when the volume ' +
      'refuses chmod on a later write, then the error surfaces, the store file is unchanged and ' +
      'no temporary file remains',
    async t => {
      const root = temporaryDirectory(t, 'threatlint-core-chmod-');
      for (const store of gatewayStores(root)) {
        await store.write();
        const before = fs.readFileSync(store.file);
        const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
        Object.defineProperty(process, 'platform', { ...descriptor, value: 'linux' });
        try {
          await withFs(
            {
              chmodSync() {
                throw Object.assign(new Error('injected chmod failure'), { code: 'EPERM' });
              },
            },
            () => assert.rejects(store.write(), /injected chmod failure/, store.name),
          );
        } finally {
          Object.defineProperty(process, 'platform', descriptor);
        }
        assert.deepEqual(fs.readFileSync(store.file), before, store.name);
        const siblings = fs.readdirSync(path.dirname(store.file));
        assert.deepEqual(
          siblings.filter(name => name.endsWith('.tmp')),
          [],
          store.name,
        );
      }
    },
  );

  it(
    'Scenario: Given every gateway store written once on POSIX, when file modes are read, then ' +
      'each is owner read-write only',
    { skip: process.platform === 'win32' && 'POSIX file modes are not enforced on Windows' },
    async t => {
      const root = temporaryDirectory(t, 'threatlint-core-modes-');
      // Exact: each store creates its file with flag wx and mode 0o600. A cleared umask shows the
      // mode comes from that open call, not from the runner's umask.
      const previous = process.umask(0o000);
      t.after(() => process.umask(previous));
      for (const store of gatewayStores(root)) {
        await store.write();
        assert.equal(fs.statSync(store.file).mode & 0o777, 0o600, store.file);
      }
    },
  );
});

describe('Feature: session tokens are stored only as SHA-256 hashes', () => {
  it(
    'Scenario: Given an established session, when the identity store is read, then it holds ' +
      'the SHA-256 hex of the cookie token and the token still authenticates',
    t => {
      const root = temporaryDirectory(t, 'threatlint-core-token-');
      const auth = createAuth({ directory: root });
      const expiresAt = Date.now() + 60_000;
      const result = auth.establish({ issuer: ISSUER, subject: 'github|alice', expiresAt });
      const raw = fs.readFileSync(path.join(root, 'identities.json'), 'utf8');
      const stored = JSON.parse(raw).sessions;
      const expected = crypto.createHash('sha256').update(result.token).digest('hex');
      assert.deepEqual(
        stored.map(session => session.tokenHash),
        [expected],
      );
      assert.equal(raw.includes(result.token), false);
      const cookie = `threatlint_session=${result.token}`;
      const restored = createAuth({ directory: root });
      assert.equal(restored.authenticate({ headers: { cookie } }).tokenHash, expected);
    },
  );
});

describe('Feature: profile workers keep the Windows variables a CLI needs', () => {
  it(
    'Scenario: Given a Windows parent environment, when a profile environment is built, then ' +
      'Path, SYSTEMROOT, WINDIR, COMSPEC, PATHEXT and Program Files survive',
    t => {
      const home = temporaryDirectory(t, 'threatlint-core-env-');
      const parent = {
        Path: 'C:\\Windows\\System32',
        SYSTEMROOT: 'C:\\Windows',
        WINDIR: 'C:\\Windows',
        COMSPEC: 'C:\\Windows\\System32\\cmd.exe',
        PATHEXT: '.COM;.EXE;.BAT;.CMD',
        ProgramFiles: 'C:\\Program Files',
        'ProgramFiles(x86)': 'C:\\Program Files (x86)',
      };
      const env = profileEnvironment(home, parent);
      for (const [name, value] of Object.entries(parent)) assert.equal(env[name], value, name);
    },
  );
});

function fakeChild() {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.exitCode = null;
  child.signalCode = null;
  return child;
}

describe('Feature: the worker token never appears in command arguments or saved files', () => {
  it(
    'Scenario: Given a Docker profile runtime, when a worker starts and stops, then its ' +
      'token reaches the container only over stdin, the readiness probe uses the internal Host ' +
      'and every docker call hides its window',
    async t => {
      const root = temporaryDirectory(t, 'threatlint-core-docker-');
      const probes = [];
      const ready = http.createServer((req, res) => {
        probes.push({ url: req.url, headers: req.headers });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('[]');
      });
      await new Promise(resolve => ready.listen(0, '127.0.0.1', resolve));
      t.after(() => new Promise(resolve => ready.close(resolve)));
      const calls = [];
      const stdin = [];
      let container;
      const execFile = (command, args, options, callback) => {
        calls.push({ kind: 'exec', command, args, options });
        const stdout = args[0] === 'port' ? `127.0.0.1:${ready.address().port}\n` : '';
        callback(null, { stdout, stderr: '' });
      };
      const spawn = (command, args, options) => {
        calls.push({ kind: 'spawn', command, args, options });
        container = fakeChild();
        container.stdin = new Writable({
          write(chunk, _encoding, done) {
            stdin.push(chunk.toString('utf8'));
            done();
          },
        });
        container.kill = () => true;
        return container;
      };
      const { createProfileWorkers } = loadWithChildProcess(PROFILE_WORKERS, { execFile, spawn });
      const workers = createProfileWorkers({
        directory: root,
        mode: 'docker',
        namespace: 'core-test',
        sweepIntervalMs: 0,
        recoverRuntime: async () => {},
      });
      t.after(() => workers.close());
      const { worker, release } = await workers.acquire({ id: crypto.randomUUID() });
      release();
      assert.match(worker.token, /^[0-9a-f]{64}$/);
      assert.equal(worker.workerPort, 3000);
      assert.deepEqual(stdin, [`${JSON.stringify({ token: worker.token })}\n`]);
      for (const call of calls) {
        assert.equal(JSON.stringify(call.args).includes(worker.token), false, call.args.join(' '));
        assert.equal(call.options.windowsHide, true, call.args.join(' '));
      }
      assert.equal(calls.filter(call => call.kind === 'spawn').length, 1);
      assert.equal(probes.length, 1);
      assert.equal(probes[0].url, '/api/agents');
      assert.equal(probes[0].headers.host, '127.0.0.1:3000');
      assert.equal(probes[0].headers['x-threatlint-worker'], worker.token);
      for (const file of filesUnder(root)) {
        assert.equal(fs.readFileSync(file, 'utf8').includes(worker.token), false, file);
      }
      const started = calls.length;
      await workers.close();
      const stops = calls.slice(started).map(call => call.args.slice(0, 2).join(' '));
      assert.deepEqual(stops, ['rm --force', 'network rm']);
      for (const call of calls) {
        assert.equal(JSON.stringify(call.args).includes(worker.token), false, call.args.join(' '));
        assert.equal(call.options.windowsHide, true, call.args.join(' '));
      }
    },
  );

  it(
    'Scenario: Given a process profile runtime, when a worker starts, then its token reaches ' +
      'the fork only through the environment, with no arguments, a hidden window and no shared ' +
      'output',
    async t => {
      const root = temporaryDirectory(t, 'threatlint-core-fork-');
      const forks = [];
      const fork = (entry, args, options) => {
        const child = fakeChild();
        child.send = (message, done) => {
          if (message?.action === 'close') {
            child.exitCode = 0;
            setImmediate(() => child.emit('exit', 0));
          }
          done?.();
          return true;
        };
        child.kill = () => true;
        forks.push({ entry, args, options });
        setImmediate(() => child.emit('message', { type: 'ready', port: 45678 }));
        return child;
      };
      const { createProfileWorkers } = loadWithChildProcess(PROFILE_WORKERS, { fork });
      const workers = createProfileWorkers({
        directory: root,
        mode: 'process',
        sweepIntervalMs: 0,
      });
      t.after(() => workers.close());
      const { worker, release } = await workers.acquire({ id: crypto.randomUUID() });
      release();
      assert.equal(forks.length, 1);
      const [{ entry, args, options }] = forks;
      assert.equal(path.basename(entry), 'profile-worker.cjs');
      assert.deepEqual(args, []);
      assert.deepEqual(options.execArgv, []);
      assert.equal(options.windowsHide, true);
      // silent keeps worker stdout and stderr out of the gateway's own output.
      assert.equal(options.silent, true);
      assert.equal(options.env.THREATLINT_WORKER_TOKEN, worker.token);
      assert.equal(options.env.THREATLINT_PROFILE_WORKER, '1');
      assert.equal(worker.port, 45678);
      for (const file of filesUnder(root)) {
        assert.equal(fs.readFileSync(file, 'utf8').includes(worker.token), false, file);
      }
    },
  );
});

describe('Feature: cancelling AWS sign-in stops the whole process tree', () => {
  const PID = 424242;

  function settings() {
    const parameters = Object.fromEntries(FIELDS.map(field => [field.key, '']));
    return {
      profile: 'fixture',
      region: 'us-east-2',
      autoLoad: false,
      parameters: { ...parameters, OPENAI_API_KEY: '/fixture/key' },
    };
  }

  /**
   * Starts a sign-in as if on `platform` and ends it with `end` ('cancel' or 'close'). The module's
   * own spawn and process.kill are recording fakes, so nothing real is started or signalled. By
   * default the sign-in child comes from the module's own spawn, as in the product, and every later
   * call to that spawn is the tree kill. With standIn the caller supplies spawnImpl, as a test does.
   * taskkillFails makes the tree kill emit 'error'; groupSignalFails makes process.kill throw.
   */
  async function endSignIn(
    t,
    platform,
    { standIn = false, end = 'cancel', taskkillFails = false, groupSignalFails = false } = {},
  ) {
    const directory = temporaryDirectory(t, 'threatlint-core-aws-');
    withEnvironment(t, { THREATLINT_HOME: directory });
    const spawned = [];
    const treeKills = [];
    const signals = [];
    const originalKills = [];
    let child;
    const startSignIn = (command, args, options) => {
      spawned.push({ command, args, options });
      child = fakeChild();
      child.pid = PID;
      child.kill = signal => {
        originalKills.push(signal);
        return true;
      };
      return child;
    };
    const spawn = (command, args, options) => {
      if (!standIn && !child) return startSignIn(command, args, options);
      treeKills.push({ command, args, options });
      const taskkill = new EventEmitter();
      if (taskkillFails) setImmediate(() => taskkill.emit('error', new Error('spawn ENOENT')));
      return taskkill;
    };
    const { createAwsParameters } = loadWithChildProcess(AWS_PARAMETERS, { spawn });
    const manager = createAwsParameters({
      directory,
      env: { SystemRoot: 'C:\\Windows' },
      python: 'python-fixture',
      pythonPath: directory,
      cli: async () => ({ code: 1, stdout: '' }),
      readParameters: async () => ({}),
      ...(standIn ? { spawnImpl: startSignIn } : {}),
    });
    t.after(() => manager.close());
    manager.save(settings());
    const platformDescriptor = Object.getOwnPropertyDescriptor(process, 'platform');
    const realKill = process.kill;
    Object.defineProperty(process, 'platform', { ...platformDescriptor, value: platform });
    process.kill = (pid, signal) => {
      signals.push([pid, signal]);
      if (groupSignalFails) throw Object.assign(new Error('kill ESRCH'), { code: 'ESRCH' });
      return true;
    };
    try {
      manager.login({});
      if (end === 'close') manager.close();
      else manager.cancel();
      // A failed taskkill reports its error on the next turn; wait for it while the fakes hold.
      if (taskkillFails) await new Promise(resolve => setImmediate(resolve));
      // Close settles the run and clears the escalation timer before the fakes are removed.
      child.emit('close', null);
    } finally {
      process.kill = realKill;
      Object.defineProperty(process, 'platform', platformDescriptor);
    }
    if (end === 'cancel') assert.equal(manager.view().state, 'cancelled');
    return { spawned, treeKills, signals, originalKills };
  }

  it(
    'Scenario: Given POSIX, when sign-in is cancelled, then the detached process group is ' +
      'signalled rather than only the Python child',
    async t => {
      const result = await endSignIn(t, 'linux');
      assert.equal(result.spawned[0].options.detached, true);
      assert.equal(result.spawned[0].options.windowsHide, true);
      assert.deepEqual(result.signals, [[-PID, 'SIGTERM']]);
      assert.deepEqual(result.treeKills, []);
      assert.deepEqual(result.originalKills, []);
    },
  );

  it(
    'Scenario: Given Windows, when sign-in is cancelled, then taskkill ends the whole tree with ' +
      '/T /F from SystemRoot and a hidden window',
    async t => {
      const result = await endSignIn(t, 'win32');
      assert.equal(result.spawned[0].options.detached, false);
      assert.equal(result.spawned[0].options.windowsHide, true);
      assert.deepEqual(result.treeKills, [
        {
          command: 'C:\\Windows\\System32\\taskkill.exe',
          args: ['/PID', String(PID), '/T', '/F'],
          options: { windowsHide: true, stdio: 'ignore' },
        },
      ]);
      assert.deepEqual(result.signals, []);
      assert.deepEqual(result.originalKills, []);
    },
  );

  it(
    'Scenario: Given POSIX or Windows, when the manager closes during sign-in, then the same ' +
      'group signal or taskkill ends the tree',
    async t => {
      const posix = await endSignIn(t, 'linux', { end: 'close' });
      assert.deepEqual(posix.signals, [[-PID, 'SIGTERM']]);
      assert.deepEqual(posix.treeKills, []);
      assert.deepEqual(posix.originalKills, []);
      const windows = await endSignIn(t, 'win32', { end: 'close' });
      assert.deepEqual(
        windows.treeKills.map(kill => [kill.command, kill.args]),
        [['C:\\Windows\\System32\\taskkill.exe', ['/PID', String(PID), '/T', '/F']]],
      );
      assert.deepEqual(windows.signals, []);
      assert.deepEqual(windows.originalKills, []);
    },
  );

  it(
    'Scenario: Given the group signal throws on POSIX or taskkill cannot start on Windows, when ' +
      "sign-in is cancelled, then the child's own kill is the fallback",
    async t => {
      const posix = await endSignIn(t, 'linux', { groupSignalFails: true });
      assert.deepEqual(posix.signals, [[-PID, 'SIGTERM']]);
      assert.deepEqual(posix.originalKills, ['SIGTERM']);
      const windows = await endSignIn(t, 'win32', { taskkillFails: true });
      assert.equal(windows.treeKills.length, 1);
      assert.deepEqual(windows.originalKills, ['SIGTERM']);
    },
  );

  for (const platform of ['linux', 'win32']) {
    for (const end of ['cancel', 'close']) {
      it(
        `Scenario: Given a test's own spawnImpl whose stand-in child has a process id, when ` +
          `sign-in ends by ${end} on ${platform}, then only the stand-in's own kill is called ` +
          'and no process group is signalled and no taskkill is started',
        async t => {
          const result = await endSignIn(t, platform, { standIn: true, end });
          assert.equal(result.spawned.length, 1);
          assert.deepEqual(result.originalKills, ['SIGTERM']);
          assert.deepEqual(result.signals, []);
          assert.deepEqual(result.treeKills, []);
        },
      );
    }
  }
});
