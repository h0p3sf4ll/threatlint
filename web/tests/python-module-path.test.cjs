'use strict';

/**
 * Feature: a Workbench Python child does not import modules from its working folder.
 *
 * A Python started with -c or -m puts its working folder first on sys.path. The Workbench starts
 * every such child without a cwd, so the child's working folder is the folder the Workbench itself
 * was started from (a repository, when an MCP client or a developer starts it there). Each scenario
 * captures one start through its seam, where nothing real starts, and checks that it leaves cwd
 * unset. It then runs the real interpreter with the captured interpreter options (everything
 * before -c or -m) and environment, in this test's own temporary folder standing in for the
 * inherited one, and asks it to import a made-up tl_probe_<hex> module placed there. The
 * child-process guard allows exactly that probe (helpers/no-child-process.cjs).
 *
 * -P leaves out only the folder Python itself would put first. An empty or relative entry in the
 * PYTHONPATH a child inherits names its working folder too (Python makes every entry absolute
 * against it), so the second feature gives the Workbench such a PYTHONPATH (set on process.env for
 * one scenario and restored after it) and starts the same children again.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { interpreterOnPath } = require('./helpers/test-python.cjs');

const INTERPRETER = process.env.THREATLINT_PYTHON || interpreterOnPath();
const SKIP = !INTERPRETER && 'no Python interpreter on PATH: these pins run a real one';
const saved = process.env.THREATLINT_PYTHON;

before(() => {
  if (!INTERPRETER) return;
  require('./helpers/no-child-process.cjs').permit(['python']);
  // Every start below reads python() at call time; it must not probe PATH (that is its own pin).
  process.env.THREATLINT_PYTHON = INTERPRETER;
});
after(() => {
  if (saved === undefined) delete process.env.THREATLINT_PYTHON;
  else process.env.THREATLINT_PYTHON = saved;
});

function temporary(t, prefix) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  return folder;
}

function fakeChild() {
  const child = new EventEmitter();
  child.pid = 4242;
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.kill = () => {
    setImmediate(() => child.emit('close', 1));
    return true;
  };
  return child;
}

/** A fake spawn that records each start as { file, args, options } and closes it with code. */
function recorder(code = 0) {
  const starts = [];
  const spawnImpl = (file, args, options = {}) => {
    starts.push({ file, args, options });
    const child = fakeChild();
    setImmediate(() => child.emit('close', code));
    return child;
  };
  return { starts, spawnImpl };
}

/** A fresh copy of a module (its own cached state), leaving the shared copy in place. */
function fresh(specifier) {
  const resolved = require.resolve(specifier);
  const cached = require.cache[resolved];
  delete require.cache[resolved];
  try {
    return require(resolved);
  } finally {
    if (cached) require.cache[resolved] = cached;
    else delete require.cache[resolved];
  }
}

/** A fresh copy of a module, loaded while child_process[name] is replaced (it is read at load). */
function loadWith(specifier, name, replacement) {
  const original = childProcess[name];
  childProcess[name] = replacement;
  try {
    return fresh(specifier);
  } finally {
    childProcess[name] = original;
  }
}

/** Runs the real interpreter as the start would, with code in place of its -c or -m. */
function replay(start, code, folder) {
  const at = start.args.findIndex(arg => arg === '-c' || arg === '-m');
  assert.ok(at >= 0, `the child starts Python with -c or -m: ${start.args.slice(0, 3).join(' ')}`);
  return childProcess.spawnSync(INTERPRETER, [...start.args.slice(0, at), '-c', code], {
    cwd: folder,
    env: { ...process.env, ...start.options.env },
    encoding: 'utf8',
    timeout: 60_000,
    windowsHide: true,
  });
}

/** A made-up module, tl_probe_<12 hex>.py, in a new temporary folder of this test. */
function plantProbe(t) {
  const folder = temporary(t, 'threatlint-module-path-');
  const name = `tl_probe_${crypto.randomBytes(6).toString('hex')}`;
  fs.writeFileSync(path.join(folder, `${name}.py`), '');
  return { folder, name };
}

/**
 * The start leaves cwd unset (the Workbench's own folder), and the interpreter, started with the
 * same options (-P), does not find the made-up module in that folder.
 */
function assertIgnoresWorkingFolder(t, start) {
  assert.equal(start.options.cwd, undefined, 'the child inherits the Workbench folder');
  const { folder, name } = plantProbe(t);
  const result = replay(start, `import ${name}; print(${name}.__file__)`, folder);
  assert.notEqual(result.status, 0, 'the made-up module in the working folder was imported');
  assert.match(result.stderr, new RegExp(`ModuleNotFoundError: No module named '${name}'`));
}

const sameFile = (a, b) => {
  const left = fs.realpathSync(a);
  const right = fs.realpathSync(b);
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
};

/**
 * One start of each Workbench Python child through its seam, where nothing real starts: each
 * resolves to the recorded { file, args, options }.
 */
const START = {
  keyringProbe(t) {
    // A fresh launcher: python() caches its choice per module instance.
    const launcher = fresh('../lib/python-cli.cjs');
    const bin = path.join(os.tmpdir(), 'threatlint-made-up-bin');
    const candidate = path.join(bin, process.platform === 'win32' ? 'python.exe' : 'python3');
    const starts = [];
    t.mock.method(fs, 'existsSync', file => file === candidate);
    t.mock.method(childProcess, 'spawnSync', (file, args, options = {}) => {
      starts.push({ file, args, options });
      return { status: 0, stdout: '0\n' };
    });
    const previousPath = process.env.PATH;
    process.env.PATH = bin;
    delete process.env.THREATLINT_PYTHON;
    let chosen;
    try {
      chosen = launcher.python();
    } finally {
      process.env.PATH = previousPath;
      process.env.THREATLINT_PYTHON = INTERPRETER;
      t.mock.restoreAll();
    }
    assert.equal(chosen, candidate);
    assert.equal(starts.length, 1);
    assert.equal(starts[0].file, candidate);
    return starts[0];
  },

  async runCli() {
    const { runCli } = require('../lib/python-cli.cjs');
    const { starts, spawnImpl } = recorder();
    await runCli(['setup', '--check', '--json'], { spawnImpl });
    assert.equal(starts.length, 1);
    return starts[0];
  },

  async sidekick() {
    const { starts, spawnImpl } = recorder(1);
    const { registerSidekickRoutes } = loadWith('../lib/routes/sidekick.cjs', 'spawn', spawnImpl);
    const routes = new Map();
    const app = {
      get: (route, handler) => routes.set(`GET ${route}`, handler),
      post: (route, handler) => routes.set(`POST ${route}`, handler),
      delete: (route, handler) => routes.set(`DELETE ${route}`, handler),
    };
    registerSidekickRoutes(app);
    const res = new Proxy({}, { get: (target, key) => (key === 'then' ? undefined : () => res) });
    await routes.get('GET /api/sidekick/orgs')({ query: {}, params: {}, body: {} }, res);
    assert.equal(starts.length, 1);
    return starts[0];
  },

  async semgrepEngine() {
    const starts = [];
    const execFile = (file, args, options, callback) => {
      starts.push({ file, args, options });
      callback(null, { stdout: JSON.stringify({ cli_version: null }), stderr: '' });
    };
    const engine = loadWith('../lib/semgrep-engine.cjs', 'execFile', execFile);
    const value = await engine.status();
    assert.equal(value.descriptor, 'Semgrep is not installed on this runner');
    assert.equal(starts.length, 1);
    return starts[0];
  },

  async runtimeSandbox(t) {
    const repo = temporary(t, 'threatlint-module-path-repo-');
    const { starts, spawnImpl } = recorder();
    const { createSandboxRuntime } = require('../lib/runtime-sandbox.cjs');
    const runtime = createSandboxRuntime({
      live: {
        active: false,
        start: () => ({ id: 'live' }),
        get: () => {
          throw new Error('Scan not found');
        },
        cancel: () => true,
        exportScan: () => ({}),
      },
      store: { sessions: new Map([['ws', { id: 'ws', repoPath: repo }]]) },
      spawnImpl,
      resolveSource: async () => {
        throw new Error('resolveSource is not used here');
      },
    });
    await runtime.start({
      source: { workspaceId: 'ws', confirmBuild: true },
      authorization: { confirmed: true, reason: 'owned synthetic sandbox' },
      paths: ['/'],
      auth: { type: 'bearer', token: 'synthetic-token' },
      limits: { maxRequests: 10 },
    });
    assert.equal(starts.length, 1);
    return starts[0];
  },

  async shellFleet() {
    const { spawnCli } = require('../lib/two-shell-fleet.cjs');
    const { starts, spawnImpl } = recorder();
    await spawnCli(['detect-xshell', 'fleet'], { env: {}, spawnImpl });
    assert.equal(starts.length, 1);
    return starts[0];
  },

  awsSignIn(t) {
    const { createAwsParameters, FIELDS } = require('../lib/aws-parameters.cjs');
    const directory = temporary(t, 'threatlint-module-path-aws-');
    const starts = [];
    const manager = createAwsParameters({
      directory,
      env: { ...process.env },
      cli: async () => ({ code: 0, stdout: '{}' }),
      spawnImpl: (file, args, options) => {
        starts.push({ file, args, options });
        return fakeChild();
      },
      readParameters: async () => ({}),
    });
    t.after(() => manager.close());
    manager.save({
      profile: 'fixture',
      region: 'us-east-2',
      autoLoad: false,
      parameters: {
        ...Object.fromEntries(FIELDS.map(field => [field.key, ''])),
        OPENAI_API_KEY: '/fixture/key',
      },
    });
    manager.login();
    assert.equal(starts.length, 1);
    return starts[0];
  },
};

describe(
  'Feature: a Workbench Python child does not import from its working folder',
  { skip: SKIP },
  () => {
    it('Scenario: Given no THREATLINT_PYTHON, when python() probes a PATH interpreter for keyring, then the probe does not import a made-up module from the working folder', t => {
      assertIgnoresWorkingFolder(t, START.keyringProbe(t));
    });

    it('Scenario: Given runCli, when the CLI child starts, then it does not import a made-up module from the working folder', async t => {
      assertIgnoresWorkingFolder(t, await START.runCli());
    });

    it('Scenario: Given a Sidekick read, when its CLI child starts, then it does not import a made-up module from the working folder', async t => {
      assertIgnoresWorkingFolder(t, await START.sidekick());
    });

    it('Scenario: Given the Semgrep engine status, when its first Python child starts, then it does not import a made-up module from the working folder', async t => {
      assertIgnoresWorkingFolder(t, await START.semgrepEngine());
    });

    it('Scenario: Given an isolated runtime scan, when its bridge child starts, then it does not import a made-up module from the working folder', async t => {
      assertIgnoresWorkingFolder(t, await START.runtimeSandbox(t));
    });

    it('Scenario: Given the *-Shell fleet collector with no command, when its CLI child starts, then it does not import a made-up module from the working folder', async t => {
      assertIgnoresWorkingFolder(t, await START.shellFleet());
    });

    it('Scenario: Given AWS sign-in with no interpreter configured, when its CLI child starts, then it does not import a made-up module from the working folder', t => {
      assertIgnoresWorkingFolder(t, START.awsSignIn(t));
    });
  },
);

/**
 * Gives the Workbench a PYTHONPATH of `entries` (an absolute folder of this test after them) for
 * the rest of the scenario, and returns that folder.
 */
function userPythonPath(t, entries) {
  const other = temporary(t, 'threatlint-module-path-other-');
  const previous = process.env.PYTHONPATH;
  process.env.PYTHONPATH = [...entries, other].join(path.delimiter);
  t.after(() => {
    if (previous === undefined) delete process.env.PYTHONPATH;
    else process.env.PYTHONPATH = previous;
  });
  return other;
}

describe(
  'Feature: a Workbench Python child ignores PYTHONPATH entries that name its working folder',
  { skip: SKIP },
  () => {
    for (const [label, start] of [
      ['python() probes a PATH interpreter for keyring', START.keyringProbe],
      ['runCli starts the CLI child', START.runCli],
      ['a Sidekick read starts its CLI child', START.sidekick],
      ['the Semgrep engine status starts its first Python child', START.semgrepEngine],
      ['an isolated runtime scan starts its bridge child', START.runtimeSandbox],
      ['the *-Shell fleet collector starts its CLI child', START.shellFleet],
      ['AWS sign-in starts its CLI child', START.awsSignIn],
    ]) {
      it(`Scenario: Given a PYTHONPATH with an empty entry, when ${label}, then the child does not import a made-up module from the working folder`, async t => {
        userPythonPath(t, ['']);
        assertIgnoresWorkingFolder(t, await start(t));
      });
    }

    it('Scenario: Given a PYTHONPATH with a "." entry, when runCli starts the CLI child, then the child does not import a made-up module from the working folder', async t => {
      userPythonPath(t, ['.']);
      assertIgnoresWorkingFolder(t, await START.runCli());
    });

    it('Scenario: Given a PYTHONPATH with an empty entry and an absolute folder, when runCli starts the CLI child, then a module in that absolute folder is still imported', async t => {
      const other = userPythonPath(t, ['']);
      const name = `tl_probe_${crypto.randomBytes(6).toString('hex')}`;
      fs.writeFileSync(path.join(other, `${name}.py`), '');
      const folder = temporary(t, 'threatlint-module-path-');
      const result = replay(
        await START.runCli(),
        `import ${name}; print(${name}.__file__)`,
        folder,
      );
      assert.equal(result.status, 0, result.stderr);
      assert.ok(sameFile(result.stdout.trim(), path.join(other, `${name}.py`)), result.stdout);
    });
  },
);

describe(
  'Feature: a Workbench Python child finds the package through PYTHONPATH',
  { skip: SKIP },
  () => {
    it('Scenario: Given runCli in development, when its child imports threatlint from an unrelated working folder, then the package comes from the repository src folder on PYTHONPATH', async t => {
      const launcher = require('../lib/python-cli.cjs');
      const { starts, spawnImpl } = recorder();
      await launcher.runCli(['--version'], { spawnImpl });
      const folder = temporary(t, 'threatlint-module-path-dev-');
      const result = replay(starts[0], 'import threatlint; print(threatlint.__file__)', folder);
      assert.equal(result.status, 0, result.stderr);
      const expected = path.join(launcher.pythonPath(), 'threatlint', '__init__.py');
      assert.ok(sameFile(result.stdout.trim(), expected), `threatlint came from ${result.stdout}`);
    });
  },
);

/**
 * One save of the report writer with its default PDF converter, through its execFile seam where
 * nothing real starts, in a store of this test's own temporary folder.
 */
async function startPdfConversion(t) {
  const starts = [];
  const execFile = (file, args, options, callback) => {
    starts.push({ file, args, options });
    callback(null, { stdout: '', stderr: '' });
  };
  const { createReportWriter } = loadWith('../lib/report-writer.cjs', 'execFile', execFile);
  const { createStore } = require('../lib/store.cjs');
  const store = createStore(temporary(t, 'threatlint-module-path-store-'));
  const sessionId = store.create(store.directory);
  await createReportWriter(store).save(
    'appsec-fp-reviewer',
    '# Finding Review\n\nSynthetic.\n',
    sessionId,
  );
  assert.equal(starts.length, 1);
  return starts[0];
}

/**
 * Runs the real interpreter with the PDF conversion's interpreter options and environment (the
 * inherited one when the start passes none), in `folder` standing in for the Workbench's own
 * working folder, with -P -c code in place of md_to_pdf.py. A script child puts the script's own
 * folder first on sys.path (data/scripts), never its working folder, and -P leaves out the folder
 * Python would put first, so whatever the probe finds in the working folder reaches it through
 * PYTHONPATH alone, as it would reach the converter. The child-process guard allows that probe
 * and no other script.
 */
function replayScript(start, code, folder) {
  const at = start.args.findIndex(arg => path.basename(arg) === 'md_to_pdf.py');
  assert.ok(at >= 0, 'the conversion starts Python with the md_to_pdf.py script');
  return childProcess.spawnSync(INTERPRETER, [...start.args.slice(0, at), '-P', '-c', code], {
    cwd: folder,
    env: start.options.env || process.env,
    encoding: 'utf8',
    timeout: 60_000,
    windowsHide: true,
  });
}

describe(
  'Feature: the report writer PDF conversion ignores PYTHONPATH entries that name its working folder',
  { skip: SKIP },
  () => {
    for (const [label, entry] of [
      ['an empty entry', ''],
      ['a "." entry', '.'],
    ]) {
      it(`Scenario: Given a PYTHONPATH with ${label}, when the report writer converts a report to PDF, then the converter does not import a made-up module from the working folder`, async t => {
        userPythonPath(t, [entry]);
        const start = await startPdfConversion(t);
        assert.equal(start.options.cwd, undefined, 'the converter inherits the Workbench folder');
        const { folder, name } = plantProbe(t);
        const result = replayScript(start, `import ${name}; print(${name}.__file__)`, folder);
        assert.notEqual(result.status, 0, 'the made-up module in the working folder was imported');
        assert.match(result.stderr, new RegExp(`ModuleNotFoundError: No module named '${name}'`));
      });
    }

    it('Scenario: Given a PYTHONPATH with an empty entry and an absolute folder, when the report writer converts a report to PDF, then a module in that absolute folder is still imported', async t => {
      const other = userPythonPath(t, ['']);
      const name = `tl_probe_${crypto.randomBytes(6).toString('hex')}`;
      fs.writeFileSync(path.join(other, `${name}.py`), '');
      const folder = temporary(t, 'threatlint-module-path-');
      const result = replayScript(
        await startPdfConversion(t),
        `import ${name}; print(${name}.__file__)`,
        folder,
      );
      assert.equal(result.status, 0, result.stderr);
      assert.ok(sameFile(result.stdout.trim(), path.join(other, `${name}.py`)), result.stdout);
    });
  },
);
