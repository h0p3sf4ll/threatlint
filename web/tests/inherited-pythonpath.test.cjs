'use strict';

/**
 * Feature: a program the Workbench starts by name gets no PYTHONPATH entry that names its working
 * folder.
 *
 * Python makes every PYTHONPATH entry absolute against the working folder of the process that
 * reads it, so an empty entry (a leading, doubled or trailing separator, as setx leaves them) or a
 * relative one such as "." names that folder. The Workbench's own Python children get a filtered
 * value (python-module-path.test.cjs), but a program it starts by name inherits the variable, and
 * semgrep and aws are Python console scripts where pip, pipx or brew installed them: started with
 * the Workbench's working folder, such a program would import a sitecustomize.py or a package of
 * its own name from there.
 *
 * Each scenario starts a fresh node child, standing in for a Workbench entry point: it loads
 * web/lib/program-search.cjs first, as every entry point does, then replaces
 * child_process.execFile with a recorder (nothing real starts: the guard also refuses semgrep and
 * aws by name), loads the module under test and reports the PYTHONPATH each recorded start would
 * give its child (its own env, or the inherited process.env when it passes none).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const LIB = path.join(ROOT, 'web', 'lib');
const PROGRAM_SEARCH = path.join(LIB, 'program-search.cjs');
const ABSOLUTE = path.join(os.tmpdir(), 'made-up-threatlint-python-folder');

/** The whole PYTHONPATH value from entries. */
const joined = entries => entries.join(path.delimiter);

/**
 * Runs `body` (the statements of an async function) in a fresh node child that loads
 * program-search.cjs first, with PYTHONPATH set to `value` (removed when undefined) and a private
 * Threatlint home. Returns { loaded, starts }: PYTHONPATH after the load (null when unset), and
 * for each recorded execFile start its program and the PYTHONPATH its child gets.
 */
function workbenchChild(t, value, body, { cwd = os.tmpdir() } = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-inherited-pythonpath-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true, maxRetries: 10 }));
  const env = { ...process.env, THREATLINT_HOME: home, THREATLINT_STATE_DIR: home };
  for (const key of Object.keys(env)) {
    if (key.toUpperCase() === 'PYTHONPATH') delete env[key];
  }
  if (value !== undefined) env.PYTHONPATH = value;
  const code = `
    require(${JSON.stringify(PROGRAM_SEARCH)});
    const pythonPathOf = env => {
      const key = Object.keys(env).find(name =>
        process.platform === 'win32' ? name.toUpperCase() === 'PYTHONPATH' : name === 'PYTHONPATH');
      return key === undefined ? null : env[key];
    };
    const loaded = pythonPathOf(process.env);
    const childProcess = require('node:child_process');
    const starts = [];
    childProcess.execFile = (file, args, options, callback) => {
      const done = typeof options === 'function' ? options : callback;
      const own = options && typeof options === 'object' && options.env;
      starts.push({ file, pythonPath: pythonPathOf(own || process.env) });
      setImmediate(() => done(null, { stdout: '{"Parameters":[]}', stderr: '' }));
      return { on() {} };
    };
    (async () => {
      ${body}
      console.log(JSON.stringify({ loaded, starts }));
    })().catch(error => {
      console.error(error);
      process.exit(3);
    });
  `;
  const child = spawnSync(process.execPath, ['-e', code], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: 60_000,
    windowsHide: true,
  });
  assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
  return JSON.parse(child.stdout.trim().split('\n').at(-1));
}

const SEMGREP = `await require(${JSON.stringify(path.join(LIB, 'semgrep-preflight.cjs'))}).semgrepVersion();`;
const AWS = `await require(${JSON.stringify(path.join(LIB, 'parameter-store.cjs'))})
  .readParameters(['/made/up/name'], { region: 'us-east-1', profile: null });`;

const CHILDREN = [
  ['the Semgrep preflight starts semgrep --version', SEMGREP, 'semgrep'],
  ['a Parameter Store read starts aws', AWS, 'aws'],
];

describe('Feature: a program the Workbench starts by name and its inherited PYTHONPATH', () => {
  for (const [label, body, program] of CHILDREN) {
    it(`Scenario: Given a PYTHONPATH with an empty entry, an absolute folder and ".", when ${label}, then the child gets the absolute folder only`, t => {
      const { loaded, starts } = workbenchChild(t, joined(['', ABSOLUTE, '.']), body);
      assert.equal(loaded, ABSOLUTE);
      assert.deepEqual(starts, [{ file: program, pythonPath: ABSOLUTE }]);
    });

    it(`Scenario: Given a PYTHONPATH with only an empty and a relative entry, when ${label}, then the child gets no PYTHONPATH`, t => {
      const { loaded, starts } = workbenchChild(t, joined(['', 'lib', '']), body);
      assert.equal(loaded, null);
      assert.deepEqual(starts, [{ file: program, pythonPath: null }]);
    });

    it(`Scenario: Given a PYTHONPATH of absolute folders only, when ${label}, then the child gets it unchanged`, t => {
      const value = joined([ABSOLUTE, path.join(ABSOLUTE, 'second')]);
      const { loaded, starts } = workbenchChild(t, value, body);
      assert.equal(loaded, value);
      assert.deepEqual(starts, [{ file: program, pythonPath: value }]);
    });

    it(`Scenario: Given no PYTHONPATH, when ${label}, then the child gets none`, t => {
      const { loaded, starts } = workbenchChild(t, undefined, body);
      assert.equal(loaded, null);
      assert.deepEqual(starts, [{ file: program, pythonPath: null }]);
    });
  }
});

describe('Feature: a development checkout finds the package whatever PYTHONPATH the Workbench was given', () => {
  it('Scenario: Given the Workbench started in the checkout with the relative PYTHONPATH src, when runCli starts the CLI, then its child gets the absolute src folder of the checkout first and no relative entry', t => {
    const body = `
      const { EventEmitter } = require('node:events');
      const { PassThrough } = require('node:stream');
      process.env.THREATLINT_PYTHON = ${JSON.stringify(path.join(ABSOLUTE, 'python'))};
      const launcher = require(${JSON.stringify(path.join(LIB, 'python-cli.cjs'))});
      const spawnImpl = (file, args, options) => {
        starts.push({ file: 'python', pythonPath: options.env.PYTHONPATH, root: launcher.pythonPath() });
        const child = new EventEmitter();
        child.stdin = new PassThrough();
        child.stdout = new PassThrough();
        child.stderr = new PassThrough();
        child.kill = () => true;
        setImmediate(() => child.emit('close', 0));
        return child;
      };
      await launcher.runCli(['--version'], { spawnImpl });
    `;
    const { starts } = workbenchChild(t, 'src', body, { cwd: ROOT });
    assert.equal(starts.length, 1);
    const [{ pythonPath, root }] = starts;
    assert.equal(pythonPath, root);
    assert.ok(path.isAbsolute(root), root);
    assert.ok(fs.existsSync(path.join(root, 'threatlint', 'cli.py')), root);
  });
});

describe('Feature: keepAbsolutePythonPath is the Workbench rule for PYTHONPATH on every system', () => {
  const { absolutePythonPath, keepAbsolutePythonPath } = require(PROGRAM_SEARCH);

  it('Scenario: Given Windows entries with empty, relative and drive-letter entries, when the rule is applied, then only the absolute ones stay, in order', () => {
    assert.equal(
      absolutePythonPath(';C:\\tools\\py;.;src;;D:\\lib;', 'win32'),
      'C:\\tools\\py;D:\\lib',
    );
  });

  it('Scenario: Given macOS or Linux entries separated by colons, when the rule is applied, then only the absolute ones stay', () => {
    for (const platform of ['darwin', 'linux']) {
      assert.equal(
        absolutePythonPath(':/opt/py:.:src::/usr/lib/py:', platform),
        '/opt/py:/usr/lib/py',
      );
    }
  });

  it('Scenario: Given Windows and PYTHONPATH spelled PythonPath, when env is cleaned, then that variable keeps only its absolute entries and no second spelling appears', () => {
    const env = { Path: 'C:\\Windows', PythonPath: ';C:\\tools' };
    assert.equal(keepAbsolutePythonPath(env, 'win32'), env);
    assert.deepEqual(env, { Path: 'C:\\Windows', PythonPath: 'C:\\tools' });
  });

  it('Scenario: Given Linux and a lower-case pythonpath, when env is cleaned, then it is left alone because Linux names are case-sensitive', () => {
    const env = { pythonpath: ':.', PYTHONPATH: '.:/opt/py' };
    keepAbsolutePythonPath(env, 'linux');
    assert.deepEqual(env, { pythonpath: ':.', PYTHONPATH: '/opt/py' });
  });

  it('Scenario: Given only relative or empty entries, when env is cleaned, then PYTHONPATH is removed', () => {
    const env = { PYTHONPATH: '.:src:' };
    keepAbsolutePythonPath(env, 'linux');
    assert.deepEqual(env, {});
  });

  it('Scenario: Given an absolute value or no PYTHONPATH, when env is cleaned, then env is unchanged', () => {
    assert.deepEqual(keepAbsolutePythonPath({ PYTHONPATH: '/opt/py' }, 'linux'), {
      PYTHONPATH: '/opt/py',
    });
    assert.deepEqual(keepAbsolutePythonPath({ PATH: '/usr/bin' }, 'darwin'), { PATH: '/usr/bin' });
  });
});

describe('Feature: the VS Code extension applies the same PYTHONPATH rule as the Workbench', () => {
  // The extension is packaged on its own and cannot load web/lib, so program.js keeps a copy.
  const workbench = require(PROGRAM_SEARCH).absolutePythonPath;
  const extension = require(path.join(ROOT, 'ide', 'vscode', 'program.js')).absolutePythonPath;

  it('Scenario: Given the same PYTHONPATH values on Windows, macOS and Linux, when both rules are applied, then they keep the same entries', () => {
    const entries = [
      '',
      '.',
      'src',
      '..',
      'C:\\py',
      'C:py',
      '\\py',
      '/opt/py',
      '\\\\srv\\py',
      '"C:\\q"',
    ];
    for (const platform of ['win32', 'darwin', 'linux']) {
      const delimiter = platform === 'win32' ? ';' : ':';
      for (const a of entries)
        for (const b of entries) {
          const value = [a, b, '/usr/lib'].join(delimiter);
          assert.equal(
            extension(value, platform),
            workbench(value, platform),
            `${platform} ${value}`,
          );
        }
      assert.equal(extension(undefined, platform), workbench(undefined, platform));
    }
  });
});
