'use strict';

/**
 * Feature: the Workbench's own PATH searches look only in absolute folders.
 *
 * python() (python-cli.cjs), codex.executable and claude-code's executable walk PATH themselves.
 * An empty PATH entry or a relative one such as "." names the process's working folder: a program
 * found there is returned as a relative name and later started by that name. The scenarios give
 * PATH an empty and a "." entry and answer through a fake file system that a program of the
 * searched name exists beside the process; nothing is planted under a real program's name and
 * nothing starts (the keyring probe of python() is a fake spawnSync).
 * desktop/updater.cjs, the fourth search, is pinned in desktop-update.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const WINDOWS = process.platform === 'win32';
const RELATIVE_PATH = ['', '.'].join(path.delimiter);
const HOME = path.resolve('/made-up-threatlint-home');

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

/** The error python() raises when no absolute PATH folder holds an interpreter. */
function assertNotFound(error) {
  assert.ok(error instanceof Error, 'no error was raised');
  assert.equal(error.code, 'THREATLINT_PYTHON_NOT_FOUND');
  // On Windows a rooted folder without a drive (\Python312) counts as absolute for Windows and for
  // path.isAbsolute, but is not searched: the sentence names what the folder needs.
  const folder = WINDOWS ? 'a PATH folder with a drive letter' : 'an absolute PATH folder';
  assert.equal(
    error.message,
    `Python was not found in ${folder}. Set THREATLINT_PYTHON to the interpreter.`,
  );
}

/** fs answers that only `name`, spelled as a bare relative name, exists (and is executable). */
function onlyBeside(t, name) {
  t.mock.method(fs, 'existsSync', file => file === name);
  t.mock.method(fs, 'accessSync', file => {
    if (file !== name) throw Object.assign(new Error(`ENOENT: ${file}`), { code: 'ENOENT' });
  });
}

describe('Feature: the Workbench searches PATH for a program itself', () => {
  it('Scenario: Given PATH with an empty and a "." entry and a python beside the process, when python() looks for an interpreter, then it probes nothing and says that no interpreter was found', t => {
    const name = WINDOWS ? 'python.exe' : 'python3';
    const launcher = fresh('../lib/python-cli.cjs');
    onlyBeside(t, name);
    const probes = [];
    t.mock.method(childProcess, 'spawnSync', file => {
      probes.push(file);
      return { status: 0, stdout: '0\n' };
    });
    const saved = { PATH: process.env.PATH, THREATLINT_PYTHON: process.env.THREATLINT_PYTHON };
    process.env.PATH = RELATIVE_PATH;
    delete process.env.THREATLINT_PYTHON;
    let outcome;
    try {
      outcome = { chosen: launcher.python() };
    } catch (error) {
      outcome = { error };
    } finally {
      process.env.PATH = saved.PATH;
      if (saved.THREATLINT_PYTHON === undefined) delete process.env.THREATLINT_PYTHON;
      else process.env.THREATLINT_PYTHON = saved.THREATLINT_PYTHON;
      t.mock.restoreAll();
    }
    assert.deepEqual(probes, []);
    assert.equal(outcome.chosen, undefined, 'python() named an interpreter');
    assertNotFound(outcome.error);
  });

  it('Scenario: Given PATH with an empty and a "." entry and a codex beside the process, when the Codex executable is looked for, then nothing is found', t => {
    const { executable } = require('../lib/codex.cjs');
    const name = WINDOWS ? 'codex.exe' : 'codex';
    onlyBeside(t, name);
    const found = executable({ env: { PATH: RELATIVE_PATH }, home: HOME });
    t.mock.restoreAll();
    assert.equal(found, null);
  });

  it('Scenario: Given PATH with an empty and a "." entry and a claude beside the process, when the Claude Code executable is looked for, then nothing is found', t => {
    const { executable } = require('../lib/claude-code.cjs');
    const name = WINDOWS ? 'claude.exe' : 'claude';
    onlyBeside(t, name);
    const found = executable({ env: { PATH: RELATIVE_PATH }, home: HOME });
    t.mock.restoreAll();
    assert.equal(found, null);
  });
});

/**
 * What python() answers for a PATH of `value`, with a fake file system in which only `file`
 * exists and a fake keyring probe: { chosen } or { error }, and the files it probed.
 */
function pythonFor(t, value, file) {
  const launcher = fresh('../lib/python-cli.cjs');
  t.mock.method(fs, 'existsSync', candidate => candidate === file);
  const probes = [];
  t.mock.method(childProcess, 'spawnSync', candidate => {
    probes.push(candidate);
    return { status: 0, stdout: '0\n' };
  });
  const saved = { PATH: process.env.PATH, THREATLINT_PYTHON: process.env.THREATLINT_PYTHON };
  process.env.PATH = value;
  delete process.env.THREATLINT_PYTHON;
  try {
    return { chosen: launcher.python(), probes };
  } catch (error) {
    return { error, probes };
  } finally {
    process.env.PATH = saved.PATH;
    if (saved.THREATLINT_PYTHON === undefined) delete process.env.THREATLINT_PYTHON;
    else process.env.THREATLINT_PYTHON = saved.THREATLINT_PYTHON;
    t.mock.restoreAll();
  }
}

/**
 * A PATH folder written in double quotes ("C:\Program Files\Python312"): some installers and hand
 * edits write entries so, and cmd and libuv's own Windows search strip one pair of quotes.
 */
describe('Feature: python() and a PATH folder written in double quotes', () => {
  const QUOTE = '"';
  const bin = path.resolve('/made-up-threatlint-quoted-bin');
  const name = WINDOWS ? 'python.exe' : 'python3';

  it('Scenario: Given PATH with only a quoted absolute folder that holds python, when python() looks for an interpreter, then on Windows it returns that python by its full path without quotes (elsewhere a quote is part of the folder name, as the system search reads it, and nothing is found)', t => {
    const file = path.join(bin, name);
    const outcome = pythonFor(t, QUOTE + bin + QUOTE, file);
    if (WINDOWS) {
      assert.equal(outcome.error, undefined);
      assert.equal(outcome.chosen, file);
      assert.deepEqual(outcome.probes, [file]);
    } else {
      assert.equal(outcome.chosen, undefined);
      assertNotFound(outcome.error);
    }
  });

  for (const [label, entry] of [
    ['a quoted relative folder', `${QUOTE}.${QUOTE}`],
    ['a quoted empty entry', QUOTE + QUOTE],
    ['a lone quote', QUOTE],
  ]) {
    it(`Scenario: Given PATH with only ${label} and a python beside the process, when python() looks for an interpreter, then it probes nothing and says that no interpreter was found`, t => {
      const outcome = pythonFor(t, entry, name);
      assert.deepEqual(outcome.probes, []);
      assertNotFound(outcome.error);
    });
  }
});

/**
 * PATH folders by kind. On Windows a folder names the same place for every process only with a
 * drive letter, a colon and a separator (C:\tools, C:/tools) or as a share (\\host\share); a
 * drive-relative folder (C:tools) and a relative one name the working folder's. On macOS and
 * Linux a folder is absolute when it starts with a slash, and a backslash is part of a relative
 * name. Each search answers through a fake file system in which only its program in that one
 * folder exists; nothing starts and no share is reached.
 */
const TOOLS = path.resolve('/made-up-threatlint-tools');
const DRIVE_OR_SHARE_FOLDERS = WINDOWS
  ? [TOOLS, TOOLS.replaceAll('\\', '/'), '\\\\made-up-threatlint-host\\tools']
  : [TOOLS];
const RELATIVE_FOLDERS = WINDOWS
  ? [`${TOOLS.slice(0, 2)}made-up-threatlint-tools`, 'made-up-threatlint-tools', '.']
  : ['\\made-up-threatlint-tools', 'made-up-threatlint-tools', '.'];

/** fs.lstatSync answering that nothing exists, so python()'s link fallback reaches no real file. */
function noLinks(t) {
  t.mock.method(fs, 'lstatSync', (file, options) => {
    if (options?.throwIfNoEntry === false) return undefined;
    throw Object.assign(new Error(`ENOENT: ${file}`), { code: 'ENOENT' });
  });
}

/** An executable search of codex.cjs or claude-code.cjs with PATH set to folder: what it finds. */
function executableFor(t, specifier, program, folder) {
  const { executable } = require(specifier);
  const file = path.join(folder, WINDOWS ? `${program}.exe` : program);
  t.mock.method(fs, 'accessSync', candidate => {
    if (candidate !== file)
      throw Object.assign(new Error(`ENOENT: ${candidate}`), { code: 'ENOENT' });
  });
  try {
    return { file, found: executable({ env: { PATH: folder }, home: HOME }) };
  } finally {
    t.mock.restoreAll();
  }
}

/** Each Workbench search with PATH set to only folder: the file it would find and what it finds. */
const SEARCHES = {
  'python()': (t, folder) => {
    const file = path.join(folder, WINDOWS ? 'python.exe' : 'python3');
    noLinks(t);
    return { file, found: pythonFor(t, folder, file).chosen ?? null };
  },
  'the Codex executable search': (t, folder) =>
    executableFor(t, '../lib/codex.cjs', 'codex', folder),
  'the Claude Code executable search': (t, folder) =>
    executableFor(t, '../lib/claude-code.cjs', 'claude', folder),
};

describe('Feature: the Workbench searches PATH folders by their kind', () => {
  for (const [label, search] of Object.entries(SEARCHES)) {
    it(`Scenario: Given PATH with only a drive-absolute folder in either separator style or a share (macOS, Linux: a folder that starts with a slash) that holds the program, when ${label} looks for it, then it is found there`, t => {
      for (const folder of DRIVE_OR_SHARE_FOLDERS) {
        const { file, found } = search(t, folder);
        assert.equal(found, file, folder);
      }
    });

    it(`Scenario: Given PATH with only a drive-relative, a relative or a "." folder (macOS, Linux: a backslash folder, a relative one or ".") that holds the program, when ${label} looks for it, then nothing is found`, t => {
      for (const folder of RELATIVE_FOLDERS) assert.equal(search(t, folder).found, null, folder);
    });
  }

  // A program found under a rooted folder without a drive is started by libuv on the drive of the
  // child's working folder (a repository), while the search looked on the Workbench's own drive.
  for (const label of Object.keys(SEARCHES)) {
    it(
      `Scenario: Given PATH with only a rooted folder that names no drive (\\tools, /tools, \\) that holds the program, when ${label} looks for it on Windows, then nothing is found`,
      { skip: !WINDOWS && 'Windows only: on macOS and Linux a slash folder is absolute' },
      t => {
        for (const folder of ['\\made-up-threatlint-tools', '/made-up-threatlint-tools', '\\'])
          assert.equal(SEARCHES[label](t, folder).found, null, folder);
      },
    );
  }

  // The fixed macOS folders after PATH are rooted folders without a drive on Windows.
  for (const [label, specifier, program] of [
    ['the Codex executable search', '../lib/codex.cjs', 'codex'],
    ['the Claude Code executable search', '../lib/claude-code.cjs', 'claude'],
  ]) {
    it(
      `Scenario: Given an empty PATH and the program in /opt/homebrew/bin or /usr/local/bin, when ${label} looks for it on Windows, then nothing is found`,
      { skip: !WINDOWS && 'Windows only: on macOS and Linux these folders are absolute' },
      t => {
        for (const folder of ['/opt/homebrew/bin', '/usr/local/bin']) {
          const { executable } = require(specifier);
          const file = path.join(folder, `${program}.exe`);
          t.mock.method(fs, 'accessSync', candidate => {
            if (candidate !== file)
              throw Object.assign(new Error(`ENOENT: ${candidate}`), { code: 'ENOENT' });
          });
          const found = executable({ env: { PATH: '' }, home: HOME });
          t.mock.restoreAll();
          assert.equal(found, null, folder);
        }
      },
    );
  }
});

/** Runs work with PATH set to value and no THREATLINT_PYTHON, then puts both back. */
async function withSearchPath(value, work) {
  const saved = { PATH: process.env.PATH, THREATLINT_PYTHON: process.env.THREATLINT_PYTHON };
  process.env.PATH = value;
  delete process.env.THREATLINT_PYTHON;
  try {
    return await work();
  } finally {
    process.env.PATH = saved.PATH;
    if (saved.THREATLINT_PYTHON === undefined) delete process.env.THREATLINT_PYTHON;
    else process.env.THREATLINT_PYTHON = saved.THREATLINT_PYTHON;
  }
}

/** A child that has started and closes with code 1 on the next turn. */
function closingChild() {
  const { EventEmitter } = require('node:events');
  const { PassThrough } = require('node:stream');
  const child = new EventEmitter();
  child.pid = 4242;
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.kill = () => true;
  setImmediate(() => child.emit('close', 1));
  return child;
}

/**
 * An absolute made-up folder whose python entry is a link that stat cannot follow (a Windows app
 * execution alias: fs.existsSync answers false for one, and the spawn still starts it).
 */
function aliasOnly(t) {
  const bin = path.resolve('/made-up-threatlint-bin');
  const alias = path.join(bin, WINDOWS ? 'python.exe' : 'python3');
  t.mock.method(fs, 'existsSync', () => false);
  t.mock.method(fs, 'lstatSync', (file, options) => {
    if (file === alias) return { isSymbolicLink: () => true, isFile: () => false };
    if (options?.throwIfNoEntry === false) return undefined;
    throw Object.assign(new Error(`ENOENT: ${file}`), { code: 'ENOENT' });
  });
  return { bin, alias };
}

describe('Feature: python() names an interpreter the spawn starts without a PATH search', () => {
  it('Scenario: Given PATH with only a "." entry and a python beside the process, when runCli starts the CLI, then it rejects with the not-found error and spawns nothing', async t => {
    const launcher = fresh('../lib/python-cli.cjs');
    onlyBeside(t, WINDOWS ? 'python.exe' : 'python3');
    t.mock.method(childProcess, 'spawnSync', () => ({ status: 0, stdout: '0\n' }));
    const starts = [];
    const spawnImpl = file => {
      starts.push(file);
      return closingChild();
    };
    const outcome = await withSearchPath('.', () =>
      launcher.runCli(['--version'], { spawnImpl }).then(
        value => ({ value }),
        error => ({ error }),
      ),
    );
    t.mock.restoreAll();
    assert.deepEqual(starts, []);
    assertNotFound(outcome.error);
  });

  it('Scenario: Given an absolute PATH folder whose only python is an app execution alias, when python() looks for an interpreter, then it returns that alias by its full path without probing it', async t => {
    const launcher = fresh('../lib/python-cli.cjs');
    const { bin, alias } = aliasOnly(t);
    const probes = [];
    t.mock.method(childProcess, 'spawnSync', file => {
      probes.push(file);
      return { status: 0, stdout: '0\n' };
    });
    const chosen = await withSearchPath(bin, () => launcher.python());
    t.mock.restoreAll();
    assert.deepEqual(probes, []);
    assert.equal(chosen, alias);
  });

  it('Scenario: Given PATH with only a "." entry and a python beside the process, when the *-Shell fleet collector starts with no command, then it rejects with the not-found error and spawns nothing', async t => {
    const { spawnCli } = require('../lib/two-shell-fleet.cjs');
    onlyBeside(t, WINDOWS ? 'python.exe' : 'python3');
    t.mock.method(childProcess, 'spawnSync', () => ({ status: 0, stdout: '0\n' }));
    const starts = [];
    const spawnImpl = file => {
      starts.push(file);
      return closingChild();
    };
    const outcome = await withSearchPath('.', () =>
      spawnCli(['detect-xshell', 'fleet'], { env: {}, onStderrLine: () => {}, spawnImpl }).then(
        value => ({ value }),
        error => ({ error }),
      ),
    );
    t.mock.restoreAll();
    assert.deepEqual(starts, []);
    assertNotFound(outcome.error);
  });

  it('Scenario: Given PATH with only a "." entry and a python beside the process, when AWS sign-in starts twice, then each start fails with the not-found error and none is left in progress', async t => {
    const os = require('node:os');
    const { createAwsParameters, FIELDS } = require('../lib/aws-parameters.cjs');
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-own-path-aws-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const starts = [];
    const manager = createAwsParameters({
      directory,
      env: { ...process.env },
      cli: async () => ({ code: 0, stdout: '{}' }),
      spawnImpl: file => {
        starts.push(file);
        return closingChild();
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
    onlyBeside(t, WINDOWS ? 'python.exe' : 'python3');
    t.mock.method(childProcess, 'spawnSync', () => ({ status: 0, stdout: '0\n' }));
    const errors = await withSearchPath('.', () =>
      [1, 2].map(() => {
        try {
          manager.login();
          return null;
        } catch (error) {
          return error;
        }
      }),
    );
    t.mock.restoreAll();
    assert.deepEqual(starts, []);
    for (const error of errors) assertNotFound(error);
  });
});
