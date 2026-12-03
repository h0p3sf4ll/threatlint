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

/** fs answers that only `name`, spelled as a bare relative name, exists (and is executable). */
function onlyBeside(t, name) {
  t.mock.method(fs, 'existsSync', file => file === name);
  t.mock.method(fs, 'accessSync', file => {
    if (file !== name) throw Object.assign(new Error(`ENOENT: ${file}`), { code: 'ENOENT' });
  });
}

describe('Feature: the Workbench searches PATH for a program itself', () => {
  it('Scenario: Defect, pinned as it is today: Given PATH with an empty and a "." entry and a python beside the process, when python() looks for an interpreter, then it probes nothing and falls back to the bare default name', t => {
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
    let chosen;
    try {
      chosen = launcher.python();
    } finally {
      process.env.PATH = saved.PATH;
      if (saved.THREATLINT_PYTHON === undefined) delete process.env.THREATLINT_PYTHON;
      else process.env.THREATLINT_PYTHON = saved.THREATLINT_PYTHON;
      t.mock.restoreAll();
    }
    assert.deepEqual(probes, []);
    assert.equal(chosen, WINDOWS ? 'python' : 'python3');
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
  it('Scenario: Defect, pinned as it is today: Given PATH with only a "." entry and a python beside the process, when runCli starts the CLI, then it spawns the bare default name', async t => {
    const launcher = fresh('../lib/python-cli.cjs');
    onlyBeside(t, WINDOWS ? 'python.exe' : 'python3');
    t.mock.method(childProcess, 'spawnSync', () => ({ status: 0, stdout: '0\n' }));
    const starts = [];
    const spawnImpl = file => {
      starts.push(file);
      return closingChild();
    };
    await withSearchPath('.', () => launcher.runCli(['--version'], { spawnImpl }));
    t.mock.restoreAll();
    assert.deepEqual(starts, [WINDOWS ? 'python' : 'python3']);
  });

  it('Scenario: Pinned as it is today: Given an absolute PATH folder whose only python is an app execution alias, when python() looks for an interpreter, then it returns the bare default name, which the spawn resolves to that alias', async t => {
    const launcher = fresh('../lib/python-cli.cjs');
    const { bin } = aliasOnly(t);
    const probes = [];
    t.mock.method(childProcess, 'spawnSync', file => {
      probes.push(file);
      return { status: 0, stdout: '0\n' };
    });
    const chosen = await withSearchPath(bin, () => launcher.python());
    t.mock.restoreAll();
    assert.deepEqual(probes, []);
    assert.equal(chosen, WINDOWS ? 'python' : 'python3');
  });
});
