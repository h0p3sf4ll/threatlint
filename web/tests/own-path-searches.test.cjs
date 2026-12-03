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
  it('Scenario: Given PATH with an empty and a "." entry and a python beside the process, when python() looks for an interpreter, then it probes nothing and falls back to the bare default name', t => {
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

  // Defect, pinned as it is today: the "." entry is searched.
  it('Scenario: Given PATH with an empty and a "." entry and a codex beside the process, when the Codex executable is looked for, then the relative name is returned', t => {
    const { executable } = require('../lib/codex.cjs');
    const name = WINDOWS ? 'codex.exe' : 'codex';
    onlyBeside(t, name);
    const found = executable({ env: { PATH: RELATIVE_PATH }, home: HOME });
    t.mock.restoreAll();
    assert.equal(found, name);
  });

  // Defect, pinned as it is today: the "." entry is searched.
  it('Scenario: Given PATH with an empty and a "." entry and a claude beside the process, when the Claude Code executable is looked for, then the relative name is returned', t => {
    const { executable } = require('../lib/claude-code.cjs');
    const name = WINDOWS ? 'claude.exe' : 'claude';
    onlyBeside(t, name);
    const found = executable({ env: { PATH: RELATIVE_PATH }, home: HOME });
    t.mock.restoreAll();
    assert.equal(found, name);
  });
});
