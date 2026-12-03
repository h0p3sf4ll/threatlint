'use strict';

/**
 * Feature: a program that a reviewed repository brings with it is never started by its bare name.
 *
 * On Windows, Node (libuv) looks for a program named without a folder ('git') in the child's
 * working folder before PATH, so a repository that holds its own git.exe would have that file run
 * with the user's rights as soon as a tool starts git with the repository as working folder.
 * macOS and Linux search the working folder only when PATH names it.
 *
 * The observable is "it started" against "not found": a copy of hostname.exe under a made-up name
 * (tl-probe-<random>.exe, on no PATH) in the test's own temporary folder. A real program's name is
 * never planted. Each scenario starts its own node child with the variable that switches the search
 * off (NoDefaultCurrentDirectoryInExePath) removed, because a shell such as Git Bash exports it.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const VARIABLE = 'NoDefaultCurrentDirectoryInExePath';
const WINDOWS_ONLY =
  process.platform !== 'win32' &&
  'Windows only: macOS and Linux never search the working folder for a bare program name';

/** A copy of hostname.exe named tl-probe-<random>.exe in a temporary folder the test removes. */
function plantedProgram(t) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-program-search-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10 }));
  const name = `tl-probe-${crypto.randomBytes(4).toString('hex')}`;
  const file = path.join(folder, `${name}.exe`);
  fs.copyFileSync(path.join(process.env.SystemRoot, 'System32', 'hostname.exe'), file);
  // The child-process guard allows exactly this made-up file, and only while it stays in the temporary folder.
  require('./helpers/no-child-process.cjs').permit([file]);
  return { folder, name };
}

/** This process's environment without the variable, in whatever case a shell spelled it. */
function withoutVariable() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === VARIABLE.toLowerCase()) delete env[key];
  }
  return env;
}

/**
 * Starts a node child elsewhere (the temporary root), which runs `preamble` and then starts the
 * made-up program by its bare name with the planted folder as working folder. Returns what it saw.
 */
function startByBareName({ folder, name }, preamble = '') {
  const code = `${preamble}
    const { spawnSync } = require('node:child_process');
    const started = spawnSync(${JSON.stringify(name)}, [], {
      cwd: ${JSON.stringify(folder)},
      encoding: 'utf8',
      windowsHide: true,
    });
    console.log(started.error ? 'not found: ' + started.error.code : 'started: ' + started.status);
  `;
  const child = spawnSync(process.execPath, ['-e', code], {
    cwd: os.tmpdir(),
    env: withoutVariable(),
    encoding: 'utf8',
    timeout: 60_000,
  });
  assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
  return child.stdout.trim().split('\n').at(-1);
}

describe('Feature: Node starts a bare program name from the working folder on Windows', () => {
  it(
    'Scenario: Defect, pinned as it is today: Given a program that exists only in the working ' +
      'folder when a node child starts it by its bare name then it starts',
    { skip: WINDOWS_ONLY },
    t => {
      assert.equal(startByBareName(plantedProgram(t)), 'started: 0');
    },
  );
});
