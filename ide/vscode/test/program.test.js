'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { resolveProgram } = require('../program.js');

const WINDOWS_ONLY =
  process.platform !== 'win32' &&
  'Windows only: macOS and Linux never search the working folder for a bare program name';

/**
 * Two temporary folders, each holding an empty made-up tl-probe-<random>.exe; this process works
 * inside the first (the workspace) until the test ends.
 */
function folders(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-vscode-program-'));
  const start = process.cwd();
  t.after(() => {
    process.chdir(start);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const name = `tl-probe-${crypto.randomBytes(4).toString('hex')}`;
  const workspace = path.join(root, 'workspace');
  const onPath = path.join(root, 'on-path');
  for (const folder of [workspace, onPath]) {
    fs.mkdirSync(folder);
    fs.writeFileSync(path.join(folder, `${name}.exe`), '');
  }
  process.chdir(workspace);
  return { name, workspace, onPath };
}

describe('Feature: the VS Code extension starts its programs from PATH only', () => {
  it(
    'Scenario: Given a bare name in the working folder and on PATH when resolved on Windows ' +
      'then the PATH copy is chosen, whatever the working folder',
    { skip: WINDOWS_ONLY },
    t => {
      const { name, onPath } = folders(t);
      const env = { Path: `;${onPath};C:\\Windows\\System32` };
      assert.equal(resolveProgram(name, { env }), path.join(onPath, `${name}.exe`));
    },
  );

  it(
    'Scenario: Given a bare name only in the working folder when resolved on Windows then it is ' +
      'not found',
    { skip: WINDOWS_ONLY },
    t => {
      const { name } = folders(t);
      assert.equal(resolveProgram(name, { env: { PATH: ';.;relative\\bin' } }), null);
    },
  );

  it('Scenario: Given name.com and name.exe on one PATH entry when resolved then .com wins, as Node picks', () => {
    const seen = new Set(['C:\\tools\\tl.com', 'C:\\tools\\tl.exe']);
    const found = resolveProgram('tl', {
      env: { PATH: 'C:\\tools' },
      platform: 'win32',
      exists: file => seen.has(file),
    });
    assert.equal(found, 'C:\\tools\\tl.com');
  });

  it('Scenario: Given a configured path with a folder when resolved on Windows then it is used as it is', () => {
    for (const configured of ['C:\\Python\\Scripts\\threatlint.exe', '.\\bin\\threatlint.exe']) {
      assert.equal(
        resolveProgram(configured, { env: { PATH: '' }, platform: 'win32', exists: () => false }),
        configured,
      );
    }
  });

  it('Scenario: Given macOS or Linux when a bare name is resolved then it is passed on unchanged', () => {
    for (const platform of ['darwin', 'linux']) {
      assert.equal(
        resolveProgram('threatlint', { env: { PATH: '' }, platform, exists: () => false }),
        'threatlint',
      );
    }
  });

  it('Scenario: Given no configured name when resolved then there is no program', () => {
    assert.equal(resolveProgram('', { platform: 'win32' }), null);
    assert.equal(resolveProgram(undefined, { platform: 'linux' }), null);
  });
});
