'use strict';

/**
 * Which folders keep the Workbench's files from other accounts on Windows (lib/private-folder.cjs, and
 * the VS Code extension's copy of one rule, ide/vscode/launch-folder.js). Each test has a made-up
 * profile in the run's temporary folder and a folder beside it, as if on another disk. The Windows rows
 * start the real icacls and whoami, on those folders only. tooling-misc-invariants.test.cjs has the
 * whole way from npm start to the extension.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { profileEnvironment, withEnvironment, temporaryDirectory } = require('./helpers/fs-env.cjs');
const { sayOpenFolders, secretFolder } = require('../lib/private-folder.cjs');
const extension = require('../../ide/vscode/launch-folder.js');

const ON_WINDOWS = {
  skip: process.platform !== 'win32' && 'Windows only: elsewhere the file modes keep others out',
};

/** { profile, disk }: the profile of this process until the test ends, and a folder outside it. */
function computer(t) {
  const root = fs.realpathSync.native(temporaryDirectory(t, 'threatlint-private-folder-'));
  const profile = path.join(root, 'profile');
  const disk = path.join(root, 'disk');
  for (const folder of [profile, disk]) fs.mkdirSync(folder);
  withEnvironment(t, profileEnvironment(profile));
  return { profile, disk };
}

/** A folder that was there before Threatlint, which every local account may read. */
function sharedFolder(disk, name) {
  const folder = path.join(disk, name);
  fs.mkdirSync(folder);
  const words = [folder, '/grant', '*S-1-5-32-545:(OI)(CI)RX'];
  childProcess.execFileSync('icacls', words, { stdio: 'ignore', windowsHide: true });
  return folder;
}

/** The folders that sayOpenFolders() names, each in the one message there is. */
function openOnes(folders) {
  return folders.filter(folder => {
    const lines = [];
    sayOpenFolders([folder], { say: line => lines.push(line) });
    if (lines.length)
      assert.deepEqual(lines, [
        `Threatlint Workbench: other accounts may be able to open ${folder}, where Threatlint keeps your reports or saved connections. Close it to them, or use a folder in your user profile: see "A data folder outside your Windows profile" in docs/workbench.md.`,
      ]);
    return lines.length > 0;
  });
}

describe('Feature: the files that open a running Workbench are never in a folder that other accounts may read', () => {
  it('Scenario: Given data folders in and outside the profile, when the Workbench and the extension look for the folder of the launch files, then both take one in the profile on Windows, and the data folder elsewhere', t => {
    const { profile, disk } = computer(t);
    const inside = path.join(profile, '.threatlint', 'workbench');
    const outside = path.join(disk, 'data');
    const linked = path.join(profile, 'linked');
    fs.symlinkSync(disk, linked, 'junction');
    const windows = { platform: 'win32' };
    const moved = secretFolder(outside, windows);
    assert.equal(path.dirname(moved), path.join(profile, '.threatlint', 'launch'));
    for (const [store, options, expected] of [
      [inside, windows, inside],
      [outside, windows, moved],
      [path.join(linked, 'data'), windows, moved],
      [outside, { platform: 'linux' }, outside],
    ])
      for (const find of [secretFolder, extension.secretFolder])
        assert.equal(find(store, options), expected, `${store} ${options.platform}`);
    assert.notEqual(secretFolder(path.join(disk, 'other'), windows), moved);
    assert.equal(secretFolder(null, windows), null);
  });

  it('Scenario: Given a .threatlint folder that is a link out of the profile, when the folder of the launch files is looked for on Windows, then there is none', t => {
    const { profile, disk } = computer(t);
    fs.symlinkSync(disk, path.join(profile, '.threatlint'), 'junction');
    for (const find of [secretFolder, extension.secretFolder])
      assert.equal(find(path.join(disk, 'data'), { platform: 'win32' }), null);
  });
});

describe('Feature: a data folder outside the Windows profile is closed to other accounts, or the user is told', () => {
  /** What makes a data folder, in $THREATLINT_STATE_DIR or $THREATLINT_HOME. */
  const makers = {
    'the session history': folder => require('../lib/store.cjs').createStore(folder),
    'the secrets key': () => require('../lib/secret-box.cjs').homeSecretBox().cursorKey(),
    'the organization settings': () => require('../lib/org-config.cjs').saveOrgSettings({}),
    'the Semgrep settings': () => require('../lib/threatlint-config.cjs').writeSemgrep({}),
    'a scanner connection': () => require('../lib/scanners.cjs').writeConfig('dojo', {}),
  };
  for (const [what, make] of Object.entries(makers))
    it(
      `Scenario: Given no data folder yet, in a folder others may read, when ${what} makes it, then it and the new folders above it are closed to others`,
      ON_WINDOWS,
      t => {
        const { disk } = computer(t);
        const shared = sharedFolder(disk, 'shared');
        const folder = path.join(shared, 'new', 'data');
        withEnvironment(t, { THREATLINT_HOME: folder });
        make(folder);
        assert.ok(fs.readdirSync(shared).length, 'it was made');
        assert.deepEqual(openOnes([shared, path.dirname(folder), folder]), [shared]);
      },
    );

  it(
    'Scenario: Given a folder that the user made and others may read, when Threatlint keeps data in it, then its access list stays and the user is told',
    ON_WINDOWS,
    t => {
      const { disk } = computer(t);
      const shared = sharedFolder(disk, 'shared');
      const { readAccessListInto } = require('../lib/git-shadow.cjs');
      const before = readAccessListInto(shared, disk);
      makers['the session history'](shared).save();
      assert.deepEqual(openOnes([shared]), [shared]);
      assert.equal(readAccessListInto(shared, disk), before);
    },
  );

  it('Scenario: Given data folders in the profile, or none, when the Workbench starts, then nothing is said and no program starts', t => {
    const { profile, disk } = computer(t);
    const start = t.mock.method(childProcess, 'execFileSync');
    const folder = path.join(profile, 'data');
    makers['the session history'](folder);
    assert.deepEqual(openOnes([folder, path.join(disk, 'missing'), null]), []);
    assert.equal(start.mock.callCount(), 0);
  });
});
