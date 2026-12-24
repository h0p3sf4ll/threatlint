'use strict';

/**
 * Which data folders keep the Workbench's files from other accounts on Windows (lib/private-folder.cjs, and
 * the VS Code extension's copy of one rule, ide/vscode/launch-folder.js). Each test has a made-up
 * profile in the run's temporary folder and a folder beside it, as if on another disk.
 * tooling-misc-invariants.test.cjs has the whole way from npm start to the extension.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { profileEnvironment, withEnvironment, temporaryDirectory } = require('./helpers/fs-env.cjs');
const { sayOpenFolders, secretFolder } = require('../lib/private-folder.cjs');
const extension = require('../../ide/vscode/launch-folder.js');

const WINDOWS = { platform: 'win32' };

/** { root, profile, disk }: the profile of this process until the test ends, and a folder outside it. */
function computer(t) {
  const root = fs.realpathSync.native(temporaryDirectory(t, 'threatlint-private-folder-'));
  const profile = path.join(root, 'profile');
  const disk = path.join(root, 'disk');
  for (const folder of [profile, disk]) fs.mkdirSync(folder);
  withEnvironment(t, profileEnvironment(profile));
  return { root, profile, disk };
}

/** The folder of the launch files for the data folder store, on which the Workbench and the extension agree. */
function launchFolder(store, options = WINDOWS) {
  const folder = secretFolder(store, options);
  assert.equal(extension.secretFolder(store, options), folder, `${store} ${options.platform}`);
  return folder;
}

describe('Feature: the files that open a running Workbench are never in a folder that other accounts may read', () => {
  it('Scenario: Given data folders in and outside the profile, there yet or not, with and without links in their paths, when the Workbench and the extension look for the folder of the launch files, then both take the data folder only when it is in the profile without a link on Windows, and always elsewhere', t => {
    const { root, profile, disk } = computer(t);
    const short = path.join(root, 'PROFIL~1');
    const closed = path.join(profile, 'closed');
    for (const [link, target] of [
      [path.join(profile, 'out'), disk],
      [path.join(profile, 'dangling'), path.join(root, 'gone')],
      [path.join(profile, 'within'), path.join(profile, 'kept')],
      [path.join(disk, 'back'), profile],
    ])
      fs.symlinkSync(target, link, 'junction');
    fs.mkdirSync(path.join(profile, 'kept'));
    // Not every volume makes short names, so Windows' answer for one is made up, and so is its refusal.
    const real = fs.realpathSync.native;
    t.mock.method(fs.realpathSync, 'native', file => real(file.replace(short, profile)));
    const look = fs.lstatSync;
    t.mock.method(fs, 'lstatSync', (file, ...rest) => {
      if (file === closed) throw Object.assign(new Error('refused'), { code: 'EACCES' });
      return look(file.replace(short, profile), ...rest);
    });
    const taken = [
      profile,
      path.join(profile, 'kept'),
      path.join(profile, 'missing', 'parts'),
      path.join(short, 'kept', 'missing'),
    ];
    const moved = [
      disk,
      path.join(disk, 'missing'),
      path.join(disk, 'back', 'kept'),
      path.join(profile, 'out', 'data'),
      path.join(profile, 'out', 'back', 'kept'),
      path.join(profile, 'dangling'),
      path.join(profile, 'dangling', 'data'),
      path.join(profile, 'within', 'data'),
      path.join(short, 'within', 'data'),
      path.join(closed, 'data'),
    ];
    for (const store of taken) assert.equal(launchFolder(store), store);
    const folders = moved.map(store => launchFolder(store));
    for (const [index, folder] of folders.entries())
      assert.equal(path.dirname(folder), path.join(profile, '.threatlint', 'launch'), moved[index]);
    assert.equal(new Set(folders).size, moved.length);
    for (const store of moved) assert.equal(launchFolder(store, { platform: 'linux' }), store);
    assert.equal(secretFolder(null, WINDOWS), null);
  });

  it('Scenario: Given a profile folder that is itself a link, when the folder of the launch files is looked for on Windows, then a data folder in it is taken', t => {
    const { root, profile } = computer(t);
    const link = path.join(root, 'link');
    fs.symlinkSync(profile, link, 'junction');
    withEnvironment(t, profileEnvironment(link));
    for (const store of [link, path.join(link, 'data'), path.join(profile, 'data')])
      assert.equal(launchFolder(store), store);
  });

  for (const target of ['disk', 'missing', path.join('profile', 'kept')])
    it(`Scenario: Given a .threatlint folder that is a link to ${target.replace(path.sep, '/')}, when the folder of the launch files is looked for on Windows, then there is none`, t => {
      const { root, profile, disk } = computer(t);
      const home = path.join(profile, '.threatlint');
      fs.symlinkSync(path.join(root, target), home, 'junction');
      for (const store of [path.join(home, 'workbench'), path.join(disk, 'data')])
        assert.equal(launchFolder(store), null);
    });
});

describe('Feature: npm start names each data folder that other accounts may be able to open', () => {
  it('Scenario: Given data folders in and outside the profile, there yet or not, when the Workbench starts, then each one outside or reached by a link is named once at every start on Windows, and none elsewhere', t => {
    const { profile, disk } = computer(t);
    const lines = [];
    t.mock.method(console, 'error', line => lines.push(line));
    const missing = path.join(disk, 'missing');
    const linked = path.join(profile, 'linked');
    fs.symlinkSync(path.join(profile, 'kept'), linked, 'junction');
    const folders = [path.join(profile, 'data'), disk, disk, missing, linked, null];
    const named = [disk, missing, linked].map(
      folder =>
        `Threatlint Workbench: other accounts on this computer may be able to open ${folder}, where Threatlint keeps your reports or saved connections, unless you have closed it to them. It is outside your user profile or reached by a link. To close it, or to use a folder in your user profile, see "A data folder outside your Windows profile" in docs/workbench.md.`,
    );
    sayOpenFolders(folders, { platform: 'linux' });
    assert.deepEqual(lines, []);
    for (let start = 0; start < 2; start += 1) sayOpenFolders(folders, WINDOWS);
    assert.deepEqual(lines, [...named, ...named]);
  });
});
