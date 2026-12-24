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

/** Holds the Workbench and the extension to one answer for the data folder store. */
function assertSecretFolder(store, expected, options = WINDOWS) {
  for (const find of [secretFolder, extension.secretFolder])
    assert.equal(find(store, options), expected, `${store} ${options.platform}`);
}

describe('Feature: the files that open a running Workbench are never in a folder that other accounts may read', () => {
  it('Scenario: Given data folders in and outside the profile, when the Workbench and the extension look for the folder of the launch files, then both take one in the profile on Windows, and the data folder elsewhere', t => {
    const { profile, disk } = computer(t);
    const inside = path.join(profile, '.threatlint', 'workbench');
    const outside = path.join(disk, 'data');
    const linkOut = path.join(profile, 'linked');
    const linkIn = path.join(disk, 'linked');
    fs.symlinkSync(disk, linkOut, 'junction');
    fs.symlinkSync(profile, linkIn, 'junction');
    const launch = path.join(profile, '.threatlint', 'launch');
    const moved = secretFolder(outside, WINDOWS);
    const movedToo = secretFolder(path.join(linkIn, 'data'), WINDOWS);
    for (const folder of [moved, movedToo]) assert.equal(path.dirname(folder), launch);
    assert.notEqual(movedToo, moved);
    assertSecretFolder(inside, inside);
    assertSecretFolder(outside, moved);
    assertSecretFolder(path.join(linkOut, 'data'), moved);
    assertSecretFolder(path.join(linkIn, 'data'), movedToo);
    assertSecretFolder(outside, outside, { platform: 'linux' });
    assert.equal(secretFolder(null, WINDOWS), null);
  });

  it('Scenario: Given a profile that is itself a link, or a data folder that names the profile by its short name, when the folder of the launch files is looked for on Windows, then the data folder in it is taken', t => {
    const { root, profile } = computer(t);
    const short = path.join(root, 'PROFIL~1');
    // Not every volume makes short names, so Windows' answer for one is made up.
    const real = fs.realpathSync.native;
    t.mock.method(fs.realpathSync, 'native', file => real(file.replace(short, profile)));
    assertSecretFolder(path.join(short, 'data'), path.join(short, 'data'));
    const link = path.join(root, 'link');
    fs.symlinkSync(profile, link, 'junction');
    withEnvironment(t, profileEnvironment(link));
    assertSecretFolder(path.join(link, 'data'), path.join(link, 'data'));
  });

  it('Scenario: Given a .threatlint folder that is a link out of the profile, when the folder of the launch files is looked for on Windows, then there is none', t => {
    const { profile, disk } = computer(t);
    fs.symlinkSync(disk, path.join(profile, '.threatlint'), 'junction');
    assertSecretFolder(path.join(disk, 'data'), null);
  });
});

describe('Feature: npm start names each data folder that other accounts may be able to open', () => {
  it('Scenario: Given data folders in and outside the profile, there yet or not, when the Workbench starts, then each one outside is named once at every start on Windows, and none elsewhere', t => {
    const { profile, disk } = computer(t);
    const lines = [];
    t.mock.method(console, 'error', line => lines.push(line));
    const missing = path.join(disk, 'missing');
    const folders = [path.join(profile, 'data'), disk, disk, missing, null];
    const named = [disk, missing].map(
      folder =>
        `Threatlint Workbench: other accounts on this computer may be able to open ${folder}, where Threatlint keeps your reports or saved connections, unless you have closed it to them. To close it, or to use a folder in your user profile, see "A data folder outside your Windows profile" in docs/workbench.md.`,
    );
    sayOpenFolders(folders, { platform: 'linux' });
    assert.deepEqual(lines, []);
    for (let start = 0; start < 2; start += 1) sayOpenFolders(folders, WINDOWS);
    assert.deepEqual(lines, [...named, ...named]);
  });
});
