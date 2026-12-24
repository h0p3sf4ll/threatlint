'use strict';

/**
 * Which folders keep the Workbench's files from other accounts on Windows (lib/private-folder.cjs, and
 * the VS Code extension's copy of one rule, ide/vscode/launch-folder.js). Each test has a made-up
 * profile in the run's temporary folder and a folder beside it, as if on another disk. The Windows rows
 * start the real icacls and whoami, on those folders only; the tests answer for the PowerShell that reads
 * who owns a folder. tooling-misc-invariants.test.cjs has the whole way from npm start to the extension.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { profileEnvironment, withEnvironment, temporaryDirectory } = require('./helpers/fs-env.cjs');
const { sayOpenFolders, secretFolder } = require('../lib/private-folder.cjs');
const gitShadow = require('../lib/git-shadow.cjs');
const extension = require('../../ide/vscode/launch-folder.js');

const ON_WINDOWS = {
  skip: process.platform !== 'win32' && 'Windows only: elsewhere the file modes keep others out',
};

const ANOTHER_ACCOUNT = 'S-1-5-21-1-2-3-1002';
const TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';

/** The user of this process, read once. */
let readSid;
const userSid = () => (readSid ??= gitShadow.currentUserSid());

/**
 * { profile, disk, security }: the profile of this process until the test ends, a folder outside it, and
 * what PowerShell says of a folder (owner and access list) where a test sets it. It says of the others
 * that the user owns them, with the list icacls reads, and that those above disk are the system's.
 */
function computer(t) {
  const root = fs.realpathSync.native(temporaryDirectory(t, 'threatlint-private-folder-'));
  const profile = path.join(root, 'profile');
  const disk = path.join(root, 'disk');
  for (const folder of [profile, disk]) fs.mkdirSync(folder);
  withEnvironment(t, profileEnvironment(profile));
  const security = new Map();
  const { protectFolder, readAccessListInto } = gitShadow;
  // The temporary folder of some computers lets other accounts in, and disk would inherit that.
  if (process.platform === 'win32') protectFolder(disk);
  const say = folder =>
    security.get(folder) ??
    (folder.startsWith(disk)
      ? `O:${userSid()}G:BA${readAccessListInto(folder, root)}`
      : 'O:SYG:SYD:P(A;OICI;FA;;;SY)');
  const start = childProcess.execFileSync;
  t.mock.method(childProcess, 'execFileSync', (file, args, options) =>
    path.basename(file) === 'powershell.exe'
      ? options.env.THREATLINT_FOLDERS.split('|').map(say).join('\r\n')
      : start(file, args, options),
  );
  return { profile, disk, security };
}

/** A folder that was there before Threatlint, which every local account may read. */
function sharedFolder(disk, name) {
  const folder = path.join(disk, name);
  fs.mkdirSync(folder);
  const words = [folder, '/grant', '*S-1-5-32-545:(OI)(CI)RX'];
  childProcess.execFileSync('icacls', words, { stdio: 'ignore', windowsHide: true });
  return folder;
}

/** The one message that names a folder which other accounts may be able to open. */
const openFolder = folder =>
  `Threatlint Workbench: other accounts may be able to open ${folder}, where Threatlint keeps your reports or saved connections. Close it to them, or use a folder in your user profile: see "A data folder outside your Windows profile" in docs/workbench.md.`;

/** The folders that sayOpenFolders() names, each in the one message there is. */
function openOnes(folders) {
  return folders.filter(folder => {
    const lines = [];
    sayOpenFolders([folder], { say: line => lines.push(line) });
    if (lines.length) assert.deepEqual(lines, [openFolder(folder)]);
    return lines.length > 0;
  });
}

/** What the console is told while the test runs, instead of on the console. */
function consoleLines(t) {
  const lines = [];
  t.mock.method(console, 'error', line => lines.push(line));
  return lines;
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
      const before = gitShadow.readAccessListInto(shared, disk);
      makers['the session history'](shared).save();
      assert.deepEqual(openOnes([shared]), [shared]);
      assert.equal(gitShadow.readAccessListInto(shared, disk), before);
    },
  );

  // What Windows says of a folder that was there before, and of the ones around it. `mine` is a list for
  // the user and SYSTEM alone, and `drive` the root of a data drive as Windows formats it.
  const mine = user => `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;${user})`;
  const drive =
    'O:BAG:SYD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;0x1301bf;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;0x1200a9;;;BU)';
  const system = `O:${TRUSTED_INSTALLER}G:SYD:P(A;;FA;;;${TRUSTED_INSTALLER})(A;OICIIO;GA;;;CO)`;
  const FOUND = [
    [
      'the user owns, on a data drive',
      { folder: user => `O:${user}${mine(user)}`, root: drive },
      false,
    ],
    [
      'Administrators own, on the system drive',
      { folder: user => `O:BAG:BA${mine(user)}`, root: system },
      false,
    ],
    [
      'the user owns, by its owner rights',
      { folder: user => `O:${user}G:BAD:P(A;OICI;FA;;;OW)` },
      false,
    ],
    ['another account owns', { folder: user => `O:${ANOTHER_ACCOUNT}G:BA${mine(user)}` }, true],
    [
      'another account owns, open to its owner',
      { folder: () => `O:${ANOTHER_ACCOUNT}G:BAD:P(A;OICI;FA;;;OW)` },
      true,
    ],
    [
      'the user owns, in a folder that others may rename',
      { above: () => 'O:BAG:BAD:AI(A;OICIID;0x1301bf;;;AU)' },
      true,
    ],
    [
      'the user owns, in a folder whose entries others may delete',
      { above: () => 'O:BAG:BAD:P(A;;DT;;;BU)' },
      true,
    ],
    [
      'the user owns, in a folder that another account owns',
      { above: user => `O:${ANOTHER_ACCOUNT}G:BA${mine(user)}` },
      true,
    ],
    ['nobody can say who owns', { folder: () => '' }, true],
  ];
  for (const [whose, says, open] of FOUND)
    it(
      `Scenario: Given a data folder that only the user may read and that ${whose}, when the Workbench starts, then the user is ${open ? 'told' : 'told nothing'}`,
      ON_WINDOWS,
      t => {
        const { disk, security } = computer(t);
        const folder = path.join(disk, 'data');
        fs.mkdirSync(folder);
        const user = userSid();
        gitShadow.protectFolder(folder, user);
        if (says.folder) security.set(folder, says.folder(user));
        if (says.above) security.set(disk, says.above(user));
        if (says.root) security.set(path.parse(disk).root, says.root);
        assert.deepEqual(openOnes([folder]), open ? [folder] : []);
      },
    );

  it(
    'Scenario: Given another account that makes the data folder just before Threatlint does, when Threatlint keeps data there, then the user is told at once',
    ON_WINDOWS,
    t => {
      const { disk, security } = computer(t);
      const folder = path.join(disk, 'data');
      const lines = consoleLines(t);
      const make = fs.mkdirSync;
      t.mock.method(fs, 'mkdirSync', (made, ...rest) => {
        if (made === folder && !fs.existsSync(folder)) {
          make(folder);
          const user = userSid();
          gitShadow.protectFolder(folder, user);
          security.set(folder, `O:${ANOTHER_ACCOUNT}G:BA${mine(user)}`);
        }
        return make(made, ...rest);
      });
      makers['the session history'](folder);
      assert.deepEqual(lines, [openFolder(folder)]);
    },
  );

  it(
    'Scenario: Given folders to look at, when their owners are read, then the PowerShell of Windows runs once with a fixed command that has no folder name in it, and no answer leaves each one unknown',
    ON_WINDOWS,
    t => {
      const folders = ["D:\\it's $(here)", 'D:\\'];
      let answer = () => 'O:BAD:P\r\n\r\n';
      const start = t.mock.method(childProcess, 'execFileSync', () => answer());
      assert.deepEqual(gitShadow.readSecurity(folders), ['O:BAD:P', '']);
      const [[file, args, options], ...more] = start.mock.calls.map(call => call.arguments);
      assert.deepEqual(more, []);
      const system = path.join(process.env.SystemRoot, 'System32');
      assert.equal(file, path.join(system, 'WindowsPowerShell', 'v1.0', 'powershell.exe'));
      assert.deepEqual(args, [
        '-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        "$env:THREATLINT_FOLDERS -split '\\|' | ForEach-Object { try { (Get-Acl -LiteralPath $_ -ErrorAction Stop).Sddl } catch { '' } }",
      ]);
      assert.equal(options.env.THREATLINT_FOLDERS, folders.join('|'));
      answer = () => assert.fail('it cannot start');
      assert.deepEqual(gitShadow.readSecurity(folders), ['', '']);
    },
  );

  /** What another account may do to the new folder before it is closed to it. */
  const intruders = {
    'puts a link to a folder of the user in its place': (folder, users) => {
      fs.renameSync(folder, `${folder}-aside`);
      fs.symlinkSync(users, folder, 'junction');
    },
    'puts a folder of its own in its place': folder => {
      fs.renameSync(folder, `${folder}-aside`);
      fs.mkdirSync(folder);
    },
    'puts a file in it': folder => fs.writeFileSync(path.join(folder, 'secrets.key'), 'known'),
  };
  for (const [what, intrude] of Object.entries(intruders))
    it(
      `Scenario: Given a new data folder that is not closed yet, when another account ${what}, then no key is made there, the user is told, and the access list of the user's folder stays`,
      ON_WINDOWS,
      t => {
        const { disk } = computer(t);
        const users = sharedFolder(disk, 'users');
        const before = gitShadow.readAccessListInto(users, disk);
        const folder = path.join(disk, 'data');
        withEnvironment(t, { THREATLINT_HOME: folder });
        const start = childProcess.execFileSync;
        let intruded = false;
        t.mock.method(childProcess, 'execFileSync', (...call) => {
          if (!intruded && fs.existsSync(folder)) {
            intruded = true;
            intrude(folder, users);
          }
          return start(...call);
        });
        assert.throws(makers['the secrets key'], {
          message: `Another program changed ${folder} while Threatlint was making it, so Threatlint saved nothing there. Check that folder and delete it, or use a folder in your user profile: see "A data folder outside your Windows profile" in docs/workbench.md.`,
        });
        assert.equal(gitShadow.readAccessListInto(users, disk), before);
        assert.deepEqual(fs.readdirSync(users), []);
      },
    );

  it(
    'Scenario: Given a disk whose list for the user does not let this process write, when Threatlint makes a data folder there, then the folder gets the list of the one above it again and the user is told at once',
    ON_WINDOWS,
    t => {
      const { disk } = computer(t);
      const shared = sharedFolder(disk, 'shared');
      const folder = path.join(shared, 'data');
      const lines = consoleLines(t);
      const write = fs.writeFileSync;
      t.mock.method(fs, 'writeFileSync', (file, ...rest) => {
        if (path.dirname(String(file)) === folder)
          throw Object.assign(new Error('EPERM'), { code: 'EPERM' });
        return write(file, ...rest);
      });
      makers['the session history'](folder);
      assert.deepEqual(lines, [openFolder(folder)]);
      const other = path.join(shared, 'other');
      fs.mkdirSync(other);
      assert.equal(
        gitShadow.readAccessListInto(folder, disk),
        gitShadow.readAccessListInto(other, disk),
      );
    },
  );

  it(
    'Scenario: Given a folder on a network drive, when Threatlint makes a data folder there, then its access list is not changed and the user is told at once, and once only',
    ON_WINDOWS,
    t => {
      const { disk } = computer(t);
      const lines = consoleLines(t);
      const share = '\\\\server.invalid\\share';
      // Only names are made up: nothing asks a server, and no program starts.
      const real = fs.realpathSync.native;
      t.mock.method(fs.realpathSync, 'native', file => real(file).replace(disk, share));
      const start = t.mock.method(
        childProcess,
        'execFileSync',
        () => '"pc\\user","S-1-5-21-1-2-3-1001"',
      );
      const folder = path.join(disk, 'data');
      makers['the session history'](folder);
      sayOpenFolders([folder]);
      assert.deepEqual(lines, [openFolder(path.join(share, 'data'))]);
      const words = start.mock.calls.flatMap(call => call.arguments[1]);
      assert.deepEqual(
        words.filter(word => ['/reset', '/grant:r'].includes(word)),
        [],
      );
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
