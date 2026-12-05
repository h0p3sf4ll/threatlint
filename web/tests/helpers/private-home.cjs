'use strict';

/**
 * A made-up profile folder for the review tools' git builder (web/lib/git-shadow.cjs). On Windows
 * the builder makes its base only in a private parent, and the Workbench always makes the private
 * folder it reads access lists into, <profile>\.threatlint\git-shadow, under os.homedir(), which
 * Windows takes from USERPROFILE. A test file whose code reaches the builder without naming a parent
 * (the tools' own builder, made at the first git call) calls usePrivateHome() once at its top: before
 * its tests USERPROFILE names a folder made in the run's temporary folder with the builder's own
 * owner-only grant (the icacls calls the process guard allows), so the builder never reads or makes
 * anything in the developer's profile folder; after them USERPROFILE is restored and the folder
 * removed. A child the tests start with process.env inherits the made-up folder. On Linux and macOS
 * the builder reads no profile folder, so nothing changes there.
 */
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { before, after } = require('node:test');

// git-shadow.cjs OWNER_ONLY_GRANT, word for word (not required from there: some test files pin that
// the builder loads only at the first git call).
const OWNER_ONLY_GRANT = [
  '/inheritance:r',
  '/grant:r',
  '*S-1-5-18:(OI)(CI)F',
  '*S-1-5-32-544:(OI)(CI)F',
  '*S-1-3-4:(OI)(CI)F',
];

/** Gives a folder in the run's temporary folder the builder's owner-only list. Windows only. */
function makeOwnerOnly(folder) {
  for (const words of [['/reset'], OWNER_ONLY_GRANT])
    childProcess.execFileSync('icacls', [folder, ...words, '/L'], {
      cwd: folder,
      stdio: 'ignore',
      windowsHide: true,
    });
}

/**
 * For one test t on Windows: home and temp (a folder below it) made owner-only and USERPROFILE
 * naming home until the test ends, so the builder takes temp, when the test names it the
 * temporary folder, as a private parent and makes its base there. Elsewhere nothing.
 */
function usePrivateProfile(t, home, temp) {
  if (process.platform !== 'win32') return;
  makeOwnerOnly(home);
  makeOwnerOnly(temp);
  const saved = process.env.USERPROFILE;
  process.env.USERPROFILE = home;
  t.after(() => {
    if (saved === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = saved;
  });
}

function usePrivateHome() {
  if (process.platform !== 'win32') return;
  let home = null;
  let saved;
  before(() => {
    home = fs.realpathSync.native(
      fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-test-profile-')),
    );
    makeOwnerOnly(home);
    saved = process.env.USERPROFILE;
    process.env.USERPROFILE = home;
  });
  after(() => {
    if (saved === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = saved;
    if (home !== null) fs.rmSync(home, { recursive: true, force: true });
  });
}

module.exports = { usePrivateHome, usePrivateProfile };
