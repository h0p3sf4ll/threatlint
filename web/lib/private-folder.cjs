'use strict';

/**
 * Keeps the Workbench's files from other accounts on Windows, where the modes 0700 and 0600 do
 * nothing: a folder has the access list of the one it was made in. The user's profile lets no other
 * account in, but a folder that THREATLINT_STATE_DIR or THREATLINT_HOME names elsewhere, such as
 * D:\threatlint, usually lets every local account read it, and often change it.
 *
 * - secretFolder(): the files that open a running Workbench never go into such a folder.
 * - makePrivateFolder(): a folder that Threatlint makes there itself is closed to other accounts.
 * - sayOpenFolders(): one that was there before keeps its access list, since the user may share it on
 *   purpose or keep other things in it, and the user is told.
 *
 * Elsewhere than on Windows the modes do all of this. git-shadow.cjs has the calls that read and write
 * an access list; it loads only for a folder outside the profile, so a usual start runs no program.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

/** The rights to read a file or list a folder: FILE_READ_DATA and the generic read. */
const READ_RIGHTS = 0x1 | 0x80000000;

/** Where folder really is, links resolved, also when it or folders above it do not exist yet. */
function realOf(folder) {
  const full = path.resolve(folder);
  try {
    return fs.realpathSync.native(full);
  } catch (error) {
    const above = path.dirname(full);
    // Some volumes (a RAM disk) cannot say it at all.
    if (error.code !== 'ENOENT' || above === full) return full;
    return path.join(realOf(above), path.basename(full));
  }
}

/** Whether file is folder or lies in it. */
function isWithin(folder, file) {
  const relative = path.relative(folder, file);
  return !path.isAbsolute(relative) && relative.split(path.sep)[0] !== '..';
}

/** On Windows: whether folder really lies in the user's profile, where no other account may look. */
function isInProfile(folder) {
  const real = realOf(folder);
  const { APPDATA, LOCALAPPDATA } = process.env;
  return [os.homedir(), APPDATA, LOCALAPPDATA].some(own => own && isWithin(realOf(own), real));
}

/** The folder in the profile for the secrets of every store outside it. */
const launchFolder = () => path.join(os.homedir(), '.threatlint', 'launch');

/**
 * Where the files go that open the running Workbench of `store` (launch-secret and launch-port): the
 * store itself, or on Windows, for a store outside the user's profile, a folder in the profile with a
 * name made from the store's. So they are safe there on a disk without access lists too. null: without
 * a store, or when ~/.threatlint itself leads out of the profile. Whoever reads the files finds the
 * folder the same way: ide/vscode/launch-folder.js has a copy.
 */
function secretFolder(store, { platform = process.platform } = {}) {
  if (!store || platform !== 'win32' || isInProfile(store)) return store || null;
  if (!isInProfile(launchFolder())) return null;
  const name = crypto.createHash('sha256').update(realOf(store).toLowerCase()).digest('hex');
  return path.join(launchFolder(), name.slice(0, 16));
}

/**
 * Makes folder, and those above it that are missing, for the user alone; one that is there stays as it
 * is. On Windows, outside the profile, the topmost new one gets an access list of its own, which the
 * others inherit: SYSTEM, Administrators and the user by name, because the owner of what an elevated
 * process makes is Administrators. A disk without access lists cannot do that: sayOpenFolders() says so.
 */
function makePrivateFolder(folder) {
  const made = fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  if (made === undefined || process.platform !== 'win32' || isInProfile(made)) return;
  const { currentUserSid, protectFolder } = require('./git-shadow.cjs');
  const user = currentUserSid();
  if (!user) return;
  try {
    protectFolder(fs.realpathSync.native(made), user);
  } catch {
    /* It is open as its parent is, and the user is told at the next start. */
  }
}

/** Whether nobody but the user, SYSTEM and Administrators may read or change what is in folder. */
function isClosed(folder, user) {
  const { privateDacl, readAccessListInto, WRITE_RIGHTS } = require('./git-shadow.cjs');
  try {
    const list = readAccessListInto(folder, launchFolder());
    return privateDacl(list, user, WRITE_RIGHTS | READ_RIGHTS);
  } catch {
    return false;
  }
}

/**
 * Says at the start of the Workbench which of the folders with the user's data other accounts may
 * open, as far as it can tell. On Windows only, and only for a folder outside the profile. Never throws.
 */
function sayOpenFolders(folders, { say = line => console.error(line) } = {}) {
  if (process.platform !== 'win32') return;
  const outside = folders.filter(folder => folder && fs.existsSync(folder) && !isInProfile(folder));
  if (!outside.length) return;
  try {
    // An access list is read through a file, which no other account may be able to change.
    if (isInProfile(launchFolder())) fs.mkdirSync(launchFolder(), { recursive: true });
  } catch {
    /* Then no list can be read, and each folder counts as open. */
  }
  const user = require('./git-shadow.cjs').currentUserSid();
  for (const folder of new Set(outside.map(realOf)))
    if (!isClosed(folder, user))
      say(
        `Threatlint Workbench: other accounts may be able to open ${folder}, where Threatlint keeps your reports or saved connections. Close it to them, or use a folder in your user profile: see "A data folder outside your Windows profile" in docs/workbench.md.`,
      );
}

module.exports = { isInProfile, makePrivateFolder, sayOpenFolders, secretFolder };
