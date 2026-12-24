'use strict';

/**
 * Keeps the Workbench's files from other accounts on Windows, where the modes 0700 and 0600 do
 * nothing: a folder has the access list of the one it was made in. The user's profile lets no other
 * account in, but a folder that THREATLINT_STATE_DIR or THREATLINT_HOME names elsewhere, such as
 * D:\threatlint, usually lets every local account read it, and often change it.
 *
 * - secretFolder(): the files that open a running Workbench never go into such a folder.
 * - makePrivateFolder(): a folder that Threatlint makes there itself is closed to other accounts, or
 *   the user is told at once: a disk without permissions or a network drive.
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

/** The folders that sayOpenFolders() has named. */
const named = new Set();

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

/** The topmost folder of the path that does not exist yet; null when folder is there. */
function topmostMissing(folder) {
  const above = path.dirname(folder);
  if (above === folder || fs.existsSync(folder)) return null;
  return topmostMissing(above) || folder;
}

/** Whether file is still the folder that `made` (fs.lstatSync) describes: not a link, not another one. */
function isStill(file, made) {
  try {
    const now = fs.lstatSync(file, { bigint: true });
    return now.isDirectory() && require('./git-shadow.cjs').sameFile(now, made);
  } catch {
    return false;
  }
}

/**
 * Closes folder, just made, to every account but SYSTEM, Administrators and the user by name (the owner
 * of what an elevated process makes is Administrators). When that fails, or when this process can then
 * not use the folder, it inherits its parent's list again, as when it was made. Until it is closed,
 * another account may be able to put files in it, or a folder or link of its own in its place: throws then.
 */
function closeFolder(folder, user) {
  const { protectFolder, resetFolder } = require('./git-shadow.cjs');
  const made = fs.lstatSync(folder, { bigint: true });
  let found = [];
  try {
    protectFolder(folder, user);
    found = fs.readdirSync(folder);
    const file = path.join(folder, `check-${crypto.randomBytes(8).toString('hex')}`);
    fs.writeFileSync(file, '', { flag: 'wx' });
    fs.rmSync(file);
  } catch {
    try {
      resetFolder(folder);
    } catch {
      /* A disk without access lists. */
    }
  }
  if (found.length || !isStill(folder, made))
    throw new Error(
      `Another program changed ${folder} while Threatlint was making it, so Threatlint saved nothing there. Check that folder and delete it, or use a folder in your user profile: see "A data folder outside your Windows profile" in docs/workbench.md.`,
    );
}

/**
 * Makes folder, and those above it that are missing, for the user alone; one that is there stays as it
 * is. On Windows, outside the profile, the topmost new one is made and closed first, and the others
 * inherit its list. One on a network drive is left as it is, because its server may know the user by
 * another SID. The user is told at once of a new folder that is not closed.
 */
function makePrivateFolder(folder) {
  const top = process.platform === 'win32' ? topmostMissing(path.resolve(folder)) : null;
  const outside = top !== null && !isInProfile(top);
  if (outside) {
    const onNetwork = realOf(top).startsWith('\\\\');
    // Read first: it takes a program, and the new folder is open until it is closed.
    const user = onNetwork ? null : require('./git-shadow.cjs').currentUserSid();
    // mkdirSync gives undefined when another process has made it meanwhile.
    if (fs.mkdirSync(top, { recursive: true }) !== undefined && user) closeFolder(top, user);
  }
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  if (outside) sayOpenFolders([folder]);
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
 * Says which of the folders with the user's data other accounts may open, as far as it can tell: at the
 * start of the Workbench, and when it makes one; each folder once. On Windows only, and only for a folder
 * outside the profile. Never throws.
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
  for (const folder of new Set(outside.map(realOf))) {
    if (named.has(folder) || isClosed(folder, user)) continue;
    named.add(folder);
    say(
      `Threatlint Workbench: other accounts may be able to open ${folder}, where Threatlint keeps your reports or saved connections. Close it to them, or use a folder in your user profile: see "A data folder outside your Windows profile" in docs/workbench.md.`,
    );
  }
}

module.exports = { isInProfile, makePrivateFolder, sayOpenFolders, secretFolder };
