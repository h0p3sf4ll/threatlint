'use strict';

/**
 * Keeps the Workbench's files from other accounts on Windows, where the modes 0700 and 0600 do
 * nothing: a folder has the access list of the one it was made in. The user's profile lets no other
 * account in, but a folder that THREATLINT_STATE_DIR or THREATLINT_HOME names elsewhere, such as
 * D:\threatlint, usually lets every local account read it, and often change it.
 *
 * - secretFolder(): the files that open a running Workbench never go into such a folder.
 * - makePrivateFolder(): a folder that Threatlint makes there itself is closed to other accounts from
 *   the start, or the user is told at once: a disk without permissions, a network drive, no PowerShell.
 * - sayOpenFolders(): one that was there before keeps its access list, since the user may share it on
 *   purpose or keep other things in it, and the user is told. Its owner and the folders above it count
 *   too: an owner can always open a folder again, and who may rename a folder can put another there.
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

/** The rights to rename or delete a folder: DELETE on it, or FILE_DELETE_CHILD on the one above. */
const DELETE_RIGHT = 0x10000;
const DELETE_CHILD_RIGHT = 0x40;
/** The rights to give oneself any other: WRITE_DAC, WRITE_OWNER and the generic all. */
const TAKE_RIGHTS = 0x40000 | 0x80000 | 0x10000000;

/** TrustedInstaller, which owns the root of the system drive. */
const TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
/** Who may own a folder besides the user: SYSTEM, Administrators and TrustedInstaller. */
const SYSTEM_OWNERS = ['SY', 'BA', TRUSTED_INSTALLER];

/** What git-shadow.cjs readSecurity() gives for a folder: its owner, its group and its access list. */
const SECURITY = /^O:(S-[\d-]+|[A-Z]{2})(?:G:(?:S-[\d-]+|[A-Z]{2}))?(D:.*)$/;

/** The folders that sayOpen() has named. */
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
 * Makes sure that this process can use folder, just made, once close() has closed it. When it cannot, or
 * when close() fails, the folder inherits its parent's list, as any new one.
 */
function keepUsable(folder, close = () => {}) {
  try {
    close();
    const file = path.join(folder, `check-${crypto.randomBytes(8).toString('hex')}`);
    fs.writeFileSync(file, '', { flag: 'wx' });
    fs.rmSync(file);
  } catch {
    try {
      require('./git-shadow.cjs').resetFolder(folder);
    } catch {
      /* A disk without access lists. */
    }
  }
}

/**
 * Closes folder, just made with its parent's list, to every account but SYSTEM, Administrators and the
 * user by name (the owner of what an elevated process makes is Administrators). Until it is closed,
 * another account may be able to put files in it, or a folder or link of its own in its place: throws then.
 */
function closeFolder(folder, user) {
  const made = fs.lstatSync(folder, { bigint: true });
  let found = [];
  keepUsable(folder, () => {
    require('./git-shadow.cjs').protectFolder(folder, user);
    found = fs.readdirSync(folder);
  });
  if (found.length || !isStill(folder, made))
    throw new Error(
      `Another program changed ${folder} while Threatlint was making it, so Threatlint saved nothing there. Check that folder and delete it, or use a folder in your user profile: see "A data folder outside your Windows profile" in docs/workbench.md.`,
    );
}

/**
 * Makes folder, and those above it that are missing, for the user alone; one that is there stays as it
 * is. On Windows, outside the profile, the topmost new one is made first, closed from the start, and the
 * others inherit its list. One on a network drive is left as it is, because its server may know the user
 * by another SID. The user is told at once of a new folder that is not closed, and of one that could only
 * be closed after it was made: who opened it before that can still move it away and put another there.
 */
function makePrivateFolder(folder) {
  const top = process.platform === 'win32' ? topmostMissing(path.resolve(folder)) : null;
  const outside = top !== null && !isInProfile(top);
  let wasOpen = false;
  if (outside && !realOf(top).startsWith('\\\\')) {
    const { currentUserSid, makeUserFolder } = require('./git-shadow.cjs');
    // Read first: it takes a program, and a folder that mkdirSync makes is open until it is closed.
    const user = currentUserSid();
    if (user && makeUserFolder(top, user)) keepUsable(top);
    // mkdirSync gives undefined when another process has made it meanwhile.
    else if (fs.mkdirSync(top, { recursive: true }) !== undefined && user) {
      closeFolder(top, user);
      wasOpen = true;
    }
  }
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  if (wasOpen) sayOpen(realOf(folder));
  else if (outside) sayOpenFolders([folder]);
}

/** folder and the folders above it, up to the root of its drive. */
function chainOf(folder) {
  const above = path.dirname(folder);
  return above === folder ? [folder] : [folder, ...chainOf(above)];
}

/** An access list without the entries that only new files and folders inherit, and TrustedInstaller's. */
function entriesOnFolder(list) {
  return list.replace(/\([^()]*\)/g, entry => {
    const [, flags, , , , sid] = entry.slice(1, -1).split(';');
    return /^(?:..)*IO/.test(flags) || sid === TRUSTED_INSTALLER ? '' : entry;
  });
}

/**
 * Whether nobody but the user, SYSTEM and Administrators may read or change what is in folder, or put
 * another folder in its place. `security` has what readSecurity() gives for each folder of its chain.
 */
function isClosed(folder, user, security) {
  const { privateDacl, WRITE_RIGHTS } = require('./git-shadow.cjs');
  return chainOf(folder).every(at => {
    const [, owner, list] = SECURITY.exec(security.get(at)) ?? [];
    const isOwn = owner === user || (owner === 'LA' && String(user).endsWith('-500'));
    if (!owner || (!isOwn && !SYSTEM_OWNERS.includes(owner))) return false;
    if (at === folder) return privateDacl(list, user, WRITE_RIGHTS | READ_RIGHTS);
    // Nobody can rename the root of a drive, and Windows lets every account "delete" that of a data drive.
    const rename = path.dirname(at) === at ? 0 : DELETE_RIGHT;
    return privateDacl(entriesOnFolder(list), user, DELETE_CHILD_RIGHT | TAKE_RIGHTS | rename);
  });
}

/** Says, once, that other accounts may open folder, a real path. */
function sayOpen(folder, say = line => console.error(line)) {
  if (named.has(folder)) return;
  named.add(folder);
  say(
    `Threatlint Workbench: other accounts may be able to open ${folder}, where Threatlint keeps your reports or saved connections. Close it to them, or use a folder in your user profile: see "A data folder outside your Windows profile" in docs/workbench.md.`,
  );
}

/**
 * Says which of the folders with the user's data other accounts may open, as far as it can tell: at the
 * start of the Workbench, and when it makes one; each folder once. On Windows only, and only for a folder
 * outside the profile. Never throws.
 */
function sayOpenFolders(folders, { say } = {}) {
  if (process.platform !== 'win32') return;
  const there = folders.filter(folder => folder && fs.existsSync(folder) && !isInProfile(folder));
  const outside = [...new Set(there.map(realOf))].filter(folder => !named.has(folder));
  if (!outside.length) return;
  const { currentUserSid, readSecurity } = require('./git-shadow.cjs');
  const user = currentUserSid();
  const chain = [...new Set(outside.flatMap(chainOf))];
  const read = readSecurity(chain);
  const security = new Map(chain.map((folder, index) => [folder, read[index]]));
  for (const folder of outside) if (!isClosed(folder, user, security)) sayOpen(folder, say);
}

module.exports = { isInProfile, makePrivateFolder, sayOpenFolders, secretFolder };
