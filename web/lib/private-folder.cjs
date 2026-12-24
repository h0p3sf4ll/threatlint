'use strict';

/**
 * Which data folders keep the Workbench's files from other accounts on Windows, where the modes 0700
 * and 0600 do nothing: a folder has the access list of the one it was made in. The user's profile lets
 * no other account in, but a folder that THREATLINT_STATE_DIR or THREATLINT_HOME names elsewhere, such
 * as D:\threatlint, usually lets every local account read it, and often change it.
 *
 * - secretFolder(): the files that open a running Workbench never go into such a folder.
 * - sayOpenFolders(): `npm start` names such a folder, at every start.
 *
 * Threatlint neither reads nor changes an access list: docs/workbench.md says how the user closes a
 * folder. Elsewhere than on Windows the modes do all of this.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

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

/** Whether folder or one above it is a link, or cannot be looked at. */
function hasLink(folder) {
  try {
    if (fs.lstatSync(folder).isSymbolicLink()) return true;
  } catch (error) {
    if (error.code !== 'ENOENT') return true;
  }
  const above = path.dirname(folder);
  return above !== folder && hasLink(above);
}

/**
 * On Windows: whether folder lies in the user's profile, where no other account may look, both as it is
 * written and with its links resolved. Another account may be able to turn a link outside the profile
 * elsewhere, so one that leads into it does not count. A path without links may write the profile in
 * another way: C:\Users\RUNNER~1 is a short name.
 */
function isInProfile(folder) {
  const written = path.resolve(folder);
  const { APPDATA, LOCALAPPDATA } = process.env;
  return [os.homedir(), APPDATA, LOCALAPPDATA].some(
    own =>
      own &&
      isWithin(realOf(own), realOf(written)) &&
      (isWithin(own, written) || !hasLink(written)),
  );
}

/**
 * Where the files go that open the running Workbench of `store` (launch-secret and launch-port): the
 * store itself, or on Windows, for a store outside the user's profile, a folder in the profile with a
 * name made from the store's. So they are safe there on a disk without access lists too. null: without
 * a store, or when ~/.threatlint itself leads out of the profile. Whoever reads the files finds the
 * folder the same way: ide/vscode/launch-folder.js has a copy.
 */
function secretFolder(store, { platform = process.platform } = {}) {
  if (!store || platform !== 'win32' || isInProfile(store)) return store || null;
  const launch = path.join(os.homedir(), '.threatlint', 'launch');
  if (!isInProfile(launch)) return null;
  const name = crypto.createHash('sha256').update(realOf(store).toLowerCase()).digest('hex');
  return path.join(launch, name.slice(0, 16));
}

/** On Windows: names each of the user's data folders that is outside the profile, there yet or not. */
function sayOpenFolders(folders, { platform = process.platform } = {}) {
  if (platform !== 'win32') return;
  for (const folder of new Set(folders.filter(Boolean).map(each => path.resolve(each))))
    if (!isInProfile(folder))
      console.error(
        `Threatlint Workbench: other accounts on this computer may be able to open ${folder}, where Threatlint keeps your reports or saved connections, unless you have closed it to them. To close it, or to use a folder in your user profile, see "A data folder outside your Windows profile" in docs/workbench.md.`,
      );
}

module.exports = { sayOpenFolders, secretFolder };
