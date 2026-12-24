'use strict';

// Where a local Workbench (npm start) keeps launch-secret and launch-port: its data folder, or on
// Windows, for a data folder outside the user's profile, which other accounts can often read, a folder
// in the profile. The extension is packaged on its own and cannot load web/lib, so this is a copy of
// the rule in web/lib/private-folder.cjs secretFolder, which says why; web/tests/private-folder.test.cjs
// holds both to the same answers.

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
    if (error.code !== 'ENOENT' || above === full) return full;
    return path.join(realOf(above), path.basename(full));
  }
}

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

/** Whether folder lies in the user's profile, both as it is written and with its links resolved. */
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

/** The folder with the launch files of the Workbench whose data folder is store, or null for none. */
function secretFolder(store, { platform = process.platform } = {}) {
  if (platform !== 'win32' || isInProfile(store)) return store;
  const launch = path.join(os.homedir(), '.threatlint', 'launch');
  if (!isInProfile(launch)) return null;
  const name = crypto.createHash('sha256').update(realOf(store).toLowerCase()).digest('hex');
  return path.join(launch, name.slice(0, 16));
}

module.exports = { secretFolder };
