'use strict';

/**
 * The team library's sign-in file, <storageDir>/shared-library.json, as far as the desktop needs it
 * before the Workbench starts, and a Workbench with no team library needs it at all. session.cjs owns
 * the file and re-exports this; it is a module of its own because session.cjs loads the Workbench's
 * agents (through library-model.cjs), which read THREATLINT_DATA_DIR once, and desktop/main.cjs sets
 * that only when it starts the Workbench.
 */
const path = require('node:path');
const { writeFileAtomic } = require('../atomic-file.cjs');
const { NOT_REGULAR, readRegularFile } = require('../regular-file.cjs');

const FILE = 'shared-library.json';
/** The codes with which a file says that there is none to read: missing, or not a regular file. */
const NONE = new Set(['ENOENT', 'ENOTDIR', NOT_REGULAR]);

/**
 * The file's content when it is a regular file that holds a saved sign-in, else null. A missing or
 * malformed file, or one that is not a regular file (a link), holds none: the Workbench starts
 * signed out from such a file anyway. Throws when the file cannot be looked at or read, so a caller
 * that tries again (Windows can refuse a file for a moment) never takes a refusal for no sign-in.
 */
function storedSignIn(file) {
  const value = storedFile(file);
  return value && value.session != null ? value : null;
}

/**
 * The file's content when it is a regular file holding a JSON object, else null (missing, malformed,
 * or not a regular file: a link). Throws when the file cannot be looked at or read.
 */
function storedFile(file) {
  let text;
  try {
    text = readRegularFile(file);
  } catch (error) {
    if (NONE.has(error?.code)) return null;
    throw error;
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

/** Whether storageDir holds a saved sign-in that forgetStoredSession would clear. Reads only. */
function hasStoredSession(storageDir) {
  return storedSignIn(path.join(storageDir, FILE)) !== null;
}

/**
 * Clears the saved sign-in in storageDir and keeps everything else the file holds: the origin,
 * consent, the dismissed banner and any field a newer build added. Synchronous and atomic (mode
 * 0600), with no network call. The desktop calls it when the refresh token saved here may already
 * have been used through a copy of this folder (desktop/store-migration.cjs): once the copy has
 * refreshed twice, Supabase refuses the token saved here (refresh_token_already_used); after one
 * refresh it answers it with the copy's current pair, and the two would go on sharing one session.
 * Answers whether a sign-in was cleared; a file
 * that holds none (storedSignIn) is left as it is.
 */
function forgetStoredSession(storageDir) {
  const file = path.join(storageDir, FILE);
  const value = storedSignIn(file);
  if (!value) return false;
  // session.cjs writes the file in this form.
  writeFileAtomic(file, `${JSON.stringify({ ...value, session: null }, null, 2)}\n`);
  return true;
}

/**
 * Marks a saved GitHub sign-in in storageDir paused (githubSessionPaused, the mark email mode also
 * writes) and keeps everything else the file holds. A Workbench with no team library this launch (no
 * project, or settings that are not valid: a rollback release, say) calls it once it listens. Nobody
 * shows as signed in then, so the reports saved meanwhile are not that person's to share on an
 * earlier answer: when GitHub mode takes the sign-in up again, it moves that person's consent up to
 * that moment, as at a new sign-in (session.cjs). Without the mark it would take the sign-in up as if
 * the person had been signed in all along. Synchronous and atomic (mode 0600), with no network call.
 * Answers whether it marked one; a file with no GitHub sign-in, or one already marked, is left as it
 * is. Throws when the file cannot be looked at or read.
 */
function pauseStoredGitHubSession(storageDir) {
  const file = path.join(storageDir, FILE);
  const value = storedFile(file);
  if (!value || value.githubSession == null || value.githubSessionPaused === true) return false;
  writeFileAtomic(file, `${JSON.stringify({ ...value, githubSessionPaused: true }, null, 2)}\n`);
  return true;
}

module.exports = { FILE, forgetStoredSession, hasStoredSession, pauseStoredGitHubSession };
