'use strict';

/**
 * Replaces one file atomically and privately: the caller's already-serialized bytes go to a new
 * "<file>.<random UUID>.tmp" beside it, opened exclusively (flag wx, so an existing file or symlink
 * at that name is never followed) with mode 0600, which is then renamed over the target. Outside
 * Windows the temporary file is set to exactly 0600 before the rename, so a restrictive umask
 * cannot leave it narrower than owner read-write. The target itself is never chmodded: the rename
 * replaces it with the temporary file, whose mode can never be wider than 0600, and a chmod that
 * fails therefore does so before the commit, leaving the old file intact. On any failure the
 * temporary file is removed and the original error is rethrown.
 *
 * The kernel never creates directories and has no options: callers own serialization, directory
 * creation (and its 0700 mode) and how a failure is reported. fs is called through the shared
 * node:fs object at call time, so test spies on fs see every step.
 */
const fs = require('node:fs');
const crypto = require('node:crypto');

function writeFileAtomic(file, data) {
  const temporary = `${file}.${crypto.randomUUID()}.tmp`;
  try {
    fs.writeFileSync(temporary, data, { mode: 0o600, flag: 'wx' });
    if (process.platform !== 'win32') fs.chmodSync(temporary, 0o600);
    fs.renameSync(temporary, file);
  } catch (error) {
    try {
      fs.unlinkSync(temporary);
    } catch {
      /* Keep the original error; the temporary file may already be gone. */
    }
    throw error;
  }
}

module.exports = { writeFileAtomic };
