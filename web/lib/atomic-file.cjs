'use strict';

/**
 * Replaces one file atomically and privately: the caller's already-serialized bytes go to a new
 * "<file>.<random UUID>.tmp" beside it, opened exclusively (flag wx, so an existing file or symlink
 * at that name is never followed) with mode 0600, which is then renamed over the target. Outside
 * Windows the temporary file is set to exactly 0600 before the rename, so a restrictive umask
 * cannot leave it narrower than owner read-write. The target itself is never chmodded: the rename
 * replaces it with the temporary file, whose mode can never be wider than 0600, and a chmod that
 * fails therefore does so before the commit, leaving the old file intact. On any failure the
 * temporary file is removed, but only when this call created it (a file or link already at that
 * name, refused with EEXIST, is left alone), and the original error is rethrown.
 *
 * One option, ifModeRefused, says what happens when the volume refuses that chmod (EPERM, ENOTSUP,
 * EOPNOTSUPP or ENOSYS, as a CIFS mount owned by another uid, a FAT volume or some FUSE mounts do):
 * 'fail' (the default) throws before the rename; 'continue' renames anyway. Continuing is safe
 * because the file was created with mode 0600, so a volume that honours modes never holds it wider,
 * and on a volume that ignores modes no chmod could have narrowed it. Any other chmod error fails
 * before the rename either way.
 *
 * Windows refuses to replace a file that another program has open, if only to read it, so there the
 * rename is tried again for a moment (whenReleased()). Callers own serialization, directory
 * creation (and its 0700 mode) and how a failure is reported; the kernel never creates directories.
 * fs is called through the shared node:fs object at call time, so test spies on fs see every step.
 */
const fs = require('node:fs');
const crypto = require('node:crypto');

/** The chmod codes with which a volume says it does not support file modes. */
const MODE_REFUSED = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS']);

/** What Windows answers while another program holds a file; elsewhere they are lasting refusals. */
const HELD = new Set(['EPERM', 'EACCES', 'EBUSY']);
const PAUSES_MS = [5, 10, 20, 40, 80];

/** The result of action(), which on Windows is tried again, for about 0.2 s, while a file is held. */
function whenReleased(action) {
  for (const pause of process.platform === 'win32' ? PAUSES_MS : []) {
    try {
      return action();
    } catch (error) {
      if (!HELD.has(error?.code)) throw error;
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, pause);
  }
  return action();
}

function writeFileAtomic(file, data, { ifModeRefused = 'fail' } = {}) {
  if (ifModeRefused !== 'fail' && ifModeRefused !== 'continue')
    throw new TypeError("writeFileAtomic: ifModeRefused must be 'fail' or 'continue'");
  const temporary = `${file}.${crypto.randomUUID()}.tmp`;
  // Whether the path may hold a file this call made, and so must be cleaned up after a failure.
  let ours = true;
  try {
    try {
      fs.writeFileSync(temporary, data, { mode: 0o600, flag: 'wx' });
    } catch (error) {
      // EEXIST is the exclusive create refusing a path that is not ours. Any other failure may come
      // after the create (ENOSPC while writing), so the partial file is ours to remove.
      ours = error?.code !== 'EEXIST';
      throw error;
    }
    if (process.platform !== 'win32') {
      try {
        fs.chmodSync(temporary, 0o600);
      } catch (error) {
        if (!(ifModeRefused === 'continue' && MODE_REFUSED.has(error?.code))) throw error;
      }
    }
    whenReleased(() => fs.renameSync(temporary, file));
  } catch (error) {
    if (ours) {
      try {
        fs.unlinkSync(temporary);
      } catch {
        /* Keep the original error; the temporary file may already be gone. */
      }
    }
    throw error;
  }
}

module.exports = { whenReleased, writeFileAtomic };
