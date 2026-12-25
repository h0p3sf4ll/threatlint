'use strict';

/**
 * Reads one file by a descriptor on which it was checked first, so that what was checked is what is
 * read: whoever may write in the folder can put another file at the name at any moment. A link at the
 * name is never followed. fs is called through the shared node:fs object at call time, so test spies on
 * fs see every step.
 */
const fs = require('node:fs');

/** The code of the error for something at the name that is no regular file: a link, a folder, a pipe. */
const NOT_REGULAR = 'ENOTFILE';

// Linux and macOS: an open fails on a link at the last name, and does not wait for a pipe's writer.
const { O_RDONLY, O_NONBLOCK = 0, O_NOFOLLOW = 0 } = fs.constants;
const READ_FLAGS = O_RDONLY | O_NONBLOCK | O_NOFOLLOW;

const notRegular = () =>
  Object.assign(new Error('This is not a regular file'), { code: NOT_REGULAR });

/** A descriptor for reading. Throws what check() throws, or why there is none. */
function openChecked(file, check) {
  try {
    return fs.openSync(file, READ_FLAGS);
  } catch (error) {
    // Nothing is read from it, so its name may answer for it.
    const info = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!info) throw error;
    check(info);
    throw info.isFile() ? error : notRegular();
  }
}

/**
 * The text of a regular file. check(info) gets its fs.Stats and throws to refuse it; for a file that
 * cannot be opened, or a link, those of lstat. Throws the system's error, or one with the code NOT_REGULAR.
 */
function readRegularFile(file, check = () => {}) {
  const descriptor = openChecked(file, check);
  try {
    const info = fs.fstatSync(descriptor);
    check(info);
    // Windows has no O_NOFOLLOW: it opened what the link leads to.
    const isLink = !O_NOFOLLOW && fs.lstatSync(file).isSymbolicLink();
    if (isLink || !info.isFile()) throw notRegular();
    return fs.readFileSync(descriptor, 'utf8');
  } finally {
    fs.closeSync(descriptor);
  }
}

module.exports = { readRegularFile, NOT_REGULAR };
