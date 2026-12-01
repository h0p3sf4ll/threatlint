'use strict';

/**
 * How the child-process guard names a program: the base name of the file, in lower case, without
 * surrounding quotes and without .exe, .cmd, .bat or .com. Its own module, so a caller (the render
 * proof checking THREATLINT_BROWSER_EXECUTABLE) can name a program the same way without installing
 * the guard. isAbsoluteEntry tells an allow-list entry that is a path from one that is a name, for
 * the guard and its git policy alike.
 */

const path = require('node:path');

/** 'C:\\Tools\\GH.EXE' -> 'gh'; '"/usr/bin/python3"' -> 'python3'. */
function programName(file) {
  const text = String(file)
    .trim()
    .replace(/^["']+|["']+$/g, '');
  const base = text.split(/[\\/]/).pop() || text;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|com)$/, '');
}

/** True for an absolute path on this system or a Windows one ('C:\\Tools\\x.exe' everywhere). */
function isAbsoluteEntry(entry) {
  return path.isAbsolute(entry) || path.win32.isAbsolute(entry);
}

module.exports = { programName, isAbsoluteEntry };
