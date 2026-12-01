'use strict';

/**
 * How the child-process guard names a program: the base name of the file, in lower case, without
 * surrounding quotes and without .exe, .cmd, .bat or .com. Its own module, so a caller (the render
 * proof checking THREATLINT_BROWSER_EXECUTABLE) can name a program the same way without installing
 * the guard.
 */

/** 'C:\\Tools\\GH.EXE' -> 'gh'; '"/usr/bin/python3"' -> 'python3'. */
function programName(file) {
  const text = String(file)
    .trim()
    .replace(/^["']+|["']+$/g, '');
  const base = text.split(/[\\/]/).pop() || text;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|com)$/, '');
}

module.exports = { programName };
