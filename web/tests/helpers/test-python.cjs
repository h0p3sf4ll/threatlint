'use strict';

/**
 * Python for tests that render a PDF for real: the bundled md_to_pdf.py or the threatlint one-pager
 * command, which start no program and open no connection, and nothing else.
 *
 * usePython() declares Python to the child-process guard for this test process and the node
 * processes it starts (permit(['python']), which allows only those two and the module-path probe
 * of python-module-path.test.cjs), and points
 * THREATLINT_PYTHON at an interpreter found on PATH by file name alone, so the launcher's own
 * interpreter probe (python -c "import importlib.util ...") never starts. A Windows app execution
 * alias (the zero-byte python.exe under WindowsApps, which offers the Microsoft Store) is skipped.
 * When nothing is found, the launcher's own fallback name is used, so a start fails as before.
 * A THREATLINT_PYTHON that is already set is kept.
 */

const fs = require('node:fs');
const path = require('node:path');

/** The first interpreter on PATH by the launcher's names (python, py on Windows; python3, python elsewhere), or null. */
function interpreterOnPath(env = process.env, platform = process.platform) {
  const names = platform === 'win32' ? ['python.exe', 'py.exe'] : ['python3', 'python'];
  const separator = platform === 'win32' ? ';' : ':';
  for (const directory of String(env.PATH || env.Path || '').split(separator)) {
    if (!directory) continue;
    for (const name of names) {
      const file = path.join(directory, name);
      try {
        const stat = fs.statSync(file);
        if (stat.isFile() && stat.size > 0) return file;
      } catch {
        // Not here.
      }
    }
  }
  return null;
}

/** Declares Python for this test process and returns the interpreter THREATLINT_PYTHON names. */
function usePython() {
  require('./no-child-process.cjs').permit(['python']);
  if (!process.env.THREATLINT_PYTHON) {
    process.env.THREATLINT_PYTHON =
      interpreterOnPath() || (process.platform === 'win32' ? 'python' : 'python3');
  }
  return process.env.THREATLINT_PYTHON;
}

module.exports = { usePython, interpreterOnPath };
