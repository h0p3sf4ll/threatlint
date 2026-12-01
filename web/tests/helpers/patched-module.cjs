'use strict';

/**
 * Load a private copy of a CommonJS module whose source has exact text edits applied, to model a half-made change
 * (for example a provider added to one table but not wired anywhere else). The copy resolves its own requires
 * from the real file's folder and never replaces the cached module.
 *
 * Each edit is [anchor, replacement]. An anchor must occur exactly once, so a test fails loudly, instead of
 * passing for the wrong reason, when the source it models has moved on.
 */

const fs = require('node:fs');
const Module = require('node:module');
const path = require('node:path');

function loadPatched(file, edits) {
  let source = fs.readFileSync(file, 'utf8');
  for (const [anchor, replacement] of edits) {
    const count = source.split(anchor).length - 1;
    if (count !== 1)
      throw new Error(
        `Patch anchor must occur exactly once in ${path.basename(file)}, found ${count}: ${anchor}`,
      );
    source = source.replace(anchor, () => replacement);
  }
  const copy = new Module(file, module);
  copy.filename = file;
  copy.paths = Module._nodeModulePaths(path.dirname(file));
  copy._compile(source, file);
  return copy.exports;
}

module.exports = { loadPatched };
