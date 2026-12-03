'use strict';

// The program the extension starts, as a full path found on PATH alone. On Windows, Node looks for
// a program named without a folder ('threatlint', 'claude') in the working folder before PATH, so
// an opened repository that holds threatlint.exe would have it run with the user's rights. The
// extension host is shared with other extensions, so the extension never sets a process-wide
// variable to change that: it resolves the name here instead. A configured path that names a
// folder is the user's choice and is used as it is; macOS and Linux never search the working
// folder unasked, so there the name is passed on unchanged. The started program's own children
// (the Claude CLI starts git in the workspace) follow the same rule through childOptions: each
// child gets its own copy of the environment with NoDefaultCurrentDirectoryInExePath.

const fs = require('node:fs');
const path = require('node:path');

function isFile(file) {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

/** PATH from an environment, in whatever case Windows spelled its name. */
function pathValue(env) {
  const key = Object.keys(env).find(name => name.toUpperCase() === 'PATH');
  return key === undefined ? '' : String(env[key] ?? '');
}

/**
 * The program to start for a configured name: on Windows a bare name becomes the first file that
 * Node would find for it on PATH (name.com, then name.exe; an extension given is tried first),
 * searching only absolute PATH entries and never the working folder, or null when there is none.
 */
function resolveProgram(
  configured,
  { env = process.env, platform = process.platform, exists = isFile } = {},
) {
  const name = String(configured ?? '');
  if (platform !== 'win32' || !name || /[\\/]/.test(name) || path.win32.isAbsolute(name))
    return name || null;
  const names = [...(path.win32.extname(name) ? [name] : []), `${name}.com`, `${name}.exe`];
  for (const entry of pathValue(env).split(';')) {
    const folder = entry.trim().replace(/^"(.*)"$/, '$1');
    if (!folder || !path.win32.isAbsolute(folder)) continue;
    const found = names.map(file => path.win32.join(folder, file)).find(exists);
    if (found) return found;
  }
  return null;
}

const SEARCH_RULE = 'NoDefaultCurrentDirectoryInExePath';

/**
 * The environment for a child the extension starts: on Windows a copy of the host's that carries
 * NoDefaultCurrentDirectoryInExePath (added as '1' when no spelling of it is there), so programs
 * the child starts by a bare name are not taken from its working folder either; the host's own
 * environment, shared with other extensions, is never changed. Elsewhere undefined: inherited.
 */
function childEnv({ env = process.env, platform = process.platform } = {}) {
  if (platform !== 'win32') return undefined;
  const copy = { ...env };
  if (!Object.keys(copy).some(name => name.toUpperCase() === SEARCH_RULE.toUpperCase()))
    copy[SEARCH_RULE] = '1';
  return copy;
}

/** execFile options plus the child's own environment from childEnv, when there is one. */
function childOptions(options, seams) {
  const env = childEnv(seams);
  return env ? { ...options, env } : options;
}

module.exports = { childEnv, childOptions, resolveProgram };
