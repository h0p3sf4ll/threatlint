'use strict';

// The program the extension starts, as a full path found on PATH alone. On Windows, Node looks for
// a program named without a folder ('threatlint', 'claude') in the working folder before PATH, so
// an opened repository that holds threatlint.exe would have it run with the user's rights. The
// extension host is shared with other extensions, so the extension never sets a process-wide
// variable to change that: it resolves the name here instead. A configured path that names a
// folder is the user's choice and is used as it is; macOS and Linux never search the working
// folder unasked, so there the name is passed on unchanged. The started program's own children
// (the Claude CLI starts git in the workspace) follow the same rule through childOptions: each
// child gets its own copy of the environment with NoDefaultCurrentDirectoryInExePath. On every
// system that copy also keeps only the absolute entries of PYTHONPATH (childEnv).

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
 * searching only absolute PATH entries (isAbsoluteEntry) and never the working folder, or null
 * when there is none. A rooted entry without a drive is not absolute there: libuv starts a program
 * found under it on the drive of the child's working folder, the workspace, while the search
 * looked on the host's.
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
    if (!isAbsoluteEntry(folder, 'win32')) continue;
    const found = names.map(file => path.win32.join(folder, file)).find(exists);
    if (found) return found;
  }
  return null;
}

const SEARCH_RULE = 'NoDefaultCurrentDirectoryInExePath';

/**
 * Whether a PYTHONPATH or PATH entry names the same folder whatever the reading process's working
 * folder.
 * On Windows only a drive letter, a colon and a separator (C:\py, C:/py) or a share (two
 * separators and a host name) does: Python reads a rooted entry without a drive (\py, /py, \)
 * against the drive of its working folder and a drive-relative one (C:py) against that drive's
 * own folder, and path.win32.isAbsolute calls the rooted ones absolute.
 */
function isAbsoluteEntry(entry, platform) {
  if (platform !== 'win32') return path.posix.isAbsolute(entry);
  return /^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/])/.test(entry);
}

/**
 * The absolute entries of a PYTHONPATH value on platform, joined; '' when there are none. The
 * Workbench's rule (web/lib/program-search.cjs absolutePythonPath, held to the same table as this
 * one by web/tests/inherited-pythonpath.test.cjs): Python makes every entry absolute against the
 * working folder of the process that reads it, so an empty, relative or (on Windows) driveless
 * entry names the workspace folder or its drive for the threatlint CLI, a Python console script,
 * started there.
 */
function absolutePythonPath(value, platform = process.platform) {
  const delimiter = platform === 'win32' ? path.win32.delimiter : path.posix.delimiter;
  return String(value || '')
    .split(delimiter)
    .filter(entry => isAbsoluteEntry(entry, platform))
    .join(delimiter);
}

/** The names of env that are PYTHONPATH on platform (any case on Windows) and need cleaning. */
function unsafePythonPathNames(env, platform) {
  return Object.keys(env).filter(
    name =>
      (platform === 'win32' ? name.toUpperCase() === 'PYTHONPATH' : name === 'PYTHONPATH') &&
      absolutePythonPath(env[name], platform) !== env[name],
  );
}

/**
 * The environment for a child the extension starts, always its own copy so the host's
 * environment, shared with other extensions, is never changed:
 * - on Windows a copy of the host's that carries NoDefaultCurrentDirectoryInExePath (added as '1'
 *   when no spelling of it is there), so programs the child starts by a bare name are not taken
 *   from its working folder either;
 * - on every system PYTHONPATH keeps only its absolute entries, and is left out when none is left.
 * Undefined (inherited) on macOS and Linux when the host's PYTHONPATH needs no change.
 */
function childEnv({ env = process.env, platform = process.platform } = {}) {
  const unsafe = unsafePythonPathNames(env, platform);
  if (platform !== 'win32' && !unsafe.length) return undefined;
  const copy = { ...env };
  for (const name of unsafe) {
    const kept = absolutePythonPath(copy[name], platform);
    if (kept) copy[name] = kept;
    else delete copy[name];
  }
  if (
    platform === 'win32' &&
    !Object.keys(copy).some(name => name.toUpperCase() === SEARCH_RULE.toUpperCase())
  )
    copy[SEARCH_RULE] = '1';
  return copy;
}

/**
 * execFile options with the child's own environment from childEnv, built from the env the caller
 * passes in options when there is one, else from the host's (seams.env, process.env by default).
 * Neither the options nor either environment is changed. The options come back as they are on
 * macOS and Linux when that environment needs no change.
 */
function childOptions(options, { env = process.env, platform = process.platform } = {}) {
  const own = childEnv({ env: options.env ?? env, platform });
  return own ? { ...options, env: own } : options;
}

module.exports = { absolutePythonPath, childEnv, childOptions, resolveProgram };
