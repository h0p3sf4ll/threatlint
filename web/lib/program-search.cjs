'use strict';

/**
 * What a program the Workbench starts may pick up from a working folder, settled once for the
 * whole process. Every Node entry point requires this file before anything else, and the closed
 * list in web/tests/program-search.test.cjs fails when one does not (docs/development.md, "Start
 * programs from PATH only"). Loading it changes the process environment in three ways:
 *
 * - Windows only: a program started by its bare name ('git', 'py') is looked for in the working
 *   folder before PATH, so a reviewed repository that holds its own git.exe would have that file
 *   run with the user's rights. NoDefaultCurrentDirectoryInExePath, which libuv, CreateProcess and
 *   cmd.exe all honour, makes Windows search PATH only. It is set only when absent (Windows checks
 *   that it exists, so a value the user set is kept); macOS and Linux never search the working
 *   folder unasked. An environment written from nothing for a child loses the variable, so the
 *   child's own children would search their working folder again: build it through
 *   withProgramSearch.
 * - Every system: PYTHONPATH keeps only its absolute entries, and is removed when none is left.
 *   Python makes every entry absolute against the working folder of the process that reads it, so
 *   an empty entry (a leading, doubled or trailing separator, as setx leaves them) or a relative
 *   one such as "." names that folder; on Windows an entry is absolute only with a drive letter
 *   and a separator or as a share, since \py names a folder on the working folder's drive. Programs the Workbench starts by name (semgrep, aws, a
 *   user's own tool) may be Python console scripts and inherit this environment, so one started
 *   from a repository would import a sitecustomize.py or a package of its own name from there.
 *   Nothing later in the process sets PYTHONPATH (web/tests/inherited-pythonpath.test.cjs reads
 *   the sources for it), so every child, inherited or copied, gets the cleaned value. The
 *   Workbench's own Python children still find the package: python-cli.cjs puts its absolute
 *   folder first.
 * - Every system: PATH keeps only its absolute entries by the same rule. When none is left it is
 *   the System32 folder on Windows and is removed elsewhere (see below). libuv looks for a program
 *   named without a folder in the child's PATH (on Windows in
 *   this process's when the child's env has none) and joins a relative or empty entry to the
 *   child's working folder, which for the review tools is the reviewed repository: a first entry
 *   such as rel\bin, ".", an empty one, or a misspelt %VARIABLE% folder that never expands, would
 *   start the grep or git the repository holds there. The children's own children (a decompressor
 *   that file -z starts, git's helpers) search the PATH they inherit the same way. On Windows a
 *   double quote at either end of an entry is not part of its folder, as libuv reads it, so such an
 *   entry counts by the text inside, and an entry that opens a double quote without closing it is
 *   dropped, since libuv would read the entries after it as part of it. libuv reads a single quote
 *   at either end of an entry as a quote too. An entry that starts with one is never kept, which
 *   drops a working single-quoted absolute entry ('C:\tools') as well; one that only ends with one
 *   keeps the drive or share it starts with, which libuv reads the same once it sets the quote
 *   aside. So no kept entry starts with a single quote, one that starts with a double quote closes
 *   it at its end, and libuv reads every kept entry alone and as an absolute folder, never as a
 *   relative one. The review tools clean PATH again in each environment they write for a child
 *   (keepAbsolutePath), in case something changed it since. Never left empty: an empty PATH is
 *   one empty entry, the working folder, for a POSIX reader (libuv on macOS and Linux, an MSYS2
 *   program on Windows). On macOS and Linux it is removed, and each reader takes its own default
 *   folders. On Windows it is never removed: for a child whose env has no PATH, libuv searches
 *   this process's own PATH, which code may have set again since this module loaded, joins a
 *   relative entry of it to the child's working folder, and hands that PATH to the child. So on
 *   Windows a PATH of which nothing is kept, or a missing one, is the System32 folder
 *   (windowsSystemFolder), where Windows' own programs are.
 */
const path = require('node:path');

const VARIABLE = 'NoDefaultCurrentDirectoryInExePath';

/** Whether env names the variable in any case (Windows variable names are case-insensitive). */
function hasVariable(env) {
  const wanted = VARIABLE.toLowerCase();
  return Object.keys(env).some(name => name.toLowerCase() === wanted);
}

/** env for a child: on Windows a copy that holds the variable when env lacks it; elsewhere env itself. */
function withProgramSearch(env, platform = process.platform) {
  if (platform !== 'win32' || hasVariable(env)) return env;
  return { ...env, [VARIABLE]: '1' };
}

/**
 * Whether a PYTHONPATH or PATH entry names the same folder whatever the reading process's working
 * folder. On Windows only a drive letter, a colon and a separator (C:\py, C:/py) or a share (two
 * separators and a host name) does: Python reads a rooted entry without a drive (\py, /py, \)
 * against the drive of its working folder and a drive-relative one (C:py) against that drive's
 * own folder, and path.win32.isAbsolute calls the rooted ones absolute. The Workbench's own PATH
 * searches use it too: libuv starts a program found under a rooted folder on the drive of the
 * child's working folder, while the search looked on the Workbench's.
 */
function isAbsoluteEntry(entry, platform) {
  if (platform !== 'win32') return path.posix.isAbsolute(entry);
  return /^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/])/.test(entry);
}

/** The absolute entries of a PYTHONPATH value on platform, joined; '' when there are none. */
function absolutePythonPath(value, platform = process.platform) {
  const delimiter = platform === 'win32' ? path.win32.delimiter : path.posix.delimiter;
  return String(value || '')
    .split(delimiter)
    .filter(entry => isAbsoluteEntry(entry, platform))
    .join(delimiter);
}

/**
 * Whether absolutePath keeps a PATH entry: an absolute one (isAbsoluteEntry), on Windows also once a
 * double quote at either end is set aside, which libuv reads the entry without. On Windows an entry
 * that opens a double quote and does not close it is never kept: libuv reads such an entry on across
 * every ';' up to the closing quote or the end of the value, so the entries after it would be lost.
 */
function isKeptPathEntry(entry, platform) {
  if (platform !== 'win32') return isAbsoluteEntry(entry, platform);
  if (entry.startsWith('"') && (entry.length < 2 || !entry.endsWith('"'))) return false;
  return isAbsoluteEntry(entry.replace(/^"/, '').replace(/"$/, ''), platform);
}

/**
 * The System32 folder PATH is on Windows when none of its entries is kept: System32 below the
 * Windows folder env names, SystemRoot or else windir, each taken only when written with a drive
 * letter and a separator (a relative value would name a folder below the working folder, a share
 * one on another host) and holding no ';', '"' or "'", which libuv reads in PATH as a separator or
 * a quote (C:\Windows;rel would leave the relative entry rel\System32), else below C:\Windows. env
 * is this process's environment unless a caller names another; the folder is the machine's, so a
 * child's env is never asked.
 */
function windowsSystemFolder(env = process.env) {
  const windows = [env.SystemRoot, env.windir].find(value =>
    /^[A-Za-z]:[\\/][^;"']*$/.test(value ?? ''),
  );
  return path.win32.join(windows ?? 'C:\\Windows', 'System32');
}

/**
 * The entries of a PATH value on platform that name the same folder whatever the reader's working
 * folder, joined, in order and as written; the value itself when every entry does. When none does,
 * '' on macOS and Linux and the System32 folder (windowsSystemFolder) on Windows, where PATH is
 * never empty. Split at every separator, inside quotes too, as CreateProcess and the C libraries
 * read it.
 */
function absolutePath(value, platform = process.platform) {
  const delimiter = platform === 'win32' ? path.win32.delimiter : path.posix.delimiter;
  const text = String(value ?? '');
  const entries = text.split(delimiter);
  const kept = entries.filter(entry => isKeptPathEntry(entry, platform));
  if (kept.length === entries.length) return text;
  if (kept.length === 0 && platform === 'win32') return windowsSystemFolder();
  return kept.join(delimiter);
}

/**
 * Keeps only the absolute entries of PATH in env, in place (in any case on Windows); a value whose
 * entries are all absolute is not touched. When none is left PATH is removed on macOS and Linux;
 * on Windows it is the System32 folder, also when env has no PATH. Returns env.
 */
function keepAbsolutePath(env, platform = process.platform) {
  const names = Object.keys(env).filter(name =>
    platform === 'win32' ? name.toUpperCase() === 'PATH' : name === 'PATH',
  );
  for (const name of names) {
    const kept = absolutePath(env[name], platform);
    if (!kept) delete env[name];
    else if (kept !== env[name]) env[name] = kept;
  }
  if (platform === 'win32' && names.length === 0) env.PATH = windowsSystemFolder();
  return env;
}

/**
 * Keeps only the absolute entries of PYTHONPATH in env, in place (in any case on Windows), and
 * removes it when none is left; a value that is already absolute is not touched. Returns env.
 */
function keepAbsolutePythonPath(env, platform = process.platform) {
  for (const name of Object.keys(env)) {
    if (platform === 'win32' ? name.toUpperCase() !== 'PYTHONPATH' : name !== 'PYTHONPATH')
      continue;
    const kept = absolutePythonPath(env[name], platform);
    if (kept === env[name]) continue;
    if (kept) env[name] = kept;
    else delete env[name];
  }
  return env;
}

if (process.platform === 'win32' && process.env[VARIABLE] === undefined)
  process.env[VARIABLE] = '1';
keepAbsolutePythonPath(process.env);
keepAbsolutePath(process.env);

module.exports = {
  VARIABLE,
  withProgramSearch,
  absolutePythonPath,
  keepAbsolutePythonPath,
  absolutePath,
  keepAbsolutePath,
  windowsSystemFolder,
  isAbsoluteEntry,
};
