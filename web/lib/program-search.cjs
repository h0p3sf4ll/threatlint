'use strict';

/**
 * On Windows, a program started by its bare name ('git', 'py') is looked for in the working folder
 * before PATH, so a reviewed repository that holds its own git.exe would have that file run with
 * the user's rights. Loading this file first makes Windows search PATH only, by setting
 * NoDefaultCurrentDirectoryInExePath, which libuv, CreateProcess and cmd.exe all honour.
 *
 * The variable is set only on Windows and only when it is absent (Windows checks that it exists, so
 * a value the user set is kept); macOS and Linux never search the working folder unasked. Every
 * Node entry point requires this file before anything else, and the closed list in
 * web/tests/program-search.test.cjs fails when one does not (docs/development.md, "Start programs
 * from PATH only"). An environment written from nothing for a child loses the variable, so the
 * child's own children would search their working folder again: build it through withProgramSearch.
 */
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

if (process.platform === 'win32' && process.env[VARIABLE] === undefined)
  process.env[VARIABLE] = '1';

module.exports = { VARIABLE, withProgramSearch };
