'use strict';

/**
 * How the child-process guard reads a call into the programs it would run. It decides what a call
 * runs and whether a shell string can be read at all; it does not decide whether a program may
 * run (no-child-process.cjs) or what git may do (git-policy.cjs), and it starts nothing.
 *
 * - The file itself, named as program-name.cjs names it ('C:\Tools\GH.EXE' is gh).
 * - For a shell string (exec, execSync, shell: true, or a shell such as sh -c, bash -c, cmd /c or
 *   powershell -Command started directly), the first word of every command in it, after any
 *   NAME=value prefixes and redirections. The string is read with that shell's own quoting (sh:
 *   single and double quotes and backslash; cmd: double quotes and ^; PowerShell: single and double
 *   quotes) and split, outside quotes, at &&, ||, |, & (not the & of 2>&1, >& or &>), ; (not in
 *   cmd), new lines, parentheses and backticks. exec('gh auth token') therefore runs gh,
 *   spawn('git status && docker ps', { shell: true }) runs git and docker, and
 *   exec('node -e "a();b()"') runs node alone.
 *
 * A shell string the guard cannot vouch for is one with a backtick, $(, <( or >( anywhere (quoted
 * or not), a quote that is never closed, or, for PowerShell, (, & or Invoke-Expression (iex):
 * analyse() names its problems, and the guard refuses it whatever programs it names. Its programs
 * are still named, the inside of the substitution included, so exec('git log $(semgrep
 * --version)') is refused naming git and semgrep.
 *
 * Not covered: the program a shell resolves by PATH or alias (the guard checks the name the call
 * spells), and a script naming a program on a later line it builds.
 */

const { programName } = require('./program-name.cjs');

const SHELLS = new Map([
  ['sh', 'posix'],
  ['bash', 'posix'],
  ['dash', 'posix'],
  ['zsh', 'posix'],
  ['ksh', 'posix'],
  ['cmd', 'cmd'],
  ['powershell', 'powershell'],
  ['pwsh', 'powershell'],
]);

/**
 * Splits a shell script into commands, each a list of words with their quotes removed, reading
 * quotes the way that shell does: kind 'posix' (sh, bash: single and double quotes, backslash),
 * 'cmd' (double quotes only, ^ escapes) or 'powershell' (single and double quotes). Commands end at
 * &&, ||, |, & (but not the & of a redirection such as 2>&1, >& or &>), ; (not in cmd), new lines,
 * parentheses and backticks, so the inside of $(...), `...` and <(...) is read as commands of its
 * own. unclosed is true when a quote is never closed.
 */
function splitCommands(script, kind) {
  const text = String(script);
  const commands = [];
  let words = [];
  let word = '';
  let inWord = false;
  let quote = null;
  const endWord = () => {
    if (inWord) words.push(word);
    word = '';
    inWord = false;
  };
  const endCommand = () => {
    endWord();
    if (words.length) commands.push(words);
    words = [];
  };
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    const next = text[index + 1];
    if (quote === "'") {
      if (char === "'") quote = null;
      else word += char;
    } else if (quote === '"') {
      if (char === '"') quote = null;
      else if (
        kind === 'posix' &&
        char === '\\' &&
        next !== undefined &&
        '$`"\\\n'.includes(next)
      ) {
        word += next;
        index++;
      } else word += char;
    } else if (char === '"' || (char === "'" && kind !== 'cmd')) {
      quote = char;
      inWord = true;
    } else if (
      next !== undefined &&
      ((kind === 'posix' && char === '\\') || (kind === 'cmd' && char === '^'))
    ) {
      word += next;
      inWord = true;
      index++;
    } else if (char === ' ' || char === '\t') {
      endWord();
    } else if ('\n\r()`'.includes(char) || (char === ';' && kind !== 'cmd')) {
      endCommand();
    } else if (char === '|') {
      endCommand();
      if (next === '|' || next === '&') index++;
    } else if (
      char === '&' &&
      (/[<>]/.test(text[index - 1] ?? '') || (kind === 'posix' && next === '>'))
    ) {
      word += char;
      inWord = true;
    } else if (char === '&') {
      endCommand();
      if (next === '&') index++;
    } else {
      word += char;
      inWord = true;
    }
  }
  const unclosed = quote !== null;
  endCommand();
  return { commands, unclosed };
}

const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
const BARE_REDIRECTION = /^\d*(>>?|<|&>|>&)$/;

/** The program a command's words run and its arguments, or null: skips NAME=value and redirections. */
function commandOf(words) {
  let at = 0;
  // The NAME=value words in front of the program: variables the shell sets for it alone.
  const env = {};
  while (at < words.length) {
    const word = words[at];
    if (BARE_REDIRECTION.test(word)) at += 2;
    else if (ASSIGNMENT.test(word)) {
      const equals = word.indexOf('=');
      env[word.slice(0, equals)] = word.slice(equals + 1);
      at += 1;
    } else if (/^\d*[<>]/.test(word) || /^[@!{}$]+$/.test(word)) at += 1;
    else break;
  }
  if (at >= words.length) return null;
  return {
    name: programName(words[at].replace(/^@+/, '')),
    args: words.slice(at + 1),
    direct: false,
    env,
  };
}

/** Why the guard cannot vouch for a shell script: [] when it can read every command in it. */
function scriptProblems(script, kind, unclosed) {
  const text = String(script);
  const problems = [];
  if (text.includes('`')) problems.push('a backtick');
  if (text.includes('$(')) problems.push('a command substitution $(...)');
  if (/[<>]\(/.test(text)) problems.push('a process substitution <(...)');
  if (unclosed) problems.push('a quote that is never closed');
  if (kind === 'powershell') {
    if (text.includes('(')) problems.push('a PowerShell subexpression (...)');
    if (text.includes('&')) problems.push('the PowerShell call operator &');
    if (/(^|[^\w-])(iex|invoke-expression)([^\w-]|$)/i.test(text)) {
      problems.push('PowerShell Invoke-Expression');
    }
  }
  return problems;
}

/** The commands a shell script runs, and why the guard cannot vouch for it. */
function readScript(script, kind) {
  const { commands, unclosed } = splitCommands(script, kind);
  return {
    commands: commands.map(commandOf).filter(Boolean),
    problems: scriptProblems(script, kind, unclosed),
  };
}

/** The script a shell started directly runs, or null: sh -c X, cmd /d /s /c X, pwsh -Command X. */
function shellScript(name, args) {
  if (name === 'cmd') {
    const at = args.findIndex(arg => /^\/[ck]$/i.test(String(arg)));
    return at === -1 ? null : args.slice(at + 1).join(' ');
  }
  if (name === 'powershell' || name === 'pwsh') {
    const at = args.findIndex(arg => /^-(c|command)$/i.test(String(arg)));
    return at === -1 ? null : args.slice(at + 1).join(' ');
  }
  const at = args.findIndex(arg => /^-[a-z]*c[a-z]*$/i.test(String(arg)));
  return at === -1 ? null : String(args[at + 1] ?? '');
}

/** The kind of shell the shell option names: true is /bin/sh, or cmd.exe on Windows. */
function shellKind(shell) {
  if (typeof shell === 'string') return SHELLS.get(programName(shell)) ?? 'posix';
  return process.platform === 'win32' ? 'cmd' : 'posix';
}

/**
 * What a call would run: { commands: [{ name, args, direct }], problems }. file and args as spawn
 * takes them; shell is true (or a shell's name) for exec, execSync and the shell option. A shell
 * that runs a script (sh -c, cmd /c, pwsh -Command) is only the vehicle: the commands are the
 * script's. direct is true when the command is file itself. problems says why the guard cannot
 * vouch for a script (a substitution, an unclosed quote, a PowerShell construct).
 */
function analyse(file, args = [], shell = false) {
  const list = args.map(String);
  if (shell) {
    const named = typeof shell === 'string' ? programName(shell) : null;
    const read = readScript([file, ...list].join(' '), shellKind(shell));
    // A shell option that names something other than a shell is a program of its own.
    if (named && !SHELLS.has(named))
      read.commands.unshift({ name: named, args: [], direct: false });
    return read;
  }
  const name = programName(file);
  const script = SHELLS.has(name) ? shellScript(name, list) : null;
  if (script === null) return { commands: [{ name, args: list, direct: true }], problems: [] };
  return readScript(script.replace(/^"(.*)"$/s, '$1'), SHELLS.get(name));
}

/** Every program a call would run, by name. */
function programsOf(file, args = [], shell = false) {
  return analyse(file, args, shell).commands.map(command => command.name);
}

module.exports = { SHELLS, analyse, programsOf };
