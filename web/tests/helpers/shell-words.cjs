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
 * A shell started directly so that it runs the developer's start-up files before its script (a
 * login or interactive shell such as bash -lc or zsh -ilc, zsh without -f, cmd /c without /d) is a
 * program of the call too, and a problem: those files can start anything. bash with BASH_ENV set is
 * the same, which the guard judges from the env (analyse names the shell).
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

/**
 * True when a shell of this kind would replace part of an unquoted word before the program sees
 * it: posix $NAME, ${NAME} and a leading ~ (and a glob, *, ? or [); cmd %NAME% (and !NAME! with
 * delayed expansion); PowerShell $NAME and $env:NAME (and a leading ~ or @). The words have lost
 * their quotes, so a quoted one counts too: the guard expands nothing and cannot tell where such
 * a word points.
 */
function shellExpands(kind, word) {
  const text = String(word);
  if (kind === 'cmd') return /[%!]/.test(text);
  if (kind === 'powershell') return /\$|^[~@]/.test(text);
  return /[$*?[]|^~/.test(text);
}

/**
 * The program a command's words run and its arguments, or null: skips NAME=value and redirections.
 * kind is the shell's (splitCommands), kept on the command so a caller can tell which words it
 * expands (shellExpands).
 */
function commandOf(words, kind) {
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
    kind,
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

/**
 * The commands a shell script runs, and why the guard cannot vouch for it. Each command also has
 * assigned: the names the script sets with commands of their own (GIT_DIR=x; git commit), which
 * the shell hands to every later program when the environment exports them.
 */
function readScript(script, kind) {
  const { commands: split, unclosed } = splitCommands(script, kind);
  const commands = [];
  const assigned = [];
  for (const words of split) {
    const command = commandOf(words, kind);
    if (command) commands.push(command);
    else {
      const names = words.filter(word => ASSIGNMENT.test(word));
      assigned.push(...names.map(word => word.slice(0, word.indexOf('='))));
    }
  }
  return {
    commands: commands.map(command => ({ ...command, assigned })),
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

/**
 * Why a shell started directly runs the developer's own start-up files before its script, or
 * null: a login or interactive posix shell (-l, --login, -i, or a bundle such as -ilc or -lc
 * before the script), zsh without -f (it reads ~/.zshenv even for zsh -c), and cmd /c or /k
 * without /d before it (cmd then runs the AutoRun commands in the developer's registry; Node's
 * own shell option passes /d). Those files can start any program, which the guard never sees.
 */
function startupProblem(name, args) {
  if (name === 'cmd') {
    const at = args.findIndex(arg => /^\/[ck]$/i.test(arg));
    const before = at === -1 ? args : args.slice(0, at);
    if (before.some(arg => /^\/d$/i.test(arg))) return null;
    return `cmd ${args[at] ?? ''} without /d, which runs the AutoRun commands in the developer's registry`;
  }
  if (SHELLS.get(name) !== 'posix') return null;
  // The options in front of the script: up to and including the bundle that holds c.
  const options = [];
  for (const arg of args) {
    if (!/^[-+]/.test(arg)) break;
    options.push(arg);
    if (/^-[A-Za-z]*c[A-Za-z]*$/.test(arg)) break;
  }
  const login = options.find(
    arg => arg === '--login' || arg === '--interactive' || /^-[A-Za-z]*[li][A-Za-z]*$/.test(arg),
  );
  if (login) {
    return `a login or interactive shell (${name} ${login}), which runs the developer's start-up files`;
  }
  const noStartupFiles = options.some(
    arg => arg === '--no-rcs' || /^-[A-Za-z]*f[A-Za-z]*$/.test(arg),
  );
  if (name === 'zsh' && !noStartupFiles) {
    return "zsh without -f, which reads the developer's .zshenv before any script";
  }
  return null;
}

/** The kind of shell the shell option names: true is /bin/sh, or cmd.exe on Windows. */
function shellKind(shell) {
  if (typeof shell === 'string') return SHELLS.get(programName(shell)) ?? 'posix';
  return process.platform === 'win32' ? 'cmd' : 'posix';
}

/**
 * What a call would run: { commands: [{ name, args, direct }], problems, shell }. file and args as
 * spawn takes them; shell is true (or a shell's name) for exec, execSync and the shell option. A
 * shell that runs a script (sh -c, cmd /c, pwsh -Command) is only the vehicle: the commands are
 * the script's, and shell names it (the guard refuses bash when the env sets BASH_ENV, which bash
 * reads first). A shell started so that it runs the developer's start-up files first
 * (startupProblem: a login or interactive shell, zsh without -f, cmd /c without /d) is a command
 * too, and a problem. direct is true when the command is file itself. problems says why the guard
 * cannot vouch for a call (a substitution, an unclosed quote, a PowerShell construct, start-up
 * files).
 */
function analyse(file, args = [], shell = false) {
  const list = args.map(String);
  if (shell) {
    const named = typeof shell === 'string' ? programName(shell) : null;
    const kind = shellKind(shell);
    const read = readScript([file, ...list].join(' '), kind);
    // A shell option that names something other than a shell is a program of its own.
    if (named && !SHELLS.has(named))
      read.commands.unshift({ name: named, args: [], direct: false });
    read.shell = named ?? (kind === 'cmd' ? 'cmd' : 'sh');
    return read;
  }
  const name = programName(file);
  const script = SHELLS.has(name) ? shellScript(name, list) : null;
  if (script === null) return { commands: [{ name, args: list, direct: true }], problems: [] };
  const read = readScript(script.replace(/^"(.*)"$/s, '$1'), SHELLS.get(name));
  read.shell = name;
  const startup = startupProblem(name, list);
  if (startup) {
    read.problems.push(startup);
    read.commands.unshift({ name, args: list, direct: true });
  }
  return read;
}

/** Every program a call would run, by name. */
function programsOf(file, args = [], shell = false) {
  return analyse(file, args, shell).commands.map(command => command.name);
}

module.exports = { SHELLS, analyse, programsOf, shellExpands };
