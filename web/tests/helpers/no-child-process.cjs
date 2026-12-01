'use strict';

/**
 * No Workbench test starts a program that is not on a short allow-list: the process twin of
 * no-network.cjs.
 *
 * Preload it (node --require ./tests/helpers/no-child-process.cjs ...). Once loaded it sees every
 * way Node starts a process: spawn, exec, execFile and fork through ChildProcess.prototype.spawn,
 * which all four end in, and spawnSync, execSync and execFileSync, which it wraps. For each call it
 * works out the programs the call would run:
 *
 * - the file itself, by its base name in lower case with .exe, .cmd, .bat or .com removed, so
 *   'C:\Tools\GH.EXE' is gh;
 * - for a shell string (exec, execSync, shell: true, or a shell such as sh -c, bash -c, cmd /c or
 *   powershell -Command started directly), the first word of every command in it, after any
 *   NAME=value prefixes and redirections. The string is read with that shell's own quoting (sh:
 *   single and double quotes and backslash; cmd: double quotes and ^; PowerShell: single and double
 *   quotes) and split, outside quotes, at &&, ||, |, & (not the & of 2>&1, >& or &>), ; (not in
 *   cmd), new lines, parentheses and backticks. exec('gh auth token') therefore runs gh,
 *   spawn('git status && docker ps', { shell: true }) runs git and docker, and
 *   exec('node -e "a();b()"') runs node alone.
 *
 * The guard refuses a shell string it cannot vouch for, whatever programs it names: one with a
 * backtick, $(, <( or >( anywhere (quoted or not), a quote that is never closed, or, for PowerShell,
 * (, & or Invoke-Expression (iex). It still names what such a string runs, the inside of the
 * substitution included, so exec('git log $(semgrep --version)') is refused naming git and semgrep.
 *
 * A call is allowed only when every program it would run is on the allow-list. An entry is a base
 * name ('git') or an absolute path, which matches only that file (the render proof allows its
 * browser this way). The default list is node and this process's own executable; git is not on it,
 * and a caller that needs git (the render proof reading a commit) opts in with restrict(allow),
 * which replaces the list for the rest of the process. Even then an allowed git is refused when it
 * could start another program or reach the network: a global -c or --config-env, -p or
 * --exec-path, a subcommand that is not a local one (fetch, clone, pull, push, ls-remote,
 * submodule, remote, an alias), and --upload-pack, --receive-pack, --exec, --remote, ext::, grep
 * -O or rebase -x anywhere. verdict(file, args, shell) gives the decision without recording or
 * starting anything.
 *
 * taskkill is refused always, even when a caller puts it on the list: it ends processes by id and,
 * with /T, every process whose recorded parent id matches, so a stale id can end an unrelated
 * program (the owner's own desktop app was closed that way). A test ends only a process it
 * started, through that ChildProcess's own kill(), which acts on the process handle with no id
 * lookup and no walk. open lists the ChildProcess objects this guard let start that have not
 * closed yet, read-only, so a caller (the render proof) can end its own browser that way.
 *
 * Signals. Ending a process needs no new process, so the guard also wraps process.kill. A test may
 * send signal 0 (a probe that ends nothing) to any id; any signal to a child this guard let start
 * that has not closed (its id, or minus its id for its group: Playwright ends its browser's group
 * that way on macOS and Linux); and any signal to this process itself (no test does today, but a
 * library re-raising Ctrl+C does, and it can end only this test process). Everything else (another
 * id, a stale one, 0 or -1, which mean the whole group or every process, minus this process's own
 * id) is refused before the signal is sent, recorded like a refused start and named by id and
 * signal. signalVerdict(pid, signal) gives the decision without recording or signalling.
 *
 * A refused call throws ProcessStartBlocked (code ERR_TEST_PROCESS_BLOCKED) before anything starts,
 * synchronously from the call; the promise versions of exec and execFile (util.promisify) reject
 * with it. The message names every program the call would run and the whole command, so docker,
 * semgrep, git, gh, py, python, aws, claude and codex are named whenever they appear. Every call is
 * recorded (calls; the four asynchronous functions as 'spawn', with the command Node built from
 * them), and when the process exits with refusals on record it writes them to stderr
 * and exits non-zero, so a refusal the code under test caught still fails the run. A test that
 * provokes one on purpose takes it off the record with takeRefusals(). A refusal made after the exit
 * report, by an exit listener added later (Playwright's own), is reported on the spot and still
 * makes the exit code non-zero. When the environment names
 * a file in THREATLINT_TEST_PROCESS_LOG, every call is also appended to it as one JSON line.
 *
 * Node children. When it is preloaded (not when a test file merely requires it), the guard follows
 * every node process the run starts: it adds --require <its absolute path> to NODE_OPTIONS, in
 * process.env and in any env a call passes itself, so spawn('node', ['cli.js']), execFile(
 * process.execPath, ...), a fork given execArgv: [] and a node started by a shell all load it with
 * the default list. It makes a relative --require in process.execArgv absolute, so a fork with
 * another cwd finds its preloads. A guarded child hands the refusals it still holds at exit to the
 * root of the run through the file named in THREATLINT_TEST_PROCESS_REFUSALS, and the root reports
 * them with its own and exits non-zero, even when the code under test ignored the child's exit code;
 * takeRefusals() in the root takes them too.
 *
 * Not covered:
 * - non-node grandchildren: an allowed program that starts another one (git running a hook, a
 *   browser starting its renderers, a shell script naming a program on a later line it builds);
 * - a node child whose env strips NODE_OPTIONS after the guard added it, a refusal in a node child
 *   still running when the root exits, and any process started by hand outside the run;
 * - a test that replaces ChildProcess.prototype.spawn, a child_process function or process.kill
 *   itself, and process.binding('spawn_sync'), process._kill or other internals reached directly;
 * - the program a shell resolves by PATH or alias: the guard checks the name the call spells;
 * - what git's own configuration and environment make it run: hooks, core.fsmonitor, core.pager,
 *   diff and filter drivers, credential helpers, GIT_SSH_COMMAND, GIT_EXTERNAL_DIFF and the like.
 */

const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const util = require('node:util');
const { programName } = require('./program-name.cjs');

const REFUSALS_ENV = 'THREATLINT_TEST_PROCESS_REFUSALS';
// Quoted as NODE_OPTIONS reads it: double quotes, with backslashes escaped.
const GUARD_OPTION = `--require ${JSON.stringify(__filename)}`;
const RELATIVE = /^\.\.?[\\/]/;

const GUARD = Symbol.for('threatlint.tests.no-child-process');
const CODE = 'ERR_TEST_PROCESS_BLOCKED';
const ADVICE =
  'tests must fake the process seam (the spawn, execFile or CLI runner the code really uses), ' +
  'never start a real tool';
const DEFAULT_ALLOW = Object.freeze(['node']);
// Programs refused whatever the allow-list says, each with the reason the refusal names.
const NEVER = new Map([
  ['taskkill', 'taskkill, which ends processes by id and walks their children'],
]);

// The git subcommands an allowed git may run: they read or write the local repository. Anything
// else (fetch, clone, push, ls-remote, submodule, remote, credential, difftool, maintenance, an
// alias from the user's configuration) is refused, because it can reach the network or start a
// program of its own.
const GIT_LOCAL = new Set(
  (
    'add am annotate apply blame branch bundle cat-file check-attr check-ignore check-mailmap ' +
    'check-ref-format checkout cherry cherry-pick clean column commit commit-graph commit-tree ' +
    'config count-objects describe diff diff-files diff-index diff-tree fast-export fast-import ' +
    'for-each-ref format-patch fsck gc grep hash-object help index-pack init init-db ' +
    'interpret-trailers log ls-files ls-tree mailinfo mailsplit merge merge-base merge-file ' +
    'merge-tree mktag mktree multi-pack-index mv name-rev notes pack-objects pack-refs patch-id ' +
    'prune range-diff read-tree rebase reflog repack replace rerere reset restore rev-list ' +
    'rev-parse revert rm shortlog show show-branch show-ref sparse-checkout stash status ' +
    'stripspace switch symbolic-ref tag unpack-objects update-index update-ref var verify-commit ' +
    'verify-pack verify-tag version whatchanged worktree write-tree'
  ).split(' '),
);
// Global options that take the next word as their value.
const GIT_VALUE_OPTIONS = new Set([
  '-C',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--super-prefix',
]);

/** Why an allowed git call could start another program or reach the network, or null. */
function gitProblem(args) {
  let at = 0;
  for (; at < args.length && args[at].startsWith('-'); at++) {
    const option = args[at];
    if (option === '-c' || option.startsWith('--config-env')) {
      return `git ${option}, which can make git run any program`;
    }
    if (option === '-p' || option === '--paginate' || option.startsWith('--exec-path')) {
      return `git ${option}, which starts a pager or helper program`;
    }
    if (GIT_VALUE_OPTIONS.has(option)) at++;
  }
  const subcommand = args[at];
  if (subcommand === undefined) return null;
  if (!GIT_LOCAL.has(subcommand)) {
    return `git ${subcommand}, which is not a local git subcommand the guard allows`;
  }
  const rest = args.slice(at + 1);
  const risky = rest.find(
    arg =>
      /^--(upload-pack|receive-pack|exec|remote)(=|$)/.test(arg) ||
      arg.includes('ext::') ||
      (subcommand === 'grep' && /^(-O|--open-files-in-pager)/.test(arg)) ||
      (subcommand === 'rebase' && arg === '-x'),
  );
  return risky ? `git ${subcommand} ${risky}, which can make git run any program` : null;
}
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

/** Why a call is refused: off the allow-list, or the reasons the guard cannot vouch for it. */
function refusalText(reasons) {
  return reasons.length
    ? `which the guard refuses because of ${reasons.join(', ')}`
    : 'which is not on the allow-list';
}

class ProcessStartBlocked extends Error {
  constructor(programs, command, api, reasons = []) {
    super(
      `a test tried to start ${programs.map(name => `'${name}'`).join(', ')} (${api}: ${command}), ` +
        `${refusalText(reasons)}: ${ADVICE}`,
    );
    this.name = 'ProcessStartBlocked';
    this.code = CODE;
    this.programs = programs;
    this.command = command;
    this.api = api;
    this.reasons = reasons;
  }
}

class ProcessSignalBlocked extends Error {
  constructor(pid, signal, command) {
    super(
      `a test tried to send ${signal} to process ${pid} (${command}), which the guard refuses: a ` +
        'test may signal only a process it started (through its own ChildProcess) or send signal ' +
        `0 as a probe; ${ADVICE}`,
    );
    this.name = 'ProcessSignalBlocked';
    this.code = CODE;
    this.programs = [`process ${pid}`];
    this.command = command;
    this.api = 'process.kill';
    this.pid = pid;
    this.signal = signal;
  }
}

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
  while (at < words.length) {
    const word = words[at];
    if (BARE_REDIRECTION.test(word)) at += 2;
    else if (ASSIGNMENT.test(word) || /^\d*[<>]/.test(word) || /^[@!{}$]+$/.test(word)) at += 1;
    else break;
  }
  if (at >= words.length) return null;
  return {
    name: programName(words[at].replace(/^@+/, '')),
    args: words.slice(at + 1),
    direct: false,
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

function samePath(a, b) {
  const left = path.resolve(a);
  const right = path.resolve(b);
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}

function isAbsoluteEntry(entry) {
  return path.isAbsolute(entry) || path.win32.isAbsolute(entry);
}

/** True when program (a name) started from file (as spelled) is on the list. */
function allowedBy(allow, program, file) {
  return allow.some(entry =>
    isAbsoluteEntry(entry)
      ? isAbsoluteEntry(String(file)) && samePath(entry, String(file))
      : programName(entry) === program,
  );
}

function commandText(file, args) {
  return [file, ...args].map(String).join(' ');
}

/** NODE_OPTIONS with this guard's --require added once. */
function withGuardOption(value) {
  const current = typeof value === 'string' ? value : '';
  return current.includes(GUARD_OPTION) ? current : `${current} ${GUARD_OPTION}`.trim();
}

/** Makes a relative --require in process.execArgv absolute, so a fork with another cwd finds it. */
function absoluteRequires(execArgv) {
  for (let index = 0; index < execArgv.length; index++) {
    const arg = execArgv[index];
    const next = execArgv[index + 1];
    if ((arg === '--require' || arg === '-r') && RELATIVE.test(next ?? '')) {
      execArgv[index + 1] = path.resolve(next);
    } else if (arg.startsWith('--require=') && RELATIVE.test(arg.slice('--require='.length))) {
      execArgv[index] = `--require=${path.resolve(arg.slice('--require='.length))}`;
    }
  }
}

function install() {
  const refusals = [];
  const calls = [];
  let allow = [...DEFAULT_ALLOW, process.execPath];
  let exiting = false;
  // The ChildProcess objects the guard let start, until they close.
  const running = new Set();

  // Preloaded, the guard is the run's policy: every node process the run starts loads it too
  // (through NODE_OPTIONS, added to an env a call passes itself), and hands its refusals to the
  // first guarded process, the root, through a file named in the environment. A test file that
  // only requires the guard guards its own process and changes nothing else.
  const preloaded = require.main === undefined;
  const inherited = process.env[REFUSALS_ENV];
  const ownsRefusalsFile = preloaded && !inherited;
  const refusalsFile =
    inherited ||
    (ownsRefusalsFile
      ? path.join(os.tmpdir(), `threatlint-process-refusals-${process.pid}-${Date.now()}.jsonl`)
      : null);
  const follow = preloaded;
  if (follow) {
    absoluteRequires(process.execArgv);
    process.env.NODE_OPTIONS = withGuardOption(process.env.NODE_OPTIONS);
    process.env[REFUSALS_ENV] = refusalsFile;
  }
  const followEnv = env => ({
    ...env,
    NODE_OPTIONS: withGuardOption(env.NODE_OPTIONS),
    [REFUSALS_ENV]: refusalsFile,
  });
  function followPairs(pairs) {
    const set = (name, value) => {
      const prefix = `${name}=`;
      const at = pairs.findIndex(pair =>
        process.platform === 'win32'
          ? pair.toUpperCase().startsWith(prefix)
          : pair.startsWith(prefix),
      );
      const next = `${prefix}${value(at === -1 ? undefined : pairs[at].slice(prefix.length))}`;
      if (at === -1) pairs.push(next);
      else pairs[at] = next;
    };
    set('NODE_OPTIONS', withGuardOption);
    set(REFUSALS_ENV, () => refusalsFile);
  }

  /** What the guard would decide for a call, without recording or starting anything. */
  function verdict(file, args = [], shell = false) {
    const list = Array.isArray(args) ? args.map(String) : [];
    const { commands, problems } = analyse(file, list, shell);
    const programs = commands.map(command => command.name);
    const reasons = [...problems];
    // Only a file started directly can match an absolute entry; a program named inside a shell
    // string matches by name. A script the guard cannot vouch for refuses every program it names,
    // a program on the never list is refused whatever the allow-list says, and an allowed git is
    // refused when its arguments could start another program.
    const refused = commands
      .filter(command => {
        if (problems.length) return true;
        if (NEVER.has(command.name)) {
          reasons.push(NEVER.get(command.name));
          return true;
        }
        if (!allowedBy(allow, command.name, command.direct ? file : command.name)) return true;
        const problem = command.name === 'git' ? gitProblem(command.args) : null;
        if (problem) reasons.push(problem);
        return Boolean(problem);
      })
      .map(command => command.name);
    if (problems.length && refused.length === 0) refused.push(shell ? 'shell' : programName(file));
    return { programs, refused: [...new Set(refused)], reasons };
  }

  function check(api, file, args, shell) {
    const list = Array.isArray(args) ? args.map(String) : [];
    const { programs, refused, reasons } = verdict(file, list, shell);
    const command = commandText(file, list);
    const entry = { api, command, programs, refused: refused.length > 0 };
    calls.push(entry);
    const log = process.env.THREATLINT_TEST_PROCESS_LOG;
    if (log) {
      try {
        fs.appendFileSync(log, `${JSON.stringify({ pid: process.pid, ...entry })}\n`);
      } catch {
        // The log is a convenience; the record and the exit report still hold every call.
      }
    }
    if (refused.length === 0) return;
    const refusal = { api, command, programs: refused, ...(reasons.length ? { reasons } : {}) };
    refusals.push(refusal);
    // An exit listener added after the guard's own (Playwright's, for one) runs after the exit
    // report, so a refusal made there is reported on the spot.
    if (exiting) reportLate(refusal);
    throw new ProcessStartBlocked(refused, command, api, reasons);
  }

  function reportLate(refusal) {
    try {
      fs.writeSync(
        2,
        `\n${CODE}: this test process tried to start or signal ${refusal.programs.join(', ')} ` +
          `while the process was exiting (${refusal.api}: ${refusal.command}); ${ADVICE}\n`,
      );
    } catch {
      // stderr is gone; the exit code still reports the refusal.
    }
    if (refusalsFile && !ownsRefusalsFile) {
      try {
        fs.appendFileSync(refusalsFile, `${JSON.stringify({ pid: process.pid, ...refusal })}\n`);
      } catch {
        // The exit code still reports it.
      }
    }
    process.exitCode = process.exitCode || 1;
  }

  /** What the guard would decide for process.kill(pid, signal), without recording or signalling. */
  function signalVerdict(pid, signal = 'SIGTERM') {
    const id = Number(pid);
    if (signal === 0) return { refused: false, reason: 'signal 0 is a probe that ends nothing' };
    if (
      Number.isInteger(id) &&
      id !== 0 &&
      [...running].some(child => child.pid === Math.abs(id))
    ) {
      return { refused: false, reason: 'a child the guard let start that has not closed' };
    }
    if (id === process.pid) return { refused: false, reason: 'this process itself' };
    return {
      refused: true,
      reason:
        id === 0 || id === -1
          ? `${id} means every process in the group or on the system`
          : 'not a process this test started, or one that has closed',
    };
  }

  const processKill = process.kill;
  process.kill = function killAllowedOnly(pid, signal) {
    const shown = signal === undefined ? 'SIGTERM' : signal;
    const { refused, reason } = signalVerdict(pid, shown);
    if (!refused) return processKill.apply(process, arguments);
    const command = `process.kill(${pid}, ${typeof shown === 'string' ? `'${shown}'` : shown})`;
    const entry = { api: 'process.kill', command, programs: [`process ${pid}`], refused: true };
    calls.push(entry);
    const log = process.env.THREATLINT_TEST_PROCESS_LOG;
    if (log) {
      try {
        fs.appendFileSync(log, `${JSON.stringify({ pid: process.pid, ...entry })}\n`);
      } catch {
        // The log is a convenience; the record and the exit report still hold every refusal.
      }
    }
    const refusal = { api: entry.api, command, programs: entry.programs, reasons: [reason] };
    refusals.push(refusal);
    if (exiting) reportLate(refusal);
    throw new ProcessSignalBlocked(pid, shown, command);
  };

  // spawn, exec, execFile and fork all end in ChildProcess.prototype.spawn with options Node has
  // normalized: { file, args (args[0] is argv0) }, a shell already turned into sh -c or cmd /c.
  const prototypeSpawn = childProcess.ChildProcess.prototype.spawn;
  childProcess.ChildProcess.prototype.spawn = function spawnAllowedOnly(options) {
    if (options && typeof options.file === 'string') {
      const args = Array.isArray(options.args) ? options.args.slice(1) : [];
      check('spawn', options.file, args, false);
      // Node has already turned env (or process.env) into envPairs.
      if (follow && Array.isArray(options.envPairs)) followPairs(options.envPairs);
    }
    const result = prototypeSpawn.call(this, options);
    // Remember the processes the guard let start until they close (see open).
    if (Number.isInteger(this.pid)) {
      running.add(this);
      this.once('close', () => running.delete(this));
    }
    return result;
  };

  // The synchronous functions reach the spawn_sync binding without the prototype.
  function syncArguments(args, options) {
    if (Array.isArray(args)) return { args, options: options || {} };
    if (args == null) return { args: [], options: options || {} };
    return { args: [], options: typeof args === 'object' ? args : {} };
  }
  // The shell option as the call gave it: true, a shell's name, or nothing.
  const shellOption = options =>
    typeof options?.shell === 'string' ? options.shell : Boolean(options?.shell);
  // A call that passes its own env gets the guard's variables added to a copy of it; a call that
  // passes none inherits process.env, which already has them.
  const followed = options =>
    follow && options?.env && typeof options.env === 'object'
      ? { ...options, env: followEnv(options.env) }
      : null;
  const { spawnSync, execFileSync, execSync } = childProcess;
  childProcess.spawnSync = function spawnSyncAllowedOnly(file, args, options) {
    const call = syncArguments(args, options);
    check('spawnSync', file, call.args, shellOption(call.options));
    const changed = followed(call.options);
    return changed
      ? spawnSync.call(this, file, call.args, changed)
      : spawnSync.apply(this, arguments);
  };
  childProcess.execFileSync = function execFileSyncAllowedOnly(file, args, options) {
    const call = syncArguments(args, options);
    check('execFileSync', file, call.args, shellOption(call.options));
    const changed = followed(call.options);
    return changed
      ? execFileSync.call(this, file, call.args, changed)
      : execFileSync.apply(this, arguments);
  };
  childProcess.execSync = function execSyncAllowedOnly(command, options) {
    check('execSync', command, [], typeof options?.shell === 'string' ? options.shell : true);
    const changed = followed(options);
    return changed ? execSync.call(this, command, changed) : execSync.apply(this, arguments);
  };

  // util.promisify(exec or execFile) calls the original synchronously inside its own function, so
  // a refusal would throw from the promise function; reject instead, as a failed start does. Node
  // makes promisify.custom read-only, so each function is replaced by a twin that carries its own.
  for (const name of ['exec', 'execFile']) {
    const original = childProcess[name];
    const custom = original[util.promisify.custom];
    const twin = function (...args) {
      return original.apply(this, args);
    };
    Object.defineProperty(twin, 'name', { value: original.name });
    if (typeof custom === 'function') {
      Object.defineProperty(twin, util.promisify.custom, {
        value: function promisedAllowedOnly(...args) {
          try {
            return custom.apply(this, args);
          } catch (error) {
            if (error?.code === CODE) return Promise.reject(error);
            throw error;
          }
        },
      });
    }
    childProcess[name] = twin;
  }

  /** The refusals node children wrote to the run's file (the root only), removing the file. */
  function takeChildRefusals() {
    if (!ownsRefusalsFile) return [];
    let text = '';
    try {
      text = fs.readFileSync(refusalsFile, 'utf8');
      fs.rmSync(refusalsFile, { force: true });
    } catch {
      return [];
    }
    return text
      .split('\n')
      .filter(Boolean)
      .map(line => {
        try {
          return JSON.parse(line);
        } catch {
          return { pid: 0, api: 'unknown', command: line, programs: ['unreadable refusal'] };
        }
      });
  }

  process.on('exit', () => {
    exiting = true;
    // A node child hands its refusals to the root of the run, which reports them with its own.
    if (refusals.length && refusalsFile && !ownsRefusalsFile) {
      try {
        fs.appendFileSync(
          refusalsFile,
          refusals.map(entry => `${JSON.stringify({ pid: process.pid, ...entry })}\n`).join(''),
        );
      } catch {
        // The child's own report and exit code below still hold.
      }
    }
    const fromChildren = takeChildRefusals();
    if (refusals.length === 0 && fromChildren.length === 0) return;
    const line = ({ api, command, programs, reasons = [] }, child) =>
      `  ${programs.join(', ')} (${child ? `child process ${child}, ` : ''}${api}: ${command})` +
      `${reasons.length ? `: ${reasons.join(', ')}` : ''}`;
    const lines = [
      ...refusals.map(entry => line(entry)),
      ...fromChildren.map(entry => line(entry, entry.pid)),
    ];
    const who = fromChildren.length
      ? 'this test process or a child process it started'
      : 'this test process';
    const message =
      `\n${CODE}: ${who} tried to start or signal ${lines.length} program(s) that are not ` +
      `on the allow-list; ${ADVICE}:\n${lines.join('\n')}\n`;
    try {
      fs.writeSync(2, message);
    } catch {
      // stderr is gone; the exit code still reports the refusals.
    }
    if (!process.exitCode) process.exitCode = 1;
  });

  return Object.freeze({
    code: CODE,
    DEFAULT_ALLOW,
    ProcessStartBlocked,
    ProcessSignalBlocked,
    programName,
    programsOf,
    verdict,
    signalVerdict,
    preloaded,
    get allow() {
      return [...allow];
    },
    /** Replaces the allow-list for the rest of the process: names or absolute paths. */
    restrict(entries, ...rest) {
      if (!Array.isArray(entries) || entries.some(entry => typeof entry !== 'string' || !entry)) {
        throw new TypeError('restrict(allow) needs an array of program names or absolute paths');
      }
      if (rest.length) {
        throw new TypeError(
          'restrict(allow) takes the list alone: the guard never allows a tree kill; end a ' +
            'process you started through its own kill() (see open)',
        );
      }
      allow = [...entries];
    },
    /**
     * The ChildProcess objects the guard let start that have not closed, in start order: a new
     * frozen array on every read, so the guard's own record cannot be changed through it.
     */
    get open() {
      return Object.freeze([...running]);
    },
    get calls() {
      return calls.map(entry => ({ ...entry, programs: [...entry.programs] }));
    },
    get refusals() {
      return refusals.map(entry => ({ ...entry, programs: [...entry.programs] }));
    },
    /**
     * Take the recorded refusals off the record (a test that provokes one on purpose), those the
     * node children of this run have already handed over included.
     */
    takeRefusals() {
      return [...refusals.splice(0, refusals.length), ...takeChildRefusals()];
    },
  });
}

// One guard per process, even when a test file also requires this module by another spelling of its path.
if (!globalThis[GUARD]) {
  Object.defineProperty(globalThis, GUARD, { value: install() });
}
module.exports = globalThis[GUARD];
