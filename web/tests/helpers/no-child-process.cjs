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
 *   powershell -Command started directly), the first word of every command in it, split at &&, ||,
 *   |, ;, & and new lines, after any NAME=value prefixes. exec('gh auth token') therefore runs gh,
 *   and spawn('git status && docker ps', { shell: true }) runs git and docker.
 *
 * A call is allowed only when every program it would run is on the allow-list. An entry is a base
 * name ('git') or an absolute path, which matches only that file (the render proof allows its
 * browser this way). The default list, used by npm test, is node (and this process's own
 * executable) and git. restrict(allow) replaces the list for the rest of the process.
 *
 * A refused call throws ProcessStartBlocked (code ERR_TEST_PROCESS_BLOCKED) before anything starts,
 * synchronously from the call; the promise versions of exec and execFile (util.promisify) reject
 * with it. The message names every program the call would run and the whole command, so docker,
 * semgrep, git, gh, py, python, aws, claude and codex are named whenever they appear. Every call is
 * recorded (calls; the four asynchronous functions as 'spawn', with the command Node built from
 * them), and when the process exits with refusals on record it writes them to stderr
 * and exits non-zero, so a refusal the code under test caught still fails the run. A test that
 * provokes one on purpose takes it off the record with takeRefusals(). When the environment names
 * a file in THREATLINT_TEST_PROCESS_LOG, every call is also appended to it as one JSON line.
 *
 * Not covered:
 * - grandchildren: an allowed program that starts another one (git running a hook, a browser
 *   starting its renderers, a shell script naming a program on a later line it builds itself);
 * - child processes started without the flag: a fork given execArgv: [] (as
 *   web-entrypoints.test.cjs does), a fork with another cwd (the flag is the cwd-relative
 *   ./tests/helpers/no-child-process.cjs, so it fails with Cannot find module), and any process
 *   started by hand without --require;
 * - a test that replaces ChildProcess.prototype.spawn or a child_process function itself, and
 *   process.binding('spawn_sync') or other internals reached directly;
 * - the program a shell resolves by PATH or alias: the guard checks the name the call spells.
 */

const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const util = require('node:util');

const GUARD = Symbol.for('threatlint.tests.no-child-process');
const CODE = 'ERR_TEST_PROCESS_BLOCKED';
const ADVICE =
  'tests must fake the process seam (the spawn, execFile or CLI runner the code really uses), ' +
  'never start a real tool';
const DEFAULT_ALLOW = Object.freeze(['node', 'git']);
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'cmd', 'powershell', 'pwsh']);

class ProcessStartBlocked extends Error {
  constructor(programs, command, api) {
    super(
      `a test tried to start ${programs.map(name => `'${name}'`).join(', ')} (${api}: ${command}), ` +
        `which is not on the allow-list: ${ADVICE}`,
    );
    this.name = 'ProcessStartBlocked';
    this.code = CODE;
    this.programs = programs;
    this.command = command;
    this.api = api;
  }
}

/** 'C:\\Tools\\GH.EXE' -> 'gh'; '"/usr/bin/python3"' -> 'python3'. */
function programName(file) {
  const text = String(file)
    .trim()
    .replace(/^["']+|["']+$/g, '');
  const base = text.split(/[\\/]/).pop() || text;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|com)$/, '');
}

/** The first word of each command in a shell string: ['gh'] for 'gh auth token'. */
function programsInShellString(script) {
  const programs = [];
  for (const segment of String(script).split(/&&|\|\||[;&|\n\r]/)) {
    const words = segment.trim().match(/"[^"]*"|'[^']*'|\S+/g) || [];
    const first = words.find(word => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(word));
    if (first && !/^[()@]+$/.test(first)) programs.push(programName(first.replace(/^[(@]+/, '')));
  }
  return programs;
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
 * What a call would run: { programs, direct }. file and args as spawn takes them; shell is true
 * for exec, execSync and the shell option. A shell that runs a script (sh -c, cmd /c) is only the
 * vehicle: the programs are the script's. direct is true when the one program is file itself.
 */
function analyse(file, args = [], shell = false) {
  if (shell) return { programs: programsInShellString([file, ...args].join(' ')), direct: false };
  const name = programName(file);
  const script = SHELLS.has(name) ? shellScript(name, args.map(String)) : null;
  if (script === null) return { programs: [name], direct: true };
  return { programs: programsInShellString(script.replace(/^"(.*)"$/s, '$1')), direct: false };
}

/** Every program a call would run, by name. */
function programsOf(file, args = [], shell = false) {
  return analyse(file, args, shell).programs;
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

function install() {
  const refusals = [];
  const calls = [];
  let allow = [...DEFAULT_ALLOW, process.execPath];

  function check(api, file, args, shell) {
    const list = Array.isArray(args) ? args.map(String) : [];
    const { programs, direct } = analyse(file, list, shell);
    // Only a file started directly can match an absolute entry; a program named inside a shell
    // string matches by name.
    const refused = programs.filter(program => !allowedBy(allow, program, direct ? file : program));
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
    refusals.push({ api, command, programs: refused });
    throw new ProcessStartBlocked(refused, command, api);
  }

  // spawn, exec, execFile and fork all end in ChildProcess.prototype.spawn with options Node has
  // normalized: { file, args (args[0] is argv0) }, a shell already turned into sh -c or cmd /c.
  const prototypeSpawn = childProcess.ChildProcess.prototype.spawn;
  childProcess.ChildProcess.prototype.spawn = function spawnAllowedOnly(options) {
    if (options && typeof options.file === 'string') {
      const args = Array.isArray(options.args) ? options.args.slice(1) : [];
      check('spawn', options.file, args, false);
    }
    return prototypeSpawn.call(this, options);
  };

  // The synchronous functions reach the spawn_sync binding without the prototype.
  function syncArguments(args, options) {
    if (Array.isArray(args)) return { args, options: options || {} };
    return { args: [], options: args && typeof args === 'object' ? args : {} };
  }
  const { spawnSync, execFileSync, execSync } = childProcess;
  childProcess.spawnSync = function spawnSyncAllowedOnly(file, args, options) {
    const call = syncArguments(args, options);
    check('spawnSync', file, call.args, Boolean(call.options.shell));
    return spawnSync.apply(this, arguments);
  };
  childProcess.execFileSync = function execFileSyncAllowedOnly(file, args, options) {
    const call = syncArguments(args, options);
    check('execFileSync', file, call.args, Boolean(call.options.shell));
    return execFileSync.apply(this, arguments);
  };
  childProcess.execSync = function execSyncAllowedOnly(command) {
    check('execSync', command, [], true);
    return execSync.apply(this, arguments);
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

  process.on('exit', () => {
    if (refusals.length === 0) return;
    const lines = refusals.map(
      ({ api, command, programs }) => `  ${programs.join(', ')} (${api}: ${command})`,
    );
    const message =
      `\n${CODE}: this test process tried to start ${refusals.length} program(s) that are not ` +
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
    programName,
    programsOf,
    preloaded: require.main === undefined,
    get allow() {
      return [...allow];
    },
    /** Replaces the allow-list for the rest of the process: names or absolute paths. */
    restrict(entries) {
      if (!Array.isArray(entries) || entries.some(entry => typeof entry !== 'string' || !entry)) {
        throw new TypeError('restrict(allow) needs an array of program names or absolute paths');
      }
      allow = [...entries];
    },
    get calls() {
      return calls.map(entry => ({ ...entry, programs: [...entry.programs] }));
    },
    get refusals() {
      return refusals.map(entry => ({ ...entry, programs: [...entry.programs] }));
    },
    /** Take the recorded refusals off the record (a test that provokes one on purpose). */
    takeRefusals() {
      return refusals.splice(0, refusals.length);
    },
  });
}

// One guard per process, even when a test file also requires this module by another spelling of its path.
if (!globalThis[GUARD]) {
  Object.defineProperty(globalThis, GUARD, { value: install() });
}
module.exports = globalThis[GUARD];
