'use strict';

/**
 * What the guard is for: accident prevention, not a sandbox. It stops what a test, the code under
 * test, a library or the developer's own configuration would start or signal by mistake or by
 * default (a scanner or cloud CLI, a tree kill, a signal to a stale process id, a git hook, an
 * editor, gpg); it does not try to defeat a test written to get around it, which can reach Node's
 * internals anyway. The process twin of no-network.cjs.
 *
 * Preload it (node --require ./tests/helpers/no-child-process.cjs ...). This module intercepts and
 * records; two siblings decide:
 * - shell-words.cjs: the programs a call would run, the commands of a shell string included, and
 *   the shell strings the guard cannot vouch for;
 * - git-policy.cjs: what an allowed git may do (a git that writes only to a repository in the run's
 *   temporary folder, outside this checkout; one that reads anywhere) and the environment it starts
 *   with.
 *
 * Interception. Once loaded the guard sees every way Node starts a process: spawn, exec, execFile
 * and fork through ChildProcess.prototype.spawn, which all four end in, and spawnSync, execSync
 * and execFileSync, which it wraps. A call is allowed only when every program it would run is on
 * the allow-list and nothing else refuses it. A program is named by its base name in lower case
 * without .exe, .cmd, .bat or .com (program-name.cjs), so 'C:\Tools\GH.EXE' is gh.
 *
 * The allow-list. An entry is a base name ('git') or an absolute path, which matches only that
 * file (the render proof allows its browser this way). The default list is node, git and this
 * process's own executable. A test declares anything else it needs with permit(entries): 'python'
 * (an interpreter, for md_to_pdf.py and the one-pager command only) or the absolute path of a
 * made-up executable in the test's own temp folder. permit() adds to the list for this process and
 * the node processes the guard follows from it, through THREATLINT_TEST_PROCESS_ALLOW, which only
 * such a child reads: the root of a run deletes a value it inherits, so a developer's shell or a
 * CI job cannot widen the list. permit() refuses any other name and any path whose real location
 * is outside os.tmpdir() (in a node process the guard follows, the root's: the root hands the real
 * path of its temporary folder down in THREATLINT_TEST_PROCESS_TEMP, so a child given another
 * TMPDIR judges by the same folder and cannot widen it); a Python-named file there larger than 4
 * KiB may be a copied interpreter, so it is judged by the Python rule, as is a permitted path that
 * has stopped being such a stub by the time it starts. A permitted path also matches a call that
 * spells only its base name when the call's PATH finds that file first, as Node's spawn would (on
 * Windows after the working folder while this process lacks NoDefaultCurrentDirectoryInExePath,
 * and through this process's PATH when the call's env has none, as libuv searches it then; on
 * macOS and Linux never when the call's env has no PATH): a
 * stub curl first on PATH for code that runs curl by name. restrict(allow) replaces the list for
 * the rest of the process (the render proof allows git only while it reads a commit, then only
 * its browser). verdict(file, args, shell, env, cwd) gives the decision without recording or
 * starting anything.
 *
 * Never allowed, whatever the list says, each refused by name: semgrep, docker, gh, aws, az,
 * claude, codex, copilot, trivy, taskkill, wmic, kill, pkill, killall, powershell and pwsh.
 * permit() also refuses those and the shells (cmd, sh, bash and the like), which only launch
 * something else; a shell string is judged by the programs it runs. taskkill ends processes by id
 * and, with /T, every process whose recorded parent id matches, so a stale id can end an unrelated
 * program (the owner's own desktop app was closed that way). A test ends only a process it
 * started, through that ChildProcess's own kill(), which acts on the process handle with no id
 * lookup and no walk. open lists the ChildProcess objects this guard let start that have not
 * closed yet, read-only, so a caller (the render proof) can end its own browser that way.
 *
 * Python. An allowed Python interpreter runs only src/threatlint/data/scripts/md_to_pdf.py or -c
 * "from threatlint.cli import main; main()" one-pager, which start no program and open no
 * connection, or the module-path probe of python-module-path.test.cjs (-c "import X;
 * print(X.__file__)" for X a made-up tl_probe_<12 hex> module or threatlint itself), which imports
 * one module and prints where it came from. The -c forms may follow the interpreter options -P and
 * -u, which the Workbench's own children pass.
 *
 * icacls. The builder of the review tools' own git directory (web/lib/git-shadow.cjs
 * protectFolder) gives its base folder an owner-only access list on Windows with two icacls calls,
 * started by its bare name. Exactly those calls are allowed without permit(): icacls by its bare
 * name, started directly (never in a shell string), the folder an absolute path inside the run's
 * temporary folder, with first the folder, '/reset' and '/L' and nothing else (which removes every
 * explicit entry of that one folder and lets it inherit its parent's; GitHub's Windows runner gives
 * a new folder explicit copies of its parent's entries, which the grant alone keeps), then the
 * folder, the five words of OWNER_ONLY_GRANT and '/L' and nothing else (or, for the data folder that
 * private-folder.cjs makes, with a user's SID in the fifth word). Each changes that one
 * folder's access list (no /T) and starts nothing. '/L' makes icacls act on the entry the folder's
 * path names itself: icacls follows a symbolic link to a folder without it (measured; it never
 * follows a junction), so neither call is allowed without it. The builder then reads that list back
 * with a third call, also allowed: icacls by its bare name, started directly, with the folder,
 * '/save' and the file 'access-list' directly in that folder (no /T), with or without a closing
 * '/L', which writes that one folder's access list as SDDL into that file and changes nothing (the
 * tests read lists that way too). The builder reads the lists of the folders it may make its base
 * in, and of each folder above them, into its private folder (git-shadow.cjs readAccessListInto):
 * icacls by its bare name, started directly, with an absolute folder (anywhere: the call only reads
 * its list), '/save', a file named access-list-<16 hex digits> inside the run's temporary folder,
 * and '/L', nothing else, which writes that folder's list into that one file and changes nothing.
 * One test-only form is allowed too: icacls by its
 * bare name, started directly, with the folder and '/inheritance:d' and nothing else (no /T), which
 * turns that one folder's inherited entries into explicit copies of them, the state GitHub's
 * Windows runner gives every folder made in its TEMP; git-shadow.test.cjs reproduces the runner's
 * refused base with it. The other: the folder, '/grant' and '*S-1-5-32-545:(OI)(CI)RX' and nothing
 * else, which lets every local account read that one folder, as one under a drive's root
 * (private-folder.test.cjs). Any other icacls call is refused.
 *
 * whoami. The same builder reads the user's own SID once per builder on Windows, and
 * private-folder.cjs for a data folder outside the profile
 * (git-shadow.cjs currentUserSid): whoami started directly by its absolute path
 * <SystemRoot>\System32\whoami.exe (SystemRoot as this process sees it), with exactly '/user',
 * '/fo', 'csv' and '/nh', which prints the user's name and SID and changes nothing. Any other
 * whoami call (a bare name, which PATH could resolve to another whoami, other words, one in a
 * shell string) is refused.
 *
 * Signals. Ending a process needs no new process, so the guard also wraps process.kill. A test may
 * send signal 0 (a probe that ends nothing) to any id; any signal to a child this guard let start
 * that has not exited (its id, or minus its id for its group: Playwright ends its browser's group
 * that way on macOS and Linux; once the child has exited its id may belong to another program,
 * even while open still lists it because its pipes have not closed); and any signal to this
 * process itself (a library re-raising Ctrl+C does, and it can end only this test process).
 * Everything else (another id, a stale one, 0 or -1, which mean the whole group or every process,
 * minus this process's own id) is refused before the signal is sent. signalVerdict(pid, signal)
 * gives the decision without recording or signalling.
 *
 * Refusals. A refused start throws ProcessStartBlocked and a refused signal ProcessSignalBlocked
 * (both code ERR_TEST_PROCESS_BLOCKED), synchronously from the call, before anything starts or is
 * sent; the promise versions of exec and execFile (util.promisify) reject with it. The message
 * names every program the call would run and the whole command (a signal: the id and the signal).
 * Every call is recorded (calls; the four asynchronous functions as 'spawn', with the command Node
 * built from them), and when the process exits with refusals on record it writes them to stderr
 * and exits non-zero, so a refusal the code under test caught still fails the run. A test that
 * provokes one on purpose takes it off the record with takeRefusals(). A refusal made after the
 * exit report, by an exit listener added later (Playwright's own), is reported on the spot and
 * still makes the exit code non-zero. When the environment names a file in
 * THREATLINT_TEST_PROCESS_LOG, every call is also appended to it as one JSON line.
 *
 * Node children. When it is preloaded (not when a test file merely requires it), the guard follows
 * every node process the run starts: it adds --require <its absolute path> to NODE_OPTIONS, in
 * process.env and in any env a call passes itself, so spawn('node', ['cli.js']), execFile(
 * process.execPath, ...), a fork given execArgv: [] and a node started by a shell all load it with
 * the default list. It hands such a child a SHA-256 digest of each GIT_* value the root started
 * with (never the value: GIT_CONFIG_PARAMETERS can hold a credential), in
 * THREATLINT_TEST_PROCESS_GIT_START, so an allowed git there loses only what the run inherited
 * (git-policy.cjs), never a GIT_DIR the test gave the child. It makes a relative --require in
 * process.execArgv absolute, so a fork with another cwd finds its preloads. A guarded child hands
 * the refusals it still holds at exit to the root of the run through the file named in
 * THREATLINT_TEST_PROCESS_REFUSALS, and the root reports them with its own and exits non-zero, even
 * when the code under test ignored the child's exit code; takeRefusals() in the root takes them too.
 * A process counts as followed only when it finds the refusals file, the temporary folder and the
 * git start values together, as the guard hands them down; one of them alone (a stale export)
 * leaves it the root of a run, which drops them all and any permit and owns its refusals file.
 * The one exception is a call whose own env sets THREATLINT_TEST_PROCESS_REFUSALS to 'own-run':
 * that node child is not followed, must load the guard itself and is the root of a run of its own,
 * judged by its exit code. Only the guard's own tests use it, to see how a fresh run behaves.
 *
 * Not covered:
 * - non-node grandchildren: an allowed program that starts another one (git running a hook, a
 *   browser starting its renderers, a shell script naming a program on a later line it builds);
 * - a node child whose env strips NODE_OPTIONS after the guard added it, a refusal in a node child
 *   still running when the root exits, and any process started by hand outside the run;
 * - a test that replaces ChildProcess.prototype.spawn, a child_process function or process.kill
 *   itself, and process.binding('spawn_sync'), process._kill or other internals reached directly.
 */

const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const util = require('node:util');
const { programName, isAbsoluteEntry } = require('./program-name.cjs');
const { SHELLS, analyse, programsOf, shellExpands } = require('./shell-words.cjs');
const { readWindowsCommandLine } = require('./windows-command-line.cjs');
const {
  gitProblem,
  gitWriteProblem,
  gitEnvProblem,
  gitEnvChanges,
  gitStartDigests,
  startEnvironment,
} = require('./git-policy.cjs');

const REFUSALS_ENV = 'THREATLINT_TEST_PROCESS_REFUSALS';
// Quoted as NODE_OPTIONS reads it: double quotes, with backslashes escaped.
const GUARD_OPTION = `--require ${JSON.stringify(__filename)}`;
const RELATIVE = /^\.\.?[\\/]/;

const GUARD = Symbol.for('threatlint.tests.no-child-process');
const CODE = 'ERR_TEST_PROCESS_BLOCKED';
const ADVICE =
  'tests must fake the process seam (the spawn, execFile or CLI runner the code really uses), ' +
  'never start a real tool';
const DEFAULT_ALLOW = Object.freeze(['node', 'git']);
// Programs refused whatever the allow-list says, each with the reason the refusal names.
const NEVER = new Map([
  ['taskkill', 'taskkill, which ends processes by id and walks their children'],
  ...[
    'semgrep',
    'docker',
    'gh',
    'aws',
    'az',
    'claude',
    'codex',
    'copilot',
    'trivy',
    'wmic',
    'kill',
    'pkill',
    'killall',
    'powershell',
    'pwsh',
  ].map(name => [name, `${name}, which no Workbench test may start`]),
]);
// Names permit() refuses as entries: the never list, and shells, which only launch something else.
const NOT_PERMITTED = new Set([...NEVER.keys(), 'cmd', 'sh', 'bash', 'dash', 'zsh', 'ksh']);
// The environment variable that carries permit() entries to the node children the guard follows.
const PERMIT_ENV = 'THREATLINT_TEST_PROCESS_ALLOW';
// The one that carries the real path of the root's temporary folder to them, always the guard's
// own value, never a call's.
const TEMP_ENV = 'THREATLINT_TEST_PROCESS_TEMP';
// The one that carries a digest of each GIT_* value the root started with to them (JSON,
// gitStartDigests; never the values), the same way: always the guard's own value, never a call's.
const GIT_START_ENV = 'THREATLINT_TEST_PROCESS_GIT_START';
// A call's env with this value for the refusals variable starts a node child the guard does not
// follow: it must load the guard itself and is the root of a run of its own (the guard's tests).
const OWN_RUN = 'own-run';

// Python: an interpreter permitted with permit(['python']) may run only these, which start no
// program and open no connection (read in the commit that added this rule).
const REPOSITORY = path.resolve(__dirname, '..', '..', '..');
const MD_TO_PDF = path.join(REPOSITORY, 'src', 'threatlint', 'data', 'scripts', 'md_to_pdf.py');
const CLI_CODE = 'from threatlint.cli import main; main()';
const PYTHON = /^(python(\d+(\.\d+)*)?|py)$/;
// Interpreter options a Workbench Python child passes before -c: -P keeps its working folder off
// the module path, -u unbuffers its output. Neither starts anything.
const INTERPRETER_OPTIONS = new Set(['-P', '-u']);
// The module-path pins import one module and print where it came from: a made-up module in their
// own temporary folder, or threatlint (whose package import sets one variable and starts nothing).
const MODULE_PATH_PROBE = /^import (tl_probe_[0-9a-f]{12}|threatlint); print\(\1\.__file__\)$/;

/** Why a permitted Python interpreter may not run these arguments, or null. */
function pythonProblem(args) {
  if (args[0] && isAbsoluteEntry(args[0]) && samePath(args[0], MD_TO_PDF)) return null;
  let at = 0;
  while (INTERPRETER_OPTIONS.has(args[at])) at++;
  const [flag, code, command] = args.slice(at);
  if (flag === '-c' && code === CLI_CODE && command === 'one-pager') return null;
  if (flag === '-c' && MODULE_PATH_PROBE.test(code ?? '') && args.length === at + 2) return null;
  return (
    `python ${args.slice(0, 3).join(' ')}, which is not the bundled md_to_pdf.py or the ` +
    'threatlint one-pager command, the only Python a test may run'
  );
}

// The owner-only access list git-shadow.cjs protectFolder gives the builder's base on Windows,
// word for word (read in the commit that added this rule): no inherited entry, full control for
// SYSTEM, Administrators and the folder's owner.
const OWNER_ONLY_GRANT = Object.freeze([
  '/inheritance:r',
  '/grant:r',
  '*S-1-5-18:(OI)(CI)F',
  '*S-1-5-32-544:(OI)(CI)F',
  '*S-1-3-4:(OI)(CI)F',
]);

/** Whether words are the builder's grant, or the same with a user's SID instead of OWNER RIGHTS. */
function isOwnerOnlyGrant(words) {
  if (words.length !== OWNER_ONLY_GRANT.length) return false;
  const last = OWNER_ONLY_GRANT.length - 1;
  return (
    OWNER_ONLY_GRANT.every((word, index) => index === last || words[index] === word) &&
    (words[last] === OWNER_ONLY_GRANT[last] ||
      /^\*S-1-(?:5-21|12-1)(?:-\d+)+:\(OI\)\(CI\)F$/.test(words[last]))
  );
}

// The file git-shadow.cjs readAccessList saves the base's access list into, directly in the base.
const ACCESS_LIST_FILE = 'access-list';
// The closing word of the builder's icacls calls: act on the entry the path names, not through a
// symbolic link (see the header).
const ON_THE_ENTRY = '/L';

/** True for icacls's read-back form: the folder, '/save' and folder/access-list, nothing else. */
function isReadBack(args) {
  if (args.length !== 3 || args[1] !== '/save' || typeof args[2] !== 'string') return false;
  if (!isAbsoluteEntry(args[2])) return false;
  return path.resolve(args[2]) === path.resolve(String(args[0]), ACCESS_LIST_FILE);
}

// The file git-shadow.cjs readAccessListInto saves a folder's access list into, in its private
// folder (see the header).
const SAVED_LIST = /^access-list-[0-9a-f]{16}$/;

/**
 * True for the builder's read of a folder's list into its private folder: an absolute folder,
 * '/save', a file named SAVED_LIST inside the run's temporary folder, and '/L', nothing else.
 */
function isSavedInto(args) {
  if (args.length !== 4 || args[1] !== '/save' || args[3] !== ON_THE_ENTRY) return false;
  const [folder, , file] = args.map(String);
  if (!isAbsoluteEntry(folder) || !isAbsoluteEntry(file) || !SAVED_LIST.test(path.basename(file)))
    return false;
  return insideTemporary(file);
}

/** Whether a file's real location is inside the run's temporary folder (not the folder itself). */
function insideTemporary(file) {
  const real = realLocation(file);
  const temporary = temporaryFolder();
  const relative = real && temporary ? path.relative(temporary, real) : '';
  return Boolean(relative) && !relative.startsWith('..') && !path.isAbsolute(relative);
}

// What git-shadow.cjs currentUserSid gives whoami (see the header).
const WHOAMI_ARGS = Object.freeze(['/user', '/fo', 'csv', '/nh']);

/**
 * Why a whoami call is not the builder's read of the user's SID (see the header), or null: started
 * directly by <SystemRoot>\System32\whoami.exe with exactly WHOAMI_ARGS.
 */
function whoamiProblem(file, args, direct) {
  const refused = "whoami other than the git builder's read of the user's SID";
  const root = process.env.SystemRoot ?? process.env.SYSTEMROOT;
  if (!direct || !root || !isAbsoluteEntry(String(file))) return refused;
  if (!samePath(String(file), path.join(root, 'System32', 'whoami.exe'))) return refused;
  if (args.length !== WHOAMI_ARGS.length || args.some((word, at) => word !== WHOAMI_ARGS[at]))
    return refused;
  return null;
}

/**
 * True for the test-only form that turns one folder's inherited entries into explicit copies: the
 * folder and '/inheritance:d', nothing else (see the header).
 */
function isExplicitCopies(args) {
  return args.length === 2 && args[1] === '/inheritance:d';
}

/** True for the test-only form that lets every local account read the folder (see the header). */
function isReadableByAll(args) {
  return args.length === 3 && args[1] === '/grant' && args[2] === '*S-1-5-32-545:(OI)(CI)RX';
}

/**
 * Why an icacls call is not the builder's owner-only grant (its /reset, then OWNER_ONLY_GRANT) or
 * its read-back, nor a test-only form (see the header), or null. file is what the
 * call starts, args its arguments.
 */
function icaclsProblem(file, args) {
  const refused =
    "icacls other than the git builder's owner-only grant on a folder in the run's temporary folder";
  if (String(file).toLowerCase() !== 'icacls') return refused;
  // The read of a folder's list into the private folder: the file is judged, not the folder.
  if (isSavedInto(args)) return null;
  // The builder's /reset and grant end with /L, its read-back may (see the header).
  const closed = args.length > 2 && args[args.length - 1] === ON_THE_ENTRY;
  const words = closed ? args.slice(0, -1) : args;
  const grant = closed && isOwnerOnlyGrant(words.slice(1));
  const reset = closed && words.length === 2 && words[1] === '/reset';
  const testOnly = isExplicitCopies(args) || isReadableByAll(args);
  if (!grant && !reset && !isReadBack(words) && !testOnly) return refused;
  const folder = args[0];
  if (!isAbsoluteEntry(folder)) return refused;
  const real = realLocation(folder);
  const temporary = temporaryFolder();
  const relative = real && temporary ? path.relative(temporary, real) : '';
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) return refused;
  return null;
}

// A made-up interpreter is a stub: an empty file or a short script. A Python-named file larger
// than this may be a copy of a real interpreter, so the Python rule judges it.
const STUB_LIMIT = 4096;

/** The real path of a file, or of its folder when the file does not exist yet; null when neither does. */
function realLocation(file) {
  try {
    return fs.realpathSync.native(file);
  } catch {
    try {
      return path.join(fs.realpathSync.native(path.dirname(file)), path.basename(file));
    } catch {
      return null;
    }
  }
}

// The real path of the run's temporary folder, set (in install) only in a node process the guard
// follows, from what the root of the run handed down (null when that is not an absolute path:
// nothing is inside it): such a child judges permitted paths by the root's folder, not by its own
// os.tmpdir(), which another TMPDIR moves (macOS gives the MCP stdio child none, so its folder is
// /tmp). Left undefined, the root and an unfollowed process judge by their own.
let runTemporary;

/** The real path of the temporary folder permitted paths are judged by, or null. */
function temporaryFolder() {
  if (runTemporary !== undefined) return runTemporary;
  try {
    return fs.realpathSync.native(os.tmpdir());
  } catch {
    return null; // No temporary folder: nothing is inside it.
  }
}

/** Why an absolute path is not a test's own made-up executable, or null. */
function ownFileProblem(file) {
  const real = realLocation(file);
  const temporary = temporaryFolder();
  const relative = real && temporary ? path.relative(temporary, real) : '';
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    return `${file} is not in this test's temporary folder (${runTemporary ?? os.tmpdir()})`;
  }
  if (PYTHON.test(programName(file))) {
    try {
      if (fs.statSync(file).size > STUB_LIMIT) {
        return `${file} is larger than a stub, so it may be a real Python interpreter`;
      }
    } catch {
      // Not written yet: it is judged again when a call starts it.
    }
  }
  return null;
}

/**
 * Why permit() refuses an entry, or null: 'python' by name, or the absolute path of a made-up
 * executable in the temporary folder; never a never-list program or a shell.
 */
function permitProblem(entry) {
  if (typeof entry !== 'string' || !entry) return 'an entry is not a program name or absolute path';
  if (NOT_PERMITTED.has(programName(entry))) {
    return `${programName(entry)} is never allowed in a test`;
  }
  if (isAbsoluteEntry(entry)) return ownFileProblem(entry);
  if (entry !== 'python') {
    return (
      `${entry}: a test may permit only 'python' by name, or the absolute path of a made-up ` +
      'executable in its own temporary folder'
    );
  }
  return null;
}

/** The permit() entries a parent handed down in THREATLINT_TEST_PROCESS_ALLOW (a JSON array). */
function acceptedPermits(text) {
  if (!text) return [];
  try {
    const entries = JSON.parse(text);
    return Array.isArray(entries) ? entries.filter(entry => permitProblem(entry) === null) : [];
  } catch {
    return [];
  }
}

/**
 * The digests of the GIT_* values the root handed down in THREATLINT_TEST_PROCESS_GIT_START (a
 * JSON object of name and SHA-256), keeping only string entries.
 */
function handedDownGitStart(text) {
  try {
    const values = JSON.parse(text);
    if (!values || typeof values !== 'object' || Array.isArray(values)) return {};
    return Object.fromEntries(
      Object.entries(values).filter(([, value]) => typeof value === 'string'),
    );
  } catch {
    return {};
  }
}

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

/** A read-only view of an env object or Node's envPairs; names compare case-insensitively on Windows. */
function envView(source) {
  const entries = Array.isArray(source)
    ? source.map(pair => {
        const text = String(pair);
        const at = text.indexOf('=');
        return at <= 0 ? [text, ''] : [text.slice(0, at), text.slice(at + 1)];
      })
    : Object.entries(source && typeof source === 'object' ? source : {});
  const same = (a, b) =>
    process.platform === 'win32' ? a.toUpperCase() === b.toUpperCase() : a === b;
  return {
    names: () => entries.map(([name]) => name),
    get: name => entries.find(([key]) => same(key, name))?.[1],
  };
}

function samePath(a, b) {
  const left = path.resolve(a);
  const right = path.resolve(b);
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}

/**
 * The entry on the list that lets program (a name) started from file (as spelled) run, or
 * undefined: an absolute entry for that very file first, then a name entry ('python' stands for
 * every Python interpreter name).
 */
function allowedBy(allow, program, file) {
  const spelled = String(file);
  const byPath = isAbsoluteEntry(spelled)
    ? allow.find(entry => isAbsoluteEntry(entry) && samePath(entry, spelled))
    : undefined;
  return (
    byPath ??
    allow.find(
      entry =>
        !isAbsoluteEntry(entry) &&
        (programName(entry) === program ||
          (programName(entry) === 'python' && PYTHON.test(program))),
    )
  );
}

/**
 * The folders of a Windows PATH as libuv reads them: separated by ';', a folder may be quoted
 * with " or ' (a ';' inside the quotes belongs to it) and the quotes are not part of it, and an
 * empty entry is skipped.
 */
function windowsPathFolders(value) {
  const folders = [];
  for (let at = 0; at <= value.length;) {
    const quote = value[at] === '"' || value[at] === "'" ? value.indexOf(value[at], at + 1) : at;
    let end = value.indexOf(';', quote === -1 ? value.length : quote);
    if (end === -1) end = value.length;
    const folder = value.slice(at, end).replace(/^["']/, '').replace(/["']$/, '');
    if (folder) folders.push(folder);
    at = end + 1;
  }
  return folders;
}

/**
 * The file a program spelled by its bare name would start, found the way Node's spawn (libuv)
 * finds it with the call's PATH: on Windows the working folder (only while this process's own
 * environment lacks NoDefaultCurrentDirectoryInExePath, whatever its value, as libuv asks Windows;
 * the call's env plays no part) and then each PATH folder, trying the name as spelled when it has
 * an extension and then with .com and .exe; elsewhere each PATH folder in order (an empty entry is
 * the working folder), the first executable file. Null when there is none, when the name is a
 * path, and on macOS and Linux when the env has no PATH: libuv then searches its default folders
 * (/usr/bin, /bin), where a real program of that name may be. On Windows libuv searches this
 * process's own PATH when the env has none (and hands it to the child), so such an env is
 * searched in the working folder (as above) and then in this process's PATH.
 */
function resolveOnPath(name, view, cwd) {
  const spelled = String(name);
  if (!spelled || /[\\/]/.test(spelled) || isAbsoluteEntry(spelled)) return null;
  const windows = process.platform === 'win32';
  const value = view.get('PATH');
  if (value === undefined && !windows) return null;
  const workingFolder = process.env.NoDefaultCurrentDirectoryInExePath === undefined ? [cwd] : [];
  const folders = windows
    ? [...workingFolder, ...windowsPathFolders(String(value ?? process.env.PATH ?? ''))]
    : String(value)
        .split(path.delimiter)
        .map(folder => folder || cwd);
  const names = windows
    ? [...(path.extname(spelled) ? [spelled] : []), `${spelled}.com`, `${spelled}.exe`]
    : [spelled];
  for (const folder of folders) {
    for (const candidate of names) {
      const file = path.resolve(cwd, folder, candidate);
      try {
        if (!fs.statSync(file).isFile()) continue;
        if (!windows) fs.accessSync(file, fs.constants.X_OK);
        return file;
      } catch {
        // Not this one: the search goes on, as libuv's does.
      }
    }
  }
  return null;
}

/** The working folder a call gives its program as a path (Node takes a string or a file URL). */
function folderOf(cwd) {
  if (typeof cwd === 'string' && cwd) return cwd;
  if (cwd instanceof URL) return require('node:url').fileURLToPath(cwd);
  return process.cwd();
}

function commandText(file, args) {
  return [file, ...args].map(String).join(' ');
}

/**
 * The words a program reads from the arguments a call gives it. With windowsVerbatimArguments Node
 * writes them into the Windows command line as they are (web/lib/tools.cjs quotes each one itself),
 * so a program other than a shell reads its words from that line by the C runtime's rules, and
 * those words are what the guard judges. Elsewhere, and for a shell (Node's own shell: true
 * included), the arguments are judged as given.
 */
function programWords(file, args, options, shell) {
  if (process.platform !== 'win32' || !options?.windowsVerbatimArguments || shell) return args;
  if (SHELLS.has(programName(file))) return args;
  return readWindowsCommandLine(args.map(String).join(' '));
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
  // A parent that started this process as a run of its own (OWN_RUN) did not follow it.
  if (process.env[REFUSALS_ENV] === OWN_RUN) delete process.env[REFUSALS_ENV];
  // Followed only when the root handed its variables down together: the refusals file, the
  // temporary folder and the git start values. Any of them alone (a stale export in a developer's
  // shell or a CI job) leaves this process a root, which takes none of them, nor a permit.
  const followed =
    Boolean(process.env[REFUSALS_ENV]) &&
    process.env[TEMP_ENV] !== undefined &&
    process.env[GIT_START_ENV] !== undefined;
  if (!followed) {
    for (const name of [REFUSALS_ENV, TEMP_ENV, GIT_START_ENV, PERMIT_ENV])
      delete process.env[name];
  }
  const inherited = followed ? process.env[REFUSALS_ENV] : undefined;
  // Only the root decides the temporary folder: a process the guard follows takes the root's.
  const handedDown = process.env[TEMP_ENV];
  if (inherited && handedDown !== undefined) {
    runTemporary = path.isAbsolute(handedDown) ? handedDown : null;
  }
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
    process.env[TEMP_ENV] = temporaryFolder() ?? '';
  }
  // Entries permit() added here or, for a node process the guard followed, in its parent. The root
  // of a run takes none from its environment: a value exported in a developer's shell or a CI job
  // would widen the list for the whole suite without any test calling permit().
  if (!inherited) delete process.env[PERMIT_ENV];
  const permitted = acceptedPermits(process.env[PERMIT_ENV]);
  allow.push(...permitted);
  const permitText = () => JSON.stringify(permitted);
  // The environment the run started in: a runner or repository-location variable a call's env
  // still carries unchanged from it is the developer's terminal or hook speaking, not the test, so
  // it is removed from an allowed git's env (a runner variable the test set is refused instead).
  // Only the root decides it, from its own environment; a node process the guard follows takes
  // the root's values, handed down in GIT_START_ENV, because its own start environment already
  // holds what the test gave it (a GIT_DIR naming the test's fixture). None handed down: nothing
  // counts as inherited. Only a digest of each value is kept and handed down (gitStartDigests):
  // GIT_CONFIG_PARAMETERS can hold a credential, and the environment reaches every child.
  const startDigests = inherited
    ? handedDownGitStart(process.env[GIT_START_ENV])
    : gitStartDigests(envView(process.env).get);
  const startEnv = startEnvironment(startDigests);
  const gitStartText = JSON.stringify(startDigests);
  // A variable a call's env sets itself: not empty, and not inherited unchanged from the run's
  // start (that one is removed from an allowed git's env before it starts).
  const setByCall = (view, name) => {
    const value = view.get(name);
    return value && !startEnv.inherited(name, value) ? value : undefined;
  };
  if (follow) process.env[GIT_START_ENV] = gitStartText;
  else if (!inherited) delete process.env[GIT_START_ENV];

  const followEnv = env =>
    env[REFUSALS_ENV] === OWN_RUN
      ? env
      : {
          ...env,
          NODE_OPTIONS: withGuardOption(env.NODE_OPTIONS),
          [REFUSALS_ENV]: refusalsFile,
          [TEMP_ENV]: temporaryFolder() ?? '',
          [GIT_START_ENV]: gitStartText,
          ...(permitted.length ? { [PERMIT_ENV]: permitText() } : {}),
        };
  /** Node's envPairs ('NAME=value' strings): read, or set through value(current). */
  function pairsAccess(pairs) {
    const find = name => {
      const prefix = `${name}=`;
      return pairs.findIndex(pair =>
        process.platform === 'win32'
          ? pair.toUpperCase().startsWith(prefix)
          : pair.startsWith(prefix),
      );
    };
    const get = name => {
      const at = find(name);
      return at === -1 ? undefined : pairs[at].slice(name.length + 1);
    };
    const set = (name, value) => {
      const at = find(name);
      const next = `${name}=${value(get(name))}`;
      if (at === -1) pairs.push(next);
      else pairs[at] = next;
    };
    const remove = name => {
      const at = find(name);
      if (at !== -1) pairs.splice(at, 1);
    };
    return { get, set, remove };
  }
  function followPairs(pairs) {
    const { get, set } = pairsAccess(pairs);
    if (get(REFUSALS_ENV) === OWN_RUN) return;
    set('NODE_OPTIONS', withGuardOption);
    set(REFUSALS_ENV, () => refusalsFile);
    set(TEMP_ENV, () => temporaryFolder() ?? '');
    set(GIT_START_ENV, () => gitStartText);
    if (permitted.length) set(PERMIT_ENV, permitText);
  }
  /** Gives an allowed git started through Node's envPairs the environment git-policy.cjs decides. */
  function neutralGitPairs(pairs) {
    const { get, set, remove } = pairsAccess(pairs);
    const changes = gitEnvChanges(get, startEnv);
    for (const name of changes.remove) remove(name);
    for (const [name, value] of Object.entries(changes.set)) set(name, () => value);
  }

  /**
   * What the guard would decide for a call, without recording or starting anything. env is the
   * environment the call gives the program (an object or Node's envPairs; default process.env),
   * cwd its working folder (default process.cwd()).
   */
  function verdict(file, args = [], shell = false, env = process.env, cwd = process.cwd()) {
    const list = Array.isArray(args) ? args.map(String) : [];
    const analysis = analyse(file, list, shell);
    const commands = [...analysis.commands];
    const problems = [...analysis.problems];
    // bash runs the file BASH_ENV names before a script: the developer's, when it is exported.
    if (analysis.shell === 'bash' && envView(env).get('BASH_ENV')) {
      problems.push("bash with BASH_ENV set, which runs that file (the developer's) first");
      if (!commands.some(command => command.name === 'bash')) {
        commands.unshift({ name: 'bash', args: list, direct: !shell });
      }
    }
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
        // The git builder's owner-only grant (see the header), without permit(); every other icacls
        // call is refused, one in a shell string included.
        if (command.name === 'icacls') {
          const problem = command.direct
            ? icaclsProblem(file, command.args)
            : icaclsProblem('', command.args);
          if (problem) reasons.push(problem);
          return problem !== null;
        }
        // The git builder's read of the user's SID (see the header); every other whoami is refused.
        if (command.name === 'whoami') {
          const problem = whoamiProblem(file, command.args, command.direct);
          if (problem) reasons.push(problem);
          return problem !== null;
        }
        // A program named inside a shell string matches a name entry only. A file started directly
        // also matches an absolute entry by the path it spells or, spelled as a bare name no name
        // entry allows, by the file the call's PATH finds first, and then only while that file is
        // the test's own stub (desktop-sync runs a stub curl by name).
        let started = command.direct ? String(file) : command.name;
        let entry = allowedBy(allow, command.name, started);
        let lookedUp = false;
        if (entry === undefined && command.direct && !isAbsoluteEntry(started)) {
          lookedUp = true;
          started = resolveOnPath(file, envView(env), cwd);
          entry = started === null ? undefined : allowedBy(allow, command.name, started);
        }
        // A file permitted by its absolute path is the test's own made-up executable while it is
        // still a stub in the temporary folder, judged again now: it may have changed since permit.
        const stub =
          entry !== undefined && isAbsoluteEntry(entry) && ownFileProblem(started) === null;
        if (entry === undefined || (lookedUp && !stub)) return true;
        let problem = null;
        if (command.name === 'git') {
          // A git named in a shell string: the NAME=value words in front of it (always set by the
          // call, they win over the call's env), the names the string sets apart from it, and the
          // words that shell expands, none of which the guard resolves.
          const prefix = envView(command.env ?? {});
          const assigned = envView(Object.fromEntries((command.assigned ?? []).map(n => [n, ''])));
          const shellOf = command.direct
            ? undefined
            : {
                prefix: name => prefix.get(name),
                assigned: name => assigned.get(name) !== undefined,
                expands: word => shellExpands(command.kind, word),
              };
          problem =
            gitProblem(command.args) ??
            gitEnvProblem(envView(env), startEnv, command.env) ??
            gitWriteProblem(command.args, {
              cwd: folderOf(cwd),
              callValue: name => setByCall(envView(env), name),
              temporary: temporaryFolder(),
              checkout: realLocation(REPOSITORY),
              shell: shellOf,
            });
        } else if (PYTHON.test(command.name) && !stub) {
          // An interpreter permitted by name, or by a path that is no longer a stub.
          problem = pythonProblem(command.args);
        }
        if (problem) reasons.push(problem);
        return problem !== null;
      })
      .map(command => command.name);
    if (problems.length && refused.length === 0) refused.push(shell ? 'shell' : programName(file));
    return { programs, refused: [...new Set(refused)], reasons };
  }

  function check(api, file, args, shell, env, cwd) {
    const list = Array.isArray(args) ? args.map(String) : [];
    const { programs, refused, reasons } = verdict(file, list, shell, env, cwd ?? undefined);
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
    if (refused.length === 0) return programs;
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
    // Only a child that has not exited: Node reaps its id at exit, before close (which waits for
    // its pipes), and from then on the id may belong to another program. kill() through the
    // handle stays safe after exit, because Node drops the handle then.
    if (
      Number.isInteger(id) &&
      id !== 0 &&
      [...running].some(
        child => child.pid === Math.abs(id) && child.exitCode === null && child.signalCode === null,
      )
    ) {
      return { refused: false, reason: 'a child the guard let start that is still running' };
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
      const programs = check(
        'spawn',
        options.file,
        programWords(options.file, args, options, false),
        false,
        options.envPairs ?? process.env,
        options.cwd,
      );
      // Node has already turned env (or process.env) into envPairs.
      if (follow && Array.isArray(options.envPairs)) followPairs(options.envPairs);
      if (programs.includes('git') && Array.isArray(options.envPairs)) {
        neutralGitPairs(options.envPairs);
      }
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
  // passes none inherits process.env, which already has them. A call that runs git gets the
  // environment git-policy.cjs decides in a copy of its env (or of process.env).
  const prepared = (options, programs) => {
    const own = options?.env && typeof options.env === 'object' ? options.env : null;
    const git = programs.includes('git');
    if (!git && !(follow && own)) return null;
    const env = own ? (follow ? followEnv(own) : { ...own }) : { ...process.env };
    if (git) {
      const changes = gitEnvChanges(envView(env).get, startEnv);
      for (const name of changes.remove) {
        for (const key of Object.keys(env)) if (key.toUpperCase() === name) delete env[key];
      }
      Object.assign(env, changes.set);
    }
    return { ...options, env };
  };
  const { spawnSync, execFileSync, execSync } = childProcess;
  childProcess.spawnSync = function spawnSyncAllowedOnly(file, args, options) {
    const call = syncArguments(args, options);
    const programs = check(
      'spawnSync',
      file,
      programWords(file, call.args, call.options, shellOption(call.options)),
      shellOption(call.options),
      call.options.env ?? process.env,
      call.options.cwd,
    );
    const changed = prepared(call.options, programs);
    return changed
      ? spawnSync.call(this, file, call.args, changed)
      : spawnSync.apply(this, arguments);
  };
  childProcess.execFileSync = function execFileSyncAllowedOnly(file, args, options) {
    const call = syncArguments(args, options);
    const programs = check(
      'execFileSync',
      file,
      programWords(file, call.args, call.options, shellOption(call.options)),
      shellOption(call.options),
      call.options.env ?? process.env,
      call.options.cwd,
    );
    const changed = prepared(call.options, programs);
    return changed
      ? execFileSync.call(this, file, call.args, changed)
      : execFileSync.apply(this, arguments);
  };
  childProcess.execSync = function execSyncAllowedOnly(command, options) {
    const shell = typeof options?.shell === 'string' ? options.shell : true;
    const programs = check(
      'execSync',
      command,
      [],
      shell,
      options?.env ?? process.env,
      options?.cwd,
    );
    const changed = prepared(options, programs);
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
     * How a test declares a process it needs: adds names or absolute paths to the allow-list for
     * this process and every node process the guard follows from it (through
     * THREATLINT_TEST_PROCESS_ALLOW). 'python' permits a Python interpreter (python, python3, py)
     * for md_to_pdf.py and the one-pager command only; an absolute path permits that file alone,
     * for a made-up executable in the test's own temp folder (os.tmpdir()). Any other name, a
     * path outside that folder, a Python-named file there larger than a stub, the never list and
     * shells are refused with a TypeError.
     */
    permit(entries) {
      const problem = Array.isArray(entries)
        ? entries.map(permitProblem).find(Boolean)
        : 'permit(entries) needs an array';
      if (problem) throw new TypeError(`permit(entries): ${problem}`);
      for (const entry of entries) {
        if (!permitted.includes(entry)) permitted.push(entry);
        if (!allow.includes(entry)) allow.push(entry);
      }
      if (follow) process.env[PERMIT_ENV] = permitText();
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
