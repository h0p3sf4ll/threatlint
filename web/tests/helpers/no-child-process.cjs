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
 * browser this way). The default list is node, git and this process's own executable. A test
 * declares anything else it needs with permit(entries), which adds to the list for this process and
 * the node processes the guard follows from it: 'python' (an interpreter, for md_to_pdf.py and the
 * one-pager command only) or the absolute path of a made-up executable in the test's own temp
 * folder. permit() refuses any other name and any path whose real location is outside
 * os.tmpdir() (in a node process the guard follows, the root's: the root hands the real path of its
 * temporary folder down with the permits, in THREATLINT_TEST_PROCESS_TEMP, so a child given another
 * TMPDIR judges by the same folder and cannot widen it); a Python-named file there larger than 4
 * KiB may be a copied interpreter, so it is judged by the Python rule, as is a permitted path that
 * has stopped being such a stub by the time it starts. A permitted path also matches a call that spells only its base name when the call's
 * PATH finds that file first, as Node's spawn would (on Windows after the working folder): a stub
 * curl first on PATH for code that runs curl by name. restrict(allow) replaces the list for the
 * rest of the process (the render proof allows git only while it reads a commit, then only its
 * browser).
 *
 * An allowed git is refused when it could start another program or reach the network: a global -c
 * (other than core.fsmonitor=false and core.pager=cat, which only turn programs off) or
 * --config-env, -p or --exec-path, a subcommand that is not a local one (clone, pull, push,
 * ls-remote, submodule, remote, an alias, help (a browser or man), verify-commit and verify-tag
 * (gpg), and fetch unless it fetches from the absolute path of a local directory with only the
 * flags and name=value options the guard lists), --upload-pack, --receive-pack, --exec, --remote,
 * --gpg-sign or --show-signature (or any prefix of them, which git accepts as the option), ext::,
 * grep -O, rebase -x, -S (signing) and tag -s, -u or -v (also inside a bundle such as -qx), merge
 * --verify-signatures, and git config <key> <value> that names a program for git to run (an
 * alias, core.fsmonitor, core.pager, an editor, a filter or diff driver, a credential helper,
 * gpg.program, any *.command), unless the value turns it off. Its environment is judged too: one
 * that sets GIT_CONFIG_PARAMETERS, GIT_EXEC_PATH, GIT_SSH, GIT_SSH_COMMAND, GIT_EXTERNAL_DIFF or
 * GIT_ASKPASS (not empty) is refused, unless the value is inherited unchanged from the environment
 * the guard started in (an editor's GIT_ASKPASS in a developer's terminal), which is removed from
 * the git's env instead; so is a GIT_CONFIG_KEY_n that names such a key, and a shell string that
 * sets one of these or the guard's own variables in front of git (GIT_PAGER=less git log).
 *
 * An allowed git always starts with GIT_CONFIG_NOSYSTEM=1, GIT_CONFIG_GLOBAL=/dev/null, the no-op
 * editor (GIT_EDITOR and GIT_SEQUENCE_EDITOR ':'), GIT_PAGER=cat, and, through GIT_CONFIG_COUNT after
 * the call's own entries, core.hooksPath=/dev/null, core.fsmonitor=false, commit.gpgSign=false and
 * tag.gpgSign=false, all added to its env; git itself refuses an abbreviated long option
 * (GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS=1), so a prefix the argument rule missed fails. So the
 * developer's hooks, signing, fsmonitor, editor and credential helpers never run in a test. This
 * reaches the code under test's own git too, so a guarded run differs from an unguarded one: the
 * desktop updater's git or render:proof --base reads no global setting (safe.directory among
 * them). An allowed Python interpreter runs only src/threatlint/data/scripts/md_to_pdf.py or -c
 * "from threatlint.cli import main; main()" one-pager, which start no program and open no
 * connection. verdict(file, args, shell, env) gives the decision without recording or starting
 * anything.
 *
 * Never allowed, whatever the list says, each refused by name: semgrep, docker, gh, aws, az,
 * claude, codex, copilot, trivy, taskkill, wmic, kill, pkill, killall, powershell and pwsh.
 * permit() also refuses those and the shells (cmd, sh, bash and the like), which only launch
 * something else; a shell string is judged by the programs it runs.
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
 * that has not exited (its id, or minus its id for its group: Playwright ends its browser's group
 * that way on macOS and Linux; once the child has exited its id may belong to another program,
 * even while open still lists it because its pipes have not closed); and any signal to this
 * process itself (no test does today, but a library re-raising Ctrl+C does, and it can end only
 * this test process). Everything else (another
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
 * takeRefusals() in the root takes them too. The one exception is a call whose own env sets
 * THREATLINT_TEST_PROCESS_REFUSALS to 'own-run': that node child is not followed, must load the
 * guard itself and is the root of a run of its own, judged by its exit code. Only the guard's own
 * tests use it, to see how a fresh run behaves.
 *
 * Not covered:
 * - non-node grandchildren: an allowed program that starts another one (git running a hook, a
 *   browser starting its renderers, a shell script naming a program on a later line it builds);
 * - a node child whose env strips NODE_OPTIONS after the guard added it, a refusal in a node child
 *   still running when the root exits, and any process started by hand outside the run;
 * - a test that replaces ChildProcess.prototype.spawn, a child_process function or process.kill
 *   itself, and process.binding('spawn_sync'), process._kill or other internals reached directly;
 * - the program a shell resolves by PATH or alias: the guard checks the name the call spells;
 * - a program a repository's own configuration names when a test writes that configuration as a
 *   file (a filter or diff driver in .git/config with a .gitattributes that uses it), and a
 *   submodule fetch from a local repository that has submodules.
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
// A call's env with this value for the refusals variable starts a node child the guard does not
// follow: it must load the guard itself and is the root of a run of its own (the guard's tests).
const OWN_RUN = 'own-run';

// git: -c settings an allowed git may take, because they only turn a program off.
const GIT_SAFE_CONFIG = new Set(['core.fsmonitor=false', 'core.pager=cat']);
// The configuration an allowed git always starts with: no system or global configuration, so the
// developer's hooks, signing, fsmonitor or credential helpers never run in a test; the no-op editor
// (git runs nothing for ':') and cat as the pager (git runs no pager for cat). Git for Windows reads
// /dev/null as the null device and refuses os.devNull. Git itself also refuses an abbreviated long
// option, so a prefix the argument rule missed fails instead of running.
const GIT_NEUTRAL = Object.freeze({
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS: '1',
  GIT_EDITOR: ':',
  GIT_SEQUENCE_EDITOR: ':',
  GIT_PAGER: 'cat',
});
// Settings added through GIT_CONFIG_COUNT, after any the call sets, so they win over the call's and
// the repository's own: no hooks, no fsmonitor, no signing (which starts gpg).
const GIT_NEUTRAL_CONFIG = Object.freeze([
  ['core.hooksPath', '/dev/null'],
  ['core.fsmonitor', 'false'],
  ['commit.gpgSign', 'false'],
  ['tag.gpgSign', 'false'],
]);
// Variables that make git run a program. A git whose env sets one (not empty) is refused; the same
// value inherited unchanged from the environment the guard started in (a developer's terminal, such
// as an editor's GIT_ASKPASS) is removed from the git's env instead.
const GIT_RUNNER_ENV = [
  'GIT_CONFIG_PARAMETERS',
  'GIT_EXEC_PATH',
  'GIT_SSH',
  'GIT_SSH_COMMAND',
  'GIT_EXTERNAL_DIFF',
  'GIT_ASKPASS',
];
// Variables a shell string may not set in front of git (GIT_PAGER=less git log), because they
// would replace the neutral ones the guard gives the shell.
const GIT_NEUTRAL_NAMES =
  /^(GIT_CONFIG(_\w+)?|GIT_EDITOR|GIT_SEQUENCE_EDITOR|GIT_PAGER|GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS)$/i;
// Configuration keys (compared in lower case) that name a program for git to run, and the values
// that turn one off. An empty value turns every one of them off.
const GIT_LAUNCHER_KEYS = [
  /^core\.(fsmonitor|pager|editor|sshcommand|askpass)$/,
  /^sequence\.editor$/,
  /^diff\.external$/,
  /^credential\.(.+\.)?helper$/,
  /^gpg\.(.+\.)?program$/,
  /^alias\./,
  /^pager\./,
  /^filter\..+\.(clean|smudge|process)$/,
  /^(diff|merge)\..+\.(textconv|driver)$/,
  /^uploadpack\.packobjectshook$/,
  /\.(command|cmd)$/,
];
const GIT_OFF_VALUES = {
  'core.fsmonitor': ['false'],
  'core.pager': ['cat'],
  'core.editor': [':'],
  'sequence.editor': [':'],
};

/** Why a configuration key and value make git run a program, or null. */
function configProblem(key, value) {
  const name = String(key ?? '').toLowerCase();
  if (!GIT_LAUNCHER_KEYS.some(pattern => pattern.test(name))) return null;
  const text = String(value ?? '');
  const off = GIT_OFF_VALUES[name] ?? (name.startsWith('pager.') ? ['false', 'cat'] : []);
  if (text === '' || off.includes(text.toLowerCase())) return null;
  return `git configuration ${key}=${text}, which makes git run a program`;
}

// Python: an interpreter permitted with permit(['python']) may run only these, which start no
// program and open no connection (read in the commit that added this rule).
const REPOSITORY = path.resolve(__dirname, '..', '..', '..');
const MD_TO_PDF = path.join(REPOSITORY, 'src', 'threatlint', 'data', 'scripts', 'md_to_pdf.py');
const CLI_CODE = 'from threatlint.cli import main; main()';
const PYTHON = /^(python(\d+(\.\d+)*)?|py)$/;

/** Why a permitted Python interpreter may not run these arguments, or null. */
function pythonProblem(args) {
  if (args[0] && isAbsoluteEntry(args[0]) && samePath(args[0], MD_TO_PDF)) return null;
  if (args[0] === '-c' && args[1] === CLI_CODE && args[2] === 'one-pager') return null;
  return (
    `python ${args.slice(0, 3).join(' ')}, which is not the bundled md_to_pdf.py or the ` +
    'threatlint one-pager command, the only Python a test may run'
  );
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

// The git subcommands an allowed git may run: they read or write the local repository. Anything
// else (fetch, clone, push, ls-remote, submodule, remote, credential, difftool, maintenance, an
// alias from the user's configuration, help, which starts a browser or man, and verify-commit and
// verify-tag, which start gpg) is refused, because it can reach the network or start a program of
// its own.
const GIT_LOCAL = new Set(
  (
    'add am annotate apply blame branch bundle cat-file check-attr check-ignore check-mailmap ' +
    'check-ref-format checkout cherry cherry-pick clean column commit commit-graph commit-tree ' +
    'config count-objects describe diff diff-files diff-index diff-tree fast-export fast-import ' +
    'for-each-ref format-patch fsck gc grep hash-object index-pack init init-db ' +
    'interpret-trailers log ls-files ls-tree mailinfo mailsplit merge merge-base merge-file ' +
    'merge-tree mktag mktree multi-pack-index mv name-rev notes pack-objects pack-refs patch-id ' +
    'prune range-diff read-tree rebase reflog repack replace rerere reset restore rev-list ' +
    'rev-parse revert rm shortlog show show-branch show-ref sparse-checkout stash status ' +
    'stripspace switch symbolic-ref tag unpack-objects update-index update-ref var ' +
    'verify-pack version whatchanged worktree write-tree'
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

/** True for the absolute path of an existing directory: no URL, no transport, no remote name. */
function isLocalDirectory(source) {
  if (typeof source !== 'string' || !isAbsoluteEntry(source)) return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(source) || source.includes('::')) return false;
  try {
    return fs.statSync(source).isDirectory();
  } catch {
    return false;
  }
}

// Long options that make git run a program or reach another repository: everywhere, and for one
// subcommand. git accepts any unique prefix of a long option (--upload-pac=x is --upload-pack=x),
// so an option is risky when its name, the text before '=', is the whole name or a prefix of it.
// gpg-sign and show-signature start gpg.
const GIT_RISKY_LONG = [
  'upload-pack',
  'receive-pack',
  'exec',
  'remote',
  'gpg-sign',
  'show-signature',
];
const GIT_RISKY_LONG_FOR = {
  grep: ['open-files-in-pager'],
  merge: ['verify-signatures'],
  tag: ['sign', 'local-user', 'verify'],
};
// Short options that make git run a program, found anywhere in a bundle (-qx calc, -xcalc): risky
// letters, and the letters that take the rest of the bundle as their value, after which a letter
// is that value, not an option (-sours is the strategy ours).
// -S signs (gpg); tag -s, -u and -v sign or verify.
const GIT_RISKY_SHORT = {
  rebase: { risky: 'xS', value: 'sXC' },
  grep: { risky: 'O', value: 'efABCm' },
  commit: { risky: 'S', value: 'mFcCtu' },
  merge: { risky: 'S', value: 'mFsX' },
  'cherry-pick': { risky: 'S', value: 'mXs' },
  revert: { risky: 'S', value: 'mXs' },
  'commit-tree': { risky: 'S', value: 'pmF' },
  am: { risky: 'S', value: 'Cp' },
  tag: { risky: 'suv', value: 'mFn' },
};
// The only options an allowed fetch may take: flags, and values joined by '='. Anything else may
// reach another repository (--multiple, --all, submodules) or take the next word as its value,
// which would make the repository the guard checks a value and the next word the real source.
const GIT_FETCH_FLAGS = new Set(
  (
    '-q --quiet -v --verbose -n --no-tags -t --tags -p --prune -P --prune-tags -f --force -k ' +
    '--keep -u --update-head-ok -a --append --dry-run --atomic --write-fetch-head ' +
    '--no-write-fetch-head --progress --no-progress --no-recurse-submodules ' +
    '--recurse-submodules=no --unshallow --update-shallow --refetch --no-auto-gc ' +
    '--no-auto-maintenance --show-forced-updates --no-show-forced-updates --porcelain'
  ).split(' '),
);
const GIT_FETCH_VALUE = /^--(depth|deepen|shallow-since|shallow-exclude|filter)=./;

/** The risky long option arg spells, by any prefix, or null. */
function riskyLong(arg, names) {
  if (!arg.startsWith('--') || arg === '--') return null;
  const name = arg.slice(2).split('=')[0];
  return name ? (names.find(risky => risky.startsWith(name)) ?? null) : null;
}

/** True when a short-option bundle (-qx) holds a risky letter before any letter that takes a value. */
function riskyShort(arg, { risky, value }) {
  if (!/^-[^-]/.test(arg)) return false;
  for (const letter of arg.slice(1)) {
    if (risky.includes(letter)) return true;
    if (value.includes(letter)) return false;
  }
  return false;
}

/** Why a fetch could reach anything but a repository in a local directory, or null. */
function fetchProblem(args) {
  let source;
  let ended = false;
  for (const arg of args) {
    if (!ended && arg === '--') {
      ended = true;
    } else if (!ended && arg.startsWith('-')) {
      if (!GIT_FETCH_FLAGS.has(arg) && !GIT_FETCH_VALUE.test(arg)) {
        return `git fetch ${arg}, which is not a fetch option the guard allows`;
      }
    } else if (source === undefined) {
      // The repository; every later word is a refspec.
      source = arg;
    }
  }
  return isLocalDirectory(source)
    ? null
    : `git fetch ${source ?? ''}, which is not a fetch from a local directory`.trim();
}

/** Why an allowed git call could start another program or reach the network, or null. */
function gitProblem(args) {
  let at = 0;
  for (; at < args.length && args[at].startsWith('-'); at++) {
    const option = args[at];
    if (option === '-c' && GIT_SAFE_CONFIG.has(args[at + 1])) {
      at++;
      continue;
    }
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
  const rest = args.slice(at + 1);
  if (subcommand === 'fetch') {
    // A fetch is allowed only from a repository in a local directory, named by absolute path.
    const problem = fetchProblem(rest);
    if (problem) return problem;
  } else if (!GIT_LOCAL.has(subcommand)) {
    return `git ${subcommand}, which is not a local git subcommand the guard allows`;
  }
  if (subcommand === 'config') {
    // git config <key> <value> (also set, --add) writes a key a later git would run.
    for (let index = 0; index < rest.length; index++) {
      if (rest[index].startsWith('-') || rest[index + 1] === undefined) continue;
      const problem = configProblem(rest[index], rest[index + 1]);
      if (problem) return problem;
    }
  }
  const longNames = [...GIT_RISKY_LONG, ...(GIT_RISKY_LONG_FOR[subcommand] ?? [])];
  const short = GIT_RISKY_SHORT[subcommand];
  const risky = rest.find(
    arg =>
      riskyLong(arg, longNames) !== null ||
      arg.includes('ext::') ||
      (short !== undefined && riskyShort(arg, short)),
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

function isAbsoluteEntry(entry) {
  return path.isAbsolute(entry) || path.win32.isAbsolute(entry);
}

/** True when program (a name) started from file (as spelled) is on the list. */
function allowedBy(allow, program, file) {
  return allow.some(entry =>
    isAbsoluteEntry(entry)
      ? isAbsoluteEntry(String(file)) && samePath(entry, String(file))
      : programName(entry) === program || (programName(entry) === 'python' && PYTHON.test(program)),
  );
}

/**
 * The file a program spelled by its bare name would start, found the way Node's spawn (libuv)
 * finds it with the call's PATH: on Windows the working folder and then each PATH folder, trying
 * the name as spelled when it has an extension and then with .com and .exe; elsewhere each PATH
 * folder in order (an empty entry is the working folder), the first executable file. Null when
 * there is none, or when the name is a path.
 */
function resolveOnPath(name, view, cwd) {
  const spelled = String(name);
  if (!spelled || /[\\/]/.test(spelled) || isAbsoluteEntry(spelled)) return null;
  const windows = process.platform === 'win32';
  const folders = String(view.get('PATH') ?? '')
    .split(path.delimiter)
    .map(folder => folder || cwd);
  if (windows) folders.unshift(cwd);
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
  // A parent that started this process as a run of its own (OWN_RUN) did not follow it.
  if (process.env[REFUSALS_ENV] === OWN_RUN) delete process.env[REFUSALS_ENV];
  const inherited = process.env[REFUSALS_ENV];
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
  // Entries permit() added here or, for a node process the guard followed, in its parent.
  const permitted = acceptedPermits(process.env[PERMIT_ENV]);
  allow.push(...permitted);
  const permitText = () => JSON.stringify(permitted);

  const followEnv = env =>
    env[REFUSALS_ENV] === OWN_RUN
      ? env
      : {
          ...env,
          NODE_OPTIONS: withGuardOption(env.NODE_OPTIONS),
          [REFUSALS_ENV]: refusalsFile,
          [TEMP_ENV]: temporaryFolder() ?? '',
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
    if (permitted.length) set(PERMIT_ENV, permitText);
  }
  /**
   * The variables that give an allowed git the neutral configuration (GIT_NEUTRAL, and
   * GIT_NEUTRAL_CONFIG after the call's own GIT_CONFIG_COUNT entries).
   */
  function neutralGit(get) {
    const count = Number(get('GIT_CONFIG_COUNT'));
    const next = Number.isInteger(count) && count > 0 ? count : 0;
    const config = {};
    GIT_NEUTRAL_CONFIG.forEach(([key, value], index) => {
      config[`GIT_CONFIG_KEY_${next + index}`] = key;
      config[`GIT_CONFIG_VALUE_${next + index}`] = value;
    });
    return {
      ...GIT_NEUTRAL,
      GIT_CONFIG_COUNT: String(next + GIT_NEUTRAL_CONFIG.length),
      ...config,
    };
  }
  /** The GIT_RUNNER_ENV variables to take out of an allowed git's env: those set and not empty. */
  const runnersIn = get =>
    GIT_RUNNER_ENV.filter(name => get(name) !== undefined && get(name) !== '');
  function neutralGitPairs(pairs) {
    const { get, set, remove } = pairsAccess(pairs);
    for (const name of runnersIn(get)) remove(name);
    for (const [name, value] of Object.entries(neutralGit(get))) set(name, () => value);
  }
  // The environment the guard started in: a runner variable inherited unchanged from it is the
  // developer's terminal speaking, not the test, so it is removed rather than refused.
  const startEnv = envView({ ...process.env });

  /** Why an allowed git's env, or the NAME=value words a shell puts before it, could make it run a program. */
  function gitEnvProblem(view, prefix = {}) {
    for (const [name, value] of Object.entries(prefix)) {
      if (GIT_NEUTRAL_NAMES.test(name)) {
        return `${name}=${value} in front of git, which replaces the configuration the guard gives git`;
      }
      if (value !== '' && GIT_RUNNER_ENV.includes(name.toUpperCase())) {
        return `${name}=${value} in front of git, which makes git run a program`;
      }
    }
    for (const name of runnersIn(view.get)) {
      if (view.get(name) !== startEnv.get(name)) {
        return `${name} in git's environment, which makes git run a program`;
      }
    }
    for (const name of view.names()) {
      const index = /^GIT_CONFIG_KEY_(\d+)$/i.exec(name)?.[1];
      if (index === undefined) continue;
      const problem = configProblem(view.get(name), view.get(`GIT_CONFIG_VALUE_${index}`));
      if (problem) return `${problem} (${name} in its environment)`;
    }
    return null;
  }

  /**
   * What the guard would decide for a call, without recording or starting anything. env is the
   * environment the call gives the program (an object or Node's envPairs; default process.env),
   * cwd its working folder (default process.cwd()).
   */
  function verdict(file, args = [], shell = false, env = process.env, cwd = process.cwd()) {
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
        // A file a test permitted by its absolute path is its own made-up executable while it is
        // still a stub in the temporary folder (judged again now: it may have changed since
        // permit), whether the call spells that path or a bare name the call's PATH finds it by
        // (desktop-sync runs curl by name). Otherwise the Python rule judges an interpreter, as it
        // does one permitted by name.
        const started = !command.direct
          ? null
          : isAbsoluteEntry(String(file))
            ? String(file)
            : allowedBy(allow, command.name, file)
              ? null
              : resolveOnPath(file, envView(env), cwd);
        const byPath =
          started !== null &&
          allow.some(entry => isAbsoluteEntry(entry) && samePath(entry, started)) &&
          ownFileProblem(started) === null;
        if (!byPath && !allowedBy(allow, command.name, command.direct ? file : command.name)) {
          return true;
        }
        const problem =
          command.name === 'git'
            ? (gitProblem(command.args) ?? gitEnvProblem(envView(env), command.env))
            : PYTHON.test(command.name) && !byPath
              ? pythonProblem(command.args)
              : null;
        if (problem) reasons.push(problem);
        return Boolean(problem);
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
        args,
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
  // neutral git configuration in a copy of its env (or of process.env).
  const prepared = (options, programs) => {
    const own = options?.env && typeof options.env === 'object' ? options.env : null;
    const git = programs.includes('git');
    if (!git && !(follow && own)) return null;
    const env = own ? (follow ? followEnv(own) : { ...own }) : { ...process.env };
    if (git) {
      const view = () => envView(env);
      for (const name of runnersIn(view().get)) {
        for (const key of Object.keys(env)) if (key.toUpperCase() === name) delete env[key];
      }
      Object.assign(env, neutralGit(view().get));
    }
    return { ...options, env };
  };
  const { spawnSync, execFileSync, execSync } = childProcess;
  childProcess.spawnSync = function spawnSyncAllowedOnly(file, args, options) {
    const call = syncArguments(args, options);
    const programs = check(
      'spawnSync',
      file,
      call.args,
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
      call.args,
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
