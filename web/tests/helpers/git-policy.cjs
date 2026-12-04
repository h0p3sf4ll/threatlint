'use strict';

/**
 * Everything the child-process guard knows about git: which calls of an allowed git it refuses,
 * and the environment such a git starts with. It decides nothing about other programs and does
 * not decide whether git is on the allow-list (no-child-process.cjs); requiring it installs
 * nothing, so test-git.cjs can share its tables.
 *
 * Deny by default. An allowed git may run only the subcommands the suite starts (GIT_SUBCOMMANDS,
 * taken from a per-file log of the whole suite); a test that needs another adds it there in the
 * same commit, with the rule for any option of it that starts a program. Of those, it is refused
 * when it could start another program or reach the network: a global -c (other than
 * core.fsmonitor=false, core.pager=cat and core.alternateRefsCommand= with an empty value, which
 * only turn programs off), --config-env, -p,
 * --exec-path or --help (a browser or man, also as the first word after the subcommand), fetch
 * unless it fetches from the absolute path of a local directory with only the flags and name=value
 * options the fetch rule lists, commit -S or --gpg-sign and log or show --show-signature (gpg),
 * grep -O (a pager program), and git config <key> <value> that names a program for git to run (an
 * alias, core.fsmonitor, core.pager, an editor, a filter or diff driver, a credential helper,
 * gpg.program, any *.command), unless the value turns it off (for the four signature programs,
 * the review tools' /dev/null/|, which names no program). A long option counts by any prefix,
 * which git accepts as the option, and a short one anywhere in a bundle such as -qS. Its
 * environment is judged too: one that sets GIT_CONFIG_PARAMETERS, GIT_EXEC_PATH, GIT_SSH,
 * GIT_SSH_COMMAND, GIT_EXTERNAL_DIFF or GIT_ASKPASS (not empty) is refused, unless the value is
 * inherited unchanged from the environment the run started in (an editor's GIT_ASKPASS in a
 * developer's terminal), which is removed from the git's env instead; so is a GIT_CONFIG_KEY_n
 * that names such a key, and a shell string that sets one of these or the guard's own variables in
 * front of git (GIT_PAGER=less git log).
 *
 * An allowed git always starts with GIT_CONFIG_NOSYSTEM=1, GIT_CONFIG_GLOBAL=/dev/null, the no-op
 * editor (GIT_EDITOR and GIT_SEQUENCE_EDITOR ':'), GIT_PAGER=cat, and, through GIT_CONFIG_COUNT after
 * the call's own entries, core.hooksPath=/dev/null, core.fsmonitor=false, commit.gpgSign=false,
 * tag.gpgSign=false and log.showSignature=false, all added to its env; git itself refuses an
 * abbreviated long option
 * (GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS=1), so a prefix the argument rule missed fails. So the
 * developer's hooks, signing, fsmonitor, editor and credential helpers never run in a test. It
 * also starts without GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, GIT_OBJECT_DIRECTORY,
 * GIT_ALTERNATE_OBJECT_DIRECTORIES, GIT_COMMON_DIR, GIT_NAMESPACE and GIT_PREFIX where the value
 * is inherited unchanged from the environment the run started in (a git hook that runs the
 * suite sets them to the developer's real repository); a value the call or the test set itself
 * stays, so these variables never point git at a repository the run did not choose. The
 * environment the run started in is the root's: a node child the guard follows judges by the
 * digests the root hands down (gitStartDigests: a SHA-256 of each value, never the value), not by
 * its own start environment, which holds what the test gave it.
 *
 * Where it writes. A subcommand or option that changes a repository (the working tree, the index,
 * refs, the configuration, the object store; GIT_SUBCOMMANDS says which) is allowed only when every
 * place it would act on, resolved to a real path from the call's cwd, -C, --git-dir, --work-tree
 * and a GIT_DIR or GIT_WORK_TREE the call sets in its env or in front of git in a shell string
 * (init's directory, config's --file, and the working folder, which git takes as the work tree
 * when only a git directory is named), lies inside the run's temporary folder and outside the
 * checkout that holds the guard (gitWriteProblem). So a test or an updater change that drops its
 * cwd cannot reset, commit or configure the developer's own checkout. In a shell string, a place
 * the shell would expand before git runs ($NAME, ${NAME}, a leading ~, a glob, %NAME% in cmd) or
 * a GIT_DIR or GIT_WORK_TREE set by a command of its own is refused for a write, whatever it
 * holds: the guard expands nothing, so it cannot tell where git would write. Reads stay allowed
 * anywhere. The guard does not read a repository's own configuration, so a core.worktree there is
 * not judged.
 *
 * This reaches the code under test's own git too, on purpose: what git starts (a hook, fsmonitor,
 * gpg, an editor, a credential helper) is invisible to the guard and the developer's
 * configuration decides it. So a guarded run differs from an unguarded one: the desktop updater's
 * git or render:proof --base reads no global setting (safe.directory among them). test-git.cjs
 * builds the tests' own git environment from the same table (neutralGit).
 *
 * Not covered: a program a repository's own configuration names when a test writes that
 * configuration as a file (a filter or diff driver in .git/config with a .gitattributes that uses
 * it), and a submodule fetch from a local repository that has submodules.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { isAbsoluteEntry } = require('./program-name.cjs');

// git: -c settings an allowed git may take, because they only turn a program off.
const GIT_SAFE_CONFIG = new Set([
  'core.fsmonitor=false',
  'core.pager=cat',
  'core.alternateRefsCommand=',
]);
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
// the repository's own: no hooks, no fsmonitor, no signing and no signature shown by log or show
// (each starts gpg).
const GIT_NEUTRAL_CONFIG = Object.freeze([
  ['core.hooksPath', '/dev/null'],
  ['core.fsmonitor', 'false'],
  ['commit.gpgSign', 'false'],
  ['tag.gpgSign', 'false'],
  ['log.showSignature', 'false'],
]);
// Variables that make git run a program. A git whose env sets one (not empty) is refused; the same
// value inherited unchanged from the environment the run started in (a developer's terminal, such
// as an editor's GIT_ASKPASS) is removed from the git's env instead.
const GIT_RUNNER_ENV = [
  'GIT_CONFIG_PARAMETERS',
  'GIT_EXEC_PATH',
  'GIT_SSH',
  'GIT_SSH_COMMAND',
  'GIT_EXTERNAL_DIFF',
  'GIT_ASKPASS',
];
// Variables that point git at a repository whatever its working folder. Inherited from a git hook
// (or any tool that runs the suite with them set) they name the developer's real repository, so
// each one whose value is inherited unchanged from the environment the run started in is
// removed from an allowed git's env; a value the call or the test set itself stays.
const GIT_LOCATION_ENV = [
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_INDEX_FILE',
  'GIT_OBJECT_DIRECTORY',
  'GIT_ALTERNATE_OBJECT_DIRECTORIES',
  'GIT_COMMON_DIR',
  'GIT_NAMESPACE',
  'GIT_PREFIX',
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
// The review tools' git table (tests/fixtures/git-env-table.json) gives each signature program
// /dev/null/|, which names no program on any system, because an empty name is not inert on Windows
// (git looks for a file named .exe on PATH). Exactly that value, and only for these four keys.
const NO_SIGNATURE_PROGRAM = ['/dev/null/|'];
const GIT_OFF_VALUES = {
  'core.fsmonitor': ['false'],
  'core.pager': ['cat'],
  'core.editor': [':'],
  'sequence.editor': [':'],
  'gpg.program': NO_SIGNATURE_PROGRAM,
  'gpg.openpgp.program': NO_SIGNATURE_PROGRAM,
  'gpg.x509.program': NO_SIGNATURE_PROGRAM,
  'gpg.ssh.program': NO_SIGNATURE_PROGRAM,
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

// git config: the options and the new-style subcommands that write or only read, and the options
// that take the next word as their value.
const CONFIG_WRITES =
  /^(--unset|--unset-all|--add|--replace-all|--rename-section|--remove-section|--edit|-e)$/;
const CONFIG_READS =
  /^(--get|--get-all|--get-regexp|--get-urlmatch|--get-color|--get-colorbool|--list|-l)$/;
const CONFIG_VALUE_OPTIONS = new Set([
  '-f',
  '--file',
  '--blob',
  '--type',
  '--default',
  '--comment',
  '--value',
]);

/** True when git config with these arguments writes a configuration, false when it only reads. */
function configWrites(rest) {
  const words = [];
  for (let index = 0; index < rest.length; index++) {
    const arg = rest[index];
    const name = arg.split('=')[0];
    if (CONFIG_VALUE_OPTIONS.has(arg)) index++;
    else if (CONFIG_WRITES.test(name)) return true;
    else if (CONFIG_READS.test(name)) return false;
    else if (!arg.startsWith('-')) words.push(arg);
  }
  if (['set', 'unset', 'rename-section', 'remove-section', 'edit'].includes(words[0])) return true;
  if (['get', 'list'].includes(words[0])) return false;
  // git config <key> reads it; git config <key> <value> writes it.
  return words.length >= 2;
}

// The git subcommands an allowed git may run, and what each does to a repository: 'reads', or
// 'writes' (the working tree, the index, refs, the configuration or the object store), or a
// function of its arguments for one that does either. They are those the suite starts, from a
// per-file log of the whole suite (THREATLINT_TEST_PROCESS_LOG) and the guard's own scenarios
// (var). Anything else (clone, push, an alias from the developer's configuration, help,
// verify-commit, rebase, tag...) is refused. A test that needs another subcommand adds it here in
// the same commit, with what it does and a rule in GIT_RISKY_OPTIONS for any option of it that
// starts a program. A git that writes may act only on a repository in the run's temporary folder
// (gitWriteProblem); one that reads may read any, so the rendering proof and the drift tests read
// the real repository.
// blame, ls-files and rev-list are three of the read-only subcommands the review tools' Bash
// validator allows; the tools' suite runs them with real git to show that the tools' git table
// changes no honest output. None has an option that starts a program the suite's configuration
// names (rev-list --format, like log --format, asks gpg only for a signed commit's %G).
// check-ignore (the Workbench validator allows it too) shows that the tools' own git directory
// names .git/info/exclude and reads no ignore file the repository's configuration names; it starts
// no program (its options: -q, -v, -n, -z, --stdin, --no-index, --verbose, --quiet).
const GIT_SUBCOMMANDS = new Map([
  ['add', 'writes'],
  ['blame', 'reads'],
  ['cat-file', 'reads'],
  ['check-ignore', 'reads'],
  ['commit', 'writes'],
  ['config', configWrites],
  ['diff', 'reads'],
  ['fetch', 'writes'],
  ['grep', 'reads'],
  ['init', 'writes'],
  ['log', 'reads'],
  ['ls-files', 'reads'],
  ['ls-tree', 'reads'],
  ['reset', 'writes'],
  ['rev-list', 'reads'],
  ['rev-parse', 'reads'],
  ['show', 'reads'],
  ['status', 'reads'],
  ['update-index', 'writes'],
  ['var', 'reads'],
  ['write-tree', 'writes'],
]);
// git --help and git <subcommand> --help run git help, which starts a browser or man.
const HELP = 'git --help, which starts a browser or man';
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

// The options of a listed subcommand that make git start a program: long ones (git accepts any
// unique prefix, so --gpg=KEY is --gpg-sign=KEY: an option is risky when its name, the text before
// '=', is the whole name or a prefix of it), and short letters found anywhere in a bundle (-qS),
// before any letter that takes the rest of the bundle as its value (-mS is the message 'S').
// commit -S and --gpg-sign, and --show-signature, start gpg; grep -O starts a pager program.
const GIT_RISKY_OPTIONS = {
  commit: { long: ['gpg-sign'], short: { risky: 'S', value: 'mFcCtu' } },
  grep: { long: ['open-files-in-pager'], short: { risky: 'O', value: 'efABCm' } },
  log: { long: ['show-signature'] },
  show: { long: ['show-signature'] },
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
    if (option === '--help') return HELP;
    if (GIT_VALUE_OPTIONS.has(option)) at++;
  }
  const subcommand = args[at];
  if (subcommand === undefined) return null;
  const rest = args.slice(at + 1);
  if (!GIT_SUBCOMMANDS.has(subcommand)) {
    return (
      `git ${subcommand}, which is not a git subcommand the suite uses: the list is ` +
      'GIT_SUBCOMMANDS in web/tests/helpers/git-policy.cjs, and a test that needs another ' +
      'subcommand adds it there in the same commit, with the rule for any option of it that ' +
      'starts a program'
    );
  }
  // git <subcommand> --help is git help <subcommand>.
  if (rest[0] === '--help') return HELP;
  if (subcommand === 'fetch') {
    // A fetch is allowed only from a repository in a local directory, named by absolute path.
    return fetchProblem(rest);
  }
  if (subcommand === 'config') {
    // git config <key> <value> (also set, --add) writes a key a later git would run.
    for (let index = 0; index < rest.length; index++) {
      if (rest[index].startsWith('-') || rest[index + 1] === undefined) continue;
      const problem = configProblem(rest[index], rest[index + 1]);
      if (problem) return problem;
    }
  }
  const { long = [], short } = GIT_RISKY_OPTIONS[subcommand] ?? {};
  const risky = rest.find(
    arg => riskyLong(arg, long) !== null || (short !== undefined && riskyShort(arg, short)),
  );
  return risky ? `git ${subcommand} ${risky}, which makes git start a program` : null;
}

// git init options that take the next word as their value (its directory is the first other word).
const INIT_VALUE_OPTIONS = new Set([
  '--template',
  '--separate-git-dir',
  '-b',
  '--initial-branch',
  '--object-format',
  '--ref-format',
]);

/** The value of option name in args (name value or name=value), or undefined. */
function optionValue(args, names) {
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    for (const name of names) {
      if (arg === name) return args[index + 1];
      if (name.startsWith('--') && arg.startsWith(`${name}=`)) return arg.slice(name.length + 1);
    }
  }
  return undefined;
}

/** git init's directory argument, or undefined. */
function initDirectory(rest) {
  for (let index = 0; index < rest.length; index++) {
    const arg = rest[index];
    if (arg === '--') return rest[index + 1];
    if (INIT_VALUE_OPTIONS.has(arg)) index++;
    else if (!arg.startsWith('-')) return arg;
  }
  return undefined;
}

/**
 * The repository git finds from folder, as it does: the nearest folder holding .git (a folder, or
 * the file of a worktree or submodule), or a bare repository (HEAD, objects and refs), going up;
 * folder itself when there is none (git would then refuse to run).
 */
function repositoryOf(folder) {
  for (let current = folder; ; current = path.dirname(current)) {
    if (fs.existsSync(path.join(current, '.git'))) return current;
    const bare = ['HEAD', 'objects', 'refs'].every(name => fs.existsSync(path.join(current, name)));
    if (bare) return current;
    if (path.dirname(current) === current) return folder;
  }
}

/** The real path of a file or folder that may not exist yet: its nearest existing ancestor's, joined. */
function realTarget(target) {
  const rest = [];
  for (let current = target; ; current = path.dirname(current)) {
    try {
      return path.join(fs.realpathSync.native(current), ...rest);
    } catch {
      if (path.dirname(current) === current) return target;
      rest.unshift(path.basename(current));
    }
  }
}

/** True when target is folder or inside it (both real paths). */
function inside(folder, target) {
  const relative = path.relative(folder, target);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

/**
 * Why an allowed git call that changes a repository (GIT_SUBCOMMANDS: the working tree, the
 * index, refs, the configuration or the object store) may not run, or null: every place it would
 * write, resolved to a real path, must lie inside the run's temporary folder and outside the
 * checkout that holds the guard (which may itself sit in the temporary folder, as a worktree
 * there does). The places: the repository git finds from its working folder (cwd, then each -C in
 * turn) unless --git-dir or a GIT_DIR the call sets itself names one; a --work-tree or
 * GIT_WORK_TREE, or else, when a git directory is named, the working folder, which git then takes
 * as the work tree; init's directory and --separate-git-dir; config's --file, and never the global
 * or system configuration. A relative --git-dir, --work-tree, GIT_DIR or GIT_WORK_TREE is resolved
 * against the working folder after every -C, as git resolves it. callValue(name) is a variable the
 * call's env sets itself (one inherited unchanged from the run's start is removed before git
 * starts, so it is not one); temporary and checkout are real paths (temporary null: nothing is
 * inside it). A read is never refused here. Not seen: a core.worktree in the named repository's
 * own configuration.
 *
 * shell is set for a git named in a shell string: prefix(name) reads the NAME=value words in front
 * of git (always set by the call, they win over its env), assigned(name) is true when a command of
 * its own in the string sets that variable (the shell hands it to git when the env exports it),
 * and expands(word) is true when that shell would replace part of the word before git runs ($NAME,
 * a leading ~, a glob, %NAME% in cmd). The guard expands nothing, so a write whose place is such a
 * word, or GIT_DIR or GIT_WORK_TREE set apart from git, is refused whatever the value holds.
 */
function gitWriteProblem(args, { cwd, callValue, temporary, checkout, shell }) {
  // The places a shell sets or expands before git runs, which the guard cannot resolve.
  const unresolved = [];
  const word = (value, what) => {
    if (shell && typeof value === 'string' && shell.expands(value)) {
      unresolved.push(`${JSON.stringify(value)} for ${what}`);
    }
    return value;
  };
  // GIT_DIR or GIT_WORK_TREE as git sees it, when no option names that place.
  const location = name => {
    const value = shell?.prefix(name);
    if (value !== undefined) return word(value, `${name} in front of git`);
    if (shell?.assigned(name)) unresolved.push(`${name} set by a command of its own`);
    return callValue(name);
  };
  let folder = path.resolve(cwd);
  // git keeps --git-dir and --work-tree as given (it sets GIT_DIR and GIT_WORK_TREE) and resolves
  // a relative one only after every -C has changed its folder, so they are resolved below.
  let gitDirOption;
  let workTreeOption;
  let at = 0;
  for (; at < args.length && args[at].startsWith('-'); at++) {
    const equals = args[at].indexOf('=');
    const name = equals === -1 ? args[at] : args[at].slice(0, equals);
    if (name === '-c') {
      at++;
      continue;
    }
    if (!GIT_VALUE_OPTIONS.has(name)) continue;
    const value = equals === -1 ? args[++at] : args[at].slice(equals + 1);
    if (value === undefined) break;
    if (name === '-C' && value !== '') folder = path.resolve(folder, word(value, '-C'));
    if (name === '--git-dir') gitDirOption = value;
    if (name === '--work-tree') workTreeOption = value;
  }
  const subcommand = args[at];
  const rest = args.slice(at + 1);
  const effect = GIT_SUBCOMMANDS.get(subcommand);
  if (!(typeof effect === 'function' ? effect(rest) : effect === 'writes')) return null;
  const resolved = value => (value ? path.resolve(folder, value) : undefined);
  const gitDir = resolved(word(gitDirOption, '--git-dir') ?? location('GIT_DIR'));
  const workTree = resolved(word(workTreeOption, '--work-tree') ?? location('GIT_WORK_TREE'));
  const targets = [];
  if (subcommand === 'init') {
    const directory = word(initDirectory(rest), "init's directory");
    targets.push(directory === undefined ? folder : path.resolve(folder, directory));
    const separate = word(optionValue(rest, ['--separate-git-dir']), '--separate-git-dir');
    if (separate !== undefined) targets.push(path.resolve(folder, separate));
    if (gitDir) targets.push(gitDir);
  } else if (subcommand === 'config' && optionValue(rest, ['-f', '--file']) !== undefined) {
    targets.push(path.resolve(folder, word(optionValue(rest, ['-f', '--file']), 'config --file')));
  } else if (subcommand === 'config' && rest.some(arg => /^--(global|system)$/.test(arg))) {
    targets.push(null);
  } else {
    targets.push(gitDir ?? repositoryOf(folder));
  }
  if (workTree) targets.push(workTree);
  // A git directory named with no work tree: git takes its working folder as the top of the work
  // tree (a reset --hard writes the repository's files there). core.worktree in that repository's
  // configuration could name another, which the guard does not read.
  else if (gitDir && subcommand !== 'init') targets.push(folder);
  const advice =
    'a git that writes may run only on a repository the test made in the temporary folder';
  if (unresolved.length) {
    return (
      `git ${subcommand} writes to a place the shell sets or expands before git runs ` +
      `(${unresolved.join('; ')}), which the guard cannot resolve; ${advice}, named by a literal path`
    );
  }
  for (const target of targets) {
    const real = target === null ? null : realTarget(target);
    const where = real ?? 'the global or system git configuration';
    if (real !== null && checkout && inside(checkout, real)) {
      return `git ${subcommand} changes this checkout (${checkout}): it would act on ${where}; ${advice}`;
    }
    if (real === null || !temporary || !inside(temporary, real)) {
      return (
        `git ${subcommand} changes a repository outside the run's temporary folder ` +
        `(${temporary}): it would act on ${where}; ${advice}`
      );
    }
  }
  return null;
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
/** What the start environment keeps of a value: its SHA-256, never the value itself. */
function startDigest(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

/**
 * The runner and repository-location variables an environment sets, read through get, as a plain
 * object of name and digest (startDigest): what the run started with, which the root hands down
 * to the node processes it follows. Only digests, because a value can hold a credential
 * (GIT_CONFIG_PARAMETERS with an http.extraHeader, a GIT_ASKPASS script path with a token).
 */
function gitStartDigests(get) {
  return Object.fromEntries(
    [...GIT_RUNNER_ENV, ...GIT_LOCATION_ENV]
      .map(name => [name, get(name)])
      .filter(([, value]) => typeof value === 'string')
      .map(([name, value]) => [name, startDigest(value)]),
  );
}

/**
 * The environment the run started in, from gitStartDigests' object: inherited(name, value) is
 * true when value is the very value the run started with under that name (a runner variable then
 * comes from the developer's terminal or a hook, not from the test). gitEnvProblem and
 * gitEnvChanges judge a call's env against it.
 */
function startEnvironment(digests) {
  const known = digests && typeof digests === 'object' && !Array.isArray(digests) ? digests : {};
  return {
    inherited: (name, value) =>
      typeof value === 'string' && Object.hasOwn(known, name) && known[name] === startDigest(value),
  };
}
/** The GIT_RUNNER_ENV variables to take out of an allowed git's env: those set and not empty. */
const runnersIn = get => GIT_RUNNER_ENV.filter(name => get(name) !== undefined && get(name) !== '');

/**
 * Why an allowed git's env, or the NAME=value words a shell puts before it, could make it run a
 * program. view reads the call's env and start is the environment the run started in
 * (startEnvironment: a runner variable inherited unchanged from it is removed from git's env
 * instead of refused).
 */
function gitEnvProblem(view, start, prefix = {}) {
  for (const [name, value] of Object.entries(prefix)) {
    if (GIT_NEUTRAL_NAMES.test(name)) {
      return `${name}=${value} in front of git, which replaces the configuration the guard gives git`;
    }
    if (value !== '' && GIT_RUNNER_ENV.includes(name.toUpperCase())) {
      return `${name}=${value} in front of git, which makes git run a program`;
    }
  }
  for (const name of runnersIn(view.get)) {
    if (!start.inherited(name, view.get(name))) {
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
 * How an allowed git's env changes before it starts, read through get (the call's env) and start
 * (startEnvironment, the environment the run started in): remove names the runner variables,
 * which gitEnvProblem has already found inherited, and the repository-location variables
 * inherited unchanged; set is the neutral configuration (neutralGit).
 */
function gitEnvChanges(get, start) {
  const inherited = GIT_LOCATION_ENV.filter(name => start.inherited(name, get(name)));
  return { remove: [...runnersIn(get), ...inherited], set: neutralGit(get) };
}

module.exports = {
  gitProblem,
  gitWriteProblem,
  gitEnvProblem,
  gitEnvChanges,
  gitStartDigests,
  startEnvironment,
  neutralGit,
};
