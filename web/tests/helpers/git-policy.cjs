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
 * core.fsmonitor=false and core.pager=cat, which only turn programs off), --config-env, -p,
 * --exec-path or --help (a browser or man, also as the first word after the subcommand), fetch
 * unless it fetches from the absolute path of a local directory with only the flags and name=value
 * options the fetch rule lists, commit -S or --gpg-sign and log or show --show-signature (gpg),
 * grep -O (a pager program), and git config <key> <value> that names a program for git to run (an
 * alias, core.fsmonitor, core.pager, an editor, a filter or diff driver, a credential helper,
 * gpg.program, any *.command), unless the value turns it off. A long option counts by any prefix,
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
 * the call's own entries, core.hooksPath=/dev/null, core.fsmonitor=false, commit.gpgSign=false and
 * tag.gpgSign=false, all added to its env; git itself refuses an abbreviated long option
 * (GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS=1), so a prefix the argument rule missed fails. So the
 * developer's hooks, signing, fsmonitor, editor and credential helpers never run in a test. It
 * also starts without GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, GIT_OBJECT_DIRECTORY,
 * GIT_ALTERNATE_OBJECT_DIRECTORIES, GIT_COMMON_DIR, GIT_NAMESPACE and GIT_PREFIX where the value
 * is inherited unchanged from the environment the run started in (a git hook that runs the
 * suite sets them to the developer's real repository); a value the call or the test set itself
 * stays, so a git never works on a repository the run did not choose. The environment the run
 * started in is the root's: a node child the guard follows judges by the values the root hands
 * down (gitStartValues), not by its own start environment, which holds what the test gave it.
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

const fs = require('node:fs');
const { isAbsoluteEntry } = require('./program-name.cjs');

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

// The git subcommands an allowed git may run: those the suite starts, from a per-file log of the
// whole suite (THREATLINT_TEST_PROCESS_LOG) and the guard's own scenarios (var). Anything else
// (clone, push, an alias from the developer's configuration, help, verify-commit, rebase, tag...)
// is refused. A test that needs another subcommand adds it here in the same commit, with a rule in
// GIT_RISKY_OPTIONS for any option of it that starts a program.
const GIT_SUBCOMMANDS = new Set(
  (
    'add cat-file commit config diff fetch grep init log ls-tree reset rev-parse show status ' +
    'update-index var write-tree'
  ).split(' '),
);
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
/**
 * The runner and repository-location variables an environment sets, read through get, as a plain
 * object of name and value: what the run started with, against which gitEnvProblem and
 * gitEnvChanges judge a call's env.
 */
function gitStartValues(get) {
  return Object.fromEntries(
    [...GIT_RUNNER_ENV, ...GIT_LOCATION_ENV]
      .map(name => [name, get(name)])
      .filter(([, value]) => typeof value === 'string'),
  );
}
/** The GIT_RUNNER_ENV variables to take out of an allowed git's env: those set and not empty. */
const runnersIn = get => GIT_RUNNER_ENV.filter(name => get(name) !== undefined && get(name) !== '');

/**
 * Why an allowed git's env, or the NAME=value words a shell puts before it, could make it run a
 * program. view and startEnv read the call's env and the environment the run started in (a
 * runner variable inherited unchanged from it is removed from git's env instead of refused).
 */
function gitEnvProblem(view, startEnv, prefix = {}) {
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
 * How an allowed git's env changes before it starts, read through get (the call's env) and
 * startEnv (the environment the run started in): remove names the runner variables, which
 * gitEnvProblem has already found inherited, and the repository-location variables inherited
 * unchanged; set is the neutral configuration (neutralGit).
 */
function gitEnvChanges(get, startEnv) {
  const inherited = GIT_LOCATION_ENV.filter(
    name => get(name) !== undefined && get(name) === startEnv.get(name),
  );
  return { remove: [...runnersIn(get), ...inherited], set: neutralGit(get) };
}

module.exports = { gitProblem, gitEnvProblem, gitEnvChanges, gitStartValues, neutralGit };
