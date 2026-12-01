'use strict';

/**
 * Everything the child-process guard knows about git: which calls of an allowed git it refuses,
 * and the environment such a git starts with. It decides nothing about other programs and does
 * not decide whether git is on the allow-list (no-child-process.cjs); requiring it installs
 * nothing, so test-git.cjs can share its tables.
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
 * them).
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
const runnersIn = get => GIT_RUNNER_ENV.filter(name => get(name) !== undefined && get(name) !== '');

/**
 * Why an allowed git's env, or the NAME=value words a shell puts before it, could make it run a
 * program. view and startEnv read the call's env and the environment the guard started in (a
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

module.exports = { gitProblem, gitEnvProblem, neutralGit, runnersIn };
