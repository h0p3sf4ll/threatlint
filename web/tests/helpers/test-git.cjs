'use strict';

/**
 * git for tests: local subcommands in a throwaway repository, with the developer's own git
 * configuration out of reach, so a global hook, commit signing, core.fsmonitor, a pager or a
 * credential helper never starts a program the child-process guard cannot see (it does not follow
 * what git starts). Everything goes through the environment, never git -c, which the guard refuses.
 *
 * The neutral environment is the one the guard gives every allowed git, taken from
 * git-policy.cjs (requiring it installs no guard): no system or global configuration, the no-op
 * editor, cat as the pager, abbreviated long options refused, and core.hooksPath=/dev/null,
 * core.fsmonitor=false, commit.gpgSign=false, tag.gpgSign=false and log.showSignature=false through
 * GIT_CONFIG_COUNT. So a
 * test file run on its own, without the preload, gets the same git. What this helper adds is its
 * own:
 *
 * - every inherited GIT_* variable is dropped (GIT_DIR or GIT_INDEX_FILE from a hook that runs the
 *   tests would otherwise point git at the real repository; GIT_SSH_COMMAND, GIT_EXTERNAL_DIFF and
 *   the like would start programs);
 * - GIT_AUTHOR_* and GIT_COMMITTER_*: a fixed identity, so a commit needs no configuration;
 * - GIT_TERMINAL_PROMPT=0: git never waits for a password;
 * - git(cwd, args) passes --no-verify to commit, which skips the pre-commit and commit-msg hooks
 *   even where core.hooksPath were not honoured.
 */

const { execFileSync } = require('node:child_process');
const { neutralGit } = require('./git-policy.cjs');

// The neutral variables for an env with no GIT_CONFIG_COUNT of its own.
const NEUTRAL = Object.freeze(neutralGit(() => undefined));
// Git for Windows reads /dev/null as the null device and refuses os.devNull (\\.\nul).
const NULL_CONFIG = NEUTRAL.GIT_CONFIG_GLOBAL;
const IDENTITY = { name: 'threatlint-test', email: 'threatlint-test@example.invalid' };

/** base (default process.env) without its GIT_* variables, plus the neutral ones above. */
function gitEnvironment(base = process.env) {
  const env = {};
  for (const [name, value] of Object.entries(base)) {
    if (!/^GIT_/i.test(name)) env[name] = value;
  }
  return Object.assign(env, NEUTRAL, {
    GIT_AUTHOR_NAME: IDENTITY.name,
    GIT_AUTHOR_EMAIL: IDENTITY.email,
    GIT_COMMITTER_NAME: IDENTITY.name,
    GIT_COMMITTER_EMAIL: IDENTITY.email,
    GIT_TERMINAL_PROMPT: '0',
  });
}

/** args with --no-verify added to a commit that does not already have it. */
function withNoVerify(args) {
  return args[0] === 'commit' && !args.includes('--no-verify')
    ? ['commit', '--no-verify', ...args.slice(1)]
    : args;
}

/**
 * Runs git synchronously in cwd and returns its stdout as text. options are execFileSync's; an
 * env given there is neutralised the same way as process.env. cwd is required: a git without one
 * would run in the test process's own folder, the developer's checkout.
 */
function git(cwd, args, options = {}) {
  if (typeof cwd !== 'string' || !cwd) {
    throw new TypeError(
      `test-git git(cwd, args) needs the folder of the test's own repository, not ${String(cwd)}`,
    );
  }
  return execFileSync('git', withNoVerify(args), {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    ...options,
    env: gitEnvironment(options.env),
  });
}

module.exports = { git, gitEnvironment, withNoVerify, NULL_CONFIG, IDENTITY };
