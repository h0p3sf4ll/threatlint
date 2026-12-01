'use strict';

/**
 * git for tests: local subcommands in a throwaway repository, with the developer's own git
 * configuration out of reach, so a global hook, commit signing, core.fsmonitor, a pager or a
 * credential helper never starts a program the child-process guard cannot see (it does not follow
 * what git starts). Everything goes through the environment, never git -c, which the guard refuses:
 *
 * - every inherited GIT_* variable is dropped (GIT_DIR or GIT_INDEX_FILE from a hook that runs the
 *   tests would otherwise point git at the real repository; GIT_SSH_COMMAND, GIT_EXTERNAL_DIFF and
 *   the like would start programs);
 * - GIT_CONFIG_NOSYSTEM=1 and GIT_CONFIG_GLOBAL=/dev/null: no system or global configuration (Git
 *   for Windows reads /dev/null as the null device and refuses os.devNull, \\.\nul);
 * - core.hooksPath=/dev/null, set through GIT_CONFIG_COUNT, GIT_CONFIG_KEY_0 and
 *   GIT_CONFIG_VALUE_0: git looks for hooks where there are none, so no hook runs, the repository's
 *   own included;
 * - GIT_AUTHOR_* and GIT_COMMITTER_*: a fixed identity, so a commit needs no configuration;
 * - GIT_TERMINAL_PROMPT=0: git never waits for a password.
 *
 * git(cwd, args) also passes --no-verify to commit, which skips the pre-commit and commit-msg hooks
 * even where core.hooksPath were not honoured.
 */

const { execFileSync } = require('node:child_process');

const NULL_CONFIG = '/dev/null';
const IDENTITY = { name: 'threatlint-test', email: 'threatlint-test@example.invalid' };

/** base (default process.env) without its GIT_* variables, plus the neutral ones above. */
function gitEnvironment(base = process.env) {
  const env = {};
  for (const [name, value] of Object.entries(base)) {
    if (!/^GIT_/i.test(name)) env[name] = value;
  }
  return Object.assign(env, {
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: NULL_CONFIG,
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'core.hooksPath',
    GIT_CONFIG_VALUE_0: NULL_CONFIG,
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
 * env given there is neutralised the same way as process.env.
 */
function git(cwd, args, options = {}) {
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
