'use strict';

// The shared git helper for tests keeps the developer's git configuration out of reach.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { git, gitEnvironment, withNoVerify, IDENTITY } = require('./helpers/test-git.cjs');

function temporary(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-test-git-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

describe('Feature: tests run git with the developer configuration out of reach', () => {
  it("Scenario: Given inherited GIT_* variables when the git environment is built then every one is dropped and the guard's neutral values are set with the helper's identity and prompt", () => {
    const env = gitEnvironment({
      PATH: '/usr/bin',
      GIT_DIR: '/real/repository/.git',
      git_index_file: '/real/repository/.git/index',
      GIT_SSH_COMMAND: 'semgrep',
      GIT_CONFIG_GLOBAL: '/home/someone/.gitconfig',
      GIT_CONFIG_COUNT: '3',
    });
    assert.deepEqual(env, {
      PATH: '/usr/bin',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS: '1',
      GIT_EDITOR: ':',
      GIT_SEQUENCE_EDITOR: ':',
      GIT_PAGER: 'cat',
      GIT_CONFIG_COUNT: '5',
      GIT_CONFIG_KEY_0: 'core.hooksPath',
      GIT_CONFIG_VALUE_0: '/dev/null',
      GIT_CONFIG_KEY_1: 'core.fsmonitor',
      GIT_CONFIG_VALUE_1: 'false',
      GIT_CONFIG_KEY_2: 'commit.gpgSign',
      GIT_CONFIG_VALUE_2: 'false',
      GIT_CONFIG_KEY_3: 'tag.gpgSign',
      GIT_CONFIG_VALUE_3: 'false',
      GIT_CONFIG_KEY_4: 'log.showSignature',
      GIT_CONFIG_VALUE_4: 'false',
      GIT_AUTHOR_NAME: IDENTITY.name,
      GIT_AUTHOR_EMAIL: IDENTITY.email,
      GIT_COMMITTER_NAME: IDENTITY.name,
      GIT_COMMITTER_EMAIL: IDENTITY.email,
      GIT_TERMINAL_PROMPT: '0',
    });
  });

  it('Scenario: Given a commit with or without --no-verify when its arguments are prepared then --no-verify is there once, and other subcommands are unchanged', () => {
    assert.deepEqual(withNoVerify(['commit', '-q', '-m', 'x']), [
      'commit',
      '--no-verify',
      '-q',
      '-m',
      'x',
    ]);
    assert.deepEqual(withNoVerify(['commit', '--no-verify', '-m', 'x']), [
      'commit',
      '--no-verify',
      '-m',
      'x',
    ]);
    assert.deepEqual(withNoVerify(['log', '--oneline']), ['log', '--oneline']);
  });

  it('Scenario: Given a throwaway repository when git reads its configuration and commits then no global configuration is read, hooks point nowhere and the commit has the fixed identity', t => {
    const repo = temporary(t);
    git(repo, ['init', '-q']);
    assert.equal(git(repo, ['config', '--global', '--list']), '');
    assert.equal(git(repo, ['config', '--get', 'core.hooksPath']).trim(), '/dev/null');
    fs.writeFileSync(path.join(repo, 'a.txt'), 'a');
    git(repo, ['add', '--all']);
    git(repo, ['commit', '-q', '-m', 'first']);
    assert.equal(
      git(repo, ['log', '-1', '--format=%an <%ae> %cn <%ce>']).trim(),
      `${IDENTITY.name} <${IDENTITY.email}> ${IDENTITY.name} <${IDENTITY.email}>`,
    );
  });

  it("Scenario: Given no working folder, an empty one or a URL when git runs then it throws before any git starts, because git would run in the developer's checkout", () => {
    for (const cwd of [undefined, null, '', new URL('file:///tmp/')]) {
      assert.throws(() => git(cwd, ['reset', '--hard']), {
        name: 'TypeError',
        message: /test-git git\(cwd, args\) needs the folder of the test's own repository/,
      });
    }
  });

  it('Scenario: Given the helper when a caller requires it then it exports exactly these names', () => {
    assert.deepEqual(Object.keys(require('./helpers/test-git.cjs')), [
      'git',
      'gitEnvironment',
      'withNoVerify',
      'NULL_CONFIG',
      'IDENTITY',
    ]);
  });

  it('Scenario: Given a test file run on its own without the preload when it requires the helper then the child-process guard is not installed', () => {
    const env = { ...process.env };
    for (const name of ['NODE_OPTIONS', 'NODE_TEST_CONTEXT', 'THREATLINT_TEST_PROCESS_ALLOW']) {
      delete env[name];
    }
    // A run of its own: a guard preloaded around this test does not follow this child.
    env.THREATLINT_TEST_PROCESS_REFUSALS = 'own-run';
    const helper = path.join(__dirname, 'helpers', 'test-git.cjs');
    const out = execFileSync(
      process.execPath,
      [
        '-e',
        "require(process.argv[1]); process.stdout.write(String(Boolean(globalThis[Symbol.for('threatlint.tests.no-child-process')])))",
        helper,
      ],
      { env, encoding: 'utf8', windowsHide: true },
    );
    assert.equal(out, 'false');
  });
});
