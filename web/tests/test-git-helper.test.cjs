'use strict';

// The shared git helper for tests keeps the developer's git configuration out of reach.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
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
  it('Scenario: Given inherited GIT_* variables when the git environment is built then every one is dropped and the neutral values are set', () => {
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
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'core.hooksPath',
      GIT_CONFIG_VALUE_0: '/dev/null',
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
});
