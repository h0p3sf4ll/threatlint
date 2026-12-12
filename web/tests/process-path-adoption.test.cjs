'use strict';

/**
 * Feature: the PATH this process takes after load, and the PATH the model adapters give the CLIs
 * they start, and relative entries.
 *
 * Loading web/lib/program-search.cjs keeps only the absolute entries of PATH
 * (web/tests/program-search.test.cjs). Later code sets PATH again: web/lib/system-env.cjs
 * extendPath (prepareProcess, the desktop and the profile worker call it) puts the login shell's
 * PATH first on macOS and Linux and adds the inherited one, and web/desktop/user-path.cjs
 * adoptUserPath sets the user's PATH (on Windows the registry's user Path, where an unknown
 * %VARIABLE% stays as written; elsewhere the login shell's). The Claude Code and Codex adapters
 * (web/lib/claude-code.cjs, web/lib/codex.cjs) start their CLIs in the reviewed repository with an
 * environment built from this process's, and those CLIs start programs there by their bare names,
 * so a relative entry such as node_modules/.bin names a folder of the repository. Nothing starts
 * here: the registry and login-shell probes are stand-ins, and each adapter's start is a recorder.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { userPath, adoptUserPath } = require('../desktop/user-path.cjs');
const claudeCode = require('../lib/claude-code.cjs');
const codex = require('../lib/codex.cjs');

const VARIABLE = 'NoDefaultCurrentDirectoryInExePath';
const SYSTEM_ENV = require.resolve('../lib/system-env.cjs');
// An absolute folder of this system; no row needs it to exist.
const ABSOLUTE = path.join(os.tmpdir(), 'made-up-threatlint-program-folder');
// What the variable is in an environment an adapter builds on this system.
const EXPECTED_VARIABLE = process.platform === 'win32' ? '1' : undefined;

const shellSays = stdout => () => ({ stdout });
const registrySays = stdout => () => ({ status: 0, stdout });

describe('Feature: the user PATH the desktop adopts', () => {
  it('Scenario: Given Windows and a registry user Path with an unknown %VARIABLE% folder and a relative one when the user PATH is read and adopted then neither is kept', () => {
    const env = { Path: 'C:\\Windows\\System32' };
    const options = {
      env,
      platform: 'win32',
      spawnSyncImpl: registrySays('%UNDEFINED%\\x;rel;C:\\a'),
    };
    const expected = 'C:\\Windows\\System32;C:\\a';
    assert.equal(userPath(options), expected);
    assert.equal(adoptUserPath(options), expected);
    assert.deepEqual(env, { Path: expected });
  });

  it('Scenario: Given macOS or Linux and a login shell PATH that starts with node_modules/.bin when the user PATH is read and adopted then that entry is dropped', () => {
    for (const platform of ['darwin', 'linux']) {
      const env = { PATH: '/usr/bin' };
      const options = {
        env,
        platform,
        spawnSyncImpl: shellSays('__PATH__node_modules/.bin:/usr/bin__END__'),
      };
      const expected = '/usr/bin:/opt/homebrew/bin:/usr/local/bin';
      assert.equal(userPath(options), expected, platform);
      assert.equal(adoptUserPath(options), expected, platform);
      assert.deepEqual(env, { PATH: expected }, platform);
    }
  });
});

describe('Feature: the PATH the Workbench extends', () => {
  /**
   * A fresh copy of system-env.cjs, whose extendPath has not run yet (it runs once per copy), with
   * a spawnSync that fails the row instead of starting a login shell.
   */
  function freshSystemEnv() {
    const cached = require.cache[SYSTEM_ENV];
    const original = childProcess.spawnSync;
    delete require.cache[SYSTEM_ENV];
    childProcess.spawnSync = () => assert.fail('extendPath started a login shell');
    try {
      return require(SYSTEM_ENV);
    } finally {
      childProcess.spawnSync = original;
      if (cached) require.cache[SYSTEM_ENV] = cached;
      else delete require.cache[SYSTEM_ENV];
    }
  }

  it('Scenario: Given a PATH whose first entry is relative when extendPath runs on this system without the login shell then only the absolute entries are left', () => {
    const systemEnv = freshSystemEnv();
    // extendPath splits and joins PATH with this system's delimiter.
    const env = { PATH: ['rel', ABSOLUTE].join(path.delimiter) };
    const returned = systemEnv.extendPath(env, process.platform, { loginShell: false });
    const extras = systemEnv
      .extraDirectories(env, process.platform)
      .filter(dir => fs.existsSync(dir));
    const expected = [...new Set([ABSOLUTE, ...extras])].join(path.delimiter);
    assert.equal(env.PATH, expected);
    assert.equal(returned, expected);
  });
});

describe('Feature: the environment each model adapter gives the CLI it starts in the reviewed repository', () => {
  it('Scenario: Given Windows and a parent Path whose first entry is relative when Claude Code builds its env then only the absolute entry is left, beside the program-search variable', () => {
    assert.deepEqual(claudeCode.childEnv({ Path: 'rel;C:\\a' }, 'win32'), {
      Path: 'C:\\a',
      [VARIABLE]: '1',
    });
  });

  it('Scenario: Given macOS or Linux and a parent PATH whose first entry is relative when Claude Code builds its env then only the absolute entry is left', () => {
    for (const platform of ['darwin', 'linux'])
      assert.deepEqual(
        claudeCode.childEnv({ PATH: 'rel:/usr/bin' }, platform),
        { PATH: '/usr/bin' },
        platform,
      );
  });

  it('Scenario: Given Windows and a parent Path whose first entry is relative when Codex builds its env then only the absolute entry is left, beside the program-search variable', () => {
    assert.deepEqual(codex.childEnv({ Path: 'rel;C:\\a' }, 'win32'), {
      Path: 'C:\\a',
      [VARIABLE]: '1',
    });
  });

  it('Scenario: Given macOS or Linux and a parent PATH whose first entry is relative when Codex builds its env then only the absolute entry is left', () => {
    for (const platform of ['darwin', 'linux'])
      assert.deepEqual(
        codex.childEnv({ PATH: 'rel:/usr/bin' }, platform),
        { PATH: '/usr/bin' },
        platform,
      );
  });

  it('Scenario: Given this system and a parent PATH whose first entry is relative when each adapter asks its CLI for the login status then the env each CLI starts with holds only the absolute entry, and on Windows the variable', async t => {
    // claude-code.cjs looks its CLI up on the env's PATH: a made-up file in an absolute folder.
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-adapter-path-'));
    t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
    const cli = path.join(folder, process.platform === 'win32' ? 'claude.exe' : 'claude');
    fs.writeFileSync(cli, '', { mode: 0o755 });
    const env = { PATH: ['rel', folder].join(path.delimiter), HOME: folder };
    const started = [];
    const execFileImpl = (file, args, options, callback) => {
      started.push(options.env);
      callback(null, '', '');
    };
    await claudeCode.status({ env, execFileImpl });
    await codex.status({ env, execFileImpl, codexPath: path.join(folder, 'codex') });
    assert.deepEqual(
      started.map(child => child.PATH),
      [folder, folder],
    );
    assert.deepEqual(
      started.map(child => child[VARIABLE]),
      [EXPECTED_VARIABLE, EXPECTED_VARIABLE],
    );
  });
});
