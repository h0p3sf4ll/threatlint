'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { childEnv, childOptions, resolveProgram } = require('../program.js');

const WINDOWS_ONLY =
  process.platform !== 'win32' &&
  'Windows only: macOS and Linux never search the working folder for a bare program name';

/**
 * Two temporary folders, each holding an empty made-up tl-probe-<random>.exe; this process works
 * inside the first (the workspace) until the test ends.
 */
function folders(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-vscode-program-'));
  const start = process.cwd();
  t.after(() => {
    process.chdir(start);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const name = `tl-probe-${crypto.randomBytes(4).toString('hex')}`;
  const workspace = path.join(root, 'workspace');
  const onPath = path.join(root, 'on-path');
  for (const folder of [workspace, onPath]) {
    fs.mkdirSync(folder);
    fs.writeFileSync(path.join(folder, `${name}.exe`), '');
  }
  process.chdir(workspace);
  return { name, workspace, onPath };
}

describe('Feature: the VS Code extension starts its programs from PATH only', () => {
  it(
    'Scenario: Given a bare name in the working folder and on PATH when resolved on Windows ' +
      'then the PATH copy is chosen, whatever the working folder',
    { skip: WINDOWS_ONLY },
    t => {
      const { name, onPath } = folders(t);
      const env = { Path: `;${onPath};C:\\Windows\\System32` };
      assert.equal(resolveProgram(name, { env }), path.join(onPath, `${name}.exe`));
    },
  );

  it(
    'Scenario: Given a bare name only in the working folder when resolved on Windows then it is ' +
      'not found',
    { skip: WINDOWS_ONLY },
    t => {
      const { name } = folders(t);
      assert.equal(resolveProgram(name, { env: { PATH: ';.;relative\\bin' } }), null);
    },
  );

  it('Scenario: Given name.com and name.exe on one PATH entry when resolved then .com wins, as Node picks', () => {
    const seen = new Set(['C:\\tools\\tl.com', 'C:\\tools\\tl.exe']);
    const found = resolveProgram('tl', {
      env: { PATH: 'C:\\tools' },
      platform: 'win32',
      exists: file => seen.has(file),
    });
    assert.equal(found, 'C:\\tools\\tl.com');
  });

  it('Scenario: Given PATH with a drive-absolute folder in either separator style, a quoted one or a share when a bare name is resolved on Windows then the program there is found', () => {
    for (const folder of ['C:\\tools', 'C:/tools', '"C:\\tools"', '\\\\srv\\tools']) {
      const file = path.win32.join(folder.replace(/^"(.*)"$/, '$1'), 'tl.exe');
      const found = resolveProgram('tl', {
        env: { PATH: folder },
        platform: 'win32',
        exists: candidate => candidate === file,
      });
      assert.equal(found, file, folder);
    }
  });

  it('Scenario: Given PATH with a drive-relative, a relative or a "." folder when a bare name is resolved on Windows then nothing is looked up there and nothing is found', () => {
    for (const folder of ['C:tools', 'tools', '.']) {
      const looked = [];
      const found = resolveProgram('tl', {
        env: { PATH: folder },
        platform: 'win32',
        exists: candidate => looked.push(candidate) > 0,
      });
      assert.equal(found, null, folder);
      assert.deepEqual(looked, [], folder);
    }
  });

  it('Scenario: Given PATH with a rooted folder that names no drive when a bare name is resolved on Windows then nothing is looked up there and nothing is found, because the started program would be read on the drive of the workspace folder', () => {
    for (const folder of ['\\tools', '/tools', '\\', '"\\tools"']) {
      const looked = [];
      const found = resolveProgram('tl', {
        env: { PATH: folder },
        platform: 'win32',
        exists: candidate => looked.push(candidate) > 0,
      });
      assert.equal(found, null, folder);
      assert.deepEqual(looked, [], folder);
    }
  });

  it('Scenario: Given a configured path with a folder when resolved on Windows then it is used as it is', () => {
    for (const configured of ['C:\\Python\\Scripts\\threatlint.exe', '.\\bin\\threatlint.exe']) {
      assert.equal(
        resolveProgram(configured, { env: { PATH: '' }, platform: 'win32', exists: () => false }),
        configured,
      );
    }
  });

  it('Scenario: Given macOS or Linux when a bare name is resolved then it is passed on unchanged', () => {
    for (const platform of ['darwin', 'linux']) {
      assert.equal(
        resolveProgram('threatlint', { env: { PATH: '' }, platform, exists: () => false }),
        'threatlint',
      );
    }
  });

  it('Scenario: Given no configured name when resolved then there is no program', () => {
    assert.equal(resolveProgram('', { platform: 'win32' }), null);
    assert.equal(resolveProgram(undefined, { platform: 'linux' }), null);
  });
});

describe('Feature: the programs the extension starts keep the Windows search rule for their own children', () => {
  const RULE = 'NoDefaultCurrentDirectoryInExePath';

  it(
    'Scenario: Given a Windows host environment without the variable when a child environment is made ' +
      'then the copy carries it and the host environment is unchanged',
    () => {
      const host = { PATH: 'C:\\tools', USERPROFILE: 'C:\\Users\\someone' };

      const env = childEnv({ env: host, platform: 'win32' });

      assert.deepEqual(env, { ...host, [RULE]: '1' });
      assert.deepEqual(host, { PATH: 'C:\\tools', USERPROFILE: 'C:\\Users\\someone' });
    },
  );

  it(
    'Scenario: Given a Windows host environment with the variable spelt in another case when a child ' +
      'environment is made then it is kept as it is and not added twice',
    () => {
      const host = { PATH: 'C:\\tools', NODEFAULTCURRENTDIRECTORYINEXEPATH: '' };

      const env = childEnv({ env: host, platform: 'win32' });

      assert.deepEqual(env, host);
      assert.notEqual(env, host);
    },
  );

  it('Scenario: Given macOS or Linux when a child environment is made then the child inherits the host one', () => {
    for (const platform of ['darwin', 'linux']) {
      assert.equal(childEnv({ env: { PATH: '/usr/bin' }, platform }), undefined);
      const options = { cwd: '/work', windowsHide: true };
      assert.equal(childOptions(options, { env: { PATH: '/usr/bin' }, platform }), options);
    }
  });

  it('Scenario: Given Windows when child options are made then they are the given ones plus that environment', () => {
    const options = childOptions(
      { cwd: 'C:\\work', windowsHide: true },
      { env: {}, platform: 'win32' },
    );

    assert.deepEqual(options, { cwd: 'C:\\work', windowsHide: true, env: { [RULE]: '1' } });
  });
});

/**
 * Python makes every PYTHONPATH entry absolute against the working folder of the process that
 * reads it, so an empty or relative entry names the workspace folder for the threatlint CLI (a
 * Python console script) the extension starts there.
 */
describe('Feature: the programs the extension starts and the host PYTHONPATH', () => {
  it('Scenario: Given a Windows host PYTHONPATH with an empty entry, an absolute folder and "." when a child environment is made then the copy keeps the absolute folder only and the host is unchanged', () => {
    const host = { PATH: 'C:\\tools', PYTHONPATH: ';C:\\py;.' };
    assert.equal(childEnv({ env: host, platform: 'win32' }).PYTHONPATH, 'C:\\py');
    assert.equal(host.PYTHONPATH, ';C:\\py;.');
  });

  it('Scenario: Given a Windows host PythonPath spelt in another case with only relative entries when a child environment is made then the copy has no PYTHONPATH in any case', () => {
    const env = childEnv({ env: { PATH: 'C:\\tools', PythonPath: '.;src' }, platform: 'win32' });
    assert.deepEqual(env, { PATH: 'C:\\tools', NoDefaultCurrentDirectoryInExePath: '1' });
  });

  it('Scenario: Given a macOS or Linux host PYTHONPATH with an empty entry, an absolute folder and "." when a child environment is made then the child gets its own copy with the absolute folder only and the host is unchanged', () => {
    for (const platform of ['darwin', 'linux']) {
      const host = { PATH: '/usr/bin', PYTHONPATH: ':/opt/py:.' };
      assert.deepEqual(childEnv({ env: host, platform }), {
        PATH: '/usr/bin',
        PYTHONPATH: '/opt/py',
      });
      assert.equal(host.PYTHONPATH, ':/opt/py:.');
      const options = { cwd: '/work' };
      assert.deepEqual(childOptions(options, { env: host, platform }), {
        cwd: '/work',
        env: { PATH: '/usr/bin', PYTHONPATH: '/opt/py' },
      });
    }
  });

  it('Scenario: Given a macOS or Linux host PYTHONPATH with a backslash entry and a slash entry when a child environment is made then the backslash entry, a relative name there, is left out', () => {
    for (const platform of ['darwin', 'linux']) {
      const env = childEnv({ env: { PYTHONPATH: '\\py:/py://srv/py' }, platform });
      assert.equal(env.PYTHONPATH, '/py://srv/py');
    }
  });

  it('Scenario: Given a Windows host PYTHONPATH with a drive-relative entry, both separator styles and a share when a child environment is made then only the drive-absolute entries and the share stay', () => {
    const host = { PYTHONPATH: 'C:lib;C:/py;D:\\lib;\\\\srv\\py;src' };
    assert.equal(
      childEnv({ env: host, platform: 'win32' }).PYTHONPATH,
      'C:/py;D:\\lib;\\\\srv\\py',
    );
  });

  it('Scenario: Given a Windows host PYTHONPATH with rooted entries that name no drive when a child environment is made then they are left out, because Python reads them against the drive of the workspace folder', () => {
    const host = { PYTHONPATH: '\\py;C:\\py;/py;\\;/' };
    assert.equal(childEnv({ env: host, platform: 'win32' }).PYTHONPATH, 'C:\\py');
    const none = childEnv({ env: { PYTHONPATH: '\\;\\py' }, platform: 'win32' });
    assert.equal(Object.hasOwn(none, 'PYTHONPATH'), false);
  });

  it('Scenario: Given Linux and a caller env whose PYTHONPATH ends in an empty entry when child options are made then the child gets that env with the empty entry left out and the caller env is unchanged', () => {
    const env = { PATH: '/usr/bin', PYTHONPATH: '/ws:' };
    const options = { cwd: '/ws', env };
    const made = childOptions(options, { env: { PATH: '/host/bin' }, platform: 'linux' });
    assert.deepEqual(made, { cwd: '/ws', env: { PATH: '/usr/bin', PYTHONPATH: '/ws' } });
    assert.deepEqual(options, { cwd: '/ws', env: { PATH: '/usr/bin', PYTHONPATH: '/ws:' } });
    assert.equal(options.env, env);
  });

  it('Scenario: Given Windows and a caller env when child options are made then that env is kept, gains the search variable, and the host env is not used', () => {
    const env = { PATH: 'C:\\tools', PYTHONPATH: '\\py;C:\\py', FOO: '1' };
    const made = childOptions({ cwd: 'C:\\ws', env }, { env: { HOST: 'yes' }, platform: 'win32' });
    assert.deepEqual(made, {
      cwd: 'C:\\ws',
      env: {
        PATH: 'C:\\tools',
        PYTHONPATH: 'C:\\py',
        FOO: '1',
        NoDefaultCurrentDirectoryInExePath: '1',
      },
    });
    assert.deepEqual(env, { PATH: 'C:\\tools', PYTHONPATH: '\\py;C:\\py', FOO: '1' });
  });

  it('Scenario: Given a caller env with only relative PYTHONPATH entries when child options are made on this system then the child gets none and process.env is the same object with the same values', () => {
    const host = process.env;
    const before = { ...process.env };
    const made = childOptions({ env: { PATH: '/made/up/bin', PYTHONPATH: '.' } });
    assert.equal(Object.hasOwn(made.env, 'PYTHONPATH'), false);
    assert.equal(made.env.PATH, '/made/up/bin');
    assert.equal(process.env, host);
    assert.deepEqual({ ...process.env }, before);
  });

  it('Scenario: Given a host PYTHONPATH of absolute folders only when a child environment is made then the child gets it unchanged', () => {
    assert.equal(
      childEnv({ env: { PYTHONPATH: 'C:\\py;D:\\lib' }, platform: 'win32' }).PYTHONPATH,
      'C:\\py;D:\\lib',
    );
    assert.equal(childEnv({ env: { PYTHONPATH: '/opt/py' }, platform: 'linux' }), undefined);
  });
});
