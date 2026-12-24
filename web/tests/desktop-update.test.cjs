'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { EventEmitter } = require('node:events');
const { spawnSync } = require('node:child_process');
const { describe, it } = require('node:test');
const { REPOSITORY, prepareSource, clearAssetCaches } = require('../desktop/update-source.cjs');
const { gitEnvironment } = require('./helpers/test-git.cjs');

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-update-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

it('fetches upstream every launch, advances an existing checkout, and refreshes dependencies only when changed', async t => {
  const root = temporary(t),
    upstream = path.join(root, 'upstream'),
    checkout = path.join(root, 'managed');
  fs.mkdirSync(path.join(upstream, 'web'), { recursive: true });
  // The fixture's own git runs with the developer's configuration out of reach (no hooks).
  const git = (cwd, args, env = gitEnvironment()) => {
    const result = spawnSync('git', args, { cwd, env, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  };
  git(upstream, ['init', '-q']);
  git(upstream, ['config', 'user.email', 'fixture@example.invalid']);
  git(upstream, ['config', 'user.name', 'Fixture']);
  const write = (file, value) => fs.writeFileSync(path.join(upstream, 'web', file), value);
  const commit = () => {
    git(upstream, ['add', '.']);
    git(upstream, ['commit', '--no-verify', '-qm', 'fixture']);
  };
  write('package.json', '{"version":"1.0.0"}');
  write('package-lock.json', '{}');
  write('server.js', 'old');
  commit();
  let installs = 0,
    fetches = 0,
    failInstall = false;
  const runCommand = async (command, args, options) => {
    if (command === 'git') {
      assert.equal(options.env.GIT_TERMINAL_PROMPT, '0');
      assert.equal(options.env.GIT_CONFIG_KEY_0, 'core.hooksPath');
      if (args[0] === 'fetch') {
        fetches++;
        assert.ok(args.includes(REPOSITORY));
        assert.equal(args.at(-1), 'HEAD');
        args = args.map(arg => (arg === REPOSITORY ? upstream : arg));
      }
      git(options.cwd, args, options.env);
    } else {
      installs++;
      assert.deepEqual(args, ['ci', '--include=dev', '--no-audit', '--no-fund']);
      if (failInstall) throw new Error('install failed');
      for (const file of ['electron-builder/cli.js', 'electron/install.js']) {
        const target = path.join(options.cwd, 'node_modules', file);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, '');
      }
    }
  };
  const source = await prepareSource(checkout, { runCommand });
  assert.equal(installs, 1);
  write('server.js', 'new');
  commit();
  await prepareSource(checkout, { runCommand });
  assert.equal(fs.readFileSync(path.join(source, 'server.js'), 'utf8'), 'new');
  assert.equal(installs, 1);
  write('package-lock.json', '{"changed":true}');
  commit();
  failInstall = true;
  await assert.rejects(prepareSource(checkout, { runCommand }), /install failed/);
  assert.equal(fs.existsSync(path.join(checkout, '.desktop-dependencies')), false);
  failInstall = false;
  await prepareSource(checkout, { runCommand });
  assert.equal(installs, 3, 'failed installation must be retried');
  await prepareSource(checkout, { runCommand });
  assert.equal(fetches, 5, 'even unchanged launches must fetch');
  assert.equal(installs, 3);
});

it('propagates fetch failures before resetting source or installing dependencies', async t => {
  const calls = [];
  await assert.rejects(
    prepareSource(temporary(t), {
      runCommand: async (_command, args) => {
        calls.push(args[0]);
        if (args[0] === 'fetch') throw new Error('offline');
      },
    }),
    /offline/,
  );
  assert.deepEqual(calls, ['init', 'fetch']);
});

it('clears asset caches without deleting preferences, cookies, or saved work', async () => {
  const calls = [];
  await clearAssetCaches({
    clearCache: async () => calls.push('http'),
    clearCodeCaches: async options => calls.push(options),
    clearStorageData: async options => calls.push(options),
  });
  assert.deepEqual(calls, [
    'http',
    {},
    { storages: ['serviceworkers', 'cachestorage', 'shadercache'] },
  ]);
});

function updater(
  t,
  {
    argv = [],
    env = {},
    failFetch = false,
    fingerprint = 'fresh',
    failBuild = false,
    localBuild,
    platform = 'linux',
    helperExit = 0,
    release,
    userPath = () => process.env.PATH,
    existsSync = fs.existsSync,
  } = {},
) {
  // Without a release stub these tests exercise the source-rebuild path (THREATLINT_UPDATE_FROM_SOURCE=1).
  env = release ? env : { THREATLINT_UPDATE_FROM_SOURCE: '1', ...env };
  const root = temporary(t),
    calls = [],
    logs = [],
    runtimes = [],
    /** The org.json of the checkout each time a build is staged. */
    bundled = [];
  const checkoutOrg = path.join(root, 'managed/web/build-assets/org.json');
  const installed = path.join(root, 'installed');
  const staged = path.join(root, 'staged');
  for (const directory of [installed, staged]) fs.mkdirSync(directory);
  fs.writeFileSync(path.join(installed, 'marker'), 'old');
  fs.writeFileSync(path.join(staged, 'marker'), 'new');
  const electron = {
    app: {
      getPath: () => root,
      relaunch: options => calls.push(['relaunch', options]),
      exit: () => {
        calls.push(['exit']);
        throw new Error('exited to relaunch');
      },
    },
    BrowserWindow: {},
    session: {
      fromPartition: name => ({
        fetch: async url => {
          calls.push(['network', name, url]);
          throw new Error('no network in tests');
        },
      }),
    },
  };
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../desktop/updater.cjs'), 'utf8'), {
    module,
    __dirname: path.join(__dirname, '../desktop'),
    process: {
      platform,
      pid: 4242,
      execPath: path.join(installed, platform === 'win32' ? 'Threatlint.exe' : 'threatlint'),
      resourcesPath: path.join(installed, 'resources'),
      env,
      argv: [path.join(installed, 'Threatlint.exe'), ...argv],
    },
    require: name => {
      if (name === 'electron') return electron;
      if (name === './user-path.cjs') return { userPath };
      if (name === 'node:fs') return { ...fs, existsSync };
      if (name === './release-update.cjs')
        return {
          NEW_APPIMAGE: '.threatlint-new',
          prepareReleaseUpdate: async options => {
            calls.push(['release', options.stageDir, typeof options.fetchImpl]);
            return release({ staged, root, options });
          },
        };
      if (name === './update-source.cjs')
        return {
          prepareSource: async (directory, runtime) => {
            assert.equal(runtime.env.THREATLINT_LOCAL_DESKTOP_BUILD, '0');
            calls.push(['fetch', directory]);
            if (failFetch) throw new Error('offline');
            return path.join(root, 'managed/web');
          },
        };
      if (name === 'node:child_process')
        return {
          spawn: (_node, args, options) => {
            if (_node === 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe') {
              calls.push(['helper', args.at(-1)]);
              const child = new EventEmitter();
              queueMicrotask(() => child.emit('exit', helperExit));
              return child;
            }
            assert.equal(options.env.THREATLINT_LOCAL_DESKTOP_BUILD, '0');
            calls.push(['script', ...args]);
            if (args[1] === 'stage')
              bundled.push(
                fs.existsSync(checkoutOrg) ? fs.readFileSync(checkoutOrg, 'utf8') : null,
              );
            runtimes.push({ node: _node, env: options.env });
            const child = new EventEmitter();
            child.stdout = new EventEmitter();
            child.stderr = new EventEmitter();
            queueMicrotask(() => {
              child.stdout.emit(
                'data',
                args[1] === 'current'
                  ? '{"fingerprint":"fresh","commit":"latest"}\n'
                  : `STAGED ${staged}\n`,
              );
              child.emit('close', args[1] === 'stage' && failBuild ? 1 : 0);
            });
            return child;
          },
        };
      return require(name);
    },
  });
  return {
    update: () =>
      module.exports.updateOnLaunch(
        { source: '/missing/build/machine', fingerprint, commit: 'latest', localBuild },
        { status: () => {} },
        line => logs.push(line),
      ),
    calls,
    installed,
    logs,
    runtimes,
    bundled,
  };
}

describe('Feature: the desktop updater looks for the node of the user PATH in absolute folders only', () => {
  it('Scenario: Given a user PATH with an empty and a "." entry and a node beside the process, when the source update prepares its runtime, then the Node bundled with Electron runs the scripts instead', async t => {
    // A fake file system answers that a node exists as a bare relative name, i.e. in the
    // process's working folder; nothing is planted under a real program's name.
    const fixture = updater(t, {
      userPath: () => ['', '.'].join(path.delimiter),
      existsSync: file => file === 'node',
    });
    assert.equal(await fixture.update(), true);
    assert.equal(fixture.runtimes.length, 1, 'one desktop-sync script ran');
    assert.equal(fixture.runtimes[0].node, path.join(fixture.installed, 'threatlint'));
    assert.equal(fixture.runtimes[0].env.ELECTRON_RUN_AS_NODE, '1');
  });
});

it('fetches before comparing fingerprints even without the original build checkout', async t => {
  const fixture = updater(t, { env: { THREATLINT_LOCAL_DESKTOP_BUILD: '1' }, localBuild: 'true' });
  assert.equal(await fixture.update(), true);
  assert.equal(fixture.calls[0][0], 'fetch');
  assert.equal(fixture.calls[1].at(-1), 'current');
});

it('keeps an explicitly stamped local build without fetching or staging upstream', async t => {
  const fixture = updater(t, { fingerprint: 'old', failFetch: true, localBuild: true });
  assert.equal(await fixture.update(), true);
  assert.deepEqual(fixture.calls, []);
  assert.equal(fs.readFileSync(path.join(fixture.installed, 'marker'), 'utf8'), 'old');
  assert.match(fixture.logs[0], /local or company build/);
});

it('skips the immediate update relaunch to prevent an update loop', async t => {
  const fixture = updater(t, { argv: ['--threatlint-updated'] });
  assert.equal(await fixture.update(), true);
  assert.deepEqual(fixture.calls, []);
});

it('surfaces launch fetch failures instead of reporting the installed app as current', async t => {
  const fixture = updater(t, { failFetch: true });
  await assert.rejects(fixture.update(), /offline/);
  assert.equal(fixture.calls.length, 1);
});

it('stages and swaps a changed upstream build before relaunching', async t => {
  const fixture = updater(t, { fingerprint: 'old' });
  await assert.rejects(fixture.update(), /exited to relaunch/);
  assert.equal(fs.readFileSync(path.join(fixture.installed, 'marker'), 'utf8'), 'new');
  const relaunch = fixture.calls.find(call => call[0] === 'relaunch');
  assert.ok(relaunch[1].args.includes('--threatlint-updated'));
  assert.deepEqual(fixture.bundled, [null]);
});

it('rebuilds from source with the org.json of the installed app, so its team library stays', async t => {
  const fixture = updater(t, { fingerprint: 'old' });
  const resources = path.join(fixture.installed, 'resources');
  fs.mkdirSync(resources);
  fs.writeFileSync(path.join(resources, 'org.json'), '{"supabaseSignIn":"github"}');
  await assert.rejects(fixture.update(), /exited to relaunch/);
  assert.deepEqual(fixture.bundled, ['{"supabaseSignIn":"github"}']);
});

it('keeps the installed bundle when a new build fails', async t => {
  const fixture = updater(t, { fingerprint: 'old', failBuild: true });
  await assert.rejects(fixture.update(), /desktop-sync stage exited with 1/);
  assert.equal(fs.readFileSync(path.join(fixture.installed, 'marker'), 'utf8'), 'old');
  assert.equal(
    fixture.calls.some(call => call[0] === 'relaunch'),
    false,
  );
});

it('on Windows, starts the swap helper through WMI and exits only once it is running', async t => {
  const fixture = updater(t, {
    fingerprint: 'old',
    platform: 'win32',
    argv: [String.raw`--user-data-dir=D:\Apps\ThreatlintData`],
  });
  await assert.rejects(fixture.update(), /exited to relaunch/);
  const helper = fixture.calls.find(call => call[0] === 'helper');
  assert.match(helper[1], /Invoke-CimMethod -ClassName Win32_Process -MethodName Create/);
  const encoded = /-EncodedCommand ([A-Za-z0-9+/=]+)/.exec(helper[1])[1];
  const script = Buffer.from(encoded, 'base64').toString('utf16le');
  assert.match(script, /Rename-Item -LiteralPath \$bundle/);
  assert.doesNotMatch(script, /robocopy/);
  assert.match(script, /\$_\.Id -eq 4242/);
  assert.ok(
    script.includes(String.raw`'--user-data-dir=D:\Apps\ThreatlintData', '--threatlint-updated'`),
    script.split('\n').pop(),
  );
  assert.equal(fixture.calls.at(-1)[0], 'exit');
  assert.equal(
    fs.readFileSync(path.join(fixture.installed, 'marker'), 'utf8'),
    'old',
    'the helper swaps after exit, not this process',
  );
  assert.ok(fixture.logs.some(line => /Update helper started/.test(line)));
});

it('on Windows, keeps running the installed build when the helper cannot start', async t => {
  const fixture = updater(t, { fingerprint: 'old', platform: 'win32', helperExit: 9 });
  await assert.rejects(fixture.update(), /update helper could not start \(WMI returned 9\)/);
  assert.equal(
    fixture.calls.some(call => call[0] === 'exit'),
    false,
  );
});

it('the Windows swap script quotes paths and arguments and restores the old build if the move fails', () => {
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../desktop/updater.cjs'), 'utf8'), {
    module,
    __dirname: path.join(__dirname, '../desktop'),
    process,
    require: name =>
      name === 'electron'
        ? { app: {}, BrowserWindow: {} }
        : require(name.startsWith('./') ? path.join(__dirname, '../desktop', name) : name),
  });
  const script = module.exports.windowsSwapScript({
    pid: 7,
    staged: String.raw`D:\Apps\.threatlint-update\win-unpacked`,
    bundle: String.raw`D:\O'Brien\Threatlint`,
    exe: String.raw`D:\O'Brien\Threatlint\Threatlint.exe`,
    args: [String.raw`--user-data-dir=D:\My Apps\Data`, '--threatlint-updated'],
    log: String.raw`D:\Data\updater.log`,
  });
  assert.ok(script.includes(String.raw`$bundle = 'D:\O''Brien\Threatlint'`));
  assert.ok(
    script.includes(
      String.raw`-ArgumentList @('"--user-data-dir=D:\My Apps\Data"', '--threatlint-updated')`,
    ),
  );
  assert.match(
    script,
    /catch \{ Rename-Item -LiteralPath \$previous -NewName \(Split-Path -Leaf \$bundle\)/,
  );
  assert.match(script, /kept the installed build/);
});

it('updates from the release by default: swaps in the verified build and relaunches', async t => {
  const fixture = updater(t, {
    fingerprint: 'old',
    release: ({ staged }) => ({ action: 'swap', staged, commit: 'b'.repeat(40) }),
  });
  await assert.rejects(fixture.update(), /exited to relaunch/);
  assert.deepEqual(fixture.calls[0], [
    'release',
    path.join(path.dirname(fixture.installed), '.threatlint-update'),
    'function',
  ]);
  assert.equal(
    fixture.calls.some(call => call[0] === 'fetch' || call[0] === 'script'),
    false,
    'no Git checkout or local build',
  );
  assert.equal(fs.readFileSync(path.join(fixture.installed, 'marker'), 'utf8'), 'new');
  assert.ok(
    fixture.calls.find(call => call[0] === 'relaunch')[1].args.includes('--threatlint-updated'),
  );
});

it('keeps running the installed build when the release has nothing newer', async t => {
  const fixture = updater(t, { release: () => ({ action: 'none' }) });
  assert.equal(await fixture.update(), true);
  assert.equal(
    fixture.calls.some(call => ['relaunch', 'exit', 'fetch', 'script'].includes(call[0])),
    false,
  );
});

it('replaces a running AppImage with the verified download and relaunches it', async t => {
  const root = temporary(t);
  const appImage = path.join(root, 'Threatlint.AppImage');
  fs.writeFileSync(appImage, 'old');
  const fixture = updater(t, {
    env: { APPIMAGE: appImage },
    release: () => {
      fs.writeFileSync(`${appImage}.threatlint-new`, 'new');
      return {
        action: 'replace-file',
        file: `${appImage}.threatlint-new`,
        target: appImage,
        commit: 'c'.repeat(40),
      };
    },
  });
  await assert.rejects(fixture.update(), /exited to relaunch/);
  assert.equal(fs.readFileSync(appImage, 'utf8'), 'new');
  assert.equal(fs.existsSync(`${appImage}.threatlint-new`), false);
  assert.equal(fixture.calls.find(call => call[0] === 'relaunch')[1].execPath, appImage);
});
