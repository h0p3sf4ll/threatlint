'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { Buffer } = require('node:buffer');
const { EventEmitter } = require('node:events');
const { describe, it } = require('node:test');
const release = require('../desktop/release-update.cjs');

const DESKTOP = path.join(__dirname, '..', 'desktop');
const RELAUNCHED = '--threatlint-updated';
// Values built inside the vm carry its realm's prototypes; compare their JSON shape.
const plain = value => JSON.parse(JSON.stringify(value));

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-updater-'));
  const options = { recursive: true, force: true, maxRetries: 20, retryDelay: 250 };
  t.after(() => fs.rmSync(directory, options));
  return directory;
}

function runInVm(file, context) {
  const module = { exports: {} };
  const source = fs.readFileSync(path.join(DESKTOP, file), 'utf8');
  vm.runInNewContext(source, { module, exports: module.exports, __dirname: DESKTOP, ...context });
  return module.exports;
}

function fakeChild() {
  const child = new EventEmitter();
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  return child;
}

/** Loads the real updater.cjs with recording Electron, child_process and module stubs. */
function loadUpdater(t, options = {}) {
  const { platform = 'linux', env = {}, argv = [], userPath, release: onRelease, spawn } = options;
  const root = temporary(t);
  const installed = path.join(root, 'installed');
  const staged = path.join(root, 'staged');
  fs.mkdirSync(installed);
  fs.mkdirSync(staged);
  fs.writeFileSync(path.join(installed, 'marker'), 'old');
  fs.writeFileSync(path.join(staged, 'marker'), 'new');
  const calls = [];
  const logs = [];
  const session = {
    fromPartition: name => ({
      fetch: async (url, init) => {
        calls.push(['partition-fetch', name, url, plain(init)]);
        return { ok: true, status: 200 };
      },
    }),
  };
  Object.defineProperty(session, 'defaultSession', {
    get: () => {
      calls.push(['defaultSession']);
      return {};
    },
  });
  const electron = {
    app: {
      getPath: () => root,
      relaunch: value => calls.push(['relaunch', plain(value)]),
      exit: () => {
        calls.push(['exit']);
        throw new Error('exited to relaunch');
      },
    },
    BrowserWindow: function BrowserWindow() {
      throw new Error('no windows in updater tests');
    },
    session,
  };
  const fakeProcess = {
    platform,
    pid: 4242,
    env,
    execPath: path.join(installed, platform === 'win32' ? 'Threatlint.exe' : 'threatlint'),
    resourcesPath: path.join(installed, 'resources'),
    argv: [path.join(installed, 'threatlint'), ...argv],
  };
  const stubs = {
    electron,
    './user-path.cjs': { userPath: userPath || (() => '') },
    './release-update.cjs': {
      NEW_APPIMAGE: '.threatlint-new',
      prepareReleaseUpdate: async input => {
        calls.push(['release']);
        return onRelease ? onRelease({ input, staged, root }) : { action: 'none' };
      },
    },
    './update-source.cjs': {
      prepareSource: async () => {
        calls.push(['prepareSource']);
        return path.join(root, 'managed', 'web');
      },
    },
    'node:child_process': {
      spawn: (command, args, spawnOptions) => {
        calls.push(['spawn', command, args, spawnOptions]);
        if (!spawn) throw new Error('unexpected spawn');
        return spawn(command, args, spawnOptions);
      },
    },
  };
  const exports = runInVm('updater.cjs', {
    process: fakeProcess,
    require: name => (Object.hasOwn(stubs, name) ? stubs[name] : require(name)),
  });
  const update = info =>
    exports.updateOnLaunch(
      { fingerprint: 'installed', commit: 'abc1234', ...info },
      { status: () => {} },
      line => logs.push(line),
    );
  return { exports, update, calls, logs, root, installed, staged, fakeProcess };
}

describe('Feature: desktop splash window isolation', () => {
  it(
    'Scenario: Given the splash when it is created' +
      ' then it is sandboxed and loads a local file',
    () => {
      const created = [];
      const sent = [];
      let destroyed = false;
      function BrowserWindow(options) {
        const window = {
          options,
          once: () => {},
          loadFile: async file => {
            window.loaded = file;
          },
          isDestroyed: () => destroyed,
          close: () => {},
          webContents: {
            send: (channel, payload) => sent.push([channel, plain(payload)]),
            ipc: { once: () => {} },
          },
        };
        created.push(window);
        return window;
      }
      const exports = runInVm('updater.cjs', {
        process,
        setTimeout: () => {},
        require: name =>
          name === 'electron'
            ? { app: {}, BrowserWindow }
            : require(name.startsWith('./') ? path.join(DESKTOP, name) : name),
      });
      const splash = exports.createSplash();
      const preferences = plain(created[0].options.webPreferences);
      assert.deepEqual(preferences, {
        preload: path.join(DESKTOP, 'splash-preload.cjs'),
        nodeIntegration: false,
        contextIsolation: true,
        sandbox: true,
      });
      assert.equal(created[0].loaded, path.join(DESKTOP, 'splash.html'));
      return splash
        .status('Fetching', '<b>detail</b>')
        .then(() => {
          assert.deepEqual(sent, [
            ['splash:status', { title: 'Fetching', detail: '<b>detail</b>' }],
          ]);
          destroyed = true;
          return splash.status('Later');
        })
        .then(() => assert.equal(sent.length, 1));
    },
  );

  it(
    'Scenario: Given the app icon is clicked when the splash is created' +
      ' then its window shows at once and painted waits for its first frame, at most 1.5 s',
    async () => {
      const windows = [];
      const timers = [];
      function BrowserWindow(options) {
        const ipc = {};
        const window = {
          options,
          ipc,
          once: () => {},
          loadFile: async () => {},
          isDestroyed: () => false,
          close: () => {},
          webContents: {
            send: () => {},
            ipc: {
              once: (channel, handler) => {
                ipc[channel] = handler;
              },
            },
          },
        };
        windows.push(window);
        return window;
      }
      const exports = runInVm('updater.cjs', {
        process,
        setTimeout: (handler, delay) => timers.push({ handler, delay }),
        require: name =>
          name === 'electron'
            ? { app: {}, BrowserWindow }
            : require(name.startsWith('./') ? path.join(DESKTOP, name) : name),
      });
      const settled = promise =>
        Promise.race([promise.then(() => true), new Promise(r => setImmediate(() => r(false)))]);

      // The preload reports the first frame.
      const drawn = exports.createSplash();
      assert.equal(windows[0].options.show, true);
      assert.equal(windows[0].options.backgroundColor, '#101617');
      assert.deepEqual(Object.keys(windows[0].ipc), ['splash:painted']);
      assert.deepEqual(
        timers.map(timer => timer.delay),
        [1500],
      );
      assert.equal(await settled(drawn.painted), false);
      windows[0].ipc['splash:painted']();
      assert.equal(await settled(drawn.painted), true);

      // The first frame never comes: start-up goes on when the wait runs out.
      const stuck = exports.createSplash();
      assert.equal(await settled(stuck.painted), false);
      timers[1].handler();
      assert.equal(await settled(stuck.painted), true);
    },
  );

  it('Scenario: Given status text with markup when the splash shows it then it stays text', () => {
    const listeners = {};
    const elements = {};
    const element = id => {
      elements[id] ??= {
        writes: [],
        set textContent(value) {
          this.writes.push(value);
        },
        set innerHTML(_value) {
          throw new Error(`innerHTML written on #${id}`);
        },
        set outerHTML(_value) {
          throw new Error(`outerHTML written on #${id}`);
        },
        insertAdjacentHTML() {
          throw new Error(`insertAdjacentHTML on #${id}`);
        },
      };
      return elements[id];
    };
    runInVm('splash-preload.cjs', {
      document: { getElementById: element },
      window: { addEventListener: () => {} },
      require: name => {
        assert.equal(name, 'electron');
        return {
          ipcRenderer: {
            on: (channel, handler) => {
              listeners[channel] = handler;
            },
          },
        };
      },
    });
    assert.deepEqual(Object.keys(listeners), ['splash:status']);
    const payload = '<img src=x onerror="alert(1)">';
    listeners['splash:status']({}, { title: payload, detail: `git: ${payload}` });
    assert.deepEqual(elements.title.writes, [payload]);
    assert.deepEqual(elements.detail.writes, [`git: ${payload}`]);
  });

  it(
    'Scenario: Given the splash page when it has drawn its first frame' +
      ' then the preload reports splash:painted once, and nothing sooner',
    () => {
      const pageEvents = {};
      const frames = [];
      const sent = [];
      runInVm('splash-preload.cjs', {
        document: { getElementById: () => ({}) },
        window: {
          addEventListener: (name, handler) => {
            pageEvents[name] = handler;
          },
        },
        requestAnimationFrame: callback => frames.push(callback),
        require: () => ({
          ipcRenderer: { on: () => {}, send: (...args) => sent.push(args) },
        }),
      });
      assert.deepEqual(Object.keys(pageEvents), ['DOMContentLoaded']);
      pageEvents.DOMContentLoaded();
      // The first callback runs before the first frame is drawn, the second only after it.
      frames.shift()();
      assert.deepEqual(sent, []);
      frames.shift()();
      assert.deepEqual(sent, [['splash:painted']]);
      assert.deepEqual(frames, []);
    },
  );

  it(
    'Scenario: Given splash.html when it is loaded' + ' then its CSP forbids every script source',
    () => {
      const html = fs.readFileSync(path.join(DESKTOP, 'splash.html'), 'utf8');
      const policies = [
        ...html.matchAll(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"/gi),
      ].map(match => match[1]);
      assert.deepEqual(policies, ["default-src 'none'; style-src 'unsafe-inline'"]);
      assert.doesNotMatch(html, /<script\b/i);
      assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
    },
  );
});

describe('Feature: desktop preload bridge', () => {
  it(
    'Scenario: Given the preload when it runs' +
      ' then it exposes only the frozen bridge: two pickers, the account and sign-out',
    () => {
      const exposed = {};
      const invoked = [];
      const subscribed = [];
      const removed = [];
      const ipcRenderer = {
        invoke: (...args) => {
          invoked.push(args);
          return 'pending';
        },
        on: (channel, listener) => subscribed.push([channel, listener]),
        removeListener: (channel, listener) => removed.push([channel, listener]),
      };
      runInVm('preload.cjs', {
        require: () => ({
          contextBridge: {
            exposeInMainWorld: (name, api) => {
              exposed[name] = api;
            },
          },
          ipcRenderer,
        }),
      });
      assert.deepEqual(Object.keys(exposed), ['threatlintDesktop']);
      const api = exposed.threatlintDesktop;
      assert.equal(Object.isFrozen(api), true);
      const keys = [
        'isDesktop',
        'version',
        'selectRepository',
        'selectFindings',
        'account',
        'signOut',
        'onChooseRepository',
      ];
      assert.deepEqual(Object.keys(api), keys);
      assert.equal(api.isDesktop, true);
      api.selectRepository('ignored');
      api.selectFindings('ignored');
      api.account('ignored');
      api.signOut('ignored');
      // No call passes a renderer argument on to the main process.
      const channels = [
        ['threatlint:select-repository'],
        ['threatlint:select-findings'],
        ['threatlint:account'],
        ['threatlint:sign-out'],
      ];
      assert.deepEqual(invoked.map(plain), channels);
      const received = [];
      const unsubscribe = api.onChooseRepository((...args) => received.push(args.length));
      assert.equal(subscribed[0][0], 'threatlint:choose-repository');
      subscribed[0][1]({ sender: 'ipc event' }, 'extra');
      assert.deepEqual(received, [0], 'the renderer callback never receives the IPC event');
      unsubscribe();
      assert.deepEqual(removed, [['threatlint:choose-repository', subscribed[0][1]]]);
    },
  );
});

describe('Feature: launch updater network and swap semantics', () => {
  it(
    'Scenario: Given a release check when it fetches' + ' then it uses the updater partition only',
    async t => {
      const fixture = loadUpdater(t, {
        release: async ({ input }) => {
          await input.fetchImpl('https://mirror.example/desktop-latest.json');
          return { action: 'none' };
        },
      });
      assert.equal(await fixture.update(), true);
      const fetches = fixture.calls.filter(call => call[0] === 'partition-fetch');
      assert.deepEqual(fetches, [
        [
          'partition-fetch',
          'threatlint-updater',
          'https://mirror.example/desktop-latest.json',
          { redirect: 'follow', cache: 'no-store' },
        ],
      ]);
      assert.equal(
        fixture.calls.some(call => call[0] === 'defaultSession'),
        false,
      );
    },
  );

  it(
    'Scenario: Given a POSIX swap when it relaunches' + ' then the old build stays as .previous',
    async t => {
      const fixture = loadUpdater(t, {
        release: ({ staged }) => ({ action: 'swap', staged, commit: 'b'.repeat(40) }),
      });
      await assert.rejects(fixture.update(), /exited to relaunch/);
      const previous = `${fixture.installed}.previous`;
      assert.equal(fs.readFileSync(path.join(previous, 'marker'), 'utf8'), 'old');
      assert.equal(fs.readFileSync(path.join(fixture.installed, 'marker'), 'utf8'), 'new');
      const relaunch = fixture.calls.find(call => call[0] === 'relaunch')[1];
      assert.equal(relaunch.args.at(-1), RELAUNCHED);
    },
  );

  function leftovers(fixture) {
    const appImage = path.join(fixture.root, 'Threatlint.AppImage');
    const paths = [
      `${fixture.installed}.previous`,
      path.join(fixture.root, '.threatlint-update'),
      `${appImage}.threatlint-new`,
    ];
    fs.mkdirSync(paths[0]);
    fs.mkdirSync(paths[1]);
    fs.writeFileSync(paths[2], 'partial');
    fixture.fakeProcess.env.APPIMAGE = appImage;
    return paths;
  }

  for (const [label, options] of [
    ['THREATLINT_SKIP_UPDATE=1', { env: { THREATLINT_SKIP_UPDATE: '1' } }],
    ['the relaunch marker', { argv: [RELAUNCHED] }],
  ]) {
    it(
      `Scenario: Given ${label} when the app launches` + ` then leftovers are removed first`,
      async t => {
        const fixture = loadUpdater(t, options);
        const paths = leftovers(fixture);
        assert.equal(await fixture.update(), true);
        assert.deepEqual(
          paths.filter(item => fs.existsSync(item)),
          [],
        );
        assert.equal(
          fixture.calls.some(call => call[0] === 'release'),
          false,
        );
      },
    );
  }

  it(
    'Scenario: Given an explicitly local build when it launches' + ' then nothing is cleaned up',
    async t => {
      const fixture = loadUpdater(t);
      const paths = leftovers(fixture);
      assert.equal(await fixture.update({ localBuild: true }), true);
      assert.deepEqual(
        paths.filter(item => fs.existsSync(item)),
        paths,
      );
      assert.deepEqual(fixture.calls, []);
    },
  );
});

describe('Feature: source-update child environment', () => {
  function sourceRun(t, { withNode, env = {} }) {
    const bin = path.join(os.tmpdir(), `threatlint-no-node-${crypto.randomUUID()}`);
    let userBin = bin;
    const fixture = loadUpdater(t, {
      env: {
        THREATLINT_UPDATE_FROM_SOURCE: '1',
        THREATLINT_LOCAL_DESKTOP_BUILD: '1',
        ELECTRON_RUN_AS_NODE: '1',
        PATH: 'inherited',
        ...env,
      },
      userPath: () => [userBin, 'other-bin'].join(path.delimiter),
      spawn: () => {
        const child = fakeChild();
        queueMicrotask(() => {
          child.stdout.emit('data', '{"fingerprint":"installed","commit":"abc1234"}\n');
          child.emit('close', 0);
        });
        return child;
      },
    });
    if (withNode) {
      userBin = path.join(fixture.root, 'bin');
      fs.mkdirSync(userBin);
      fs.writeFileSync(path.join(userBin, 'node'), '');
    }
    return { fixture, userBin: () => userBin };
  }

  it(
    'Scenario: Given a system Node when the build script runs' + ' then Electron-as-Node is off',
    async t => {
      const { fixture, userBin } = sourceRun(t, { withNode: true });
      assert.equal(await fixture.update(), true);
      const spawns = fixture.calls.filter(call => call[0] === 'spawn');
      assert.equal(spawns.length, 1);
      const [, command, args, options] = spawns[0];
      assert.equal(command, path.join(userBin(), 'node'));
      const source = path.join(fixture.root, 'managed', 'web');
      assert.deepEqual(plain(args), [path.join(source, 'scripts/desktop-sync.cjs'), 'current']);
      assert.equal(options.cwd, source);
      assert.equal(Object.hasOwn(options.env, 'ELECTRON_RUN_AS_NODE'), false);
      assert.equal(Object.hasOwn(options.env, 'THREATLINT_LOCAL_DESKTOP_BUILD'), false);
      assert.equal(options.env.CSC_IDENTITY_AUTO_DISCOVERY, 'false');
      assert.equal(options.env.PATH, [userBin(), 'other-bin'].join(path.delimiter));
    },
  );

  it(
    'Scenario: Given no system Node when the build script runs' + ' then Electron runs it as Node',
    async t => {
      const env = { CSC_IDENTITY_AUTO_DISCOVERY: 'true' };
      const { fixture } = sourceRun(t, { withNode: false, env });
      assert.equal(await fixture.update(), true);
      const [, command, , options] = fixture.calls.find(call => call[0] === 'spawn');
      assert.equal(command, fixture.fakeProcess.execPath);
      assert.equal(options.env.ELECTRON_RUN_AS_NODE, '1');
      assert.equal(Object.hasOwn(options.env, 'THREATLINT_LOCAL_DESKTOP_BUILD'), false);
      assert.equal(options.env.CSC_IDENTITY_AUTO_DISCOVERY, 'true');
    },
  );
});

describe('Feature: Windows update helper launch', () => {
  const powershellUnder = root => `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  const PREFIX =
    `"${powershellUnder('C:\\Windows')}" -NoProfile -NonInteractive` +
    ' -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand ';

  function helper(t, env = {}) {
    return loadUpdater(t, { platform: 'win32', env }).exports.launchWindowsHelper;
  }

  function recordingSpawn(spawned) {
    return (command, args, options) => {
      spawned.push({ command, args, options: plain(options) });
      const child = new EventEmitter();
      queueMicrotask(() => child.emit('exit', 0));
      return child;
    };
  }

  function encodedLength(script) {
    return PREFIX.length + Buffer.from(script, 'utf16le').toString('base64').length;
  }

  it(
    'Scenario: Given a helper command over 32,000 characters when launched' + ' then it is refused',
    async t => {
      const launch = helper(t);
      let small = 'a';
      while (encodedLength(`${small}aaa`) <= 32_000) small += 'aaa';
      const large = `${small}aaa`;
      assert.ok(encodedLength(small) <= 32_000 && encodedLength(large) > 32_000);
      const spawned = [];
      const spawnImpl = (command, args) => {
        spawned.push([command, args.at(-1)]);
        const child = new EventEmitter();
        queueMicrotask(() => child.emit('exit', 0));
        return child;
      };
      await launch(small, spawnImpl);
      assert.equal(spawned.length, 1);
      const refusal = { message: 'The update helper command is too long' };
      await assert.rejects(launch(large, spawnImpl), refusal);
      assert.equal(spawned.length, 1, 'an over-long helper is never spawned');
    },
  );

  it(
    'Scenario: Given a drive-letter SystemRoot when the helper launches' +
      ' then powershell.exe runs from its absolute System32 path in both places',
    async t => {
      const rows = [
        [{}, powershellUnder('C:\\Windows')],
        [{ SystemRoot: 'D:\\Win' }, powershellUnder('D:\\Win')],
        [{ SYSTEMROOT: 'E:/Win' }, powershellUnder('E:\\Win')],
        [{ SystemRoot: "F:\\O'Brien Win" }, powershellUnder("F:\\O'Brien Win")],
      ];
      for (const [env, executable] of rows) {
        const spawned = [];
        await helper(t, env)('Write-Output 1', recordingSpawn(spawned));
        assert.equal(spawned.length, 1);
        assert.equal(spawned[0].command, executable);
        assert.deepEqual(spawned[0].options, { stdio: 'ignore', windowsHide: true });
        const launcher = spawned[0].args.at(-1);
        // The WMI CommandLine sits in a PowerShell single-quoted string: quotes are doubled there.
        const commandLine = `"${executable}" -NoProfile -NonInteractive -ExecutionPolicy Bypass`;
        const quoted = `CommandLine = '${commandLine.replaceAll("'", "''")} -WindowStyle Hidden`;
        assert.ok(launcher.includes(quoted), launcher);
      }
    },
  );

  it(
    'Scenario: Given a SystemRoot that is not a plain drive-letter path when the helper' +
      ' launches then the update is refused before anything is spawned',
    async t => {
      const roots = [
        '\\\\attacker.test\\share',
        '//attacker.test/share',
        '\\\\?\\C:\\Windows',
        '\\\\?\\UNC\\attacker.test\\share',
        '\\\\.\\C:\\Windows',
        'relative-root',
        'C:Windows',
        '\\Windows',
        'C:\\Win"dows',
        'C:\\Win\ndows',
      ];
      for (const root of roots) {
        for (const env of [{ SystemRoot: root }, { SYSTEMROOT: root }]) {
          const spawned = [];
          await assert.rejects(helper(t, env)('Write-Output 1', recordingSpawn(spawned)), error => {
            assert.match(
              error.message,
              /^The Windows update helper could not start \(SystemRoot is not a local drive path\)/,
            );
            assert.equal(error.message.includes(root), false);
            return true;
          });
          assert.deepEqual(spawned, [], JSON.stringify(env));
        }
      }
    },
  );
});

describe('Feature: release download and unpack hardening', () => {
  const COMMIT = 'a'.repeat(40);

  function mirror(bytes) {
    const seen = [];
    const fetchImpl = async url => {
      seen.push(url);
      if (url.endsWith('/desktop-latest.json')) {
        const files = {
          'Threatlint-windows-x64.zip': {
            sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
            size: bytes.length,
          },
        };
        return new Response(JSON.stringify({ schema: release.SCHEMA, commit: COMMIT, files }));
      }
      return new Response(bytes);
    };
    return { fetchImpl, seen };
  }

  it(
    'Scenario: Given a mirror URL when an update downloads' + ' then both files come from it',
    async t => {
      const root = temporary(t);
      const { fetchImpl, seen } = mirror(Buffer.from('zip bytes'));
      const result = await release.prepareReleaseUpdate({
        info: { commit: 'bbbbbbb' },
        stageDir: path.join(root, 'stage'),
        fetchImpl,
        platform: 'win32',
        arch: 'x64',
        env: { THREATLINT_UPDATE_URL: 'https://mirror.example/tl' },
        extract: async (_archive, destination) => {
          fs.mkdirSync(destination, { recursive: true });
          fs.writeFileSync(path.join(destination, 'Threatlint.exe'), '');
        },
      });
      assert.equal(result.action, 'swap');
      assert.deepEqual(seen, [
        'https://mirror.example/tl/desktop-latest.json',
        'https://mirror.example/tl/Threatlint-windows-x64.zip',
      ]);
    },
  );

  it(
    'Scenario: Given a verified download when it is written then only the owner can read it',
    {
      skip: process.platform === 'win32' ? 'POSIX file modes are not enforced on Windows' : false,
    },
    async t => {
      const root = temporary(t);
      const bytes = Buffer.from('release bytes');
      const file = path.join(root, 'download.zip');
      const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
      const previous = process.umask(0o022);
      t.after(() => process.umask(previous));
      await release.download(async () => new Response(bytes), 'https://e.test/a', file, {
        sha256,
        size: bytes.length,
      });
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    },
  );

  it(
    'Scenario: Given any OS when a download is written' + ' then the stream is opened owner-only',
    async t => {
      const root = temporary(t);
      const bytes = Buffer.from('release bytes');
      const file = path.join(root, 'download.zip');
      const opened = [];
      const fsStub = {
        ...fs,
        createWriteStream: (target, options) => {
          opened.push({ target, options: { ...options } });
          return fs.createWriteStream(target, options);
        },
      };
      const isolated = runInVm('release-update.cjs', {
        require: name => (name === 'node:fs' ? fsStub : require(name)),
      });
      const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
      await isolated.download(async () => new Response(bytes), 'https://e.test/a', file, {
        sha256,
        size: bytes.length,
      });
      assert.deepEqual(opened, [{ target: file, options: { mode: 0o600 } }]);
      assert.equal(fs.readFileSync(file, 'utf8'), 'release bytes');
    },
  );

  async function tarCommand(env, calls = []) {
    const destination = path.join(os.tmpdir(), `threatlint-unzip-${crypto.randomUUID()}`);
    try {
      await release.unzip('archive.zip', destination, {
        platform: 'win32',
        env,
        run: (command, _args, _options, done) => {
          calls.push(command);
          done(null);
        },
      });
    } finally {
      fs.rmSync(destination, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
    }
    return calls[0];
  }

  it(
    'Scenario: Given SystemRoot is missing when unpacking on Windows' + ' then C:\\Windows is used',
    async () => {
      const fallback = path.join('C:\\Windows', 'System32', 'tar.exe');
      assert.equal(await tarCommand({}), fallback);
      const upper = path.join('D:\\Win', 'System32', 'tar.exe');
      assert.equal(await tarCommand({ SYSTEMROOT: 'D:\\Win' }), upper);
    },
  );

  it(
    'Scenario: Given a SystemRoot that is not a drive-letter path when unpacking on Windows' +
      ' then the update is refused before any tar.exe runs',
    async () => {
      const roots = [
        '\\\\attacker.test\\share',
        '//attacker.test/share',
        '\\\\?\\C:\\Windows',
        '\\\\?\\UNC\\attacker.test\\share',
        '\\\\.\\C:\\Windows',
        'relative-root',
        'C:Windows',
        '\\Windows',
        '/Windows',
      ];
      for (const root of roots) {
        for (const env of [{ SystemRoot: root }, { SYSTEMROOT: root }]) {
          const calls = [];
          await assert.rejects(tarCommand(env, calls), error => {
            assert.equal(
              error.message,
              'The update archive could not be unpacked (SystemRoot is not a local drive path)',
            );
            return true;
          });
          assert.deepEqual(calls, [], JSON.stringify(env));
        }
      }
      assert.equal(
        await tarCommand({ SystemRoot: 'E:/Win' }),
        path.join('E:/Win', 'System32', 'tar.exe'),
      );
    },
  );
});
