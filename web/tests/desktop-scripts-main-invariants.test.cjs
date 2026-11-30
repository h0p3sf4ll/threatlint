'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');

const DESKTOP = path.join(__dirname, '..', 'desktop');
const MAIN_SOURCE = fs.readFileSync(path.join(DESKTOP, 'main.cjs'), 'utf8');
const PORT = 43123;
const ORIGIN = `http://127.0.0.1:${PORT}`;
// Values built inside the vm carry its realm's prototypes; compare their JSON shape.
const plain = value => JSON.parse(JSON.stringify(value));

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-main-'));
  const options = { recursive: true, force: true, maxRetries: 20, retryDelay: 250 };
  t.after(() => fs.rmSync(directory, options));
  return directory;
}

function fakeWindow(state, options) {
  const handlers = {};
  const webContents = {
    mainFrame: { url: `${ORIGIN}/` },
    setWindowOpenHandler: handler => {
      handlers.windowOpen = handler;
    },
    on: (name, handler) => {
      handlers[name] = handler;
    },
    downloadURL: url => state.downloads.push(url),
    send: channel => state.sent.push(channel),
  };
  const window = {
    options,
    handlers,
    webContents,
    once: (name, handler) => {
      handlers[name] = handler;
    },
    on: (name, handler) => {
      handlers[name] = handler;
    },
    loadURL: async url => {
      state.events.push('loadURL');
      state.loaded.push(url);
    },
    show: () => {},
    isMinimized: () => false,
    restore: () => {},
    focus: () => {},
  };
  state.windows.push(window);
  state.events.push('window');
  return window;
}

/** Runs the real main.cjs in a vm with a recording Electron and a fake Workbench. */
async function startMain(t, { packaged = false, env = {}, updateError = null } = {}) {
  const root = temporary(t);
  const userData = path.join(root, 'userData');
  const resources = path.join(root, 'resources');
  fs.mkdirSync(userData);
  fs.mkdirSync(resources);
  const stamp = { fingerprint: 'f1f1f1f1f1f1f1f1', commit: 'abc1234', version: '9.9.9' };
  fs.writeFileSync(path.join(resources, 'build-info.json'), JSON.stringify(stamp));
  const state = {
    events: [],
    windows: [],
    loaded: [],
    downloads: [],
    external: [],
    sent: [],
    errors: [],
    ipc: {},
    ipcCount: 0,
    permissionRequest: [],
    permissionCheck: [],
    beforeRequest: [],
    fileReads: [],
    dialogCalls: [],
    dialogResult: { canceled: true, filePaths: [] },
    appHandlers: {},
    listen: [],
    serverEnv: null,
    workbenchOptions: null,
    cachesCleared: null,
    startup: null,
    updateError,
  };
  const defaultSession = {
    setPermissionRequestHandler: handler => {
      state.events.push('permissionRequest');
      state.permissionRequest.push(handler);
    },
    setPermissionCheckHandler: handler => {
      state.events.push('permissionCheck');
      state.permissionCheck.push(handler);
    },
    webRequest: {
      onBeforeRequest: handler => {
        state.events.push('beforeRequest');
        state.beforeRequest.push(handler);
      },
    },
  };
  const electron = {
    app: {
      isPackaged: packaged,
      getPath: () => userData,
      getVersion: () => '0.0.0-test',
      requestSingleInstanceLock: () => true,
      quit: () => state.events.push('quit'),
      exit: () => state.events.push('exit'),
      relaunch: () => state.events.push('relaunch'),
      on: (name, handler) => {
        state.appHandlers[name] = handler;
      },
      whenReady: () => ({
        then: onReady => {
          state.startup = Promise.resolve().then(onReady);
          return state.startup;
        },
      }),
    },
    BrowserWindow: function BrowserWindow(options) {
      return fakeWindow(state, options);
    },
    dialog: {
      showOpenDialog: async (parent, options) => {
        state.dialogCalls.push({ parent, options });
        return state.dialogResult;
      },
      showErrorBox: (title, message) => state.errors.push({ title, message }),
    },
    ipcMain: {
      handle: (channel, handler) => {
        state.events.push(`ipc:${channel}`);
        state.ipcCount += 1;
        state.ipc[channel] = handler;
      },
    },
    Menu: { setApplicationMenu: () => {}, buildFromTemplate: template => template },
    shell: { openExternal: url => state.external.push(url) },
    session: { defaultSession },
  };
  const fakeProcess = {
    platform: 'linux',
    env: { PATH: ['bin-a', 'bin-b'].join(path.delimiter), ...env },
    resourcesPath: resources,
    argv: ['threatlint'],
  };
  const workbench = {
    server: {
      once: () => {},
      listen: (port, host, done) => {
        state.events.push('listen');
        state.listen.push([port, host]);
        queueMicrotask(done);
      },
      address: () => ({ port: PORT }),
    },
    close: async () => {},
  };
  const stubs = {
    electron,
    'node:path': path,
    'node:fs/promises': {
      ...fs.promises,
      stat: file => {
        state.fileReads.push(['stat', file]);
        return fs.promises.stat(file);
      },
      readFile: (file, options) => {
        state.fileReads.push(['readFile', file]);
        return fs.promises.readFile(file, options);
      },
    },
    'node:fs': {
      ...fs,
      watch: () => {
        throw new Error('the test must not watch sources');
      },
    },
    './updater.cjs': {
      createSplash: () => {
        state.events.push('splash');
        return { status: () => {}, close: () => {} };
      },
      updateOnLaunch: async info => {
        state.events.push('update');
        state.updateInfo = info;
        if (state.updateError) throw state.updateError;
        return true;
      },
    },
    './user-path.cjs': { adoptUserPath: () => state.events.push('adoptUserPath') },
    './update-source.cjs': {
      clearAssetCaches: async target => {
        state.events.push('clearCaches');
        state.cachesCleared = target;
      },
    },
    '../server.js': {
      get createWorkbench() {
        state.events.push('require:server');
        state.serverEnv = { ...fakeProcess.env };
        return options => {
          state.workbenchOptions = options;
          return workbench;
        };
      },
    },
  };
  const requireStub = name => {
    if (!Object.hasOwn(stubs, name)) throw new Error(`main.cjs required ${name}`);
    return stubs[name];
  };
  const module = { exports: {} };
  const context = {
    module,
    exports: module.exports,
    require: requireStub,
    process: fakeProcess,
    console,
    __dirname: DESKTOP,
    __filename: path.join(DESKTOP, 'main.cjs'),
    queueMicrotask,
  };
  vm.runInNewContext(MAIN_SOURCE, context, { filename: path.join(DESKTOP, 'main.cjs') });
  state.requiredServerAtLoad = state.events.includes('require:server');
  state.run = async () => {
    await state.startup;
    const fatal = state.errors.filter(error => error.title === 'Threatlint could not start');
    assert.deepEqual(fatal, []);
  };
  return { state, root, userData, resources, stamp, fakeProcess, defaultSession };
}

async function started(t, options) {
  const fixture = await startMain(t, options);
  await fixture.state.run();
  return fixture;
}

function trustedEvent(window, url = `${ORIGIN}/index.html`) {
  window.webContents.mainFrame.url = url;
  return { sender: window.webContents, senderFrame: window.webContents.mainFrame };
}

describe('Feature: desktop renderer navigation and window policy', () => {
  it(
    'Scenario: Given the Workbench window when it is created' +
      ' then it is sandboxed and isolated',
    async t => {
      const unpackaged = await started(t);
      const packaged = await started(t, { packaged: true });
      const expected = {
        preload: path.join(DESKTOP, 'preload.cjs'),
        nodeIntegration: false,
        contextIsolation: true,
        sandbox: true,
        webSecurity: true,
        allowRunningInsecureContent: false,
      };
      const devWindow = plain(unpackaged.state.windows[0].options.webPreferences);
      const packagedWindow = plain(packaged.state.windows[0].options.webPreferences);
      assert.deepEqual(devWindow, { ...expected, devTools: true });
      assert.deepEqual(packagedWindow, { ...expected, devTools: false });
    },
  );

  it(
    'Scenario: Given window.open when any URL is requested' +
      ' then the new window is always denied',
    async t => {
      const { state } = await started(t);
      const open = state.windows[0].handlers.windowOpen;
      for (const url of [
        `${ORIGIN}/api/report/abc/download`,
        'https://example.test/docs',
        'http://example.test/',
        `${ORIGIN}/`,
        'file:///etc/passwd',
      ]) {
        assert.deepEqual(plain(open({ url })), { action: 'deny' }, url);
      }
    },
  );

  it(
    'Scenario: Given window.open when the URL is a report download' + ' then only it is downloaded',
    async t => {
      const { state } = await started(t);
      const open = state.windows[0].handlers.windowOpen;
      open({ url: `${ORIGIN}/api/report/abc/download` });
      open({ url: `${ORIGIN}/api/reports` });
      open({ url: `${ORIGIN}/index.html` });
      open({ url: `http://127.0.0.1:${PORT}0/api/report/abc` });
      open({ url: `http://127.0.0.1:${PORT}@evil.test/api/report/abc` });
      assert.deepEqual(state.downloads, [`${ORIGIN}/api/report/abc/download`]);
      assert.deepEqual(state.external, []);
    },
  );

  it(
    'Scenario: Given window.open when the URL is https' +
      ' then only https leaves via the OS browser',
    async t => {
      const { state } = await started(t);
      const open = state.windows[0].handlers.windowOpen;
      for (const url of [
        'https://example.test/advisory',
        'http://example.test/',
        'file:///tmp/x',
        'javascript:alert(1)',
        'mailto:a@example.test',
      ]) {
        open({ url });
      }
      assert.deepEqual(state.external, ['https://example.test/advisory']);
      assert.deepEqual(state.downloads, []);
    },
  );

  it(
    'Scenario: Given a navigation when it targets another origin' + ' then it is prevented',
    async t => {
      const { state } = await started(t);
      const navigate = state.windows[0].handlers['will-navigate'];
      const prevented = url => {
        let blocked = false;
        navigate(
          {
            preventDefault: () => {
              blocked = true;
            },
          },
          url,
        );
        return blocked;
      };
      assert.equal(prevented(`${ORIGIN}/`), false);
      assert.equal(prevented(`${ORIGIN}/#/reports`), false);
      // The trailing slash in `${origin}/` stops port-prefix and userinfo look-alikes.
      for (const url of [
        `http://127.0.0.1:${PORT}0/`,
        `http://127.0.0.1:${PORT}@evil.test/`,
        `http://localhost:${PORT}/`,
        'https://example.test/',
        'file:///etc/passwd',
        ORIGIN,
      ]) {
        assert.equal(prevented(url), true, url);
      }
    },
  );

  it(
    'Scenario: Given a page when it tries to attach a webview' + ' then the webview is blocked',
    async t => {
      const { state } = await started(t);
      let blocked = false;
      state.windows[0].handlers['will-attach-webview']({
        preventDefault: () => {
          blocked = true;
        },
      });
      assert.equal(blocked, true);
    },
  );
});

describe('Feature: desktop default-session lockdown', () => {
  it('Scenario: Given any permission request or check when asked then it is denied', async t => {
    const { state } = await started(t);
    assert.equal(state.permissionRequest.length, 1);
    assert.equal(state.permissionCheck.length, 1);
    const permissions = ['media', 'geolocation', 'notifications', 'clipboard-read', 'openExternal'];
    for (const permission of permissions) {
      const answers = [];
      state.permissionRequest[0]({}, permission, granted => answers.push(granted));
      assert.deepEqual(answers, [false], permission);
      assert.equal(state.permissionCheck[0]({}, permission, `${ORIGIN}/`), false, permission);
    }
  });

  it(
    'Scenario: Given an outbound request when it is not the loopback origin' +
      ' then it is cancelled',
    async t => {
      const { state } = await started(t);
      assert.equal(state.beforeRequest.length, 1);
      const cancelled = url => {
        const answers = [];
        state.beforeRequest[0]({ url }, answer => answers.push(answer));
        assert.equal(answers.length, 1, url);
        return answers[0].cancel;
      };
      assert.equal(cancelled(`${ORIGIN}/api/config`), false);
      assert.equal(cancelled(`ws://127.0.0.1:${PORT}/socket`), false);
      for (const url of [
        'https://example.test/',
        'https://api.openai.com/v1/models',
        `http://127.0.0.1:${PORT}0/`,
        `ws://127.0.0.1:${PORT}0/socket`,
        `http://127.0.0.1:${PORT}@evil.test/`,
        `wss://127.0.0.1:${PORT}/socket`,
        `http://localhost:${PORT}/`,
        'file:///etc/passwd',
      ]) {
        assert.equal(cancelled(url), true, url);
      }
    },
  );

  it(
    'Scenario: Given startup when the window loads' + ' then lockdown and IPC are registered first',
    async t => {
      const { state } = await started(t);
      const loadAt = state.events.indexOf('loadURL');
      assert.ok(loadAt > 0);
      for (const step of [
        'permissionRequest',
        'permissionCheck',
        'beforeRequest',
        'ipc:threatlint:select-repository',
        'ipc:threatlint:select-findings',
      ]) {
        const at = state.events.indexOf(step);
        assert.ok(
          at >= 0 && at < loadAt,
          `${step} must precede loadURL: ${state.events.join(', ')}`,
        );
      }
      assert.deepEqual(state.loaded, [ORIGIN]);
    },
  );

  it(
    'Scenario: Given macOS activate when the window is reopened' + ' then policies register once',
    async t => {
      const { state } = await started(t);
      state.windows[0].handlers.closed();
      state.appHandlers.activate();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(state.windows.length, 2);
      assert.equal(state.ipcCount, 2);
      assert.equal(state.beforeRequest.length, 1);
      assert.equal(state.permissionRequest.length, 1);
      assert.equal(state.errors.length, 0);
      const reopened = state.windows[1];
      assert.equal(reopened.options.webPreferences.sandbox, true);
      let blocked = false;
      const navigation = {
        preventDefault: () => {
          blocked = true;
        },
      };
      reopened.handlers['will-navigate'](navigation, 'https://e.test/');
      assert.equal(blocked, true);
      const action = plain(reopened.handlers.windowOpen({ url: 'https://e.test/' }));
      assert.deepEqual(action, { action: 'deny' });
    },
  );
});

describe('Feature: desktop Workbench boot order', () => {
  it(
    'Scenario: Given startup when the server starts' +
      ' then it binds 127.0.0.1 on an ephemeral port',
    async t => {
      const { state } = await started(t);
      assert.deepEqual(state.listen, [[0, '127.0.0.1']]);
      assert.equal(state.loaded[0], `http://127.0.0.1:${PORT}`);
    },
  );

  it(
    'Scenario: Given main.cjs when it loads' + ' then server.js is required only after env is set',
    async t => {
      const { state, userData, resources, stamp } = await started(t, { packaged: true });
      assert.equal(state.requiredServerAtLoad, false);
      assert.ok(state.events.indexOf('clearCaches') < state.events.indexOf('require:server'));
      assert.equal(state.serverEnv.THREATLINT_STATE_DIR, path.join(userData, 'workbench'));
      assert.equal(state.serverEnv.THREATLINT_DATA_DIR, path.join(resources, 'data'));
      assert.equal(state.serverEnv.PYTHONDONTWRITEBYTECODE, '1');
      assert.deepEqual(JSON.parse(state.serverEnv.THREATLINT_BUILD_INFO), stamp);
      const expected = { storageDir: path.join(userData, 'workbench') };
      assert.deepEqual(plain(state.workbenchOptions), expected);
    },
  );

  it(
    'Scenario: Given a dev run when the server is required' + ' then bundle-only env is not set',
    async t => {
      const { state, userData } = await started(t);
      assert.equal(state.serverEnv.THREATLINT_STATE_DIR, path.join(userData, 'workbench'));
      assert.equal(Object.hasOwn(state.serverEnv, 'THREATLINT_DATA_DIR'), false);
      assert.equal(Object.hasOwn(state.serverEnv, 'PYTHONDONTWRITEBYTECODE'), false);
      const info = JSON.parse(state.serverEnv.THREATLINT_BUILD_INFO);
      assert.deepEqual(info, { fingerprint: 'source', commit: 'live', version: '0.0.0-test' });
      assert.equal(state.events.includes('update'), false);
    },
  );

  it(
    'Scenario: Given a packaged build when the update fails' + ' then the installed build starts',
    async t => {
      const updateError = new Error('The update download does not match');
      const fixture = await startMain(t, { packaged: true, updateError });
      await fixture.state.run();
      const shown = fixture.state.errors.map(error => error.title);
      assert.deepEqual(shown, ['Threatlint could not update']);
      assert.match(fixture.state.errors[0].message, /^The update download does not match/);
      assert.deepEqual(fixture.state.loaded, [ORIGIN]);
    },
  );
});

describe('Feature: desktop IPC trust', () => {
  const channels = ['threatlint:select-repository', 'threatlint:select-findings'];

  it(
    'Scenario: Given the trusted main frame when it picks a repository' + ' then the path returns',
    async t => {
      const { state } = await started(t);
      state.dialogResult = { canceled: false, filePaths: [path.join('repos', 'app')] };
      const event = trustedEvent(state.windows[0]);
      const chosen = await state.ipc['threatlint:select-repository'](event);
      assert.equal(chosen, path.join('repos', 'app'));
      assert.equal(state.dialogCalls[0].parent, state.windows[0]);
      assert.deepEqual(plain(state.dialogCalls[0].options.properties), ['openDirectory']);
      state.dialogResult = { canceled: true, filePaths: [] };
      assert.equal(await state.ipc['threatlint:select-repository'](event), null);
    },
  );

  it(
    'Scenario: Given an untrusted sender when it invokes IPC' +
      ' then it is refused before any dialog',
    async t => {
      const { state } = await started(t);
      const window = state.windows[0];
      const otherContents = { mainFrame: { url: `${ORIGIN}/` } };
      const subframe = { url: `${ORIGIN}/frame.html` };
      const untrusted = [
        { sender: otherContents, senderFrame: otherContents.mainFrame },
        { sender: window.webContents, senderFrame: subframe },
        trustedEvent(window, 'https://example.test/'),
        trustedEvent(window, `http://127.0.0.1:${PORT}0/`),
        trustedEvent(window, `http://127.0.0.1:${PORT}@evil.test/`),
        trustedEvent(window, ORIGIN),
      ];
      for (const channel of channels) {
        for (const event of untrusted) {
          await assert.rejects(state.ipc[channel](event), { message: 'Untrusted desktop request' });
        }
      }
      assert.deepEqual(state.dialogCalls, []);
    },
  );

  it(
    'Scenario: Given the window was closed when IPC arrives' + ' then the request is refused',
    async t => {
      const { state } = await started(t);
      const event = trustedEvent(state.windows[0]);
      state.windows[0].handlers.closed();
      for (const channel of channels) {
        await assert.rejects(state.ipc[channel](event), { message: 'Untrusted desktop request' });
      }
      assert.deepEqual(state.dialogCalls, []);
    },
  );
});

describe('Feature: desktop findings picker', () => {
  async function pick(t, filename, reads = []) {
    const { state } = await started(t);
    state.dialogResult = { canceled: false, filePaths: [filename] };
    try {
      return await state.ipc['threatlint:select-findings'](trustedEvent(state.windows[0]));
    } finally {
      reads.push(...state.fileReads);
    }
  }

  it(
    'Scenario: Given the picker when it opens' + ' then it offers one file of the allowed types',
    async t => {
      const { state } = await started(t);
      const picked = await state.ipc['threatlint:select-findings'](trustedEvent(state.windows[0]));
      assert.equal(picked, null);
      const { options } = state.dialogCalls[0];
      assert.deepEqual(plain(options.properties), ['openFile']);
      const filters = [{ name: 'Security findings', extensions: ['sarif', 'json', 'md', 'txt'] }];
      assert.deepEqual(plain(options.filters), filters);
    },
  );

  it(
    'Scenario: Given an allowed findings file when chosen' + ' then its name and text return',
    async t => {
      const root = temporary(t);
      for (const name of ['scan.sarif', 'scan.json', 'notes.md', 'notes.txt', 'UPPER.SARIF']) {
        const file = path.join(root, name);
        fs.writeFileSync(file, `content of ${name}`);
        const reads = [];
        const picked = await pick(t, file, reads);
        assert.deepEqual(plain(picked), { name, content: `content of ${name}` });
        assert.deepEqual(reads, [
          ['stat', file],
          ['readFile', file],
        ]);
      }
    },
  );

  it('Scenario: Given another extension when chosen then the file is refused unread', async t => {
    const root = temporary(t);
    for (const name of ['scan.exe', 'scan.sarif.exe', 'scan.html', 'sarif', 'scan.jsonl']) {
      const file = path.join(root, name);
      fs.writeFileSync(file, 'x');
      const reads = [];
      await assert.rejects(pick(t, file, reads), { message: 'Unsupported findings file' }, name);
      assert.deepEqual(reads, [], `${name} is neither stat-ed nor read`);
    }
  });

  it('Scenario: Given a directory or a file over 5 MB when chosen then it is refused', async t => {
    const root = temporary(t);
    const folder = path.join(root, 'folder.json');
    fs.mkdirSync(folder);
    const limit = path.join(root, 'limit.json');
    const tooBig = path.join(root, 'big.json');
    fs.writeFileSync(limit, Buffer.alloc(5 * 1024 * 1024, 0x61));
    fs.writeFileSync(tooBig, Buffer.alloc(5 * 1024 * 1024 + 1, 0x61));
    const refusal = { message: 'Choose a findings file smaller than 5 MB' };
    const reads = [];
    await assert.rejects(pick(t, folder, reads), refusal);
    await assert.rejects(pick(t, tooBig, reads), refusal);
    assert.deepEqual(
      reads,
      [
        ['stat', folder],
        ['stat', tooBig],
      ],
      'refused files are never read',
    );
    const accepted = await pick(t, limit);
    assert.equal(accepted.content.length, 5 * 1024 * 1024);
  });
});
