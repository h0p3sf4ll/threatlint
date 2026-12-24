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
// The one local Workbench store of this operating-system user.
const localStore = userData => path.join(userData, 'workbench');

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-main-'));
  const options = { recursive: true, force: true, maxRetries: 20, retryDelay: 250 };
  t.after(() => fs.rmSync(directory, options));
  return directory;
}

function fakeWindow(state, options) {
  const handlers = {};
  // Records whether each window handler was registered with once or on.
  const kinds = {};
  const webContents = {
    mainFrame: { url: `${ORIGIN}/` },
    setWindowOpenHandler: handler => {
      handlers.windowOpen = handler;
    },
    on: (name, handler) => {
      handlers[name] = handler;
    },
    downloadURL: (url, options) => {
      state.downloads.push(url);
      state.downloadOptions.push(options);
    },
    send: channel => state.sent.push(channel),
  };
  const window = {
    options,
    handlers,
    kinds,
    webContents,
    once: (name, handler) => {
      handlers[name] = handler;
      kinds[name] = 'once';
    },
    on: (name, handler) => {
      handlers[name] = handler;
      kinds[name] = 'on';
    },
    loadURL: async url => {
      state.events.push('loadURL');
      state.loaded.push(url);
    },
    show: () => {
      state.events.push('show');
      state.windowCalls.push('show');
    },
    isMinimized: () => state.minimized === true,
    restore: () => state.windowCalls.push('restore'),
    focus: () => state.windowCalls.push('focus'),
  };
  state.windows.push(window);
  state.events.push('window');
  return window;
}

/** Runs the real main.cjs in a vm with a recording Electron and a fake Workbench. */
async function startMain(
  t,
  {
    packaged = false,
    env = {},
    updateError = null,
    platform = 'linux',
    listenError = null,
    // What the login shell answers adoptUserPath on macOS and Linux; '' is a failed or timed-out probe.
    loginShell = '/home/me/bin',
    // Settles when the splash has drawn its first frame (createSplash's painted).
    splashPainted = Promise.resolve(),
    // What safeStorage answers: whether async encryption is available, the Linux backend, and
    // whether a decryption reports a rotated key.
    encryption = { available: true, backend: 'gnome_libsecret', reEncrypt: false },
    // What the store migration answers, given userData (store-migration.cjs is specified in
    // desktop-store-migration.test.cjs), or the error it rejects with.
    migration = userData => ({
      result: 'none',
      store: localStore(userData),
      adoptedFrom: null,
      notice: null,
    }),
    migrationError = null,
    // The button chosen in every message box: 1 is OK in the parked-stores notice.
    messageBoxChoice = 1,
    // Whether this dev run is the registered threatlint:// handler (a dev run of the 18 December build).
    defaultProtocolClient = false,
    // Folders the 18 December build left in userData before this start (accounts, workbench.adopting).
    userDataFolders = [],
    // Whether the bundle carries resources/org.json (the release's team library project, or a
    // company installer's settings).
    bundledOrg = false,
  } = {},
) {
  const root = temporary(t);
  const userData = path.join(root, 'userData');
  const resources = path.join(root, 'resources');
  fs.mkdirSync(userData);
  for (const folder of userDataFolders) fs.mkdirSync(path.join(userData, folder));
  fs.mkdirSync(resources);
  const stamp = { fingerprint: 'f1f1f1f1f1f1f1f1', commit: 'abc1234', version: '9.9.9' };
  fs.writeFileSync(path.join(resources, 'build-info.json'), JSON.stringify(stamp));
  if (bundledOrg)
    fs.writeFileSync(
      path.join(resources, 'org.json'),
      JSON.stringify({
        supabaseUrl: 'https://abcdefghijklmnopqrst.supabase.co',
        supabasePublishableKey: 'sb_publishable_example',
        supabaseSignIn: 'github',
      }),
    );
  const state = {
    events: [],
    windows: [],
    loaded: [],
    downloads: [],
    downloadOptions: [],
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
    listenError,
    menus: [],
    serverOnce: [],
    splashCloses: 0,
    extendPath: [],
    safeStorage: [],
    messageBoxes: [],
    messageBoxParents: [],
    protocol: [],
    migrations: [],
    noticesShown: [],
    shownInFolder: [],
    cookies: [],
    fetches: [],
    // The window's restore, show and focus calls, app.focus's options, and whether it is minimized.
    windowCalls: [],
    appFocus: [],
    minimized: false,
  };
  // A recording safeStorage: "encryption" reverses the text, so a round trip is checkable.
  const safeStorage = {
    isAsyncEncryptionAvailable: async () => {
      state.safeStorage.push('isAsyncEncryptionAvailable');
      return encryption.available;
    },
    getSelectedStorageBackend: () => {
      state.safeStorage.push('getSelectedStorageBackend');
      return encryption.backend;
    },
    encryptStringAsync: async text => {
      state.safeStorage.push('encryptStringAsync');
      return Buffer.from([...text].reverse().join(''));
    },
    decryptStringAsync: async sealed => {
      state.safeStorage.push('decryptStringAsync');
      assert.ok(Buffer.isBuffer(sealed));
      return {
        result: [...sealed.toString()].reverse().join(''),
        shouldReEncrypt: encryption.reEncrypt,
      };
    },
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
    cookies: {
      set: async details => {
        state.events.push('cookie:set');
        state.cookies.push(details);
      },
    },
  };
  const electron = {
    app: {
      isPackaged: packaged,
      getPath: () => userData,
      getVersion: () => '0.0.0-test',
      requestSingleInstanceLock: () => true,
      setAsDefaultProtocolClient: (...args) => {
        state.events.push(`protocol:${args[0]}`);
        state.protocol.push(['set', ...args]);
        return true;
      },
      isDefaultProtocolClient: (...args) => {
        state.protocol.push(['is', ...args]);
        return defaultProtocolClient;
      },
      removeAsDefaultProtocolClient: (...args) => {
        state.events.push(`unprotocol:${args[0]}`);
        state.protocol.push(['remove', ...args]);
        return true;
      },
      quit: () => state.events.push('quit'),
      exit: () => state.events.push('exit'),
      focus: options => state.appFocus.push(options),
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
      showMessageBox: async (...args) => {
        state.events.push('messageBox');
        state.messageBoxes.push(args.at(-1));
        state.messageBoxParents.push(args.length > 1 ? args[0] : null);
        return { response: messageBoxChoice };
      },
    },
    ipcMain: {
      handle: (channel, handler) => {
        state.events.push(`ipc:${channel}`);
        state.ipcCount += 1;
        state.ipc[channel] = handler;
      },
    },
    Menu: {
      setApplicationMenu: menu => {
        state.events.push('menu');
        state.menus.push(menu);
      },
      buildFromTemplate: template => template,
    },
    shell: {
      openExternal: url => state.external.push(url),
      showItemInFolder: folder => state.shownInFolder.push(folder),
    },
    session: { defaultSession },
    safeStorage,
  };
  const fakeProcess = {
    platform,
    // Records when main.cjs points the Workbench at the bundled org.json, among the other events.
    env: new Proxy(
      { PATH: ['bin-a', 'bin-b'].join(path.delimiter), ...env },
      {
        set(target, name, value) {
          if (name === 'THREATLINT_BUNDLED_ORG') state.events.push('env:THREATLINT_BUNDLED_ORG');
          target[name] = value;
          return true;
        },
      },
    ),
    resourcesPath: resources,
    execPath: '/opt/threatlint-dev/electron',
    argv: ['threatlint'],
  };
  const workbench = {
    server: {
      once: (name, handler) => state.serverOnce.push([name, handler]),
      listen: (port, host, done) => {
        state.events.push('listen');
        state.listen.push([port, host]);
        // A failed listen emits 'error' and never calls the listen callback.
        if (state.listenError) {
          const errorHandlers = state.serverOnce.filter(([name]) => name === 'error');
          queueMicrotask(() => errorHandlers.forEach(([, handler]) => handler(state.listenError)));
        } else queueMicrotask(done);
      },
      address: () => ({ port: PORT }),
    },
    enableStdioMcp: () => state.events.push('enableStdioMcp'),
    close: async () => {
      state.events.push('workbench:close');
    },
  };
  const stubs = {
    // Inert here: its effect is on the real process (tests/program-search.test.cjs).
    '../lib/program-search.cjs': {},
    electron,
    'node:path': path,
    // The real module: the launch secret must be random bytes, never a fixed value.
    'node:crypto': require('node:crypto'),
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
        return {
          painted: splashPainted.then(() => {
            state.events.push('splashPainted');
          }),
          status: () => {},
          close: () => {
            state.splashCloses += 1;
          },
        };
      },
      updateOnLaunch: async info => {
        state.events.push('update');
        state.updateInfo = info;
        if (state.updateError) throw state.updateError;
        return true;
      },
    },
    './user-path.cjs': {
      // Like the real one: onLoginShell hears from the login shell on macOS and Linux only.
      adoptUserPath: options => {
        state.events.push('adoptUserPath');
        if (platform !== 'win32') options?.onLoginShell?.(loginShell);
      },
    },
    '../lib/system-env.cjs': {
      extendPath: (target, targetPlatform, options) => {
        state.events.push('extendPath');
        state.extendPath.push({
          env: target === fakeProcess.env,
          platform: targetPlatform,
          options: plain(options),
        });
      },
    },
    './setup-link.cjs': require('../desktop/setup-link.cjs'),
    // What applySetupLink reads a setup link with: a fixed company, so only its question is seen.
    '../lib/org-config.cjs': {
      parseSetupCode: () => ({
        awsStartUrl: 'https://acme.awsapps.com/start',
        awsSsoRegion: 'us-east-1',
      }),
    },
    '../lib/aws-login.cjs': { SETUP_PARAMETER_KEYS: [] },
    './store-migration.cjs': {
      migrateDesktopStores: async (directory, options) => {
        state.events.push('migrate-stores');
        state.migrations.push({ directory, log: typeof options?.log });
        if (migrationError) throw migrationError;
        return migration(directory);
      },
      markNoticeShown: async (directory, folders) => {
        state.events.push('notice-shown');
        state.noticesShown.push({ directory, folders: [...folders] });
        return true;
      },
      // The real check: it only looks at the temporary userData folder.
      olderStoresPresent: require('../desktop/store-migration.cjs').olderStoresPresent,
    },
    // The real policy, never a fake: these scenarios prove the rules main.cjs applies.
    './security-policy.cjs': require('../desktop/security-policy.cjs'),
    './update-source.cjs': {
      clearAssetCaches: async target => {
        state.events.push('clearCaches');
        state.cachesCleared = target;
      },
    },
    '../lib/seal-at-start.cjs': {
      sealSecretsAtStart: () => {
        state.events.push('sealSecrets');
        return { sealed: [], cli: Promise.resolve(0) };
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
    Buffer,
    // The main process's own requests to the Workbench (applySetupLink), recorded and answered ok.
    fetch: async (url, init) => {
      state.fetches.push({ url, init });
      return { ok: true, json: async () => ({}) };
    },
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
      ' then it binds 127.0.0.1 on an ephemeral port and then seals secrets at rest once',
    async t => {
      const { state } = await started(t);
      assert.deepEqual(state.listen, [[0, '127.0.0.1']]);
      // The start's sealing pass runs once, after listen.
      assert.deepEqual(
        state.events.filter(event => ['listen', 'enableStdioMcp', 'sealSecrets'].includes(event)),
        ['listen', 'enableStdioMcp', 'sealSecrets'],
      );
      assert.equal(state.loaded[0], `http://127.0.0.1:${PORT}`);
    },
  );

  it(
    'Scenario: Given main.cjs when it loads' + ' then server.js is required only after env is set',
    async t => {
      const { state, userData, resources, stamp } = await started(t, { packaged: true });
      assert.equal(state.requiredServerAtLoad, false);
      assert.ok(state.events.indexOf('clearCaches') < state.events.indexOf('require:server'));
      assert.equal(state.serverEnv.THREATLINT_STATE_DIR, localStore(userData));
      assert.equal(state.serverEnv.THREATLINT_DATA_DIR, path.join(resources, 'data'));
      assert.equal(state.serverEnv.PYTHONDONTWRITEBYTECODE, '1');
      assert.deepEqual(JSON.parse(state.serverEnv.THREATLINT_BUILD_INFO), stamp);
      // plain() drops the functions: the secret box's, the opener and the focus hook.
      const expected = {
        storageDir: localStore(userData),
        integrations: { awsLogin: {}, sharedLibrary: { secretBox: {}, adoptedFrom: null } },
        requireSignIn: true,
      };
      assert.equal(typeof state.workbenchOptions.integrations.awsLogin.openUrl, 'function');
      const { sharedLibrary } = state.workbenchOptions.integrations;
      assert.equal(typeof sharedLibrary.openExternal, 'function');
      assert.equal(typeof sharedLibrary.focus, 'function');
      const { launchSecret, ...rest } = state.workbenchOptions;
      assert.match(launchSecret, /^[A-Za-z0-9_-]{43}$/);
      assert.deepEqual(plain(rest), expected);
    },
  );

  it(
    'Scenario: Given the keychain is available when the Workbench is created' +
      ' then the shared library gets a secret box that round-trips through safeStorage as base64',
    async t => {
      for (const platform of ['darwin', 'win32', 'linux']) {
        const { state } = await started(t, { platform });
        const { secretBox } = state.workbenchOptions.integrations.sharedLibrary;
        const sealed = await secretBox.encrypt('refresh-token-1');
        assert.equal(typeof sealed, 'string');
        assert.equal(Buffer.from(sealed, 'base64').toString(), '1-nekot-hserfer');
        assert.equal(await secretBox.decrypt(sealed), 'refresh-token-1');
        assert.deepEqual(
          state.safeStorage.filter(name => name !== 'getSelectedStorageBackend'),
          ['isAsyncEncryptionAvailable', 'encryptStringAsync', 'decryptStringAsync'],
          platform,
        );
        assert.equal(
          state.safeStorage.includes('getSelectedStorageBackend'),
          platform === 'linux',
          platform,
        );
        assert.ok(state.events.indexOf('require:server') < state.events.indexOf('listen'));
      }
    },
  );

  it(
    'Scenario: Given a key that has rotated when the secret box decrypts' +
      ' then it answers the text with reEncrypt, so the Workbench seals it again',
    async t => {
      const { state } = await started(t, {
        encryption: { available: true, backend: 'kwallet6', reEncrypt: true },
      });
      const { secretBox } = state.workbenchOptions.integrations.sharedLibrary;
      const answer = await secretBox.decrypt(await secretBox.encrypt('token'));
      assert.deepEqual(plain(answer), { text: 'token', reEncrypt: true });
    },
  );

  it(
    'Scenario: Given async encryption is unavailable, or Linux has only basic_text or an unknown backend,' +
      ' when the Workbench is created then no secret box is passed (the Workbench seals the tokens' +
      ' under its own key), while the opener, the focus hook and adoptedFrom still are',
    async t => {
      for (const options of [
        { platform: 'darwin', encryption: { available: false } },
        { platform: 'win32', encryption: { available: false } },
        { platform: 'linux', encryption: { available: true, backend: 'basic_text' } },
        { platform: 'linux', encryption: { available: true, backend: 'unknown' } },
      ]) {
        const { state } = await started(t, options);
        const { sharedLibrary } = state.workbenchOptions.integrations;
        const label = JSON.stringify(options);
        assert.equal(Object.hasOwn(sharedLibrary, 'secretBox'), false, label);
        assert.deepEqual(Object.keys(sharedLibrary).sort(), [
          'adoptedFrom',
          'focus',
          'openExternal',
        ]);
        assert.equal(sharedLibrary.adoptedFrom, null, label);
        assert.equal(state.safeStorage.includes('encryptStringAsync'), false);
        assert.equal(typeof state.workbenchOptions.integrations.awsLogin.openUrl, 'function');
      }
    },
  );

  it(
    'Scenario: Given a dev or packaged start when it boots' +
      ' then the user PATH is adopted once, before the update, the cache clear and server.js',
    async t => {
      for (const packaged of [false, true]) {
        const { state } = await started(t, { packaged });
        const adopted = state.events.filter(name => name === 'adoptUserPath');
        assert.equal(adopted.length, 1, `packaged=${packaged}: ${state.events.join(', ')}`);
        const at = name => state.events.indexOf(name);
        if (packaged) assert.ok(at('adoptUserPath') < at('update'));
        assert.ok(at('adoptUserPath') < at('clearCaches'));
        assert.ok(at('clearCaches') < at('require:server'));
      }
    },
  );

  it(
    'Scenario: Given a dev or packaged start whose login shell answered when it boots' +
      ' then PATH is extended once without a second login shell, before server.js',
    async t => {
      for (const [packaged, platform] of [
        [false, 'linux'],
        [true, 'linux'],
        [true, 'darwin'],
      ]) {
        const { state } = await started(t, { packaged, platform });
        const label = `packaged=${packaged} ${platform}: ${state.events.join(', ')}`;
        assert.deepEqual(
          state.extendPath,
          [{ env: true, platform, options: { loginShell: false } }],
          label,
        );
        const at = name => state.events.indexOf(name);
        assert.ok(at('adoptUserPath') < at('extendPath'), label);
        assert.ok(at('clearCaches') < at('extendPath'), label);
        assert.ok(at('extendPath') < at('require:server'), label);
      }
    },
  );

  it(
    'Scenario: Given the login shell failed or timed out, or Windows, when it boots' +
      ' then main.cjs leaves PATH to the Workbench, which probes as before',
    async t => {
      for (const options of [
        { loginShell: '' },
        { loginShell: '', packaged: true, platform: 'darwin' },
        { platform: 'win32' },
      ]) {
        const { state } = await started(t, options);
        assert.deepEqual(state.extendPath, [], JSON.stringify(options));
        assert.ok(state.events.includes('require:server'));
      }
    },
  );

  it(
    'Scenario: Given a dev run when the server is required' + ' then bundle-only env is not set',
    async t => {
      const { state, userData } = await started(t);
      assert.equal(state.serverEnv.THREATLINT_STATE_DIR, localStore(userData));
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

describe('Feature: desktop Workbench start-up and quit', () => {
  const channels = ['ipc:threatlint:select-repository', 'ipc:threatlint:select-findings'];
  const settle = () => new Promise(resolve => setImmediate(resolve));

  it(
    'Scenario: Given a dev or packaged start when it boots' +
      ' then the security-relevant stages keep their order',
    async t => {
      for (const packaged of [false, true]) {
        const { state } = await started(t, { packaged });
        const at = name => {
          const index = state.events.indexOf(name);
          assert.ok(index >= 0, `${name} is missing: ${state.events.join(', ')}`);
          return index;
        };
        const before = (first, second) =>
          assert.ok(
            at(first) < at(second),
            `${first} must precede ${second}: ${state.events.join(', ')}`,
          );
        const lockdown = ['permissionRequest', 'permissionCheck', 'beforeRequest'];
        before('splash', 'permissionRequest');
        before('splash', 'beforeRequest');
        before('clearCaches', 'require:server');
        before('require:server', 'listen');
        for (const step of lockdown) {
          before('listen', step);
          for (const channel of channels) before(step, channel);
        }
        // Each channel before the menu, and the menu before the window: so each channel before the window.
        for (const channel of channels) before(channel, 'menu');
        before('menu', 'window');
        before('window', 'loadURL');
        assert.equal(state.events.includes('update'), packaged);
        if (packaged) before('update', 'clearCaches');
      }
    },
  );

  it(
    'Scenario: Given the splash has not drawn its first frame when start-up begins' +
      ' then nothing else runs until it has, so no blocking work holds the splash back',
    async t => {
      for (const packaged of [false, true]) {
        let paint;
        const splashPainted = new Promise(resolve => {
          paint = resolve;
        });
        const { state } = await startMain(t, { packaged, splashPainted });
        await settle();
        assert.deepEqual(state.events, ['splash'], `packaged=${packaged}`);
        paint();
        await state.run();
        const at = name => state.events.indexOf(name);
        const label = `packaged=${packaged}: ${state.events.join(', ')}`;
        assert.equal(at('splashPainted'), 1, label);
        assert.ok(at('splashPainted') < at('adoptUserPath'), label);
        assert.ok(at('adoptUserPath') < at('require:server'), label);
        assert.equal(state.events.includes('update'), packaged, label);
      }
    },
  );

  it(
    'Scenario: Given the server cannot listen when it starts' +
      ' then the start error is shown and the app quits without a window',
    async t => {
      const listenError = new Error('listen EADDRINUSE: address already in use 127.0.0.1');
      const { state } = await startMain(t, { listenError });
      await state.startup.catch(() => {});
      await settle();
      assert.deepEqual(
        state.serverOnce.map(([name]) => name),
        ['error'],
      );
      assert.deepEqual(plain(state.errors), [
        { title: 'Threatlint could not start', message: listenError.message },
      ]);
      assert.ok(state.events.includes('quit'));
      assert.deepEqual(state.windows, []);
      assert.deepEqual(state.loaded, []);
    },
  );

  it(
    'Scenario: Given a started Workbench when the app quits' +
      ' then the server closes first and a second quit passes through',
    async t => {
      const { state } = await started(t);
      const mark = state.events.length;
      let prevented = 0;
      const event = {
        preventDefault: () => {
          prevented += 1;
        },
      };
      state.appHandlers['before-quit'](event);
      await settle();
      assert.equal(prevented, 1);
      assert.deepEqual(state.events.slice(mark), ['workbench:close', 'quit']);
      state.appHandlers['before-quit'](event);
      await settle();
      assert.equal(prevented, 1);
      assert.deepEqual(state.events.slice(mark), ['workbench:close', 'quit']);
    },
  );

  it(
    'Scenario: Given the window is ready to show when it fires' +
      ' then the window shows and the splash closes once',
    async t => {
      const { state } = await started(t);
      const window = state.windows[0];
      assert.equal(window.kinds['ready-to-show'], 'once');
      assert.equal(state.splashCloses, 0);
      window.handlers['ready-to-show']();
      assert.equal(state.splashCloses, 1);
      assert.equal(state.events.filter(name => name === 'show').length, 1);
      window.handlers['ready-to-show']();
      assert.equal(state.splashCloses, 1);
    },
  );

  it(
    'Scenario: Given the application menu when it is installed' +
      ' then File offers Choose Repository and appMenu leads only on macOS',
    async t => {
      const choose = { label: `Choose Repository${String.fromCharCode(0x2026)}` };
      const file = {
        label: 'File',
        submenu: [{ ...choose, accelerator: 'CmdOrCtrl+O' }, { role: 'close' }],
      };
      const rest = [{ role: 'editMenu' }, { role: 'viewMenu' }, { role: 'windowMenu' }];
      const linux = await started(t);
      assert.deepEqual(plain(linux.state.menus), [[file, ...rest]]);
      const darwin = await started(t, { platform: 'darwin' });
      assert.deepEqual(plain(darwin.state.menus), [[{ role: 'appMenu' }, file, ...rest]]);
      darwin.state.windows[0].handlers.closed();
      darwin.state.appHandlers.activate();
      await settle();
      assert.equal(darwin.state.menus.length, 1, 'the menu is installed once');
    },
  );

  it(
    'Scenario: Given Choose Repository when it is clicked' +
      ' then the window is asked to choose, and nothing happens once it is closed',
    async t => {
      const { state } = await started(t);
      const item = state.menus[0].find(entry => entry.label === 'File').submenu[0];
      item.click();
      assert.deepEqual(state.sent, ['threatlint:choose-repository']);
      state.windows[0].handlers.closed();
      item.click();
      assert.deepEqual(state.sent, ['threatlint:choose-repository']);
    },
  );
});

describe('Feature: one local store, whoever signs in on the login page', () => {
  const settle = () => new Promise(resolve => setImmediate(resolve));
  const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';
  const parked = userData => [
    path.join(userData, 'accounts', 'a'.repeat(32), 'workbench'),
    path.join(userData, 'accounts', 'b'.repeat(32), 'workbench'),
  ];
  const withNotice = signedOut => userData => ({
    result: 'parked',
    store: localStore(userData),
    adoptedFrom: null,
    notice: { folders: parked(userData), signedOut },
  });

  it(
    'Scenario: Given a dev or packaged start when the app starts' +
      ' then no other window asks for a sign-in and the Workbench opens on <userData>/workbench',
    async t => {
      for (const packaged of [false, true]) {
        const { state, userData } = await started(t, { packaged });
        await settle();
        const label = `packaged=${packaged}: ${state.events.join(', ')}`;
        assert.deepEqual(state.messageBoxes, [], label);
        assert.equal(state.events.includes('quit'), false, label);
        assert.equal(state.workbenchOptions.storageDir, localStore(userData), label);
        assert.equal(state.serverEnv.THREATLINT_STATE_DIR, localStore(userData), label);
        assert.deepEqual(state.listen, [[0, '127.0.0.1']], label);
        assert.deepEqual(state.loaded, [ORIGIN], label);
      }
    },
  );

  it(
    'Scenario: Given a packaged start when it boots' +
      ' then it registers the link handler, folds back the stores, and only then requires server.js',
    async t => {
      const { state, userData } = await started(t, { packaged: true });
      const order = ['clearCaches', 'protocol:threatlint', 'migrate-stores', 'require:server'];
      assert.deepEqual(
        state.events.filter(event => order.includes(event)),
        order,
      );
      assert.deepEqual(state.migrations, [{ directory: userData, log: 'function' }]);
      assert.deepEqual(state.protocol, [['set', 'threatlint']]);
    },
  );

  it(
    'Scenario: Given a packaged start whose bundle carries org.json when it boots' +
      ' then it names that file to the Workbench before it requires server.js; a dev run never does',
    async t => {
      const { state, resources } = await started(t, { packaged: true, bundledOrg: true });
      const order = ['migrate-stores', 'env:THREATLINT_BUNDLED_ORG', 'require:server', 'listen'];
      assert.deepEqual(
        state.events.filter(event => order.includes(event)),
        order,
      );
      // What server.js could read at load already names the release's team library project.
      assert.equal(state.serverEnv.THREATLINT_BUNDLED_ORG, path.join(resources, 'org.json'));
      for (const options of [{ packaged: true }, { bundledOrg: true }]) {
        const other = await started(t, options);
        assert.equal(other.state.events.includes('env:THREATLINT_BUNDLED_ORG'), false);
        assert.equal(Object.hasOwn(other.state.serverEnv, 'THREATLINT_BUNDLED_ORG'), false);
      }
    },
  );

  it(
    'Scenario: Given a dev run when it boots' +
      ' then the stores are folded back when the 18 December build left folders in its userData' +
      " (the installed app's), or when THREATLINT_MIGRATE_STORES is exactly 1",
    async t => {
      for (const [value, folders, migrates] of [
        [undefined, [], false],
        ['0', [], false],
        ['true', [], false],
        ['1', [], true],
        [undefined, ['accounts'], true],
        [undefined, ['workbench.adopting'], true],
        // Only what that build leaves counts: the store itself, or another folder, does not.
        [undefined, ['workbench', 'workbench-before-sign-in-20261220T224900Z'], false],
      ]) {
        const env = value === undefined ? {} : { THREATLINT_MIGRATE_STORES: value };
        const label = `${value} ${folders.join(',')}`;
        const { state, userData } = await started(t, { env, userDataFolders: folders });
        assert.equal(state.events.includes('migrate-stores'), migrates, label);
        assert.equal(state.workbenchOptions.storageDir, localStore(userData), label);
      }
    },
  );

  it(
    'Scenario: Given the migration fails, rejects or names no store when the app starts' +
      ' then the Workbench still starts, on the folder that holds the data, with no start error',
    async t => {
      const adopting = userData => path.join(userData, 'workbench.adopting');
      for (const [options, expected] of [
        [
          {
            migration: userData => ({
              result: 'error',
              store: adopting(userData),
              adoptedFrom: null,
              notice: null,
            }),
          },
          adopting,
        ],
        [{ migration: userData => ({ result: 'error', store: localStore(userData) }) }, localStore],
        [{ migrationError: Object.assign(new Error('disk'), { code: 'EIO' }) }, localStore],
        [{ migration: () => ({ result: 'none' }) }, localStore],
        [{ migration: () => null }, localStore],
      ]) {
        // started() fails the scenario if "Threatlint could not start" is shown.
        const { state, userData } = await started(t, { packaged: true, ...options });
        await settle();
        assert.equal(state.workbenchOptions.storageDir, expected(userData));
        assert.equal(state.serverEnv.THREATLINT_STATE_DIR, expected(userData));
        assert.deepEqual(state.messageBoxes, []);
        assert.deepEqual(state.loaded, [ORIGIN]);
      }
    },
  );

  it(
    'Scenario: Given the Workbench page and the File menu' +
      ' then there is no account channel, no sign-out channel and no Sign Out item',
    async t => {
      const { state } = await started(t);
      assert.deepEqual(Object.keys(state.ipc).sort(), [
        'threatlint:select-findings',
        'threatlint:select-repository',
      ]);
      assert.doesNotMatch(JSON.stringify(state.menus), /sign/i);
    },
  );

  it(
    'Scenario: Given a sign-in answer link (an auth callback or a token) when it arrives,' +
      ' before or after start, by open-url or a second copy, then it is ignored and never logged',
    async t => {
      const code = 'code-only-in-this-test';
      const token = 'token-only-in-this-test';
      const links = [
        `threatlint://auth/callback?code=${code}&state=s1`,
        `threatlint://127.0.0.1/#access_token=${token}&refresh_token=${token}`,
      ];
      const fixture = await startMain(t);
      const { state, userData } = fixture;
      const deliver = () => {
        let prevented = 0;
        for (const link of links) {
          state.appHandlers['open-url']({ preventDefault: () => (prevented += 1) }, link);
          state.appHandlers['second-instance']({}, ['threatlint', link]);
        }
        return prevented;
      };
      // Before the window exists: nothing is kept for later.
      assert.equal(deliver(), 2);
      await state.run();
      await settle();
      // After start: still nothing.
      assert.equal(deliver(), 2);
      await settle();
      assert.deepEqual(state.messageBoxes, []);
      assert.deepEqual(state.errors, []);
      assert.deepEqual(state.dialogCalls, []);
      assert.deepEqual(state.external, []);
      const logFile = path.join(userData, 'updater.log');
      const logged = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';
      assert.equal(logged.includes(code), false);
      assert.equal(logged.includes(token), false);
    },
  );

  it(
    'Scenario: Given a dev run when it boots' +
      ' then it registers no link handler, and removes a dev registration only on macOS and Windows',
    async t => {
      const devRun = ['threatlint', '/opt/threatlint-dev/electron', [path.resolve('.')]];
      for (const [platform, registered, expected] of [
        [
          'darwin',
          true,
          [
            ['is', ...devRun],
            ['remove', ...devRun],
          ],
        ],
        [
          'win32',
          true,
          [
            ['is', ...devRun],
            ['remove', ...devRun],
          ],
        ],
        ['darwin', false, [['is', ...devRun]]],
        ['win32', false, [['is', ...devRun]]],
        // Electron cannot remove one on Linux: docs/profiles.md says how to reset it.
        ['linux', true, []],
      ]) {
        const { state } = await started(t, { platform, defaultProtocolClient: registered });
        const label = `${platform} registered=${registered}`;
        assert.deepEqual(plain(state.protocol), expected, label);
        assert.equal(state.events.includes('protocol:threatlint'), false, label);
      }
    },
  );

  it(
    'Scenario: Given window.open with a sign-in authorization URL' +
      ' then it is denied and never opened in the browser, while other https links still open',
    async t => {
      const { state } = await started(t);
      const open = state.windows[0].handlers.windowOpen;
      for (const url of [
        `${PROJECT}/auth/v1/authorize?provider=github&redirect_to=http://127.0.0.1:9/cb`,
        `${PROJECT}/auth/v1/%61uthorize?provider=github`,
        'https://github.com/login/oauth/authorize?client_id=Iv1.example&state=s1',
        'https://github.com/login?return_to=%2Flogin%2Foauth%2Fauthorize%3Fclient_id%3DIv1.example',
        'https://example.test/advisory',
      ]) {
        assert.deepEqual(plain(open({ url })), { action: 'deny' }, url);
      }
      assert.deepEqual(state.external, ['https://example.test/advisory']);
    },
  );

  it(
    'Scenario: Given parked account stores when the window opens' +
      ' then one notice names their folders over the window, and is recorded as shown',
    async t => {
      for (const signedOut of [true, false]) {
        const { state, userData } = await started(t, {
          packaged: true,
          migration: withNotice(signedOut),
        });
        await settle();
        assert.equal(state.messageBoxes.length, 1);
        const [box] = state.messageBoxes;
        assert.equal(box.title, 'Reports from the previous sign-in');
        assert.match(box.message, /^Reports you saved while signed in since 18 December are kept/);
        assert.equal(box.message.includes('Sign in to the team library again'), signedOut);
        assert.equal(box.detail, parked(userData).join('\n'));
        assert.deepEqual(plain(box.buttons), ['Show folder', 'OK']);
        assert.equal(box.cancelId, 1);
        assert.equal(state.messageBoxParents[0], state.windows[0]);
        assert.ok(state.events.indexOf('loadURL') < state.events.indexOf('messageBox'));
        assert.deepEqual(state.noticesShown, [{ directory: userData, folders: parked(userData) }]);
        assert.deepEqual(state.shownInFolder, [], 'OK opens nothing');
      }
    },
  );

  it(
    'Scenario: Given the parked-stores notice when Show folder is chosen' +
      ' then the one folder, or the accounts folder that holds several, is shown in the file manager',
    async t => {
      for (const [migration, shown] of [
        [withNotice(false), userData => path.join(userData, 'accounts')],
        [
          userData => ({
            result: 'parked',
            store: localStore(userData),
            adoptedFrom: null,
            notice: { folders: [parked(userData)[1]], signedOut: false },
          }),
          userData => parked(userData)[1],
        ],
      ]) {
        const { state, userData } = await started(t, {
          packaged: true,
          migration,
          messageBoxChoice: 0,
        });
        await settle();
        assert.deepEqual(state.shownInFolder, [shown(userData)]);
        assert.equal(state.noticesShown.length, 1);
      }
    },
  );

  it(
    'Scenario: Given a fold-back that could not finish this time when the window opens' +
      ' then the notice says the next start tries again, offers Show folder, and is not recorded as shown',
    async t => {
      for (const messageBoxChoice of [1, 0]) {
        const { state, userData } = await started(t, {
          packaged: true,
          messageBoxChoice,
          migration: dir => ({
            result: 'error',
            store: localStore(dir),
            adoptedFrom: null,
            notice: { folders: [parked(dir)[0]], signedOut: false, unfinished: true },
          }),
        });
        await settle();
        assert.equal(state.messageBoxes.length, 1);
        const [box] = state.messageBoxes;
        assert.equal(box.title, 'Reports from the previous sign-in');
        assert.match(box.message, /could not finish checking the reports/);
        assert.match(box.message, /tries again the next time it starts/);
        assert.doesNotMatch(box.message, /a folder Threatlint does not open/);
        assert.equal(box.detail, parked(userData)[0]);
        assert.deepEqual(plain(box.buttons), ['Show folder', 'OK']);
        assert.deepEqual(state.noticesShown, [], 'nothing was decided, so nothing is recorded');
        assert.deepEqual(state.shownInFolder, messageBoxChoice === 0 ? [parked(userData)[0]] : []);
      }
    },
  );

  it(
    'Scenario: Given a setup link that arrived before start and parked stores' +
      ' then the notice comes first and the setup question only after it',
    async t => {
      const fixture = await startMain(t, { packaged: true, migration: withNotice(false) });
      const { state } = fixture;
      state.appHandlers['open-url'](
        { preventDefault: () => {} },
        'threatlint://setup?c=AAAAAAAAAAAAAAAA',
      );
      await state.run();
      for (let i = 0; i < 5; i += 1) await settle();
      assert.deepEqual(
        state.messageBoxes.map(box => box.title),
        ['Reports from the previous sign-in', 'Set up Threatlint'],
      );
    },
  );
});

describe('Feature: a GitHub sign-in from the desktop opens only the Workbench’s own start link', () => {
  const settle = () => new Promise(resolve => setImmediate(resolve));
  const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';
  const START_ID = 'AbCdEfGhIjKlMnOpQrStUv';
  const startLink = `${ORIGIN}/auth/github/start/${START_ID}`;
  const sharedLibraryOf = state => state.workbenchOptions.integrations.sharedLibrary;
  const logOf = userData => {
    const file = path.join(userData, 'updater.log');
    return fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  };

  it(
    'Scenario: Given the Workbench’s own one-time start link, when the team library opens it,' +
      ' then the system browser opens exactly that link and the opener says it did',
    async t => {
      const { state } = await started(t);
      assert.equal(await sharedLibraryOf(state).openExternal(startLink), true);
      assert.deepEqual(state.external, [startLink]);
    },
  );

  it(
    'Scenario: Given any other link, the project’s own authorize URL among them, when the team' +
      ' library asks to open it, then nothing is opened, the opener says so, and the log never holds' +
      ' the link',
    async t => {
      const { state, userData } = await started(t);
      const refused = [
        `https://evil.example/auth/github/start/${START_ID}`,
        `${PROJECT}/auth/v1/authorize?provider=github&code_challenge=c&code_challenge_method=s256`,
        'https://github.com/login/oauth/authorize?client_id=Iv1.example&state=s1',
        `http://127.0.0.1:${PORT + 1}/auth/github/start/${START_ID}`,
        `http://127.0.0.1:${PORT}0/auth/github/start/${START_ID}`,
        `http://localhost:${PORT}/auth/github/start/${START_ID}`,
        `http://[::1]:${PORT}/auth/github/start/${START_ID}`,
        `https://127.0.0.1:${PORT}/auth/github/start/${START_ID}`,
        `http://user@127.0.0.1:${PORT}/auth/github/start/${START_ID}`,
        `${ORIGIN}/api/x`,
        `${ORIGIN}/auth/github/callback/${START_ID}`,
        `${ORIGIN}/auth/github/start/${START_ID.slice(1)}`,
        `${ORIGIN}/auth/github/start/${START_ID}x`,
        `${ORIGIN}/auth/github/start/${START_ID}/`,
        `${ORIGIN}/auth/github/start/${START_ID}?next=https://evil.example/`,
        `${ORIGIN}/auth/github/start/${START_ID}#x`,
        `${ORIGIN}/auth/github/start/${START_ID.slice(2)}%2F`,
        `${ORIGIN}/AUTH/GITHUB/START/${START_ID}`,
        `${ORIGIN}//auth/github/start/${START_ID}`,
        '',
        undefined,
        null,
        { href: startLink },
      ];
      for (const url of refused)
        assert.equal(await sharedLibraryOf(state).openExternal(url), false, String(url));
      assert.deepEqual(state.external, []);
      assert.equal(logOf(userData).includes(START_ID), false);
      assert.equal(logOf(userData).includes(new URL(PROJECT).host), false);
    },
  );

  it(
    'Scenario: Given the system browser cannot be opened, when the start link is opened, then the' +
      ' opener rejects, so the team library offers the link to copy instead',
    async t => {
      const { state } = await started(t);
      // shell.openExternal fails when no browser is registered for http links; the fake shell
      // records each link with state.external.push, so failing that fails the open.
      const failure = Object.assign(new Error('no application'), { code: 'ENOENT' });
      state.external.push = () => {
        throw failure;
      };
      await assert.rejects(sharedLibraryOf(state).openExternal(startLink), failure);
    },
  );

  it(
    'Scenario: Given a minimized window, when a sign-in returns from the browser and the team library' +
      ' asks for focus, then the window is restored, shown and focused, and on macOS the app takes the' +
      ' focus from the browser',
    async t => {
      for (const [platform, minimized, calls, appFocus] of [
        ['linux', true, ['restore', 'show', 'focus'], []],
        ['win32', false, ['show', 'focus'], []],
        ['darwin', true, ['restore', 'show', 'focus'], [{ steal: true }]],
      ]) {
        const { state } = await started(t, { platform });
        state.minimized = minimized;
        state.windowCalls.length = 0;
        sharedLibraryOf(state).focus();
        assert.deepEqual(state.windowCalls, calls, platform);
        assert.deepEqual(plain(state.appFocus), appFocus, platform);
        assert.equal(state.windows.length, 1, platform);
      }
    },
  );

  it(
    'Scenario: Given macOS with its window closed, when a sign-in asks for focus, then a window opens' +
      ' with the launch cookie set before it loads, as clicking the Dock icon does',
    async t => {
      const { state } = await started(t, { platform: 'darwin' });
      state.windows[0].handlers.closed();
      sharedLibraryOf(state).focus();
      await settle();
      assert.equal(state.windows.length, 2);
      assert.deepEqual(
        state.events.filter(name => name === 'cookie:set' || name === 'loadURL'),
        ['cookie:set', 'loadURL', 'cookie:set', 'loadURL'],
      );
      assert.deepEqual(plain(state.appFocus), [{ steal: true }]);
    },
  );

  it(
    'Scenario: Given what the store migration says about the store, when the Workbench is created,' +
      ' then the team library is told the folder it was adopted from, also when that is not known,' +
      ' and nothing when the migration was skipped, failed or named no store',
    async t => {
      const adopted = 'a'.repeat(32);
      for (const [label, options, expected] of [
        [
          'adopted',
          {
            packaged: true,
            migration: userData => ({
              result: 'adopted',
              store: localStore(userData),
              adoptedFrom: adopted,
              notice: null,
            }),
          },
          adopted,
        ],
        [
          'an unfinished fold-back of an unknown folder',
          {
            packaged: true,
            migration: userData => ({
              result: 'error',
              store: path.join(userData, 'workbench.adopting'),
              adoptedFrom: 'unknown',
              notice: null,
            }),
          },
          'unknown',
        ],
        ['nothing adopted', { packaged: true }, null],
        ['a dev run that skips the migration', {}, null],
        [
          'a migration that rejects',
          { packaged: true, migrationError: Object.assign(new Error('disk'), { code: 'EIO' }) },
          null,
        ],
        [
          'a migration that names no store',
          { packaged: true, migration: () => ({ result: 'adopted', adoptedFrom: adopted }) },
          null,
        ],
        [
          'an answer without adoptedFrom',
          {
            packaged: true,
            migration: userData => ({ result: 'error', store: localStore(userData) }),
          },
          null,
        ],
      ]) {
        const { state } = await started(t, options);
        assert.equal(sharedLibraryOf(state).adoptedFrom, expected, label);
      }
    },
  );
});

describe('Feature: desktop policy against hostile URLs', () => {
  // Look-alike hosts, userinfo, another port or scheme, and data:, file: and javascript: URLs.
  const hostile = [
    `http://127.0.0.1:${PORT}.evil.test/`,
    `http://user@127.0.0.1:${PORT}/`,
    `http://127.0.0.1:${PORT}@evil.test/`,
    `http://127.0.0.1:${PORT + 1}/`,
    `http://127.0.0.1:${PORT}0/`,
    `https://127.0.0.1:${PORT}/`,
    `http://[::1]:${PORT}/`,
    'data:text/html,<script>alert(1)</script>',
    'file:///etc/passwd',
    'file:///C:/Windows/win.ini',
    'javascript:alert(1)',
  ];

  it('Scenario: Given a hostile URL when the page navigates then it is prevented', async t => {
    const { state } = await started(t);
    for (const url of hostile) {
      let blocked = false;
      const event = {
        preventDefault: () => {
          blocked = true;
        },
      };
      state.windows[0].handlers['will-navigate'](event, url);
      assert.equal(blocked, true, url);
    }
  });

  it(
    'Scenario: Given a hostile report link when window.open is called' +
      ' then nothing downloads and only https leaves via the OS browser',
    async t => {
      const { state } = await started(t);
      const open = state.windows[0].handlers.windowOpen;
      const links = hostile.map(url => (url.endsWith('/') ? `${url}api/report/abc/download` : url));
      for (const url of links) {
        assert.deepEqual(plain(open({ url })), { action: 'deny' }, url);
      }
      assert.deepEqual(state.downloads, []);
      assert.deepEqual(
        state.external,
        links.filter(url => url.startsWith('https://')),
      );
    },
  );

  it('Scenario: Given a hostile URL when the session sees the request then it is cancelled', async t => {
    const { state } = await started(t);
    const sockets = [
      `ws://127.0.0.1:${PORT}.evil.test/socket`,
      `ws://user@127.0.0.1:${PORT}/socket`,
      `ws://127.0.0.1:${PORT}@evil.test/socket`,
      `ws://127.0.0.1:${PORT + 1}/socket`,
      `ws://127.0.0.1:${PORT}`,
    ];
    for (const url of [...hostile, ...sockets]) {
      const answers = [];
      state.beforeRequest[0]({ url }, answer => answers.push(answer));
      assert.deepEqual(plain(answers), [{ cancel: true }], url);
    }
  });

  it('Scenario: Given a hostile origin or the Workbench origin itself when a permission is requested or checked then it is denied', async t => {
    const { state } = await started(t);
    for (const requestingOrigin of [...hostile, ORIGIN, `${ORIGIN}/`]) {
      const answers = [];
      const details = { requestingUrl: requestingOrigin };
      state.permissionRequest[0]({}, 'media', granted => answers.push(granted), details);
      assert.deepEqual(answers, [false], requestingOrigin);
      assert.equal(state.permissionCheck[0]({}, 'media', requestingOrigin, {}), false);
    }
  });

  it(
    'Scenario: Given a main frame on a hostile URL when it invokes IPC' +
      ' then it is refused before any dialog',
    async t => {
      const { state } = await started(t);
      for (const channel of ['threatlint:select-repository', 'threatlint:select-findings']) {
        for (const url of hostile) {
          const event = trustedEvent(state.windows[0], url);
          await assert.rejects(state.ipc[channel](event), { message: 'Untrusted desktop request' });
        }
      }
      assert.deepEqual(state.dialogCalls, []);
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
      // Each event is built just before it is sent: trustedEvent sets the one main frame's URL, so
      // events built up front would all carry the last URL.
      const untrusted = [
        [
          'another webContents',
          () => ({ sender: otherContents, senderFrame: otherContents.mainFrame }),
        ],
        ['a subframe', () => ({ sender: window.webContents, senderFrame: subframe })],
        ...[
          'https://example.test/',
          `http://127.0.0.1:${PORT}0/`,
          `http://127.0.0.1:${PORT}@evil.test/`,
          `http://user@127.0.0.1:${PORT}/`,
          ORIGIN,
        ].map(url => [url, () => trustedEvent(window, url)]),
      ];
      for (const channel of channels) {
        for (const [name, build] of untrusted) {
          await assert.rejects(
            state.ipc[channel](build()),
            { message: 'Untrusted desktop request' },
            `${channel} from ${name}`,
          );
        }
      }
      assert.deepEqual(state.dialogCalls, []);
    },
  );

  it(
    'Scenario: Given an IPC event without a sender frame when it arrives' +
      ' then it is refused before any dialog',
    async t => {
      const { state } = await started(t);
      const window = state.windows[0];
      // The window's main frame is on the trusted page, so only the missing sender frame can refuse.
      window.webContents.mainFrame.url = `${ORIGIN}/index.html`;
      const otherContents = { mainFrame: { url: `${ORIGIN}/` } };
      const frameless = [
        { sender: window.webContents, senderFrame: null },
        { sender: otherContents, senderFrame: null },
      ];
      for (const channel of channels) {
        for (const event of frameless) {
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

describe("Feature: the desktop's per-launch secret", () => {
  const settle = () => new Promise(resolve => setImmediate(resolve));
  const secretOf = state => state.workbenchOptions.launchSecret;

  it(
    'Scenario: Given a dev or packaged start when the window loads' +
      ' then the Workbench was created with a new random secret, and the window presents it as an' +
      ' httpOnly, sameSite strict session cookie set before the first load',
    async t => {
      const secrets = new Set();
      for (const packaged of [false, true]) {
        const { state } = await started(t, { packaged });
        const secret = secretOf(state);
        assert.match(secret, /^[A-Za-z0-9_-]{43}$/);
        secrets.add(secret);
        const at = name => state.events.indexOf(name);
        const order = state.events.join(', ');
        assert.ok(at('listen') < at('cookie:set'), order);
        assert.ok(at('window') < at('cookie:set'), order);
        assert.ok(at('cookie:set') < at('loadURL'), order);
        assert.deepEqual(plain(state.cookies), [
          {
            url: ORIGIN,
            path: '/',
            name: 'threatlint_launch',
            value: secret,
            httpOnly: true,
            sameSite: 'strict',
          },
        ]);
        // A session cookie: with no expirationDate, Electron never writes it to <userData>/Cookies.
        assert.equal(Object.hasOwn(state.cookies[0], 'expirationDate'), false);
      }
      assert.equal(secrets.size, 2, 'each start makes its own secret');
    },
  );

  it(
    'Scenario: Given a started desktop when its environment is read' +
      ' then the launch secret is in no environment variable, so no tool the Workbench starts inherits it',
    async t => {
      const { state, fakeProcess } = await started(t, { packaged: true });
      const secret = secretOf(state);
      for (const env of [state.serverEnv, fakeProcess.env]) {
        for (const [name, value] of Object.entries(env))
          assert.equal(String(value).includes(secret), false, name);
      }
    },
  );

  it(
    'Scenario: Given macOS activate when the window is reopened' +
      ' then the same secret is set as the cookie again before the new window loads',
    async t => {
      const { state } = await started(t, { platform: 'darwin' });
      state.windows[0].handlers.closed();
      state.appHandlers.activate();
      await settle();
      assert.equal(state.cookies.length, 2);
      assert.equal(state.cookies[1].value, secretOf(state));
      assert.deepEqual(
        state.events.filter(name => name === 'cookie:set' || name === 'loadURL'),
        ['cookie:set', 'loadURL', 'cookie:set', 'loadURL'],
      );
    },
  );

  it(
    'Scenario: Given window.open of a report download' +
      ' then the main process downloads it with the X-Threatlint-Launch header, so it never depends on' +
      ' the cookie reaching a download no page started',
    async t => {
      const { state } = await started(t);
      state.windows[0].handlers.windowOpen({ url: `${ORIGIN}/api/report/abc/download` });
      assert.deepEqual(state.downloads, [`${ORIGIN}/api/report/abc/download`]);
      assert.deepEqual(plain(state.downloadOptions), [
        { headers: { 'X-Threatlint-Launch': secretOf(state) } },
      ]);
    },
  );

  it(
    'Scenario: Given a setup link the person confirms' +
      ' then the main process posts it to the Workbench with the X-Threatlint-Launch header',
    async t => {
      const { state } = await started(t, { messageBoxChoice: 0 });
      state.appHandlers['open-url'](
        { preventDefault: () => {} },
        'threatlint://setup?c=AAAAAAAAAAAAAAAA',
      );
      for (let i = 0; i < 5; i += 1) await settle();
      assert.deepEqual(
        state.messageBoxes.map(box => box.title),
        ['Set up Threatlint'],
      );
      assert.equal(state.fetches.length, 1);
      const [{ url, init }] = state.fetches;
      assert.equal(url, `${ORIGIN}/api/aws/setup`);
      assert.equal(init.method, 'POST');
      assert.equal(init.headers['X-Threatlint-Launch'], secretOf(state));
      assert.equal(init.headers['Content-Type'], 'application/json');
    },
  );
});
