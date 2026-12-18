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
// The verified account the fake sign-in answers with (account.cjs is specified in desktop-account.test.cjs).
const USER = Object.freeze({ id: 'a'.repeat(32), email: 'dev@example.test', displayName: 'Dev' });
// Each signed-in account's own Workbench store.
const accountStore = userData => path.join(userData, 'accounts', USER.id, 'workbench');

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
    downloadURL: url => state.downloads.push(url),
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
    show: () => state.events.push('show'),
    isMinimized: () => false,
    restore: () => {},
    focus: () => {},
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
    // The account kept from the last launch (null: none), and what a fresh sign-in answers.
    keptAccount = USER,
    signedIn = USER,
    // The buttons chosen in each sign-in message box, in order (default: the first provider).
    signInChoices = [],
    // What copying the pre-sign-in data to the account throws, if anything.
    adoptError = null,
  } = {},
) {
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
    listenError,
    menus: [],
    serverOnce: [],
    splashCloses: 0,
    extendPath: [],
    safeStorage: [],
    accountOptions: null,
    messageBoxes: [],
    callbacks: [],
  };
  const fakeAccount = {
    providers: [
      { provider: 'github', label: 'Sign in with GitHub' },
      { provider: 'sso', label: 'Sign in with company SSO' },
    ],
    resume: async () => {
      state.events.push('account:resume');
      return keptAccount;
    },
    signIn: async provider => {
      state.events.push(`account:signIn:${provider}`);
      if (signedIn instanceof Error) throw signedIn;
      return signedIn;
    },
    receiveCallback: link => {
      state.callbacks.push(link);
      return true;
    },
    cancel: () => state.events.push('account:cancel'),
    get user() {
      return keptAccount || signedIn;
    },
    signOut: async () => state.events.push('account:signOut'),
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
  };
  const electron = {
    app: {
      isPackaged: packaged,
      getPath: () => userData,
      getVersion: () => '0.0.0-test',
      requestSingleInstanceLock: () => true,
      setAsDefaultProtocolClient: scheme => state.events.push(`protocol:${scheme}`),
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
      showMessageBox: async (...args) => {
        const options = args.at(-1);
        state.messageBoxes.push(options);
        // The wait box stays open until main.cjs closes it with its signal, and takes no choice.
        if (options.signal) {
          await new Promise(resolve =>
            options.signal.addEventListener('abort', resolve, { once: true }),
          );
          return { response: 0 };
        }
        // Past the scripted choices, Quit: a sign-in loop in main.cjs can never spin here.
        return { response: signInChoices.length ? signInChoices.shift() : options.cancelId };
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
    shell: { openExternal: url => state.external.push(url) },
    session: { defaultSession },
    safeStorage,
  };
  const fakeProcess = {
    platform,
    env: { PATH: ['bin-a', 'bin-b'].join(path.delimiter), ...env },
    resourcesPath: resources,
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
    close: async () => {
      state.events.push('workbench:close');
    },
  };
  const stubs = {
    // Inert here: its effect is on the real process (tests/program-search.test.cjs).
    '../lib/program-search.cjs': {},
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
    './account.cjs': {
      findAuthCallback: require('../desktop/account.cjs').findAuthCallback,
      accountStore: require('../desktop/account.cjs').accountStore,
      adoptLocalData: async (directory, id) => {
        state.events.push('adoptLocalData');
        state.adopted = { directory, id };
        if (adoptError) throw adoptError;
        return true;
      },
      desktopConfiguration: env => ({ env: env === fakeProcess.env }),
      createDesktopAccount: options => {
        state.events.push('account');
        state.accountOptions = options;
        return fakeAccount;
      },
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
    AbortController,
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
      assert.equal(state.ipcCount, 4);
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
        state.events.filter(event => event === 'listen' || event === 'sealSecrets'),
        ['listen', 'sealSecrets'],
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
      assert.equal(state.serverEnv.THREATLINT_STATE_DIR, accountStore(userData));
      assert.equal(state.serverEnv.THREATLINT_DATA_DIR, path.join(resources, 'data'));
      assert.equal(state.serverEnv.PYTHONDONTWRITEBYTECODE, '1');
      assert.deepEqual(JSON.parse(state.serverEnv.THREATLINT_BUILD_INFO), stamp);
      const expected = {
        storageDir: accountStore(userData),
        integrations: { awsLogin: {}, sharedLibrary: { secretBox: {} } },
      };
      assert.equal(typeof state.workbenchOptions.integrations.awsLogin.openUrl, 'function');
      assert.deepEqual(plain(state.workbenchOptions), expected);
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
      ' when the Workbench is created then no secret box is passed and the file stays plain at 0600',
    async t => {
      for (const options of [
        { platform: 'darwin', encryption: { available: false } },
        { platform: 'win32', encryption: { available: false } },
        { platform: 'linux', encryption: { available: true, backend: 'basic_text' } },
        { platform: 'linux', encryption: { available: true, backend: 'unknown' } },
      ]) {
        const { state } = await started(t, options);
        assert.equal(
          Object.hasOwn(state.workbenchOptions.integrations, 'sharedLibrary'),
          false,
          JSON.stringify(options),
        );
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
      assert.equal(state.serverEnv.THREATLINT_STATE_DIR, accountStore(userData));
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
        submenu: [
          { ...choose, accelerator: 'CmdOrCtrl+O' },
          { label: 'Sign Out' },
          { role: 'close' },
        ],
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

describe('Feature: desktop sign-in before the Workbench', () => {
  const signInBoxes = state => state.messageBoxes.filter(box => box.buttons?.includes('Quit'));

  it(
    'Scenario: Given an account kept from the last launch when the app starts' +
      ' then no sign-in is asked and the Workbench opens in that account’s store',
    async t => {
      const { state, userData } = await started(t);
      assert.deepEqual(state.messageBoxes, []);
      const order = ['protocol:threatlint', 'account', 'account:resume', 'listen'];
      assert.deepEqual(
        state.events.filter(event => order.includes(event)),
        order,
      );
      assert.equal(state.accountOptions.userData, userData);
      assert.equal(typeof state.accountOptions.secretBox.encrypt, 'function');
      assert.deepEqual(plain(state.accountOptions.configuration), { env: true });
      assert.equal(state.workbenchOptions.storageDir, accountStore(userData));
      assert.deepEqual(state.adopted, { directory: userData, id: USER.id });
      assert.ok(state.events.indexOf('adoptLocalData') < state.events.indexOf('require:server'));
    },
  );

  it(
    'Scenario: Given the local data cannot be copied when the Workbench starts' +
      ' then it still starts, in the account’s own store',
    async t => {
      const { state, userData } = await started(t, { adoptError: new Error('disk full') });
      assert.equal(state.workbenchOptions.storageDir, accountStore(userData));
      assert.deepEqual(state.listen, [[0, '127.0.0.1']]);
    },
  );

  it(
    'Scenario: Given no kept account when a provider is chosen' +
      ' then it signs in through the browser and the wait box closes',
    async t => {
      const { state, userData } = await started(t, { keptAccount: null, signInChoices: [1] });
      const [box] = signInBoxes(state);
      assert.deepEqual(plain(box.buttons), [
        'Sign in with GitHub',
        'Sign in with company SSO',
        'Quit',
      ]);
      assert.equal(box.cancelId, 2);
      assert.ok(state.events.includes('account:signIn:sso'));
      const wait = state.messageBoxes.find(options => options.signal);
      assert.equal(wait.signal.aborted, true);
      assert.ok(!state.events.includes('account:cancel'));
      assert.equal(state.workbenchOptions.storageDir, accountStore(userData));
    },
  );

  it(
    'Scenario: Given no kept account when Quit is chosen' +
      ' then the Workbench never starts and the app quits',
    async t => {
      const { state } = await started(t, { keptAccount: null, signInChoices: [2] });
      assert.ok(state.events.includes('quit'));
      assert.deepEqual(state.listen, []);
      assert.equal(state.workbenchOptions, null);
      assert.equal(state.windows.length, 0);
    },
  );

  it(
    'Scenario: Given a refused sign-in when it fails' +
      ' then the reason is shown and the sign-in is offered again',
    async t => {
      const refused = Object.assign(new Error('Use GitHub, Apple, or an approved SSO.'), {
        signIn: true,
      });
      // GitHub (refused), OK on the warning, then Quit.
      const { state } = await started(t, {
        keptAccount: null,
        signedIn: refused,
        signInChoices: [0, 0, 2],
      });
      assert.equal(signInBoxes(state).length, 2);
      assert.ok(state.messageBoxes.some(box => box.message === refused.message));
      assert.ok(state.events.includes('quit'));
      assert.deepEqual(state.listen, []);
    },
  );

  it(
    'Scenario: Given a threatlint://auth/callback link when it arrives' +
      ' then it goes to the sign-in, never to the setup link',
    async t => {
      const { state } = await started(t);
      const link = 'threatlint://auth/callback?code=abc&state=xyz';
      state.appHandlers['second-instance']({}, ['threatlint', link]);
      let prevented = false;
      state.appHandlers['open-url']({ preventDefault: () => (prevented = true) }, link);
      assert.deepEqual(state.callbacks, [link, link]);
      assert.equal(prevented, true);
      assert.deepEqual(state.dialogCalls, []);
    },
  );

  it(
    'Scenario: Given the Workbench page when it asks for the account or signs out' +
      ' then only the trusted frame is answered and sign-out starts again at the sign-in',
    async t => {
      const { state } = await started(t);
      const window = state.windows[0];
      assert.deepEqual(plain(await state.ipc['threatlint:account'](trustedEvent(window))), {
        email: USER.email,
        displayName: USER.displayName,
      });
      assert.throws(
        () => state.ipc['threatlint:account'](trustedEvent(window, 'https://evil.test/')),
        /Untrusted desktop request/,
      );
      await state.ipc['threatlint:sign-out'](trustedEvent(window));
      const order = ['account:signOut', 'relaunch', 'workbench:close', 'exit'];
      assert.deepEqual(
        state.events.filter(event => order.includes(event)),
        order,
      );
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
