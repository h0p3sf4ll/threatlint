'use strict';

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const {
  app,
  BrowserWindow,
  dialog,
  ipcMain,
  Menu,
  shell,
  session,
  safeStorage,
} = require('electron');
const path = require('node:path');
const fs = require('node:fs/promises');
const { watch, readFileSync, appendFileSync } = require('node:fs');
const { createSplash, updateOnLaunch } = require('./updater.cjs');
const { adoptUserPath } = require('./user-path.cjs');
const { findSetupLink } = require('./setup-link.cjs');
const { clearAssetCaches } = require('./update-source.cjs');
const {
  withinOrigin,
  signInUrl,
  FINDINGS_EXTENSIONS,
  FINDINGS_MAX_BYTES,
  FINDINGS_NAME,
} = require('./security-policy.cjs');

let mainWindow;
let workbench;
let origin;
let quitting = false;
let splash;
// A threatlint://setup link that arrived before the window existed.
let pendingSetupLink = findSetupLink(process.argv);
// True once adoptUserPath has read the login shell's PATH (macOS and Linux only).
let loginShellAnswered = false;

function log(line) {
  try {
    appendFileSync(
      path.join(app.getPath('userData'), 'updater.log'),
      `${new Date().toISOString()} ${line}\n`,
    );
  } catch {
    /* logging is best effort */
  }
}

// Packaged builds carry the stamp written by scripts/desktop-sync.cjs; dev runs use live source.
function buildInfo() {
  if (!app.isPackaged) return { fingerprint: 'source', commit: 'live', version: app.getVersion() };
  try {
    return JSON.parse(readFileSync(path.join(process.resourcesPath, 'build-info.json'), 'utf8'));
  } catch {
    return { fingerprint: 'unstamped', commit: 'unknown', version: app.getVersion() };
  }
}

// desktop:dev reloads the UI when public/ changes and relaunches when the runner code changes,
// so the desktop window always shows the current shared code.
function watchSources() {
  const root = path.resolve(__dirname, '..');
  let timer;
  const schedule = action => {
    clearTimeout(timer);
    timer = setTimeout(action, 150);
  };
  watch(path.join(root, 'public'), { recursive: true }, () =>
    schedule(() => mainWindow?.webContents.reloadIgnoringCache()),
  );
  for (const target of ['lib', 'server.js', 'desktop']) {
    watch(path.join(root, target), { recursive: true }, () =>
      schedule(() => {
        app.relaunch();
        quitting = true;
        workbench.close().finally(() => app.exit(0));
      }),
    );
  }
}

function trustedFrame(event) {
  if (
    !mainWindow ||
    event.sender !== mainWindow.webContents ||
    event.senderFrame !== event.sender.mainFrame ||
    !withinOrigin(event.senderFrame.url, origin)
  )
    throw new Error('Untrusted desktop request');
}

async function createWindow() {
  mainWindow = new BrowserWindow({
    title: 'Threatlint',
    width: 1500,
    height: 980,
    minWidth: 940,
    minHeight: 680,
    backgroundColor: '#101617',
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      devTools: !app.isPackaged,
    },
  });
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    // Only downloads from our own server or an explicit HTTPS link can leave the renderer.
    if (url.startsWith(`${origin}/api/report/`)) mainWindow.webContents.downloadURL(url);
    else if (url.startsWith('https://')) shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!withinOrigin(url, origin)) event.preventDefault();
  });
  mainWindow.webContents.on('will-attach-webview', event => event.preventDefault());
  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
    splash?.close();
    splash = null;
  });
  mainWindow.on('closed', () => {
    mainWindow = null;
  });
  await mainWindow.loadURL(origin);
}

/**
 * The Workbench's secret box: the operating system's keychain (safeStorage) seals the sign-in tokens
 * it keeps (the Team library's in <storageDir>/shared-library.json, the sign-in to Threatlint on
 * the web's in <storageDir>/organization-sign-in.json). Offered only when asynchronous encryption is
 * available and, on Linux, backed by a real keyring: basic_text uses a key built into Chromium, and
 * unknown means no keyring was chosen. Otherwise null, and the Workbench keeps the file plain at mode
 * 0600. A decryption whose key has rotated answers { text, reEncrypt: true }, so the Workbench seals
 * the tokens again under the new key.
 */
async function secretBox() {
  try {
    if (!(await safeStorage.isAsyncEncryptionAvailable())) return null;
    if (
      process.platform === 'linux' &&
      ['basic_text', 'unknown'].includes(safeStorage.getSelectedStorageBackend())
    )
      return null;
  } catch {
    return null;
  }
  return {
    encrypt: async text => (await safeStorage.encryptStringAsync(text)).toString('base64'),
    decrypt: async sealed => {
      const { result, shouldReEncrypt } = await safeStorage.decryptStringAsync(
        Buffer.from(sealed, 'base64'),
      );
      return shouldReEncrypt ? { text: result, reEncrypt: true } : result;
    },
  };
}

/** Opens the Auth0 authorize URL of tenantHost in the default browser; refuses any other URL. */
async function openSignInUrl(url, tenantHost) {
  if (!signInUrl(url, tenantHost)) throw new Error('Refused to open a sign-in page');
  await shell.openExternal(url);
}

// The boot stages below run once, in this order, from the whenReady handler.

async function startWorkbench() {
  if (app.isPackaged) {
    process.env.THREATLINT_DATA_DIR = path.join(process.resourcesPath, 'data');
    // Python runs from the bundle. Keep generated bytecode out of signed resources.
    process.env.PYTHONDONTWRITEBYTECODE = '1';
  }
  // The factory below owns the desktop store; the default exported server stays unbound.
  process.env.THREATLINT_STATE_DIR = path.join(app.getPath('userData'), 'workbench');
  process.env.THREATLINT_BUILD_INFO = JSON.stringify(buildInfo());
  // The login shell's PATH is already adopted, so createWorkbench must not start the shell a second
  // time; when the desktop's probe failed or timed out, the Workbench still tries its own.
  if (loginShellAnswered)
    require('../lib/system-env.cjs').extendPath(process.env, process.platform, {
      loginShell: false,
    });
  const { createWorkbench } = require('../server.js');
  // A company installer can carry its own sign-in settings (resources/org.json, no secrets).
  const bundledOrg = path.join(process.resourcesPath || '', 'org.json');
  if (app.isPackaged && require('node:fs').existsSync(bundledOrg))
    process.env.THREATLINT_BUNDLED_ORG = bundledOrg;
  const box = await secretBox();
  workbench = createWorkbench({
    storageDir: process.env.THREATLINT_STATE_DIR,
    // The company sign-in page opens in a private window of the default browser; never a normal one.
    integrations: {
      awsParameters: {
        openUrl: url => require('../lib/private-browser.cjs').createPrivateBrowser().open(url),
      },
      ...(box ? { sharedLibrary: { secretBox: box } } : {}),
      // Signing in to Threatlint on the web opens the tenant's authorize page in the default browser,
      // which keeps the person's existing sign-in; nothing else may be opened through it.
      organizationSignIn: { openUrl: openSignInUrl, ...(box ? { secretBox: box } : {}) },
    },
  });
  await new Promise((resolve, reject) => {
    workbench.server.once('error', reject);
    workbench.server.listen(0, '127.0.0.1', resolve);
  });
  origin = `http://127.0.0.1:${workbench.server.address().port}`;
}

/**
 * threatlint://setup?c=… from a link or the command line. A link from a web page must never silently
 * point the app at another sign-in portal, so the person confirms the portal before anything is saved.
 */
async function applySetupLink(link) {
  if (!link || !mainWindow || !origin) {
    if (link) pendingSetupLink = link;
    return;
  }
  const { parseSetupCode } = require('../lib/org-config.cjs');
  const { FIELDS } = require('../lib/aws-parameters.cjs');
  let settings;
  try {
    settings = parseSetupCode(
      link,
      FIELDS.map(field => field.key),
    );
  } catch (error) {
    dialog.showErrorBox('Threatlint setup link', error.message);
    return;
  }
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.focus();
  const { response } = await dialog.showMessageBox(mainWindow, {
    type: 'question',
    title: 'Set up Threatlint',
    message: 'Use this company setup?',
    detail: `Sign-in portal: ${settings.awsStartUrl}\nRegion: ${settings.awsSsoRegion}\n\nOnly continue if your administrator sent you this link. It holds no passwords.`,
    buttons: ['Use this setup', 'Cancel'],
    defaultId: 1,
    cancelId: 1,
  });
  if (response !== 0) return;
  try {
    const result = await fetch(`${origin}/api/aws/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: link }),
    });
    if (!result.ok)
      throw new Error((await result.json().catch(() => ({}))).error || 'Setup failed.');
    mainWindow.webContents.reload();
  } catch (error) {
    dialog.showErrorBox('Threatlint setup link', error.message);
  }
}

function lockDownDefaultSession() {
  session.defaultSession.setPermissionRequestHandler((_contents, _permission, callback) =>
    callback(false),
  );
  session.defaultSession.setPermissionCheckHandler(() => false);
  // Renderer code and external report content cannot make outbound requests.
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => {
    const local =
      withinOrigin(details.url, origin) ||
      withinOrigin(details.url, origin.replace('http:', 'ws:'));
    callback({ cancel: !local });
  });
}

function registerIpc() {
  ipcMain.handle('threatlint:select-repository', async event => {
    trustedFrame(event);
    const result = await dialog.showOpenDialog(mainWindow, {
      title: 'Choose a repository to review',
      properties: ['openDirectory'],
    });
    return result.canceled ? null : result.filePaths[0];
  });
  ipcMain.handle('threatlint:select-findings', async event => {
    trustedFrame(event);
    const result = await dialog.showOpenDialog(mainWindow, {
      title: 'Attach scanner findings',
      properties: ['openFile'],
      filters: [{ name: 'Security findings', extensions: [...FINDINGS_EXTENSIONS] }],
    });
    if (result.canceled) return null;
    const filename = result.filePaths[0];
    // The name check comes first, so a refused file is never stat-ed or read.
    if (!FINDINGS_NAME.test(filename)) throw new Error('Unsupported findings file');
    const stats = await fs.stat(filename);
    if (!stats.isFile() || stats.size > FINDINGS_MAX_BYTES)
      throw new Error('Choose a findings file smaller than 5 MB');
    return { name: path.basename(filename), content: await fs.readFile(filename, 'utf8') };
  });
}

function installMenu() {
  Menu.setApplicationMenu(
    Menu.buildFromTemplate([
      ...(process.platform === 'darwin' ? [{ role: 'appMenu' }] : []),
      {
        label: 'File',
        submenu: [
          {
            label: 'Choose Repository…',
            accelerator: 'CmdOrCtrl+O',
            click: () => mainWindow?.webContents.send('threatlint:choose-repository'),
          },
          { role: 'close' },
        ],
      },
      { role: 'editMenu' },
      { role: 'viewMenu' },
      { role: 'windowMenu' },
    ]),
  );
}

if (!app.requestSingleInstanceLock()) app.quit();
else {
  // Windows and Linux hand a clicked link to a second copy; macOS raises open-url (before ready).
  app.on('open-url', (event, url) => {
    event.preventDefault();
    void applySetupLink(findSetupLink([url]));
  });
  app.on('second-instance', (_event, argv) => {
    void applySetupLink(findSetupLink(argv));
    if (!mainWindow) return;
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  });
  app
    .whenReady()
    .then(async () => {
      splash = createSplash();
      // The PATH probe below and the Workbench's first require block this process for seconds on a cold
      // start, and the splash cannot draw its first frame while they run: let it draw first.
      await splash.painted;
      // Launched from Finder or the Dock, the app has a bare PATH; take the user's so Python, Semgrep, git, and node resolve.
      adoptUserPath({
        onLoginShell: found => {
          loginShellAnswered = found !== '';
        },
      });
      log(`PATH adopted for tools (${process.env.PATH.split(path.delimiter).length} entries).`);
      if (app.isPackaged) {
        await updateOnLaunch(buildInfo(), splash, log).catch(error => {
          log(`Update failed: ${error.stack || error.message}`);
          dialog.showErrorBox(
            'Threatlint could not update',
            `${error.message}\n\nStarting the installed build. Details: ${path.join(app.getPath('userData'), 'updater.log')}`,
          );
        });
      }
      splash.status('Starting workbench…', buildInfo().commit);
      // A fresh build must never render assets the previous build left in the HTTP cache.
      await clearAssetCaches(session.defaultSession);
      log('Cleared HTTP, JavaScript, service worker, CacheStorage, and shader caches.');
      await startWorkbench();
      lockDownDefaultSession();
      registerIpc();
      installMenu();
      await createWindow();
      // Register as the handler for threatlint:// links; a dev run would register the bare Electron binary.
      if (app.isPackaged) app.setAsDefaultProtocolClient('threatlint');
      if (pendingSetupLink) {
        const link = pendingSetupLink;
        pendingSetupLink = null;
        void applySetupLink(link);
      }
      if (!app.isPackaged && process.env.THREATLINT_DESKTOP_WATCH === '1') watchSources();
      app.on('activate', () => {
        if (!mainWindow)
          createWindow().catch(error =>
            dialog.showErrorBox('Could not open Threatlint', error.message),
          );
      });
    })
    .catch(error => {
      dialog.showErrorBox('Threatlint could not start', error.message);
      app.quit();
    });
  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
  app.on('before-quit', event => {
    if (quitting || !workbench) return;
    event.preventDefault();
    quitting = true;
    workbench.close().finally(() => app.quit());
  });
}
