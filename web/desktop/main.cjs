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
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const { watch, readFileSync, appendFileSync } = require('node:fs');
const { createSplash, updateOnLaunch } = require('./updater.cjs');
const { adoptUserPath } = require('./user-path.cjs');
const { findSetupLink } = require('./setup-link.cjs');
const {
  migrateDesktopStores,
  markNoticeShown,
  olderStoresPresent,
} = require('./store-migration.cjs');
const { clearAssetCaches } = require('./update-source.cjs');
const {
  withinOrigin,
  isSignInUrl,
  isStartLink,
  FINDINGS_EXTENSIONS,
  FINDINGS_MAX_BYTES,
  FINDINGS_NAME,
} = require('./security-policy.cjs');

let mainWindow;
let workbench;
let origin;
// This launch's secret (lib/launch-secret.cjs): the window presents it as a session cookie and the
// main process as a header. It lives only in this process's memory, never in process.env.
let launchSecret;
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
    // Only downloads from our own server or an explicit HTTPS link can leave the renderer, and never
    // a sign-in link (security-policy.cjs isSignInUrl).
    // The main process starts this download, with no page as its initiator, so it carries the launch
    // secret as the header itself rather than rely on the window's cookie being sent with it.
    if (url.startsWith(`${origin}/api/report/`))
      mainWindow.webContents.downloadURL(url, { headers: { 'X-Threatlint-Launch': launchSecret } });
    else if (url.startsWith('https://') && !isSignInUrl(url)) shell.openExternal(url);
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
  // Every request of the window (fetches, downloads and the WebSocket) carries the launch secret as
  // this cookie. A session cookie (no expirationDate), so it is never written to disk; httpOnly, so
  // page scripts and report content cannot read it; and lockDownDefaultSession cancels every request
  // to another origin, so it never reaches another port on 127.0.0.1.
  await session.defaultSession.cookies.set({
    url: origin,
    path: '/',
    name: 'threatlint_launch',
    value: launchSecret,
    httpOnly: true,
    sameSite: 'strict',
  });
  await mainWindow.loadURL(origin);
}

/**
 * The shared library's secret box: the operating system's keychain (safeStorage) seals the member's
 * sign-in tokens in <storageDir>/shared-library.json. Offered only when asynchronous encryption is
 * available and, on Linux, backed by a real keyring: basic_text uses a key built into Chromium, and
 * unknown means no keyring was chosen. Otherwise null, and the Workbench keeps the file plain at mode
 * 0600. A decryption whose key has rotated answers { text, reEncrypt: true }, so the Workbench seals
 * the tokens again under the new key.
 */
async function sharedLibrarySecretBox() {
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

// The boot stages below run once, in this order, from the whenReady handler.

/**
 * threatlint:// links carry setup links only (setup-link.cjs). A packaged build registers as their
 * handler. A dev run registers nothing, and removes the registration a dev run of the 18 December
 * build made for this checkout, so links reach the installed app again. Electron can remove one on
 * macOS and Windows only; docs/profiles.md says how to reset it on Linux.
 */
function registerLinkHandler() {
  if (app.isPackaged) {
    app.setAsDefaultProtocolClient('threatlint');
    return;
  }
  if (process.platform !== 'darwin' && process.platform !== 'win32') return;
  const devRun = [process.execPath, [path.resolve(process.argv[1] || '.')]];
  try {
    if (app.isDefaultProtocolClient('threatlint', ...devRun))
      app.removeAsDefaultProtocolClient('threatlint', ...devRun);
  } catch (error) {
    log(`The dev run's threatlint:// registration could not be removed: ${error.message}`);
  }
}

/**
 * The one local store, <userData>/workbench. A packaged build first folds back the per-account
 * stores of the 18 December build (store-migration.cjs). A dev run uses the same userData folder
 * (both are named after package.json), so it folds back too whenever that build left something
 * there; otherwise only with THREATLINT_MIGRATE_STORES=1. A dev run that skipped it could open the
 * old workbench and use its copied team library sign-in, and the installed app would then park the
 * account store it could have adopted. Answers the migration's { store, adoptedFrom, notice }; when
 * it is skipped or names no store, the one store with adoptedFrom null and no notice.
 */
async function prepareStore() {
  const userData = app.getPath('userData');
  const fallback = { store: path.join(userData, 'workbench'), adoptedFrom: null, notice: null };
  if (
    !app.isPackaged &&
    process.env.THREATLINT_MIGRATE_STORES !== '1' &&
    !olderStoresPresent(userData)
  )
    return fallback;
  // The migration never rejects; if it ever did, the app must still start, on the one store.
  const migration = await migrateDesktopStores(userData, { log }).catch(error => {
    log(`Store migration failed (${error?.code || 'error'}).`);
    return fallback;
  });
  return typeof migration?.store === 'string' && migration.store ? migration : fallback;
}

/** The one folder, or the deepest folder that holds them all (accounts, for several stores). */
function enclosingFolder(folders) {
  return folders.reduce((enclosing, folder) => {
    while (folder !== enclosing && !folder.startsWith(enclosing + path.sep)) {
      const parent = path.dirname(enclosing);
      if (parent === enclosing) break;
      enclosing = parent;
    }
    return enclosing;
  });
}

/**
 * Says, once, where the 18 December build's account stores were left (store-migration.cjs), and
 * again when an older build has used one since. A fold-back that could not finish this time says so
 * at each such launch, and is not recorded as shown: the next launch tries again, may still bring the
 * reports back, and then says what it decided. Never rejects.
 */
async function noticeParkedStores(notice) {
  if (!notice?.folders?.length) return;
  const options = {
    type: 'info',
    title: 'Reports from the previous sign-in',
    message: notice.unfinished
      ? 'Threatlint could not finish checking the reports you saved while signed in since 18 December, so it does not open them this time. They are kept on this computer, where shown below, and Threatlint tries again the next time it starts.'
      : `Reports you saved while signed in since 18 December are kept on this computer, in a folder Threatlint does not open.${notice.signedOut ? ' Sign in to the team library again.' : ''}`,
    detail: notice.folders.join('\n'),
    buttons: ['Show folder', 'OK'],
    defaultId: 1,
    cancelId: 1,
  };
  try {
    const { response } = mainWindow
      ? await dialog.showMessageBox(mainWindow, options)
      : await dialog.showMessageBox(options);
    if (!notice.unfinished) await markNoticeShown(app.getPath('userData'), notice.folders, { log });
    if (response === 0) shell.showItemInFolder(enclosingFolder(notice.folders));
  } catch (error) {
    log(`The notice about the previous sign-in's reports could not be shown: ${error.message}`);
  }
}

/**
 * The team library's opener for a GitHub sign-in (lib/shared-library/session.cjs openExternal): it
 * opens this Workbench's own one-time start link in the system browser, and nothing else
 * (security-policy.cjs isStartLink). That link answers 302 to the project's authorize URL once, so
 * the browser's launch never carries the authorize URL, and no other link can start a sign-in from
 * here. Answers false when it refuses, so the page offers the link to copy instead.
 */
async function openSignIn(url) {
  if (!isStartLink(url, origin)) {
    log("A sign-in link that was not this Workbench's own start link was not opened.");
    return false;
  }
  await shell.openExternal(url);
  return true;
}

/**
 * The team library's focus hook: when a GitHub sign-in comes back from the browser, the window comes
 * forward, where the person confirms it is their account. On macOS the app runs on with no window, so
 * it opens one, as clicking the Dock icon does.
 *
 * It takes keyboard focus from the browser (steal, on macOS), and it also runs for a code someone else
 * delivered, so a keystroke meant for the browser can land on the question. The page's "Continue as
 * @login?" question (web/public/shared-library.js) must therefore never take a stray key as Continue:
 * focus starts on Not me or the question's text, Enter is not bound to Continue, and Continue ignores
 * clicks and keys for about a second after the question appears.
 */
function focusWindow() {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
  } else if (origin && !quitting) {
    createWindow().catch(error => log(`The window could not be opened: ${error.message}`));
  }
  if (process.platform === 'darwin') app.focus({ steal: true });
}

/**
 * Starts the Workbench on storeDir. adoptedFrom is what the store migration says about it: the id
 * of the 18 December account folder it was adopted from, 'unknown' (adopted from one whose id is
 * lost), or null. The team library's sharing rule reads it (lib/shared-library/sharing-rule.cjs).
 */
async function startWorkbench(secretBox, storeDir, adoptedFrom = null) {
  if (app.isPackaged) {
    process.env.THREATLINT_DATA_DIR = path.join(process.resourcesPath, 'data');
    // Python runs from the bundle. Keep generated bytecode out of signed resources.
    process.env.PYTHONDONTWRITEBYTECODE = '1';
  }
  // The factory below owns the desktop store; the default exported server stays unbound. The store
  // is <userData>/workbench, or the folder the store migration says holds the data (prepareStore).
  process.env.THREATLINT_STATE_DIR = storeDir;
  process.env.THREATLINT_BUILD_INFO = JSON.stringify(buildInfo());
  // The login shell's PATH is already adopted, so createWorkbench must not start the shell a second
  // time; when the desktop's probe failed or timed out, the Workbench still tries its own.
  if (loginShellAnswered)
    require('../lib/system-env.cjs').extendPath(process.env, process.platform, {
      loginShell: false,
    });
  // The release, or a company installer, can carry the team library's project and sign-in method
  // (resources/org.json, no secrets). Set before server.js loads, so nothing it reads at load, now
  // or later, can see a configuration without it.
  const bundledOrg = path.join(process.resourcesPath || '', 'org.json');
  if (app.isPackaged && require('node:fs').existsSync(bundledOrg))
    process.env.THREATLINT_BUNDLED_ORG = bundledOrg;
  const { createWorkbench } = require('../server.js');
  launchSecret = crypto.randomBytes(32).toString('base64url');
  workbench = createWorkbench({
    // Every API request, every request that is not a GET or HEAD, and every WebSocket upgrade must
    // carry it, so another program or page on this computer cannot use the Workbench's port.
    launchSecret,
    // The window opens on its login page, and the server starts no work for anyone before that.
    requireSignIn: true,
    storageDir: process.env.THREATLINT_STATE_DIR,
    // The company sign-in page opens in a private window of the default browser; never a normal one.
    integrations: {
      awsLogin: {
        openUrl: url => require('../lib/private-browser.cjs').createPrivateBrowser().open(url),
      },
      // Always, also without a keychain (the tokens are then sealed in the store): the sharing rule
      // needs adoptedFrom, and a GitHub sign-in the opener and the focus hook.
      sharedLibrary: {
        ...(secretBox ? { secretBox } : {}),
        openExternal: openSignIn,
        focus: focusWindow,
        adoptedFrom: adoptedFrom ?? null,
      },
    },
  });
  await new Promise((resolve, reject) => {
    workbench.server.once('error', reject);
    workbench.server.listen(0, '127.0.0.1', resolve);
  });
  // An AI tool connected through stdio works in this app, in the organization that is open.
  workbench.enableStdioMcp();
  // The start's sealing pass (seal-at-start.cjs), after listen; the CLI part runs in the background.
  void require('../lib/seal-at-start.cjs').sealSecretsAtStart().cli;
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
  const { SETUP_PARAMETER_KEYS } = require('../lib/aws-login.cjs');
  let settings;
  try {
    settings = parseSetupCode(link, SETUP_PARAMETER_KEYS);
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
      // The main process's fetch has no window cookie, so it sends the launch secret as the header.
      headers: { 'Content-Type': 'application/json', 'X-Threatlint-Launch': launchSecret },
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
  // Only setup links are read (setup-link.cjs); any other threatlint:// link is ignored.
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
      registerLinkHandler();
      const migration = await prepareStore();
      const secretBox = await sharedLibrarySecretBox();
      await startWorkbench(secretBox, migration.store, migration.adoptedFrom);
      lockDownDefaultSession();
      registerIpc();
      installMenu();
      await createWindow();
      const noticed = noticeParkedStores(migration.notice);
      if (pendingSetupLink) {
        const link = pendingSetupLink;
        pendingSetupLink = null;
        // After the notice, so the two questions never open over each other.
        void noticed.then(() => applySetupLink(link));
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
