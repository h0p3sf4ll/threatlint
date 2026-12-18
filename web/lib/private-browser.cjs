'use strict';

/**
 * Open a URL in a private window of the person's default browser (Chrome Incognito, Edge InPrivate,
 * Firefox, Brave, Chromium, Vivaldi or Safari Private Window). The default browser goes first; if it
 * cannot do private windows, another installed one is tried. A normal window is never used as a
 * fallback: the caller shows the link for manual handling instead. Mirrors src/threatlint/aws_login.py.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile, spawn } = require('node:child_process');

// name, macOS bundle id prefix, macOS app, Windows ProgId prefix, Windows exe, Linux executables, flag
const BROWSERS = [
  [
    'Google Chrome',
    'com.google.chrome',
    'Google Chrome',
    'chromehtml',
    'chrome',
    ['google-chrome', 'google-chrome-stable', 'chrome'],
    '--incognito',
  ],
  [
    'Microsoft Edge',
    'com.microsoft.edge',
    'Microsoft Edge',
    'msedgehtm',
    'msedge',
    ['microsoft-edge', 'microsoft-edge-stable', 'msedge'],
    '--inprivate',
  ],
  ['Safari', 'com.apple.safari', 'Safari', '', '', [], ''],
  [
    'Brave',
    'com.brave.browser',
    'Brave Browser',
    'bravehtml',
    'brave',
    ['brave-browser', 'brave'],
    '--incognito',
  ],
  [
    'Chromium',
    'org.chromium.chromium',
    'Chromium',
    'chromiumhtm',
    'chromium',
    ['chromium', 'chromium-browser'],
    '--incognito',
  ],
  [
    'Vivaldi',
    'com.vivaldi.vivaldi',
    'Vivaldi',
    'vivaldihtm',
    'vivaldi',
    ['vivaldi', 'vivaldi-stable'],
    '--incognito',
  ],
  [
    'Firefox',
    'org.mozilla.firefox',
    'Firefox',
    'firefoxurl',
    'firefox',
    ['firefox'],
    '-private-window',
  ],
].map(([name, bundle, app, progId, exe, linux, flag]) => ({
  name,
  bundle,
  app,
  progId,
  exe,
  linux,
  flag,
}));

const SAFARI_SCRIPT = `on run argv
tell application "Safari" to activate
tell application "System Events"
  tell process "Safari"
    set privateItem to menu item "New Private Window" of menu "File" of menu bar 1
    if not enabled of privateItem then error "Private Browsing is unavailable"
    click privateItem
    delay 0.5
    keystroke "l" using command down
    keystroke (item 1 of argv)
    key code 36
  end tell
end tell
end run`;

const defaultRun = (file, args, { timeout = 15_000 } = {}) =>
  new Promise((resolve, reject) =>
    execFile(file, args, { timeout, windowsHide: true }, (error, stdout) =>
      error ? reject(error) : resolve({ stdout }),
    ),
  );
const defaultSpawn = (file, args) => {
  const child = spawn(file, args, { detached: true, stdio: 'ignore', windowsHide: true });
  child.on('error', () => {});
  child.unref();
};

function createPrivateBrowser({
  platform = process.platform,
  run = defaultRun,
  launch = defaultSpawn,
  exists = fs.existsSync,
  env = process.env,
  home = os.homedir(),
} = {}) {
  // The paths of the platform asked for, not of the host: the two differ in the tests.
  const paths = platform === 'win32' ? path.win32 : path.posix;
  const macApp = app =>
    ['/Applications', paths.join(home, 'Applications'), '/System/Applications']
      .map(dir => paths.join(dir, `${app}.app`))
      .find(exists);
  function onPath(names) {
    for (const dir of (env.PATH || '').split(paths.delimiter).filter(Boolean))
      for (const name of names) {
        const file = paths.join(dir, platform === 'win32' ? `${name}.exe` : name);
        if (exists(file)) return file;
      }
    return null;
  }
  async function windowsExe(exe) {
    const found = onPath([exe]);
    if (found) return found;
    for (const root of ['HKCU', 'HKLM']) {
      try {
        const { stdout } = await run('reg', [
          'query',
          `${root}\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\${exe}.exe`,
          '/ve',
        ]);
        const value = /REG_SZ\s+(.+)/.exec(stdout)?.[1]?.trim().replace(/^"|"$/g, '');
        if (value && exists(value)) return value;
      } catch {
        /* Not registered there. */
      }
    }
    return null;
  }
  async function defaultId() {
    try {
      if (platform === 'darwin') {
        const plist = paths.join(
          home,
          'Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist',
        );
        const { stdout } = await run('/usr/bin/plutil', ['-convert', 'json', '-o', '-', plist]);
        const handlers = JSON.parse(stdout).LSHandlers || [];
        return (
          handlers.find(h => h.LSHandlerURLScheme === 'https')?.LSHandlerRoleAll ||
          'com.apple.safari'
        );
      }
      if (platform === 'win32') {
        const { stdout } = await run('reg', [
          'query',
          'HKCU\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoice',
          '/v',
          'ProgId',
        ]);
        return /ProgId\s+REG_SZ\s+(\S+)/.exec(stdout)?.[1] || '';
      }
      return (
        await run('xdg-settings', ['get', 'default-web-browser'], { timeout: 5000 })
      ).stdout.trim();
    } catch {
      return '';
    }
  }
  function isDefault(browser, id) {
    const lowered = id.toLowerCase();
    if (!lowered) return false;
    if (platform === 'darwin') return lowered.startsWith(browser.bundle);
    if (platform === 'win32') return Boolean(browser.progId) && lowered.startsWith(browser.progId);
    return (
      browser.linux.some(name => lowered.includes(name)) ||
      lowered.includes(browser.name.split(' ').pop().toLowerCase())
    );
  }
  async function start(browser, url) {
    try {
      if (platform === 'darwin') {
        const app = macApp(browser.app);
        if (!app) return false;
        if (browser.name === 'Safari') {
          // Safari has no private-mode flag; macOS asks for Automation/Accessibility permission once.
          await run('/usr/bin/osascript', ['-e', SAFARI_SCRIPT, url]);
        } else await run('/usr/bin/open', ['-na', app, '--args', browser.flag, url]);
        return true;
      }
      if (browser.name === 'Safari') return false;
      const exe = platform === 'win32' ? await windowsExe(browser.exe) : onPath(browser.linux);
      if (!exe) return false;
      launch(exe, [browser.flag, url]);
      return true;
    } catch {
      return false;
    }
  }
  /** Resolves { browser, isDefault } for the window opened, or null when no private window could open. */
  async function open(url) {
    if (!/^https:\/\//i.test(url)) return null;
    const id = await defaultId();
    const preferred = BROWSERS.filter(browser => isDefault(browser, id));
    const ordered = [...preferred, ...BROWSERS.filter(browser => !preferred.includes(browser))];
    for (const [index, browser] of ordered.entries())
      if (await start(browser, url))
        return { browser: browser.name, isDefault: preferred.length > 0 && index === 0 };
    return null;
  }
  return { open };
}

module.exports = { createPrivateBrowser, BROWSERS };
