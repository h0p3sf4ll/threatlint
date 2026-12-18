'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createPrivateBrowser } = require('../lib/private-browser.cjs');
const { findSetupLink } = require('../desktop/setup-link.cjs');

const URL_ = 'https://device.sso.us-east-1.amazonaws.com/?user_code=ABCD-EFGH';

function make({ platform, id, installed = [], runs = [], launches = [], PATH = '/usr/bin' }) {
  return createPrivateBrowser({
    platform,
    home: '/home/u',
    env: { PATH },
    exists: file => installed.includes(file),
    run: async (file, args) => {
      runs.push([file, ...args]);
      if (/plutil/.test(file))
        return {
          stdout: JSON.stringify({
            LSHandlers: [{ LSHandlerURLScheme: 'https', LSHandlerRoleAll: id }],
          }),
        };
      if (file === 'xdg-settings') return { stdout: `${id}\n` };
      if (file === 'reg' && args.some(arg => arg.includes('UserChoice')))
        return { stdout: `    ProgId    REG_SZ    ${id}\r\n` };
      if (file === 'reg') throw new Error('not registered');
      return { stdout: '' };
    },
    launch: (file, args) => launches.push([file, ...args]),
  });
}

test('macOS opens the default browser privately', async () => {
  const runs = [];
  const result = await make({
    platform: 'darwin',
    id: 'com.google.chrome',
    installed: ['/Applications/Google Chrome.app', '/Applications/Firefox.app'],
    runs,
  }).open(URL_);
  assert.deepEqual(result, { browser: 'Google Chrome', isDefault: true });
  assert.deepEqual(runs.at(-1), [
    '/usr/bin/open',
    '-na',
    '/Applications/Google Chrome.app',
    '--args',
    '--incognito',
    URL_,
  ]);
});

test('macOS Safari default uses a Private Window; with Safari missing it falls to another private browser', async () => {
  const runs = [];
  const safari = await make({
    platform: 'darwin',
    id: 'com.apple.Safari',
    installed: ['/Applications/Safari.app'],
    runs,
  }).open(URL_);
  assert.equal(safari.browser, 'Safari');
  assert.equal(runs.at(-1)[0], '/usr/bin/osascript');
  const other = await make({
    platform: 'darwin',
    id: 'com.apple.Safari',
    installed: ['/Applications/Firefox.app'],
  }).open(URL_);
  assert.deepEqual(other, { browser: 'Firefox', isDefault: false });
});

test('Windows and Linux start the detected browser with its private flag, never a normal window', async () => {
  const launches = [];
  const win = await make({
    platform: 'win32',
    id: 'MSEdgeHTM',
    installed: ['C:\\Edge\\msedge.exe'],
    launches,
    PATH: 'C:\\Windows;C:\\Edge',
  }).open(URL_);
  assert.deepEqual(win, { browser: 'Microsoft Edge', isDefault: true });
  assert.deepEqual(launches[0], ['C:\\Edge\\msedge.exe', '--inprivate', URL_]);
  const linuxLaunches = [];
  const linux = await make({
    platform: 'linux',
    id: 'firefox.desktop',
    installed: ['/usr/bin/firefox'],
    launches: linuxLaunches,
    PATH: '/opt/tools:/usr/bin',
  }).open(URL_);
  assert.equal(linux.browser, 'Firefox');
  assert.deepEqual(linuxLaunches[0], ['/usr/bin/firefox', '-private-window', URL_]);
  const none = await make({ platform: 'linux', id: '', installed: [] }).open(URL_);
  assert.equal(none, null);
});

test('only https links are ever opened', async () => {
  const launches = [];
  const browser = make({
    platform: 'linux',
    id: 'firefox.desktop',
    installed: ['/usr/bin/firefox'],
    launches,
  });
  assert.equal(await browser.open('file:///etc/passwd'), null);
  assert.equal(launches.length, 0);
});

test('finds a well-formed setup link in a command line and nothing else', () => {
  const code = Buffer.from('{"a":1}').toString('base64url');
  assert.equal(
    findSetupLink(['Threatlint.exe', `threatlint://setup?c=${code}`]),
    `threatlint://setup?c=${code}`,
  );
  assert.equal(findSetupLink(['x', 'threatlint://other?c=' + code, 'https://x']), null);
  assert.equal(findSetupLink(['threatlint://setup?c=<script>']), null);
  assert.equal(findSetupLink(), null);
});
