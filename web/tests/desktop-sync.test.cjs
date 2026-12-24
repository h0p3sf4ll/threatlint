'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { swapInto, withLock, electronEnv } = require('../scripts/desktop-sync.cjs');

const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-sync-'));
const bundle = (dir, marker) => {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'marker'), marker);
  return dir;
};
const marker = dir => fs.readFileSync(path.join(dir, 'marker'), 'utf8');

function buildFixture(t, { installFails = false, install = null, localBuild = '', env = {} } = {}) {
  const root = temp();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const write = (relative, source) => {
    const target = path.join(root, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, source);
  };
  write(
    'scripts/desktop-sync.cjs',
    fs.readFileSync(path.join(__dirname, '../scripts/desktop-sync.cjs')),
  );
  // desktop-sync.cjs loads it first, like every entry point (tests/program-search.test.cjs).
  write(
    'lib/program-search.cjs',
    fs.readFileSync(path.join(__dirname, '../lib/program-search.cjs')),
  );
  write('package.json', JSON.stringify({ version: '1.0.0' }));
  write('desktop/build-icon.cjs', '');
  write(
    'node_modules/electron/install.js',
    install ??
      (installFails
        ? 'process.exit(1);'
        : `
    const fs = require('node:fs');
    const path = require('node:path');
    const dist = path.join(__dirname, 'dist');
    fs.mkdirSync(dist, { recursive: true });
    fs.writeFileSync(path.join(dist, 'electron.exe'), 'fixture runtime');
  `),
  );
  write(
    'node_modules/electron-builder/cli.js',
    `
    const assert = require('node:assert/strict');
    const fs = require('node:fs');
    const path = require('node:path');
    fs.writeFileSync('builder-ran', 'yes');
    assert.ok(fs.existsSync('node_modules/electron/dist/electron.exe'), 'runtime must be installed before packaging');
    const output = process.argv.find(arg => arg.startsWith('--config.directories.output=')).split('=').slice(1).join('=');
    fs.mkdirSync(path.join(output, 'win-unpacked'), { recursive: true });
  `,
  );
  const run = (...args) =>
    spawnSync(process.execPath, [path.join(root, 'scripts/desktop-sync.cjs'), ...args], {
      cwd: root,
      encoding: 'utf8',
      env: {
        ...process.env,
        THREATLINT_LOCAL_DESKTOP_BUILD: localBuild,
        THREATLINT_ELECTRON_RETRY_MS: '0',
        ...env,
      },
    });
  return { root, run, write };
}

describe('desktop sync', () => {
  it('installs a missing Electron runtime before staging and keeps the stamp current', t => {
    const { root, run } = buildFixture(t);
    const output = path.join(root, 'release/staging');
    assert.equal(fs.existsSync(path.join(root, 'node_modules/electron/dist')), false);

    const staged = run('stage', output);
    assert.equal(staged.status, 0, staged.stderr);
    assert.ok(fs.existsSync(path.join(output, 'win-unpacked')));
    assert.ok(fs.existsSync(path.join(root, 'builder-ran')));

    const stamped = JSON.parse(
      fs.readFileSync(path.join(root, 'build-assets/build-info.json'), 'utf8'),
    );
    const current = run('current');
    assert.equal(current.status, 0, current.stderr);
    assert.equal(stamped.fingerprint, JSON.parse(current.stdout).fingerprint);
    assert.equal(Object.hasOwn(stamped, 'localBuild'), false);
  });

  it('marks as local builds only opted-in bundles and those with a company org.json', t => {
    for (const [optIn, company, local] of [
      ['1', false, true],
      ['true', false, false],
      ['', true, true],
      ['0', true, false],
    ]) {
      const { root, run, write } = buildFixture(t, { localBuild: optIn });
      if (company) write('build-assets/org.json', '{}');
      const stamped = run('stamp');
      assert.equal(stamped.status, 0, stamped.stderr);
      const info = JSON.parse(
        fs.readFileSync(path.join(root, 'build-assets/build-info.json'), 'utf8'),
      );
      assert.equal(info.localBuild, local ? true : undefined, `${optIn} ${company}`);
    }
  });

  it('does not package or replace the working app when Electron installation fails', t => {
    const { root, run } = buildFixture(t, { installFails: true });
    const target = bundle(path.join(root, 'release/win-unpacked'), 'working app');

    const synced = run('ensure');
    assert.notEqual(synced.status, 0);
    assert.equal(marker(target), 'working app');
    assert.equal(fs.existsSync(path.join(root, 'builder-ran')), false);
    assert.equal(fs.existsSync(path.join(root, 'release/.staging')), false);
    assert.equal(fs.existsSync(path.join(root, 'release/.desktop-sync.lock')), false);
  });

  it('retries a transient Electron download failure', t => {
    const { root, run } = buildFixture(t, {
      install: `
      const fs = require('node:fs');
      const path = require('node:path');
      const count = path.join(process.cwd(), 'attempts');
      const n = fs.existsSync(count) ? Number(fs.readFileSync(count, 'utf8')) + 1 : 1;
      fs.writeFileSync(count, String(n));
      if (n < 2) process.exit(1);
      fs.mkdirSync(path.join(__dirname, 'dist'), { recursive: true });
      fs.writeFileSync(path.join(__dirname, 'dist/electron.exe'), 'fixture runtime');
    `,
    });
    const staged = run('stage', path.join(root, 'release/staging'));
    assert.equal(staged.status, 0, staged.stderr);
    assert.equal(fs.readFileSync(path.join(root, 'attempts'), 'utf8'), '2');
  });

  it(
    'falls back to a checksum-verified curl download when fetch cannot reach GitHub',
    { skip: process.platform === 'win32' },
    t => {
      const zip = 'fixture zip bytes';
      const sha = require('node:crypto').createHash('sha256').update(zip).digest('hex');
      const bin = temp();
      t.after(() => fs.rmSync(bin, { recursive: true, force: true }));
      const curl = path.join(bin, 'curl');
      fs.writeFileSync(
        curl,
        `#!/bin/sh\nwhile [ "$1" != "--output" ]; do shift; done\nprintf '%s' '${zip}' > "$2"\n`,
      );
      fs.chmodSync(curl, 0o755);
      // desktop-sync.cjs runs curl by name; the child-process guard allows it only because PATH
      // finds this stub first. The stub's /bin/sh runs shell builtins alone.
      require('./helpers/no-child-process.cjs').permit([curl]);
      const { root, run, write } = buildFixture(t, {
        env: {
          PATH: `${bin}${path.delimiter}${process.env.PATH}`,
          ELECTRON_INSTALL_PLATFORM: 'linux',
          ELECTRON_INSTALL_ARCH: 'x64',
        },
        install: `
        const fs = require('node:fs');
        const path = require('node:path');
        const cache = process.env.electron_config_cache;
        const found = cache && fs.readdirSync(cache, { recursive: true }).some(f => f.endsWith('electron-v1.2.3-linux-x64.zip'));
        if (!found) process.exit(1);
        if (process.env.NODE_USE_SYSTEM_CA !== '1') process.exit(3);
        fs.mkdirSync(path.join(__dirname, 'dist'), { recursive: true });
        fs.writeFileSync(path.join(__dirname, 'dist/electron.exe'), 'fixture runtime');
      `,
      });
      write('node_modules/electron/package.json', JSON.stringify({ version: '1.2.3' }));
      write(
        'node_modules/electron/checksums.json',
        JSON.stringify({ 'electron-v1.2.3-linux-x64.zip': sha }),
      );
      const staged = run('stage', path.join(root, 'release/staging'));
      assert.equal(staged.status, 0, staged.stdout + staged.stderr);
      assert.ok(fs.existsSync(path.join(root, 'builder-ran')));
    },
  );

  it(
    'rejects a curl download whose checksum does not match',
    { skip: process.platform === 'win32' },
    t => {
      const bin = temp();
      t.after(() => fs.rmSync(bin, { recursive: true, force: true }));
      fs.writeFileSync(
        path.join(bin, 'curl'),
        '#!/bin/sh\nwhile [ "$1" != "--output" ]; do shift; done\necho tampered > "$2"\n',
      );
      fs.chmodSync(path.join(bin, 'curl'), 0o755);
      require('./helpers/no-child-process.cjs').permit([path.join(bin, 'curl')]);
      const { root, run, write } = buildFixture(t, {
        installFails: true,
        env: {
          PATH: `${bin}${path.delimiter}${process.env.PATH}`,
          ELECTRON_INSTALL_PLATFORM: 'linux',
          ELECTRON_INSTALL_ARCH: 'x64',
        },
      });
      write('node_modules/electron/package.json', JSON.stringify({ version: '1.2.3' }));
      write(
        'node_modules/electron/checksums.json',
        JSON.stringify({ 'electron-v1.2.3-linux-x64.zip': '0'.repeat(64) }),
      );
      const staged = run('stage', path.join(root, 'release/staging'));
      assert.notEqual(staged.status, 0);
      assert.match(staged.stderr, /checksum mismatch/);
      assert.equal(fs.existsSync(path.join(root, 'builder-ran')), false);
    },
  );

  it('lets the Electron download use the OS certificate store and proxy settings', () => {
    const saved = { ...process.env };
    try {
      delete process.env.NODE_USE_SYSTEM_CA;
      delete process.env.NODE_USE_ENV_PROXY;
      delete process.env.ELECTRON_GET_USE_PROXY;
      process.env.HTTPS_PROXY = 'http://proxy.example:8080';
      const env = electronEnv();
      assert.equal(env.NODE_USE_SYSTEM_CA, '1');
      assert.equal(env.NODE_USE_ENV_PROXY, '1');
      assert.equal(env.ELECTRON_GET_USE_PROXY, 'true');
    } finally {
      process.env = saved;
    }
  });

  it('swaps a staged app in and leaves no backup behind', () => {
    const root = temp();
    const target = bundle(path.join(root, 'release/mac-arm64/Threatlint.app'), 'old');
    swapInto(bundle(path.join(root, 'staging/Threatlint.app'), 'new'), target);
    assert.equal(marker(target), 'new');
    assert.ok(
      !fs.existsSync(`${target}.previous`) &&
        !fs.existsSync(path.join(root, 'staging/Threatlint.app')),
    );
  });

  it('keeps the working app when the staged one cannot be moved in', () => {
    const root = temp();
    const target = bundle(path.join(root, 'release/mac-arm64/Threatlint.app'), 'old');
    assert.throws(() => swapInto(path.join(root, 'missing/Threatlint.app'), target));
    assert.equal(marker(target), 'old');
  });

  it('runs one sync at a time and recovers a stale lock', () => {
    const lock = path.join(temp(), '.desktop-sync.lock');
    let runs = 0;
    fs.writeFileSync(lock, String(process.pid)); // held by a live process (this one)
    withLock(() => {
      runs += 1;
    }, lock);
    assert.equal(runs, 0, 'a held lock skips the build');
    fs.writeFileSync(lock, '999999999'); // owner no longer exists
    withLock(() => {
      runs += 1;
      assert.equal(fs.readFileSync(lock, 'utf8'), String(process.pid));
    }, lock);
    assert.equal(runs, 1);
    assert.ok(!fs.existsSync(lock), 'the lock is released afterwards');
  });
});
