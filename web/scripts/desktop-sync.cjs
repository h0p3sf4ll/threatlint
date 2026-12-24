'use strict';

/**
 * Keeps the packaged Electron app in step with the shared workbench code.
 *
 *   node scripts/desktop-sync.cjs stamp    write build-assets/build-info.json (run before packaging); a build
 *                                          with a company's build-assets/org.json never updates itself
 *   node scripts/desktop-sync.cjs verify   exit 1 if web/release holds a build of older code
 *   node scripts/desktop-sync.cjs ensure   repackage only when stale: build into a staging folder, then swap the
 *                                          new app in, so a failed build never removes the working one
 *   node scripts/desktop-sync.cjs current  print the source fingerprint as JSON (used by the app's launch updater)
 *   node scripts/desktop-sync.cjs stage D  build a fresh unpacked app into D and print `STAGED <bundle>`
 *
 * The fingerprint hashes every file electron-builder packages: server.js, lib/, public/,
 * desktop/, examples/, package.json, package-lock.json, and ../src/threatlint/data.
 */

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const WEB = path.resolve(__dirname, '..');
const INPUTS = [
  'server.js',
  'package.json',
  'package-lock.json',
  'scripts/desktop-sync.cjs',
  'lib',
  'public',
  'desktop',
  'examples',
  '../src/threatlint',
];
const INFO = path.join(WEB, 'build-assets/build-info.json');
const COMPANY_ORG = path.join(WEB, 'build-assets/org.json');

function files(entry) {
  const absolute = path.join(WEB, entry);
  if (!fs.existsSync(absolute)) return [];
  if (fs.statSync(absolute).isFile()) return [absolute];
  return fs
    .readdirSync(absolute, { recursive: true, withFileTypes: true })
    .filter(
      item =>
        item.isFile() && item.name !== '.DS_Store' && !item.parentPath.includes('__pycache__'),
    )
    .map(item => path.join(item.parentPath, item.name));
}

function fingerprint() {
  const hash = crypto.createHash('sha256');
  for (const file of INPUTS.flatMap(files).sort()) {
    hash.update(path.relative(WEB, file)).update('\0').update(fs.readFileSync(file)).update('\0');
  }
  return hash.digest('hex').slice(0, 16);
}

function commit() {
  try {
    return execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
      cwd: WEB,
      encoding: 'utf8',
    }).trim();
  } catch {
    return 'unknown';
  }
}

function packagedInfo() {
  const release = path.join(WEB, 'release');
  if (!fs.existsSync(release)) return null;
  const candidates = fs
    .readdirSync(release)
    .flatMap(dir => [
      path.join(release, dir, 'Threatlint.app/Contents/Resources/build-info.json'),
      path.join(release, dir, 'resources/build-info.json'),
    ]);
  const found = candidates
    .filter(file => fs.existsSync(file))
    .sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs)[0];
  return found
    ? { file: found, ...JSON.parse(fs.readFileSync(found, 'utf8')) }
    : { file: null, fingerprint: null };
}

/**
 * Whether the bundle keeps itself as built (updater.cjs): asked for with THREATLINT_LOCAL_DESKTOP_BUILD=1,
 * or built with a company's own org.json, which the public release would replace, and with it the
 * project its people sign in to. THREATLINT_LOCAL_DESKTOP_BUILD=0 says that the file is no company's:
 * the release workflow, and the rebuild from source, set it.
 */
function isLocalBuild(choice = process.env.THREATLINT_LOCAL_DESKTOP_BUILD) {
  return choice === '1' || (choice !== '0' && fs.existsSync(COMPANY_ORG));
}

// `source` lets a packaged app find the checkout it was built from and rebuild itself on launch.
function stamp() {
  const info = {
    fingerprint: fingerprint(),
    commit: commit(),
    version: require('../package.json').version,
    builtAt: new Date().toISOString(),
    source: WEB,
  };
  if (isLocalBuild()) info.localBuild = true;
  fs.mkdirSync(path.dirname(INFO), { recursive: true });
  fs.writeFileSync(INFO, `${JSON.stringify(info, null, 2)}\n`);
  console.log(`Desktop build stamped: ${info.version} · ${info.commit} · ${info.fingerprint}`);
}

const RETRIES = Math.max(1, Number(process.env.THREATLINT_ELECTRON_RETRIES) || 3);
const RETRY_MS = Number(process.env.THREATLINT_ELECTRON_RETRY_MS ?? 2000);
const sleep = ms => {
  if (ms > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
};

/**
 * electron/install.js downloads with Node's built-in fetch, which by default ignores the OS
 * certificate store and HTTP(S)_PROXY, so it fails behind corporate proxies and TLS inspection
 * even when git and npm work. Opt in to both; unknown NODE_* variables are ignored by older runtimes.
 */
function electronEnv(extra = {}) {
  const env = {
    ...process.env,
    NODE_USE_SYSTEM_CA: process.env.NODE_USE_SYSTEM_CA ?? '1',
    ...extra,
  };
  if (['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy'].some(key => process.env[key])) {
    env.NODE_USE_ENV_PROXY ??= '1';
    env.ELECTRON_GET_USE_PROXY ??= 'true';
  }
  return env;
}

// Same lookup order @electron/get uses for its mirror settings (.npmrc, then environment).
function mirrorSetting(name, fallback) {
  const snake = name.replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase();
  return (
    process.env[`npm_config_electron_${snake}`] ||
    process.env[`NPM_CONFIG_ELECTRON_${snake.toUpperCase()}`] ||
    process.env[`ELECTRON_${snake.toUpperCase()}`] ||
    fallback
  );
}

function electronTarget() {
  const platform =
    process.env.ELECTRON_INSTALL_PLATFORM || process.env.npm_config_platform || process.platform;
  let arch = process.env.ELECTRON_INSTALL_ARCH || process.env.npm_config_arch || process.arch;
  if (
    platform === 'darwin' &&
    process.platform === 'darwin' &&
    arch === 'x64' &&
    !process.env.npm_config_arch
  ) {
    try {
      if (
        execFileSync('sysctl', ['-in', 'sysctl.proc_translated'], { encoding: 'utf8' }).trim() ===
        '1'
      )
        arch = 'arm64';
    } catch {
      /* not under Rosetta */
    }
  }
  return { platform, arch };
}

/**
 * Fallback download with curl, which uses the OS TLS stack and certificate store (Keychain on
 * macOS, Schannel on Windows 10+) and honours HTTPS_PROXY. The verified zip is placed where
 * @electron/get's cache expects it, so install.js finds it and extracts it without the network.
 * Returns the cache root, or null when the fallback is unavailable or fails.
 */
function seedElectronCache(install) {
  const electronDir = path.dirname(install);
  let version, checksums;
  try {
    version = JSON.parse(fs.readFileSync(path.join(electronDir, 'package.json'), 'utf8')).version;
    checksums = JSON.parse(fs.readFileSync(path.join(electronDir, 'checksums.json'), 'utf8'));
  } catch {
    return null;
  }
  const tag = `v${String(version).replace(/^v/, '')}`;
  const { platform, arch } = electronTarget();
  const fileName = mirrorSetting('customFilename', `electron-${tag}-${platform}-${arch}.zip`);
  const expected = checksums[fileName];
  if (!expected) return null;
  const base = mirrorSetting('mirror', 'https://github.com/electron/electron/releases/download/');
  const dir = mirrorSetting('customDir', tag).replace('{{ version }}', tag.slice(1));
  const url = `${base}${dir}/${fileName}`;
  // Mirrors @electron/get's Cache.getCacheDirectory: sha256 of the URL without its file name.
  const parsed = new URL(url);
  parsed.hash = '';
  parsed.search = '';
  parsed.pathname = path.posix.dirname(parsed.pathname);
  const cacheRoot = path.join(WEB, 'node_modules', '.cache', 'threatlint-electron');
  const target = path.join(
    cacheRoot,
    crypto.createHash('sha256').update(parsed.toString()).digest('hex'),
    fileName,
  );
  const partial = `${target}.download`;
  fs.mkdirSync(path.dirname(target), { recursive: true });
  try {
    console.log(`Downloading ${fileName} with curl…`);
    execFileSync(
      process.platform === 'win32' ? 'curl.exe' : 'curl',
      [
        '--fail',
        '--location',
        '--silent',
        '--show-error',
        '--retry',
        '3',
        '--connect-timeout',
        '30',
        '--output',
        partial,
        url,
      ],
      { stdio: 'inherit', env: process.env },
    );
    const actual = crypto.createHash('sha256').update(fs.readFileSync(partial)).digest('hex');
    if (actual !== expected)
      throw new Error(`checksum mismatch for ${fileName}: expected ${expected}, got ${actual}`);
    fs.renameSync(partial, target);
    return cacheRoot;
  } catch (error) {
    console.error(`curl fallback failed: ${error.message}`);
    fs.rmSync(partial, { force: true });
    return null;
  }
}

/** Install the Electron runtime electron-builder packages, retrying and then falling back to curl. */
function installElectron(run) {
  const install = require.resolve('electron/install.js', { paths: [WEB] });
  let lastError;
  for (let attempt = 1; attempt <= RETRIES; attempt += 1) {
    try {
      run([install], electronEnv());
      return;
    } catch (error) {
      lastError = error;
      console.error(`Electron runtime download failed (attempt ${attempt} of ${RETRIES}).`);
      if (attempt < RETRIES) sleep(RETRY_MS * attempt);
    }
  }
  const cacheRoot = seedElectronCache(install);
  if (cacheRoot) {
    try {
      run([install], electronEnv({ electron_config_cache: cacheRoot }));
      return;
    } catch (error) {
      lastError = error;
    }
  }
  throw new Error(
    'Could not download the Electron runtime. If you are behind a proxy, set HTTPS_PROXY; for TLS inspection, ' +
      'set NODE_EXTRA_CA_CERTS to your root CA bundle; or point ELECTRON_MIRROR at a reachable mirror. ' +
      `Last error: ${lastError?.message}`,
    { cause: lastError },
  );
}

// Runs under whichever Node is executing this script (system Node or Electron as Node).
function stage(output) {
  const run = (args, env = process.env) =>
    execFileSync(process.execPath, args, { cwd: WEB, stdio: 'inherit', env });
  fs.rmSync(output, { recursive: true, force: true });
  // Electron 42+ downloads its runtime on demand; electron-builder uses electronDist directly.
  installElectron(run);
  run([path.join(WEB, 'desktop/build-icon.cjs')]);
  stamp();
  run([
    require.resolve('electron-builder/cli.js', { paths: [WEB] }),
    '--dir',
    `--config.directories.output=${output}`,
  ]);
  const bundle = fs
    .readdirSync(output, { withFileTypes: true })
    .filter(item => item.isDirectory())
    .flatMap(item => [
      path.join(output, item.name, 'Threatlint.app'),
      ...(/-unpacked$/.test(item.name) ? [path.join(output, item.name)] : []),
    ])
    .find(candidate => fs.existsSync(candidate));
  if (!bundle) throw new Error(`electron-builder produced no unpacked app in ${output}`);
  console.log(`STAGED ${bundle}`);
  return bundle;
}

/** Replace `target` with `staged` by renames only; the old app is restored if the swap fails. */
function swapInto(staged, target) {
  const previous = `${target}.previous`;
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.rmSync(previous, { recursive: true, force: true });
  if (fs.existsSync(target)) fs.renameSync(target, previous);
  try {
    fs.renameSync(staged, target);
  } catch (error) {
    if (fs.existsSync(previous)) fs.renameSync(previous, target);
    throw error;
  }
  fs.rmSync(previous, { recursive: true, force: true });
}

/** One sync at a time: git hooks start `ensure` in the background, so back-to-back commits can overlap. */
function withLock(work, lock = path.join(WEB, 'release', '.desktop-sync.lock')) {
  fs.mkdirSync(path.dirname(lock), { recursive: true });
  try {
    fs.writeFileSync(lock, String(process.pid), { flag: 'wx' });
  } catch {
    const owner = Number(fs.readFileSync(lock, 'utf8'));
    let alive = false;
    try {
      alive = owner > 0 && process.kill(owner, 0);
    } catch {
      /* no such process: the lock is stale */
    }
    if (alive) {
      console.log(
        `Another desktop sync (pid ${owner}) is running; run "npm run desktop:sync" afterwards if the app is still stale.`,
      );
      return;
    }
    fs.writeFileSync(lock, String(process.pid));
  }
  try {
    work();
  } finally {
    fs.rmSync(lock, { force: true });
  }
}

/** Rebuild into release/.staging, then swap each built app into release/ only once the build has succeeded. */
function ensure() {
  const staging = path.join(WEB, 'release', '.staging');
  try {
    const bundle = stage(staging);
    const target = path.join(WEB, 'release', path.relative(staging, bundle));
    swapInto(bundle, target);
    console.log(`Desktop app updated: ${target}`);
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

function main(command = process.argv[2]) {
  if (command === 'stamp') {
    stamp();
  } else if (command === 'current') {
    console.log(JSON.stringify({ fingerprint: fingerprint(), commit: commit() }));
  } else if (command === 'stage' && process.argv[3]) {
    stage(path.resolve(process.argv[3]));
  } else if (command === 'verify' || command === 'ensure') {
    const current = fingerprint(),
      packaged = packagedInfo();
    const fresh = packaged?.fingerprint === current;
    if (fresh) {
      console.log(`Packaged desktop app is current (${current}).`);
      process.exit(0);
    }
    console.log(
      packaged
        ? `Packaged desktop app is stale: built ${packaged.fingerprint || 'without a stamp'}, code is ${current}.`
        : 'No packaged desktop app found in web/release.',
    );
    if (command === 'verify') process.exit(1);
    withLock(ensure);
  } else {
    console.error('Usage: desktop-sync.cjs stamp | verify | ensure | current | stage <dir>');
    process.exit(2);
  }
}

if (require.main === module) main();

module.exports = { swapInto, withLock, fingerprint, electronEnv };
