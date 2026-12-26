'use strict';

/**
 * Launch-time updates from the published desktop release (desktop-latest). The app reads desktop-latest.json;
 * when it names a newer build than this one, it downloads this platform's archive, checks its size and SHA-256
 * against the manifest, unpacks it beside the installed app and hands it to the platform swap in updater.cjs.
 * Nothing is built on the user's computer, so Git, Node.js and npm are not needed.
 *
 * Network, file and archive access are injected so this module runs under plain Node in tests.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { Readable, Transform } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { execFile } = require('node:child_process');

const DEFAULT_BASE = 'https://github.com/Threatlint/threatlint/releases/download/desktop-latest/';
const MANIFEST = 'desktop-latest.json';
const SCHEMA = 'threatlint.desktop-release/v1';
const MAX_MANIFEST_BYTES = 256 * 1024;
const MAX_ASSET_BYTES = 1024 * 1024 * 1024;
const NEW_APPIMAGE = '.threatlint-new';

/** Release base URL; THREATLINT_UPDATE_URL may point at a mirror of the release files (https only). */
function releaseBase(env = process.env) {
  const value = env.THREATLINT_UPDATE_URL;
  if (!value) return DEFAULT_BASE;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error('THREATLINT_UPDATE_URL is not a valid URL');
  }
  if (url.protocol !== 'https:' || url.username || url.password)
    throw new Error('THREATLINT_UPDATE_URL must be an https URL without credentials');
  return url.href.endsWith('/') ? url.href : `${url.href}/`;
}

/** The release file this installation updates from, or the reason it cannot update itself. */
function assetFor({ platform = process.platform, arch = process.arch, env = process.env } = {}) {
  if (!['x64', 'arm64'].includes(arch)) return { reason: `no ${arch} build is published` };
  if (platform === 'win32') return { name: `Threatlint-windows-${arch}.zip`, kind: 'zip' };
  if (platform === 'darwin') return { name: `Threatlint-mac-${arch}.zip`, kind: 'zip' };
  if (platform === 'linux') {
    if (env.APPIMAGE)
      return { name: `Threatlint-linux-${arch}.AppImage`, kind: 'appimage', target: env.APPIMAGE };
    return {
      reason:
        'this copy was installed from a .deb or runs from a folder; update it with your package manager or a new download',
    };
  }
  return { reason: `${platform} builds are not published` };
}

/** Same build when one commit is a prefix of the other (build-info stores a short SHA, the manifest the full one). */
function sameBuild(releaseCommit, installedCommit) {
  const a = String(releaseCommit || '').toLowerCase(),
    b = String(installedCommit || '').toLowerCase();
  return (
    /^[0-9a-f]{7,40}$/.test(a) && /^[0-9a-f]{7,40}$/.test(b) && (a.startsWith(b) || b.startsWith(a))
  );
}

async function readManifest(fetchImpl, base) {
  const response = await fetchImpl(base + MANIFEST);
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`the release returned HTTP ${response.status}`);
  const text = await response.text();
  if (text.length > MAX_MANIFEST_BYTES) throw new Error('the release manifest is too large');
  let manifest;
  try {
    manifest = JSON.parse(text);
  } catch {
    throw new Error('the release manifest is not valid JSON');
  }
  if (
    manifest?.schema !== SCHEMA ||
    !/^[0-9a-f]{40}$/.test(String(manifest.commit || '')) ||
    !manifest.files ||
    typeof manifest.files !== 'object'
  ) {
    throw new Error('the release manifest has an unexpected format');
  }
  return manifest;
}

/** Stream a release file to disk, enforcing the manifest's size and SHA-256; a mismatch deletes the file. */
async function download(fetchImpl, url, file, { sha256, size }, onProgress = () => {}) {
  const response = await fetchImpl(url);
  if (!response.ok || !response.body)
    throw new Error(`Downloading the update returned HTTP ${response.status}`);
  const hash = crypto.createHash('sha256');
  let received = 0,
    shown = -1;
  const meter = new Transform({
    transform(chunk, _encoding, done) {
      received += chunk.length;
      if (received > size)
        return done(
          new Error('The update download is larger than the release says; it was discarded'),
        );
      hash.update(chunk);
      const percent = Math.floor((received * 100) / size);
      if (percent !== shown) {
        shown = percent;
        onProgress(percent);
      }
      return done(null, chunk);
    },
  });
  try {
    const body =
      typeof response.body.getReader === 'function'
        ? Readable.fromWeb(response.body)
        : response.body;
    await pipeline(body, meter, fs.createWriteStream(file, { mode: 0o600 }));
    if (received !== size) throw new Error('The update download was incomplete; it was discarded');
    if (hash.digest('hex') !== sha256)
      throw new Error('The update download does not match the release checksum; it was discarded');
  } catch (error) {
    fs.rmSync(file, { force: true });
    throw error;
  }
}

/** Unpack a release archive with the tools every supported OS ships (ditto on macOS, bsdtar on Windows 10+). */
function unzip(
  archive,
  destination,
  { platform = process.platform, env = process.env, run = execFile } = {},
) {
  // Only a drive-letter SystemRoot (as user-path.cjs requires): a UNC or relative one would choose which tar.exe runs.
  const systemRoot = env.SystemRoot || env.SYSTEMROOT || 'C:\\Windows';
  if (platform === 'win32' && !/^[a-z]:[\\/]/i.test(systemRoot))
    return Promise.reject(
      new Error('The update archive could not be unpacked (SystemRoot is not a local drive path)'),
    );
  fs.mkdirSync(destination, { recursive: true });
  const [command, args] =
    platform === 'darwin'
      ? ['/usr/bin/ditto', ['-x', '-k', archive, destination]]
      : platform === 'win32'
        ? [path.join(systemRoot, 'System32', 'tar.exe'), ['-xf', archive, '-C', destination]]
        : [];
  if (!command)
    return Promise.reject(new Error(`Unpacking updates is not supported on ${platform}`));
  return new Promise((resolve, reject) =>
    run(command, args, { windowsHide: true, timeout: 10 * 60_000 }, error =>
      error ? reject(new Error('The update archive could not be unpacked')) : resolve(),
    ),
  );
}

/** The app inside an unpacked archive: Threatlint.app on macOS, the folder holding Threatlint.exe on Windows. */
function locateBundle(directory, platform = process.platform) {
  const looksRight = folder =>
    platform === 'darwin'
      ? folder.endsWith('.app') && fs.existsSync(path.join(folder, 'Contents', 'MacOS'))
      : fs.existsSync(path.join(folder, 'Threatlint.exe'));
  if (platform !== 'darwin' && looksRight(directory)) return directory;
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const candidate = path.join(directory, entry.name);
    if (entry.isDirectory() && looksRight(candidate)) return candidate;
  }
  throw new Error('The update archive does not contain the Threatlint app');
}

/**
 * Decide and prepare an update. Resolves to { action: 'none' } (keep running), { action: 'swap', staged, commit }
 * for an unpacked app to swap in, or { action: 'replace-file', file, target, commit } for an AppImage.
 * An unreachable or not-yet-published release keeps the installed build (logged); a download or integrity
 * failure rejects so the caller can tell the user.
 */
async function prepareReleaseUpdate({
  info,
  stageDir,
  fetchImpl,
  log = () => {},
  status = () => {},
  platform = process.platform,
  arch = process.arch,
  env = process.env,
  extract = unzip,
}) {
  const asset = assetFor({ platform, arch, env });
  if (asset.reason) {
    log(`Release updates are off: ${asset.reason}.`);
    return { action: 'none' };
  }
  const base = releaseBase(env);
  status('Checking for updates…', 'desktop release');
  let manifest;
  try {
    manifest = await readManifest(fetchImpl, base);
  } catch (error) {
    log(`Could not check the desktop release (${error.message}); starting the installed build.`);
    return { action: 'none' };
  }
  if (!manifest) {
    log('The desktop release has no update manifest yet; starting the installed build.');
    return { action: 'none' };
  }
  log(`Desktop release ${manifest.commit.slice(0, 7)}; installed ${info.commit || 'unknown'}.`);
  if (sameBuild(manifest.commit, info.commit)) return { action: 'none' };
  const entry = manifest.files[asset.name];
  if (
    !entry ||
    !/^[0-9a-f]{64}$/.test(String(entry.sha256 || '')) ||
    !Number.isSafeInteger(entry.size) ||
    entry.size <= 0 ||
    entry.size > MAX_ASSET_BYTES
  ) {
    log(`The desktop release does not list ${asset.name}; starting the installed build.`);
    return { action: 'none' };
  }
  const commit = manifest.commit;
  const detail = `${info.commit || 'installed'} → ${commit.slice(0, 7)}`;
  status('Downloading update…', detail);
  const progress = percent => status('Downloading update…', `${detail} · ${percent}%`);
  if (asset.kind === 'appimage') {
    const file = `${asset.target}${NEW_APPIMAGE}`;
    await download(fetchImpl, base + encodeURIComponent(asset.name), file, entry, progress);
    return { action: 'replace-file', file, target: asset.target, commit };
  }
  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.mkdirSync(stageDir, { recursive: true });
  const archive = path.join(stageDir, asset.name);
  await download(fetchImpl, base + encodeURIComponent(asset.name), archive, entry, progress);
  status('Installing update…', detail);
  const unpacked = path.join(stageDir, 'app');
  await extract(archive, unpacked, { platform, env });
  fs.rmSync(archive, { force: true });
  return { action: 'swap', staged: locateBundle(unpacked, platform), commit };
}

module.exports = {
  prepareReleaseUpdate,
  assetFor,
  sameBuild,
  releaseBase,
  readManifest,
  download,
  unzip,
  locateBundle,
  DEFAULT_BASE,
  MANIFEST,
  SCHEMA,
  NEW_APPIMAGE,
};
