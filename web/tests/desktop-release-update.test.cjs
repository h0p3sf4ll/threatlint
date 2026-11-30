'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { it } = require('node:test');
const release = require('../desktop/release-update.cjs');

const COMMIT = 'a'.repeat(40);
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-release-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

/** A fake release server: the manifest plus files, each served from memory; records every URL fetched. */
function server({
  files = {},
  manifest,
  manifestStatus = 200,
  offline = false,
  overrides = {},
} = {}) {
  const seen = [];
  const listed =
    manifest === undefined
      ? {
          schema: release.SCHEMA,
          commit: COMMIT,
          publishedAt: '2026-11-29T00:00:00Z',
          files: Object.fromEntries(
            Object.entries(files).map(([name, bytes]) => [
              name,
              { sha256: sha(bytes), size: bytes.length, ...overrides[name] },
            ]),
          ),
        }
      : manifest;
  const fetchImpl = async url => {
    seen.push(url);
    if (offline) throw new Error('getaddrinfo ENOTFOUND github.com');
    const name = decodeURIComponent(url.slice(release.DEFAULT_BASE.length));
    if (name === release.MANIFEST)
      return new Response(manifestStatus === 200 ? JSON.stringify(listed) : 'missing', {
        status: manifestStatus,
      });
    return Object.hasOwn(files, name)
      ? new Response(files[name])
      : new Response('missing', { status: 404 });
  };
  return { fetchImpl, seen };
}

function run(
  t,
  {
    platform = 'win32',
    arch = 'x64',
    env = {},
    info = { commit: 'b'.repeat(7) },
    extract,
    ...serverOptions
  } = {},
) {
  const root = temporary(t);
  const { fetchImpl, seen } = server(serverOptions);
  const logs = [],
    statuses = [],
    extracted = [];
  const stageDir = path.join(root, '.threatlint-update');
  const fakeExtract =
    extract ||
    (async (archive, destination) => {
      extracted.push([path.basename(archive), fs.readFileSync(archive, 'utf8')]);
      fs.mkdirSync(destination, { recursive: true });
      if (platform === 'darwin')
        fs.mkdirSync(path.join(destination, 'Threatlint.app', 'Contents', 'MacOS'), {
          recursive: true,
        });
      else fs.writeFileSync(path.join(destination, 'Threatlint.exe'), 'exe');
    });
  const result = release.prepareReleaseUpdate({
    info,
    stageDir,
    fetchImpl,
    platform,
    arch,
    env,
    extract: fakeExtract,
    log: line => logs.push(line),
    status: (title, detail) => statuses.push(`${title} ${detail}`),
  });
  return { result, logs, statuses, seen, extracted, stageDir, root };
}

it('names the release file each installation updates from', () => {
  assert.deepEqual(release.assetFor({ platform: 'win32', arch: 'arm64', env: {} }), {
    name: 'Threatlint-windows-arm64.zip',
    kind: 'zip',
  });
  assert.deepEqual(release.assetFor({ platform: 'darwin', arch: 'x64', env: {} }), {
    name: 'Threatlint-mac-x64.zip',
    kind: 'zip',
  });
  assert.deepEqual(
    release.assetFor({
      platform: 'linux',
      arch: 'x64',
      env: { APPIMAGE: '/home/me/Threatlint.AppImage' },
    }),
    {
      name: 'Threatlint-linux-x64.AppImage',
      kind: 'appimage',
      target: '/home/me/Threatlint.AppImage',
    },
  );
  assert.match(
    release.assetFor({ platform: 'linux', arch: 'x64', env: {} }).reason,
    /package manager/,
  );
  assert.match(
    release.assetFor({ platform: 'win32', arch: 'ia32', env: {} }).reason,
    /no ia32 build/,
  );
});

it('compares the short installed commit with the full release commit', () => {
  assert.equal(release.sameBuild(COMMIT, 'aaaaaaa'), true);
  assert.equal(release.sameBuild(COMMIT, 'bbbbbbb'), false);
  assert.equal(release.sameBuild(COMMIT, 'unknown'), false, 'an unstamped build always updates');
  assert.equal(release.sameBuild(COMMIT, ''), false);
});

it('uses the published release unless an https mirror is configured', () => {
  assert.equal(release.releaseBase({}), release.DEFAULT_BASE);
  assert.equal(
    release.releaseBase({ THREATLINT_UPDATE_URL: 'https://mirror.example/threatlint' }),
    'https://mirror.example/threatlint/',
  );
  assert.throws(
    () => release.releaseBase({ THREATLINT_UPDATE_URL: 'http://mirror.example/' }),
    /https URL/,
  );
  assert.throws(
    () => release.releaseBase({ THREATLINT_UPDATE_URL: 'https://user:pw@mirror.example/' }),
    /without credentials/,
  );
});

it('downloads, verifies and unpacks a newer Windows build for the swap', async t => {
  const zip = Buffer.from('windows build');
  const fixture = run(t, { files: { 'Threatlint-windows-x64.zip': zip } });
  const result = await fixture.result;
  assert.equal(result.action, 'swap');
  assert.equal(result.commit, COMMIT);
  assert.equal(result.staged, path.join(fixture.stageDir, 'app'));
  assert.deepEqual(fixture.extracted, [['Threatlint-windows-x64.zip', 'windows build']]);
  assert.equal(
    fs.existsSync(path.join(fixture.stageDir, 'Threatlint-windows-x64.zip')),
    false,
    'the archive is removed once unpacked',
  );
  assert.deepEqual(fixture.seen, [
    release.DEFAULT_BASE + 'desktop-latest.json',
    release.DEFAULT_BASE + 'Threatlint-windows-x64.zip',
  ]);
  assert.ok(fixture.statuses.some(line => /Downloading update… .*100%/.test(line)));
});

it('finds Threatlint.app in a macOS archive', async t => {
  const fixture = run(t, {
    platform: 'darwin',
    arch: 'arm64',
    files: { 'Threatlint-mac-arm64.zip': Buffer.from('mac build') },
  });
  const result = await fixture.result;
  assert.equal(result.staged, path.join(fixture.stageDir, 'app', 'Threatlint.app'));
});

it('downloads a new AppImage beside the running one', async t => {
  const root = temporary(t);
  const target = path.join(root, 'Threatlint-linux-x64.AppImage');
  const fixture = run(t, {
    platform: 'linux',
    env: { APPIMAGE: target },
    files: { 'Threatlint-linux-x64.AppImage': Buffer.from('appimage') },
  });
  const result = await fixture.result;
  assert.deepEqual(result, {
    action: 'replace-file',
    file: `${target}.threatlint-new`,
    target,
    commit: COMMIT,
  });
  assert.equal(fs.readFileSync(result.file, 'utf8'), 'appimage');
});

it('does nothing when this is already the published build', async t => {
  const fixture = run(t, {
    info: { commit: 'aaaaaaa' },
    files: { 'Threatlint-windows-x64.zip': Buffer.from('same') },
  });
  assert.deepEqual(await fixture.result, { action: 'none' });
  assert.equal(fixture.seen.length, 1, 'only the manifest is read');
});

it('keeps the installed build when the release is offline, unpublished, malformed or lacks this platform', async t => {
  for (const [options, message] of [
    [{ offline: true }, /Could not check the desktop release \(getaddrinfo ENOTFOUND/],
    [{ manifestStatus: 404 }, /no update manifest yet/],
    [{ manifest: { schema: 'other', commit: COMMIT, files: {} } }, /unexpected format/],
    [
      { files: { 'Threatlint-mac-x64.zip': Buffer.from('mac only') } },
      /does not list Threatlint-windows-x64\.zip/,
    ],
  ]) {
    const fixture = run(t, options);
    assert.deepEqual(await fixture.result, { action: 'none' });
    assert.match(fixture.logs.join('\n'), message);
  }
});

it('discards a download that does not match the release checksum or size', async t => {
  const tampered = run(t, {
    files: { 'Threatlint-windows-x64.zip': Buffer.from('tampered') },
    overrides: { 'Threatlint-windows-x64.zip': { sha256: sha(Buffer.from('original')) } },
  });
  await assert.rejects(tampered.result, /does not match the release checksum/);
  assert.deepEqual(tampered.extracted, [], 'nothing is unpacked');
  assert.deepEqual(fs.readdirSync(tampered.stageDir), [], 'the download is deleted');

  const longer = run(t, {
    files: { 'Threatlint-windows-x64.zip': Buffer.from('longer than listed') },
    overrides: { 'Threatlint-windows-x64.zip': { size: 4 } },
  });
  await assert.rejects(longer.result, /larger than the release says/);
  assert.deepEqual(longer.extracted, []);
});

it('rejects an archive that does not contain the app', async t => {
  const fixture = run(t, {
    files: { 'Threatlint-windows-x64.zip': Buffer.from('empty') },
    extract: async (_archive, destination) => fs.mkdirSync(destination, { recursive: true }),
  });
  await assert.rejects(fixture.result, /does not contain the Threatlint app/);
});

it('unpacks with ditto on macOS and the built-in bsdtar on Windows', async () => {
  const calls = [];
  const runImpl = (command, args, _options, done) => {
    calls.push([command, ...args]);
    done(null);
  };
  const destination = path.join(os.tmpdir(), `threatlint-unzip-${process.pid}`);
  try {
    await release.unzip('/tmp/a.zip', destination, { platform: 'darwin', env: {}, run: runImpl });
    await release.unzip('C:\\a.zip', destination, {
      platform: 'win32',
      env: { SystemRoot: 'C:\\Windows' },
      run: runImpl,
    });
  } finally {
    fs.rmSync(destination, { recursive: true, force: true });
  }
  assert.deepEqual(calls[0], ['/usr/bin/ditto', '-x', '-k', '/tmp/a.zip', destination]);
  assert.deepEqual(calls[1], [
    path.join('C:\\Windows', 'System32', 'tar.exe'),
    '-xf',
    'C:\\a.zip',
    '-C',
    destination,
  ]);
  await assert.rejects(
    release.unzip('/tmp/a.zip', destination, { platform: 'linux', env: {}, run: runImpl }),
    /not supported on linux/,
  );
});
