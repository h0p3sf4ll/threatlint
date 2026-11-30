'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { writeServiceNow, writeSemgrep } = require('../lib/threatlint-config.cjs');
const { writeConfig } = require('../lib/scanners.cjs');
const { createGitHubApp } = require('../lib/github-app.cjs');
const { createAwsParameters, FIELDS } = require('../lib/aws-parameters.cjs');
const { createTempCleanup } = require('../lib/temp-cleanup.cjs');

const GITHUB_ENVIRONMENT = [
  'THREATLINT_GITHUB_APP_ID',
  'THREATLINT_GITHUB_APP_INSTALLATION_ID',
  'THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE',
  'THREATLINT_GITHUB_APP_PRIVATE_KEY',
  'THREATLINT_GITHUB_API_URL',
];
const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const PEM = privateKey.export({ type: 'pkcs1', format: 'pem' });

// The environment this file changes is restored after it, so no other suite sees a private home.
let savedEnvironment;
before(() => {
  savedEnvironment = Object.fromEntries(
    ['THREATLINT_HOME', ...GITHUB_ENVIRONMENT].map(name => [name, process.env[name]]),
  );
  for (const name of GITHUB_ENVIRONMENT) delete process.env[name];
});
after(() => {
  for (const [name, value] of Object.entries(savedEnvironment)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-pid-pins-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  return root;
}

const pidTemporary = file => `${file}.${process.pid}.tmp`;
const temporaries = file =>
  fs
    .readdirSync(path.dirname(file))
    .filter(name => name.startsWith(`${path.basename(file)}.`) && name.endsWith('.tmp'));

/** A GitHub API stand-in that issues an installation token and lists one repository. */
async function fakeGitHub(url) {
  if (url.endsWith('/access_tokens'))
    return {
      ok: true,
      status: 201,
      json: async () => ({ token: `ghs_${'T'.repeat(36)}`, expires_at: '2099-01-01T00:00:00Z' }),
    };
  return {
    ok: true,
    status: 200,
    json: async () => ({ total_count: 1, repositories: [{ owner: { login: 'example-org' } }] }),
  };
}

/**
 * Each credential writer that names its temporary file after the process id, as
 * { name, file, newline, write(n), marker(n) }: write(n) saves the nth value through the writer's
 * public API, and marker(n) is text only that save puts in the file.
 */
function pidWriters(t) {
  const root = directory(t);
  const home = path.join(root, 'home');
  process.env.THREATLINT_HOME = home;
  const keyFile = path.join(root, 'app.pem');
  fs.writeFileSync(keyFile, PEM, { mode: 0o600 });
  const app = createGitHubApp({ fetch: fakeGitHub });
  const awsDirectory = path.join(root, 'aws');
  const aws = createAwsParameters({
    directory: awsDirectory,
    env: {},
    cli: async () => ({ code: 0, stdout: JSON.stringify({ cliAvailable: false, profiles: [] }) }),
  });
  t.after(() => aws.close());
  const awsSettings = n => ({
    profile: 'fixture',
    region: 'us-east-2',
    autoLoad: false,
    parameters: {
      ...Object.fromEntries(FIELDS.map(field => [field.key, ''])),
      OPENAI_API_KEY: `/fixture/key-${n}`,
    },
  });
  return [
    {
      name: 'servicenow',
      file: path.join(home, 'servicenow.json'),
      newline: true,
      write: async n =>
        writeServiceNow({
          instance: 'https://dev.service-now.com',
          clientId: 'client-id',
          clientSecret: `snow-secret-${n}`,
        }),
      marker: n => `snow-secret-${n}`,
    },
    {
      name: 'semgrep',
      file: path.join(home, 'semgrep.json'),
      newline: true,
      write: async n => writeSemgrep({ token: `semgrep-token-${n}`, deployment: 'example' }),
      marker: n => `semgrep-token-${n}`,
    },
    {
      name: 'scanners',
      file: path.join(home, 'defectdojo.json'),
      newline: true,
      write: async n => writeConfig('dojo', { url: 'https://dojo.test', token: `dojo-token-${n}` }),
      marker: n => `dojo-token-${n}`,
    },
    {
      name: 'github-app',
      file: path.join(home, 'github-app.json'),
      newline: true,
      write: async n =>
        app.save({
          appId: String(1000000 + n),
          installationId: '2000002',
          privateKeyFile: keyFile,
          apiUrl: 'https://api.github.com',
        }),
      marker: n => String(1000000 + n),
    },
    {
      name: 'aws-parameters',
      file: path.join(awsDirectory, 'aws-parameters.json'),
      newline: false,
      write: async n => aws.save(awsSettings(n)),
      marker: n => `/fixture/key-${n}`,
    },
  ];
}

/** The AVIT cleanup queue, with a remover that always fails so every cleanup is queued. */
function cleanupQueue(t) {
  const root = directory(t);
  const tempRoot = path.join(root, 'tmp');
  const queue = createTempCleanup({
    directory: path.join(root, 'profile'),
    tempRoot,
    remove: async () => {
      throw Object.assign(new Error('locked'), { code: 'EBUSY' });
    },
  });
  return {
    file: path.join(root, 'profile', 'pending-avit-cleanup.json'),
    entry: n => path.join(tempRoot, `threatlint-avit-run${n}`),
    queue,
  };
}

function trySymlink(t, target, link) {
  try {
    fs.symlinkSync(target, link, 'file');
    return true;
  } catch (error) {
    t.skip(`symlinks cannot be created here (${error.code})`);
    return false;
  }
}

describe('Feature: credential writers that name temporary files after the process id', () => {
  it('Scenario: Given each writer when it saves then the file is two-space JSON, with a trailing newline except for AWS parameters, and no temporary file remains', async t => {
    for (const writer of pidWriters(t)) {
      await writer.write(1);
      const raw = fs.readFileSync(writer.file, 'utf8');
      const pretty = JSON.stringify(JSON.parse(raw), null, 2);
      assert.equal(raw, writer.newline ? `${pretty}\n` : pretty, writer.name);
      assert.ok(raw.includes(writer.marker(1)), writer.name);
      assert.deepEqual(temporaries(writer.file), [], writer.name);
    }
  });

  it('Scenario: Given each writer when it saves then one write goes to <file>.<pid>.tmp with mode 0600 and no exclusive flag, then one rename onto the file', async t => {
    for (const writer of pidWriters(t)) {
      const calls = [];
      const { writeFileSync, renameSync } = fs;
      const write = t.mock.method(fs, 'writeFileSync', (file, data, options) => {
        if (String(file).startsWith(writer.file))
          calls.push({ op: 'write', file: String(file), options });
        return writeFileSync.call(fs, file, data, options);
      });
      const rename = t.mock.method(fs, 'renameSync', (from, to) => {
        if (String(to) === writer.file)
          calls.push({ op: 'rename', from: String(from), to: String(to) });
        return renameSync.call(fs, from, to);
      });
      try {
        await writer.write(1);
      } finally {
        write.mock.restore();
        rename.mock.restore();
      }
      assert.deepEqual(
        calls,
        [
          { op: 'write', file: pidTemporary(writer.file), options: { mode: 0o600 } },
          { op: 'rename', from: pidTemporary(writer.file), to: writer.file },
        ],
        writer.name,
      );
    }
  });

  // Defect, pinned as it is today: these writers have no cleanup, so a failed rename leaves
  // <file>.<pid>.tmp, holding the new credential, beside the file.
  it('Scenario: Given each writer already saved when a later rename fails then the same error surfaces, the file is unchanged and <file>.<pid>.tmp remains', async t => {
    for (const writer of pidWriters(t)) {
      await writer.write(1);
      const before = fs.readFileSync(writer.file);
      const failure = Object.assign(new Error('injected rename failure'), { code: 'EIO' });
      const { renameSync } = fs;
      const rename = t.mock.method(fs, 'renameSync', (from, to) => {
        if (String(to) !== writer.file) return renameSync.call(fs, from, to);
        throw failure;
      });
      try {
        await assert.rejects(
          async () => writer.write(2),
          error => error === failure,
          writer.name,
        );
      } finally {
        rename.mock.restore();
      }
      assert.deepEqual(fs.readFileSync(writer.file), before, writer.name);
      assert.deepEqual(
        temporaries(writer.file),
        [path.basename(pidTemporary(writer.file))],
        writer.name,
      );
    }
  });

  // Defect, pinned as it is today: the temporary name is predictable and opened without the
  // exclusive flag, so a symlink already at <file>.<pid>.tmp is followed and the credential is
  // written into the file it points to.
  it('Scenario: Given a symlink already at <file>.<pid>.tmp pointing outside when each writer saves then the credential is written through it into the outside file', async t => {
    for (const writer of pidWriters(t)) {
      await writer.write(1);
      const outside = path.join(directory(t), 'outside.txt');
      fs.writeFileSync(outside, 'outside');
      if (!trySymlink(t, outside, pidTemporary(writer.file))) return;
      await writer.write(2);
      assert.ok(fs.readFileSync(outside, 'utf8').includes(writer.marker(2)), writer.name);
      assert.equal(fs.lstatSync(writer.file).isSymbolicLink(), true, writer.name);
    }
  });

  it(
    'Scenario: Given each writer saved on POSIX when the file mode is read then it is owner read-write only',
    { skip: process.platform === 'win32' && 'POSIX file modes are not enforced on Windows' },
    async t => {
      for (const writer of pidWriters(t)) {
        await writer.write(1);
        assert.equal(fs.statSync(writer.file).mode & 0o777, 0o600, writer.name);
      }
    },
  );
});

describe('Feature: the AVIT cleanup retry queue is replaced through a temporary file', () => {
  it('Scenario: Given a cleanup that fails when it is queued then the queue file is the compact JSON array and no temporary file remains', async t => {
    const { file, entry, queue } = cleanupQueue(t);
    assert.deepEqual(await queue.cleanup(entry(1)), { removed: false, scheduled: true });
    assert.equal(fs.readFileSync(file, 'utf8'), JSON.stringify([entry(1)]));
    assert.deepEqual(temporaries(file), []);
  });

  it('Scenario: Given a cleanup that fails when it is queued then one write goes to <file>.<pid>.tmp with mode 0600 and no exclusive flag, then one rename onto the queue file', async t => {
    const { file, entry, queue } = cleanupQueue(t);
    const calls = [];
    const { writeFileSync, renameSync } = fs;
    const write = t.mock.method(fs, 'writeFileSync', (target, data, options) => {
      if (String(target).startsWith(file))
        calls.push({ op: 'write', file: String(target), options });
      return writeFileSync.call(fs, target, data, options);
    });
    const rename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (String(to) === file) calls.push({ op: 'rename', from: String(from), to: String(to) });
      return renameSync.call(fs, from, to);
    });
    try {
      await queue.cleanup(entry(1));
    } finally {
      write.mock.restore();
      rename.mock.restore();
    }
    assert.deepEqual(calls, [
      { op: 'write', file: pidTemporary(file), options: { mode: 0o600 } },
      { op: 'rename', from: pidTemporary(file), to: file },
    ]);
  });

  // Defect, pinned as it is today: persist() swallows the failure but does not clean up, so a
  // failed rename leaves <file>.<pid>.tmp in the profile.
  it('Scenario: Given a queued cleanup when the next rename fails then the cleanup reports it was not scheduled, the queue file is unchanged and <file>.<pid>.tmp remains', async t => {
    const { file, entry, queue } = cleanupQueue(t);
    await queue.cleanup(entry(1));
    const before = fs.readFileSync(file, 'utf8');
    const { renameSync } = fs;
    const rename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (String(to) !== file) return renameSync.call(fs, from, to);
      throw Object.assign(new Error('injected rename failure'), { code: 'EIO' });
    });
    let result;
    try {
      result = await queue.cleanup(entry(2));
    } finally {
      rename.mock.restore();
    }
    assert.deepEqual(result, { removed: false, scheduled: false });
    assert.equal(fs.readFileSync(file, 'utf8'), before);
    assert.deepEqual(temporaries(file), [path.basename(pidTemporary(file))]);
  });
});
