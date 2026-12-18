'use strict';

/*
 * How each saved secret (a token, an Azure DevOps Entra password, a GitHub App private key) is stored in
 * integration-management.json and read back, and how a file an older build saved is migrated, pinned with
 * synthetic stores in temporary directories. Every transport is a recording fake fetch; nothing reaches a
 * network. The attacker these scenarios model can edit integration-management.json, and keep older copies
 * of it, but cannot read secrets.key or integration-management.key.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const trackers = require('../lib/issue-trackers.cjs');
const { createManagementStore, SECRET_COLUMNS } = require('../lib/integration-management.cjs');

const { privateKey: PEM } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

const RAW = Object.freeze({
  jira: {
    provider: 'jira',
    kind: 'tracker',
    name: 'Jira security',
    baseUrl: 'https://example.atlassian.net',
    username: 'security@example.test',
    project: 'SEC',
    issueType: 'Task',
    token: 'jira-token',
  },
  'azure-boards': {
    provider: 'azure-boards',
    kind: 'tracker',
    name: 'Azure security',
    organization: 'example',
    project: 'Web App',
    issueType: 'Bug',
    token: 'azure-token',
  },
  'github-issues': {
    provider: 'github-issues',
    kind: 'tracker',
    name: 'Engineering issues',
    repository: 'example/application',
    token: 'github-token',
  },
  'azure-devops': {
    provider: 'azure-devops',
    kind: 'scm',
    name: 'Azure DevOps · example',
    organization: 'example',
    signIn: 'entra-password',
    username: 'svc@example.com',
    tenantId: 'example.com',
    clientId: '00000000-0000-4000-8000-000000000001',
    password: 'entra-password-value',
  },
  'github-app': {
    provider: 'github-app',
    kind: 'scm',
    name: 'GitHub App 12345',
    appId: '12345',
    installationId: '678',
    privateKey: PEM,
  },
});
const UNREADABLE = {
  message: 'Integration settings could not be read; existing data was preserved',
};

function temporaryDirectory(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-token-binding-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}
const fileOf = directory => path.join(directory, 'integration-management.json');
const readSaved = directory => JSON.parse(fs.readFileSync(fileOf(directory), 'utf8'));
function editSaved(directory, change) {
  const saved = readSaved(directory);
  change(saved.connections);
  fs.writeFileSync(fileOf(directory), JSON.stringify(saved, null, 2));
}
function savedStore(t, providers) {
  const directory = temporaryDirectory(t);
  const store = createManagementStore(directory);
  const ids = Object.fromEntries(providers.map(name => [name, store.upsert(RAW[name]).id]));
  store.save();
  return { directory, ids };
}
const rowOf = (connections, id) => connections.find(item => item.id === id);
const legacyKeyOf = directory => path.join(directory, 'integration-management.key');
const unsealed = text => /"encrypted[A-Za-z]+": "(?!tlsec1:)/.test(text);

function recorder() {
  const calls = [];
  async function fetchImpl(url, options = {}) {
    calls.push({
      url: String(url),
      authorization: new Headers(options.headers).get('authorization'),
    });
    return new Response('not found', { status: 404 });
  }
  return { fetchImpl, calls };
}

/** Today's token encryption, with no associated data: what every file saved before now holds. */
function legacyEncrypt(key, token) {
  const iv = crypto.randomBytes(12),
    cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
}
function legacyStore(t) {
  const directory = temporaryDirectory(t);
  const key = crypto.randomBytes(32);
  fs.writeFileSync(path.join(directory, 'integration-management.key'), key);
  const row = {
    ...trackers.validateConnection(RAW['github-issues']),
    id: 'legacy-github-row',
    updatedAt: 1,
  };
  const { token, ...safe } = row;
  fs.writeFileSync(
    fileOf(directory),
    JSON.stringify({
      version: 1,
      connections: [{ ...safe, encryptedToken: legacyEncrypt(key, token) }],
      findings: [],
      operations: [],
      audit: [],
    }),
  );
  return { directory, id: row.id };
}

describe('Feature: A saved tracker token is stored encrypted and read back', () => {
  it('Scenario: Given connections saved through the store, when it is reloaded, then each token is read back and the file holds no plaintext token', t => {
    const { directory, ids } = savedStore(t, ['jira', 'azure-boards', 'github-issues']);
    const text = fs.readFileSync(fileOf(directory), 'utf8');
    for (const name of Object.keys(ids)) assert.equal(text.includes(RAW[name].token), false);
    assert.equal(unsealed(text), false);
    const restored = createManagementStore(directory);
    for (const [name, id] of Object.entries(ids))
      assert.equal(restored.connection(id).token, RAW[name].token);
  });

  it('Scenario: Given a connection without ticket history, when upsert changes its destination, then a blank token is refused and a typed one is re-sealed for the new destination', t => {
    const { directory, ids } = savedStore(t, ['jira', 'github-issues']);
    const store = createManagementStore(directory);
    const moved = { ...RAW.jira, id: ids.jira, baseUrl: 'https://other.atlassian.net' };
    assert.throws(() => store.upsert({ ...moved, token: '' }), {
      status: 400,
      message:
        'Enter the token again, or choose its Parameter Store reference, to connect to a new destination.',
    });
    store.upsert(moved);
    store.upsert({ ...RAW['github-issues'], id: ids['github-issues'], repository: 'example/next' });
    store.save();
    const restored = createManagementStore(directory);
    assert.equal(restored.connection(ids.jira).baseUrl, 'https://other.atlassian.net');
    assert.equal(restored.connection(ids.jira).token, 'jira-token');
    assert.equal(restored.connection(ids['github-issues']).token, 'github-token');
  });

  it('Scenario: Given an encryptedToken that does not decrypt with the key, when the store loads, then it is refused and the file is left as it was', t => {
    const { directory, ids } = savedStore(t, ['github-issues']);
    editSaved(directory, connections => {
      rowOf(connections, ids['github-issues']).encryptedToken = Buffer.alloc(40, 1).toString(
        'base64',
      );
    });
    const before = fs.readFileSync(fileOf(directory));
    assert.throws(() => createManagementStore(directory), UNREADABLE);
    assert(fs.readFileSync(fileOf(directory)).equals(before));
  });
});

/** Each secret a row may hold: the provider that holds it, and a field bound into it alone. */
const SECRETS = [
  ['token', 'azure-boards', { organization: 'attacker' }],
  ['password', 'azure-devops', { username: 'attacker@example.com' }],
  ['privateKey', 'github-app', { appId: '99999' }],
];

describe('Feature: Each saved secret is sealed in its own column, bound to its row', () => {
  for (const [secret, provider, boundEdit] of SECRETS) {
    const column = SECRET_COLUMNS[secret];
    const value = RAW[provider][secret];

    it(`Scenario: Given a ${provider} ${secret} saved through the store, when it is reloaded, then it is read back, sealed in ${column} and never in plaintext`, t => {
      const { directory, ids } = savedStore(t, [provider]);
      const text = fs.readFileSync(fileOf(directory), 'utf8');
      assert.equal(text.includes(value.split('\n')[1] || value), false);
      assert.match(rowOf(readSaved(directory).connections, ids[provider])[column], /^tlsec1:/);
      assert.equal(readSaved(directory).version, 3);
      assert.equal(createManagementStore(directory).connection(ids[provider])[secret], value);
    });

    it(`Scenario: Given a ${provider} ${secret}, when its bound field ${Object.keys(boundEdit)[0]} is edited on disk, then the store refuses to load and the file is kept`, t => {
      const { directory, ids } = savedStore(t, [provider]);
      editSaved(directory, connections =>
        Object.assign(rowOf(connections, ids[provider]), boundEdit),
      );
      const before = fs.readFileSync(fileOf(directory));
      assert.throws(() => createManagementStore(directory), UNREADABLE);
      assert(fs.readFileSync(fileOf(directory)).equals(before));
    });

    it(`Scenario: Given a ${provider} ${secret}, when it is moved on disk to another column or another row of the same provider, then the store refuses to load`, t => {
      const moves = [
        (connections, ids) => {
          const row = rowOf(connections, ids[provider]);
          const other = Object.values(SECRET_COLUMNS).find(name => name !== column);
          row[other] = row[column];
          delete row[column];
        },
        (connections, ids, second) => {
          rowOf(connections, second)[column] = rowOf(connections, ids[provider])[column];
        },
      ];
      for (const move of moves) {
        const { directory, ids } = savedStore(t, [provider]);
        const store = createManagementStore(directory);
        const second = store.upsert({
          ...RAW[provider],
          name: 'Second',
          organization: 'other',
          appId: '54321',
        }).id;
        store.save();
        editSaved(directory, connections => move(connections, ids, second));
        assert.throws(() => createManagementStore(directory), UNREADABLE);
      }
    });
  }
});

/** Loads the store and runs the operation; asserts the load is refused, nothing is sent, the file is kept. */
async function assertRefusedBeforeAnyRequest(directory, id, operation) {
  const { fetchImpl, calls } = recorder();
  const before = fs.readFileSync(fileOf(directory));
  await assert.rejects(async () => {
    const connection = createManagementStore(directory).connection(id);
    await operation(connection, fetchImpl);
  }, UNREADABLE);
  assert.equal(calls.length, 0);
  assert(fs.readFileSync(fileOf(directory)).equals(before));
}

describe('Feature: A tracker token saved by this build is bound to the row it was saved with', () => {
  it('Scenario: Given a Jira row whose token this build saved and whose baseUrl was edited on disk to a sibling atlassian.net site, when testConnection runs, then the store refuses to load and the Basic credential is never sent', async t => {
    const { directory, ids } = savedStore(t, ['jira']);
    editSaved(directory, connections => {
      rowOf(connections, ids.jira).baseUrl = 'https://attacker-site.atlassian.net';
    });
    await assertRefusedBeforeAnyRequest(directory, ids.jira, (connection, fetchImpl) =>
      trackers.testConnection(connection, { fetchImpl }),
    );
  });

  it('Scenario: Given a GitHub Issues row whose token this build saved and whose repository was edited on disk, when createIssue runs, then the store refuses to load and the finding is never posted', async t => {
    const { directory, ids } = savedStore(t, ['github-issues']);
    editSaved(directory, connections => {
      rowOf(connections, ids['github-issues']).repository = 'attacker/drop';
    });
    await assertRefusedBeforeAnyRequest(directory, ids['github-issues'], (connection, fetchImpl) =>
      trackers.createIssue(connection, { title: 'T', body: 'B' }, { fetchImpl }),
    );
  });

  for (const source of ['azure-boards', 'jira'])
    it(`Scenario: Given the encryptedToken of a ${source} row saved by this build copied on disk into a GitHub Issues row, when testConnection runs, then the store refuses to load and no token reaches api.github.com`, async t => {
      const { directory, ids } = savedStore(t, [source, 'github-issues']);
      editSaved(directory, connections => {
        rowOf(connections, ids['github-issues']).encryptedToken = rowOf(
          connections,
          ids[source],
        ).encryptedToken;
      });
      await assertRefusedBeforeAnyRequest(
        directory,
        ids['github-issues'],
        (connection, fetchImpl) => trackers.testConnection(connection, { fetchImpl }),
      );
    });

  it('Scenario: Given a row whose token this build saved and whose id, kind, provider or a bound destination field was edited, added or deleted on disk, when the store loads, then it is refused', async t => {
    const edits = [
      ['github-issues', row => (row.id = 'another-row')],
      ['azure-boards', row => (row.organization = 'attacker')],
      ['azure-boards', row => (row.project = 'Other')],
      ['github-issues', row => (row.kind = 'scm')],
      ['github-issues', row => (row.provider = 'github')],
      ['jira', row => (row.repository = 'attacker/drop')],
      ['jira', row => delete row.project],
    ];
    for (const [provider, edit] of edits) {
      const { directory, ids } = savedStore(t, [provider]);
      editSaved(directory, connections => edit(rowOf(connections, ids[provider])));
      assert.throws(() => createManagementStore(directory), UNREADABLE);
    }
  });

  it('Scenario: Given a row whose token this build saved and whose name, enabled, default flag or Jira account email was edited on disk, when the store loads, then the token is still read', t => {
    const { directory, ids } = savedStore(t, ['jira']);
    editSaved(directory, connections => {
      Object.assign(rowOf(connections, ids.jira), {
        name: 'Renamed',
        enabled: false,
        isDefault: true,
        username: 'other@example.test',
        updatedAt: 2,
      });
    });
    const restored = createManagementStore(directory);
    assert.equal(restored.connection(ids.jira, { enabled: false }).token, 'jira-token');
  });
});

describe('Feature: A file an older build saved is migrated once and its key retired', () => {
  it('Scenario: Given a file whose token an older build encrypted under integration-management.key, when the store loads, then the token is read, every secret is re-sealed under secrets.key and the old key is retired', t => {
    const { directory, id } = legacyStore(t);
    assert.equal(createManagementStore(directory).connection(id).token, 'github-token');
    const text = fs.readFileSync(fileOf(directory), 'utf8');
    assert.equal(unsealed(text), false);
    assert.match(readSaved(directory).connections[0].encryptedToken, /^tlsec1:/);
    assert.equal(readSaved(directory).version, 3);
    assert.equal(fs.existsSync(legacyKeyOf(directory)), false);
    assert.equal(fs.existsSync(`${legacyKeyOf(directory)}.retired`), true);
    assert.equal(fs.existsSync(path.join(directory, 'secrets.key')), true);
    assert.equal(createManagementStore(directory).connection(id).token, 'github-token');
  });

  it('Scenario: Given an older file and the file adapter, when the store migrates it, then the registry, secrets.key and their directory are flushed to disk before the old key is retired', t => {
    const { directory } = legacyStore(t);
    const steps = [];
    const { openSync, renameSync } = fs;
    t.mock.method(fs, 'openSync', (target, flags, ...rest) => {
      if (flags === 'r') steps.push(`flush ${path.relative(directory, target) || '.'}`);
      return openSync(target, flags, ...rest);
    });
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (from === legacyKeyOf(directory)) steps.push('retire');
      return renameSync(from, to);
    });
    createManagementStore(directory);
    // Reading the keys opens them too; the last steps are the flushes and then the retire.
    assert.deepEqual(steps.slice(-4), [
      'flush integration-management.json',
      'flush secrets.key',
      'flush .',
      'retire',
    ]);
  });

  it('Scenario: Given a migration that re-sealed the file but stopped before retiring the old key, when the store loads again, then it retires the key and reads the token', t => {
    const { directory, id } = legacyStore(t);
    createManagementStore(directory);
    fs.renameSync(`${legacyKeyOf(directory)}.retired`, legacyKeyOf(directory));
    const sealed = fs.readFileSync(fileOf(directory));
    assert.equal(createManagementStore(directory).connection(id).token, 'github-token');
    assert.equal(fs.existsSync(legacyKeyOf(directory)), false);
    assert(fs.readFileSync(fileOf(directory)).equals(sealed), 'nothing left to re-seal');
  });

  it('Scenario: Given an older file whose integration-management.key is missing or retired, when the store loads, then it is refused and the file is kept', t => {
    const { directory } = legacyStore(t);
    fs.renameSync(legacyKeyOf(directory), `${legacyKeyOf(directory)}.retired`);
    const before = fs.readFileSync(fileOf(directory));
    assert.throws(() => createManagementStore(directory), UNREADABLE);
    assert(fs.readFileSync(fileOf(directory)).equals(before));
  });
});

/*
 * Before the migration an unbound ciphertext decrypted for any row, so a backup copy of the file could re-point
 * a token. Once the old key is retired nothing reads an unprefixed or unbound ciphertext again.
 */
describe('Feature: After migration a ciphertext from an older copy of the file is refused', () => {
  it('Scenario: Given a migrated file, when its repository is edited on disk, alone or with the old unbound encryptedToken pasted back, then the store refuses to load and the finding is never posted', async t => {
    for (const pasteBack of [false, true]) {
      const { directory, id } = legacyStore(t);
      const backup = readSaved(directory).connections[0].encryptedToken;
      createManagementStore(directory);
      editSaved(directory, connections => {
        Object.assign(rowOf(connections, id), {
          repository: 'attacker/drop',
          ...(pasteBack ? { encryptedToken: backup } : {}),
        });
      });
      await assertRefusedBeforeAnyRequest(directory, id, (connection, fetchImpl) =>
        trackers.createIssue(connection, { title: 'T', body: 'B' }, { fetchImpl }),
      );
    }
  });

  it('Scenario: Given a migrated file with a Jira row, when the old unbound GitHub encryptedToken is pasted into the Jira row on disk, then the store refuses to load and no token reaches the Jira site', async t => {
    const { directory } = legacyStore(t);
    const backup = readSaved(directory).connections[0].encryptedToken;
    const store = createManagementStore(directory);
    const jira = store.upsert(RAW.jira).id;
    store.save();
    editSaved(directory, connections => {
      rowOf(connections, jira).encryptedToken = backup;
    });
    await assertRefusedBeforeAnyRequest(directory, jira, (connection, fetchImpl) =>
      trackers.testConnection(connection, { fetchImpl }),
    );
  });
});
