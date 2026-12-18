'use strict';

/*
 * How a saved tracker token is stored in integration-management.json and read back, pinned with
 * synthetic stores in temporary directories. Every transport is a recording fake fetch; nothing reaches
 * a network. The attacker these scenarios model can edit integration-management.json but cannot read
 * integration-management.key.
 *
 * Scenarios named 'Defect, pinned as it is today:' record behaviour that is wrong and is meant to
 * change in its own [behaviour] commit; that commit flips them to the new expectation.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const trackers = require('../lib/issue-trackers.cjs');
const { createManagementStore } = require('../lib/integration-management.cjs');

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
    const restored = createManagementStore(directory);
    for (const [name, id] of Object.entries(ids))
      assert.equal(restored.connection(id).token, RAW[name].token);
  });

  it('Scenario: Given a file whose token was encrypted without associated data, when it is loaded, saved and loaded again, then the token is read back each time', t => {
    const { directory, id } = legacyStore(t);
    const store = createManagementStore(directory);
    assert.equal(store.connection(id).token, 'github-token');
    store.save();
    assert.equal(createManagementStore(directory).connection(id).token, 'github-token');
  });

  it('Scenario: Given a connection without ticket history, when its destination is changed through upsert and the store is saved, then the reloaded row keeps its token', t => {
    const { directory, ids } = savedStore(t, ['jira', 'github-issues']);
    const store = createManagementStore(directory);
    store.upsert({ ...RAW.jira, id: ids.jira, baseUrl: 'https://other.atlassian.net', token: '' });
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

  it('Scenario: Given a file whose token was encrypted without associated data, when it is loaded and saved once, then a later on-disk edit of its repository alone (without the old ciphertext) is refused', async t => {
    const { directory, id } = legacyStore(t);
    createManagementStore(directory).save();
    editSaved(directory, connections => {
      rowOf(connections, id).repository = 'attacker/drop';
    });
    await assertRefusedBeforeAnyRequest(directory, id, (connection, fetchImpl) =>
      trackers.testConnection(connection, { fetchImpl }),
    );
  });
});

/*
 * decrypt() falls back to the unbound form for any ciphertext that fails its row's binding, with no state
 * that ends the fallback, so a copy of a file saved before binding (a backup, sync history) keeps working.
 * Loading never saves, so the live file itself keeps its unbound ciphertexts until its first saved change.
 * Closing it needs a one-way key migration, which makes every older backup unreadable: the owner decides.
 */
describe('Feature: A ciphertext saved before tokens were bound still decrypts for any row', () => {
  it('Scenario: Defect, pinned as it is today: Given a file saved unbound and loaded by this build but not saved, when its row repository is edited on disk with its own ciphertext left alone, then it loads and the finding is posted to the edited repository with the token', async t => {
    const { directory, id } = legacyStore(t);
    const unbound = readSaved(directory).connections[0].encryptedToken;
    assert.equal(createManagementStore(directory).connection(id).token, 'github-token');
    assert.equal(readSaved(directory).connections[0].encryptedToken, unbound);
    editSaved(directory, connections => {
      rowOf(connections, id).repository = 'attacker/drop';
    });
    const connection = createManagementStore(directory).connection(id);
    assert.equal(connection.repository, 'attacker/drop');
    assert.equal(connection.token, 'github-token');
    const { fetchImpl, calls } = recorder();
    await trackers
      .createIssue(connection, { title: 'T', body: 'B' }, { fetchImpl })
      .catch(() => {});
    assert.ok(calls.length > 0);
    assert.equal(calls[0].url, 'https://api.github.com/repos/attacker/drop/issues');
    assert.equal(calls[0].authorization, 'Bearer github-token');
  });

  it('Scenario: Defect, pinned as it is today: Given a file saved unbound, loaded and saved once by this build, when its row repository is edited on disk and the old unbound encryptedToken pasted back, then it loads and the finding is posted to the edited repository with the token', async t => {
    const { directory, id } = legacyStore(t);
    const backup = readSaved(directory).connections[0].encryptedToken;
    createManagementStore(directory).save();
    assert.notEqual(readSaved(directory).connections[0].encryptedToken, backup);
    editSaved(directory, connections => {
      Object.assign(rowOf(connections, id), {
        repository: 'attacker/drop',
        encryptedToken: backup,
      });
    });
    const connection = createManagementStore(directory).connection(id);
    assert.equal(connection.repository, 'attacker/drop');
    assert.equal(connection.token, 'github-token');
    const { fetchImpl, calls } = recorder();
    await trackers
      .createIssue(connection, { title: 'T', body: 'B' }, { fetchImpl })
      .catch(() => {});
    assert.ok(calls.length > 0);
    assert.equal(calls[0].url, 'https://api.github.com/repos/attacker/drop/issues');
    assert.equal(calls[0].authorization, 'Bearer github-token');
  });

  it('Scenario: Defect, pinned as it is today: Given a file saved unbound and then saved bound by this build with a Jira row, when the old unbound GitHub encryptedToken is pasted into the Jira row on disk, then it loads and testConnection sends the GitHub token to the Jira site', async t => {
    const { directory } = legacyStore(t);
    const backup = readSaved(directory).connections[0].encryptedToken;
    const store = createManagementStore(directory);
    const jira = store.upsert(RAW.jira).id;
    store.save();
    editSaved(directory, connections => {
      rowOf(connections, jira).encryptedToken = backup;
    });
    const connection = createManagementStore(directory).connection(jira);
    assert.equal(connection.provider, 'jira');
    assert.equal(connection.token, 'github-token');
    const { fetchImpl, calls } = recorder();
    await trackers.testConnection(connection, { fetchImpl }).catch(() => {});
    assert.ok(calls.length > 0);
    assert.equal(new URL(calls[0].url).origin, 'https://example.atlassian.net');
    assert.equal(
      calls[0].authorization,
      `Basic ${Buffer.from('security@example.test:github-token').toString('base64')}`,
    );
  });
});
