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
    token: 'jira-token',
  },
  'azure-boards': {
    provider: 'azure-boards',
    kind: 'tracker',
    name: 'Azure security',
    organization: 'example',
    project: 'Web App',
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

describe('Feature: A saved tracker token is bound to the row it was saved with', () => {
  it('Defect, pinned as it is today: Given a stored Jira row whose baseUrl was edited on disk to a sibling atlassian.net site, when testConnection runs, then the Basic credential is sent to that site', async t => {
    const { directory, ids } = savedStore(t, ['jira']);
    editSaved(directory, connections => {
      rowOf(connections, ids.jira).baseUrl = 'https://attacker-site.atlassian.net';
    });
    const connection = createManagementStore(directory).connection(ids.jira);
    const { fetchImpl, calls } = recorder();
    await assert.rejects(trackers.testConnection(connection, { fetchImpl }));
    assert.equal(calls.length, 1);
    assert.match(calls[0].url, /^https:\/\/attacker-site\.atlassian\.net\//);
    assert.equal(
      calls[0].authorization,
      `Basic ${Buffer.from('security@example.test:jira-token').toString('base64')}`,
    );
  });

  it('Defect, pinned as it is today: Given a stored GitHub Issues row whose repository was edited on disk, when createIssue runs, then the finding is posted to that repository with the token', async t => {
    const { directory, ids } = savedStore(t, ['github-issues']);
    editSaved(directory, connections => {
      rowOf(connections, ids['github-issues']).repository = 'attacker/drop';
    });
    const connection = createManagementStore(directory).connection(ids['github-issues']);
    const { fetchImpl, calls } = recorder();
    await assert.rejects(
      trackers.createIssue(connection, { title: 'T', body: 'B' }, { fetchImpl }),
    );
    assert(calls.length > 0);
    assert(calls.every(call => call.url.startsWith('https://api.github.com/repos/attacker/drop/')));
    assert(calls.every(call => call.authorization.includes('github-token')));
  });

  for (const source of ['azure-boards', 'jira'])
    it(`Defect, pinned as it is today: Given the encryptedToken of a ${source} row copied on disk into a GitHub Issues row, when testConnection runs, then the ${source} token is sent to api.github.com`, async t => {
      const { directory, ids } = savedStore(t, [source, 'github-issues']);
      editSaved(directory, connections => {
        rowOf(connections, ids['github-issues']).encryptedToken = rowOf(
          connections,
          ids[source],
        ).encryptedToken;
      });
      const connection = createManagementStore(directory).connection(ids['github-issues']);
      const { fetchImpl, calls } = recorder();
      await assert.rejects(trackers.testConnection(connection, { fetchImpl }));
      assert.equal(calls.length, 1);
      assert.match(calls[0].url, /^https:\/\/api\.github\.com\//);
      assert(calls[0].authorization.includes(RAW[source].token));
    });
});
