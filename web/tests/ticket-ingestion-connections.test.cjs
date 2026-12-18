'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const tickets = require('../lib/ticket-ingestion.cjs');
const trackers = require('../lib/issue-trackers.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const JIRA = {
  id: 'jira-1',
  provider: 'jira',
  kind: 'tracker',
  name: 'Jira security',
  baseUrl: 'https://team.atlassian.net',
  username: 'analyst@example.test',
  project: 'SEC',
  issueType: 'Task',
  enabled: true,
  isDefault: false,
  token: 'fixture-jira-token',
};
const GITHUB = {
  id: 'github-1',
  provider: 'github-issues',
  kind: 'tracker',
  name: 'Application issues',
  repository: 'owner/first',
  enabled: true,
  isDefault: false,
  token: 'fixture-github-first',
};

/** A private THREATLINT_HOME for legacy tracker files, restored after the test. */
function privateHome(t) {
  const previous = process.env.THREATLINT_HOME;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-ticket-connections-'));
  process.env.THREATLINT_HOME = home;
  t.after(() => {
    if (previous === undefined) delete process.env.THREATLINT_HOME;
    else process.env.THREATLINT_HOME = previous;
    fs.rmSync(home, { recursive: true, force: true });
  });
  return home;
}

describe('Feature: ticket triage and Metrics use the Integrations connection of their provider', () => {
  it('Scenario: Given several GitHub Issues connections, when the GitHub tracker connection is chosen, then the enabled default wins over the first and disabled or other providers are skipped', async t => {
    privateHome(t);
    const rows = [
      { ...GITHUB, id: 'disabled', enabled: false, isDefault: true, repository: 'owner/off' },
      JIRA,
      GITHUB,
      {
        ...GITHUB,
        id: 'default',
        isDefault: true,
        repository: 'owner/default',
        token: 'fixture-default-token',
      },
    ];
    const saved = await tickets.savedConnection('github', async () => rows);
    assert.deepEqual(saved, {
      source: 'integrations',
      connection: { token: 'fixture-default-token', repository: 'owner/default' },
    });
    const first = await tickets.savedConnection('github', async () => rows.slice(0, 3));
    assert.equal(first.connection.repository, 'owner/first');
  });

  it('Scenario: Given a Jira and an Azure Boards connection, when their tracker connections are chosen, then the fields map to the triage shape and Jira syncs its own project', async t => {
    privateHome(t);
    const azure = {
      ...GITHUB,
      provider: 'azure-boards',
      organization: 'example',
      project: 'Application',
      token: 'fixture-azure-token',
    };
    const rows = async () => [JIRA, azure];
    assert.deepEqual((await tickets.savedConnection('jira', rows)).connection, {
      token: 'fixture-jira-token',
      url: 'https://team.atlassian.net',
      email: 'analyst@example.test',
      query: 'project = "SEC" ORDER BY created ASC',
    });
    assert.deepEqual((await tickets.savedConnection('azure-devops', rows)).connection, {
      token: 'fixture-azure-token',
      organization: 'example',
      project: 'Application',
    });
  });

  it('Scenario: Given Jira rows with and without a Security findings JQL and a legacy tracker-jira.json query, when the Jira connection is chosen, then the row query wins, then the legacy query, then the whole project', async t => {
    const home = privateHome(t);
    const own = { ...JIRA, triageQuery: ' project = SEC AND labels = security ' };
    // The JQL is an optional, non-secret Jira field of up to 1000 characters, saved trimmed.
    const { id: _id, ...unsaved } = own;
    assert.equal(
      trackers.validateConnection(unsaved).triageQuery,
      'project = SEC AND labels = security',
    );
    assert.equal(trackers.validateConnection({ ...unsaved, triageQuery: '' }).triageQuery, '');
    assert.throws(
      () => trackers.validateConnection({ ...unsaved, triageQuery: 'x'.repeat(1001) }),
      { status: 400, message: 'Enter a valid Security findings JQL' },
    );
    assert.equal(
      (await tickets.savedConnection('jira', async () => [own])).connection.query,
      'project = SEC AND labels = security',
    );
    assert.equal(
      (await tickets.savedConnection('jira', async () => [JIRA])).connection.query,
      'project = "SEC" ORDER BY created ASC',
    );
    fs.writeFileSync(
      path.join(home, 'tracker-jira.json'),
      JSON.stringify({
        token: 'fixture-legacy-token',
        url: 'https://legacy.atlassian.net',
        email: 'legacy@example.test',
        query: 'project = SEC AND labels = legacy',
      }),
    );
    const legacyQuery = await tickets.savedConnection('jira', async () => [JIRA]);
    // Only the legacy query is taken: the token and site stay the row's own.
    assert.deepEqual(legacyQuery, {
      source: 'integrations',
      connection: {
        token: 'fixture-jira-token',
        url: 'https://team.atlassian.net',
        email: 'analyst@example.test',
        query: 'project = SEC AND labels = legacy',
      },
    });
    assert.equal(
      (await tickets.savedConnection('jira', async () => [own])).connection.query,
      'project = SEC AND labels = security',
    );
  });

  it('Scenario: Given no Integrations connection, when a legacy tracker file exists, then it is read as a fallback; with neither the tracker is not connected', async t => {
    const home = privateHome(t);
    assert.equal(await tickets.savedConnection('github', async () => []), null);
    assert.equal(await tickets.isConnected('github', async () => []), false);
    fs.writeFileSync(
      path.join(home, 'tracker-github.json'),
      JSON.stringify({ token: 'fixture-legacy-token', repository: 'owner/legacy' }),
    );
    const legacy = await tickets.savedConnection('github', async () => []);
    assert.equal(legacy.source, 'legacy');
    assert.equal(legacy.connection.repository, 'owner/legacy');
    // An Integrations connection takes precedence over the legacy file.
    assert.equal(
      (await tickets.savedConnection('github', async () => [GITHUB])).connection.repository,
      'owner/first',
    );
  });

  it('Scenario: Given a stored connection that no longer validates, when it is chosen, then it is refused before any request and counts as not connected', async t => {
    privateHome(t);
    const edited = async () => [{ ...JIRA, baseUrl: 'https://evil.example' }];
    await assert.rejects(tickets.savedConnection('jira', edited), error => error.status === 400);
    assert.equal(await tickets.isConnected('jira', edited), false);
    await assert.rejects(
      tickets.fetchItems('jira', {
        refs: 'SEC-1',
        connections: edited,
        fetchImpl: async () => assert.fail('no request may be sent'),
      }),
      error => error.status === 400,
    );
  });

  it('Scenario: Given a Jira connection saved through Connect, when its tickets are triaged in the Workbench, then the request uses that connection and nothing is written to a tracker file', async t => {
    const calls = [];
    const harness = await startWorkbench(t, {
      integrations: {
        fetchImpl: async (url, options = {}) => {
          calls.push({ url: String(url), options });
          if (String(url).endsWith('/rest/api/3/issue/SEC-7'))
            return Response.json({
              key: 'SEC-7',
              fields: { summary: 'Injection', status: { statusCategory: { key: 'new' } } },
            });
          return Response.json({});
        },
      },
    });
    const { id: _id, ...jira } = JIRA;
    const connected = await harness.api('/api/management/connections/connect', jira);
    assert.equal(connected.status, 200, JSON.stringify(connected.body));
    const settings = await harness.api('/api/issue-trackers/jira/settings');
    assert.equal(settings.body.source, 'integrations');
    assert.equal(settings.body.hasToken, true);
    assert.doesNotMatch(JSON.stringify(settings.body), /fixture-jira-token/);
    const accepted = await harness.api('/api/issue-trackers/jira/triage', { references: 'SEC-7' });
    assert.equal(accepted.status, 201, JSON.stringify(accepted.body));
    const read = calls.find(call => call.url.endsWith('/rest/api/3/issue/SEC-7'));
    assert.equal(read.options.redirect, 'error');
    assert.equal(
      read.options.headers.Authorization,
      `Basic ${Buffer.from('analyst@example.test:fixture-jira-token').toString('base64')}`,
    );
    assert.equal(fs.existsSync(path.join(harness.home, 'tracker-jira.json')), false);
    const trackers = await harness.api('/api/trackers');
    assert.equal(trackers.body.trackers.find(item => item.id === 'jira').connected, true);
  });

  it('Scenario: Given a hosted profile worker, when the gateway hands it the organization trackers, then triage uses the handed-over row, never returns its token, and an empty hand-off disconnects it', async t => {
    const token = crypto.randomBytes(16).toString('hex');
    const headers = { 'x-threatlint-worker': token };
    const calls = [];
    const harness = await startWorkbench(t, {
      env: { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
      integrations: {
        fetchImpl: async (url, options = {}) => {
          calls.push({ url: String(url), options });
          return Response.json({
            key: 'SEC-7',
            fields: { summary: 'Injection', status: { statusCategory: { key: 'new' } } },
          });
        },
      },
    });
    const triage = () =>
      harness.request('POST', '/api/issue-trackers/jira/triage', { references: 'SEC-7' }, headers);
    // Before any hand-off the worker has no tracker, and its own registry is never read.
    const before = await triage();
    assert.equal(before.status, 412);
    assert.equal(before.body.error, 'Connect Jira in Settings → Integrations first');
    // Only the gateway's worker credential may hand trackers over.
    const handoff = (connections, choices) =>
      harness.request('POST', '/internal/management/trackers', { connections, choices }, headers);
    assert.equal(
      (await harness.request('POST', '/internal/management/trackers', { connections: [JIRA] }))
        .status,
      403,
    );
    assert.equal((await handoff('not-a-list')).status, 400);
    // Only the default carries a token here; every Jira connection is a choice by name, with no token.
    const handed = await handoff(
      [{ ...JIRA, isDefault: true, triageQuery: 'project = SEC AND labels = security' }],
      [
        { id: JIRA.id, provider: 'jira', name: JIRA.name, isDefault: true },
        { id: 'other', provider: 'jira', name: 'Jira operations', token: 'fixture-other-token' },
        { id: 'third', provider: 'jira', name: 'Jira platform' },
        { id: 'issues', provider: 'github-issues', name: 'Application issues' },
        { id: 7, provider: 'jira', name: 'malformed' },
      ],
    );
    assert.deepEqual(handed.body, { ok: true, count: 1 });
    const settings = await harness.request(
      'GET',
      '/api/issue-trackers/jira/settings',
      undefined,
      headers,
    );
    assert.equal(settings.body.source, 'integrations');
    assert.deepEqual(settings.body.connections, [
      { id: JIRA.id, name: JIRA.name, isDefault: true },
      { id: 'other', name: 'Jira operations', isDefault: false },
      { id: 'third', name: 'Jira platform', isDefault: false },
    ]);
    assert.doesNotMatch(JSON.stringify(settings.body), /fixture-other-token/);
    assert.doesNotMatch(JSON.stringify(settings.body), /fixture-jira-token/);
    const accepted = await triage();
    assert.equal(accepted.status, 201, JSON.stringify(accepted.body));
    assert.doesNotMatch(JSON.stringify(accepted.body), /fixture-jira-token/);
    assert.equal(
      calls[0].options.headers.Authorization,
      `Basic ${Buffer.from('analyst@example.test:fixture-jira-token').toString('base64')}`,
    );
    assert.deepEqual((await handoff([])).body, { ok: true, count: 0 });
    assert.equal((await triage()).status, 412);
    assert.equal(fs.existsSync(path.join(harness.home, 'tracker-jira.json')), false);
  });
});

describe('Feature: triage can name one of several connections, and the gateway hands over only what it needs', () => {
  it('Scenario: Given two Jira connections saved through Connect, when triage names the one that is not the default, then it uses that one; an unknown id is 404 and a malformed one 400, and settings list both by name only', async t => {
    const calls = [];
    const harness = await startWorkbench(t, {
      integrations: {
        fetchImpl: async (url, options = {}) => {
          calls.push({ url: String(url), options });
          return Response.json({
            key: 'SEC-7',
            fields: { summary: 'Injection', status: { statusCategory: { key: 'new' } } },
          });
        },
      },
    });
    const { id: _id, ...jira } = JIRA;
    const first = (await harness.api('/api/management/connections/connect', jira)).body.connection;
    const second = (
      await harness.api('/api/management/connections/connect', {
        ...jira,
        name: 'Jira operations',
        isDefault: true,
        token: 'fixture-second-token',
      })
    ).body.connection;
    const settings = await harness.api('/api/issue-trackers/jira/settings');
    assert.deepEqual(settings.body.connections, [
      { id: first.id, name: 'Jira security', isDefault: false },
      { id: second.id, name: 'Jira operations', isDefault: true },
    ]);
    assert.doesNotMatch(JSON.stringify(settings.body), /fixture-(jira|second)-token/);
    calls.length = 0;
    const chosen = await harness.api(`/api/issue-trackers/jira/triage?connection=${first.id}`, {
      references: 'SEC-7',
    });
    assert.equal(chosen.status, 201, JSON.stringify(chosen.body));
    assert.equal(
      calls[0].options.headers.Authorization,
      `Basic ${Buffer.from('analyst@example.test:fixture-jira-token').toString('base64')}`,
    );
    calls.length = 0;
    const unknown = await harness.api(
      `/api/issue-trackers/jira/triage?connection=${crypto.randomUUID()}`,
      { references: 'SEC-7' },
    );
    assert.deepEqual([unknown.status, unknown.body.error], [404, 'Connection not found']);
    const malformed = await harness.api('/api/issue-trackers/jira/triage?connection=../x', {
      references: 'SEC-7',
    });
    assert.equal(malformed.status, 400);
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given default, other, deleted and source-control rows, when the gateway prepares a hand-off for a named connection, then it holds each provider default and the named row once, and no password, private key or deleted row', async () => {
    const other = { ...JIRA, id: '00000000-0000-4000-8000-000000000002', token: 'fixture-other' };
    const deleted = { ...JIRA, id: '00000000-0000-4000-8000-000000000003', deletedAt: 1 };
    const rows = [
      { ...JIRA, isDefault: true },
      other,
      deleted,
      GITHUB,
      {
        id: '00000000-0000-4000-8000-000000000004',
        provider: 'azure-devops',
        kind: 'scm',
        organization: 'example',
        signIn: 'entra-password',
        password: 'fixture-password',
        enabled: true,
      },
    ];
    const ids = async connectionId =>
      (await tickets.prepareHandoff(rows, { connectionId })).map(row => [row.id, row.isDefault]);
    assert.deepEqual(await ids(undefined), [
      ['github-1', false],
      ['jira-1', true],
    ]);
    assert.deepEqual(await ids(other.id), [
      ['github-1', false],
      ['jira-1', true],
      [other.id, false],
    ]);
    assert.deepEqual(await ids('jira-1'), await ids(undefined));
    assert.deepEqual(await ids(deleted.id), await ids(undefined));
    // A worker keeps every handed row, so the named one is still there for ?connection=.
    assert.deepEqual(
      tickets.handoffRows(rows).map(row => row.id),
      ['jira-1', other.id, 'github-1'],
    );
    const handed = JSON.stringify(await tickets.prepareHandoff(rows, { connectionId: other.id }));
    assert.doesNotMatch(handed, /password|privateKey|deletedAt/);
    assert.deepEqual(Object.keys((await tickets.prepareHandoff([other]))[0]).sort(), [
      'baseUrl',
      'enabled',
      'id',
      'isDefault',
      'kind',
      'project',
      'provider',
      'token',
      'username',
    ]);
  });

  it('Scenario: Given a legacy tracker file with a plaintext token, when the Workbench seals it at start, then the token is sealed in place once and still read back, and settings never show either form', t => {
    const home = privateHome(t);
    const file = path.join(home, 'tracker-github.json');
    fs.writeFileSync(
      file,
      JSON.stringify({ token: 'fixture-legacy-token', repository: 'owner/legacy' }),
    );
    assert.deepEqual(tickets.sealLegacyTrackers(), ['github']);
    const sealed = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.equal(Object.hasOwn(sealed, 'token'), false);
    assert.match(sealed.encryptedToken, /^tlsec1:/);
    assert.equal(tickets.readConfig('github').token, 'fixture-legacy-token');
    const shown = tickets.publicConfig('github');
    assert.equal(shown.hasToken, true);
    assert.doesNotMatch(JSON.stringify(shown), /fixture-legacy-token|tlsec1|encryptedToken/);
    const before = fs.readFileSync(file);
    assert.deepEqual(tickets.sealLegacyTrackers(), []);
    assert(fs.readFileSync(file).equals(before));
    // The token is bound to its destination: a repository edited on disk reads as no saved tracker.
    fs.writeFileSync(file, JSON.stringify({ ...sealed, repository: 'attacker/drop' }));
    assert.deepEqual(tickets.readConfig('github'), {});
  });
});
