'use strict';

/*
 * The credential stores behind Settings → DefectDojo and the triage trackers: the one encrypted DefectDojo
 * row (scanners.cjs over integration-management.cjs) and the one-time move of a plaintext defectdojo.json into
 * it, the self-hosted address rule on its URL and requests, the environment of the CLI it runs, the sealed
 * tracker-<id>.json tokens and their soft delete (ticket-ingestion.cjs), and DefectDojo triage through the HTTP
 * route. Every transport is a fake fetch; nothing reaches a network. Each scenario's registry is
 * THREATLINT_STATE_DIR (<home>/workbench), as server.js keeps it.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// A private home for the whole file, in place before any module under test reads it.
const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-credential-stores-'));
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');
for (const name of [
  'THREATLINT_STATE_DIR',
  'THREATLINT_DOJO_URL',
  'THREATLINT_DOJO_TOKEN',
  'THREATLINT_PROFILE_WORKER',
  'THREATLINT_SCM_ALLOW_PRIVATE_HOSTS',
])
  delete process.env[name];

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const scanners = require('../lib/scanners.cjs');
const tickets = require('../lib/ticket-ingestion.cjs');
const metrics = require('../lib/defectdojo-metrics.cjs');
const {
  createManagementStore,
  sharedManagementStore,
  DEFECTDOJO_SETTINGS_ID,
} = require('../lib/integration-management.cjs');
const { PRIVATE_HOST_MESSAGE } = require('../lib/trackers/transport.cjs');

after(() => {
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const DOJO = 'https://dojo.example.test';
const DOJO_TOKEN = 'dojo-settings-token-0123';

/** A new home, and so a new registry (<home>/workbench), for one scenario or one row of it. */
function freshHome() {
  const home = fs.mkdtempSync(path.join(SANDBOX, 'home-'));
  process.env.THREATLINT_HOME = home;
  process.env.THREATLINT_STATE_DIR = path.join(home, 'workbench');
  return home;
}
/** Sets (or, for undefined, removes) environment variables until the scenario ends. */
function environment(t, values) {
  const previous = Object.fromEntries(Object.keys(values).map(name => [name, process.env[name]]));
  const apply = entries => {
    for (const [name, value] of Object.entries(entries))
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
  };
  t.after(() => apply(previous));
  return apply;
}
const registryFile = home => path.join(home, 'workbench', 'integration-management.json');
const reply = (body, status = 200) => ({
  ok: status < 400,
  status,
  text: async () => JSON.stringify(body),
});
function recordingFetch(calls, answer = () => reply({ count: 0, results: [] })) {
  return async (url, options = {}) => {
    calls.push({ url: String(url), options });
    return answer(String(url), options);
  };
}

describe('Feature: one DefectDojo credential store', () => {
  it('Scenario: Given a plaintext defectdojo.json, when DefectDojo is first read, then its token moves into the encrypted Settings row and the file is kept soft-deleted without it, once', () => {
    const home = freshHome();
    const legacy = path.join(home, 'defectdojo.json');
    fs.writeFileSync(legacy, JSON.stringify({ url: `${DOJO}/api/v2/`, token: DOJO_TOKEN }));
    const visible = scanners.publicConfig('dojo');
    assert.deepEqual(
      [visible.url, visible.hasToken, visible.tokenSource, visible.path, visible.encrypted],
      [DOJO, true, 'saved', registryFile(home), true],
    );
    assert.deepEqual(scanners.connection('dojo'), { tool: 'dojo', url: DOJO, token: DOJO_TOKEN });
    const moved = JSON.parse(fs.readFileSync(legacy, 'utf8'));
    assert.deepEqual(
      [moved.url, moved.token, moved.deletedBy, new Date(moved.deletedAt).toISOString()],
      [DOJO, '', 'workbench-migration', moved.deletedAt],
    );
    const registry = fs.readFileSync(registryFile(home), 'utf8');
    assert.equal(registry.includes(DOJO_TOKEN), false);
    const stored = createManagementStore(path.join(home, 'workbench'));
    assert.equal(stored.defectDojoSettings().token, DOJO_TOKEN);
    assert.ok(stored.state.audit.some(entry => entry.action === 'connection.migrated'));
    // Idempotent: a second read changes neither file.
    const before = [fs.readFileSync(legacy, 'utf8'), registry];
    assert.equal(scanners.readConfig('dojo').token, DOJO_TOKEN);
    assert.deepEqual(
      [fs.readFileSync(legacy, 'utf8'), fs.readFileSync(registryFile(home), 'utf8')],
      before,
    );
  });

  it('Scenario: Given a defectdojo.json that is already soft-deleted, has no token or names a refused URL, when DefectDojo is read, then nothing is moved and the file is left as it is', () => {
    for (const legacy of [
      { url: DOJO, token: DOJO_TOKEN, deletedAt: '2026-12-01T00:00:00.000Z' },
      { url: DOJO, token: '' },
      { url: 'http://dojo.example.test', token: DOJO_TOKEN },
      { url: 'https://127.0.0.1', token: DOJO_TOKEN },
      // Accepted by the save rule, but every request to a loopback name is refused.
      { url: 'https://localhost:8443', token: DOJO_TOKEN },
      { url: 'https://dojo.localhost', token: DOJO_TOKEN },
      { url: DOJO, token: 'has space' },
    ]) {
      const home = freshHome();
      const file = path.join(home, 'defectdojo.json');
      fs.writeFileSync(file, JSON.stringify(legacy));
      assert.deepEqual(scanners.readConfig('dojo'), { url: '', token: '' }, JSON.stringify(legacy));
      assert.equal(fs.readFileSync(file, 'utf8'), JSON.stringify(legacy));
    }
  });

  it('Scenario: Given a Settings row, live or removed, when `threatlint dojo login` later writes a fresh defectdojo.json, then neither the row nor the file changes', () => {
    for (const cleared of [false, true]) {
      const home = freshHome();
      scanners.writeConfig('dojo', { url: DOJO, token: DOJO_TOKEN });
      if (cleared) scanners.clearConfig('dojo');
      const registry = fs.readFileSync(registryFile(home), 'utf8');
      const login = JSON.stringify({
        url: 'https://cli.example.test',
        token: 'cli-login-token-0123',
      });
      fs.writeFileSync(path.join(home, 'defectdojo.json'), login);
      assert.deepEqual(
        scanners.readConfig('dojo'),
        cleared ? { url: '', token: '' } : { url: DOJO, token: DOJO_TOKEN },
      );
      assert.equal(fs.readFileSync(path.join(home, 'defectdojo.json'), 'utf8'), login);
      assert.equal(fs.readFileSync(registryFile(home), 'utf8'), registry);
    }
  });

  it('Scenario: Given the Issue-management routes registered a registry directory, when Settings → DefectDojo is saved, then it is saved in that registry', t => {
    freshHome();
    const registered = fs.mkdtempSync(path.join(SANDBOX, 'storage-'));
    scanners.useRegistryDirectory(registered);
    t.after(() => scanners.useRegistryDirectory(null));
    scanners.writeConfig('dojo', { url: DOJO, token: DOJO_TOKEN });
    assert.equal(
      scanners.publicConfig('dojo').path,
      path.join(registered, 'integration-management.json'),
    );
    assert.equal(createManagementStore(registered).defectDojoSettings().token, DOJO_TOKEN);
  });

  it('Scenario: Given the Settings row without a test ID, when it is used as a ticket target, then it is refused; once it has ticket history, Settings cannot clear it', () => {
    const home = freshHome();
    scanners.writeConfig('dojo', { url: DOJO, token: DOJO_TOKEN });
    const store = sharedManagementStore(path.join(home, 'workbench'));
    assert.throws(() => store.connection(DEFECTDOJO_SETTINGS_ID, { kind: 'tracker' }), {
      status: 409,
      message: /Add a DefectDojo test ID/,
    });
    store.state.operations.push({ connectionId: DEFECTDOJO_SETTINGS_ID });
    assert.throws(() => scanners.clearConfig('dojo'), {
      status: 409,
      message: /Disable it there instead of clearing it here/,
    });
    assert.equal(scanners.readConfig('dojo').token, DOJO_TOKEN);
  });

  it('Scenario: Given Settings → DefectDojo, when it is saved and cleared, then the registry holds the token encrypted, no defectdojo.json is written, and clearing soft-deletes the row', () => {
    const home = freshHome();
    scanners.writeConfig('dojo', { url: DOJO, token: DOJO_TOKEN });
    assert.deepEqual(scanners.readConfig('dojo'), { url: DOJO, token: DOJO_TOKEN });
    assert.equal(fs.existsSync(path.join(home, 'defectdojo.json')), false);
    assert.equal(fs.readFileSync(registryFile(home), 'utf8').includes(DOJO_TOKEN), false);
    assert.equal(scanners.clearConfig('dojo'), true);
    assert.deepEqual(scanners.readConfig('dojo'), { url: '', token: '' });
    assert.equal(scanners.clearConfig('dojo'), false);
    const [removed] = JSON.parse(fs.readFileSync(registryFile(home), 'utf8')).connections;
    assert.equal(removed.id, DEFECTDOJO_SETTINGS_ID);
    assert.equal(typeof removed.deletedAt, 'string');
    assert.equal(Object.hasOwn(removed, 'encryptedToken'), false);
    scanners.writeConfig('dojo', { url: DOJO, token: 'dojo-settings-token-4567' });
    assert.equal(scanners.readConfig('dojo').token, 'dojo-settings-token-4567');
  });

  it('Scenario: Given a threatlint command, when its environment is built, then only a dojo command gets the Settings URL and token', () => {
    freshHome();
    assert.deepEqual(scanners.cliEnvironment(['dojo', 'fetch', 'DOJO-1']), {});
    scanners.writeConfig('dojo', { url: DOJO, token: DOJO_TOKEN });
    assert.deepEqual(scanners.cliEnvironment(['dojo', 'checkout', 'DOJO-1']), {
      THREATLINT_DOJO_URL: DOJO,
      THREATLINT_DOJO_TOKEN: DOJO_TOKEN,
    });
    for (const args of [['sonar', 'fetch'], ['semgrep', 'rule-base'], []])
      assert.deepEqual(scanners.cliEnvironment(args), {}, args.join(' '));
  });
});

describe('Feature: the self-hosted address rule on Settings → DefectDojo', () => {
  it('Scenario: Given a DefectDojo URL on a loopback, link-local or unspecified literal or another tracker family, when it is saved, then it is refused; a private literal is left to the request rule', () => {
    for (const [url, message] of [
      ['https://127.0.0.1', /loopback, link-local or unspecified/],
      ['https://[::1]/dojo', /loopback, link-local or unspecified/],
      ['https://169.254.169.254', /loopback, link-local or unspecified/],
      ['https://0.0.0.0', /loopback, link-local or unspecified/],
      ['https://team.atlassian.net', /Use the HTTPS DefectDojo URL/],
    ])
      assert.throws(() => scanners.validateBaseUrl(url, 'dojo'), message, url);
    assert.equal(scanners.validateBaseUrl('https://10.0.0.5/api/v2/', 'dojo'), 'https://10.0.0.5');
    assert.equal(scanners.validateBaseUrl('https://127.0.0.1', 'sonar'), 'https://127.0.0.1');
  });

  it('Scenario: Given a private DefectDojo address, when the token check or a metrics sync connects, then a profile worker refuses it before fetch unless the operator opted in', async t => {
    freshHome();
    const url = 'https://10.0.0.5';
    scanners.writeConfig('dojo', { url, token: DOJO_TOKEN });
    // [THREATLINT_PROFILE_WORKER, THREATLINT_SCM_ALLOW_PRIVATE_HOSTS, sent]
    const apply = environment(t, {
      THREATLINT_PROFILE_WORKER: undefined,
      THREATLINT_SCM_ALLOW_PRIVATE_HOSTS: undefined,
    });
    for (const [worker, optIn, sent] of [
      [undefined, undefined, true],
      ['1', undefined, false],
      ['1', '1', true],
    ]) {
      apply({ THREATLINT_PROFILE_WORKER: worker, THREATLINT_SCM_ALLOW_PRIVATE_HOSTS: optIn });
      const calls = [];
      const fetchImpl = recordingFetch(calls);
      for (const check of [
        () => scanners.validateToken('dojo', url, DOJO_TOKEN, { fetchImpl }),
        () => metrics.fetchMetrics({ fetchImpl }),
      ])
        if (sent) await check();
        else await assert.rejects(check(), { status: 400, message: PRIVATE_HOST_MESSAGE });
      assert.equal(calls.length, sent ? 2 : 0, JSON.stringify([worker, optIn]));
    }
  });

  it('Scenario: Given the global fetch passed as fetchImpl, when a DefectDojo request is sent, then it still takes the address-checked, pinned path', async () => {
    await assert.rejects(
      scanners.dojoFetch('https://127.0.0.1/api/v2/findings/', {}, { fetchImpl: globalThis.fetch }),
      /Outside the address rule/,
    );
  });
});

describe('Feature: sealed triage tracker settings', () => {
  // [tracker, its saved scope, a scope edit the sealed token is bound to]
  const TRACKERS = [
    ['github', { repository: 'owner/repo' }, { repository: 'owner/other' }],
    ['azure-devops', { organization: 'contoso', project: 'Web' }, { project: 'Other' }],
    [
      'jira',
      { url: 'https://team.atlassian.net', email: 'a@example.test', query: 'project = SEC' },
      { email: 'b@example.test' },
    ],
  ];

  it('Scenario: Given a plaintext tracker file from an older build, when it is read, then the token is sealed in place and only opens for the scope it was saved with', () => {
    for (const [id, scope, edit] of TRACKERS) {
      const home = freshHome();
      const file = path.join(home, `tracker-${id}.json`);
      const token = `${id}-plaintext-token-0123`;
      fs.writeFileSync(file, JSON.stringify({ ...scope, token }));
      assert.equal(tickets.readConfig(id).token, token, id);
      const sealed = JSON.parse(fs.readFileSync(file, 'utf8'));
      assert.equal(Object.hasOwn(sealed, 'token'), false, id);
      assert.equal(typeof sealed.encryptedToken, 'string', id);
      assert.equal(fs.readFileSync(file, 'utf8').includes(token), false, id);
      assert.equal(fs.readFileSync(path.join(home, 'tracker-settings.key')).length, 32, id);
      assert.deepEqual(tickets.readConfig(id), { ...scope, token }, id);
      assert.equal(tickets.publicConfig(id).hasToken, true, id);
      fs.writeFileSync(file, JSON.stringify({ ...sealed, ...edit }));
      assert.deepEqual(tickets.readConfig(id), {}, `${id}: a moved scope does not open`);
    }
  });

  it('Scenario: Given a sealed tracker file without its key, when it is read or another tracker is saved, then it reads as not configured, the save is refused and no new key is made', () => {
    const home = freshHome();
    tickets.writeConfig('github', { repository: 'owner/repo', token: 'gh-token-0123' });
    fs.rmSync(path.join(home, 'tracker-settings.key'));
    const sealed = fs.readFileSync(path.join(home, 'tracker-github.json'), 'utf8');
    assert.equal(tickets.publicConfig('github').hasToken, false);
    assert.throws(
      () => tickets.writeConfig('jira', { ...TRACKERS[2][1], token: 'jira-token-0123' }),
      /encryption key is unavailable/,
    );
    assert.equal(fs.existsSync(path.join(home, 'tracker-jira.json')), false);
    assert.equal(fs.readFileSync(path.join(home, 'tracker-github.json'), 'utf8'), sealed);
    assert.equal(fs.existsSync(path.join(home, 'tracker-settings.key')), false);
  });

  it('Scenario: Given saved tracker settings, when they are deleted through the route, then the record is soft-deleted without its token and a later save revives it', async t => {
    const home = freshHome();
    const { call } = await routes(t);
    for (const [id, scope] of TRACKERS) {
      tickets.writeConfig(id, { ...scope, token: `${id}-route-token-0123` });
      const removed = await call('DELETE', `/api/issue-trackers/${id}/settings`);
      assert.equal(removed.status, 200, id);
      assert.equal(removed.body.hasToken, false, id);
      const record = JSON.parse(fs.readFileSync(path.join(home, `tracker-${id}.json`), 'utf8'));
      assert.deepEqual(record, { ...scope, deletedAt: record.deletedAt }, id);
      assert.equal(new Date(record.deletedAt).toISOString(), record.deletedAt, id);
      assert.deepEqual(tickets.readConfig(id), {}, id);
      assert.equal((await call('DELETE', `/api/issue-trackers/${id}/settings`)).status, 200, id);
      tickets.writeConfig(id, { ...record, token: `${id}-route-token-4567` });
      assert.equal(tickets.readConfig(id).token, `${id}-route-token-4567`, id);
      assert.equal(Object.hasOwn(tickets.readConfig(id), 'deletedAt'), false, id);
    }
  });
});

async function routes(t, integrations = {}) {
  const uploads = [];
  const app = express();
  app.use(express.json());
  tickets.registerIssueTrackerRoutes(app, {
    integrations,
    scanImports: {
      create: async upload => {
        uploads.push(upload);
        return { accepted: { id: 'tickets-import' } };
      },
    },
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  async function call(method, route, body) {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: response.status, body: await response.json() };
  }
  return { call, uploads };
}

describe('Feature: DefectDojo triage through the HTTP route', () => {
  it('Scenario: Given Settings → DefectDojo, when DefectDojo findings are triaged, then each is read from the saved host and imported as one tickets upload; bad, too many or unconfigured references are refused first', async t => {
    freshHome();
    const calls = [];
    const fetchImpl = recordingFetch(calls, url => {
      const id = Number(/findings\/(\d+)\/$/.exec(url)?.[1]);
      return reply(id ? { id, title: `Finding ${id}`, severity: 'High', test: 0 } : {});
    });
    const { call, uploads } = await routes(t, { fetchImpl });
    const triage = references =>
      call('POST', '/api/issue-trackers/defectdojo/triage', { references });
    const unconfigured = await triage('DOJO-7');
    assert.equal(unconfigured.status, 412);
    assert.match(unconfigured.body.error, /Settings → DefectDojo/);
    scanners.writeConfig('dojo', { url: DOJO, token: DOJO_TOKEN });
    // [references, status, error]
    for (const [references, status, error] of [
      ['abc', 400, /^Not a DefectDojo finding id: abc/],
      [Array.from({ length: 201 }, (_, n) => `DOJO-${n + 1}`).join(' '), 400, /at most 200/],
      ['', 400, /Enter the ticket IDs/],
    ]) {
      const refused = await triage(references);
      assert.equal(refused.status, status);
      assert.match(refused.body.error, error);
    }
    assert.deepEqual(calls, []);
    const accepted = await triage('DOJO-7 8, 7');
    assert.equal(accepted.status, 201, JSON.stringify(accepted.body));
    assert.deepEqual(
      calls.map(item => item.url),
      [`${DOJO}/api/v2/findings/7/`, `${DOJO}/api/v2/findings/8/`],
    );
    assert.ok(calls.every(item => item.options.headers.Authorization === `Token ${DOJO_TOKEN}`));
    assert.equal(uploads.length, 1);
    assert.equal(uploads[0].filename, 'defectdojo-tickets.json');
    assert.equal(uploads[0].fields.source, 'tickets');
    const artifact = JSON.parse(uploads[0].content.toString());
    assert.deepEqual(
      [artifact.tracker, artifact.target, artifact.threatlintFindings.map(item => item.id)],
      ['defectdojo', 'DefectDojo', ['DOJO-7', 'DOJO-8']],
    );
    assert.equal(
      (await call('POST', '/api/issue-trackers/sonar/triage', { references: 'x' })).status,
      400,
    );
  });
});
