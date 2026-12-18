'use strict';

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const { registerManagementRoutes } = require('../lib/routes/management.cjs');
const { createManagementStore, MAX_CONNECTIONS } = require('../lib/integration-management.cjs');
const { requiredPermission } = require('../lib/rbac.cjs');

const JIRA = {
  provider: 'jira',
  kind: 'tracker',
  name: 'Jira security',
  baseUrl: 'https://example.atlassian.net',
  username: 'security@example.test',
  project: 'SEC',
  token: 'fixture-jira-token',
};
const REFERENCE = '/team/fixture/jira-token';
const DECRYPTED = 'fixture-decrypted-parameter-token';

/**
 * A management router on a private temporary store. `answer(url, options)` is the provider; each
 * request is recorded. `readParameters` and `hosted` reach the routes as in the product. `seed(store)`
 * fills the saved registry before the routes first load it.
 */
async function fixture(
  t,
  { answer = async () => Response.json({}), hosted, reads = {}, seed } = {},
) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-connect-'));
  if (seed) {
    const store = createManagementStore(directory);
    seed(store);
    store.save();
  }
  const requests = [],
    parameterReads = [];
  const app = express();
  app.use(express.json());
  registerManagementRoutes(app, {
    directory,
    ...(hosted ? { hosted } : {}),
    integrations: {
      fetchImpl: async (url, options = {}) => {
        requests.push({ url: String(url), options });
        return answer(String(url), options);
      },
      readParameters: async (names, options) => {
        parameterReads.push({ names, options });
        return Object.fromEntries(names.filter(n => n in reads).map(n => [n, reads[n]]));
      },
    },
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  async function call(route, body) {
    const response = await fetch(
      `http://127.0.0.1:${server.address().port}/api/management${route}`,
      {
        method: body === undefined ? 'GET' : 'POST',
        headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      },
    );
    const text = await response.text();
    return { status: response.status, body: JSON.parse(text), text };
  }
  const saved = () => {
    const file = path.join(directory, 'integration-management.json');
    return fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  };
  return { call, requests, parameterReads, saved };
}

describe('Feature: Connect tests a tracker or source-control connection before it is saved', () => {
  it('Scenario: Given a Jira candidate the provider accepts, when Connect posts it, then the unsaved candidate is probed without redirects and only then saved, encrypted and audited', async t => {
    const f = await fixture(t);
    const connected = await f.call('/connections/connect', JIRA);
    assert.equal(connected.status, 200, connected.text);
    assert.equal(f.requests.length, 1);
    const [probe] = f.requests;
    assert.equal(new URL(probe.url).origin, 'https://example.atlassian.net');
    assert.equal(probe.options.redirect, 'error');
    assert.ok(probe.options.signal);
    assert.equal(
      probe.options.headers.Authorization,
      `Basic ${Buffer.from(`${JIRA.username}:${JIRA.token}`).toString('base64')}`,
    );
    assert.equal(connected.body.connection.provider, 'jira');
    assert.equal(connected.body.connection.hasToken, true);
    assert.equal(connected.body.connections.length, 1);
    assert.equal(connected.text.includes(JIRA.token), false);
    const file = f.saved();
    assert.equal(file.includes(JIRA.token), false);
    assert.match(file, /encryptedToken/);
    const audit = (await f.call('/audit')).body.audit;
    assert.deepEqual(
      audit.map(entry => [entry.action, entry.target]),
      [['connection.connected', connected.body.connection.id]],
    );
  });

  it('Scenario: Given the provider rejects the token, when Connect posts it, then the provider fixed 403 is answered, nothing is saved and no upstream text is echoed', async t => {
    const f = await fixture(t, {
      answer: async () => new Response('fixture-private-upstream-body', { status: 401 }),
    });
    const refused = await f.call('/connections/connect', JIRA);
    assert.equal(refused.status, 403);
    assert.equal(
      refused.body.error,
      'Issue provider returned HTTP 401. Check permissions and workflow settings.',
    );
    assert.equal(refused.text.includes('fixture-private-upstream-body'), false);
    assert.equal(refused.text.includes(JIRA.token), false);
    assert.equal(f.saved(), '');
    assert.deepEqual((await f.call('/connections')).body.connections, []);
    assert.deepEqual((await f.call('/audit')).body.audit, []);
  });

  it('Scenario: Given the provider cannot be reached, when Connect posts, then a fixed 502 is answered without the network error and nothing is saved', async t => {
    const f = await fixture(t, {
      answer: async () => {
        throw new Error('fixture-private-network-detail');
      },
    });
    const refused = await f.call('/connections/connect', JIRA);
    assert.equal(refused.status, 502);
    assert.equal(refused.text.includes('fixture-private-network-detail'), false);
    assert.equal(f.saved(), '');
  });

  it('Scenario: Given an invalid candidate, when Connect posts it, then it is refused before any provider request', async t => {
    const f = await fixture(t);
    for (const body of [
      { ...JIRA, baseUrl: 'https://evil.example' },
      { ...JIRA, token: '' },
      { ...JIRA, provider: 'servicenow-avit' },
      [JIRA],
    ])
      assert.equal((await f.call('/connections/connect', body)).status, 400);
    assert.equal(f.requests.length, 0);
    assert.equal(f.saved(), '');
  });

  it('Scenario: Given a saved connection and an edit with a blank token, when the changed destination fails its test, then the saved row and its token are unchanged', async t => {
    let reject = false;
    const f = await fixture(t, {
      answer: async () => (reject ? new Response('', { status: 403 }) : Response.json({})),
    });
    const first = await f.call('/connections/connect', JIRA);
    const id = first.body.connection.id;
    const before = f.saved();
    reject = true;
    const edited = await f.call('/connections/connect', {
      ...JIRA,
      id,
      token: 'fixture-new-jira-token',
      baseUrl: 'https://other.atlassian.net',
    });
    assert.equal(edited.status, 403);
    // The test used the newly typed token against the new site.
    assert.equal(new URL(f.requests[1].url).origin, 'https://other.atlassian.net');
    assert.equal(
      f.requests[1].options.headers.Authorization,
      `Basic ${Buffer.from(`${JIRA.username}:fixture-new-jira-token`).toString('base64')}`,
    );
    assert.equal(f.saved(), before);
    assert.equal(
      (await f.call('/connections')).body.connections[0].baseUrl,
      'https://example.atlassian.net',
    );
  });

  it('Scenario: Given a saved connection, when an edit changes its destination and leaves the token blank, then the saved token is not sent anywhere and a fixed 400 asks for a new one', async t => {
    const f = await fixture(t);
    const id = (await f.call('/connections/connect', JIRA)).body.connection.id;
    const before = f.saved();
    for (const change of [
      { baseUrl: 'https://other.atlassian.net' },
      { project: 'OPS' },
      { baseUrl: 'https://other.atlassian.net', token: '' },
    ]) {
      const { token: _saved, ...body } = JIRA;
      const refused = await f.call('/connections/connect', { ...body, id, ...change });
      assert.equal(refused.status, 400, JSON.stringify(change));
      assert.equal(
        refused.body.error,
        'Enter the token again, or choose its Parameter Store reference, to connect to a new destination.',
      );
    }
    assert.equal(f.requests.length, 1);
    assert.equal(f.saved(), before);
    // An edit that keeps the destination still reuses the saved token.
    const renamed = await f.call('/connections/connect', {
      ...JIRA,
      id,
      token: '',
      name: 'Renamed',
    });
    assert.equal(renamed.status, 200, renamed.text);
    assert.equal(
      f.requests[1].options.headers.Authorization,
      `Basic ${Buffer.from(`${JIRA.username}:${JIRA.token}`).toString('base64')}`,
    );
  });

  it('Scenario: Given a connection with ticket history, when Connect changes its destination, then the 409 lock answers before any provider request, with or without a new token', async t => {
    let id;
    const f = await fixture(t, {
      seed: store => {
        id = store.upsert(JIRA).id;
        store.state.findings.push({ id: 'fixture-row', connectionId: id });
      },
    });
    const before = f.saved();
    for (const token of ['', 'fixture-new-jira-token']) {
      const refused = await f.call('/connections/connect', {
        ...JIRA,
        id,
        token,
        baseUrl: 'https://other.atlassian.net',
      });
      assert.equal(refused.status, 409);
      assert.equal(
        refused.body.error,
        'This connection has ticket history. Add a new named connection to change its destination.',
      );
    }
    assert.equal(f.requests.length, 0);
    assert.equal(f.saved(), before);
  });

  it('Scenario: Given the store would refuse the save, when Connect posts, then it is refused before AWS or the provider is asked', async t => {
    let id;
    const f = await fixture(t, {
      reads: { [REFERENCE]: DECRYPTED },
      seed: store => {
        id = store.upsert(JIRA).id;
        for (let index = 1; index < MAX_CONNECTIONS; index += 1)
          store.upsert({ ...JIRA, name: `Jira ${index}` });
      },
    });
    const { token: _typed, ...body } = JIRA;
    const full = await f.call('/connections/connect', {
      ...body,
      tokenParameter: { parameter: REFERENCE },
    });
    assert.equal(full.status, 409);
    assert.equal(full.body.error, 'At most 100 saved connections are supported');
    const moved = await f.call('/connections/connect', {
      ...JIRA,
      id,
      provider: 'github-issues',
      repository: 'example/app',
    });
    assert.equal(moved.status, 400);
    assert.equal(f.parameterReads.length, 0);
    assert.equal(f.requests.length, 0);
  });

  it('Scenario: Given a tokenParameter reference, when Connect posts it, then the server reads it, probes with the decrypted value and never returns it', async t => {
    const f = await fixture(t, { reads: { [REFERENCE]: DECRYPTED } });
    const { token: _typed, ...body } = JIRA;
    const connected = await f.call('/connections/connect', {
      ...body,
      tokenParameter: { parameter: REFERENCE, profile: 'work-sso', region: 'eu-west-1' },
    });
    assert.equal(connected.status, 200, connected.text);
    assert.deepEqual(f.parameterReads, [
      { names: [REFERENCE], options: { profile: 'work-sso', region: 'eu-west-1' } },
    ]);
    assert.equal(
      f.requests[0].options.headers.Authorization,
      `Basic ${Buffer.from(`${JIRA.username}:${DECRYPTED}`).toString('base64')}`,
    );
    const listed = await f.call('/connections');
    for (const answer of [connected.text, listed.text, f.saved()])
      assert.equal(answer.includes(DECRYPTED), false);
  });

  it('Scenario: Given both a token and a tokenParameter, when Connect posts, then it answers 400 and reads nothing', async t => {
    const f = await fixture(t, { reads: { [REFERENCE]: DECRYPTED } });
    const refused = await f.call('/connections/connect', {
      ...JIRA,
      tokenParameter: { parameter: REFERENCE },
    });
    assert.equal(refused.status, 400);
    assert.equal(f.parameterReads.length, 0);
    assert.equal(f.requests.length, 0);
  });

  it('Scenario: Given the hosted gateway, when Connect posts a tokenParameter, then the fixed hosted 400 is answered before AWS or the provider is asked', async t => {
    const f = await fixture(t, { hosted: true, reads: { [REFERENCE]: DECRYPTED } });
    const { token: _typed, ...body } = JIRA;
    const refused = await f.call('/connections/connect', {
      ...body,
      tokenParameter: { parameter: REFERENCE },
    });
    assert.equal(refused.status, 400);
    assert.equal(
      refused.body.error,
      'AWS Parameter Store is available in the desktop app. Enter the secret instead.',
    );
    assert.equal(f.parameterReads.length, 0);
    assert.equal(f.requests.length, 0);
    assert.equal(f.saved(), '');
  });

  it('Scenario: Given the gateway, when a member asks to Connect, then only manageSettings may', () => {
    for (const route of [
      '/api/management/connections/connect',
      '/API/MANAGEMENT/CONNECTIONS/CONNECT/',
    ])
      assert.equal(requiredPermission('POST', route), 'manageSettings', route);
  });
});
