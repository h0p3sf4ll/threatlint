'use strict';

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const crypto = require('node:crypto');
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
  issueType: 'Task',
  token: 'fixture-jira-token',
};
const REFERENCE = '/team/fixture/jira-token';
const DECRYPTED = 'fixture-decrypted-parameter-token';
const ADO_PAT = {
  provider: 'azure-devops',
  kind: 'scm',
  name: 'Azure DevOps · example',
  organization: 'example',
  signIn: 'pat',
  token: 'fixture-ado-pat',
};
const ADO_ENTRA = {
  ...ADO_PAT,
  signIn: 'entra-password',
  token: undefined,
  username: 'svc@example.com',
  tenantId: 'example.com',
  clientId: '00000000-0000-4000-8000-000000000001',
  password: 'fixture-entra-password',
};
const ENTRA_TOKEN = 'fixture-entra-access-token';
/** The provider: Microsoft Entra and GitHub mint tokens, every other request is accepted. */
async function minting(url) {
  if (new URL(url).hostname === 'login.microsoftonline.com')
    return Response.json({ token_type: 'Bearer', access_token: ENTRA_TOKEN, expires_in: 3600 });
  if (url.endsWith('/access_tokens'))
    return Response.json({ token: 'ghs_fixture-installation', expires_at: '2099-01-01T00:00:00Z' });
  return Response.json({});
}

/**
 * A management router on a private temporary store. `answer(url, options)` is the provider; each
 * request is recorded. `readParameters` and `hosted` reach the routes as in the product. `seed(store)`
 * fills the saved registry before the routes first load it.
 */
async function fixture(
  t,
  { answer = async () => Response.json({}), hosted, reads = {}, seed, cli } = {},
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
      ...(cli ? { threatlintCli: cli } : {}),
    },
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  async function call(route, body, method = body === undefined ? 'GET' : 'POST') {
    const response = await fetch(
      `http://127.0.0.1:${server.address().port}/api/management${route}`,
      {
        method,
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

  const { privateKey: PEM } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const GHES = {
    provider: 'github-enterprise-server',
    kind: 'scm',
    name: 'GitHub Enterprise Server',
    baseUrl: 'https://ghes.example.com/api/v3',
    token: 'fixture-ghes-token',
  };
  const APP = {
    provider: 'github-app',
    kind: 'scm',
    name: 'GitHub App 12345',
    appId: '12345',
    installationId: '678',
    privateKey: PEM,
  };
  const REBINDS = [
    ['a GHES token', GHES, 'token', { baseUrl: 'https://ghes.example.net/api/v3' }],
    ['a GitHub App key', APP, 'privateKey', { baseUrl: 'https://ghes.example.net/api/v3' }],
    ['an Entra password', ADO_ENTRA, 'password', { username: 'other@example.com' }],
    ['an Entra password', ADO_ENTRA, 'password', { tenantId: 'other.example.com' }],
  ];
  for (const route of ['/connections', '/connections/connect'])
    for (const [label, row, secret, change] of REBINDS)
      it(`Scenario: Given ${label} saved, when ${route} edits ${Object.keys(change)} and leaves it blank, then the edit is refused before any request and the saved row is unchanged`, async t => {
        const f = await fixture(t, { answer: minting });
        const id = (await f.call('/connections', row)).body.connection.id;
        const before = f.saved();
        const refused = await f.call(route, { ...row, id, [secret]: '', ...change });
        assert.equal(refused.status, 400, refused.text);
        assert.match(refused.body.error, /again, or choose its Parameter Store reference/);
        assert.equal(f.requests.length, 0);
        assert.equal(f.saved(), before);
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

/** The connection as listed, by id. */
const listedOf = async (f, id) =>
  (await f.call('/connections')).body.connections.find(item => item.id === id);

describe('Feature: Azure DevOps connections sign in with a PAT or Microsoft Entra ID', () => {
  it('Scenario: Given a PAT and then an Entra sign-in for one organization, when each is connected, then the PAT is sent as Basic, the password is exchanged for a bearer token, and only sealed secrets are saved', async t => {
    const f = await fixture(t, { answer: minting });
    const pat = await f.call('/connections/connect', ADO_PAT);
    assert.equal(pat.status, 200, pat.text);
    assert.equal(
      f.requests[0].options.headers.Authorization,
      `Basic ${Buffer.from(`:${ADO_PAT.token}`).toString('base64')}`,
    );
    const id = pat.body.connection.id;
    const entra = await f.call('/connections/connect', { ...ADO_ENTRA, id });
    assert.equal(entra.status, 200, entra.text);
    assert.deepEqual(
      f.requests.slice(1).map(request => new URL(request.url).hostname),
      ['login.microsoftonline.com', 'dev.azure.com'],
    );
    assert.equal(f.requests[2].options.headers.Authorization, `Bearer ${ENTRA_TOKEN}`);
    const row = JSON.parse(f.saved()).connections[0];
    assert.match(row.encryptedPassword, /^tlsec1:/);
    assert.equal(Object.hasOwn(row, 'encryptedToken'), false, 'the PAT is dropped');
    assert.deepEqual(
      [entra.body.connection.hasToken, entra.body.connection.hasPassword],
      [false, true],
    );
    const audit = (await f.call('/audit')).text;
    for (const text of [entra.text, audit, f.saved()])
      for (const secret of [ADO_ENTRA.password, ADO_PAT.token, ENTRA_TOKEN])
        assert.equal(text.includes(secret), false);
  });

  it('Scenario: Given an Entra sign-in, when a body also sends the PAT its sign-in type hides, then it is refused before any request', async t => {
    const f = await fixture(t, { answer: minting });
    for (const body of [
      { ...ADO_ENTRA, token: 'fixture-stale-pat' },
      { ...ADO_ENTRA, tokenParameter: { parameter: REFERENCE } },
      { ...ADO_PAT, password: 'fixture-stale-password' },
    ]) {
      const refused = await f.call('/connections/connect', body);
      assert.equal(refused.status, 400);
      assert.equal(refused.body.error, 'Remove fields this sign-in type does not use');
    }
    assert.equal(f.requests.length, 0);
  });

  it('Scenario: Given a connected organization, when another connection names it in any case, then it is refused with 409 before any request', async t => {
    const f = await fixture(t, { answer: minting });
    await f.call('/connections/connect', ADO_PAT);
    const refused = await f.call('/connections/connect', {
      ...ADO_PAT,
      name: 'Second',
      organization: 'EXAMPLE',
    });
    assert.equal(refused.status, 409);
    assert.equal(
      refused.body.error,
      'Azure DevOps organization EXAMPLE is already connected. Edit that connection to change its sign-in.',
    );
    assert.equal(f.requests.length, 1);
  });
});

describe('Feature: Each provider has its own default, and deleting a connection keeps its history only', () => {
  it('Scenario: Given two Jira connections and a GitHub source, when one Jira connection is made default, then only the other Jira default is cleared', async t => {
    const f = await fixture(t, { answer: minting });
    const first = (await f.call('/connections/connect', { ...JIRA, isDefault: true })).body
      .connection;
    const second = (await f.call('/connections/connect', { ...JIRA, name: 'Second' })).body
      .connection;
    const github = (
      await f.call('/connections/connect', {
        provider: 'github',
        kind: 'scm',
        name: 'GitHub',
        token: 'fixture-github-token',
        isDefault: true,
      })
    ).body.connection;
    const changed = await f.call(`/connections/${second.id}/default`, {});
    assert.equal(changed.status, 200, changed.text);
    const flags = Object.fromEntries(
      changed.body.connections.map(item => [item.id, item.isDefault]),
    );
    assert.deepEqual(flags, { [first.id]: false, [second.id]: true, [github.id]: true });
    assert.equal(
      requiredPermission('POST', `/api/management/connections/${second.id}/default`),
      'manageSettings',
    );
  });

  it('Scenario: Given a connected source, when it is deleted, then it leaves every list, its row keeps only its history with no secret, and it cannot be found again', async t => {
    const f = await fixture(t, { answer: minting });
    const id = (await f.call('/connections/connect', ADO_ENTRA)).body.connection.id;
    const removed = await f.call(`/connections/${id}`, undefined, 'DELETE');
    assert.equal(removed.status, 200, removed.text);
    assert.deepEqual(removed.body.connections, []);
    const row = JSON.parse(f.saved()).connections[0];
    assert.equal(row.id, id);
    assert.equal(Number.isFinite(row.deletedAt), true);
    assert.deepEqual([row.enabled, row.isDefault], [false, false]);
    assert.equal(
      Object.keys(row).some(key => key.startsWith('encrypted')),
      false,
    );
    assert.equal((await f.call(`/connections/${id}/test`, {})).status, 404);
    assert.equal(await listedOf(f, id), undefined);
    // The organization is free again for a new connection.
    assert.equal((await f.call('/connections/connect', ADO_PAT)).status, 200);
  });
});

describe('Feature: A local Workbench imports what the CLI saved', () => {
  /** A private THREATLINT_HOME for the GitHub App the CLI saved, with the App variables unset. */
  function cliHome(t) {
    const names = [
      'THREATLINT_HOME',
      'THREATLINT_GITHUB_APP_ID',
      'THREATLINT_GITHUB_APP_INSTALLATION_ID',
      'THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE',
      'THREATLINT_GITHUB_APP_PRIVATE_KEY',
      'THREATLINT_GITHUB_API_URL',
    ];
    const saved = Object.fromEntries(names.map(name => [name, process.env[name]]));
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-import-'));
    for (const name of names.slice(1)) delete process.env[name];
    process.env.THREATLINT_HOME = home;
    t.after(() => {
      for (const [name, value] of Object.entries(saved))
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      fs.rmSync(home, { recursive: true, force: true });
    });
    return home;
  }
  const adoCli = organizations => async args => {
    const command = args.join(' ');
    if (command === 'ado status --json')
      return {
        code: 0,
        stdout: JSON.stringify({
          organizations: organizations.map(name => ({ name })),
        }),
      };
    const token = /^ado token --organization (\S+)$/.exec(command)?.[1];
    if (token === 'contoso') return { code: 0, stdout: 'fixture-cli-pat\n' };
    if (token) return { code: 1, stdout: '' };
    throw new Error(`unexpected ${command}`);
  };

  it('Scenario: Given organizations the CLI saved, when they are listed and imported, then each readable PAT is tested and saved, an unreadable one is reported, and a second import of a connected one is refused', async t => {
    const f = await fixture(t, {
      answer: minting,
      cli: adoCli(['contoso', 'fabrikam', 'https://dev.azure.com/x']),
    });
    assert.deepEqual((await f.call('/connections/import/ado')).body, {
      items: ['contoso', 'fabrikam'],
    });
    const imported = await f.call('/connections/import/ado', {});
    assert.equal(imported.status, 200, imported.text);
    assert.deepEqual(imported.body.imported, ['contoso']);
    assert.deepEqual(imported.body.failed, [
      { organization: 'fabrikam', reason: 'The PAT the CLI saved could not be read' },
    ]);
    assert.deepEqual(
      imported.body.connections.map(item => [item.provider, item.name, item.signIn]),
      [['azure-devops', 'Azure DevOps · contoso', 'pat']],
    );
    assert.equal(imported.text.includes('fixture-cli-pat'), false);
    assert.equal(
      f.requests[0].options.headers.Authorization,
      `Basic ${Buffer.from(':fixture-cli-pat').toString('base64')}`,
    );
    assert.deepEqual((await f.call('/connections/import/ado')).body, { items: ['fabrikam'] });
    const g = await fixture(t, { answer: minting, cli: adoCli(['contoso']) });
    await g.call('/connections/import/ado', {});
    assert.equal((await g.call('/connections/import/ado', {})).status, 409);
  });

  it('Scenario: Given the GitHub App the CLI saved with a key file, when it is imported, then the key is sealed into Integrations, never returned, and a second import is refused', async t => {
    const home = cliHome(t);
    const { privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    const keyFile = path.join(home, 'fixture-app.pem');
    fs.writeFileSync(keyFile, privateKey);
    fs.writeFileSync(
      path.join(home, 'github-app.json'),
      JSON.stringify({ appId: '12345', installationId: '678', privateKeyFile: keyFile }),
    );
    const f = await fixture(t, { answer: minting });
    assert.deepEqual((await f.call('/connections/import/github-app')).body, {
      items: ['GitHub App 12345'],
    });
    const imported = await f.call('/connections/import/github-app', {});
    assert.equal(imported.status, 200, imported.text);
    assert.deepEqual(imported.body.imported, ['GitHub App 12345']);
    const [row] = JSON.parse(f.saved()).connections;
    assert.deepEqual(
      [row.provider, row.appId, row.installationId, row.baseUrl],
      ['github-app', '12345', '678', ''],
    );
    assert.match(row.encryptedPrivateKey, /^tlsec1:/);
    for (const text of [imported.text, f.saved()])
      assert.equal(text.includes(privateKey.split('\n')[1]), false);
    assert.deepEqual((await f.call('/connections/import/github-app')).body, { items: [] });
    const again = await f.call('/connections/import/github-app', {});
    assert.equal(again.status, 409);
    assert.equal(again.body.error, 'This App is already in Integrations');
  });

  it('Scenario: Given the GitHub App key in THREATLINT_GITHUB_APP_PRIVATE_KEY, when it is imported, then it is refused and nothing is saved', async t => {
    cliHome(t);
    process.env.THREATLINT_GITHUB_APP_ID = '12345';
    process.env.THREATLINT_GITHUB_APP_INSTALLATION_ID = '678';
    process.env.THREATLINT_GITHUB_APP_PRIVATE_KEY = 'fixture key, not a real one';
    const f = await fixture(t, { answer: minting });
    assert.deepEqual((await f.call('/connections/import/github-app')).body, { items: [] });
    const refused = await f.call('/connections/import/github-app', {});
    assert.equal(refused.status, 400);
    assert.match(refused.body.error, /THREATLINT_GITHUB_APP_PRIVATE_KEY/);
    assert.equal(f.saved(), '');
  });

  it('Scenario: Given the hosted gateway or an unknown source, when import is asked for, then it answers 404 and runs nothing', async t => {
    const cli = async () => assert.fail('the CLI is never run');
    const hosted = await fixture(t, { hosted: true, cli });
    const local = await fixture(t, { cli });
    for (const [f, source] of [
      [hosted, 'ado'],
      [hosted, 'github-app'],
      [local, 'gitlab'],
    ]) {
      assert.equal((await f.call(`/connections/import/${source}`)).status, 404);
      assert.equal((await f.call(`/connections/import/${source}`, {})).status, 404);
    }
  });
});
