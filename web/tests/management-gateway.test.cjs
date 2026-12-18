'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const { createWebApp } = require('../web-server.cjs');
const { workerCall } = require('../lib/management-gateway.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { parseReport } = require('../lib/reports.cjs');
const { loadPatched } = require('./helpers/patched-module.cjs');

const REPORT = 'e69b97c0-d8ed-4447-9a6f-6bdf61620718';
const COMPANY = { slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' };

async function fixture(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-management-gateway-'));
  const seen = [];
  const waiting = [];
  /** Resolves with the next body the worker receives at url. */
  const nextAt = url => new Promise(resolve => waiting.push({ url, resolve }));
  const worker = http.createServer((req, res) => {
    assert.equal(req.headers['x-threatlint-worker'], 'private-worker-transport');
    assert.equal(req.headers.cookie, undefined);
    let body = '';
    req.on('data', chunk => {
      body += chunk;
    });
    req.on('end', () => {
      seen.push({ url: req.url, body: body ? JSON.parse(body) : null });
      for (const waiter of waiting.splice(0))
        if (waiter.url === req.url) waiter.resolve(seen.at(-1).body);
        else waiting.push(waiter);
      res.setHeader('Content-Type', 'application/json');
      if (req.url === `/internal/management/report/${REPORT}`)
        return res.end(
          JSON.stringify({
            report: { id: REPORT, label: 'Threat model', agentId: 'appsec-threat-modeler' },
            parsed: parseReport(
              '# Threat Model\n\n## [TM-001] Unsafe query\n**Severity**: HIGH\n**Confidence**: CONFIRMED\n**Evidence**: src/query.js:12\n**Proposed fix**: Bind the value.\n',
              'appsec-threat-modeler',
            ),
          }),
        );
      if (req.url === '/internal/management/source')
        return res.end(
          JSON.stringify({ id: 'active-source', provider: 'github', account: 'acme' }),
        );
      if (req.url === '/internal/management/servicenow/source')
        return res.end(JSON.stringify({ available: true, instance: 'https://qa.service-now.com' }));
      if (req.url === '/internal/management/servicenow/page')
        return res.end(
          JSON.stringify({
            items: [
              {
                id: 'a'.repeat(32),
                number: 'AVIT0000001',
                title: 'A profile AVIT',
                state: 'Open',
                url:
                  'https://qa.service-now.com/nav_to.do?uri=sn_vul_app_vulnerable_item.do%3Fsys_id%3D' +
                  'a'.repeat(32),
              },
            ],
            nextOffset: null,
          }),
        );
      res.writeHead(404);
      res.end('{}');
    });
  });
  // A worker WebSocket stays open until the test ends, as the page's does.
  const sockets = [];
  worker.on('upgrade', (_req, socket) => {
    sockets.push(socket);
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n',
    );
  });
  await new Promise(resolve => worker.listen(0, '127.0.0.1', resolve));
  let released = 0;
  const acquired = [];
  const workers = {
    acquire: async user => {
      acquired.push(user.id);
      return {
        worker: {
          port: worker.address().port,
          workerPort: worker.address().port,
          token: 'private-worker-transport',
        },
        release: () => {
          released++;
        },
        user,
      };
    },
    close: async () => {},
  };
  const reserve = net.createServer();
  await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
  const port = reserve.address().port;
  await new Promise(resolve => reserve.close(resolve));
  const origin = `http://127.0.0.1:${port}`,
    provider = createAuth0Fixture();
  const upstream = [];
  const web = createWebApp({
    directory,
    origin,
    mode: 'process',
    companies: [COMPANY, { slug: 'beta', name: 'Beta', auth0OrganizationId: 'org_Beta456' }],
    workers,
    auth0: provider.configuration,
    auth0Fetch: provider.fetch,
    integrations: {
      fetchImpl: async (url, options = {}) => {
        upstream.push({ url: String(url), options });
        if (url.includes('/issues?'))
          return Response.json([{ number: 7, title: 'Unsafe query', state: 'open' }]);
        return Response.json({
          number: 7,
          title: 'Unsafe query',
          state: 'open',
          html_url: 'https://github.com/acme/app/issues/7',
        });
      },
    },
  });
  await new Promise(resolve => web.server.listen(port, '127.0.0.1', resolve));
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await web.close();
    worker.closeAllConnections();
    await new Promise(resolve => worker.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  async function call(route, { method = 'GET', cookie, json, headers = {} } = {}) {
    const response = await fetch(origin + route, {
      method,
      headers: {
        Origin: origin,
        ...(cookie ? { Cookie: cookie } : {}),
        ...(json === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...headers,
      },
      ...(json === undefined ? {} : { body: JSON.stringify(json) }),
    });
    return {
      status: response.status,
      body: await response.json(),
      cookie: response.headers.get('set-cookie')?.split(';')[0],
    };
  }
  async function signIn(subject, organizationId = COMPANY.auth0OrganizationId, role = 'analyst') {
    return call('/auth/session', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${provider.issue({
          subject: `oauth2|example|${subject}`,
          claims: { org_id: organizationId, 'https://threatlint.dev/roles': [role] },
        })}`,
      },
      json: {},
    });
  }
  /** Opens the page's WebSocket for a signed-in cookie; resolves with the open client socket. */
  function openSocket(cookie) {
    return new Promise((resolve, reject) => {
      const request = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/',
        headers: {
          Cookie: cookie,
          Origin: origin,
          Connection: 'Upgrade',
          Upgrade: 'websocket',
          'Sec-WebSocket-Key': Buffer.from('fixture-ws-key16').toString('base64'),
          'Sec-WebSocket-Version': '13',
        },
      });
      request.once('upgrade', (_response, socket) => {
        t.after(() => socket.destroy());
        resolve(socket);
      });
      request.once('response', response => reject(new Error(`upgrade ${response.statusCode}`)));
      request.once('error', reject);
      request.end();
    });
  }
  return {
    web,
    call,
    signIn,
    seen,
    nextAt,
    openSocket,
    upstream,
    workers,
    acquired,
    released: () => released,
  };
}

it('shares named connections and finding records within a verified organization, keeping other companies separate', async t => {
  const f = await fixture(t);
  const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
  const analyst = await f.signIn('analyst');
  const outsider = await f.signIn('outsider', 'org_Beta456', 'administrator');
  const settings = {
    name: 'Application issues',
    kind: 'tracker',
    provider: 'github-issues',
    repository: 'acme/app',
    token: 'fixture-token-only',
  };
  const saved = await f.call('/api/management/connections', {
    method: 'POST',
    cookie: admin.cookie,
    json: settings,
  });
  assert.ok(saved.status < 300, JSON.stringify(saved.body));
  const list = await f.call('/api/management/connections', { cookie: analyst.cookie });
  assert.equal(list.body.connections.length, 1);
  assert.equal(JSON.stringify(list.body).includes(settings.token), false);
  const connectionId = list.body.connections[0].id;
  assert.equal(
    (await f.call('/api/management/connections', { cookie: outsider.cookie })).body.connections
      .length,
    0,
  );
  assert.equal(
    (
      await f.call('/api/management/connections', {
        method: 'POST',
        cookie: analyst.cookie,
        json: settings,
      })
    ).status,
    403,
  );
  const created = await f.call('/api/management/findings/create', {
    method: 'POST',
    cookie: analyst.cookie,
    json: { connectionId, reportId: REPORT, findingId: 'TM-001' },
  });
  assert.ok(created.status < 300, JSON.stringify(created.body));
  const findings = await f.call('/api/management/findings', { cookie: admin.cookie });
  assert.equal(findings.body.findings.length, 1);
  assert.equal(
    (await f.call('/api/management/findings', { cookie: outsider.cookie })).body.findings.length,
    0,
  );
  assert.equal(f.seen[0].url, `/internal/management/report/${REPORT}`);
  assert.equal(f.released(), 1);
  assert.equal(f.upstream[0].options.headers.Authorization, `Bearer ${settings.token}`);
});

it('checks profile pinning before shared routes and activates source credentials only in the requesting runtime', async t => {
  const f = await fixture(t);
  const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
  const analyst = await f.signIn('analyst');
  const saved = await f.call('/api/management/connections', {
    method: 'POST',
    cookie: admin.cookie,
    json: {
      name: 'Engineering source',
      kind: 'scm',
      provider: 'github',
      organization: 'acme',
      token: 'fixture-source-token',
    },
  });
  assert.ok(saved.status < 300);
  const list = await f.call('/api/management/connections', { cookie: admin.cookie });
  const id = list.body.connections[0].id;
  assert.equal(
    (
      await f.call('/api/management/connections', {
        cookie: admin.cookie,
        headers: { 'X-Threatlint-Profile': analyst.body.user.id },
      })
    ).status,
    409,
  );
  const activated = await f.call(`/api/management/connections/${id}/activate`, {
    method: 'POST',
    cookie: analyst.cookie,
    json: {},
  });
  assert.ok(activated.status < 300, JSON.stringify(activated.body));
  assert.deepEqual(f.seen[0].body, {
    connectionId: id,
    provider: 'github',
    token: 'fixture-source-token',
    organization: 'acme',
  });
  assert.equal(JSON.stringify(activated.body).includes('fixture-source-token'), false);
  const viewer = await f.signIn('viewer', COMPANY.auth0OrganizationId, 'viewer');
  assert.equal(
    (
      await f.call(`/api/management/connections/${id}/activate`, {
        method: 'POST',
        cookie: viewer.cookie,
        json: {},
      })
    ).status,
    403,
  );
});

it('releases the runtime lease on a private report miss', async t => {
  const f = await fixture(t),
    admin = await f.signIn('admin');
  await assert.rejects(
    workerCall(f.workers, admin.body.user, '/internal/management/report/missing'),
    { status: 404 },
  );
  assert.equal(f.released(), 1);
});

it('Scenario: Given an organization tracker connection on the gateway, when a member opens Metrics or triages tickets, then the member worker is handed the chosen tracker row first, other companies get none, and no browser sees the token', async t => {
  const f = await fixture(t);
  const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
  const analyst = await f.signIn('analyst');
  const outsider = await f.signIn('outsider', 'org_Beta456', 'administrator');
  const jira = {
    name: 'Security Jira',
    kind: 'tracker',
    provider: 'jira',
    baseUrl: 'https://acme.atlassian.net',
    username: 'security@example.test',
    project: 'SEC',
    issueType: 'Task',
    triageQuery: 'project = SEC AND labels = security',
    token: 'fixture-gateway-jira-token',
    isDefault: true,
  };
  const saved = await f.call('/api/management/connections', {
    method: 'POST',
    cookie: admin.cookie,
    json: jira,
  });
  assert.ok(saved.status < 300, JSON.stringify(saved.body));
  // A management route reads the registry itself: nothing is handed to a worker.
  await f.call('/api/management/connections', { cookie: analyst.cookie });
  assert.deepEqual(f.seen, []);
  const metrics = await f.call('/api/trackers', { cookie: analyst.cookie });
  assert.doesNotMatch(JSON.stringify(metrics.body), /fixture-gateway-jira-token/);
  assert.deepEqual(
    f.seen.map(entry => entry.url),
    ['/internal/management/trackers', '/api/trackers'],
  );
  assert.deepEqual(f.seen[0].body, {
    connections: [
      {
        id: saved.body.connection.id,
        provider: 'jira',
        token: 'fixture-gateway-jira-token',
        baseUrl: 'https://acme.atlassian.net',
        username: 'security@example.test',
        project: 'SEC',
        triageQuery: 'project = SEC AND labels = security',
        kind: 'tracker',
        enabled: true,
        isDefault: true,
      },
    ],
    choices: [
      { id: saved.body.connection.id, provider: 'jira', name: 'Security Jira', isDefault: true },
    ],
  });
  f.seen.length = 0;
  await f.call('/api/issue-trackers/jira/triage', {
    method: 'POST',
    cookie: outsider.cookie,
    json: { references: 'SEC-7' },
  });
  assert.deepEqual(f.seen[0], {
    url: '/internal/management/trackers',
    body: { connections: [], choices: [] },
  });
  assert.equal(f.seen[1].url, '/api/issue-trackers/jira/triage');
  assert.deepEqual(f.seen[1].body, { references: 'SEC-7' });
});

const SOURCE = Object.freeze({
  name: 'Engineering source',
  kind: 'scm',
  provider: 'github',
  organization: 'acme',
});

describe('Feature: The member worker is handed the organization source-control connections for CLI runs', () => {
  it(
    'Scenario: Given a saved source connection, when a member starts Sidekick work or polls it, then ' +
      'only the start hands the worker the resolved row, without a password or private key',
    async t => {
      const f = await fixture(t);
      const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
      const analyst = await f.signIn('analyst');
      const saved = await f.call('/api/management/connections', {
        method: 'POST',
        cookie: admin.cookie,
        json: {
          name: 'Engineering source',
          kind: 'scm',
          provider: 'github',
          organization: 'acme',
          token: 'fixture-source-token',
        },
      });
      assert.ok(saved.status < 300, JSON.stringify(saved.body));
      await f.call('/api/sidekick/jobs', { method: 'POST', cookie: analyst.cookie, json: {} });
      assert.deepEqual(f.seen[0], {
        url: '/internal/management/scm',
        body: {
          connections: [
            {
              id: saved.body.connection.id,
              provider: 'github',
              apiBase: 'https://api.github.com',
              organization: 'acme',
              kind: 'pat',
              token: 'fixture-source-token',
            },
          ],
        },
      });
      assert.equal(f.seen[1].url, '/api/sidekick/jobs');
      f.seen.length = 0;
      await f.call('/api/sidekick/jobs/fixture-job', { cookie: analyst.cookie });
      assert.deepEqual(
        f.seen.map(entry => entry.url),
        ['/api/sidekick/jobs/fixture-job'],
      );
    },
  );

  it(
    'Scenario: Given a saved source connection and a viewer, when the viewer reads Sidekick, then the ' +
      'worker is handed an empty list and no organization credential',
    async t => {
      const f = await fixture(t);
      const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
      const viewer = await f.signIn('viewer', COMPANY.auth0OrganizationId, 'viewer');
      await f.call('/api/management/connections', {
        method: 'POST',
        cookie: admin.cookie,
        json: { ...SOURCE, token: 'fixture-source-token' },
      });
      f.seen.length = 0;
      await f.call('/api/sidekick/owner?repository=app&project=p&organization=acme', {
        cookie: viewer.cookie,
      });
      assert.deepEqual(f.seen[0], { url: '/internal/management/scm', body: { connections: [] } });
      assert.equal(JSON.stringify(f.seen).includes('fixture-source-token'), false);
    },
  );

  it(
    'Scenario: Given a member with an open WebSocket, when an administrator deletes the source ' +
      'connection, then the open socket’s worker is handed the list without it at once',
    async t => {
      const f = await fixture(t);
      const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
      const analyst = await f.signIn('analyst');
      const saved = await f.call('/api/management/connections', {
        method: 'POST',
        cookie: admin.cookie,
        json: { ...SOURCE, token: 'fixture-source-token' },
      });
      const handed = f.nextAt('/internal/management/scm');
      await f.openSocket(analyst.cookie);
      assert.equal((await handed).connections.length, 1);
      const rehanded = f.nextAt('/internal/management/scm');
      const deleted = await f.call(`/api/management/connections/${saved.body.connection.id}`, {
        method: 'DELETE',
        cookie: admin.cookie,
      });
      assert.equal(deleted.status, 200, JSON.stringify(deleted.body));
      assert.deepEqual(await rehanded, { connections: [] });
    },
  );
});

it('pulls shared issues only for authorized members and pins profile selectors before any provider or worker read', async t => {
  const f = await fixture(t),
    admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator'),
    analyst = await f.signIn('analyst');
  const viewer = await f.signIn('viewer', COMPANY.auth0OrganizationId, 'viewer'),
    outsider = await f.signIn('outsider', 'org_Beta456', 'administrator');
  const id = (
    await f.call('/api/management/connections', {
      method: 'POST',
      cookie: admin.cookie,
      json: {
        name: 'Issues',
        kind: 'tracker',
        provider: 'github-issues',
        repository: 'acme/app',
        token: 'fixture-private-token',
      },
    })
  ).body.connection.id;
  const input = { sources: [{ connectionId: id }] };
  assert.equal(
    (
      await f.call('/api/management/findings/pull', {
        method: 'POST',
        cookie: viewer.cookie,
        json: input,
      })
    ).status,
    403,
  );
  assert.equal(f.upstream.length, 0);
  assert.equal(
    (
      await f.call('/api/management/findings/pull', {
        method: 'POST',
        cookie: analyst.cookie,
        json: input,
        headers: { 'X-Threatlint-Profile': admin.body.user.id },
      })
    ).status,
    409,
  );
  assert.equal(f.upstream.length, 0);
  const other = await f.call('/api/management/findings/pull', {
    method: 'POST',
    cookie: outsider.cookie,
    json: input,
  });
  assert.match(other.body.sources[0].error, /not found/);
  assert.equal(f.upstream.length, 0);
  const result = await f.call('/api/management/findings/pull', {
    method: 'POST',
    cookie: analyst.cookie,
    json: input,
  });
  assert.equal(result.status, 200);
  assert.equal(result.body.findings.length, 1);
  assert.equal(f.upstream.length, 1);
  assert.equal(f.upstream[0].options.method, 'GET');
  assert.equal(JSON.stringify(result.body).includes('fixture-private-token'), false);
  assert.equal(
    (await f.call('/api/management/findings', { cookie: admin.cookie })).body.findings.length,
    1,
  );
  assert.equal(
    (await f.call('/api/management/findings', { cookie: outsider.cookie })).body.findings.length,
    0,
  );
  const before = f.seen.length;
  assert.equal(
    (
      await f.call('/api/management/issue-sources', {
        cookie: analyst.cookie,
        headers: { 'X-Threatlint-Profile': admin.body.user.id },
      })
    ).status,
    409,
  );
  assert.equal(f.seen.length, before);
});

it('discovers and pulls ServiceNow only through the requesting member’s leased private worker', async t => {
  const f = await fixture(t),
    analyst = await f.signIn('analyst');
  const sources = await f.call('/api/management/issue-sources', { cookie: analyst.cookie });
  assert.equal(sources.body.sources[0].id, 'servicenow-avit');
  assert.equal(sources.body.sources[0].available, true);
  assert.equal(JSON.stringify(sources.body).includes('private-worker-transport'), false);
  const result = await f.call('/api/management/findings/pull', {
    method: 'POST',
    cookie: analyst.cookie,
    json: { sources: [{ connectionId: 'servicenow-avit', filters: { state: '1' } }] },
  });
  assert.equal(result.body.findings[0].externalId, 'AVIT0000001');
  assert.deepEqual(f.acquired, [analyst.body.user.id, analyst.body.user.id, analyst.body.user.id]);
  assert.equal(f.released(), 3);
  assert.deepEqual(f.seen.at(-1), {
    url: '/internal/management/servicenow/page',
    body: { instance: 'https://qa.service-now.com', filters: { state: '1' }, offset: 0 },
  });
  assert.equal(f.upstream.length, 0);
  assert.equal(
    (await f.call('/internal/management/servicenow/source', { cookie: analyst.cookie })).status,
    404,
  );
});

describe('Feature: A managed source reaches the member runtime as its activation input only', () => {
  const GATEWAY = path.join(__dirname, '..', 'lib', 'management-gateway.cjs');
  const ROUTES = path.join(__dirname, '..', 'lib', 'routes', 'management.cjs');

  it(
    'Scenario: Given an activation input with further fields, when the gateway activates it, ' +
      'then the worker receives only the activation fields, never a password or private key',
    async t => {
      const bodies = [];
      const worker = http.createServer((req, res) => {
        let body = '';
        req.on('data', chunk => {
          body += chunk;
        });
        req.on('end', () => {
          bodies.push({ url: req.url, body: JSON.parse(body) });
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ id: 'active-source', provider: 'gitlab', account: 'acme' }));
        });
      });
      await new Promise(resolve => worker.listen(0, '127.0.0.1', resolve));
      t.after(() => new Promise(resolve => worker.close(resolve)));
      const port = worker.address().port;
      // The route table is replaced by one that hands back the options the gateway gives it.
      const { registerGatewayManagement } = loadPatched(GATEWAY, [], {
        requires: { [ROUTES]: { registerManagementRoutes: (_app, options) => options } },
      });
      const options = registerGatewayManagement(
        { use: () => {} },
        {
          scopeDirectory: () => os.tmpdir(),
          userForRequest: () => ({ id: 'member-1' }),
          workers: {
            acquire: async () => ({
              worker: { port, workerPort: port, token: 'private-worker-transport' },
              release: () => {},
            }),
          },
        },
      );
      const extra = {
        baseUrl: 'https://git.corp.example',
        apiBase: 'https://git.corp.example/api',
        kind: 'scm',
        name: 'Engineering source',
        password: 'fixture-entra-password',
        privateKey: 'fixture-app-private-key',
      };
      await options.activateSource(
        {},
        {
          connectionId: 'row-1',
          provider: 'gitlab',
          token: 'fixture-source-token',
          organization: 'acme',
          ...extra,
        },
      );
      await options.activateSource(
        {},
        {
          connectionId: 'row-2',
          provider: 'azure-devops',
          token: 'fixture-minted-token',
          tokenType: 'bearer',
          expiresAt: 1_900_000_000_000,
          organization: 'acme',
          ...extra,
        },
      );
      assert.deepEqual(bodies, [
        {
          url: '/internal/management/source',
          body: {
            connectionId: 'row-1',
            provider: 'gitlab',
            token: 'fixture-source-token',
            organization: 'acme',
            baseUrl: 'https://git.corp.example',
          },
        },
        {
          url: '/internal/management/source',
          body: {
            connectionId: 'row-2',
            provider: 'azure-devops',
            token: 'fixture-minted-token',
            tokenType: 'bearer',
            expiresAt: 1_900_000_000_000,
            organization: 'acme',
            baseUrl: 'https://git.corp.example',
          },
        },
      ]);
      assert.doesNotMatch(JSON.stringify(bodies), /fixture-entra-password|fixture-app-private-key/);
    },
  );
});

describe('Feature: Connect on the gateway tests a shared connection before the organization saves it', () => {
  it(
    'Scenario: Given an administrator, an analyst and a Parameter Store reference, when each asks ' +
      'the gateway to Connect, then only the administrator saves, after the probe, and the ' +
      'reference is refused because the gateway has no AWS session',
    async t => {
      const f = await fixture(t);
      const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
      const analyst = await f.signIn('analyst');
      const settings = {
        name: 'Application issues',
        kind: 'tracker',
        provider: 'github-issues',
        repository: 'acme/app',
      };
      const refused = await f.call('/api/management/connections/connect', {
        method: 'POST',
        cookie: analyst.cookie,
        json: { ...settings, token: 'fixture-token-only' },
      });
      assert.equal(refused.status, 403);
      const hosted = await f.call('/api/management/connections/connect', {
        method: 'POST',
        cookie: admin.cookie,
        json: { ...settings, tokenParameter: { parameter: '/acme/github-token' } },
      });
      assert.equal(hosted.status, 400);
      assert.equal(
        hosted.body.error,
        'AWS Parameter Store is available in the desktop app. Enter the secret instead.',
      );
      assert.equal(f.upstream.length, 0);
      const connected = await f.call('/api/management/connections/connect', {
        method: 'POST',
        cookie: admin.cookie,
        json: { ...settings, token: 'fixture-token-only' },
      });
      assert.equal(connected.status, 200, JSON.stringify(connected.body));
      assert.equal(f.upstream.length, 1);
      assert.equal(new URL(f.upstream[0].url).origin, 'https://api.github.com');
      assert.equal(f.upstream[0].options.redirect, 'error');
      assert.equal(JSON.stringify(connected.body).includes('fixture-token-only'), false);
      const list = await f.call('/api/management/connections', { cookie: analyst.cookie });
      assert.equal(list.body.connections.length, 1);
    },
  );
});
