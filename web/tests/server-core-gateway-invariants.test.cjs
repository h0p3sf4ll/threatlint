'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const { execFile } = require('node:child_process');
const express = require('express');
const { WebSocket, WebSocketServer } = require('ws');
const { createWebApp } = require('../web-server.cjs');
const { acquireStateLock } = require('../lib/web-state.cjs');
const { ROLE_CLAIM } = require('../lib/rbac.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');

const COMPANIES = [{ slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' }];
const WORKER_TOKEN = 'fixture-gateway-worker-token';
// A worker port that differs from the real listening port proves which one the Host names.
const INTERNAL_WORKER_PORT = 3000;
const HIDDEN_ERROR =
  'Your Workbench could not start. Ask the administrator to check the profile runtime.';

function temporaryDirectory(t, prefix) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  return root;
}

function listen(server) {
  return new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
}

async function freePort() {
  const reserve = net.createServer();
  await listen(reserve);
  const port = reserve.address().port;
  await new Promise(resolve => reserve.close(resolve));
  return port;
}

/**
 * A gateway with a fake profile runtime. The gateway forwards with http.request and cannot take an
 * injected transport, so the fake worker is a loopback server that records what reaches it.
 */
async function startGateway(t, { acquire } = {}) {
  const root = temporaryDirectory(t, 'threatlint-core-gateway-');
  const seen = { http: [], upgrades: [], acquired: 0 };
  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      seen.http.push({ method: req.method, url: req.url, headers: req.headers, body });
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Set-Cookie': 'worker_session=leak; Path=/',
        'Cache-Control': 'max-age=3600',
        'Content-Security-Policy': 'default-src *',
        'X-Worker-Marker': 'kept',
      });
      res.end('{"ok":true}');
    });
  });
  const wss = new WebSocketServer({ server: upstream });
  wss.on('connection', (_socket, req) => seen.upgrades.push(req.headers));
  await listen(upstream);
  const worker = {
    port: upstream.address().port,
    workerPort: INTERNAL_WORKER_PORT,
    token: WORKER_TOKEN,
  };
  const workers = {
    async acquire(user) {
      seen.acquired++;
      if (acquire) return acquire(user);
      return { worker, release() {} };
    },
    async close() {
      for (const client of wss.clients) client.terminate();
      await new Promise(resolve => wss.close(resolve));
      upstream.closeAllConnections();
      await new Promise(resolve => upstream.close(resolve));
    },
  };
  const port = await freePort();
  const origin = `http://127.0.0.1:${port}`;
  const provider = createAuth0Fixture();
  const web = createWebApp({
    directory: root,
    origin,
    mode: 'process',
    companies: COMPANIES,
    workers,
    adminSubjects: [],
    auth0: provider.configuration,
    auth0Fetch: provider.fetch,
    auth0Management: { clientId: '', clientSecret: '' },
  });
  t.after(() => web.close());
  await new Promise(resolve => web.server.listen(port, '127.0.0.1', resolve));

  async function call(route, { cookie, method = 'GET', json, body, headers = {} } = {}) {
    const mutation = !['GET', 'HEAD'].includes(method);
    const payload = json === undefined ? body : JSON.stringify(json);
    const response = await fetch(`${origin}${route}`, {
      method,
      redirect: 'manual',
      headers: {
        Connection: 'close',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(mutation ? { Origin: origin } : {}),
        ...(payload === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...headers,
      },
      ...(payload === undefined ? {} : { body: payload }),
    });
    const raw = await response.text();
    let parsed = raw;
    try {
      parsed = JSON.parse(raw);
    } catch {
      // HTML or an empty body stays as text.
    }
    const setCookie = response.headers.get('set-cookie');
    return {
      status: response.status,
      body: parsed,
      headers: response.headers,
      cookie: setCookie?.split(';')[0],
    };
  }

  async function login(subject, { role, company } = {}) {
    const claims = {
      ...(company ? { org_id: company.auth0OrganizationId } : {}),
      ...(role ? { [ROLE_CLAIM]: [role] } : {}),
    };
    const email = `${subject.replace(/[^a-z]/g, '')}@example.test`;
    const token = provider.issue({ subject, email, claims });
    const result = await call('/auth/session', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(result.status, 200, `sign-in for ${subject}`);
    return result;
  }

  return { web, origin, root, seen, worker, call, login };
}

function openSocket(origin, headers) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(origin.replace('http:', 'ws:'), { origin, headers });
    socket.once('open', () => resolve(socket));
    socket.once('error', reject);
    socket.once('unexpected-response', (_req, response) => {
      response.resume();
      reject(new Error(`Upgrade refused with ${response.statusCode}`));
    });
  });
}

describe('Feature: the gateway proxy hides browser credentials from profile workers', () => {
  it(
    'Scenario: Given a signed-in request carrying cookies, bearer tokens, forwarding and ' +
      'Threatlint headers, when it is proxied, then the worker sees only its own token and ' +
      'internal Host and Origin',
    async t => {
      const gateway = await startGateway(t);
      const alice = await gateway.login('github|alice');
      const response = await gateway.call('/api/agents?view=full', {
        method: 'POST',
        cookie: alice.cookie,
        json: { probe: true },
        headers: {
          Authorization: 'Bearer browser-bearer-token',
          'X-Forwarded-For': '203.0.113.9',
          'X-Forwarded-Proto': 'https',
          'X-Forwarded-Host': 'attacker.example',
          Forwarded: 'for=203.0.113.9',
          'X-Threatlint-Profile': alice.body.user.id,
          'X-Threatlint-Company': 'acme',
          'X-Threatlint-Worker': 'forged-worker-token',
          'X-Client-Marker': 'kept',
        },
      });
      assert.equal(response.status, 200);
      assert.equal(gateway.seen.http.length, 1);
      const received = gateway.seen.http[0];
      assert.equal(received.url, '/api/agents?view=full');
      assert.equal(received.body, '{"probe":true}');
      for (const name of [
        'cookie',
        'authorization',
        'x-forwarded-for',
        'x-forwarded-proto',
        'x-forwarded-host',
        'forwarded',
        'x-threatlint-profile',
        'x-threatlint-company',
      ]) {
        assert.equal(received.headers[name], undefined, `${name} reached the worker`);
      }
      assert.equal(received.headers['x-threatlint-worker'], WORKER_TOKEN);
      assert.equal(received.headers.host, `127.0.0.1:${INTERNAL_WORKER_PORT}`);
      assert.equal(received.headers.origin, `http://127.0.0.1:${INTERNAL_WORKER_PORT}`);
      assert.equal(received.headers['x-client-marker'], 'kept');
    },
  );

  it(
    'Scenario: Given a worker response with Set-Cookie, caching and its own CSP, when the ' +
      'gateway relays it, then Set-Cookie is dropped and the gateway CSP and no-store apply',
    async t => {
      const gateway = await startGateway(t);
      const alice = await gateway.login('github|alice');
      const gatewayCsp = (await gateway.call('/healthz')).headers.get('content-security-policy');
      const response = await gateway.call('/api/agents', { cookie: alice.cookie });
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('set-cookie'), null);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.equal(response.headers.get('content-security-policy'), gatewayCsp);
      assert.match(gatewayCsp, /connect-src 'self' ws: wss: https:\/\/tenant\.auth0\.test/);
      assert.equal(response.headers.get('x-worker-marker'), 'kept');
    },
  );

  it(
    'Scenario: Given a signed-in WebSocket upgrade with browser credentials, when it is ' +
      'tunnelled, then the worker upgrade carries no cookie or forwarding headers',
    async t => {
      const gateway = await startGateway(t);
      const alice = await gateway.login('github|alice');
      const socket = await openSocket(gateway.origin, {
        Cookie: alice.cookie,
        Authorization: 'Bearer browser-bearer-token',
        'X-Forwarded-For': '203.0.113.9',
        'X-Threatlint-Worker': 'forged-worker-token',
      });
      t.after(() => socket.terminate());
      assert.equal(gateway.seen.upgrades.length, 1);
      const headers = gateway.seen.upgrades[0];
      assert.equal(headers.cookie, undefined);
      assert.equal(headers.authorization, undefined);
      assert.equal(headers['x-forwarded-for'], undefined);
      assert.equal(headers['x-threatlint-worker'], WORKER_TOKEN);
      assert.equal(headers.host, `127.0.0.1:${INTERNAL_WORKER_PORT}`);
      assert.equal(headers.origin, `http://127.0.0.1:${INTERNAL_WORKER_PORT}`);
    },
  );
});

describe('Feature: the gateway error handler hides runtime detail', () => {
  const capacity = 'All Workbench slots are in use. Try again shortly.';
  const organization = 'Organization management is unavailable.';
  const cases = [
    {
      name: 'a plain runtime error with Docker stderr',
      error: new Error('docker: Error response from daemon: secret-stderr'),
      status: 500,
      body: { error: HIDDEN_ERROR },
    },
    {
      name: 'a 502 with an upstream message',
      error: Object.assign(new Error('raw upstream detail'), { status: 502 }),
      status: 502,
      body: { error: HIDDEN_ERROR },
    },
    {
      name: 'an out-of-range status',
      error: Object.assign(new Error('raw detail'), { status: 700 }),
      status: 500,
      body: { error: HIDDEN_ERROR },
    },
    {
      name: 'an unknown 503 code with a zero retry hint',
      error: Object.assign(new Error('raw detail'), { status: 503, code: 'other', retryAfter: 0 }),
      status: 503,
      body: { error: HIDDEN_ERROR },
    },
    {
      name: 'profile capacity',
      error: Object.assign(new Error(capacity), {
        status: 503,
        code: 'profile_capacity',
        retryAfter: 30,
      }),
      status: 503,
      body: { error: capacity, code: 'profile_capacity' },
      retryAfter: '30',
    },
    {
      name: 'profile capacity at the smallest retry hint',
      error: Object.assign(new Error(capacity), {
        status: 503,
        code: 'profile_capacity',
        retryAfter: 1,
      }),
      status: 503,
      body: { error: capacity, code: 'profile_capacity' },
      retryAfter: '1',
    },
    {
      name: 'profile capacity at the largest retry hint',
      error: Object.assign(new Error(capacity), {
        status: 503,
        code: 'profile_capacity',
        retryAfter: 3600,
      }),
      status: 503,
      body: { error: capacity, code: 'profile_capacity' },
      retryAfter: '3600',
    },
    {
      name: 'organization management unavailable',
      error: Object.assign(new Error(organization), {
        status: 503,
        code: 'organization_management_unavailable',
      }),
      status: 503,
      body: { error: organization, code: 'organization_management_unavailable' },
    },
    {
      name: 'an organization operation with an over-long retry hint',
      error: Object.assign(new Error(organization), {
        status: 503,
        code: 'organization_operation_unavailable',
        retryAfter: 3601,
      }),
      status: 503,
      body: { error: organization, code: 'organization_operation_unavailable' },
    },
    {
      name: 'a client error with its own code',
      error: Object.assign(new Error('Visible conflict'), { status: 409, code: 'other_code' }),
      status: 409,
      body: { error: 'Visible conflict' },
    },
    {
      name: 'a 413',
      error: Object.assign(new Error('raw size detail'), { status: 413 }),
      status: 413,
      body: { error: 'Account request is too large' },
    },
  ];

  it(
    'Scenario: Given worker acquisition failures of every kind, when a proxied request fails, ' +
      'then only capacity, organization and client messages are shown',
    async t => {
      let failure;
      const gateway = await startGateway(t, {
        acquire: async () => {
          throw failure;
        },
      });
      const alice = await gateway.login('github|alice');
      for (const scenario of cases) {
        failure = scenario.error;
        const response = await gateway.call('/api/agents', { cookie: alice.cookie });
        assert.equal(response.status, scenario.status, scenario.name);
        assert.deepEqual(response.body, scenario.body, scenario.name);
        assert.equal(
          response.headers.get('retry-after'),
          scenario.retryAfter ?? null,
          scenario.name,
        );
      }
    },
  );
});

describe('Feature: gateway middleware order is the security model', () => {
  it(
    'Scenario: Given requests that stop at each guard, when they arrive, then the origin ' +
      'guard, /internal block, account routes and session check answer before any worker',
    async t => {
      const gateway = await startGateway(t);
      const crossSite = await gateway.call('/internal/activity', {
        headers: { 'Sec-Fetch-Site': 'cross-site' },
      });
      assert.equal(crossSite.status, 403);
      assert.deepEqual(crossSite.body, { error: 'Use the configured same-origin web app' });
      for (const [method, route] of [
        ['GET', '/internal/activity'],
        ['GET', '/internal/management/report/x'],
        ['POST', '/internal/management/source'],
        ['GET', '/internal/library/manifest'],
        ['GET', '/internal/library/report/x/md'],
        ['DELETE', '/internal/library/report/x'],
      ]) {
        const json = method === 'GET' ? undefined : {};
        const internal = await gateway.call(route, { method, json });
        assert.equal(internal.status, 404, route);
        assert.deepEqual(internal.body, { error: 'Not found' }, route);
      }
      const config = await gateway.call('/auth/config');
      assert.equal(config.status, 200);
      assert.equal(config.body.domain, 'tenant.auth0.test');
      const unknownAccount = await gateway.call('/auth/elsewhere');
      assert.equal(unknownAccount.status, 404);
      assert.deepEqual(unknownAccount.body, { error: 'Unknown account route' });
      const anonymous = await gateway.call('/api/agents');
      assert.equal(anonymous.status, 401);
      assert.deepEqual(anonymous.body, { error: 'Sign in to continue' });
      assert.equal(anonymous.headers.get('x-threatlint-auth'), 'required');
      assert.equal(gateway.seen.acquired, 0);
      assert.equal(gateway.seen.http.length, 0);
    },
  );

  it(
    'Scenario: Given a signed-in /internal probe, a stale profile and a viewer mutation, when ' +
      'they arrive, then each is refused at the gateway and no worker is leased',
    async t => {
      const gateway = await startGateway(t);
      const alice = await gateway.login('github|alice');
      const viewer = await gateway.login('github|viewer', {
        role: 'viewer',
        company: COMPANIES[0],
      });
      const probe = await gateway.call('/internal/activity', { cookie: alice.cookie });
      assert.equal(probe.status, 404);
      const stale = await gateway.call('/api/agents', {
        cookie: alice.cookie,
        headers: { 'X-Threatlint-Profile': viewer.body.user.id },
      });
      assert.equal(stale.status, 409);
      assert.deepEqual(stale.body, { error: 'Your active profile changed. Reload this page.' });
      for (const route of ['/api/agents', '/api/management/connections']) {
        const denied = await gateway.call(route, {
          cookie: viewer.cookie,
          method: 'POST',
          json: {},
        });
        assert.equal(denied.status, 403, route);
        assert.deepEqual(
          denied.body,
          { error: 'Your viewer role cannot perform this action', code: 'role_forbidden' },
          route,
        );
      }
      assert.equal(gateway.seen.acquired, 0);
      assert.equal(gateway.seen.http.length, 0);
    },
  );

  it(
    'Scenario: Given a signed-in owner, when management and ordinary API routes are called, ' +
      'then management is answered by the gateway and only the ordinary route reaches the worker',
    async t => {
      const gateway = await startGateway(t);
      const alice = await gateway.login('github|alice');
      const management = await gateway.call('/api/management/connections', {
        cookie: alice.cookie,
      });
      assert.equal(management.status, 200);
      assert.ok(Array.isArray(management.body.connections));
      assert.equal(gateway.seen.acquired, 0);
      const proxied = await gateway.call('/api/agents', { cookie: alice.cookie });
      assert.equal(proxied.status, 200);
      assert.equal(gateway.seen.acquired, 1);
      assert.deepEqual(
        gateway.seen.http.map(request => request.url),
        ['/api/agents'],
      );
    },
  );
});

describe('Feature: gateway body-size limits are set per mount', () => {
  const padded = size => JSON.stringify({ pad: 'x'.repeat(size) });

  it(
    'Scenario: Given account routes, when a body is under or over 8 KB, then the larger one ' +
      'is refused as too large before the route runs',
    async t => {
      const gateway = await startGateway(t);
      const small = await gateway.call('/auth/logout', { method: 'POST', body: padded(8000) });
      assert.equal(small.status, 200);
      assert.deepEqual(small.body, { ok: true });
      const large = await gateway.call('/auth/logout', { method: 'POST', body: padded(8300) });
      assert.equal(large.status, 413);
      assert.deepEqual(large.body, { error: 'Account request is too large' });
    },
  );

  it(
    'Scenario: Given management routes, when a body is under or over 128 KB, then only the ' +
      'larger one is refused as too large, and neither reaches a worker',
    async t => {
      const gateway = await startGateway(t);
      const alice = await gateway.login('github|alice');
      const route = '/api/management/connections';
      const small = await gateway.call(route, {
        method: 'POST',
        cookie: alice.cookie,
        body: padded(120 * 1024),
      });
      assert.equal(small.status, 400);
      // The route itself validated the parsed body.
      assert.deepEqual(small.body, { error: 'Choose a supported connection type and provider' });
      const large = await gateway.call(route, {
        method: 'POST',
        cookie: alice.cookie,
        body: padded(129 * 1024),
      });
      assert.equal(large.status, 413);
      assert.deepEqual(large.body, { error: 'Account request is too large' });
      assert.equal(gateway.seen.acquired, 0);
    },
  );
});

describe('Feature: process-mode profiles are for trusted loopback development only', () => {
  it(
    'Scenario: Given process mode and a public HTTPS origin, when the gateway is created, then ' +
      'it refuses before taking the state lock',
    t => {
      const root = temporaryDirectory(t, 'threatlint-core-process-');
      const provider = createAuth0Fixture();
      assert.throws(
        () =>
          createWebApp({
            directory: root,
            origin: 'https://workbench.example.test',
            mode: 'process',
            workers: { acquire: async () => assert.fail('no worker'), close: async () => {} },
            auth0: provider.configuration,
            auth0Fetch: provider.fetch,
          }),
        /Process profiles are only available for trusted loopback development/,
      );
      assert.equal(fs.existsSync(path.join(root, 'gateway.lock')), false);
    },
  );

  // The entry point checks the bind host before building the app. An invalid AUTH0_DOMAIN makes
  // every host that passes that check stop at configuration, so no run ever binds a port.
  const hosts = [
    ['0.0.0.0', true],
    ['192.0.2.10', true],
    // "::1" is refused: the loopback set spells IPv6 as "[::1]".
    ['::1', true],
    ['127.0.0.1', false],
    ['localhost', false],
  ];
  for (const [host, refused] of hosts) {
    const outcome = refused ? 'refuses it' : 'lets it through';
    const title =
      `Scenario: Given process mode and bind host ${host}, when the gateway entry point ` +
      `starts, then the bind check ${outcome}`;
    it(title, async t => {
      const root = temporaryDirectory(t, 'threatlint-core-bind-');
      const env = {
        PATH: process.env.PATH || '',
        SystemRoot: process.env.SystemRoot || '',
        HOME: root,
        USERPROFILE: root,
        THREATLINT_PROFILE_MODE: 'process',
        THREATLINT_WEB_HOST: host,
        THREATLINT_WEB_ORIGIN: 'http://127.0.0.1:3999',
        THREATLINT_WEB_STATE_DIR: path.join(root, 'state'),
        AUTH0_DOMAIN: 'not a valid domain',
        PORT: '0',
      };
      const entry = path.join(__dirname, '..', 'web-server.cjs');
      const result = await new Promise(resolve => {
        execFile(
          process.execPath,
          [entry],
          { env, cwd: root, timeout: 20_000, windowsHide: true },
          (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }),
        );
      });
      assert.equal(result.code, 1);
      if (refused) assert.match(result.stderr, /^Process mode must bind to loopback$/m);
      else assert.match(result.stderr, /AUTH0_DOMAIN must be a hostname/);
      assert.equal(fs.existsSync(path.join(root, 'state', 'gateway.lock')), false);
    });
  }
});

describe('Feature: one gateway owns the profile state directory', () => {
  // A PID that the probe fake answers for; the real process.kill handles every other PID.
  const STALE_PID = 2147483000;

  function probingAs(code, action) {
    const realKill = process.kill;
    const probes = [];
    process.kill = (pid, signal) => {
      if (pid !== STALE_PID) return realKill.call(process, pid, signal);
      probes.push(signal);
      throw Object.assign(new Error(`synthetic ${code}`), { code });
    };
    try {
      return { outcome: action(), probes };
    } catch (error) {
      return { error, probes };
    } finally {
      process.kill = realKill;
    }
  }

  function secondGateway(directory, origin) {
    const provider = createAuth0Fixture();
    return createWebApp({
      directory,
      origin,
      mode: 'process',
      workers: { acquire: async () => assert.fail('no worker'), close: async () => {} },
      auth0: provider.configuration,
      auth0Fetch: provider.fetch,
      auth0Management: { clientId: '', clientSecret: '' },
    });
  }

  it(
    'Scenario: Given a held gateway.lock, when a second owner tries to take it, then it is ' +
      'refused until the first owner releases it',
    t => {
      const root = temporaryDirectory(t, 'threatlint-core-lock-');
      const release = acquireStateLock(root);
      assert.throws(() => acquireStateLock(root), /Profile state is in use/);
      release();
      assert.equal(fs.existsSync(path.join(root, 'gateway.lock')), false);
      const again = acquireStateLock(root);
      again();
    },
  );

  it(
    'Scenario: Given an unreadable gateway.lock, when a gateway starts, then it refuses and ' +
      'leaves the lock for an operator to inspect',
    t => {
      const root = temporaryDirectory(t, 'threatlint-core-lock-');
      const file = path.join(root, 'gateway.lock');
      fs.writeFileSync(file, 'not json');
      assert.throws(() => acquireStateLock(root), /inspect gateway\.lock before removing it/);
      assert.equal(fs.readFileSync(file, 'utf8'), 'not json');
    },
  );

  it(
    'Scenario: Given a running gateway, when a second gateway is created on its state ' +
      'directory, then it is refused while the first runs and the lock is gone after close',
    async t => {
      const gateway = await startGateway(t);
      const lock = path.join(gateway.root, 'gateway.lock');
      const held = fs.readFileSync(lock, 'utf8');
      assert.equal(JSON.parse(held).pid, process.pid);
      assert.throws(() => secondGateway(gateway.root, gateway.origin), /Profile state is in use/);
      assert.equal(fs.readFileSync(lock, 'utf8'), held);
      await gateway.web.close();
      assert.equal(fs.existsSync(lock), false);
    },
  );

  it(
    'Scenario: Given a corrupt identity store, when a gateway is created, then construction ' +
      'fails and the lock it took is released',
    t => {
      const root = temporaryDirectory(t, 'threatlint-core-lock-');
      const identities = path.join(root, 'identities.json');
      fs.writeFileSync(identities, 'not json');
      assert.throws(
        () => secondGateway(root, 'http://127.0.0.1:3999'),
        /The identity store could not be read; original data was preserved/,
      );
      assert.equal(fs.existsSync(path.join(root, 'gateway.lock')), false);
      assert.equal(fs.readFileSync(identities, 'utf8'), 'not json');
    },
  );

  it(
    'Scenario: Given a gateway.lock whose owner process is gone, when a gateway starts, then ' +
      'the stale lock is replaced by the new owner',
    t => {
      const root = temporaryDirectory(t, 'threatlint-core-lock-');
      const file = path.join(root, 'gateway.lock');
      fs.writeFileSync(file, JSON.stringify({ pid: STALE_PID, token: 'stale-owner' }));
      const { outcome: release, error, probes } = probingAs('ESRCH', () => acquireStateLock(root));
      assert.equal(error, undefined);
      assert.deepEqual(probes, [0]);
      const owner = JSON.parse(fs.readFileSync(file, 'utf8'));
      assert.equal(owner.pid, process.pid);
      assert.notEqual(owner.token, 'stale-owner');
      release();
      assert.equal(fs.existsSync(file), false);
    },
  );

  it(
    'Scenario: Given a gateway.lock whose owner cannot be probed, when a gateway starts, then ' +
      'it fails closed and keeps the lock',
    t => {
      const root = temporaryDirectory(t, 'threatlint-core-lock-');
      const file = path.join(root, 'gateway.lock');
      const content = JSON.stringify({ pid: STALE_PID, token: 'other-owner' });
      fs.writeFileSync(file, content);
      const { error, probes } = probingAs('EPERM', () => acquireStateLock(root));
      assert.match(error?.message ?? '', /Profile state is in use/);
      assert.deepEqual(probes, [0]);
      assert.equal(fs.readFileSync(file, 'utf8'), content);
    },
  );
});

/** One raw HTTP request, so that Host and the Sec-Fetch headers can be set as a browser would. */
function rawRequest(origin, method, route, headers = {}) {
  const { port } = new URL(origin);
  const options = {
    hostname: '127.0.0.1',
    port,
    method,
    path: route,
    headers: { Connection: 'close', ...headers },
  };
  return new Promise((resolve, reject) => {
    const request = http.request(options, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        resolve({ status: response.statusCode, body });
      });
    });
    request.once('error', reject);
    request.end();
  });
}

function rawUpgrade(origin, headers) {
  const { port } = new URL(origin);
  return new Promise((resolve, reject) => {
    const request = http.request({
      hostname: '127.0.0.1',
      port,
      path: '/',
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': Buffer.from('fixture-ws-key16').toString('base64'),
        'Sec-WebSocket-Version': '13',
        ...headers,
      },
    });
    request.once('upgrade', (response, socket) => {
      socket.destroy();
      resolve(response.statusCode);
    });
    request.once('response', response => {
      response.resume();
      resolve(response.statusCode);
    });
    request.once('error', reject);
    request.end();
  });
}

describe('Feature: the gateway origin guard admits only its own origin', () => {
  const REFUSED = JSON.stringify({ error: 'Use the configured same-origin web app' });
  const crossSite = { 'Sec-Fetch-Site': 'cross-site' };
  const entry = { ...crossSite, 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document' };
  const frame = { ...entry, 'Sec-Fetch-Dest': 'iframe' };

  it(
    'Scenario: Given requests with foreign Hosts, foreign Origins, mutations without Origin and ' +
      'cross-site fetches, when they arrive, then only own-origin and entry navigations pass',
    async t => {
      const gateway = await startGateway(t);
      const { port } = new URL(gateway.origin);
      const own = { Origin: gateway.origin };
      const foreign = { Origin: 'https://evil.example' };
      const cases = [
        ['a foreign Host', 'GET', '/healthz', { Host: `evil.example:${port}` }, 403],
        ['a Host on another port', 'GET', '/healthz', { Host: '127.0.0.1:1' }, 403],
        ['a read with a foreign Origin', 'GET', '/healthz', foreign, 403],
        ['a read with its own Origin', 'GET', '/healthz', own, 200],
        ['a same-site read', 'GET', '/healthz', { 'Sec-Fetch-Site': 'same-site' }, 200],
        ['a mutation without Origin', 'POST', '/auth/logout', {}, 403],
        ['a mutation with a foreign Origin', 'POST', '/auth/logout', foreign, 403],
        ['a mutation with its own Origin', 'POST', '/auth/logout', own, 200],
        ['a cross-site navigation to /login', 'GET', '/login', entry, 200],
        ['a cross-site navigation to /', 'GET', '/', entry, 200],
        ['a cross-site navigation to a company', 'GET', '/c/acme/login', entry, 200],
        ['a cross-site fetch of a company', 'GET', '/c/acme/login', crossSite, 403],
        ['a cross-site fetch of /login', 'GET', '/login', crossSite, 403],
        ['a cross-site frame of /login', 'GET', '/login', frame, 403],
        ['a cross-site navigation to an API', 'GET', '/healthz', entry, 403],
        ['a cross-site navigation that posts', 'POST', '/auth/logout', { ...entry, ...own }, 403],
      ];
      for (const [name, method, route, headers, status] of cases) {
        const response = await rawRequest(gateway.origin, method, route, headers);
        assert.equal(response.status, status, name);
        if (status === 403) assert.equal(response.body, REFUSED, name);
      }
      assert.equal(gateway.seen.acquired, 0);
    },
  );

  it(
    'Scenario: Given a signed-in WebSocket upgrade, when it has no Origin, a foreign one or a ' +
      'cross-site fetch, then it is refused before a worker is leased',
    async t => {
      const gateway = await startGateway(t);
      const alice = await gateway.login('github|alice');
      const cookie = { Cookie: alice.cookie };
      assert.equal(await rawUpgrade(gateway.origin, cookie), 403);
      const foreign = { ...cookie, Origin: 'https://evil.example' };
      assert.equal(await rawUpgrade(gateway.origin, foreign), 403);
      const crossSiteUpgrade = { ...cookie, ...crossSite, Origin: gateway.origin };
      assert.equal(await rawUpgrade(gateway.origin, crossSiteUpgrade), 403);
      assert.equal(gateway.seen.acquired, 0);
      assert.equal(await rawUpgrade(gateway.origin, { ...cookie, Origin: gateway.origin }), 101);
      assert.equal(gateway.seen.acquired, 1);
    },
  );
});

describe('Feature: gateway static files are served from installs under dot directories', () => {
  it(
    'Scenario: Given the sign-in page, when it is served, then sendFile allows dot directories ' +
      'in the install path',
    async t => {
      const original = express.response.sendFile;
      const options = [];
      express.response.sendFile = function recordSendFile(file, settings, ...rest) {
        options.push({ file, settings });
        return original.call(this, file, settings, ...rest);
      };
      t.after(() => {
        express.response.sendFile = original;
      });
      const gateway = await startGateway(t);
      const page = await gateway.call('/login');
      assert.equal(page.status, 200);
      assert.equal(options.length, 1);
      assert.equal(path.basename(options[0].file), 'login.html');
      assert.equal(options[0].settings.dotfiles, 'allow');
    },
  );
});
