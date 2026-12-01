'use strict';

/**
 * Characterization pins for the hosted gateway (web-server.cjs) that its decomposition must not disturb:
 * the order in which routes and middleware are registered, and hostile inputs at the origin guard, the
 * worker-proxy header rules, the WebSocket upgrade and the sign-in claim checks.
 *
 * Every Auth0, Management and profile-worker transport is a fake on loopback. No real worker process,
 * browser, scanner or network is used.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const express = require('express');
const { WebSocketServer } = require('ws');
const { createWebApp } = require('../web-server.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { createManagementFixture } = require('./helpers/auth0-management.cjs');

const COMPANIES = [{ slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' }];
const WORKER_TOKEN = 'fixture-boundary-worker-token';
const WORKER_PORT = 3000;
const REFUSED = JSON.stringify({ error: 'Use the configured same-origin web app' });

function deferred() {
  let resolve, reject;
  const promise = new Promise((done, fail) => {
    resolve = done;
    reject = fail;
  });
  return { promise, resolve, reject };
}

function listen(server, port = 0) {
  return new Promise(resolve => server.listen(port, '127.0.0.1', resolve));
}

async function freePort() {
  const reserve = net.createServer();
  await listen(reserve);
  const port = reserve.address().port;
  await new Promise(resolve => reserve.close(resolve));
  return port;
}

/**
 * A gateway on loopback with a fake profile runtime that records what reaches it.
 *
 * options.managed serves organizations from the Management fixture; options.workerHeaders and
 * options.upgradeHeaders add worker response headers; options.lease(worker) replaces the leased
 * worker; options.workersClose runs inside workers.close; options.beforeUserInfo(init) runs before
 * each Auth0 userinfo response; options.managementGate(url) may return a promise that holds a
 * Management call.
 */
async function startGateway(t, options = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-gateway-boundary-'));
  const provider = createAuth0Fixture(),
    management = createManagementFixture();
  const seen = { http: [], upgrades: [], acquired: [], released: [], events: [] };
  const upstream = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      seen.http.push({ method: req.method, url: req.url, headers: req.headers });
      res.writeHead(200, { 'Content-Type': 'application/json', ...(options.workerHeaders || {}) });
      res.end('{"ok":true}');
    });
  });
  const wss = new WebSocketServer({ server: upstream });
  wss.on('headers', headers => headers.push(...(options.upgradeHeaders || [])));
  wss.on('connection', (_socket, req) => seen.upgrades.push(req.headers));
  await listen(upstream);
  const worker = { port: upstream.address().port, workerPort: WORKER_PORT, token: WORKER_TOKEN };
  const holds = new Map();
  const workers = {
    async acquire(user) {
      seen.acquired.push(user.id);
      const hold = holds.get(user.id);
      if (hold) {
        holds.delete(user.id);
        hold.entered.resolve();
        await hold.gate.promise;
      }
      return {
        worker: options.lease ? options.lease(worker) : worker,
        release: () => seen.released.push(user.id),
      };
    },
    async close() {
      seen.events.push('workers.close');
      if (options.workersClose) await options.workersClose();
    },
  };
  const port = await freePort();
  const origin = `http://127.0.0.1:${port}`;
  const managed = !!options.managed;
  let web;
  // Registered before the gateway is built, so a failed build still closes the fake worker.
  t.after(async () => {
    await web?.close().catch(() => {});
    for (const client of wss.clients) client.terminate();
    await new Promise(resolve => wss.close(resolve));
    upstream.closeAllConnections();
    await new Promise(resolve => upstream.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  web = createWebApp({
    directory,
    origin,
    mode: 'process',
    companies: managed ? [] : COMPANIES,
    workers,
    adminSubjects: options.adminSubjects || ['github|boss'],
    auth0: provider.configuration,
    auth0Fetch: async (input, init = {}) => {
      if (options.beforeUserInfo && new URL(input).pathname === '/userinfo')
        await options.beforeUserInfo(init);
      return provider.fetch(input, init);
    },
    auth0Management: managed ? management.options : { clientId: '', clientSecret: '' },
    auth0ManagementFetch: async (input, init) => {
      const gate = options.managementGate?.(new URL(input), init);
      if (gate) await gate;
      return management.fetch(input, init);
    },
  });
  await listen(web.server, port);

  async function call(route, { cookie, method = 'GET', json, body, headers = {} } = {}) {
    const payload = json === undefined ? body : JSON.stringify(json);
    const response = await fetch(`${origin}${route}`, {
      method,
      redirect: 'manual',
      headers: {
        Connection: 'close',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(!['GET', 'HEAD'].includes(method) ? { Origin: origin } : {}),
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
      // HTML, JavaScript or an empty body stays as text.
    }
    return {
      status: response.status,
      body: parsed,
      headers: response.headers,
      cookie: response.headers.get('set-cookie')?.split(';')[0],
    };
  }

  /** POST /auth/session with a bearer token; resolves with the reply, whatever its status. */
  function signIn(token, headers = {}) {
    return call('/auth/session', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, ...headers },
    });
  }

  async function login(subject, { organizationId, claims = {} } = {}) {
    const token = provider.issue({
      subject,
      email: `${subject.replace(/[^a-z]/g, '')}@example.test`,
      claims: { ...(organizationId ? { org_id: organizationId } : {}), ...claims },
    });
    const result = await signIn(token);
    assert.equal(result.status, 200, `sign-in for ${subject}`);
    return { ...result, user: result.body.user };
  }

  /** One raw HTTP request, so that Host, Origin and hop-by-hop headers are sent exactly as given. */
  function raw(method, route, headers = {}) {
    return new Promise((resolve, reject) => {
      const request = http.request(
        {
          hostname: '127.0.0.1',
          port,
          method,
          path: route,
          headers: { Connection: 'close', ...headers },
        },
        response => {
          const chunks = [];
          response.on('data', chunk => chunks.push(chunk));
          response.on('end', () =>
            resolve({
              status: response.statusCode,
              headers: response.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            }),
          );
        },
      );
      request.once('error', reject);
      request.end();
    });
  }

  /** A raw WebSocket upgrade; resolves with the status and response headers. */
  function upgrade(route, headers = {}) {
    return new Promise((resolve, reject) => {
      const request = http.request({
        hostname: '127.0.0.1',
        port,
        path: route,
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
        resolve({ status: response.statusCode, headers: response.headers });
      });
      request.once('response', response => {
        response.resume();
        resolve({ status: response.statusCode, headers: response.headers });
      });
      request.once('error', reject);
      request.end();
    });
  }

  /** Holds the next workers.acquire for userId until release() is called. */
  function hold(userId) {
    const value = { entered: deferred(), gate: deferred() };
    holds.set(userId, value);
    return { entered: value.entered.promise, release: () => value.gate.resolve() };
  }

  return {
    web,
    origin,
    port,
    directory,
    provider,
    management,
    worker,
    seen,
    call,
    signIn,
    login,
    raw,
    upgrade,
    hold,
  };
}

/** Records every app.use/get/post/delete call made while createWebApp runs, in order. */
function recordRegistrations(t) {
  const rows = [];
  for (const method of ['use', 'get', 'post', 'put', 'patch', 'delete', 'all']) {
    const original = express.application[method];
    express.application[method] = function recordRegistration(...args) {
      if (!(method === 'get' && args.length === 1)) {
        const callers = String(new Error().stack).split('\n').slice(2).join('\n');
        const first = args[0];
        const where =
          typeof first === 'function'
            ? '*'
            : Array.isArray(first)
              ? first.join(' ')
              : String(first);
        const arities = args.filter(arg => typeof arg === 'function').map(arg => arg.length);
        // management-gateway.cjs is not part of this split: its block is one row.
        const row = /management-gateway\.cjs/.test(callers)
          ? 'management'
          : `${method.toUpperCase()} ${where} [${arities.join(',')}]`;
        if (!(row === 'management' && rows.at(-1) === 'management')) rows.push(row);
      }
      return original.apply(this, args);
    };
    t.after(() => {
      express.application[method] = original;
    });
  }
  return rows;
}

describe('Feature: the gateway registers its routes and middleware in the security order', () => {
  it("Scenario: Given a new gateway when it is built then every app.use, get, post and delete is registered in exactly today's order with today's handler arities, and one upgrade listener exists", async t => {
    const rows = recordRegistrations(t);
    const gateway = await startGateway(t);
    assert.deepEqual(rows, [
      'USE * [3]',
      'GET /healthz [2]',
      'USE /internal [2]',
      'GET /auth/config [2]',
      'GET /auth/session [3]',
      'USE /auth [3]',
      'POST /auth/session [3,3,3,3]',
      'POST /auth/logout [3]',
      'GET /auth/organizations [3]',
      'POST /auth/organizations [3]',
      'USE /auth [2]',
      'GET /vendor/auth0-spa-js.js [2]',
      'GET /login [2]',
      'GET /login.html [2]',
      'GET /login.js [2]',
      'GET /auth0-client.js [2]',
      'GET /login.css [2]',
      'GET /mark.svg [2]',
      'GET / [3]',
      'GET /c/:slug /c/:slug/ /c/:slug/login [3]',
      'USE * [3]',
      'GET /api/access [3]',
      'GET /api/access/candidates [3]',
      'POST /api/access/members [3,3]',
      'DELETE /api/access/members/:subject [3]',
      'management',
      'USE * [3]',
      'USE * [4]',
    ]);
    assert.equal(gateway.web.server.listenerCount('upgrade'), 1);
  });
});

describe('Feature: the origin guard refuses look-alike hosts and origins', () => {
  it('Scenario: Given HTTP requests with look-alike, userinfo, other-port, other-scheme, null and trailing-slash Origins or Hosts, when they arrive, then each is refused with 403 before any worker is leased', async t => {
    const gateway = await startGateway(t);
    const { port, origin } = gateway;
    const otherPort = port === 65535 ? port - 1 : port + 1;
    const cases = [
      ['GET', { Origin: `${origin}.evil.example` }],
      ['GET', { Origin: `http://user@127.0.0.1:${port}` }],
      ['GET', { Origin: `http://127.0.0.1:${otherPort}` }],
      ['GET', { Origin: `https://127.0.0.1:${port}` }],
      ['GET', { Origin: `http://localhost:${port}` }],
      ['GET', { Origin: 'null' }],
      ['GET', { Origin: `${origin}/` }],
      ['GET', { Host: `127.0.0.1:${port}.evil.example` }],
      ['GET', { Host: `user@127.0.0.1:${port}` }],
      ['GET', { Host: `localhost:${port}` }],
      ['GET', { Host: '127.0.0.1' }],
      ['GET', { Host: `127.0.0.1:${otherPort}`, Origin: origin }],
      ['POST', { Origin: 'null' }],
      ['POST', { Origin: `${origin}.evil.example` }],
      ['POST', { Origin: `http://127.0.0.1:${otherPort}` }],
      ['POST', { Origin: `${origin}/` }],
    ];
    for (const [method, headers] of cases) {
      const route = method === 'GET' ? '/healthz' : '/auth/logout';
      const response = await gateway.raw(method, route, headers);
      assert.equal(response.status, 403, `${method} ${JSON.stringify(headers)}`);
      assert.equal(response.body, REFUSED, `${method} ${JSON.stringify(headers)}`);
    }
    assert.equal((await gateway.raw('GET', '/healthz', { Origin: origin })).status, 200);
    assert.deepEqual(gateway.seen.acquired, []);
  });

  it('Scenario: Given a signed-in WebSocket upgrade with a look-alike, userinfo, other-port, other-scheme, null or trailing-slash Origin or a look-alike Host, when it arrives, then it is refused with 403 before any worker is leased', async t => {
    const gateway = await startGateway(t);
    const { port, origin } = gateway;
    const alice = await gateway.login('github|alice');
    const otherPort = port === 65535 ? port - 1 : port + 1;
    for (const headers of [
      { Origin: `${origin}.evil.example` },
      { Origin: `http://user@127.0.0.1:${port}` },
      { Origin: `http://127.0.0.1:${otherPort}` },
      { Origin: `https://127.0.0.1:${port}` },
      { Origin: `http://localhost:${port}` },
      { Origin: 'null' },
      { Origin: `${origin}/` },
      { Origin: origin, Host: `127.0.0.1:${port}.evil.example` },
      { Origin: origin, Host: `localhost:${port}` },
    ]) {
      const response = await gateway.upgrade('/', { Cookie: alice.cookie, ...headers });
      assert.equal(response.status, 403, JSON.stringify(headers));
    }
    assert.deepEqual(gateway.seen.acquired, []);
  });
});

describe('Feature: the worker proxy rewrites request headers exactly as today', () => {
  it("Scenario: Given a signed-in request with forwarding variants, look-alike Threatlint headers and hop-by-hop headers, when it is proxied, then forwarded* and x-threatlint-* (except the gateway's worker token) are removed and the other headers reach the worker unchanged", async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice');
    const response = await gateway.raw('GET', '/api/agents', {
      Cookie: alice.cookie,
      'Forwarded-For': '203.0.113.9',
      'X-Forwarded-Port': '443',
      'X-Forwarded-Prefix': '/evil',
      'X-Threatlint-Workerx': 'look-alike',
      'X-Threatlint-Worker-Token': 'look-alike',
      'X-THREATLINT-WORKER': 'forged-worker-token',
      'X-Threatlint-User': 'github|boss',
      'X-Real-IP': '203.0.113.9',
      'Proxy-Authorization': 'Basic Zml4dHVyZTpmaXh0dXJl',
      'Proxy-Connection': 'keep-alive',
      'Keep-Alive': 'timeout=5',
      TE: 'trailers',
      'X-Original-URL': '/internal/activity',
    });
    assert.equal(response.status, 200);
    assert.equal(gateway.seen.http.length, 1);
    const received = gateway.seen.http[0].headers;
    for (const name of [
      'cookie',
      'forwarded-for',
      'x-forwarded-port',
      'x-forwarded-prefix',
      'x-threatlint-workerx',
      'x-threatlint-worker-token',
      'x-threatlint-user',
    ])
      assert.equal(received[name], undefined, `${name} reached the worker`);
    assert.equal(received['x-threatlint-worker'], WORKER_TOKEN);
    assert.equal(received.host, `127.0.0.1:${WORKER_PORT}`);
    assert.equal(received.origin, undefined, 'no Origin is added when the browser sent none');
    // Today these pass through to the worker unchanged; the gateway strips only the names above.
    assert.equal(received['x-real-ip'], '203.0.113.9');
    assert.equal(received['proxy-authorization'], 'Basic Zml4dHVyZTpmaXh0dXJl');
    assert.equal(received['proxy-connection'], 'keep-alive');
    assert.equal(received['keep-alive'], 'timeout=5');
    assert.equal(received.te, 'trailers');
    assert.equal(received['x-original-url'], '/internal/activity');
    assert.equal(received.connection, 'close');
  });
});

describe('Feature: the worker proxy rewrites response headers exactly as today', () => {
  it("Scenario: Given a worker reply with several cookies, a report-only CSP, a framing header, public caching and CORS, when it is relayed over HTTP, then Set-Cookie is dropped, CSP and Cache-Control are the gateway's and the other worker headers are relayed", async t => {
    const gateway = await startGateway(t, {
      workerHeaders: {
        'Set-Cookie': ['worker_a=1; Path=/', 'worker_b=2; Path=/'],
        'Content-Security-Policy': 'default-src *',
        'Content-Security-Policy-Report-Only': 'default-src *',
        'Cache-Control': 'public, max-age=60',
        'X-Frame-Options': 'ALLOWALL',
        'Access-Control-Allow-Origin': '*',
      },
    });
    const alice = await gateway.login('github|alice');
    const gatewayCsp = (await gateway.call('/healthz')).headers.get('content-security-policy');
    const response = await gateway.raw('GET', '/api/agents', { Cookie: alice.cookie });
    assert.equal(response.status, 200);
    assert.equal(response.headers['set-cookie'], undefined);
    assert.equal(response.headers['content-security-policy'], gatewayCsp);
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.equal(response.headers['content-security-policy-report-only'], 'default-src *');
    assert.equal(response.headers['x-frame-options'], 'ALLOWALL');
    assert.equal(response.headers['access-control-allow-origin'], '*');
    assert.equal(response.headers['x-content-type-options'], 'nosniff');
  });

  it("Scenario: Defect, pinned as it is today: Given a worker 101 reply with Set-Cookie, when the WebSocket upgrade is relayed, then the worker's response headers reach the browser raw, Set-Cookie included", async t => {
    const gateway = await startGateway(t, {
      upgradeHeaders: ['Set-Cookie: worker_socket=leak; Path=/', 'X-Worker-Upgrade: kept'],
    });
    const alice = await gateway.login('github|alice');
    const response = await gateway.upgrade('/', { Cookie: alice.cookie, Origin: gateway.origin });
    assert.equal(response.status, 101);
    assert.deepEqual(response.headers['set-cookie'], ['worker_socket=leak; Path=/']);
    assert.equal(response.headers['x-worker-upgrade'], 'kept');
    assert.equal(response.headers['content-security-policy'], undefined);
  });
});

describe('Feature: WebSocket upgrades outside the allowed URL are refused before any lease', () => {
  it('Scenario: Given a signed-in upgrade to a path or query outside the allow-list, or to another profile, when it arrives, then it gets 400, 404 or 403 and no worker is leased', async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice');
    const bob = await gateway.login('github|bob');
    const own = alice.user.id,
      other = bob.user.id;
    const cases = [
      ['//', 400],
      ['/x', 404],
      ['/api/agents', 404],
      ['/internal/activity', 404],
      ['/?a=1', 404],
      [`/?Profile=${own}`, 404],
      [`/?profile=${own}&a=1`, 404],
      [`/?profile=${other}`, 403],
      [`/?profile=${other}&profile=${own}`, 403],
      ['/?profile=', 403],
    ];
    for (const [route, status] of cases) {
      const response = await gateway.upgrade(route, {
        Cookie: alice.cookie,
        Origin: gateway.origin,
      });
      assert.equal(response.status, status, route);
    }
    assert.deepEqual(gateway.seen.acquired, []);
    const anonymous = await gateway.upgrade('/', { Origin: gateway.origin });
    assert.equal(anonymous.status, 401);
    assert.deepEqual(gateway.seen.acquired, []);
    const allowed = await gateway.upgrade(`/?profile=${own}`, {
      Cookie: alice.cookie,
      Origin: gateway.origin,
    });
    assert.equal(allowed.status, 101);
    assert.deepEqual(gateway.seen.acquired, [own]);
  });
});

describe('Feature: the sign-in claim checks refuse tokens the SDK accepts', () => {
  const SSO = {
    error: 'Use Google, Apple, GitHub, or an approved enterprise SSO connection for Threatlint.',
  };
  const ORGANIZATION = {
    error: 'Sign in through this company’s Auth0 organization with an authorized membership.',
  };

  it("Scenario: Given validly signed tokens with a cross-tenant issuer, another client, a delegated actor, a fractional expiry, client credentials or an unsupported subject, when each signs in, then each is refused with today's status and message and no cookie", async t => {
    const gateway = await startGateway(t);
    const at = Math.floor(Date.now() / 1000);
    const cases = [
      ['a cross-tenant issuer', { claims: { iss: 'https://other-tenant.auth0.test/' } }, 401, null],
      [
        'an issuer without its trailing slash',
        { claims: { iss: 'https://tenant.auth0.test' } },
        401,
        null,
      ],
      ['another authorized party', { claims: { azp: 'other-client' } }, 403, SSO],
      ['client_id that disagrees with azp', { claims: { client_id: 'other-client' } }, 403, SSO],
      [
        'only another client_id',
        { claims: { azp: undefined, client_id: 'other-client' } },
        403,
        SSO,
      ],
      ['a delegated actor', { claims: { act: { sub: 'github|boss' } } }, 403, SSO],
      ['a fractional expiry', { claims: { exp: at + 3600.5 } }, 403, SSO],
      [
        'client credentials',
        { subject: 'github|machine', claims: { gty: 'client-credentials' } },
        403,
        SSO,
      ],
      ['a database subject', { subject: 'auth0|database-user' }, 403, SSO],
      ['a machine subject', { subject: 'fixture-client@clients' }, 403, SSO],
      [
        'an organization the gateway does not know',
        { claims: { org_id: 'org_Unknown1' } },
        403,
        ORGANIZATION,
      ],
    ];
    for (const [name, token, status, body] of cases) {
      const result = await gateway.signIn(
        gateway.provider.issue({ subject: 'github|alice', ...token }),
      );
      assert.equal(result.status, status, name);
      if (body) assert.deepEqual(result.body, body, name);
      assert.equal(result.cookie, undefined, name);
    }
  });

  it("Scenario: Given a valid token whose userinfo names another subject, or a company header that does not match the token, when it signs in, then it is refused with today's message and no cookie", async t => {
    const gateway = await startGateway(t);
    const mismatch = await gateway.signIn(
      gateway.provider.issue({
        subject: 'github|alice',
        userInfo: { sub: 'github|other', name: 'Other' },
      }),
    );
    assert.equal(mismatch.status, 401);
    assert.deepEqual(mismatch.body, {
      error: 'Auth0 identity could not be verified. Sign in again.',
    });
    assert.equal(mismatch.cookie, undefined);
    for (const company of ['acme', 'unknown']) {
      const result = await gateway.signIn(gateway.provider.issue({ subject: 'github|alice' }), {
        'X-Threatlint-Company': company,
      });
      assert.equal(result.status, 403, company);
      assert.deepEqual(result.body, ORGANIZATION, company);
      assert.equal(result.cookie, undefined, company);
    }
  });
});
