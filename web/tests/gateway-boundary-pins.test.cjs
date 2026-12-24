'use strict';

/**
 * Characterization pins for the hosted gateway (web-server.cjs) that its decomposition must not disturb:
 * the order in which routes and middleware are registered, and hostile inputs at the origin guard, the
 * worker-proxy header rules, the WebSocket upgrade and the sign-in claim checks.
 *
 * Every Auth0, Management and profile-worker transport is a fake on loopback. No real worker process,
 * browser, scanner or network is used.
 */
const { describe, it, mock } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const express = require('express');
const { WebSocket, WebSocketServer } = require('ws');
const { createWebApp } = require('../web-server.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { createManagementFixture } = require('./helpers/auth0-management.cjs');
const { loadPatched } = require('./helpers/patched-module.cjs');
const { closedPort, boundPort } = require('./helpers/ports.cjs');

const COMPANIES = [{ slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' }];
const WORKER_TOKEN = 'fixture-boundary-worker-token';
const WORKER_PORT = 3000;
const REFUSED = JSON.stringify({ error: 'Use the configured same-origin web app' });
/**
 * Client headers that a worker never receives: a proxy credential, and headers a server may trust
 * for the caller's address or the request's URL.
 */
const WORKER_NEVER_RECEIVES = Object.freeze({
  'Proxy-Authorization': 'Basic Zml4dHVyZTpmaXh0dXJl',
  'Proxy-Connection': 'keep-alive',
  'X-Real-IP': '203.0.113.9',
  'X-Client-IP': '203.0.113.10',
  'True-Client-IP': '203.0.113.11',
  'CF-Connecting-IP': '203.0.113.12',
  'X-Original-URL': '/internal/activity',
  'X-Rewrite-URL': '/internal/activity',
  'X-Original-Host': 'evil.example',
});

function deferred() {
  let resolve, reject;
  const promise = new Promise((done, fail) => {
    resolve = done;
    reject = fail;
  });
  return { promise, resolve, reject };
}

/**
 * Awaits a deferred that a scenario waits on, or fails after ms with a message that names what was awaited.
 * A gate registered in the wrong order or a limiter shared between gateways can stop the awaited step from
 * ever happening; the scenario then fails by name instead of hanging the file.
 */
async function within(promise, awaited, ms = 10_000) {
  let timer;
  const deadline = new Promise((_resolve, reject) => {
    timer = setTimeout(
      () => reject(new Error(`Gave up after ${ms} ms waiting for ${awaited}`)),
      ms,
    );
  });
  try {
    return await Promise.race([promise, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

function listen(server, port = 0) {
  return new Promise(resolve => server.listen(port, '127.0.0.1', resolve));
}

/** Waits until check() is true, polling on real timers, or fails with message after ms. */
async function eventually(check, message, ms = 3000) {
  const started = Date.now();
  while (!check()) {
    if (Date.now() - started > ms) assert.fail(message);
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

/** Opens a WebSocket; resolves with the socket and 101, or the refusal status, or 'error'. */
function openSocket(origin, cookie, route = '/') {
  return new Promise(resolve => {
    const ws = new WebSocket(`${origin.replace('http:', 'ws:')}${route}`, {
      origin,
      headers: { Cookie: cookie },
    });
    ws.on('error', () => resolve({ ws, status: 'error' }));
    ws.once('open', () => resolve({ ws, status: 101 }));
    ws.once('unexpected-response', (_req, response) => {
      response.resume();
      ws.terminate();
      resolve({ ws, status: response.statusCode });
    });
  });
}

/**
 * A gateway on loopback with a fake profile runtime that records what reaches it.
 *
 * options.managed serves organizations from the Management fixture; options.workerHeaders and
 * options.upgradeHeaders add worker response headers; options.workerSocket adds WebSocketServer
 * options to the fake worker, whose 101 header lines are kept in seen.handshakes;
 * options.lease(worker) replaces the leased worker; options.workersClose runs inside workers.close;
 * options.organizationsClose(real) replaces organizations.close (the service is frozen, so the
 * gateway is a private copy whose organization service is wrapped); options.beforeUserInfo(init)
 * runs before each Auth0 userinfo response; options.managementGate(url) may return a promise that
 * holds a Management call; options.now and options.sessionTtlMs are passed to createWebApp as the
 * session clock and lifetime; options.membershipCap makes the gateway a private copy whose live
 * sessions hold at most that many membership checks, and the options createWebApp itself gives
 * createLiveSessions are kept in seen.liveSessions.
 */
async function startGateway(t, options = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-gateway-boundary-'));
  const provider = createAuth0Fixture(),
    management = createManagementFixture();
  const seen = {
    http: [],
    upgrades: [],
    handshakes: [],
    acquired: [],
    released: [],
    stopped: [],
    events: [],
    liveSessions: [],
  };
  const upstream = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      seen.http.push({ method: req.method, url: req.url, headers: req.headers });
      res.writeHead(200, { 'Content-Type': 'application/json', ...(options.workerHeaders || {}) });
      res.end('{"ok":true}');
    });
  });
  const wss = new WebSocketServer({ server: upstream, ...(options.workerSocket || {}) });
  wss.on('headers', headers => {
    headers.push(...(options.upgradeHeaders || []));
    seen.handshakes.push([...headers]);
  });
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
    async stopProfile(id) {
      seen.stopped.push(id);
      return true;
    },
    async close() {
      seen.events.push('workers.close');
      if (options.workersClose) await options.workersClose();
    },
  };
  const bound = await boundPort();
  const { port } = bound;
  // options.https gives the gateway an https origin (HSTS on); requests still go to plain loopback.
  const base = `http://127.0.0.1:${port}`;
  const origin = options.https ? `https://127.0.0.1:${port}` : base;
  const managed = !!options.managed;
  let web;
  // Registered before the gateway is built, so a failed build still closes the fake worker.
  t.after(async () => {
    await web?.close().catch(() => {});
    await bound.close();
    for (const client of wss.clients) client.terminate();
    await new Promise(resolve => wss.close(resolve));
    upstream.closeAllConnections();
    await new Promise(resolve => upstream.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  web = (
    options.organizationsClose || options.membershipCap
      ? patchedWebApp({ ...options, liveSessions: seen.liveSessions })
      : createWebApp
  )({
    directory,
    origin,
    mode: 'process',
    ...(options.now ? { now: options.now } : {}),
    ...(options.sessionTtlMs ? { sessionTtlMs: options.sessionTtlMs } : {}),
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
  await bound.serveOn(web.server);

  async function call(route, { cookie, method = 'GET', json, body, headers = {} } = {}) {
    const payload = json === undefined ? body : JSON.stringify(json);
    const response = await fetch(`${base}${route}`, {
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

/**
 * A private createWebApp whose organization service's close() is organizationsClose(real), when given, and
 * whose live sessions hold at most membershipCap membership checks, when given. Each set of options that
 * createWebApp itself passes to createLiveSessions is pushed to liveSessions first.
 */
function patchedWebApp({ organizationsClose, membershipCap, liveSessions }) {
  const requires = {};
  if (organizationsClose) {
    const service = path.join(__dirname, '..', 'lib', 'organization-service.cjs');
    const { createOrganizationService } = require(service);
    requires[service] = {
      createOrganizationService: (...args) => {
        const real = createOrganizationService(...args);
        return Object.freeze({ ...real, close: () => organizationsClose(real) });
      },
    };
  }
  if (membershipCap) {
    const sessions = path.join(__dirname, '..', 'lib', 'gateway', 'live-sessions.cjs');
    const { createLiveSessions } = require(sessions);
    requires[sessions] = {
      createLiveSessions: given => {
        liveSessions.push({ ...given });
        return createLiveSessions({ ...given, membershipCap });
      },
    };
  }
  return loadPatched(path.join(__dirname, '..', 'web-server.cjs'), [], { requires }).createWebApp;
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
      'POST /auth/invitations/accept [3,3,3,3]',
      'USE /auth [2]',
      'GET /vendor/auth0-spa-js.js [2]',
      'GET /login [2]',
      'GET /login.html [2]',
      'GET /invite [2]',
      'GET /login.js [2]',
      'GET /auth0-client.js [2]',
      'GET /login.css [2]',
      'GET /mark.svg [2]',
      'GET / [3]',
      'GET /c/:slug /c/:slug/ /c/:slug/login [3]',
      'USE * [3]',
      'GET /api/access [3]',
      'GET /api/access/invitations [3]',
      'POST /api/access/invitations [3,3]',
      'POST /api/access/invitations/:id/resend [3]',
      'DELETE /api/access/invitations/:id [3]',
      'POST /api/access/invitations/:id/approve [3,3]',
      'POST /api/access/invitations/:id/decline [3,3]',
      'POST /api/access/members [3,3]',
      'DELETE /api/access/members/:subject [3]',
      'management',
      'GET /api/library/reports [2]',
      'GET /api/library/findings [2]',
      'GET /api/library/facets [2]',
      'GET /api/library/reports/:id [2]',
      'GET /api/library/reports/:id/:format [2]',
      'DELETE /api/library/reports/:id [2]',
      'USE /api/library [2]',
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

describe('Feature: the worker proxy drops forwarding, Threatlint, proxy, client-address and URL-override request headers', () => {
  it("Scenario: Given a signed-in request with forwarding variants, look-alike Threatlint headers, proxy credentials, client-address and URL-override headers and hop-by-hop headers, when it is proxied, then forwarded*, x-threatlint-* (except the gateway's worker token), the proxy, client-address and URL-override headers are removed and the hop-by-hop headers reach the worker unchanged", async t => {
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
      ...WORKER_NEVER_RECEIVES,
      'Keep-Alive': 'timeout=5',
      TE: 'trailers',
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
      ...Object.keys(WORKER_NEVER_RECEIVES).map(header => header.toLowerCase()),
    ])
      assert.equal(received[name], undefined, `${name} reached the worker`);
    assert.equal(received['x-threatlint-worker'], WORKER_TOKEN);
    assert.equal(received.host, `127.0.0.1:${WORKER_PORT}`);
    assert.equal(received.origin, undefined, 'no Origin is added when the browser sent none');
    // Pinned as it is today: hop-by-hop and framing headers pass through; the handshake and the body
    // framing depend on them, so stripping them needs a real browser to prove.
    assert.equal(received['keep-alive'], 'timeout=5');
    assert.equal(received.te, 'trailers');
    assert.equal(received.connection, 'close');
  });

  it('Scenario: Given a signed-in WebSocket upgrade with proxy credentials, client-address and URL-override headers, when it is relayed, then the worker receives none of them and still gets the handshake headers', async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice');
    const response = await gateway.upgrade('/', {
      Cookie: alice.cookie,
      Origin: gateway.origin,
      ...WORKER_NEVER_RECEIVES,
    });
    assert.equal(response.status, 101);
    assert.equal(gateway.seen.upgrades.length, 1);
    const received = gateway.seen.upgrades[0];
    for (const name of Object.keys(WORKER_NEVER_RECEIVES).map(header => header.toLowerCase()))
      assert.equal(received[name], undefined, `${name} reached the worker`);
    assert.equal(received.upgrade, 'websocket');
    assert.match(received.connection, /upgrade/i);
    assert.equal(received['sec-websocket-version'], '13');
    assert.equal(received['sec-websocket-key'], Buffer.from('fixture-ws-key16').toString('base64'));
    assert.equal(received['x-threatlint-worker'], WORKER_TOKEN);
  });
});

describe("Feature: the worker proxy relays a worker's reply without its cookies or site-data headers, under the gateway's security headers, and only the handshake headers on an upgrade", () => {
  it("Scenario: Given a worker reply with several cookies, a report-only CSP, its own framing, sniffing and referrer headers, public caching and CORS, when it is relayed over HTTP, then Set-Cookie and the report-only CSP are dropped, every security header is the gateway's and the other worker headers are relayed", async t => {
    const gateway = await startGateway(t, {
      workerHeaders: {
        'Set-Cookie': ['worker_a=1; Path=/', 'worker_b=2; Path=/'],
        'Content-Security-Policy': 'default-src *',
        'Content-Security-Policy-Report-Only': 'default-src *',
        'Cache-Control': 'public, max-age=60',
        'X-Frame-Options': 'ALLOWALL',
        'X-Content-Type-Options': 'sniff',
        'Referrer-Policy': 'unsafe-url',
        'Access-Control-Allow-Origin': '*',
      },
    });
    const alice = await gateway.login('github|alice');
    const own = (await gateway.call('/healthz')).headers;
    const response = await gateway.raw('GET', '/api/agents', { Cookie: alice.cookie });
    assert.equal(response.status, 200);
    assert.equal(response.headers['set-cookie'], undefined);
    assert.equal(response.headers['content-security-policy-report-only'], undefined);
    for (const name of [
      'content-security-policy',
      'cache-control',
      'x-frame-options',
      'x-content-type-options',
      'referrer-policy',
    ])
      assert.equal(response.headers[name], own.get(name), name);
    assert.match(
      own.get('content-security-policy'),
      /connect-src 'self' ws: wss: https:\/\/tenant\.auth0\.test/,
    );
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.equal(response.headers['x-frame-options'], 'DENY');
    assert.equal(response.headers['access-control-allow-origin'], '*');
  });

  it('Scenario: Given a worker reply with a mixed-case Clear-Site-Data "cookies" and a Set-Cookie2, when it is relayed over HTTP, then the browser gets neither and the other worker headers are relayed', async t => {
    const gateway = await startGateway(t, {
      workerHeaders: {
        'cLeAr-SiTe-DaTa': '"cookies"',
        'SET-COOKIE2': 'worker_legacy=1',
        'Access-Control-Allow-Origin': '*',
      },
    });
    const alice = await gateway.login('github|alice');
    const response = await gateway.raw('GET', '/api/agents', { Cookie: alice.cookie });
    assert.equal(response.status, 200);
    assert.equal(gateway.seen.http.length, 1);
    assert.equal(response.headers['clear-site-data'], undefined);
    assert.equal(response.headers['set-cookie2'], undefined);
    assert.equal(response.headers['access-control-allow-origin'], '*');
  });

  it("Scenario: Given an https gateway and a worker reply with Strict-Transport-Security max-age=0, when it is relayed, then the browser gets the gateway's Strict-Transport-Security", async t => {
    const gateway = await startGateway(t, {
      https: true,
      workerHeaders: { 'Strict-Transport-Security': 'max-age=0' },
    });
    const alice = await gateway.login('github|alice');
    const own = (await gateway.call('/healthz')).headers.get('strict-transport-security');
    assert.equal(own, 'max-age=31536000');
    const response = await gateway.raw('GET', '/api/agents', { Cookie: alice.cookie });
    assert.equal(response.status, 200);
    assert.equal(gateway.seen.http.length, 1);
    assert.equal(response.headers['strict-transport-security'], own);
  });

  it('Scenario: Given a worker 101 reply that adds Set-Cookie (one and several), Set-Cookie2, Clear-Site-Data, Strict-Transport-Security, Content-Security-Policy, Location and an unknown header, in several spellings, when the WebSocket upgrade is relayed, then the browser gets only the handshake headers', async t => {
    const hostile = [
      ['Set-Cookie: worker_socket=leak; Path=/'],
      ['set-cookie: worker_a=1; Path=/', 'SET-COOKIE: worker_b=2; Path=/'],
      ['Set-Cookie2: worker_legacy=1'],
      ['sEt-CoOkIe2: worker_legacy=2'],
      ['Clear-Site-Data: "cookies"'],
      ['CLEAR-SITE-DATA: "*"'],
      ['Strict-Transport-Security: max-age=0'],
      ['strict-TRANSPORT-security: max-age=0'],
      ['Content-Security-Policy: default-src *'],
      ['content-security-POLICY: default-src *'],
      ['Location: https://evil.example/'],
      ['LOCATION: https://evil.example/'],
      ['X-Worker-Upgrade: kept'],
    ];
    for (const upgradeHeaders of hostile) {
      const gateway = await startGateway(t, { upgradeHeaders });
      const alice = await gateway.login('github|alice');
      const response = await gateway.upgrade('/', {
        Cookie: alice.cookie,
        Origin: gateway.origin,
      });
      assert.equal(response.status, 101, upgradeHeaders.join(' | '));
      assert.deepEqual(
        Object.keys(response.headers).sort(),
        ['connection', 'sec-websocket-accept', 'upgrade'],
        upgradeHeaders.join(' | '),
      );
    }
  });

  it("Scenario: Given a browser that offers a subprotocol and per-message deflate, and a worker that negotiates both, when the socket opens through the gateway, then it opens and the worker's Sec-WebSocket-Protocol and Sec-WebSocket-Extensions reach the browser unchanged", async t => {
    const gateway = await startGateway(t, {
      workerSocket: { perMessageDeflate: true, handleProtocols: () => 'threatlint.v1' },
    });
    const alice = await gateway.login('github|alice');
    const ws = new WebSocket(gateway.origin.replace('http:', 'ws:'), ['threatlint.v1', 'other'], {
      origin: gateway.origin,
      headers: { Cookie: alice.cookie },
      perMessageDeflate: true,
    });
    t.after(() => ws.terminate());
    const relayed = await new Promise((resolve, reject) => {
      ws.once('upgrade', response => resolve(response.headers));
      ws.once('error', reject);
    });
    await new Promise((resolve, reject) => {
      if (ws.readyState === WebSocket.OPEN) return resolve();
      ws.once('open', resolve);
      ws.once('error', reject);
    });
    assert.equal(ws.protocol, 'threatlint.v1');
    assert.match(ws.extensions, /^permessage-deflate/);
    const sent = Object.fromEntries(
      gateway.seen.handshakes[0].slice(1).map(line => {
        const at = line.indexOf(': ');
        return [line.slice(0, at).toLowerCase(), line.slice(at + 2)];
      }),
    );
    assert.equal(relayed['sec-websocket-protocol'], sent['sec-websocket-protocol']);
    assert.equal(relayed['sec-websocket-extensions'], sent['sec-websocket-extensions']);
    assert.match(sent['sec-websocket-extensions'], /^permessage-deflate/);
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
      ['/x/..', 400],
      ['/%2e', 400],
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
    // The upgrade's own lease, then the source-control hand-off (management.handScm) before it is proxied.
    assert.deepEqual(gateway.seen.acquired, [own, own]);
  });
});

describe('Feature: the sign-in claim checks refuse tokens the SDK accepts', () => {
  const SSO = {
    error: 'Use GitHub, Apple, or an approved enterprise SSO connection for Threatlint.',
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

/** Removes an identity in the access store only: the cookie stays valid, as it would if revocation lagged. */
function removeInStore(gateway, admin, subject) {
  gateway.web.access.removeIdentity(admin.user, { issuer: gateway.provider.issuer, subject });
}

/** A loopback server that answers every upgrade with 426, so the gateway sees a non-101 reply. */
async function refusingWorker(t) {
  const server = http.createServer((_req, res) => res.end());
  server.on('upgrade', (_req, socket) =>
    socket.end('HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'),
  );
  await listen(server);
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  return server.address().port;
}

describe('Feature: the second check after the lease and the proxy failure paths', () => {
  it('Scenario: Given a signed-in request whose session is logged out while workers.acquire is pending, when the second check runs, then it gets 401 "Sign in to continue", the lease is released and nothing reaches the worker', async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice');
    const held = gateway.hold(alice.user.id);
    const pending = gateway.call('/api/agents', { cookie: alice.cookie });
    await within(held.entered, 'workers.acquire to start for the request');
    const logout = await gateway.call('/auth/logout', { method: 'POST', cookie: alice.cookie });
    assert.equal(logout.status, 200);
    held.release();
    const response = await pending;
    assert.equal(response.status, 401);
    assert.deepEqual(response.body, { error: 'Sign in to continue' });
    assert.equal(response.headers.get('x-threatlint-auth'), 'required');
    assert.deepEqual(gateway.seen.released, [alice.user.id]);
    assert.deepEqual(gateway.seen.http, []);
  });

  it('Scenario: Given a signed-in WebSocket upgrade whose session expires while workers.acquire is pending, when the second check runs, then the socket gets 401, the lease is released and the worker sees no upgrade', async t => {
    const clock = { offset: 0 };
    const gateway = await startGateway(t, {
      sessionTtlMs: 60_000,
      now: () => Date.now() + clock.offset,
    });
    const alice = await gateway.login('github|alice');
    const held = gateway.hold(alice.user.id);
    const pending = gateway.upgrade('/', { Cookie: alice.cookie, Origin: gateway.origin });
    await within(held.entered, 'workers.acquire to start for the upgrade');
    clock.offset = 120_000;
    held.release();
    const response = await pending;
    assert.equal(response.status, 401);
    await eventually(() => gateway.seen.released.length > 0, 'the lease was never released');
    // The real lease is idempotent; the second-check path and the socket close path may both call it.
    assert.deepEqual([...new Set(gateway.seen.released)], [alice.user.id]);
    assert.deepEqual(gateway.seen.upgrades, []);
  });

  it('Scenario: Given a WebSocket upgrade waiting in a slow workers.acquire, when its member is removed from the access store, then the 1 s sweep closes the socket before the lease resolves, and the lease is released once acquire returns', async t => {
    const gateway = await startGateway(t);
    const admin = await gateway.login('github|boss', { organizationId: 'org_Acme123' }),
      member = await gateway.login('github|member', { organizationId: 'org_Acme123' });
    const held = gateway.hold(member.user.id);
    const pending = openSocket(gateway.origin, member.cookie);
    await within(held.entered, 'workers.acquire to start for the upgrade');
    removeInStore(gateway, admin, 'github|member');
    let timer;
    const outcome = await Promise.race([
      pending,
      new Promise(resolve => {
        timer = setTimeout(() => resolve({ status: 'still open' }), 3000);
      }),
    ]);
    clearTimeout(timer);
    assert.equal(outcome.status, 'error', 'the sweep closed the pending socket');
    assert.deepEqual(gateway.seen.released, [], 'acquire has not returned yet');
    held.release();
    await eventually(() => gateway.seen.released.length > 0, 'the lease was never released');
    await new Promise(resolve => setTimeout(resolve, 50));
    // The real lease is idempotent; the second-check path and the socket close path may both call it.
    assert.deepEqual([...new Set(gateway.seen.released)], [member.user.id]);
    assert.deepEqual(gateway.seen.upgrades, []);
  });

  it('Scenario: Given a worker that answers an upgrade with 426, when a signed-in socket is opened, then the browser gets 502 and the lease is released', async t => {
    const refusing = await refusingWorker(t);
    const gateway = await startGateway(t, { lease: worker => ({ ...worker, port: refusing }) });
    const alice = await gateway.login('github|alice');
    const response = await gateway.upgrade('/', { Cookie: alice.cookie, Origin: gateway.origin });
    assert.equal(response.status, 502);
    await eventually(() => gateway.seen.released.length >= 2, 'the lease was not released');
    assert.deepEqual(gateway.seen.released, [alice.user.id, alice.user.id]);
  });

  it('Scenario: Given a worker port that refuses connections, when a signed-in socket is opened, then the browser gets 502 and the lease is released', async t => {
    const closed = await closedPort();
    const gateway = await startGateway(t, { lease: worker => ({ ...worker, port: closed }) });
    const alice = await gateway.login('github|alice');
    const response = await gateway.upgrade('/', { Cookie: alice.cookie, Origin: gateway.origin });
    assert.equal(response.status, 502);
    await eventually(() => gateway.seen.released.length >= 2, 'the lease was not released');
    assert.deepEqual(gateway.seen.released, [alice.user.id, alice.user.id]);
  });

  it('Scenario: Given a worker port that refuses connections, when a signed-in HTTP request is proxied, then it gets 502 "Your Workbench is unavailable. Try again." and the lease is released', async t => {
    const closed = await closedPort();
    const gateway = await startGateway(t, { lease: worker => ({ ...worker, port: closed }) });
    const alice = await gateway.login('github|alice');
    const response = await gateway.call('/api/agents', { cookie: alice.cookie });
    assert.equal(response.status, 502);
    assert.deepEqual(response.body, { error: 'Your Workbench is unavailable. Try again.' });
    await eventually(() => gateway.seen.released.length >= 3, 'the lease was not released');
    // The real lease is idempotent; today the error, finish and close paths each call release.
    assert.deepEqual(gateway.seen.released, [alice.user.id, alice.user.id, alice.user.id]);
  });

  it('Scenario: Given a client that disconnects while workers.acquire is pending, when acquire returns, then the lease is released and no request reaches the worker', async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice');
    const held = gateway.hold(alice.user.id);
    const request = http.request({
      hostname: '127.0.0.1',
      port: gateway.port,
      path: '/api/agents',
      headers: { Cookie: alice.cookie, Connection: 'close' },
    });
    request.on('error', () => {});
    request.end();
    await within(held.entered, 'workers.acquire to start for the request');
    request.destroy();
    await new Promise(resolve => setTimeout(resolve, 50));
    held.release();
    await eventually(() => gateway.seen.released.length > 0, 'the lease was never released');
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.deepEqual(gateway.seen.released, [alice.user.id]);
    assert.deepEqual(gateway.seen.http, []);
  });
});

describe('Feature: the gateway shuts down in a fixed order', () => {
  it('Scenario: Given a gateway whose workers.close is still running, when a request arrives, then it gets 503 "The Workbench is restarting. Try again shortly."', async t => {
    const gate = deferred();
    const gateway = await startGateway(t, { workersClose: () => gate.promise });
    const closing = gateway.web.close();
    const response = await gateway.call('/healthz');
    assert.equal(response.status, 503);
    assert.deepEqual(response.body, { error: 'The Workbench is restarting. Try again shortly.' });
    gate.resolve();
    await closing;
  });

  it('Scenario: Given a sign-in waiting on Auth0 userinfo, when the gateway closes, then the SDK fetch signal is aborted at once and the sign-in fails as unavailable without a cookie', async t => {
    const entered = deferred(),
      userInfo = deferred(),
      workersGate = deferred();
    let signal;
    const gateway = await startGateway(t, {
      beforeUserInfo: async init => {
        signal = init.signal;
        entered.resolve();
        await userInfo.promise;
      },
      workersClose: () => workersGate.promise,
    });
    const pending = gateway.signIn(gateway.provider.issue({ subject: 'github|alice' }));
    await within(entered.promise, 'the sign-in to reach Auth0 userinfo');
    assert.equal(signal.aborted, false);
    const closing = gateway.web.close();
    assert.equal(signal.aborted, true, 'authShutdown aborted the SDK fetch synchronously');
    userInfo.resolve();
    const result = await pending;
    assert.equal(result.status, 503);
    assert.deepEqual(result.body, {
      error:
        'Organization management is unavailable. Ask the administrator to check Auth0 configuration.',
      code: 'organization_management_unavailable',
    });
    assert.equal(result.cookie, undefined);
    workersGate.resolve();
    await closing;
  });

  it('Scenario: Given an open WebSocket tunnel, when close() is called, then the tunnel socket is destroyed synchronously and workers.close runs only later', async t => {
    const gateway = await startGateway(t);
    const sockets = [];
    gateway.web.server.on('upgrade', (_req, socket) => sockets.push(socket));
    const alice = await gateway.login('github|alice');
    const { ws, status } = await openSocket(gateway.origin, alice.cookie);
    t.after(() => ws.terminate());
    assert.equal(status, 101);
    assert.equal(sockets.length, 1);
    const closing = gateway.web.close();
    assert.equal(sockets[0].destroyed, true);
    assert.deepEqual(gateway.seen.events, []);
    await closing;
    assert.deepEqual(gateway.seen.events, ['workers.close']);
  });

  it('Scenario: Given an organization operation in flight, when close() is called, then workers.close waits for organizations.close', async t => {
    const stalled = deferred(),
      gate = deferred();
    let stalling = false;
    // The member list the role change reads from Auth0 inside organizations.serialize.
    const target = '/api/v2/organizations/org_Acme/members';
    const gateway = await startGateway(t, {
      managed: true,
      managementGate: url => {
        if (!stalling || url.pathname !== target) return undefined;
        stalled.resolve();
        return gate.promise;
      },
    });
    gateway.management.user('github|boss');
    gateway.management.user('github|member');
    gateway.management.organization('org_Acme', 'acme', ['github|boss', 'github|member']);
    const admin = await gateway.login('github|boss', { organizationId: 'org_Acme' });
    stalling = true;
    const change = gateway
      .call('/api/access/members', {
        cookie: admin.cookie,
        method: 'POST',
        json: { subject: 'github|member', role: 'viewer' },
      })
      .catch(() => null);
    await within(stalled.promise, 'the member change to reach Management');
    const closing = gateway.web.close();
    await new Promise(resolve => setTimeout(resolve, 100));
    assert.deepEqual(gateway.seen.events, [], 'workers.close waited for the operation');
    gate.resolve();
    await closing;
    assert.deepEqual(gateway.seen.events, ['workers.close']);
    await change;
  });

  it('Scenario: Given workers.close that rejects, when close() is called, then the HTTP server is still closed, gateway.lock is released and close() rejects with that error', async t => {
    const gateway = await startGateway(t, {
      workersClose: async () => {
        throw new Error('synthetic workers.close failure');
      },
    });
    await assert.rejects(gateway.web.close(), /synthetic workers.close failure/);
    assert.equal(fs.existsSync(path.join(gateway.directory, 'gateway.lock')), false);
    assert.equal(gateway.web.server.listening, false);
  });

  it('Scenario: Given organizations.close that rejects, when close() is called, then workers.close still runs while the server listens and the lock is held, the HTTP server is closed, gateway.lock is released and close() rejects with that error', async t => {
    let during;
    const gateway = await startGateway(t, {
      organizationsClose: async real => {
        await real.close();
        throw new Error('synthetic organizations.close failure');
      },
      workersClose: async () => {
        during = {
          listening: gateway.web.server.listening,
          locked: fs.existsSync(path.join(gateway.directory, 'gateway.lock')),
        };
      },
    });
    await assert.rejects(gateway.web.close(), /synthetic organizations.close failure/);
    assert.deepEqual(gateway.seen.events, ['workers.close']);
    assert.deepEqual(during, { listening: true, locked: true });
    assert.equal(gateway.web.server.listening, false);
    assert.equal(fs.existsSync(path.join(gateway.directory, 'gateway.lock')), false);
  });

  it('Scenario: Given organizations.close and workers.close that both reject, when close() is called, then every step runs and close() rejects with the first error', async t => {
    const gateway = await startGateway(t, {
      organizationsClose: async real => {
        await real.close();
        throw new Error('synthetic organizations.close failure');
      },
      workersClose: async () => {
        throw new Error('synthetic workers.close failure');
      },
    });
    await assert.rejects(gateway.web.close(), /^Error: synthetic organizations.close failure$/);
    assert.deepEqual(gateway.seen.events, ['workers.close']);
    assert.equal(gateway.web.server.listening, false);
    assert.equal(fs.existsSync(path.join(gateway.directory, 'gateway.lock')), false);
  });
});

describe('Feature: account routes and the session gate keep their edge replies', () => {
  it('Scenario: Given an unknown company, when /auth/config?company= and /c/:slug are requested, then both answer 404 "Company workspace not found", and a known company is returned with the configuration', async t => {
    const gateway = await startGateway(t);
    const unknown = await gateway.call('/auth/config?company=unknown');
    assert.equal(unknown.status, 404);
    assert.deepEqual(unknown.body, { error: 'Company workspace not found' });
    const known = await gateway.call('/auth/config?company=acme');
    assert.equal(known.status, 200);
    assert.equal(known.body.company.slug, 'acme');
    assert.equal(known.body.domain, 'tenant.auth0.test');
    for (const route of ['/c/unknown', '/c/unknown/', '/c/unknown/login']) {
      const page = await gateway.call(route);
      assert.equal(page.status, 404, route);
      assert.equal(page.body, 'Company workspace not found', route);
    }
  });

  it('Scenario: Given a signed-in company member, when /c/<own slug>/login is opened, then it redirects to /c/<slug>/, and a signed-out visitor gets the sign-in page', async t => {
    const gateway = await startGateway(t);
    const member = await gateway.login('github|member', { organizationId: 'org_Acme123' });
    const signedIn = await gateway.call('/c/acme/login', { cookie: member.cookie });
    assert.equal(signedIn.status, 302);
    assert.equal(signedIn.headers.get('location'), '/c/acme/');
    const signedOut = await gateway.call('/c/acme/login');
    assert.equal(signedOut.status, 200);
    assert.match(signedOut.headers.get('content-type'), /text\/html/);
  });

  it('Scenario: Given an /api link whose _profile names another profile, when it is followed, then it gets 409 with exactly the reload message and no code; with its own profile the worker sees the URL without _profile', async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice'),
      bob = await gateway.login('github|bob');
    const stale = await gateway.call(`/api/agents?_profile=${bob.user.id}`, {
      cookie: alice.cookie,
    });
    assert.equal(stale.status, 409);
    assert.deepEqual(stale.body, { error: 'Your active profile changed. Reload this page.' });
    assert.deepEqual(gateway.seen.acquired, []);
    const own = await gateway.call(`/api/agents?view=full&_profile=${alice.user.id}`, {
      cookie: alice.cookie,
    });
    assert.equal(own.status, 200);
    assert.deepEqual(
      gateway.seen.http.map(request => request.url),
      ['/api/agents?view=full'],
    );
  });

  it('Scenario: Given a signed-in viewer, when a path that the gateway and the worker could read differently is sent, with or without _profile, then it gets 400 and no worker is leased', async t => {
    const gateway = await startGateway(t);
    const viewer = await gateway.login('github|member', { organizationId: 'org_Acme123' });
    const boss = await gateway.login('github|boss', { organizationId: 'org_Acme123' });
    const change = await gateway.call('/api/access/members', {
      cookie: boss.cookie,
      method: 'POST',
      json: { userId: viewer.user.id, role: 'viewer' },
    });
    assert.equal(change.status, 200);
    const send = (method, route) =>
      gateway.raw(method, route, { Cookie: viewer.cookie, Origin: gateway.origin });
    const plain = await send('POST', '/api/runtime/scans');
    assert.equal(plain.status, 403, 'a viewer may not start a scan');
    assert.equal(JSON.parse(plain.body).code, 'role_forbidden');
    for (const [method, route] of [
      ['POST', '/api/shared-library/../runtime/scans'],
      ['POST', '/api/shared-library/%2e%2e/runtime/scans'],
      ['POST', '/api/shared-library\\..\\runtime\\scans'],
      ['POST', '/api/shared-library%2f..%2fruntime/scans'],
      ['POST', '//api/runtime/scans'],
      ['GET', '/api/x/../../internal/activity'],
      ['GET', '/x/../internal/activity'],
      ['GET', '//internal/activity'],
    ])
      for (const query of ['', `?_profile=${viewer.user.id}`]) {
        const response = await send(method, route + query);
        assert.equal(response.status, 400, route + query);
        assert.deepEqual(JSON.parse(response.body), { error: 'This address is not valid' });
      }
    assert.equal((await send('GET', '/INTERNAL/activity')).status, 404);
    assert.deepEqual(gateway.seen.acquired, []);
    assert.deepEqual(gateway.seen.http, []);
  });

  it('Scenario: Given a member change body over 8 KB, when it is posted to /api/access/members, then the route refuses it with 413 "Account request is too large"', async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice');
    const response = await gateway.call('/api/access/members', {
      cookie: alice.cookie,
      method: 'POST',
      body: JSON.stringify({ pad: 'x'.repeat(8300) }),
    });
    assert.equal(response.status, 413);
    assert.deepEqual(response.body, { error: 'Account request is too large' });
    assert.deepEqual(gateway.seen.acquired, []);
  });

  it('Scenario: Given the packaged Auth0 SPA SDK, when /vendor/auth0-spa-js.js is requested, then it answers 200 with JavaScript', async t => {
    const gateway = await startGateway(t);
    const response = await gateway.call('/vendor/auth0-spa-js.js');
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /javascript/);
    assert.ok(response.body.length > 1000);
  });
});

describe('Feature: each gateway has its own sign-in rate limiter', () => {
  it('Scenario: Given two gateways in one process, when one exhausts the 100-attempt sign-in budget, then it refuses the 101st with 429 and the other still answers', async t => {
    const first = await startGateway(t),
      second = await startGateway(t);
    for (let index = 0; index < 100; index++)
      assert.equal((await first.call('/auth/session', { method: 'POST' })).status, 401);
    const refused = await first.call('/auth/session', { method: 'POST' });
    assert.equal(refused.status, 429);
    assert.equal(refused.headers.get('retry-after'), '900');
    assert.deepEqual(refused.body, { error: 'Too many sign-in attempts. Try again later.' });
    assert.equal((await second.call('/auth/session', { method: 'POST' })).status, 401);
  });

  it('Scenario: Given two gateways in one process, when one has four sign-ins pending, then its fifth is refused and the other gateway still signs in', async t => {
    let entered = 0;
    const four = deferred(),
      gate = deferred();
    const first = await startGateway(t, {
        beforeUserInfo: async () => {
          entered++;
          if (entered === 4) four.resolve();
          await gate.promise;
        },
      }),
      second = await startGateway(t);
    const token = subject => first.provider.issue({ subject });
    const pending = Promise.allSettled(
      [0, 1, 2, 3].map(index => first.signIn(token(`github|pending${index}`))),
    );
    try {
      await within(four.promise, 'four sign-ins to reach Auth0 userinfo');
      assert.equal((await first.signIn(token('github|fifth'))).status, 429);
      assert.equal((await second.login('github|elsewhere')).status, 200);
    } finally {
      gate.resolve();
    }
    for (const result of await pending) assert.equal(result.value.status, 200);
  });
});

describe('Feature: verified sessions reuse a 5 s membership check', () => {
  /** A managed gateway with boss and member in org_Acme, both signed in, and Date mocked from now. */
  async function managedMembers(t, options = {}) {
    const gateway = await startGateway(t, { managed: true, ...options });
    for (const subject of ['github|boss', 'github|member', 'github|other'])
      gateway.management.user(subject);
    gateway.management.organization('org_Acme', 'acme', [
      'github|boss',
      'github|member',
      'github|other',
    ]);
    const admin = await gateway.login('github|boss', { organizationId: 'org_Acme' }),
      member = await gateway.login('github|member', { organizationId: 'org_Acme' });
    // Date only, after sign-in, so token iat/exp stay valid; setInterval and setTimeout stay real.
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    t.after(() => mock.timers.reset());
    const lookups = () =>
      gateway.management.calls.filter(
        call => call.path === `/api/v2/users/${encodeURIComponent('github|member')}/organizations`,
      ).length;
    const session = () => gateway.call('/auth/session', { cookie: member.cookie });
    return { gateway, admin, member, lookups, session };
  }

  it('Scenario: Given a verified company member, when the session is checked twice within 5 s and again at 5 s, then Management is asked once and then once more', async t => {
    const { lookups, session } = await managedMembers(t);
    const before = lookups();
    assert.equal((await session()).status, 200);
    assert.equal(lookups(), before + 1);
    assert.equal((await session()).status, 200);
    mock.timers.tick(4999);
    assert.equal((await session()).status, 200);
    assert.equal(lookups(), before + 1, 'checks within 5 s reuse the cached membership');
    mock.timers.tick(1);
    assert.equal((await session()).status, 200);
    assert.equal(lookups(), before + 2, 'the check expires at 5 s');
  });

  it('Scenario: Given a cached membership, when an administrator changes or removes a member, then the next check asks Management again', async t => {
    const { gateway, admin, member, lookups, session } = await managedMembers(t);
    assert.equal((await session()).status, 200);
    const cached = lookups();
    const changed = await gateway.call('/api/access/members', {
      cookie: admin.cookie,
      method: 'POST',
      json: { subject: 'github|member', role: 'viewer' },
    });
    assert.equal(changed.status, 200);
    assert.deepEqual(
      gateway.seen.stopped,
      [member.user.id],
      'a member made a viewer keeps no review work running',
    );
    assert.equal((await session()).status, 200);
    assert.equal(lookups(), cached + 1, 'a member change clears the cache');
    const removed = await gateway.call(
      `/api/access/members/${encodeURIComponent('github|other')}`,
      {
        cookie: admin.cookie,
        method: 'DELETE',
      },
    );
    assert.equal(removed.status, 200);
    assert.deepEqual(
      gateway.seen.stopped,
      [member.user.id],
      'a member who never signed in to the company has no Workbench to stop',
    );
    assert.equal((await session()).status, 200);
    assert.equal(lookups(), cached + 2, 'a member removal clears the cache');
  });

  it('Scenario: Given a cached membership, when a new organization is created, then the next check asks Management again', async t => {
    const { gateway, lookups, session } = await managedMembers(t);
    assert.equal((await session()).status, 200);
    const cached = lookups();
    const founder = await gateway.login('github|founder');
    gateway.management.user('github|founder');
    const created = await gateway.call('/auth/organizations', {
      cookie: founder.cookie,
      method: 'POST',
      json: { name: 'Founder Team', idempotencyKey: '7f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b' },
    });
    assert.equal(created.status, 201);
    assert.equal((await session()).status, 200);
    assert.equal(lookups(), cached + 1, 'creating an organization clears the cache');
  });

  it('Scenario: Given a member removed from the organization in Auth0, when the cached check expires, then the session is revoked with 401 and stays revoked after the membership returns', async t => {
    const { gateway, session } = await managedMembers(t);
    assert.equal((await session()).status, 200);
    gateway.management.memberships.get('org_Acme').delete('github|member');
    assert.equal((await session()).status, 200, 'the cached membership is still used');
    mock.timers.tick(5000);
    const revoked = await session();
    assert.equal(revoked.status, 401);
    assert.deepEqual(revoked.body, { error: 'Sign in to continue' });
    gateway.management.memberships.get('org_Acme').add('github|member');
    mock.timers.tick(5000);
    assert.equal((await session()).status, 401);
  });

  it('Scenario: Given membership checks held up to the cap, when another identity is verified over HTTP, then /auth/session and an /api route answer 503 with code organization_management_unavailable, and a cached identity is still answered', async t => {
    // The production cap is 10000 (pinned in gateway-live-sessions.test.cjs); a private copy holds 20 so that
    // this pin needs only a few dozen requests. createWebApp itself passes no cap of its own.
    const CAP = 20;
    const { gateway, member } = await managedMembers(t, { membershipCap: CAP });
    assert.equal(gateway.seen.liveSessions.length, 1);
    assert.equal(Object.hasOwn(gateway.seen.liveSessions[0], 'membershipCap'), false);
    // One signed-in member stands in for many identities: while `next` is a number, auth.identity names a
    // new subject on each check; while it is a string, that subject. Management lists none of them, so each
    // check is cached as "not a member" (401) and, with Date mocked, never expires.
    const identity = gateway.web.auth.identity;
    let next = null;
    gateway.web.auth.identity = id => {
      if (next === null) return identity(id);
      const subject = typeof next === 'number' ? `github|cap${next++}` : next;
      return { ...identity(id), subject };
    };
    t.after(() => {
      gateway.web.auth.identity = identity;
    });
    const get = route =>
      gateway.call(route, { cookie: member.cookie, headers: { Accept: 'application/json' } });
    // Signing in does not run the membership check, so the signed-in members hold no entry: exactly CAP new
    // identities are cached, one request at a time, before the cap refuses the next.
    next = 0;
    for (let index = 0; index < CAP; index++)
      assert.equal((await get('/auth/session')).status, 401, `new identity ${index}`);
    const unavailable = {
      error:
        'Organization management is unavailable. Ask the administrator to check Auth0 configuration.',
      code: 'organization_management_unavailable',
    };
    next = 'github|capnew';
    for (const route of ['/auth/session', '/api/agents']) {
      const reply = await get(route);
      assert.equal(reply.status, 503, route);
      assert.deepEqual(reply.body, unavailable, route);
    }
    next = 'github|cap0';
    assert.equal((await get('/auth/session')).status, 401, 'a cached identity is still answered');
    assert.deepEqual(gateway.seen.acquired, []);
  });
});
