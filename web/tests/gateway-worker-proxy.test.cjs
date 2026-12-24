'use strict';

/**
 * Specification of the gateway's worker proxy (web/lib/gateway/worker-proxy.cjs) over fakes: the refusals
 * that happen before a worker is leased, and the second session check after the lease. The full proxy paths
 * over real loopback sockets are pinned by gateway-boundary-pins and server-core-gateway-invariants.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createWorkerProxy, relayedHeaders } = require('../lib/gateway/worker-proxy.cjs');

const ORIGIN = new URL('http://127.0.0.1:4100');

function deps(overrides = {}) {
  const calls = { acquired: 0, released: 0, tracked: 0 };
  const base = {
    workers: {
      acquire: async () => {
        calls.acquired++;
        return {
          worker: { port: 1, workerPort: 3000, token: 't' },
          release: () => calls.released++,
        };
      },
    },
    access: { permissionsFor: () => ({ role: 'analyst', permissions: { review: true } }) },
    verifiedSession: async () => ({ user: { id: 'u1' } }),
    trackTunnel: () => {
      calls.tracked++;
      return () => {};
    },
    allowed: () => true,
    origin: ORIGIN,
    securityHeaders: { 'Content-Security-Policy': "default-src 'self'" },
  };
  return { calls, deps: { ...base, ...overrides } };
}

function socket() {
  return {
    destroyed: false,
    written: '',
    end(text) {
      this.written += text;
      this.destroyed = true;
    },
    once() {},
  };
}

function response() {
  const res = { destroyed: false, headers: {} };
  res.set = (name, value) => {
    res.headers[name] = value;
    return res;
  };
  res.status = code => {
    res.statusCode = code;
    return res;
  };
  res.json = body => {
    res.body = body;
    return res;
  };
  return res;
}

const refusal = status => `HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`;

describe('Feature: the worker proxy refuses upgrades before any lease', () => {
  it('Scenario: Given an upgrade the origin guard refuses when it arrives then the socket gets 403 and nothing is verified or leased', async () => {
    let verified = 0;
    const { calls, deps: options } = deps({
      allowed: () => false,
      verifiedSession: async () => {
        verified++;
        return null;
      },
    });
    const target = socket();
    const req = { url: '/', headers: { origin: ORIGIN.origin } };
    await createWorkerProxy(options).upgrade(req, target, Buffer.alloc(0));
    assert.equal(target.written, refusal('403 Forbidden'));
    assert.equal(verified, 0);
    assert.equal(calls.acquired, 0);
    assert.equal(calls.tracked, 0);
  });

  it('Scenario: Given an allowed upgrade without a session, or whose session lookup throws, when it arrives then it gets 401 or 503 and nothing is leased', async () => {
    for (const [verifiedSession, status] of [
      [async () => null, '401 Unauthorized'],
      [
        async () => {
          throw new Error('organization lookup failed');
        },
        '503 Service Unavailable',
      ],
    ]) {
      const { calls, deps: options } = deps({ verifiedSession });
      const target = socket();
      const req = { url: '/', headers: { origin: ORIGIN.origin } };
      await createWorkerProxy(options).upgrade(req, target, Buffer.alloc(0));
      assert.equal(target.written, refusal(status));
      assert.equal(calls.acquired, 0);
    }
  });
});

describe('Feature: the worker proxy checks the session again after the lease', () => {
  it('Scenario: Given a request whose session is gone once the worker is leased when it is forwarded then it gets 401 "Sign in to continue" and the lease is released', async () => {
    // The gate's session is on req.threatlintSession; the only verification here is the one after the lease.
    const { calls, deps: options } = deps({ verifiedSession: async () => null });
    const res = response();
    const req = { threatlintSession: { user: { id: 'u1' } }, aborted: false, path: '/api/x' };
    await createWorkerProxy(options).forward(req, res, error => assert.fail(error));
    assert.equal(res.statusCode, 401);
    assert.deepEqual(res.body, { error: 'Sign in to continue' });
    assert.equal(res.headers['X-Threatlint-Auth'], 'required');
    assert.equal(calls.acquired, 1);
    assert.equal(calls.released, 1);
  });

  it('Scenario: Given an upgrade whose session is gone once the worker is leased when acquire returns then the socket gets 401, the lease is released once and no request reaches the worker', async t => {
    // The first verification admits the upgrade; the second, after workers.acquire, finds no session.
    let verified = 0;
    const { calls, deps: options } = deps({
      verifiedSession: async () => (++verified === 1 ? { user: { id: 'u1' } } : null),
    });
    const requests = [];
    const request = http.request;
    http.request = (...args) => {
      requests.push(args);
      return { on() {}, end() {} };
    };
    t.after(() => {
      http.request = request;
    });
    const target = socket();
    const req = { url: '/', headers: { origin: ORIGIN.origin } };
    await createWorkerProxy(options).upgrade(req, target, Buffer.alloc(0));
    assert.equal(target.written, refusal('401 Unauthorized'));
    assert.equal(verified, 2);
    assert.equal(calls.acquired, 1);
    assert.equal(calls.released, 1);
    assert.deepEqual(requests, []);
  });

  it('Scenario: Given beforeUpgrade when an upgrade is admitted after the lease, or its session is gone, then it runs once with the second session before the worker is reached, or never', async t => {
    const order = [];
    const request = http.request;
    http.request = () => {
      order.push('worker');
      return { on() {}, end() {} };
    };
    t.after(() => {
      http.request = request;
    });
    for (const [second, expected] of [
      [{ user: { id: 'u1', fresh: true } }, ['handed u1 true', 'worker']],
      [null, []],
    ]) {
      order.length = 0;
      let verified = 0;
      const { deps: options } = deps({
        verifiedSession: async () => (++verified === 1 ? { user: { id: 'u1' } } : second),
        beforeUpgrade: async req => {
          order.push(`handed ${req.threatlintSession.user.id} ${req.threatlintSession.user.fresh}`);
        },
      });
      const req = { url: '/', headers: { origin: ORIGIN.origin } };
      await createWorkerProxy(options).upgrade(req, socket(), Buffer.alloc(0));
      assert.deepEqual(order, expected);
    }
  });

  it('Scenario: Given an admitted upgrade with beforeUpgrade when its socket stays open then the hand-off runs again every refresh period, and never once the socket closes', async t => {
    t.mock.timers.enable({ apis: ['setInterval'] });
    const request = http.request;
    http.request = () => ({ on() {}, end() {} });
    t.after(() => {
      http.request = request;
    });
    let handed = 0;
    const { deps: options } = deps({
      beforeUpgrade: async () => {
        handed++;
      },
      handoffRefreshMs: 1000,
    });
    const closers = [];
    const target = {
      ...socket(),
      once: (event, listener) => event === 'close' && closers.push(listener),
    };
    await createWorkerProxy(options).upgrade(
      { url: '/', headers: { origin: ORIGIN.origin } },
      target,
      Buffer.alloc(0),
    );
    assert.equal(handed, 1);
    t.mock.timers.tick(2000);
    assert.equal(handed, 3);
    for (const close of closers) close();
    t.mock.timers.tick(5000);
    assert.equal(handed, 3);
  });

  it('Scenario: Given a request whose forwarded address is not the one the routes read, when it is forwarded, then the role is asked about the forwarded one, and /internal or an unclear address is never sent', async t => {
    const sent = [];
    const request = http.request;
    http.request = options => {
      sent.push(options.path);
      return { on() {} };
    };
    t.after(() => {
      http.request = request;
    });
    const { calls, deps: options } = deps({
      access: { permissionsFor: () => ({ role: 'viewer', permissions: { read: true } }) },
    });
    const { forward } = createWorkerProxy(options);
    for (const [workbenchPath, status] of [
      ['/api/runtime/scans', 403],
      ['/internal/activity', 404],
      ['/Internal', 404],
      ['/api/shared-library/../runtime/scans', 404],
    ]) {
      const res = response();
      const req = {
        method: 'POST',
        path: '/api/shared-library/x',
        originalUrl: '/api/shared-library/x',
        workbenchPath,
        headers: {},
        threatlintSession: { user: { id: 'u1' } },
      };
      await forward(req, res, error => assert.fail(error));
      assert.equal(res.statusCode, status, workbenchPath);
    }
    assert.equal(calls.released, calls.acquired);
    assert.deepEqual(sent, []);
  });

  it('Scenario: Given a request whose client left while the worker was leased when acquire returns then the lease is released and nothing is answered', async () => {
    const { calls, deps: options } = deps();
    const res = response();
    const req = { threatlintSession: { user: { id: 'u1' } }, aborted: true, path: '/api/x' };
    await createWorkerProxy(options).forward(req, res, error => assert.fail(error));
    assert.equal(res.statusCode, undefined);
    assert.equal(calls.released, 1);
  });

  it('Scenario: Given workers.acquire that fails when a request is forwarded then the error goes to next and no lease is released', async () => {
    const failure = new Error('no capacity');
    const { calls, deps: options } = deps({
      workers: {
        acquire: async () => {
          throw failure;
        },
      },
    });
    let passed;
    await createWorkerProxy(options).forward(
      { threatlintSession: { user: { id: 'u1' } }, path: '/api/x' },
      response(),
      error => {
        passed = error;
      },
    );
    assert.equal(passed, failure);
    assert.equal(calls.released, 0);
  });
});

describe('Feature: the headers the worker proxy relays from a worker reply', () => {
  const gateway = Object.freeze({
    'Cache-Control': 'no-store',
    'X-Frame-Options': 'DENY',
    'Strict-Transport-Security': 'max-age=31536000',
  });

  it("Scenario: Given a worker reply that sets the gateway's security headers, cookies and a report-only policy when it is relayed then the gateway's values win, the cookies and the report-only policy are dropped and the other headers are kept", () => {
    const relayed = relayedHeaders(
      {
        'cache-control': 'public, max-age=60',
        'x-frame-options': 'ALLOWALL',
        'strict-transport-security': 'max-age=0',
        'set-cookie': ['a=1', 'b=2'],
        'content-security-policy-report-only': 'default-src *',
        'content-type': 'application/json',
        'x-worker-marker': 'kept',
      },
      gateway,
    );
    assert.deepEqual(relayed, {
      'content-type': 'application/json',
      'x-worker-marker': 'kept',
      'cache-control': 'no-store',
      'x-frame-options': 'DENY',
      'strict-transport-security': 'max-age=31536000',
    });
  });

  it('Scenario: Given a reply whose names are mixed-case when it is relayed then the names are compared case-insensitively and no second spelling survives', () => {
    const relayed = relayedHeaders(
      {
        'X-Frame-Options': 'ALLOWALL',
        'Set-Cookie': 'a=1',
        'Content-Security-Policy-Report-Only': 'x',
      },
      gateway,
    );
    assert.deepEqual(Object.keys(relayed).sort(), [
      'cache-control',
      'strict-transport-security',
      'x-frame-options',
    ]);
    assert.equal(relayed['x-frame-options'], 'DENY');
  });

  it('Scenario: Given a worker reply with Clear-Site-Data and Set-Cookie2 in any spelling when it is relayed then neither reaches the browser', () => {
    for (const reply of [
      { 'clear-site-data': '"cookies"', 'set-cookie2': 'a=1' },
      { 'Clear-Site-Data': '"*"', 'Set-Cookie2': 'a=1' },
      { 'CLEAR-SITE-DATA': '"storage"', 'sEt-CoOkIe2': 'a=1' },
    ]) {
      const relayed = relayedHeaders({ ...reply, 'content-type': 'text/plain' }, gateway);
      assert.equal(relayed['clear-site-data'], undefined, JSON.stringify(reply));
      assert.equal(relayed['set-cookie2'], undefined, JSON.stringify(reply));
      assert.equal(relayed['content-type'], 'text/plain');
    }
  });

  it('Scenario: Given a gateway without a value for a header (no HSTS on plain http) when a worker sends it then the worker value is relayed', () => {
    const relayed = relayedHeaders(
      { 'strict-transport-security': 'max-age=0' },
      { 'X-Frame-Options': 'DENY' },
    );
    assert.equal(relayed['strict-transport-security'], 'max-age=0');
  });
});
