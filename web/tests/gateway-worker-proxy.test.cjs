'use strict';

/**
 * Specification of the gateway's worker proxy (web/lib/gateway/worker-proxy.cjs) over fakes: the refusals
 * that happen before a worker is leased, and the second session check after the lease. The full proxy paths
 * over real loopback sockets are pinned by gateway-boundary-pins and server-core-gateway-invariants.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createWorkerProxy } = require('../lib/gateway/worker-proxy.cjs');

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
    csp: "default-src 'self'",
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
