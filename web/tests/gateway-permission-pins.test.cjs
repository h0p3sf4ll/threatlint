'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const { WebSocket, WebSocketServer } = require('ws');
const { createWebApp } = require('../web-server.cjs');
const { PERMISSIONS, ROLES } = require('../lib/rbac.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { createManagementFixture } = require('./helpers/auth0-management.cjs');

const COMPANIES = [{ slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' }];
const HIDDEN_ERROR =
  'Your Workbench could not start. Ask the administrator to check the profile runtime.';

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

async function freePort() {
  const reserve = net.createServer();
  await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
  const port = reserve.address().port;
  await new Promise(resolve => reserve.close(resolve));
  return port;
}

/**
 * A gateway on loopback with a fake profile runtime. `hold(userId)` makes the next acquire for that profile
 * wait until the test releases it. With `managed`, the organization is served by the Management fixture
 * and `stall(subject)` holds that subject's membership lookups.
 */
async function gateway(t, { managed = false } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-permission-pins-'));
  const provider = createAuth0Fixture(),
    management = createManagementFixture();
  const upstream = http.createServer((req, res) => {
    req.resume();
    res.setHeader('Content-Type', 'application/json');
    res.end('{"ok":true}');
  });
  const wss = new WebSocketServer({ server: upstream });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  const worker = { port: upstream.address().port, workerPort: 3000, token: 'pin-worker-token' };
  const holds = new Map(),
    stalls = new Map(),
    released = [],
    stopped = [];
  const workers = {
    async acquire(user) {
      const hold = holds.get(user.id);
      if (hold) {
        holds.delete(user.id);
        hold.entered.resolve();
        await hold.gate.promise;
      }
      return { worker, release: () => released.push(user.id) };
    },
    async stopProfile(id) {
      stopped.push(id);
      return true;
    },
    close: async () => {},
  };
  const port = await freePort();
  const origin = `http://127.0.0.1:${port}`;
  let web;
  async function start() {
    web = createWebApp({
      directory,
      origin,
      mode: 'process',
      companies: managed ? [] : COMPANIES,
      workers,
      adminSubjects: ['github|boss'],
      auth0: provider.configuration,
      auth0Fetch: provider.fetch,
      auth0Management: managed ? management.options : { clientId: '', clientSecret: '' },
      auth0ManagementFetch: async (input, init) => {
        const stall = [...stalls].find(([subject]) =>
          new URL(input).pathname.includes(`/users/${encodeURIComponent(subject)}/organizations`),
        );
        if (stall) await stall[1].promise;
        return management.fetch(input, init);
      },
    });
    await new Promise(resolve => web.server.listen(port, '127.0.0.1', resolve));
  }
  await start();
  t.after(async () => {
    for (const stall of stalls.values()) stall.resolve();
    await web.close();
    for (const client of wss.clients) client.terminate();
    await new Promise(resolve => wss.close(resolve));
    upstream.closeAllConnections();
    await new Promise(resolve => upstream.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  async function call(route, { cookie, method = 'GET', json } = {}) {
    const response = await fetch(`${origin}${route}`, {
      method,
      redirect: 'manual',
      headers: {
        Connection: 'close',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(!['GET', 'HEAD'].includes(method) ? { Origin: origin } : {}),
        ...(json === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(json === undefined ? {} : { body: JSON.stringify(json) }),
    });
    const raw = await response.text();
    let body = raw;
    try {
      body = JSON.parse(raw);
    } catch {
      // Text stays text.
    }
    return {
      status: response.status,
      body,
      cookie: response.headers.get('set-cookie')?.split(';')[0],
    };
  }
  async function login(subject, organizationId = managed ? 'org_Acme' : 'org_Acme123') {
    const token = provider.issue({
      subject,
      email: `${subject.replace(/[^a-z]/g, '')}@example.test`,
      claims: organizationId ? { org_id: organizationId } : {},
    });
    const response = await fetch(`${origin}/auth/session`, {
      method: 'POST',
      headers: { Connection: 'close', Origin: origin, Authorization: `Bearer ${token}` },
    });
    const body = await response.json();
    assert.equal(response.status, 200, `sign-in for ${subject}`);
    return { body, user: body.user, cookie: response.headers.get('set-cookie').split(';')[0] };
  }
  function hold(userId) {
    const value = { entered: deferred(), gate: deferred() };
    holds.set(userId, value);
    return { entered: value.entered.promise, release: value.gate.resolve };
  }
  function stall(subject) {
    const value = deferred();
    stalls.set(subject, value);
    return () => {
      stalls.delete(subject);
      value.resolve();
    };
  }
  function socket(cookie) {
    return new Promise(resolve => {
      const ws = new WebSocket(origin.replace('http:', 'ws:'), {
        origin,
        headers: { Cookie: cookie },
      });
      ws.on('error', () => {});
      ws.once('open', () => resolve({ ws, status: 101 }));
      ws.once('unexpected-response', (_req, response) => {
        response.resume();
        ws.terminate();
        resolve({ ws, status: response.statusCode });
      });
    });
  }
  return {
    web: () => web,
    directory,
    provider,
    management,
    released,
    stopped,
    call,
    login,
    hold,
    stall,
    socket,
    restart: async () => {
      await web.close();
      await start();
    },
  };
}

function closedWithin(ws, ms, message) {
  return new Promise((resolve, reject) => {
    if (ws.readyState === WebSocket.CLOSED) return resolve();
    const timer = setTimeout(() => reject(new Error(message)), ms);
    ws.once('close', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

/** Removes an identity in the access store only: the cookie stays valid, as it would if revocation lagged. */
function removeInStore(app, admin, subject) {
  app.web().access.removeIdentity(admin.user, { issuer: app.provider.issuer, subject });
}

describe('Feature: the gateway re-checks a role after the profile runtime is acquired', () => {
  it('Scenario: Given a member demoted to viewer while workers.acquire is pending, when they POST an /api route, then the reply is 403 "Your role changed" and the lease is released', async t => {
    const app = await gateway(t);
    const admin = await app.login('github|boss'),
      member = await app.login('github|member');
    const held = app.hold(member.user.id);
    const pending = app.call('/api/session/local', {
      cookie: member.cookie,
      method: 'POST',
      json: {},
    });
    await held.entered;
    const demoted = await app.call('/api/access/members', {
      cookie: admin.cookie,
      method: 'POST',
      json: { userId: member.user.id, role: 'viewer' },
    });
    assert.equal(demoted.status, 200);
    held.release();
    const response = await pending;
    assert.equal(response.status, 403);
    assert.deepEqual(response.body, {
      error: 'Your role changed. Reload this page.',
      code: 'role_forbidden',
    });
    assert.deepEqual(app.released, [member.user.id]);
    assert.deepEqual(app.stopped, [member.user.id], 'a viewer keeps no review work running');
  });

  it('Scenario: Given a member removed while workers.acquire is pending, when the proxied /api request re-checks, then the error handler replies 403 "Company membership was removed" and the lease is released', async t => {
    const app = await gateway(t);
    const admin = await app.login('github|boss'),
      member = await app.login('github|member');
    const held = app.hold(member.user.id);
    const pending = app.call('/api/agents', { cookie: member.cookie });
    await held.entered;
    removeInStore(app, admin, 'github|member');
    held.release();
    const response = await pending;
    assert.equal(response.status, 403);
    assert.deepEqual(response.body, { error: 'Company membership was removed' });
    assert.deepEqual(app.released, [member.user.id]);
  });
});

describe('Feature: removed members and broken role stores fail closed at the gateway', () => {
  it('Scenario: Given a removed company member with a live cookie, when they call /api or open a WebSocket, then the API replies 403 "Company membership was removed" and the upgrade is refused with 403', async t => {
    const app = await gateway(t);
    const admin = await app.login('github|boss'),
      member = await app.login('github|member');
    removeInStore(app, admin, 'github|member');
    const response = await app.call('/api/anything', { cookie: member.cookie });
    assert.equal(response.status, 403);
    assert.deepEqual(response.body, { error: 'Company membership was removed' });
    assert.equal((await app.socket(member.cookie)).status, 403);
    assert.deepEqual(app.released, [], 'no profile runtime was acquired');
  });

  it('Scenario: Given a member removed while workers.acquire is pending for a WebSocket upgrade, when the second check runs, then the socket gets 503 and the lease is released', async t => {
    const app = await gateway(t);
    const admin = await app.login('github|boss'),
      member = await app.login('github|member');
    const held = app.hold(member.user.id);
    const pending = app.socket(member.cookie);
    await held.entered;
    removeInStore(app, admin, 'github|member');
    held.release();
    assert.equal((await pending).status, 503);
    assert.ok(app.released.includes(member.user.id), 'the lease was released');
  });

  it('Scenario: Given an open socket, when its member is removed from the access store, then the tunnel sweep closes it within 3 s', async t => {
    const app = await gateway(t);
    const admin = await app.login('github|boss'),
      member = await app.login('github|member');
    const { ws, status } = await app.socket(member.cookie);
    t.after(() => ws.terminate());
    assert.equal(status, 101);
    removeInStore(app, admin, 'github|member');
    await closedWithin(ws, 3000, 'A removed member kept an open socket');
  });

  it('Scenario: Given a corrupt access store, when a company member calls /api, /auth/session or opens a WebSocket, then the API hides the error with 500 and the upgrade is refused with 403', async t => {
    const app = await gateway(t);
    const member = await app.login('github|member');
    const file = path.join(app.web().access.scopeDirectory(member.user), 'access.json');
    assert.ok(fs.existsSync(file));
    await app.web().close();
    fs.writeFileSync(file, '{"version": 2, "members": "broken"');
    await app.restart();
    const response = await app.call('/api/agents', { cookie: member.cookie });
    assert.equal(response.status, 500);
    assert.deepEqual(response.body, { error: HIDDEN_ERROR });
    const session = await app.call('/auth/session', { cookie: member.cookie });
    assert.equal(session.status, 500);
    assert.deepEqual(session.body, { error: HIDDEN_ERROR });
    assert.equal((await app.socket(member.cookie)).status, 403);
    assert.equal(
      fs.readFileSync(file, 'utf8'),
      '{"version": 2, "members": "broken"',
      'the original data was preserved',
    );
  });
});

describe('Feature: session and access replies keep their shape', () => {
  it('Scenario: Given a company administrator whose member list was merged, when GET /auth/session is called, then the body keys are exactly user, web, role and permissions', async t => {
    const app = await gateway(t);
    const admin = await app.login('github|boss');
    await app.login('github|member');
    const merged = app
      .web()
      .access.mergeMembers(
        admin.user,
        [{ user_id: 'github|boss' }, { user_id: 'github|member' }, { user_id: 'github|future' }],
        { issuer: app.provider.issuer },
      );
    assert.equal(merged.members.length, 3);
    const session = await app.call('/auth/session', { cookie: admin.cookie });
    assert.equal(session.status, 200);
    assert.deepEqual(Object.keys(session.body), ['user', 'web', 'role', 'permissions']);
    assert.equal(session.body.web, true);
    assert.equal(session.body.role, 'administrator');
    assert.deepEqual(session.body.permissions, PERMISSIONS.administrator);
    assert.equal(session.body.user.id, admin.user.id);
  });

  it('Scenario: Given a personal user with Management configured, when GET /api/access is called, then the body is the administrator access with no members and the organization service is never called', async t => {
    const app = await gateway(t, { managed: true });
    const personal = await app.login('github|personal', null);
    assert.equal(personal.user.company, undefined);
    const before = app.management.calls.length;
    const response = await app.call('/api/access', { cookie: personal.cookie });
    assert.equal(response.status, 200);
    assert.deepEqual(response.body, {
      role: 'administrator',
      permissions: PERMISSIONS.administrator,
      roles: ROLES,
      members: [],
    });
    assert.deepEqual(Object.keys(response.body), ['role', 'permissions', 'roles', 'members']);
    assert.equal(app.management.calls.length, before, 'no Management API call was made');
  });
});

describe('Feature: the tunnel sweep closes sockets before slow verification finishes', () => {
  it('Scenario: Given membership verification stalled for an open socket, when the member is demoted to viewer, then the synchronous sweep pass closes the socket without waiting', async t => {
    const app = await gateway(t, { managed: true });
    app.management.user('github|boss');
    app.management.user('github|member');
    app.management.organization('org_Acme', 'acme', ['github|boss', 'github|member']);
    const admin = await app.login('github|boss'),
      member = await app.login('github|member');
    const { ws, status } = await app.socket(member.cookie);
    t.after(() => ws.terminate());
    assert.equal(status, 101);
    const unstall = app.stall('github|member');
    const demotion = app.call('/api/access/members', {
      cookie: admin.cookie,
      method: 'POST',
      json: { subject: 'github|member', role: 'viewer' },
    });
    try {
      await closedWithin(ws, 3000, 'A demoted socket waited for stalled verification');
    } finally {
      unstall();
    }
    assert.equal((await demotion).status, 200);
    assert.equal((await app.call('/auth/session', { cookie: member.cookie })).body.role, 'viewer');
  });
});
