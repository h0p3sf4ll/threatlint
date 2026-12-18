'use strict';

/**
 * "Continue as an anonymous user" end to end through createWebApp: POST /auth/anonymous opens a
 * temporary personal workspace only when AUTH0_ENABLED_PROVIDERS lists anonymous, only from the
 * configured origin, never for a company, never with organizations or a Supabase user, and within
 * its cap. The Auth0 fixture is loopback-only; nothing leaves the machine.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { createWebApp } = require('../web-server.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');

async function boundPort() {
  const holder = net.createServer();
  await new Promise(resolve => holder.listen(0, '127.0.0.1', resolve));
  let handedOver = false;
  return {
    port: holder.address().port,
    serveOn: server =>
      new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(holder, () => {
          server.off('error', reject);
          handedOver = true;
          resolve();
        });
      }),
    close: () =>
      handedOver ? Promise.resolve() : new Promise(resolve => holder.close(() => resolve())),
  };
}

async function gateway(t, { enabledProviders = ['github', 'sso', 'anonymous'], anonymous } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-anonymous-'));
  const provider = createAuth0Fixture(),
    supabaseRequests = [];
  const bound = await boundPort();
  const origin = `http://127.0.0.1:${bound.port}`;
  let web;
  t.after(async () => {
    await web?.close();
    await bound.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  web = createWebApp({
    directory,
    origin,
    mode: 'process',
    companies: [],
    workers: {
      async acquire() {
        throw Object.assign(new Error('No worker in this test'), { status: 503 });
      },
      async close() {},
    },
    auth0: { ...provider.configuration, enabledProviders },
    auth0Fetch: provider.fetch,
    auth0Management: { clientId: '', clientSecret: '' },
    supabaseUsers: { url: 'https://abcdefghijklmnopqrst.supabase.co', key: 'sb_secret_fixture' },
    supabaseFetch: async input => {
      supabaseRequests.push(String(input));
      return Response.json({ id: 'user' });
    },
    ...(anonymous ? { anonymous } : {}),
  });
  await bound.serveOn(web.server);
  async function call(route, { method = 'GET', cookie, headers = {} } = {}) {
    const response = await fetch(`${origin}${route}`, {
      method,
      headers: {
        Connection: 'close',
        ...(method === 'GET' ? {} : { Origin: origin, 'Content-Type': 'application/json' }),
        ...(cookie ? { Cookie: cookie } : {}),
        ...headers,
      },
      ...(method === 'GET' ? {} : { body: '{}' }),
    });
    return {
      status: response.status,
      body: await response.json().catch(() => null),
      cookie: response.headers.get('set-cookie')?.split(';')[0],
      setCookie: response.headers.get('set-cookie'),
    };
  }
  return { call, supabaseRequests, web };
}

describe('Feature: continue as an anonymous user', () => {
  it('Scenario: Given anonymous access is configured, when a visitor continues anonymously, then a personal workspace opens for 24 hours with no organizations and no Supabase user', async t => {
    const { call, supabaseRequests } = await gateway(t);
    const before = Date.now();
    const opened = await call('/auth/anonymous', { method: 'POST' });
    assert.equal(opened.status, 200);
    assert.equal(opened.body.user.anonymous, true);
    assert.equal(opened.body.user.company, undefined);
    assert.match(opened.setCookie, /HttpOnly/i);
    const expires = Date.parse(/Expires=([^;]+)/i.exec(opened.setCookie)[1]);
    assert.ok(expires - before <= 24 * 60 * 60 * 1000 + 1000);
    assert.ok(expires - before > 23 * 60 * 60 * 1000);
    const session = await call('/auth/session', { cookie: opened.cookie });
    assert.equal(session.status, 200);
    assert.equal(session.body.user.id, opened.body.user.id);
    assert.equal(session.body.user.anonymous, true);
    for (const method of ['GET', 'POST']) {
      const organizations = await call('/auth/organizations', { method, cookie: opened.cookie });
      assert.equal(organizations.status, 403, method);
      assert.equal(organizations.body.code, 'anonymous', method);
    }
    assert.deepEqual(supabaseRequests, []);
    assert.equal(
      (await call('/auth/logout', { method: 'POST', cookie: opened.cookie })).status,
      200,
    );
    assert.equal((await call('/auth/session', { cookie: opened.cookie })).status, 401);
  });

  it('Scenario: Given anonymous access is not configured, when a visitor posts to it, then it is not offered', async t => {
    const { call } = await gateway(t, { enabledProviders: ['github', 'sso'] });
    const refused = await call('/auth/anonymous', { method: 'POST' });
    assert.equal(refused.status, 404);
    assert.equal(refused.cookie, undefined);
  });

  it('Scenario: Given another origin or a company entry point, when it posts, then no workspace opens', async t => {
    const { call } = await gateway(t);
    const foreign = await call('/auth/anonymous', {
      method: 'POST',
      headers: { Origin: 'https://attacker.example' },
    });
    assert.equal(foreign.status, 403);
    assert.equal(foreign.cookie, undefined);
    const company = await call('/auth/anonymous', {
      method: 'POST',
      headers: { 'X-Threatlint-Company': 'acme' },
    });
    assert.equal(company.status, 403);
    assert.equal(company.cookie, undefined);
  });

  it('Scenario: Given the cap is reached, when another visitor continues anonymously, then the gateway answers 503 and says to sign in', async t => {
    const { call } = await gateway(t, { anonymous: { limit: 1 } });
    assert.equal((await call('/auth/anonymous', { method: 'POST' })).status, 200);
    const full = await call('/auth/anonymous', { method: 'POST' });
    assert.equal(full.status, 503);
    assert.match(full.body.error, /at capacity/);
    assert.equal(full.cookie, undefined);
  });
});
