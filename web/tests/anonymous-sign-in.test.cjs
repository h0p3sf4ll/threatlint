'use strict';

/**
 * Anonymous access was removed. A gateway whose deployment still lists anonymous in
 * AUTH0_ENABLED_PROVIDERS, and whose saved state still holds an anonymous workspace, starts, says once
 * that the entry is ignored, never offers or opens such a workspace, and keeps what was saved.
 * The Auth0 fixture is loopback-only; nothing leaves the machine.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createWebApp } = require('../web-server.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { boundPort } = require('./helpers/ports.cjs');

/** A gateway started on the state an earlier version left: one anonymous workspace, still signed in. */
async function upgradedGateway(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-anonymous-'));
  const token = crypto.randomBytes(32).toString('base64url');
  const user = {
    id: crypto.randomUUID(),
    issuer: 'https://anonymous.threatlint.invalid/',
    subject: `anonymous|${crypto.randomUUID()}`,
    displayName: 'Anonymous user',
    email: '',
  };
  const identities = path.join(directory, 'identities.json');
  const stored = JSON.stringify({
    version: 3,
    users: [user],
    sessions: [
      {
        tokenHash: crypto.createHash('sha256').update(token).digest('hex'),
        userId: user.id,
        expiresAt: Date.now() + 24 * 60 * 60 * 1000,
      },
    ],
  });
  fs.writeFileSync(identities, stored);
  const provider = createAuth0Fixture(),
    lines = [];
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
    auth0: { ...provider.configuration, enabledProviders: ['github', 'sso', 'anonymous'] },
    auth0Fetch: provider.fetch,
    auth0Management: { clientId: '', clientSecret: '' },
    supabaseUsers: false,
    log: line => lines.push(line),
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
    const text = await response.text();
    return {
      status: response.status,
      text,
      body: text.startsWith('{') ? JSON.parse(text) : null,
      setCookie: response.headers.get('set-cookie'),
    };
  }
  const saved = () => fs.readFileSync(identities, 'utf8');
  return { call, lines, saved, stored, cookie: `threatlint_session=${token}` };
}

describe('Feature: anonymous access is gone', () => {
  it('Scenario: Given a deployment that still lists anonymous, when it starts, then it says so once, does not report it, and nobody can open an anonymous workspace', async t => {
    const { call, lines, saved, stored } = await upgradedGateway(t);
    assert.equal(lines.filter(line => /anonymous/i.test(line)).length, 1);
    const config = await call('/auth/config');
    assert.deepEqual(config.body.enabledProviders, ['github', 'sso']);
    assert.doesNotMatch(config.text, /anonymous/i);
    const unknown = await call('/auth/no-such-route', { method: 'POST' });
    const anonymous = await call('/auth/anonymous', { method: 'POST' });
    assert.equal(anonymous.status, 404);
    assert.deepEqual(anonymous, unknown, 'answered like any unknown account route');
    assert.equal(anonymous.setCookie, null);
    const foreign = await call('/auth/anonymous', {
      method: 'POST',
      headers: { Origin: 'https://attacker.example' },
    });
    assert.equal(foreign.status, 403);
    assert.equal(saved(), stored, 'no identity is created');
  });

  it('Scenario: Given an anonymous workspace that was still signed in before the upgrade, when its browser returns, then it has to sign in and its saved record is unchanged', async t => {
    const { call, cookie, saved, stored } = await upgradedGateway(t);
    for (const route of ['/auth/session', '/auth/organizations', '/api/agents'])
      assert.equal((await call(route, { cookie })).status, 401, route);
    const page = await call('/', { cookie });
    assert.equal(page.status, 200);
    assert.match(page.text, /<body class="login-page">/);
    assert.equal(saved(), stored);
  });
});
