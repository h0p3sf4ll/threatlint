'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const WebSocket = require('ws');
const { createWebApp } = require('../web-server.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { createManagementFixture } = require('./helpers/auth0-management.cjs');
const { createMailFixture } = require('./helpers/mailer.cjs');

const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';
const SECRET = 'sb_secret_fixture-0123456789';
const ISSUER = 'https://tenant.auth0.test/';
// What each directory function answers unless a test says otherwise.
const ANSWERS = {
  record_organization: { status: 'created' },
  record_member: { status: 'created' },
  remove_member: { status: 'removed' },
  sync_members: { status: 'synced', created: 1, updated: 0, removed: 0, existing: 0 },
  record_invitation: { status: 'recorded' },
};

/**
 * A fake team library project: Supabase Auth users and the threatlint_directory_* functions. Each
 * directory request keeps its function name, its p, and how many Auth0 Management calls came before
 * it. answer(name, p) may return a Response (or a promise of one) instead of the usual answer.
 */
function supabaseFixture(management) {
  const requests = [];
  const project = {
    requests,
    answer: () => undefined,
    named: name => requests.filter(request => request.name === name),
    async fetch(input, init) {
      const url = new URL(input);
      if (url.origin !== PROJECT) throw new Error('Unexpected fixture project');
      if (url.pathname === '/auth/v1/admin/users') return Response.json({ id: 'user' });
      const name = url.pathname.replace(/^\/rest\/v1\/rpc\/threatlint_directory_/, '');
      if (!Object.hasOwn(ANSWERS, name))
        throw new Error(`Unexpected fixture endpoint ${url.pathname}`);
      const { p } = JSON.parse(init.body);
      requests.push({ name, p, headers: init.headers, auth0Calls: management.calls.length });
      return (await project.answer(name, p)) || Response.json(ANSWERS[name]);
    },
  };
  return project;
}

/** Waits until check() holds, for at most three seconds. */
async function until(check, what) {
  for (let tries = 0; tries < 300; tries++) {
    if (check()) return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.fail(`Timed out waiting for ${what}`);
}

/**
 * supabase: { directory?, project? } turns the team library's project on with the fake transport:
 * directory false is the supabaseDirectory switch, project false leaves the secret key out.
 */
async function fixture(
  t,
  { configured = true, realWorkers = false, beforeUserInfo, mailer = true, supabase } = {},
) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-web-organizations-'));
  const provider = createAuth0Fixture(),
    management = createManagementFixture(),
    mail = createMailFixture(),
    project = supabase ? supabaseFixture(management) : null,
    logged = [];
  const upstream = http.createServer((_req, res) => res.end('{"ok":true}')),
    wss = new WebSocket.Server({ server: upstream });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  const port = upstream.address().port;
  const stopped = [];
  const workers = {
    acquire: async () => ({
      worker: { port, workerPort: port, token: 'fixture-worker-secret' },
      release() {},
    }),
    async stopProfile(id) {
      stopped.push(id);
      return true;
    },
    close: async () => {},
  };
  let web, origin;
  async function start() {
    const reserved = http.createServer();
    await new Promise(resolve => reserved.listen(0, '127.0.0.1', resolve));
    const gatewayPort = reserved.address().port;
    await new Promise(resolve => reserved.close(resolve));
    origin = `http://127.0.0.1:${gatewayPort}`;
    web = createWebApp({
      directory,
      origin,
      mode: 'process',
      companies: [],
      auth0: provider.configuration,
      auth0Fetch: async (input, init) => {
        if (beforeUserInfo && new URL(input).pathname === '/userinfo') await beforeUserInfo();
        return provider.fetch(input, init);
      },
      auth0Management: configured ? management.options : { clientId: '', clientSecret: '' },
      auth0ManagementFetch: management.fetch,
      ...(mailer ? { mail: mail.options, mailFetch: mail.fetch } : {}),
      ...(realWorkers ? {} : { workers }),
      adminSubjects: ['github|admin'],
      ...(project
        ? {
            supabaseUsers: supabase.project === false ? false : { url: PROJECT, key: SECRET },
            supabaseFetch: project.fetch,
            ...(supabase.directory === false ? { supabaseDirectory: false } : {}),
            log: line => logged.push(line),
          }
        : {}),
    });
    await new Promise(resolve => web.server.listen(gatewayPort, '127.0.0.1', resolve));
  }
  await start();
  t.after(async () => {
    await web.close();
    for (const socket of wss.clients) socket.terminate();
    await new Promise(resolve => wss.close(resolve));
    upstream.closeAllConnections();
    await new Promise(resolve => upstream.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  async function call(route, { cookie, method = 'GET', json, headers = {} } = {}) {
    const response = await fetch(`${origin}${route}`, {
      method,
      redirect: 'manual',
      headers: {
        Connection: 'close',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(!['GET', 'HEAD'].includes(method) ? { Origin: origin } : {}),
        ...(json === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...headers,
      },
      ...(json === undefined ? {} : { body: JSON.stringify(json) }),
    });
    const raw = await response.text();
    let body = raw;
    try {
      body = JSON.parse(raw);
    } catch {}
    return {
      status: response.status,
      body,
      cookie: response.headers.get('set-cookie')?.split(';')[0],
      retryAfter: response.headers.get('retry-after'),
    };
  }
  const login = (subject, organizationId, extra = {}) =>
    call('/auth/session', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${provider.issue({ subject, claims: { ...(organizationId ? { org_id: organizationId } : {}) } })}`,
        ...extra,
      },
    });
  /** A personal sign-in whose UserInfo answer is userInfo; bearer() issues another token for it. */
  async function personal(subject, userInfo = {}) {
    const bearer = () =>
      `Bearer ${provider.issue({ subject, userInfo: { sub: subject, name: 'Invitee', ...userInfo } })}`;
    const session = await call('/auth/session', {
      method: 'POST',
      headers: { Authorization: bearer() },
    });
    assert.equal(session.status, 200);
    return { ...session, bearer };
  }
  /** Posts the invitation token from the personal session's own Bearer token. */
  const accept = (session, token, extra = {}) =>
    call('/auth/invitations/accept', {
      cookie: session.cookie,
      method: 'POST',
      headers: { Authorization: session.bearer() },
      json: { token, ...extra },
    });
  const invite = (cookie, json) =>
    call('/api/access/invitations', { cookie, method: 'POST', json });
  return {
    directory,
    provider,
    management,
    mail,
    project,
    logged,
    stopped,
    call,
    login,
    personal,
    accept,
    invite,
    origin: () => origin,
    close: () => web.close(),
    restart: async () => {
      await web.close();
      await start();
    },
  };
}

it('discovers preadded memberships, requires a new org-scoped verified token, and denies unknown or nonmember organizations', async t => {
  const app = await fixture(t);
  app.management.user('github|preadded');
  app.management.user('github|stranger');
  app.management.organization('org_Acme', 'acme', ['github|preadded']);
  app.management.organization('org_Beta', 'beta', ['github|preadded']);
  const personal = await app.login('github|preadded');
  assert.equal(personal.status, 200);
  assert.equal(personal.body.user.company, undefined);
  const choices = await app.call('/auth/organizations', { cookie: personal.cookie });
  assert.equal(choices.status, 200);
  assert.deepEqual(
    choices.body.organizations.map(value => value.organizationId),
    ['org_Acme', 'org_Beta'],
  );
  assert.equal(choices.body.canCreate, false);
  assert.equal(
    (await app.call('/auth/session', { cookie: personal.cookie })).body.user.company,
    undefined,
    'discovery never switches the profile',
  );
  assert.equal((await app.login('github|stranger', 'org_Acme')).status, 403);
  assert.equal((await app.login('github|preadded', 'org_Unknown')).status, 403);
  assert.equal(
    (await app.login('github|preadded', 'org_Acme', { 'X-Threatlint-Company': 'beta' })).status,
    403,
  );
  const company = await app.login('github|preadded', 'org_Acme');
  assert.equal(company.status, 200);
  assert.notEqual(company.body.user.id, personal.body.user.id);
  const id = company.body.user.id;
  await app.restart();
  assert.equal((await app.call('/auth/session', { cookie: company.cookie })).body.user.id, id);
  assert.equal((await app.call('/auth/organizations')).status, 401);
});

it('creates one organization idempotently across restart and makes only its explicit creator administrator', async t => {
  const app = await fixture(t);
  app.management.user('github|creator');
  app.management.user('github|stranger');
  const personal = await app.login('github|creator'),
    input = { name: 'New Team', idempotencyKey: crypto.randomUUID() };
  assert.equal(
    (await app.call('/auth/organizations', { cookie: personal.cookie })).body.canCreate,
    true,
  );
  const created = await app.call('/auth/organizations', {
    cookie: personal.cookie,
    method: 'POST',
    json: input,
  });
  assert.equal(created.status, 201);
  const company = created.body.organization,
    logged = await app.login('github|creator', company.organizationId);
  assert.equal(logged.body.role, 'administrator');
  assert.equal(app.management.memberships.get(company.organizationId).has('github|creator'), true);
  assert.equal((await app.login('github|stranger', company.organizationId)).status, 403);
  await app.restart();
  const retried = await app.call('/auth/organizations', {
    cookie: personal.cookie,
    method: 'POST',
    json: input,
  });
  assert.equal(retried.status, 201);
  assert.equal(retried.body.organization.organizationId, company.organizationId);
  assert.equal(app.management.organizations.size, 1);
  assert.equal(
    (await app.login('github|creator', company.organizationId)).body.user.id,
    logged.body.user.id,
  );
  assert.equal(
    (
      await app.call('/auth/organizations', {
        cookie: personal.cookie,
        method: 'POST',
        json: { ...input, idempotencyKey: crypto.randomUUID() },
      })
    ).status,
    409,
  );
  assert.equal(
    app.management.calls.filter(
      value => value.method === 'POST' && value.path === '/api/v2/organizations',
    ).length,
    1,
  );
});

it('lists every actual member including never-logged users, adds members only by invitation, and persists exact identity roles', async t => {
  const app = await fixture(t);
  app.management.user('github|admin');
  app.management.organization('org_Acme', 'acme', ['github|admin']);
  for (let i = 0; i < 105; i++) {
    const subject = `github|member${i}`;
    app.management.user(subject, `member${i}@example.test`);
    app.management.memberships.get('org_Acme').add(subject);
  }
  app.management.user('github|candidate', 'shared@example.test', 'GitHub Candidate');
  app.management.user('oauth2|example|candidate', 'shared@example.test', 'GitLab Candidate');
  const admin = await app.login('github|admin', 'org_Acme'),
    member = await app.login('github|member0', 'org_Acme'),
    personal = await app.login('github|candidate');
  const members = await app.call('/api/access', { cookie: admin.cookie });
  assert.equal(members.status, 200);
  assert.equal(members.body.members.length, 106);
  assert.equal(
    members.body.members.find(value => value.subject === 'github|member104').userId,
    null,
  );
  for (const cookie of [member.cookie, personal.cookie]) {
    assert.equal((await app.call('/api/access/invitations', { cookie })).status, 403);
    assert.equal(
      (await app.invite(cookie, { email: 'shared@example.test', role: 'viewer' })).status,
      403,
    );
  }
  // The tenant-wide lookup by email is gone: nobody can probe which addresses have an account.
  await app.call('/api/access/candidates?email=shared%40example.test', { cookie: admin.cookie });
  assert.equal(
    app.management.calls.some(call => call.path === '/api/v2/users-by-email'),
    false,
  );
  // An existing account is never added by its user ID: only an invitation adds a member.
  assert.equal(
    (
      await app.call('/api/access/members', {
        cookie: admin.cookie,
        method: 'POST',
        json: { subject: 'github|candidate', role: 'viewer' },
      })
    ).status,
    404,
  );
  assert.equal(app.management.memberships.get('org_Acme').has('github|candidate'), false);
  const invited = await app.invite(admin.cookie, { email: 'shared@example.test', role: 'viewer' });
  assert.equal(invited.status, 201);
  const candidate = await app.personal('github|candidate', {
    email: 'shared@example.test',
    email_verified: true,
  });
  const assigned = await app.accept(candidate, app.mail.token('shared@example.test'));
  assert.equal(assigned.status, 200);
  assert.equal(assigned.body.status, 'accepted');
  assert.equal((await app.login('github|candidate', 'org_Acme')).body.role, 'viewer');
  assert.equal(
    app.management.memberships.get('org_Acme').has('oauth2|example|candidate'),
    false,
    'matching email never links or enrolls the other provider',
  );
  assert.equal(
    (
      await app.call('/api/access/members', {
        cookie: member.cookie,
        method: 'POST',
        json: { subject: 'github|member0', role: 'administrator' },
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await app.call('/api/access/members', {
        cookie: admin.cookie,
        method: 'POST',
        json: { subject: 'github|admin', role: 'viewer' },
      })
    ).status,
    409,
  );
  await app.restart();
  assert.equal((await app.login('github|candidate', 'org_Acme')).body.role, 'viewer');
});

it('revokes removed company cookies and active sockets immediately, preserves personal access and prevents stale JWT reentry', async t => {
  const app = await fixture(t);
  app.management.user('github|admin');
  app.management.user('github|member');
  app.management.organization('org_Acme', 'acme', ['github|admin', 'github|member']);
  const admin = await app.login('github|admin', 'org_Acme'),
    member = await app.login('github|member', 'org_Acme'),
    personal = await app.login('github|member');
  const socket = await new Promise((resolve, reject) => {
    const ws = new WebSocket(app.origin().replace('http:', 'ws:'), {
      origin: app.origin(),
      headers: { Cookie: member.cookie },
    });
    ws.once('open', () => resolve(ws));
    ws.once('error', reject);
  });
  t.after(() => socket.terminate());
  const closed = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Removed member socket remained open')), 3000);
    socket.once('close', () => {
      clearTimeout(timer);
      resolve();
    });
  });
  const removed = await app.call('/api/access/members/github%7Cmember', {
    cookie: admin.cookie,
    method: 'DELETE',
  });
  assert.equal(removed.status, 200);
  await closed;
  assert.deepEqual(
    app.stopped,
    [member.body.user.id],
    'the removed member’s company Workbench stops with its review sets; their personal one does not',
  );
  assert.equal((await app.call('/auth/session', { cookie: member.cookie })).status, 401);
  assert.equal((await app.call('/auth/session', { cookie: personal.cookie })).status, 200);
  assert.equal((await app.login('github|member', 'org_Acme')).status, 403);
  assert.equal(
    (
      await app.call('/api/access/members/github%7Cadmin', {
        cookie: admin.cookie,
        method: 'DELETE',
      })
    ).status,
    409,
  );
  await app.restart();
  assert.equal((await app.call('/auth/session', { cookie: member.cookie })).status, 401);
});

it('fails closed on Management errors and clearly distinguishes unavailable discovery from zero memberships', async t => {
  const unavailable = await fixture(t, { configured: false }),
    login = await unavailable.login('github|personal');
  const discovery = await unavailable.call('/auth/organizations', { cookie: login.cookie });
  assert.equal(discovery.status, 503);
  assert.equal(discovery.body.managementAvailable, false);
  const app = await fixture(t);
  app.management.user('github|member');
  app.management.organization('org_Acme', 'acme', ['github|member']);
  app.management.failOnce((_method, url) => url.pathname.includes('/organizations'));
  assert.equal((await app.login('github|member', 'org_Acme')).status, 503);
  assert.equal((await app.call('/auth/session')).status, 401);
});

it('rejects a stale organization chooser for reads, creation and logout without disturbing the active profile', async t => {
  const app = await fixture(t),
    first = await app.login('github|first'),
    second = await app.login('github|second');
  for (const [route, method, json] of [
    ['/auth/organizations', 'GET'],
    ['/auth/organizations', 'POST', { name: 'Team', idempotencyKey: crypto.randomUUID() }],
    ['/auth/logout', 'POST'],
  ]) {
    const result = await app.call(route, {
      cookie: second.cookie,
      method,
      json,
      headers: { 'X-Threatlint-Profile': first.body.user.id },
    });
    assert.equal(result.status, 409);
    assert.equal(result.body.code, 'profile_changed');
  }
  assert.equal(app.management.organizations.size, 0);
  assert.equal(
    (await app.call('/auth/session', { cookie: second.cookie })).body.user.id,
    second.body.user.id,
  );
});

it('keeps ambiguous removals locally blocked across restart and supports an explicit least-privilege re-add', async t => {
  const app = await fixture(t);
  app.management.user('github|admin');
  app.management.user('github|member');
  app.management.organization('org_Acme', 'acme', ['github|admin', 'github|member']);
  const admin = await app.login('github|admin', 'org_Acme'),
    member = await app.login('github|member', 'org_Acme');
  app.management.failOnce(
    (method, url) => method === 'DELETE' && url.pathname.endsWith('/members'),
  );
  assert.equal(
    (
      await app.call('/api/access/members/github%7Cmember', {
        cookie: admin.cookie,
        method: 'DELETE',
      })
    ).status,
    503,
  );
  assert.equal((await app.call('/auth/session', { cookie: member.cookie })).status, 401);
  assert.deepEqual(app.stopped, [member.body.user.id], 'nothing of theirs runs on meanwhile');
  assert.equal(
    app.management.memberships.get('org_Acme').has('github|member'),
    true,
    'failure did not falsely claim remote deletion',
  );
  await app.restart();
  assert.equal((await app.login('github|member', 'org_Acme')).status, 403);
  const members = await app.call('/api/access', { cookie: admin.cookie });
  assert.equal(members.body.members.find(value => value.subject === 'github|member').blocked, true);
  assert.equal(
    (
      await app.call('/api/access/members', {
        cookie: admin.cookie,
        method: 'POST',
        json: { subject: 'github|member', role: 'viewer' },
      })
    ).status,
    200,
  );
  const restored = await app.login('github|member', 'org_Acme');
  assert.equal(restored.status, 200);
  assert.equal(restored.body.role, 'viewer');
  assert.equal(restored.body.user.id, member.body.user.id);
});

it('preserves real personal and newly created company worker settings across registry and gateway restarts', async t => {
  const app = await fixture(t, { realWorkers: true });
  app.management.user('github|creator');
  const personal = await app.login('github|creator');
  const created = await app.call('/auth/organizations', {
    cookie: personal.cookie,
    method: 'POST',
    json: { name: 'Persistent Team', idempotencyKey: crypto.randomUUID() },
  });
  assert.equal(created.status, 201);
  const company = await app.login('github|creator', created.body.organization.organizationId);
  const contexts = [
    [personal, 'guided', 'fixture-personal'],
    [company, 'advanced', 'fixture-company'],
  ];
  for (const [session, experience, model] of contexts) {
    assert.equal(
      (
        await app.call('/api/ui-preferences', {
          cookie: session.cookie,
          method: 'PUT',
          json: { experience },
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await app.call('/api/model-preferences', {
          cookie: session.cookie,
          method: 'PUT',
          json: { provider: 'openai', models: { openai: model } },
        })
      ).status,
      200,
    );
  }
  assert.equal(
    (
      await app.call('/api/ui-preferences', {
        cookie: company.cookie,
        method: 'PUT',
        json: { experience: 'guided' },
        headers: { 'X-Threatlint-Profile': personal.body.user.id },
      })
    ).status,
    409,
  );
  await app.restart();
  for (const [before, experience, model] of contexts) {
    const again = await app.login('github|creator', before.body.user.company?.organizationId);
    assert.equal(again.body.user.id, before.body.user.id);
    assert.deepEqual(
      (await app.call('/api/ui-preferences', { cookie: again.cookie })).body.preferences,
      { experience },
    );
    assert.equal(
      (await app.call('/api/model-preferences', { cookie: again.cookie })).body.preferences.models
        .openai,
      model,
    );
    assert.equal(
      fs.existsSync(
        path.join(
          app.directory,
          'profiles',
          again.body.user.id,
          '.threatlint/workbench/ui-preferences.json',
        ),
      ),
      true,
    );
  }
});

it('shares a single shutdown promise and releases state ownership only after shutdown completes', async t => {
  const app = await fixture(t),
    first = app.close(),
    second = app.close();
  assert.strictEqual(first, second);
  await first;
  assert.equal(fs.existsSync(path.join(app.directory, 'gateway.lock')), false);
  await app.restart();
  assert.equal((await app.call('/healthz')).status, 200);
});

it('rate-limits management by actor and operation without consuming the shared-proxy sign-in budget', async t => {
  const app = await fixture(t);
  app.management.user('github|admin');
  app.management.user('github|other');
  app.management.organization('org_Acme', 'acme', ['github|admin', 'github|other']);
  const admin = await app.login('github|admin', 'org_Acme'),
    other = await app.login('github|other', 'org_Acme');
  assert.equal(
    (
      await app.call('/api/access/members', {
        cookie: admin.cookie,
        method: 'POST',
        json: { subject: 'github|other', role: 'administrator' },
      })
    ).status,
    200,
  );
  // Each invitation request spends the administrator's own budget, refused or not.
  const invite = cookie => app.invite(cookie, { email: 'not an address' });
  for (let index = 0; index < 100; index++) assert.equal((await invite(admin.cookie)).status, 400);
  const listsBefore = app.management.calls.length;
  const denied = await app.call('/api/access/invitations', {
    cookie: admin.cookie,
    method: 'POST',
    json: { email: 'member@example.test' },
    headers: { 'X-Forwarded-For': '203.0.113.51' },
  });
  assert.equal(denied.status, 429);
  assert.equal(denied.retryAfter, '900');
  assert.equal(app.management.calls.length, listsBefore, 'a refused request must not call Auth0');
  assert.equal(app.mail.sent.length, 0);
  assert.equal(
    (await invite(other.cookie)).status,
    400,
    'another verified actor has an independent invitation budget',
  );
  assert.equal(
    (await app.login('github|fresh-personal')).status,
    200,
    '100 invitation requests must not exhaust sign-in behind the same socket IP',
  );
  // A business-rule failure still consumes only this actor's creation budget, never the invitation or sign-in budget.
  for (let index = 0; index < 100; index++) {
    const response = await app.call('/auth/organizations', {
      cookie: admin.cookie,
      method: 'POST',
      json: { name: 'Another Team', idempotencyKey: crypto.randomUUID() },
    });
    assert.equal(response.status, 409);
  }
  assert.equal(
    (
      await app.call('/auth/organizations', {
        cookie: admin.cookie,
        method: 'POST',
        json: { name: 'Another Team', idempotencyKey: crypto.randomUUID() },
      })
    ).status,
    429,
  );
  assert.equal((await app.login('github|fresh-personal')).status, 200);
});

it('keeps the 100-attempt sign-in socket-IP limit and ignores forwarded addresses', async t => {
  const app = await fixture(t);
  for (let index = 0; index < 100; index++)
    assert.equal((await app.call('/auth/session', { method: 'POST' })).status, 401);
  const result = await app.call('/auth/session', {
    method: 'POST',
    headers: { 'X-Forwarded-For': '203.0.113.52' },
  });
  assert.equal(result.status, 429);
});

it('keeps four concurrent sign-in attempts and releases their capacity after completion', async t => {
  let entered = 0,
    announce,
    release;
  const ready = new Promise(resolve => {
      announce = resolve;
    }),
    waiting = new Promise(resolve => {
      release = resolve;
    });
  const app = await fixture(t, {
    beforeUserInfo: async () => {
      entered++;
      if (entered === 4) announce();
      await waiting;
    },
  });
  const attempts = Array.from({ length: 4 }, (_, index) => app.login(`github|pending${index}`));
  const completed = Promise.allSettled(attempts);
  let timer;
  try {
    await Promise.race([
      ready,
      new Promise((_resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error('Four sign-in attempts did not reach UserInfo')),
          3000,
        );
      }),
    ]);
    assert.equal(
      (await app.login('github|fifth', undefined, { 'X-Forwarded-For': '203.0.113.53' })).status,
      429,
    );
  } finally {
    clearTimeout(timer);
    release();
    await completed;
  }
  for (const result of await completed) {
    assert.equal(result.status, 'fulfilled');
    assert.equal(result.value.status, 200);
  }
  assert.equal((await app.login('github|after-completion')).status, 200);
});

it('Given the team library project, when an organization is created, then the directory records it with its creator before the 201; a directory 503 answers 503 and the retry answers 201', async t => {
  const app = await fixture(t, { supabase: {} });
  app.management.user('github|creator');
  const personal = await app.login('github|creator'),
    input = { name: 'Recorded Team', idempotencyKey: crypto.randomUUID() };
  app.project.answer = name =>
    name === 'record_organization' ? Response.json({ message: 'down' }, { status: 503 }) : null;
  const refused = await app.call('/auth/organizations', {
    cookie: personal.cookie,
    method: 'POST',
    json: input,
  });
  assert.equal(refused.status, 503);
  assert.equal(refused.body.code, 'organization_operation_unavailable');
  assert.match(refused.body.error, /has not recorded it yet/);
  assert.equal(refused.retryAfter, '30');
  app.project.answer = () => null;
  const created = await app.call('/auth/organizations', {
    cookie: personal.cookie,
    method: 'POST',
    json: input,
  });
  assert.equal(created.status, 201);
  const company = created.body.organization,
    records = app.project.named('record_organization');
  assert.equal(records.length, 2);
  assert.deepEqual(records[1].p, {
    id: company.organizationId,
    slug: company.slug,
    name: 'Recorded Team',
    source: 'created',
    creator: { issuer: ISSUER, subject: 'github|creator' },
  });
  assert.equal(records[1].headers.apikey, SECRET);
  assert.equal(records[1].headers.Authorization, undefined);
  assert.equal(
    app.management.calls.filter(
      value => value.method === 'POST' && value.path === '/api/v2/organizations',
    ).length,
    1,
  );
  // At the next start the backfill records every known organization as registered.
  await app.restart();
  await until(() => app.project.named('record_organization').length === 3, 'the backfill');
  assert.deepEqual(app.project.named('record_organization')[2].p, {
    id: company.organizationId,
    slug: company.slug,
    name: 'Recorded Team',
    source: 'registered',
  });
});

it('Given the team library project, when an administrator changes the role of existing members, then the directory records the member, the role and the administrator after the change is saved, and an empty email or a control in a name is recorded, not refused', async t => {
  const app = await fixture(t, { supabase: {} });
  app.management.user('github|admin', 'admin@example.test', 'Admin');
  app.management.user('github|candidate', 'candidate@example.test', 'Candidate');
  app.management.user('github|odd', '', 'Odd\u0085Name');
  app.management.organization('org_Acme', 'acme', [
    'github|admin',
    'github|candidate',
    'github|odd',
  ]);
  const admin = await app.login('github|admin', 'org_Acme');
  const changed = await app.call('/api/access/members', {
    cookie: admin.cookie,
    method: 'POST',
    json: { subject: 'github|candidate', role: 'viewer' },
  });
  assert.equal(changed.status, 200);
  await until(() => app.project.named('record_member').length === 1, 'the role change record');
  assert.deepEqual(app.project.named('record_member')[0].p, {
    organization: { id: 'org_Acme', slug: 'acme', name: 'acme' },
    member: {
      issuer: ISSUER,
      subject: 'github|candidate',
      email: 'candidate@example.test',
      display_name: 'Candidate',
    },
    role: 'viewer',
    by: { issuer: ISSUER, subject: 'github|admin' },
  });
  const odd = await app.call('/api/access/members', {
    cookie: admin.cookie,
    method: 'POST',
    json: { subject: 'github|odd', role: 'viewer' },
  });
  assert.equal(odd.status, 200);
  await until(() => app.project.named('record_member').length === 2, 'the second record');
  assert.deepEqual(app.project.named('record_member')[1].p.member, {
    issuer: ISSUER,
    subject: 'github|odd',
    display_name: 'Odd Name',
  });
  assert.deepEqual(app.logged, []);
});

it('Given a directory failure, when an administrator makes an analyst a viewer, then the Workbench is stopped, the role is saved, the answer is 200, and the failure is logged without the email', async t => {
  const app = await fixture(t, { supabase: {} });
  app.management.user('github|admin', 'admin@example.test');
  app.management.user('github|analyst', 'analyst@example.test', 'Analyst');
  app.management.organization('org_Acme', 'acme', ['github|admin', 'github|analyst']);
  const admin = await app.login('github|admin', 'org_Acme'),
    analyst = await app.login('github|analyst', 'org_Acme');
  assert.equal(analyst.body.role, 'analyst');
  app.project.answer = name =>
    name === 'record_member' ? Response.json({ message: 'down' }, { status: 503 }) : null;
  const changed = await app.call('/api/access/members', {
    cookie: admin.cookie,
    method: 'POST',
    json: { subject: 'github|analyst', role: 'viewer' },
  });
  assert.equal(changed.status, 200);
  assert.deepEqual(app.stopped, [analyst.body.user.id]);
  assert.equal((await app.login('github|analyst', 'org_Acme')).body.role, 'viewer');
  await until(() => app.logged.length > 0, 'the failure log');
  assert.deepEqual(app.logged, [
    'The team library did not record a role change (HTTP 503); the next Members page view records it.',
  ]);
  assert.deepEqual(app.project.named('record_member')[0].p.member, {
    issuer: ISSUER,
    subject: 'github|analyst',
    email: 'analyst@example.test',
    display_name: 'Analyst',
  });
  assert.equal(app.project.named('record_member')[0].p.role, 'viewer');
});

it('Given the team library project, when an administrator removes a member, then the removal answers without waiting for the directory, and a directory failure is logged without the email', async t => {
  const app = await fixture(t, { supabase: {} });
  app.management.user('github|admin', 'admin@example.test');
  app.management.user('github|member', 'member@example.test');
  app.management.organization('org_Acme', 'acme', ['github|admin', 'github|member']);
  const admin = await app.login('github|admin', 'org_Acme');
  let release;
  const held = new Promise(resolve => {
    release = resolve;
  });
  app.project.answer = name =>
    name === 'remove_member'
      ? held.then(() => Response.json({ message: 'down' }, { status: 503 }))
      : null;
  const removed = await app.call('/api/access/members/github%7Cmember', {
    cookie: admin.cookie,
    method: 'DELETE',
  });
  assert.equal(removed.status, 200, 'answered while the directory still holds the record');
  assert.equal(app.management.memberships.get('org_Acme').has('github|member'), false);
  assert.deepEqual(app.project.named('remove_member')[0].p, {
    organization_id: 'org_Acme',
    member: { issuer: ISSUER, subject: 'github|member' },
    by: { issuer: ISSUER, subject: 'github|admin' },
  });
  assert.deepEqual(app.logged, []);
  release();
  await until(() => app.logged.length > 0, 'the failure log');
  assert.deepEqual(app.logged, [
    'The team library did not record a member removal (HTTP 503); the next Members page view records it.',
  ]);
});

it('Given the team library project, when an administrator views the members, then one sync is sent per changed list, with listed_at and without blocked members, and an accepted invitation makes the next view sync again', async t => {
  const app = await fixture(t, { supabase: {} });
  app.management.user('github|admin', 'admin@example.test', 'Admin');
  app.management.user('github|member', 'member@example.test', 'Member');
  app.management.user('github|candidate', 'candidate@example.test', 'Candidate');
  app.management.organization('org_Acme', 'acme', ['github|admin', 'github|member']);
  const admin = await app.login('github|admin', 'org_Acme'),
    member = await app.login('github|member', 'org_Acme');
  // A removal Auth0 did not confirm leaves the member blocked here.
  app.management.failOnce(
    (method, url) => method === 'DELETE' && url.pathname.endsWith('/members'),
  );
  assert.equal(
    (
      await app.call('/api/access/members/github%7Cmember', {
        cookie: admin.cookie,
        method: 'DELETE',
      })
    ).status,
    503,
  );
  assert.equal((await app.call('/auth/session', { cookie: member.cookie })).status, 401);
  const before = Date.now();
  for (let view = 0; view < 2; view++)
    assert.equal((await app.call('/api/access', { cookie: admin.cookie })).status, 200);
  await until(() => app.project.named('sync_members').length > 0, 'the sync');
  const [sync] = app.project.named('sync_members');
  assert.equal(app.project.named('sync_members').length, 1, 'an unchanged list is not sent again');
  assert.ok(sync.p.listed_at >= before && sync.p.listed_at <= Date.now());
  assert.deepEqual(sync.p.organization, { id: 'org_Acme', slug: 'acme', name: 'acme' });
  assert.deepEqual(sync.p.by, { issuer: ISSUER, subject: 'github|admin' });
  assert.deepEqual(sync.p.members, [
    {
      issuer: ISSUER,
      subject: 'github|admin',
      email: 'admin@example.test',
      display_name: 'Admin',
      role: 'administrator',
    },
  ]);
  assert.equal(app.project.named('remove_member').length, 0);
  // A new member joins only through an invitation.
  assert.equal(
    (await app.invite(admin.cookie, { email: 'candidate@example.test', role: 'viewer' })).status,
    201,
  );
  const candidate = await app.personal('github|candidate', {
    email: 'candidate@example.test',
    email_verified: true,
  });
  assert.equal(
    (await app.accept(candidate, app.mail.token('candidate@example.test'))).body.status,
    'accepted',
  );
  assert.equal((await app.call('/api/access', { cookie: admin.cookie })).status, 200);
  await until(() => app.project.named('sync_members').length === 2, 'the second sync');
  assert.deepEqual(
    app.project
      .named('sync_members')[1]
      .p.members.map(value => value.subject)
      .sort(),
    ['github|admin', 'github|candidate'],
  );
});

it('Given supabaseDirectory false, or no secret key, when organizations and members change, then nothing is sent to the directory', async t => {
  for (const supabase of [{ directory: false }, { project: false }]) {
    const app = await fixture(t, { supabase });
    app.management.user('github|creator');
    app.management.user('github|admin');
    app.management.user('github|member');
    app.management.organization('org_Acme', 'acme', ['github|admin', 'github|member']);
    const personal = await app.login('github|creator');
    assert.equal(
      (
        await app.call('/auth/organizations', {
          cookie: personal.cookie,
          method: 'POST',
          json: { name: 'Quiet Team', idempotencyKey: crypto.randomUUID() },
        })
      ).status,
      201,
    );
    const admin = await app.login('github|admin', 'org_Acme');
    assert.equal((await app.call('/api/access', { cookie: admin.cookie })).status, 200);
    for (const [route, method, json] of [
      ['/api/access/members', 'POST', { subject: 'github|member', role: 'viewer' }],
      ['/api/access/members/github%7Cmember', 'DELETE'],
    ])
      assert.equal((await app.call(route, { cookie: admin.cookie, method, json })).status, 200);
    await app.restart();
    assert.deepEqual(app.project.requests, [], JSON.stringify(supabase));
    assert.deepEqual(app.logged, []);
  }
});

describe('Feature: administrators invite members by email and the invitee joins after signing in', () => {
  const INVALID = 'This invitation is no longer valid. Ask your administrator to send a new one.';
  /** Acme with the administrator github|admin and the viewer-to-be github|member, both signed in. */
  async function acme(t, options) {
    const app = await fixture(t, options);
    app.management.user('github|admin');
    app.management.user('github|member');
    app.management.user('github|invitee');
    app.management.organization('org_Acme', 'acme', ['github|admin', 'github|member']);
    const admin = await app.login('github|admin', 'org_Acme'),
      member = await app.login('github|member', 'org_Acme');
    return { app, admin, member };
  }

  it('Scenario: Given an administrator invites an address, when the invitee signs in with that verified email and accepts, then Auth0 makes them a member, the organization sign-in opens with the invited role, and the used link works for nobody else', async t => {
    const { app, admin } = await acme(t);
    const invited = await app.invite(admin.cookie, {
      email: 'Invitee@Example.test',
      role: 'analyst',
    });
    assert.equal(invited.status, 201);
    assert.equal(invited.body.invitation.email, 'invitee@example.test');
    assert.equal(invited.body.invitation.status, 'pending');
    assert.equal(app.mail.sent.length, 1);
    assert.equal(app.mail.sent[0].from, 'Threatlint <support@threatlint.dev>');
    assert.equal(app.mail.sent[0].subject, 'Threatlint: Invitation to join acme');
    assert.equal(
      app.mail.link('invitee@example.test').startsWith(`${app.origin()}/invite#t=`),
      true,
    );
    const listed = await app.call('/api/access/invitations', { cookie: admin.cookie });
    assert.deepEqual(
      listed.body.invitations.map(value => [value.email, value.role, value.status]),
      [['invitee@example.test', 'analyst', 'pending']],
    );
    const page = await app.call('/invite');
    assert.equal(page.status, 200);
    assert.match(page.body, /<html/i);
    const invitee = await app.personal('github|invitee', {
      email: 'invitee@example.test',
      email_verified: true,
    });
    assert.equal(app.management.memberships.get('org_Acme').has('github|invitee'), false);
    const token = app.mail.token('invitee@example.test');
    const accepted = await app.accept(invitee, token);
    assert.equal(accepted.status, 200);
    assert.equal(accepted.body.status, 'accepted');
    assert.equal(accepted.body.company.organizationId, 'org_Acme');
    assert.equal(app.management.memberships.get('org_Acme').has('github|invitee'), true);
    assert.equal(
      (await app.call('/auth/session', { cookie: invitee.cookie })).body.user.company,
      undefined,
      'accepting never switches the profile',
    );
    const company = await app.login('github|invitee', 'org_Acme');
    assert.equal(company.status, 200);
    assert.equal(company.body.role, 'analyst');
    assert.equal((await app.accept(invitee, token)).body.status, 'accepted', 'a retry is harmless');
    const other = await app.personal('github|other', {
      email: 'invitee@example.test',
      email_verified: true,
    });
    const reused = await app.accept(other, token);
    assert.equal(reused.status, 410);
    assert.equal(reused.body.error, INVALID);
    assert.deepEqual(
      (await app.call('/api/access/invitations', { cookie: admin.cookie })).body.invitations,
      [],
    );
  });

  it('Scenario: Given an invitee whose account reports another email, when they accept, then nothing is granted until an administrator approves that exact account, and a member who is not an administrator cannot approve it', async t => {
    const { app, admin, member } = await acme(t);
    assert.equal(
      (await app.invite(admin.cookie, { email: 'work@example.test', role: 'viewer' })).status,
      201,
    );
    const invitee = await app.personal('github|invitee', {
      email: 'personal@example.test',
      email_verified: true,
    });
    const held = await app.accept(invitee, app.mail.token('work@example.test'));
    assert.equal(held.status, 200);
    assert.deepEqual(held.body, { status: 'awaiting_approval' });
    assert.equal(app.management.memberships.get('org_Acme').has('github|invitee'), false);
    assert.equal((await app.login('github|invitee', 'org_Acme')).status, 403);
    const [waiting] = (await app.call('/api/access/invitations', { cookie: admin.cookie })).body
      .invitations;
    assert.equal(waiting.status, 'awaiting_approval');
    assert.deepEqual(
      [waiting.claimedBy.subject, waiting.claimedBy.provider, waiting.claimedBy.email],
      ['github|invitee', 'github', 'personal@example.test'],
    );
    const approve = (cookie, subject) =>
      app.call(`/api/access/invitations/${waiting.id}/approve`, {
        cookie,
        method: 'POST',
        json: { subject },
      });
    assert.equal(
      (await app.call('/api/access/invitations', { cookie: member.cookie })).status,
      403,
    );
    assert.equal((await approve(member.cookie, 'github|invitee')).status, 403);
    assert.equal((await approve(admin.cookie, 'github|someone-else')).status, 409);
    const approved = await approve(admin.cookie, 'github|invitee');
    assert.equal(approved.status, 200);
    assert.equal(approved.body.invitation.status, 'accepted');
    assert.equal(app.management.memberships.get('org_Acme').has('github|invitee'), true);
    const company = await app.login('github|invitee', 'org_Acme');
    assert.equal(company.status, 200);
    assert.equal(company.body.role, 'viewer');
  });

  it('Scenario: Given an administrator invitation, when the invitee accepts with the invited verified email, then it still waits for approval, and a declined claim grants nothing', async t => {
    const { app, admin } = await acme(t);
    assert.equal(
      (await app.invite(admin.cookie, { email: 'boss@example.test', role: 'administrator' }))
        .status,
      201,
    );
    const invitee = await app.personal('github|invitee', {
      email: 'boss@example.test',
      email_verified: true,
    });
    assert.deepEqual((await app.accept(invitee, app.mail.token('boss@example.test'))).body, {
      status: 'awaiting_approval',
    });
    const [waiting] = (await app.call('/api/access/invitations', { cookie: admin.cookie })).body
      .invitations;
    const declined = await app.call(`/api/access/invitations/${waiting.id}/decline`, {
      cookie: admin.cookie,
      method: 'POST',
      json: { subject: 'github|invitee' },
    });
    assert.equal(declined.status, 200);
    assert.equal(declined.body.invitation.status, 'declined');
    assert.equal(app.management.memberships.get('org_Acme').has('github|invitee'), false);
    assert.equal((await app.accept(invitee, app.mail.token('boss@example.test'))).status, 410);
  });

  it('Scenario: Given invitation links that are unknown, revoked or replaced by a resend, when they are accepted, then each gets the same answer and only the newest link works', async t => {
    const { app, admin } = await acme(t);
    const invitee = await app.personal('github|invitee', {
      email: 'invitee@example.test',
      email_verified: true,
    });
    for (const token of ['A'.repeat(43), 'short', 42]) {
      const refused = await app.accept(invitee, token);
      assert.equal(refused.status, 410);
      assert.equal(refused.body.error, INVALID);
    }
    assert.equal((await app.accept(invitee, 'A'.repeat(43), { extra: true })).status, 400);
    const first = (await app.invite(admin.cookie, { email: 'invitee@example.test' })).body
      .invitation;
    assert.equal(first.role, 'viewer');
    const old = app.mail.token('invitee@example.test');
    assert.equal(
      (await app.invite(admin.cookie, { email: 'invitee@example.test' })).status,
      409,
      'one open invitation per address',
    );
    const resent = await app.call(`/api/access/invitations/${first.id}/resend`, {
      cookie: admin.cookie,
      method: 'POST',
    });
    assert.equal(resent.status, 200);
    assert.equal(app.mail.sent.length, 2);
    const newest = app.mail.token('invitee@example.test');
    assert.notEqual(newest, old);
    assert.equal((await app.accept(invitee, old)).body.error, INVALID);
    const revoked = await app.call(`/api/access/invitations/${first.id}`, {
      cookie: admin.cookie,
      method: 'DELETE',
    });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.body.invitation.status, 'revoked');
    assert.equal((await app.accept(invitee, newest)).body.error, INVALID);
    assert.equal(app.management.memberships.get('org_Acme').has('github|invitee'), false);
  });

  it("Scenario: Given a link, when it is posted without a sign-in, from another identity's session or from an organization session, then it is refused before UserInfo is asked and nothing changes", async t => {
    const { app, admin, member } = await acme(t);
    await app.invite(admin.cookie, { email: 'invitee@example.test' });
    const token = app.mail.token('invitee@example.test');
    const invitee = await app.personal('github|invitee', {
      email: 'invitee@example.test',
      email_verified: true,
    });
    const someone = await app.personal('github|someone');
    const userInfo = () => app.provider.requests.filter(url => url.endsWith('/userinfo')).length;
    const before = userInfo();
    assert.equal((await app.accept({ ...invitee, cookie: undefined }, token)).status, 401);
    for (const cookie of [someone.cookie, member.cookie])
      assert.deepEqual((await app.accept({ ...invitee, cookie }, token)).body, {
        error: 'Sign in again to accept this invitation.',
        code: 'invitation_sign_in_again',
      });
    const changed = await app.call('/auth/invitations/accept', {
      cookie: invitee.cookie,
      method: 'POST',
      headers: {
        Authorization: invitee.bearer(),
        'X-Threatlint-Profile': someone.body.user.id,
      },
      json: { token },
    });
    assert.equal(changed.status, 409);
    assert.deepEqual(changed.body, {
      error: 'Your active profile changed. Reload this page.',
      code: 'profile_changed',
    });
    assert.equal(
      (
        await app.call('/auth/invitations/accept', {
          cookie: invitee.cookie,
          method: 'POST',
          json: { token },
        })
      ).status,
      401,
      'the Bearer token is required',
    );
    assert.equal(userInfo(), before);
    assert.equal(app.management.memberships.get('org_Acme').has('github|invitee'), false);
    assert.equal((await app.accept(invitee, token)).body.status, 'accepted');
  });

  it('Scenario: Given a member removed through Roles & access, when an administrator invites them again, then their own verified acceptance only waits for approval, and approving it restores them', async t => {
    const { app, admin, member } = await acme(t);
    const removed = await app.call('/api/access/members/github%7Cmember', {
      cookie: admin.cookie,
      method: 'DELETE',
    });
    assert.equal(removed.status, 200);
    assert.equal(app.management.memberships.get('org_Acme').has('github|member'), false);
    // Not a member any more, so the member route cannot bring them back: only an invitation can.
    assert.equal(
      (
        await app.call('/api/access/members', {
          cookie: admin.cookie,
          method: 'POST',
          json: { subject: 'github|member', role: 'viewer' },
        })
      ).status,
      404,
    );
    assert.equal(
      (await app.invite(admin.cookie, { email: 'member@example.test', role: 'analyst' })).status,
      201,
    );
    const returning = await app.personal('github|member', {
      email: 'member@example.test',
      email_verified: true,
    });
    assert.deepEqual((await app.accept(returning, app.mail.token('member@example.test'))).body, {
      status: 'awaiting_approval',
    });
    assert.equal(app.management.memberships.get('org_Acme').has('github|member'), false);
    assert.equal((await app.login('github|member', 'org_Acme')).status, 403);
    const [waiting] = (await app.call('/api/access/invitations', { cookie: admin.cookie })).body
      .invitations;
    assert.equal(waiting.claimedBy.previouslyRemoved, true);
    const approved = await app.call(`/api/access/invitations/${waiting.id}/approve`, {
      cookie: admin.cookie,
      method: 'POST',
      json: { subject: 'github|member' },
    });
    assert.equal(approved.status, 200);
    assert.equal(app.management.memberships.get('org_Acme').has('github|member'), true);
    const restored = await app.login('github|member', 'org_Acme');
    assert.equal(restored.status, 200);
    assert.equal(restored.body.role, 'analyst');
    assert.equal(restored.body.user.id, member.body.user.id, 'the same company profile returns');
  });

  it('Scenario: Given a member who is not an administrator, when they resend, revoke or decline an invitation, then each is refused with 403 and the invitations are unchanged', async t => {
    const { app, admin, member } = await acme(t);
    await app.invite(admin.cookie, { email: 'invitee@example.test' });
    await app.invite(admin.cookie, { email: 'work@example.test' });
    const invitee = await app.personal('github|invitee', {
      email: 'personal@example.test',
      email_verified: true,
    });
    await app.accept(invitee, app.mail.token('work@example.test'));
    const list = async () =>
      (await app.call('/api/access/invitations', { cookie: admin.cookie })).body.invitations;
    const before = await list();
    const [held, pending] = before;
    assert.deepEqual([held.status, pending.status], ['awaiting_approval', 'pending']);
    for (const [route, method, json] of [
      [`/api/access/invitations/${pending.id}/resend`, 'POST', undefined],
      [`/api/access/invitations/${pending.id}`, 'DELETE', undefined],
      [`/api/access/invitations/${held.id}/decline`, 'POST', { subject: 'github|invitee' }],
    ]) {
      const refused = await app.call(route, { cookie: member.cookie, method, json });
      assert.equal(refused.status, 403, route);
    }
    assert.deepEqual(await list(), before);
    assert.equal(app.mail.sent.length, 2);
  });

  it('Scenario: Given an administrator who spent 100 invitation-manage requests, when they revoke, approve or decline again, then each answers 429 with Retry-After 900', async t => {
    const { app, admin } = await acme(t);
    const unknown = `/api/access/invitations/${crypto.randomUUID()}`;
    for (let index = 0; index < 100; index++)
      assert.equal(
        (await app.call(unknown, { cookie: admin.cookie, method: 'DELETE' })).status,
        404,
      );
    for (const [route, method, json] of [
      [unknown, 'DELETE', undefined],
      [`${unknown}/approve`, 'POST', { subject: 'github|invitee' }],
      [`${unknown}/decline`, 'POST', { subject: 'github|invitee' }],
    ]) {
      const refused = await app.call(route, { cookie: admin.cookie, method, json });
      assert.equal(refused.status, 429, route);
      assert.equal(refused.retryAfter, '900', route);
      assert.equal(refused.body.error, 'Too many invitation requests. Try again later.', route);
    }
  });

  it('Scenario: Given an organization that sent 20 invitation emails today, when it sends another, then the answer is 429 with the daily-limit message and a Retry-After in seconds', async t => {
    const { app, admin } = await acme(t);
    for (let index = 0; index < 20; index++)
      assert.equal(
        (await app.invite(admin.cookie, { email: `user${index}@example.test` })).status,
        201,
      );
    const refused = await app.invite(admin.cookie, { email: 'late@example.test' });
    assert.equal(refused.status, 429);
    assert.equal(
      refused.body.error,
      'This organization sent 20 invitations in the last 24 hours. Try again later.',
    );
    assert.match(refused.retryAfter, /^\d+$/);
    assert.ok(Number(refused.retryAfter) >= 1 && Number(refused.retryAfter) <= 3600);
    assert.equal(app.mail.sent.length, 20);
  });

  it('Scenario: Given no mail provider, or one that fails, when an administrator invites, then the answer is 503 "The invitation email could not be sent. Try again later." and no invitation is kept', async t => {
    const unconfigured = await acme(t, { mailer: false });
    const refused = await unconfigured.app.invite(unconfigured.admin.cookie, {
      email: 'invitee@example.test',
    });
    assert.equal(refused.status, 503);
    assert.deepEqual(refused.body, {
      error: 'The invitation email could not be sent. Try again later.',
      code: 'invitation_email_unavailable',
    });
    const { app, admin } = await acme(t);
    app.mail.fail();
    const failed = await app.invite(admin.cookie, { email: 'invitee@example.test' });
    assert.equal(failed.status, 503);
    assert.equal(failed.body.code, 'invitation_email_unavailable');
    assert.deepEqual(
      (await app.call('/api/access/invitations', { cookie: admin.cookie })).body.invitations,
      [],
    );
    assert.equal(
      (await app.invite(admin.cookie, { email: 'invitee@example.test' })).status,
      201,
      'nothing is left behind that blocks a new attempt',
    );
  });
});
