'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const WebSocket = require('ws');
const { createWorkbench } = require('../server.js');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { fakeGateway, ORIGIN, ACME } = require('./helpers/organization-gateway.cjs');
const { untilTurns } = require('./helpers/wait.cjs');

async function start(directory, options = {}) {
  const workbench = createWorkbench({ storageDir: directory, ...options });
  await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${workbench.server.address().port}`;
  async function call(route, { method = 'GET', json } = {}) {
    const response = await fetch(`${base}${route}`, {
      method,
      headers: {
        Origin: base,
        ...(json === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(json === undefined ? {} : { body: JSON.stringify(json) }),
    });
    const text = await response.text();
    let body = text;
    try {
      body = JSON.parse(text);
    } catch {
      /* local HTML */
    }
    return { status: response.status, body };
  }
  return { workbench, call, base };
}

it('keeps the desktop Workbench usable without Auth0 login and persists separate local user stores', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-compat-'));
  const firstDir = path.join(root, 'local-user-a'),
    secondDir = path.join(root, 'local-user-b');
  const first = await start(firstDir),
    second = await start(secondDir);
  let restarted;
  try {
    assert.equal((await first.call('/')).status, 200);
    assert.match((await first.call('/')).body, /id="view-workbench"/);
    assert.equal((await first.call('/api/agents')).status, 200);
    const firstPreferences = {
      provider: 'codex',
      models: { codex: 'local-a' },
      codexDaybreak: false,
      bedrockRegion: '',
      lmstudioUrl: 'http://localhost:1234/v1',
    };
    const secondPreferences = {
      ...firstPreferences,
      provider: 'lmstudio',
      models: { lmstudio: 'local-b' },
    };
    assert.equal(
      (await first.call('/api/model-preferences', { method: 'PUT', json: firstPreferences }))
        .status,
      200,
    );
    assert.deepEqual((await second.call('/api/model-preferences')).body, { preferences: null });
    assert.equal(
      (await second.call('/api/model-preferences', { method: 'PUT', json: secondPreferences }))
        .status,
      200,
    );
    const repo = path.join(firstDir, 'source');
    fs.mkdirSync(repo);
    const session = await first.call('/api/session/local', {
      method: 'POST',
      json: { repoPath: repo },
    });
    assert.equal(session.status, 200);
    assert.equal((await second.call(`/api/session/${session.body.sessionId}`)).status, 404);
    const ws = await new Promise((resolve, reject) => {
      const socket = new WebSocket(first.base.replace('http:', 'ws:'), { origin: first.base });
      socket.once('open', () => resolve(socket));
      socket.once('error', reject);
    });
    try {
      const replay = new Promise(resolve => ws.once('message', raw => resolve(JSON.parse(raw))));
      ws.send(JSON.stringify({ action: 'avit_batch_attach' }));
      assert.equal((await replay).type, 'avit_batch_replay');
    } finally {
      ws.terminate();
    }
    await first.workbench.close();
    restarted = await start(firstDir);
    assert.deepEqual(
      (await restarted.call('/api/model-preferences')).body.preferences,
      firstPreferences,
    );
    assert.deepEqual(
      (await second.call('/api/model-preferences')).body.preferences,
      secondPreferences,
    );
    assert.equal((await restarted.call(`/api/session/${session.body.sessionId}`)).status, 200);
    for (const directory of [firstDir, secondDir]) {
      assert.equal(fs.existsSync(path.join(directory, 'identities.json')), false);
      assert.equal(fs.existsSync(path.join(directory, 'accounts.json')), false);
      assert.equal(fs.existsSync(path.join(directory, 'organization-sign-in.json')), false);
    }
    // Without the desktop's sign-in integration (npm start) it is off, and access stays local.
    assert.deepEqual((await second.call('/api/organization-sign-in')).body, {
      configured: false,
      state: 'off',
    });
    assert.equal((await second.call('/api/access')).body.local, true);
  } finally {
    await restarted?.workbench.close();
    if (first.workbench.server.listening) await first.workbench.close();
    await second.workbench.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

it('lets the desktop Workbench sign in to Threatlint on the web and open an organization, keeping the sign-in only once it is made', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-compat-'));
  const previous = process.env.THREATLINT_GATEWAY_URL;
  process.env.THREATLINT_GATEWAY_URL = ORIGIN;
  t.after(() => {
    if (previous === undefined) delete process.env.THREATLINT_GATEWAY_URL;
    else process.env.THREATLINT_GATEWAY_URL = previous;
    fs.rmSync(directory, { recursive: true, force: true });
  });
  const auth0 = createAuth0Fixture();
  const gateway = fakeGateway({ auth0 });
  const opened = [];
  const desktop = await start(directory, {
    integrations: {
      organizationSignIn: {
        openUrl: async url => {
          opened.push(url);
        },
        fetchImpl: gateway.fetch,
      },
    },
  });
  t.after(() => desktop.workbench.close());
  const file = path.join(directory, 'organization-sign-in.json');
  /** The person signs in at the last authorize URL; the status is read until it settles. */
  async function signIn(route, json) {
    assert.equal((await desktop.call(route, { method: 'POST', json })).body.state, 'pending');
    await fetch(auth0.authorize(opened.at(-1), { subject: 'oauth2|example|alice' }));
    return untilTurns(async () => {
      const status = (await desktop.call('/api/organization-sign-in')).body;
      return status.state !== 'pending' && status;
    }, 'the sign-in to settle');
  }
  const before = (await desktop.call('/api/organization-sign-in')).body;
  assert.equal(before.configured, true);
  assert.equal(before.state, 'signed_out');
  assert.equal(fs.existsSync(file), false);
  assert.equal((await desktop.call('/api/access')).body.local, true);
  const personal = await signIn('/api/organization-sign-in/start', { provider: 'github' });
  assert.equal(personal.state, 'signed_in');
  assert.equal(personal.company, null);
  assert.equal(fs.existsSync(file), true);
  // A personal sign-in keeps the local access answer and library.
  assert.equal((await desktop.call('/api/access')).body.local, true);
  const listed = (await desktop.call('/api/organization-sign-in/organizations')).body;
  assert.deepEqual(listed.organizations, [ACME]);
  const organization = await signIn('/api/organization-sign-in/organization', {
    organizationId: ACME.organizationId,
  });
  assert.deepEqual(organization.company, { slug: 'acme', name: 'Acme' });
  // Members, invitations and the library now come from the gateway, as the organization's member.
  const access = (await desktop.call('/api/access/invitations')).body;
  assert.equal(access.path, '/api/access/invitations');
  const library = (await desktop.call('/api/library/reports')).body;
  assert.equal(library.company, 'acme');
  const call = gateway.calls.find(item => item.name === 'library');
  assert.equal(call.headers['x-threatlint-profile'], gateway.sessions.get(call.token).user.id);
  const text = JSON.stringify(organization);
  for (const token of gateway.sessions.keys()) assert.equal(text.includes(token), false);
  const out = (await desktop.call('/api/organization-sign-in/sign-out', { method: 'POST' })).body;
  assert.equal(out.state, 'signed_out');
  assert.equal((await desktop.call('/api/access')).body.local, true);
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).session, null);
  assert.equal(fs.existsSync(path.join(directory, 'identities.json')), false);
});
