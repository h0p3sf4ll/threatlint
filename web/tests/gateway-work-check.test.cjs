'use strict';

/**
 * Feature: once a minute the web gateway stops the running work of a member who may only view now, and
 * leaves the worker of a viewer who only reads alone. The app and its worker manager are the real ones;
 * a small HTTP server stands in for each worker, and says of itself whether work runs in it.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { createWebApp } = require('../web-server.cjs');
const { createProfileWorkers } = require('../lib/profile-workers.cjs');
const { viewerText } = require('../lib/permissions.cjs');
const { ROLE_CLAIM } = require('../lib/rbac.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');

const ACME = { slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' };
const MINUTE = 60_000;

const listen = (server, port = 0) =>
  new Promise(resolve => server.listen(port, '127.0.0.1', () => resolve(server.address().port)));
const shut = server => {
  server.closeAllConnections();
  return new Promise(resolve => server.close(resolve));
};

async function gateway(t) {
  t.mock.timers.enable({ apis: ['setInterval'] });
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-work-check-'));
  const provider = createAuth0Fixture();
  const state = { working: false, started: 0, stopped: 0, probed: 0 };
  const workers = createProfileWorkers({
    directory: path.join(directory, 'profiles'),
    mode: 'process',
    sweepIntervalMs: 0,
    startWorker: async () => {
      state.started += 1;
      let alive = true;
      const server = http.createServer((req, res) => {
        res.setHeader('Content-Type', 'application/json');
        if (req.url !== '/internal/activity') return res.end('{"ok":true}');
        state.probed += 1;
        return res.end(JSON.stringify({ busy: state.working, working: state.working }));
      });
      const port = await listen(server);
      return {
        port,
        workerPort: port,
        token: 'internal-worker-token',
        alive: () => alive,
        stop: async () => {
          state.stopped += alive ? 1 : 0;
          alive = false;
          await shut(server);
        },
      };
    },
  });
  const reserved = http.createServer();
  const port = await listen(reserved);
  await shut(reserved);
  const origin = `http://127.0.0.1:${port}`;
  const web = createWebApp({
    directory: path.join(directory, 'gateway'),
    origin,
    workers,
    mode: 'process',
    companies: [ACME],
    auth0: provider.configuration,
    auth0Fetch: provider.fetch,
    adminSubjects: ['github|bootstrap'],
  });
  await listen(web.server, port);
  t.after(async () => {
    await web.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  /** Signs mona in with the role her identity has now, and answers how she reads. */
  async function signIn(role) {
    const token = provider.issue({
      subject: 'github|mona',
      claims: { org_id: ACME.auth0OrganizationId, [ROLE_CLAIM]: [role] },
    });
    const signed = await fetch(`${origin}/auth/session`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: origin,
        'Content-Type': 'application/json',
        Connection: 'close',
      },
      body: '{}',
    });
    const Cookie = signed.headers.get('set-cookie').split(';')[0];
    return async (route = '/api/metrics/overview') => {
      const response = await fetch(`${origin}${route}`, {
        headers: { Cookie, Connection: 'close' },
      });
      assert.equal(response.status, 200, route);
      return response.json();
    };
  }
  /** One minute passes, and the check it starts has ended. */
  async function minute() {
    t.mock.timers.tick(MINUTE);
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  return { state, signIn, minute };
}

describe('Feature: the minute check of the web gateway', () => {
  it('Scenario: Given a viewer who only reads, when several checks pass, then they keep the same worker, and the page gets the sentence it shows them', async t => {
    const { state, signIn, minute } = await gateway(t);
    const read = await signIn('viewer');
    for (let check = 1; check <= 3; check += 1) {
      await read();
      await minute();
      assert.equal(state.probed, check, 'the check asked the worker');
    }
    await read();
    assert.deepEqual([state.started, state.stopped], [1, 0]);
    assert.equal((await read('/auth/session')).explanation, viewerText('Acme'));
  });

  it('Scenario: Given an analyst whose work runs, when their identity says viewer at the next sign-in, then the next check stops that work, and they read on', async t => {
    const { state, signIn, minute } = await gateway(t);
    const analyst = await signIn('analyst');
    await analyst();
    assert.equal('explanation' in (await analyst('/auth/session')), false);
    state.working = true;
    await minute();
    assert.equal(state.stopped, 0, 'an analyst works on');
    const viewer = await signIn('viewer');
    assert.equal(state.stopped, 0);
    await minute();
    assert.equal(state.stopped, 1);
    state.working = false;
    await viewer();
    assert.equal(state.started, 2);
  });
});
