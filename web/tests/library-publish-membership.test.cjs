'use strict';

/**
 * Background library syncs (periodic and before an idle worker is retired) publish into a company's
 * shared library only for a current member of that company, end to end through the hosted gateway
 * (web-server.cjs): real Auth0 SDK verification against the loopback fixture, the in-memory Auth0
 * Management fixture for organization membership, the file library, and fake profile workers on
 * loopback that serve the worker-internal library endpoints. Nothing leaves the machine.
 */
const { describe, it, mock } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { createWebApp } = require('../web-server.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { createManagementFixture } = require('./helpers/auth0-management.cjs');
const { startLibraryWorker } = require('./helpers/library-worker.cjs');
const { publishedReport, files } = require('./helpers/library-conformance.cjs');

const ORGANIZATION = 'org_Contoso';
const SCOPE = `org:${ORGANIZATION}`;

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

/**
 * A gateway whose company membership comes from the Management fixture, with Alice and Mallory
 * signed in to Contoso and each with a running library worker (a fake profile runtime whose
 * leaseIfReady() answers with the member's session user, as the real one does). Date is mocked from
 * now on, after sign-in, so that the 5 s membership cache can expire without waiting.
 */
async function contoso(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-publish-membership-'));
  const provider = createAuth0Fixture(),
    management = createManagementFixture();
  const running = new Map();
  const workers = {
    async acquire() {
      throw Object.assign(new Error('No worker in this test'), { status: 503 });
    },
    leaseIfReady(id) {
      const entry = running.get(id);
      return entry ? { worker: entry.worker, user: entry.user, release() {} } : null;
    },
    runningIds: () => [...running.keys()],
    async close() {},
  };
  const bound = await boundPort();
  const origin = `http://127.0.0.1:${bound.port}`;
  let web;
  t.after(async () => {
    mock.timers.reset();
    await web?.close();
    await bound.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  for (const subject of ['github|alice', 'github|mallory']) management.user(subject);
  management.organization(ORGANIZATION, 'contoso', ['github|alice', 'github|mallory']);
  web = createWebApp({
    directory,
    origin,
    mode: 'process',
    companies: [],
    workers,
    adminSubjects: ['github|boss'],
    auth0: provider.configuration,
    auth0Fetch: provider.fetch,
    auth0Management: management.options,
    auth0ManagementFetch: management.fetch,
    librarySync: { throttleMs: 0, intervalMs: 0 },
  });
  await bound.serveOn(web.server);

  async function login(subject) {
    const token = provider.issue({
      subject,
      email: `${subject.replace(/[^a-z]/g, '')}@example.test`,
      displayName: subject.split('|')[1],
      claims: { org_id: ORGANIZATION },
    });
    const response = await fetch(`${origin}/auth/session`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, Origin: origin, Connection: 'close' },
    });
    const body = await response.json();
    assert.equal(response.status, 200, `sign-in for ${subject}: ${JSON.stringify(body)}`);
    const cookie = response.headers.get('set-cookie').split(';')[0];
    const worker = await startLibraryWorker(t);
    running.set(body.user.id, { worker: worker.worker, user: body.user });
    return { user: body.user, cookie, worker };
  }
  const alice = await login('github|alice'),
    mallory = await login('github|mallory');
  mock.timers.enable({ apis: ['Date'], now: Date.now() });

  /** The report ids the library holds for member, in Contoso's scope. */
  const published = async member => [...(await web.library.versions(SCOPE, member.user.id)).keys()];
  /** Whether member's session cookie still signs them in. */
  const signedIn = member => !!web.auth.authenticate({ headers: { cookie: member.cookie } });
  /** Removes subject from Contoso in Auth0 only; Threatlint's own member list is not touched. */
  const offboard = subject => management.memberships.get(ORGANIZATION).delete(subject);
  /** Lets every cached membership check expire. */
  const later = () => mock.timers.tick(5000);
  return { web, origin, alice, mallory, published, signedIn, offboard, later };
}

describe('Feature: a member who lost the organization publishes nothing more into its shared library', () => {
  it("Scenario: Given Alice and Mallory publishing through periodic syncs when Mallory is removed from Contoso in Auth0 only then the next periodic sync publishes Alice's new report but nothing of Mallory's, and revokes her sessions", async t => {
    const { web, alice, mallory, published, signedIn, offboard, later } = await contoso(t);
    const first = publishedReport({ title: 'Checkout review' }),
      genuine = publishedReport({ title: 'Mallory review before offboarding' });
    alice.worker.publish(first, files());
    mallory.worker.publish(genuine, files());
    await web.librarySync.syncRunning();
    assert.deepEqual(await published(alice), [first.id]);
    assert.deepEqual(await published(mallory), [genuine.id], 'a current member publishes');

    offboard('github|mallory');
    later();
    const fabricated = publishedReport({ title: 'Fabricated finding' }),
      second = publishedReport({ title: 'Payments review' });
    mallory.worker.publish(fabricated, files());
    alice.worker.publish(second, files());
    await web.librarySync.syncRunning();

    assert.deepEqual((await published(alice)).sort(), [first.id, second.id].sort());
    assert.deepEqual(await published(mallory), [genuine.id], "nothing new of Mallory's");
    assert.deepEqual(
      mallory.worker.fetched(),
      [
        `/internal/library/report/${genuine.id}`,
        `/internal/library/report/${genuine.id}/md`,
        `/internal/library/report/${genuine.id}/pdf`,
      ],
      'her worker was not even asked for the new report',
    );
    assert.equal(signedIn(mallory), false, 'her sessions were revoked, as on a request');
    assert.equal(signedIn(alice), true);
  });

  it('Scenario: Given Mallory removed from Contoso in Auth0 and her sessions already revoked by her next request when a periodic sync and the sync before her worker is retired run then neither publishes anything', async t => {
    const { web, origin, mallory, published, signedIn, offboard, later } = await contoso(t);
    offboard('github|mallory');
    later();
    const refused = await fetch(`${origin}/api/library/reports`, {
      headers: { Cookie: mallory.cookie, Connection: 'close' },
    });
    await refused.arrayBuffer();
    assert.equal(refused.status, 401);
    assert.equal(signedIn(mallory), false);

    const fabricated = publishedReport({ title: 'Fabricated finding' });
    mallory.worker.publish(fabricated, files());
    await web.librarySync.syncRunning();
    later();
    await web.librarySync.beforeRetire(mallory.user, mallory.worker.worker);
    assert.deepEqual(await published(mallory), []);
    assert.deepEqual(mallory.worker.fetched(), []);
  });
});
