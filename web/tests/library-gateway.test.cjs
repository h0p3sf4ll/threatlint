'use strict';

/**
 * The shared report library through the hosted gateway (web-server.cjs), end to end: real Auth0 SDK
 * verification against the loopback fixture, real company scopes and roles, the file library, and fake
 * profile workers on loopback that serve the worker-internal library endpoints. Nothing is started for
 * real and no request leaves the machine.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { execFile } = require('node:child_process');
const { createWebApp } = require('../web-server.cjs');
const { createFileDocuments } = require('../lib/data/documents.cjs');
const { createFileReportLibrary } = require('../lib/data/report-library-file.cjs');
const { ROLE_CLAIM } = require('../lib/rbac.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { startLibraryWorker } = require('./helpers/library-worker.cjs');
const { publishedReport, files, finding } = require('./helpers/library-conformance.cjs');

const ACME = { slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' };
const BETA = { slug: 'beta', name: 'Beta', auth0OrganizationId: 'org_Beta456' };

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
 * A gateway whose profile runtime is fake: acquire() (the proxy) is recorded and answers from a
 * loopback stub; leaseIfReady() and runningIds() serve the library workers started with run(user).
 */
async function startGateway(t, options = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-library-gateway-'));
  const provider = createAuth0Fixture();
  const libraryWorkers = new Map();
  const seen = { acquired: [] };
  const workers = {
    async acquire(user) {
      seen.acquired.push(user.id);
      throw Object.assign(new Error('No worker in this test'), { status: 503 });
    },
    leaseIfReady(id) {
      const entry = libraryWorkers.get(id);
      return entry ? { worker: entry.worker, user: entry.user, release() {} } : null;
    },
    runningIds: () => [...libraryWorkers.keys()],
    async close() {},
  };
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
    companies: [ACME, BETA],
    workers,
    adminSubjects: ['github|boss'],
    auth0: provider.configuration,
    auth0Fetch: provider.fetch,
    auth0Management: { clientId: '', clientSecret: '' },
    librarySync: { throttleMs: 0, intervalMs: 0 },
    ...options,
  });
  await bound.serveOn(web.server);

  async function call(route, { cookie, method = 'GET', headers = {} } = {}) {
    const response = await fetch(`${origin}${route}`, {
      method,
      redirect: 'manual',
      headers: {
        Connection: 'close',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(!['GET', 'HEAD'].includes(method) ? { Origin: origin } : {}),
        ...headers,
      },
    });
    const bytes = Buffer.from(await response.arrayBuffer());
    let body = bytes;
    if ((response.headers.get('content-type') || '').includes('json'))
      body = JSON.parse(bytes.toString('utf8'));
    return { status: response.status, body, headers: response.headers };
  }

  async function login(subject, { company = ACME, role, displayName } = {}) {
    const token = provider.issue({
      subject,
      email: `${subject.replace(/[^a-z]/g, '')}@example.test`,
      displayName: displayName || subject,
      claims: {
        ...(company ? { org_id: company.auth0OrganizationId } : {}),
        ...(role ? { [ROLE_CLAIM]: [role] } : {}),
      },
    });
    const response = await fetch(`${origin}/auth/session`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, Origin: origin, Connection: 'close' },
    });
    const body = await response.json();
    assert.equal(response.status, 200, `sign-in for ${subject}: ${JSON.stringify(body)}`);
    return { user: body.user, cookie: response.headers.get('set-cookie').split(';')[0] };
  }

  /** Starts a library worker for a signed-in member: their worker is now "running". */
  async function run(member) {
    const worker = await startLibraryWorker(t);
    libraryWorkers.set(member.user.id, { worker: worker.worker, user: member.user });
    return worker;
  }

  return { web, origin, call, login, run, seen, directory, libraryWorkers };
}

describe('Feature: members of one company share findings and reports; other companies never see them', () => {
  it('Scenario: Given Alice and Bob in Acme and Carol in Beta each with a report in their running worker when each lists the library then Acme members see both Acme reports with mine true only for their own, and Carol sees only hers', async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice', { displayName: 'Alice Analyst' });
    const bob = await gateway.login('github|bob', { displayName: 'Bob Builder' });
    const carol = await gateway.login('github|carol', { company: BETA, displayName: 'Carol' });
    const aliceReport = publishedReport({
      title: 'Alice review',
      createdAt: 1_700_000_000_000,
      findings: [finding('AR-001', { severity: 'CRITICAL' })],
    });
    const bobReport = publishedReport({
      title: 'Bob import',
      sourceKind: 'scan-import',
      createdAt: 1_700_000_500_000,
      findings: [finding('FP-001', { severity: 'LOW' })],
    });
    const carolReport = publishedReport({ title: 'Carol private review' });
    (await gateway.run(alice)).publish(aliceReport, files());
    (await gateway.run(bob)).publish(bobReport, files());
    (await gateway.run(carol)).publish(carolReport, files());

    // Each member's list first syncs that member's running worker.
    const aliceFirst = await gateway.call('/api/library/reports', { cookie: alice.cookie });
    assert.equal(aliceFirst.status, 200);
    assert.deepEqual(
      aliceFirst.body.reports.map(report => [report.title, report.mine]),
      [['Alice review', true]],
    );
    const bobList = await gateway.call('/api/library/reports', { cookie: bob.cookie });
    assert.deepEqual(
      bobList.body.reports.map(report => [report.title, report.owner.name, report.mine]),
      [
        ['Bob import', 'Bob Builder', true],
        ['Alice review', 'Alice Analyst', false],
      ],
    );
    const aliceView = bobList.body.reports[1];
    assert.equal(aliceView.owner.id, alice.user.id);
    assert.equal(aliceView.previewUrl, `/api/library/reports/${aliceReport.id}`);
    assert.equal(aliceView.sessionId, null);
    const aliceAgain = await gateway.call('/api/library/reports', { cookie: alice.cookie });
    assert.deepEqual(
      aliceAgain.body.reports.map(report => [report.title, report.mine]),
      [
        ['Bob import', false],
        ['Alice review', true],
      ],
    );
    assert.equal(
      aliceAgain.body.reports[1].previewUrl,
      `/api/report/${aliceReport.local.sessionId}/appsec-code-reviewer/1700000000000/json`,
    );

    const findings = await gateway.call('/api/library/findings', { cookie: bob.cookie });
    assert.deepEqual(
      findings.body.findings.map(item => [item.id, item.report.title, item.report.mine]),
      [
        ['AR-001', 'Alice review', false],
        ['FP-001', 'Bob import', true],
      ],
    );
    const mine = await gateway.call('/api/library/findings?mine=1', { cookie: bob.cookie });
    assert.deepEqual(
      mine.body.findings.map(item => item.id),
      ['FP-001'],
    );
    const facets = await gateway.call('/api/library/facets', { cookie: alice.cookie });
    assert.equal(facets.body.reports, 2);
    assert.deepEqual(facets.body.mine, { reports: 1, findings: 1 });

    const carolList = await gateway.call('/api/library/reports', { cookie: carol.cookie });
    assert.deepEqual(
      carolList.body.reports.map(report => [report.title, report.mine]),
      [['Carol private review', true]],
    );
    for (const route of [
      `/api/library/reports/${aliceReport.id}`,
      `/api/library/reports/${aliceReport.id}/md`,
      `/api/library/reports/${aliceReport.id}/pdf`,
    ]) {
      const denied = await gateway.call(route, { cookie: carol.cookie });
      assert.equal(denied.status, 404, route);
      assert.deepEqual(denied.body, { error: 'Report not found in the library' });
    }
    assert.equal(
      (
        await gateway.call(`/api/library/findings?report=${aliceReport.id}`, {
          cookie: carol.cookie,
        })
      ).body.total,
      0,
    );
    assert.deepEqual(gateway.seen.acquired, [], 'no library request reached the worker proxy');
  });

  it("Scenario: Given Alice's published report when Bob reads and downloads it then he gets the reader payload and the files as attachments with the gateway's own types", async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice', { displayName: 'Alice Analyst' });
    const bob = await gateway.login('github|bob');
    const report = publishedReport({ title: 'Checkout "review" / 2026' });
    (await gateway.run(alice)).publish(
      report,
      files({ markdown: '# Checkout review\n', docx: true }),
    );
    await gateway.call('/api/library/reports', { cookie: alice.cookie });

    const reader = await gateway.call(`/api/library/reports/${report.id}`, { cookie: bob.cookie });
    assert.equal(reader.status, 200);
    assert.equal(reader.body.markdown, '# Checkout review\n');
    assert.equal(reader.body.mine, false);
    assert.equal(reader.body.findings.length, 2);
    assert.match(reader.body.findings[0].body, /Body of AR-001/);
    assert.equal(JSON.stringify(reader.body).includes(gateway.directory), false);

    const pdf = await gateway.call(
      `/api/library/reports/${report.id}/pdf?_profile=${bob.user.id}`,
      {
        cookie: bob.cookie,
      },
    );
    assert.equal(pdf.status, 200);
    assert.equal(pdf.headers.get('content-type'), 'application/pdf');
    assert.equal(
      pdf.headers.get('content-disposition'),
      'attachment; filename=Checkout-review-2026.pdf',
    );
    assert.equal(pdf.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(pdf.headers.get('cache-control'), 'no-store');
    assert.equal(pdf.body.toString(), '%PDF-1.7 fixture');
    const md = await gateway.call(`/api/library/reports/${report.id}/md`, { cookie: bob.cookie });
    assert.equal(md.headers.get('content-type'), 'text/markdown; charset=utf-8');
    assert.equal(md.body.toString(), '# Checkout review\n');
    const docx = await gateway.call(`/api/library/reports/${report.id}/docx`, {
      cookie: bob.cookie,
    });
    assert.equal(
      docx.headers.get('content-type'),
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    );
    const other = await gateway.call(`/api/library/reports/${report.id}/html`, {
      cookie: bob.cookie,
    });
    assert.equal(other.status, 404);
    assert.match(other.body.error, /Unknown report format 'html'\. Use md, pdf or docx/);
    const wrongProfile = await gateway.call(
      `/api/library/reports/${report.id}/pdf?_profile=${alice.user.id}`,
      { cookie: bob.cookie },
    );
    assert.equal(wrongProfile.status, 409);
  });

  it('Scenario: Given a member whose worker is not running when the library is listed then nothing is started and the shared reports still answer', async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice');
    const bob = await gateway.login('github|bob');
    const report = publishedReport();
    (await gateway.run(alice)).publish(report, files());
    await gateway.call('/api/library/reports', { cookie: alice.cookie });
    gateway.libraryWorkers.delete(alice.user.id);
    const listed = await gateway.call('/api/library/reports', { cookie: bob.cookie });
    assert.equal(listed.body.total, 1);
    const download = await gateway.call(`/api/library/reports/${report.id}/md`, {
      cookie: bob.cookie,
    });
    assert.equal(download.status, 200);
    assert.deepEqual(gateway.seen.acquired, []);
  });
});

describe('Feature: the owner learns which of their reports were not published', () => {
  it("Scenario: Given Alice's worker with a report the library refuses when Alice and Bob list the library then only Alice's answer names it as unpublished, with its title and reason", async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice', { displayName: 'Alice Analyst' });
    const bob = await gateway.login('github|bob');
    const big = publishedReport({
      title: 'Huge import',
      findings: Array.from({ length: 5001 }, (_, index) => finding(`F-${index}`)),
    });
    const worker = await gateway.run(alice);
    worker.publish(big, files());
    worker.publish(publishedReport({ title: 'Small review' }), files());
    const own = await gateway.call('/api/library/reports', { cookie: alice.cookie });
    assert.equal(own.status, 200);
    assert.deepEqual(
      own.body.reports.map(report => report.title),
      ['Small review'],
    );
    assert.deepEqual(own.body.unpublished, [
      {
        id: big.id,
        title: 'Huge import',
        reason:
          'Not published: the report has 5001 findings; the library accepts at most 5000. It stays in your own Workbench; import the scan in smaller parts to share it.',
      },
    ]);
    const other = await gateway.call('/api/library/reports', { cookie: bob.cookie });
    assert.equal(other.body.total, 1);
    assert.deepEqual(other.body.unpublished, [], "never another member's refusals");
  });

  it('Scenario: Given a member at the report quota when one of their reports is deleted then the next list publishes the waiting report and the notice clears', async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-library-quota-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const library = createFileReportLibrary({
      directory: path.join(root, 'library'),
      quotas: { ownerReports: 1 },
    });
    const gateway = await startGateway(t, { library });
    const alice = await gateway.login('github|alice');
    const first = publishedReport({ title: 'First review' });
    const second = publishedReport({ title: 'Second review' });
    const worker = await gateway.run(alice);
    worker.publish(first, files());
    worker.publish(second, files());
    const full = await gateway.call('/api/library/reports', { cookie: alice.cookie });
    assert.deepEqual(
      full.body.reports.map(report => report.title),
      ['First review'],
    );
    assert.equal(full.body.unpublished.length, 1);
    assert.equal(full.body.unpublished[0].id, second.id);
    assert.match(full.body.unpublished[0].reason, /you already keep 1 report in the library/);
    const removed = await gateway.call(`/api/library/reports/${first.id}`, {
      method: 'DELETE',
      cookie: alice.cookie,
    });
    assert.deepEqual(removed.body, { ok: true });
    const after = await gateway.call('/api/library/reports', { cookie: alice.cookie });
    assert.deepEqual(
      after.body.reports.map(report => report.title),
      ['Second review'],
    );
    assert.deepEqual(after.body.unpublished, []);
  });
});

describe('Feature: a report saved moments ago is found when it is asked for', () => {
  it('Scenario: Given a sync moments ago when a scan import saves a report and the member opens its findings and its reader then both answer from the library at once, while list refreshes stay throttled', async t => {
    const gateway = await startGateway(t, {
      librarySync: { throttleMs: 60_000, urgentFloorMs: 0, intervalMs: 0 },
    });
    const alice = await gateway.login('github|alice');
    const worker = await gateway.run(alice);
    await gateway.call('/api/library/facets', { cookie: alice.cookie });
    const imported = publishedReport({ title: 'Parse-only import', sourceKind: 'scan-import' });
    worker.publish(imported, files());
    const listed = await gateway.call('/api/library/reports', { cookie: alice.cookie });
    assert.equal(listed.body.total, 0, 'the list refresh is throttled');
    const findings = await gateway.call(`/api/library/findings?report=${imported.id}`, {
      cookie: alice.cookie,
    });
    assert.equal(findings.status, 200);
    assert.deepEqual(
      findings.body.findings.map(item => [item.reportId, item.id]),
      [
        [imported.id, 'AR-001'],
        [imported.id, 'AR-002'],
      ],
    );
    const later = publishedReport({ title: 'Opened from the import page' });
    worker.publish(later, files());
    const reader = await gateway.call(`/api/library/reports/${later.id}`, {
      cookie: alice.cookie,
    });
    assert.equal(reader.status, 200);
    assert.equal(reader.body.title, 'Opened from the import page');
    const missing = await gateway.call(
      '/api/library/reports/aaaaaaaa-0000-4000-8000-999999999999',
      { cookie: alice.cookie },
    );
    assert.equal(missing.status, 404);
    assert.deepEqual(gateway.seen.acquired, []);
  });
});

describe('Feature: deleting a shared report', () => {
  it("Scenario: Given Alice's reports when a viewer, another company, Alice and an analyst delete them then the viewer is refused at the gate, the other company gets 404, and the owner's delete also removes her worker copy", async t => {
    const gateway = await startGateway(t);
    const alice = await gateway.login('github|alice');
    const bob = await gateway.login('github|bob');
    const viewer = await gateway.login('github|viewer', { role: 'viewer' });
    const carol = await gateway.login('github|carol', { company: BETA });
    const own = publishedReport({ title: 'Alice deletes this' });
    const managed = publishedReport({ title: 'An analyst deletes this' });
    const aliceWorker = await gateway.run(alice);
    aliceWorker.publish(own, files());
    aliceWorker.publish(managed, files());
    await gateway.call('/api/library/reports', { cookie: alice.cookie });

    const refused = await gateway.call(`/api/library/reports/${own.id}`, {
      method: 'DELETE',
      cookie: viewer.cookie,
    });
    assert.equal(refused.status, 403);
    assert.equal(refused.body.code, 'role_forbidden');
    const foreign = await gateway.call(`/api/library/reports/${own.id}`, {
      method: 'DELETE',
      cookie: carol.cookie,
    });
    assert.equal(foreign.status, 404);

    const removed = await gateway.call(`/api/library/reports/${own.id}`, {
      method: 'DELETE',
      cookie: alice.cookie,
    });
    assert.deepEqual(removed.body, { ok: true });
    const deadline = Date.now() + 3000;
    while (aliceWorker.reports.has(own.id) && Date.now() < deadline)
      await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(aliceWorker.reports.has(own.id), false, "the owner's worker copy was deleted");

    const byAnalyst = await gateway.call(`/api/library/reports/${managed.id}`, {
      method: 'DELETE',
      cookie: bob.cookie,
    });
    assert.deepEqual(byAnalyst.body, { ok: true });
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.equal(
      aliceWorker.reports.has(managed.id),
      true,
      "another member's delete keeps the owner's copy",
    );
    assert.equal(
      aliceWorker.requests.some(
        request => request.method === 'DELETE' && request.url.endsWith(managed.id),
      ),
      false,
    );
    const after = await gateway.call('/api/library/reports', { cookie: alice.cookie });
    assert.equal(after.body.total, 0, 'a deleted report is not published again by the next sync');
    const again = await gateway.call(`/api/library/reports/${own.id}`, {
      method: 'DELETE',
      cookie: alice.cookie,
    });
    assert.equal(again.status, 404);
  });
});

describe('Feature: library errors are specific and never reach a worker', () => {
  it('Scenario: Given invalid filters, an unknown library path and a failing library when requested then each answers its own error', async t => {
    const failing = {
      list: async () => {
        throw new Error('connection terminated unexpectedly');
      },
      findings: async () => ({ findings: [], total: 0, offset: 0, limit: 50 }),
      facets: async () => ({}),
      versions: async () => new Map(),
      upsert: async () => ({}),
    };
    const lines = [];
    const original = console.error;
    console.error = line => lines.push(String(line));
    t.after(() => {
      console.error = original;
    });
    const gateway = await startGateway(t, { library: failing });
    const alice = await gateway.login('github|alice');
    const bad = await gateway.call('/api/library/findings?severity=URGENT', {
      cookie: alice.cookie,
    });
    assert.equal(bad.status, 400);
    assert.match(bad.body.error, /Unknown severity 'URGENT'/);
    const unknown = await gateway.call('/api/library/everything', { cookie: alice.cookie });
    assert.deepEqual(unknown.body, { error: 'Unknown report library request' });
    assert.equal(unknown.status, 404);
    const down = await gateway.call('/api/library/reports', { cookie: alice.cookie });
    assert.equal(down.status, 503);
    assert.equal(down.body.code, 'library_unavailable');
    assert.match(down.body.error, /report library is unavailable right now/);
    assert.equal(JSON.stringify(down.body).includes('connection terminated'), false);
    assert.ok(
      lines.some(line => /Report library: a request failed: connection terminated/.test(line)),
    );
    const signedOut = await gateway.call('/api/library/reports');
    assert.equal(signedOut.status, 401);
    assert.deepEqual(gateway.seen.acquired, []);
  });
});

describe('Feature: the database in the gateway lifecycle', () => {
  it('Scenario: Given an injected database and documents when health is checked and the gateway closes then /healthz reports their state and close flushes documents before ending the database', async t => {
    const events = [];
    let up = true,
      failures = 0;
    const documents = {
      ...createFileDocuments(),
      flush: async () => events.push('documents.flush'),
      status: () => ({ failures }),
    };
    const database = {
      query: async () => ({ rows: [] }),
      transaction: async work => work({ query: async () => ({ rows: [] }) }),
      healthy: async () => up,
      close: async () => events.push('database.close'),
    };
    const gateway = await startGateway(t, { database, documents });
    assert.equal(gateway.web.library.kind, 'postgres');
    const healthy = await gateway.call('/healthz');
    assert.equal(healthy.status, 200);
    assert.deepEqual(healthy.body, { status: 'ok', database: 'ok', documents: 'ok' });
    failures = 2;
    const retrying = await gateway.call('/healthz');
    assert.equal(retrying.status, 503);
    assert.deepEqual(retrying.body, { status: 'degraded', database: 'ok', documents: 'retrying' });
    up = false;
    failures = 0;
    assert.deepEqual((await gateway.call('/healthz')).body, {
      status: 'degraded',
      database: 'unavailable',
      documents: 'ok',
    });
    await gateway.web.close();
    assert.deepEqual(events, ['documents.flush', 'database.close']);
  });

  it('Scenario: Given no database when /healthz is requested then it answers exactly as before, and the library uses files under the state directory', async t => {
    const gateway = await startGateway(t);
    const health = await gateway.call('/healthz');
    assert.equal(health.status, 200);
    assert.deepEqual(health.body, { status: 'ok' });
    assert.equal(gateway.web.library.kind, 'file');
  });

  for (const [label, url, message] of [
    [
      'a URL that is not PostgreSQL',
      'mysql://threatlint:secret-db-pass@127.0.0.1:3306/threatlint',
      /THREATLINT_DATABASE_URL must start with postgres:\/\/ or postgresql:\/\//,
    ],
    [
      'a server that refuses connections',
      'postgres://threatlint:secret-db-pass@127.0.0.1:1/threatlint',
      /The PostgreSQL database could not be prepared: .*ECONNREFUSED/,
    ],
  ])
    it(`Scenario: Given ${label} in THREATLINT_DATABASE_URL when the gateway entry point starts then it exits 1 with a specific message, never prints the password and leaves no state lock`, async t => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-library-entry-'));
      t.after(() => fs.rmSync(root, { recursive: true, force: true }));
      const result = await new Promise(resolve => {
        execFile(
          process.execPath,
          [path.join(__dirname, '..', 'web-server.cjs')],
          {
            env: {
              PATH: process.env.PATH || '',
              SystemRoot: process.env.SystemRoot || '',
              HOME: root,
              USERPROFILE: root,
              THREATLINT_WEB_STATE_DIR: path.join(root, 'state'),
              THREATLINT_DATABASE_URL: url,
              // Fail at once instead of waiting for the database to come up.
              THREATLINT_DATABASE_WAIT_SECONDS: '0',
              PORT: '0',
            },
            cwd: root,
            timeout: 30_000,
            windowsHide: true,
          },
          (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }),
        );
      });
      assert.equal(result.code, 1, result.stderr);
      assert.match(result.stderr, message);
      assert.equal(`${result.stdout}${result.stderr}`.includes('secret-db-pass'), false);
      assert.equal(fs.existsSync(path.join(root, 'state', 'gateway.lock')), false);
    });
});
