'use strict';

/**
 * The gateway's pull of reports from profile workers into the shared library
 * (web/lib/gateway/library-sync.cjs) and its bounded worker transport (web/lib/gateway/worker-fetch.cjs),
 * with a fake worker on loopback and the file repository.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { createLibrarySync } = require('../lib/gateway/library-sync.cjs');
const { workerFetch, workerJson } = require('../lib/gateway/worker-fetch.cjs');
const { createFileReportLibrary } = require('../lib/data/report-library-file.cjs');
const { startLibraryWorker } = require('./helpers/library-worker.cjs');
const {
  publishedReport,
  files,
  ACME,
  NO_REPORT_FILTERS,
} = require('./helpers/library-conformance.cjs');

const COMPANY = Object.freeze({ slug: 'acme', name: 'Acme', organizationId: 'org_Acme123' });
const ALICE = Object.freeze({
  id: '11111111-1111-4111-8111-111111111111',
  displayName: 'Alice Analyst',
  company: COMPANY,
});
const BOB = Object.freeze({
  id: '22222222-2222-4222-8222-222222222222',
  displayName: 'Bob Builder',
  company: COMPANY,
});

function library(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-library-sync-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return createFileReportLibrary({ directory: path.join(root, 'library') });
}

/** Profile workers that are running for the given { user, worker } entries; acquire must never run. */
function runningWorkers(entries) {
  const running = new Map(entries.map(entry => [entry.user.id, entry]));
  const leases = { taken: [], released: [] };
  return {
    running,
    leases,
    leaseIfReady(id) {
      const entry = running.get(id);
      if (!entry) return null;
      leases.taken.push(id);
      return { worker: entry.worker, user: entry.user, release: () => leases.released.push(id) };
    },
    runningIds: () => [...running.keys()],
    acquire: async () =>
      assert.fail('the library sync must never start or lease a worker with acquire'),
  };
}

async function setup(t, { users = [ALICE], ...options } = {}) {
  const workersByUser = new Map();
  for (const user of users) workersByUser.set(user.id, await startLibraryWorker(t));
  const workers = runningWorkers(
    users.map(user => ({ user, worker: workersByUser.get(user.id).worker })),
  );
  const repository = options.library || library(t);
  const lines = [];
  const sync = createLibrarySync({
    library: repository,
    workers,
    log: line => lines.push(line),
    intervalMs: 0,
    ...options,
  });
  t.after(() => sync.close());
  return { sync, workers, repository, lines, fake: id => workersByUser.get(id) };
}

describe("Feature: a running worker's reports are published with the session user as owner", () => {
  it("Scenario: Given Alice's worker with a report that claims another owner and scope when it syncs then the library stores it under Alice's company and Alice as owner", async t => {
    const { sync, repository, fake } = await setup(t);
    const report = publishedReport({
      owner: { id: BOB.id, name: 'Mallory' },
      scope: 'org:org_Other',
    });
    fake(ALICE.id).publish(report, files({ docx: true }));
    const outcome = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.deepEqual(outcome, { published: 1, unchanged: 0, refused: 0, failed: 0, deferred: 0 });
    const [listed] = (await repository.list(ACME, BOB.id, NO_REPORT_FILTERS)).reports;
    assert.equal(listed.id, report.id);
    assert.deepEqual(listed.owner, { id: ALICE.id, name: 'Alice Analyst' });
    assert.deepEqual(listed.formats, { md: true, pdf: true, docx: true });
    assert.equal(
      (await repository.artifact(ACME, report.id, 'docx')).content.toString(),
      'PK fixture docx',
    );
    assert.equal((await repository.list('org:org_Other', BOB.id, NO_REPORT_FILTERS)).total, 0);
  });

  it('Scenario: Given a synced report when the worker syncs again then only the manifest is read, and a new version is fetched again', async t => {
    const { sync, fake } = await setup(t);
    const worker = fake(ALICE.id);
    const report = publishedReport();
    worker.publish(report, files());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    const before = worker.fetched().length;
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), {
      published: 0,
      unchanged: 1,
      refused: 0,
      failed: 0,
      deferred: 0,
    });
    assert.equal(worker.fetched().length, before);
    worker.publish({ ...report, version: 'v2', title: 'Updated' }, files());
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 1);
  });

  it('Scenario: Given every request reaches the worker when it syncs then each carries the worker token and internal Host, and nothing from a browser', async t => {
    const { sync, fake } = await setup(t);
    fake(ALICE.id).publish(publishedReport(), files());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    for (const request of fake(ALICE.id).requests) {
      assert.equal(request.headers.host, '127.0.0.1:3000');
      assert.equal(request.headers['x-threatlint-worker'], fake(ALICE.id).worker.token);
      assert.equal(request.headers.cookie, undefined);
      assert.equal(request.headers.authorization, undefined);
    }
  });
});

describe('Feature: a worker is never started to sync', () => {
  it('Scenario: Given a member whose worker is not running when the library is refreshed then nothing is fetched and no worker is acquired', async t => {
    const { sync, workers, fake } = await setup(t);
    workers.running.delete(ALICE.id);
    fake(ALICE.id).publish(publishedReport(), files());
    await sync.refresh(ALICE);
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), {
      skipped: 'not-running',
    });
    assert.deepEqual(fake(ALICE.id).requests, []);
  });

  it('Scenario: Given workers without leaseIfReady (an injected runtime) when the library is refreshed then the sync does nothing', async t => {
    const sync = createLibrarySync({
      library: library(t),
      workers: { acquire: async () => assert.fail('never') },
      intervalMs: 0,
    });
    await sync.refresh(ALICE);
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE), { skipped: 'unsupported' });
    await sync.close();
  });

  it('Scenario: Given a sync when it ends, successfully or not, then the lease it took is released', async t => {
    const { sync, workers, fake } = await setup(t);
    fake(ALICE.id).override('GET /internal/library/manifest', (_req, res) => {
      res.writeHead(500);
      res.end();
    });
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.deepEqual(workers.leases.taken, [ALICE.id]);
    assert.deepEqual(workers.leases.released, [ALICE.id]);
  });
});

describe('Feature: refreshes are throttled, serialized and bounded', () => {
  it('Scenario: Given two refreshes within the throttle window when they run then the worker is asked for its manifest once', async t => {
    let time = 0;
    const { sync, fake } = await setup(t, { now: () => time });
    await sync.refresh(ALICE);
    await sync.refresh(ALICE);
    const manifests = () =>
      fake(ALICE.id).requests.filter(request => request.url === '/internal/library/manifest')
        .length;
    assert.equal(manifests(), 1);
    time = 15_000;
    await sync.refresh(ALICE);
    assert.equal(manifests(), 2);
  });

  it('Scenario: Given a slow worker when the library is refreshed then refresh returns after waitMs and the sync finishes in the background', async t => {
    const { sync, repository, fake } = await setup(t, { waitMs: 50 });
    let answer;
    fake(ALICE.id).override('GET /internal/library/manifest', (_req, res) => {
      answer = () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ reports: [{ id: report.id, version: report.version }] }));
      };
    });
    const report = publishedReport();
    fake(ALICE.id).publish(report, files());
    const started = Date.now();
    await sync.refresh(ALICE);
    assert.ok(Date.now() - started < 2000);
    assert.equal((await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    const pending = sync.syncMember(ALICE.id, ALICE);
    answer();
    assert.equal((await pending).published, 1);
  });

  it('Scenario: Given a sync in flight when another is requested for the same member then it joins the first instead of starting a second', async t => {
    const { sync, fake } = await setup(t);
    let release;
    fake(ALICE.id).override('GET /internal/library/manifest', (_req, res) => {
      release = () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"reports":[]}');
      };
    });
    const first = sync.syncMember(ALICE.id, ALICE, { force: true });
    const second = sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.equal(first, second);
    while (!release) await new Promise(resolve => setTimeout(resolve, 5));
    release();
    await first;
    assert.equal(fake(ALICE.id).requests.length, 1);
  });
});

describe('Feature: what the gateway refuses from a worker', () => {
  it('Scenario: Given an AVIT batch report and an invalid report when the worker syncs then neither is stored, both are logged, and the same versions are not fetched again', async t => {
    const { sync, repository, fake, lines } = await setup(t);
    const avit = publishedReport({ avit: { number: 'AVIT0001' } });
    const invalid = publishedReport({ title: '' });
    fake(ALICE.id).publish(avit, files());
    fake(ALICE.id).publish(invalid, files());
    const outcome = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.equal(outcome.refused, 2);
    assert.equal((await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    assert.equal(lines.length, 2);
    assert.match(
      lines.join('\n'),
      new RegExp(`report ${avit.id} of profile ${ALICE.id} was not published: AVIT batch reports`),
    );
    assert.match(lines.join('\n'), /has no title/);
    const fetched = fake(ALICE.id).fetched().length;
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 2);
    assert.equal(fake(ALICE.id).fetched().length, fetched);
    fake(ALICE.id).publish({ ...invalid, title: 'Fixed', version: 'v2' }, files());
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 1);
  });

  it('Scenario: Given a Markdown file over the size limit and a PDF over it when the worker syncs then the first report is refused and the second is published without its PDF', async t => {
    const { sync, repository, fake, lines } = await setup(t, { maxArtifactBytes: 64 });
    const big = publishedReport();
    const bigPdf = publishedReport();
    fake(ALICE.id).publish(big, { md: Buffer.alloc(65, 'a') });
    fake(ALICE.id).publish(bigPdf, { md: Buffer.from('# ok'), pdf: Buffer.alloc(65, 'p') });
    const outcome = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.equal(outcome.published, 1);
    assert.equal(outcome.refused, 1);
    const [listed] = (await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports;
    assert.equal(listed.id, bigPdf.id);
    assert.deepEqual(listed.formats, { md: true, pdf: false, docx: false });
    assert.match(
      lines.join('\n'),
      /published without its PDF file: the PDF file is 65 bytes, over the 64 byte limit/,
    );
    assert.match(lines.join('\n'), /Not published: the Markdown file is 65 bytes/);
    assert.equal(
      fake(ALICE.id)
        .fetched()
        .some(url => url.endsWith('/pdf')),
      false,
    );
  });

  it('Scenario: Given a file whose bytes do not match its checksum when the worker syncs then the report fails, is logged and is tried again next time', async t => {
    const { sync, fake, lines } = await setup(t);
    const report = publishedReport();
    fake(ALICE.id).publish(report, files());
    const size = files().md.length;
    fake(ALICE.id).override(`GET /internal/library/report/${report.id}/md`, (_req, res) => {
      res.writeHead(200, { 'Content-Length': size });
      res.end(Buffer.alloc(size, 'x'));
    });
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).failed, 1);
    assert.match(lines[0], /does not match its checksum/);
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).failed, 1);
  });

  it("Scenario: Given Bob's worker publishing a report with Alice's id when it syncs then the conflict is refused and Alice's report is kept", async t => {
    const { sync, repository, fake, lines } = await setup(t, { users: [ALICE, BOB] });
    const report = publishedReport();
    fake(ALICE.id).publish(report, files());
    fake(BOB.id).publish({ ...report, title: 'Hijack', version: 'v9' }, files());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.equal((await sync.syncMember(BOB.id, BOB, { force: true })).refused, 1);
    assert.match(lines[0], /belongs to another member/);
    const [listed] = (await repository.list(ACME, BOB.id, NO_REPORT_FILTERS)).reports;
    assert.equal(listed.title, 'Checkout service review');
  });

  it('Scenario: Given a deleted report still in the worker when it syncs then it is never fetched again', async t => {
    const { sync, repository, fake } = await setup(t);
    const report = publishedReport();
    fake(ALICE.id).publish(report, files());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    await repository.remove(ACME, report.id, { id: ALICE.id });
    fake(ALICE.id).publish({ ...report, version: 'v5' }, files());
    const fetched = fake(ALICE.id).fetched().length;
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).unchanged, 1);
    assert.equal(fake(ALICE.id).fetched().length, fetched);
  });

  it('Scenario: Given a worker without the library endpoints (manifest 404) when it syncs then it is skipped quietly', async t => {
    const { sync, fake, lines } = await setup(t);
    fake(ALICE.id).override('GET /internal/library/manifest', (_req, res) => {
      res.writeHead(404);
      res.end();
    });
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).skipped, 'unsupported');
    assert.deepEqual(lines, []);
  });

  it('Scenario: Given a member who may not publish when the worker syncs then nothing is fetched', async t => {
    const { sync, fake } = await setup(t, { canPublish: () => false });
    fake(ALICE.id).publish(publishedReport(), files());
    assert.equal(
      (await sync.syncMember(ALICE.id, ALICE, { force: true })).skipped,
      'not-permitted',
    );
    assert.deepEqual(fake(ALICE.id).requests, []);
  });

  it('Scenario: Given a library that fails (database down) when the worker syncs then the pass stops at the first report and one failure is logged', async t => {
    const failing = {
      versions: async () => new Map(),
      upsert: async () => {
        throw new Error('connection terminated');
      },
    };
    const { sync, fake, lines } = await setup(t, { library: failing });
    fake(ALICE.id).publish(publishedReport(), files());
    fake(ALICE.id).publish(publishedReport(), files());
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), { failed: true });
    assert.equal(lines.length, 1);
    assert.match(
      lines[0],
      new RegExp(`the reports of profile ${ALICE.id} could not be synced: connection terminated`),
    );
  });

  it('Scenario: Given more changed reports than one pass takes when the worker syncs then the rest are deferred to the next pass', async t => {
    const { sync, fake } = await setup(t, { maxReportsPerPass: 2 });
    for (let index = 0; index < 3; index++) fake(ALICE.id).publish(publishedReport(), files());
    const first = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.equal(first.published, 2);
    assert.equal(first.deferred, 1);
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 1);
  });
});

describe('Feature: periodic, retirement and deletion syncs', () => {
  it('Scenario: Given two running workers when every running worker is synced then each is published under its own leased user', async t => {
    const { sync, repository, fake } = await setup(t, { users: [ALICE, BOB] });
    fake(ALICE.id).publish(publishedReport({ title: 'From Alice' }), files());
    fake(BOB.id).publish(publishedReport({ title: 'From Bob' }), files());
    await sync.syncRunning();
    const reports = (await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports;
    assert.deepEqual(reports.map(report => [report.title, report.owner.name, report.mine]).sort(), [
      ['From Alice', 'Alice Analyst', true],
      ['From Bob', 'Bob Builder', false],
    ]);
  });

  it('Scenario: Given a worker about to be retired when beforeRetire runs then it syncs that worker directly, without a lease', async t => {
    const { sync, workers, repository, fake } = await setup(t);
    workers.running.delete(ALICE.id);
    fake(ALICE.id).publish(publishedReport(), files());
    await sync.beforeRetire(ALICE, fake(ALICE.id).worker);
    assert.equal((await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 1);
    assert.deepEqual(workers.leases.taken, []);
  });

  it("Scenario: Given the owner's running worker when the owner's copy is deleted then the worker gets DELETE; when it is not running nothing is sent", async t => {
    const { sync, workers, fake } = await setup(t);
    const report = publishedReport();
    fake(ALICE.id).publish(report, files());
    assert.equal(await sync.deleteLocal(ALICE, report.id), true);
    assert.equal(fake(ALICE.id).reports.has(report.id), false);
    assert.equal(await sync.deleteLocal(ALICE, report.id), false);
    workers.running.delete(ALICE.id);
    const before = fake(ALICE.id).requests.length;
    assert.equal(await sync.deleteLocal(ALICE, report.id), false);
    assert.equal(fake(ALICE.id).requests.length, before);
  });

  it('Scenario: Given a sync waiting on a worker when the sync is closed then close returns promptly and nothing more is logged', async t => {
    const { sync, fake, lines } = await setup(t);
    fake(ALICE.id).override('GET /internal/library/manifest', () => {});
    const pending = sync.syncMember(ALICE.id, ALICE, { force: true });
    while (!fake(ALICE.id).requests.length) await new Promise(resolve => setTimeout(resolve, 5));
    const started = Date.now();
    await sync.close();
    assert.deepEqual(await pending, { skipped: 'closed' });
    assert.ok(Date.now() - started < 2000);
    assert.deepEqual(lines, []);
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), {
      skipped: 'unsupported',
    });
  });

  it('Scenario: Given start with an interval when the interval passes then running workers are synced', async t => {
    const { sync, fake } = await setup(t, { intervalMs: 20 });
    fake(ALICE.id).publish(publishedReport(), files());
    sync.start();
    const deadline = Date.now() + 3000;
    while (!fake(ALICE.id).fetched().length && Date.now() < deadline)
      await new Promise(resolve => setTimeout(resolve, 10));
    assert.ok(fake(ALICE.id).fetched().length > 0);
  });
});

describe('Feature: the bounded worker transport', () => {
  async function server(t, handler) {
    const value = http.createServer(handler);
    await new Promise(resolve => value.listen(0, '127.0.0.1', resolve));
    t.after(async () => {
      value.closeAllConnections();
      await new Promise(resolve => value.close(resolve));
    });
    return { port: value.address().port, workerPort: 3000, token: 'fixture-token' };
  }

  it('Scenario: Given paths outside /internal/ or with control characters, or a method other than GET or DELETE, when fetched then nothing is sent', async () => {
    const worker = { port: 1, workerPort: 3000, token: 'x' };
    await assert.rejects(workerFetch(worker, '/api/agents'), /gateway-internal/);
    await assert.rejects(workerFetch(worker, '/internal/a\r\nHost: evil'), /gateway-internal/);
    await assert.rejects(workerFetch(worker, '/internal/x', { method: 'POST' }), /GET or DELETE/);
  });

  it('Scenario: Given answers larger than the limit, declared or streamed, when fetched then each fails as worker_response_too_large', async t => {
    const declared = await server(t, (_req, res) => {
      res.writeHead(200, { 'Content-Length': 100 });
      res.end(Buffer.alloc(100));
    });
    await assert.rejects(
      workerFetch(declared, '/internal/x', { maxBytes: 10 }),
      error => error.code === 'worker_response_too_large' && error.status === 502,
    );
    const streamed = await server(t, (_req, res) => {
      res.writeHead(200);
      res.write(Buffer.alloc(8));
      res.end(Buffer.alloc(8));
    });
    await assert.rejects(
      workerFetch(streamed, '/internal/x', { maxBytes: 10 }),
      error => error.code === 'worker_response_too_large',
    );
  });

  it('Scenario: Given a 404, a 500, invalid JSON, a hung answer and a closed port when fetched then each fails with its own code', async t => {
    const statuses = await server(t, (req, res) => {
      if (req.url === '/internal/missing') res.writeHead(404);
      else if (req.url === '/internal/broken') res.writeHead(500);
      else if (req.url === '/internal/hang') return;
      else res.writeHead(200);
      res.end(req.url === '/internal/text' ? 'not json' : '');
    });
    await assert.rejects(
      workerFetch(statuses, '/internal/missing'),
      error => error.code === 'worker_not_found',
    );
    await assert.rejects(
      workerFetch(statuses, '/internal/broken'),
      error => error.code === 'worker_failed' && error.upstreamStatus === 500,
    );
    await assert.rejects(
      workerJson(statuses, '/internal/text'),
      error => error.code === 'worker_invalid_response',
    );
    await assert.rejects(
      workerFetch(statuses, '/internal/hang', { timeoutMs: 50 }),
      error => error.code === 'worker_timeout' && error.status === 504,
    );
    const closed = http.createServer();
    await new Promise(resolve => closed.listen(0, '127.0.0.1', resolve));
    const port = closed.address().port;
    await new Promise(resolve => closed.close(resolve));
    await assert.rejects(
      workerFetch({ port, workerPort: 3000, token: 'x' }, '/internal/x'),
      error => error.code === 'worker_unreachable',
    );
  });

  it('Scenario: Given a binary answer when fetched then the bytes and type come back unchanged, with the worker token and internal Host sent', async t => {
    let seen;
    const bytes = Buffer.from([0, 1, 2, 255, 254]);
    const worker = await server(t, (req, res) => {
      seen = req.headers;
      res.writeHead(200, { 'Content-Type': 'application/pdf' });
      res.end(bytes);
    });
    const answer = await workerFetch(worker, '/internal/library/report/x/pdf');
    assert.deepEqual(answer.body, bytes);
    assert.equal(answer.contentType, 'application/pdf');
    assert.equal(seen.host, '127.0.0.1:3000');
    assert.equal(seen['x-threatlint-worker'], 'fixture-token');
  });
});
