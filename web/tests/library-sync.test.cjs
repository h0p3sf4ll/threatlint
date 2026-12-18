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
const { createLibrarySync, SYNC_DEFAULTS } = require('../lib/gateway/library-sync.cjs');
const { workerFetch, workerJson } = require('../lib/gateway/worker-fetch.cjs');
const { createFileReportLibrary } = require('../lib/data/report-library-file.cjs');
const { startLibraryWorker } = require('./helpers/library-worker.cjs');
const { heapKeptBy, parsedText, MiB } = require('./helpers/library-heap.cjs');
const model = require('../lib/data/library-model.cjs');
const {
  publishedReport,
  files,
  finding,
  ACME,
  NO_REPORT_FILTERS,
  NO_FINDING_FILTERS,
} = require('./helpers/library-conformance.cjs');

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const reportFetches = (fake, id) =>
  fake.fetched().filter(url => url === `/internal/library/report/${id}`).length;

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

function library(t, options = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-library-sync-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return createFileReportLibrary({ directory: path.join(root, 'library'), ...options });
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

describe('Feature: the owner is told which of their reports were not published', () => {
  it('Scenario: Given a report with more findings than the library accepts when the worker syncs then it is refused once, never fetched again for that version, and listed as unpublished for its owner only', async t => {
    const { sync, repository, fake } = await setup(t, { users: [ALICE, BOB] });
    const big = publishedReport({
      title: 'Huge import',
      findings: Array.from({ length: 5001 }, (_, index) => finding(`F-${index}`)),
    });
    const avit = publishedReport({ title: 'AVIT batch', avit: { number: 'AVIT0001' } });
    fake(ALICE.id).publish(big, files());
    fake(ALICE.id).publish(avit, files());
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 2);
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 2);
    assert.equal(reportFetches(fake(ALICE.id), big.id), 1);
    assert.equal((await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    // AVIT batch reports are kept in ServiceNow on purpose: no notice for them.
    assert.deepEqual(sync.unpublished(ALICE), [
      {
        id: big.id,
        title: 'Huge import',
        reason:
          'Not published: the report has 5001 findings; the library accepts at most 5000. It stays in your own Workbench; import the scan in smaller parts to share it.',
      },
    ]);
    assert.deepEqual(sync.unpublished(BOB), []);
    assert.deepEqual(sync.unpublished({ ...ALICE, company: null }), [], 'another scope');
    // The worker drops the report: so does the notice.
    fake(ALICE.id).reports.delete(big.id);
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.deepEqual(sync.unpublished(ALICE), []);
  });

  it('Scenario: Given a report whose JSON is larger than the library copies when the worker syncs three times then it is fetched once, refused as too large and named in the notice, and a smaller version is published', async t => {
    const { sync, fake } = await setup(t, { reportBytes: 2048 });
    const big = publishedReport({
      title: 'Large DAST import',
      findings: [finding('AR-001', { body: 'x'.repeat(4096) })],
    });
    fake(ALICE.id).publish(big, files());
    for (let pass = 0; pass < 3; pass++)
      assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), {
        published: 0,
        unchanged: 0,
        refused: 1,
        failed: 0,
        deferred: 0,
      });
    assert.equal(reportFetches(fake(ALICE.id), big.id), 1);
    const [notice] = sync.unpublished(ALICE);
    assert.equal(notice.title, 'Large DAST import', 'the title comes from the manifest');
    assert.match(
      notice.reason,
      /^Not published: the report is too large for the library \(its findings come to more than 2 KiB\)/,
    );
    assert.ok(notice.reason.length <= 300);
    fake(ALICE.id).publish({ ...big, version: 'v2', findings: [finding('AR-001')] }, files());
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 1);
    assert.deepEqual(sync.unpublished(ALICE), []);
  });

  it('Scenario: Given a library that refuses one report data with SQLSTATE 22P02 when the worker syncs then that report is refused for its version and the reports after it are still published', async t => {
    const repository = library(t);
    const bad = publishedReport({ title: 'Bad data' });
    const good = publishedReport({ title: 'Good data' });
    const refusing = {
      ...repository,
      upsert: async (scope, owner, report, artifacts) => {
        if (report.id === bad.id)
          throw Object.assign(new Error('invalid input syntax for type json'), { code: '22P02' });
        return repository.upsert(scope, owner, report, artifacts);
      },
    };
    const { sync, fake, lines } = await setup(t, { library: refusing });
    fake(ALICE.id).publish(bad, files());
    fake(ALICE.id).publish(good, files());
    const outcome = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.equal(outcome.refused, 1);
    assert.equal(outcome.published, 1);
    assert.deepEqual(
      (await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports.map(r => r.title),
      ['Good data'],
    );
    assert.match(lines.join('\n'), /could not store this report's data \(database error 22P02\)/);
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 1);
    assert.equal(reportFetches(fake(ALICE.id), bad.id), 1);
    assert.match(sync.unpublished(ALICE)[0].reason, /database error 22P02/);
  });

  it('Scenario: Given a report the library holds when a new version of it is refused or keeps failing then its owner is told it was not updated (the library still lists the earlier version), while a refused new report is not published', async t => {
    let time = 0;
    let slow = null;
    const repository = library(t, { quotas: { ownerFindings: 3 } });
    const { sync, fake } = await setup(t, {
      library: repository,
      now: () => time,
      fetchJson: async (worker, pathname, options) => {
        if (slow && pathname === `/internal/library/report/${slow}`)
          throw Object.assign(new Error('Your profile did not answer within 30 s'), {
            code: 'worker_timeout',
          });
        return workerJson(worker, pathname, options);
      },
    });
    const worker = fake(ALICE.id);
    const held = publishedReport({ title: 'Payments review' });
    const other = publishedReport({ title: 'Checkout review', findings: [] });
    worker.publish(held, files());
    worker.publish(other, files());
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 2);
    const findings = count => Array.from({ length: count }, (_, index) => finding(`F-${index}`));
    worker.publish({ ...held, version: 'v2', findings: findings(4) }, files());
    const added = publishedReport({ title: 'New import', findings: findings(5) });
    worker.publish(added, files());
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 2);
    assert.deepEqual(
      sync
        .unpublished(ALICE)
        .map(item => [item.title, item.reason])
        .sort(),
      [
        [
          'New import',
          'Not published: its 5 findings would take your reports past the 3 findings one member may keep. Delete reports you no longer need from the Report library.',
        ],
        [
          'Payments review',
          'Not updated: its 4 findings would take your reports past the 3 findings one member may keep. Delete reports you no longer need from the Report library.',
        ],
      ],
    );
    // The library still lists the earlier version of the held report.
    assert.equal((await repository.versions(ACME, ALICE.id)).get(held.id), 'v1');
    worker.reports.delete(added.id);
    worker.publish({ ...other, version: 'v2' }, files());
    slow = other.id;
    for (let pass = 0; pass < 2; pass++) {
      time += SYNC_DEFAULTS.retryMaxMs;
      await sync.syncMember(ALICE.id, ALICE, { force: true });
    }
    assert.deepEqual(
      sync.unpublished(ALICE).find(item => item.id === other.id),
      {
        id: other.id,
        title: 'Checkout review',
        reason:
          'Not updated yet: your profile did not answer within 30 s. The library tries again later.',
      },
    );
  });

  it('Scenario: Given more refusals than the notice shows when it is read then it lists at most 20, each title and reason bounded', async t => {
    const { sync, fake } = await setup(t, { maxReportsPerPass: 100 });
    for (let index = 0; index < 25; index++)
      fake(ALICE.id).publish(
        publishedReport({ title: `${'T'.repeat(300)} ${index}`, agentId: 'Not an agent' }),
        files(),
      );
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    const notice = sync.unpublished(ALICE);
    assert.equal(notice.length, 20);
    for (const item of notice) {
      assert.deepEqual(Object.keys(item), ['id', 'title', 'reason']);
      assert.ok(item.title.length <= 200);
      assert.ok(item.reason.length <= 300);
    }
  });

  it('Scenario: Given a worker whose reports carry megabytes of title and version text and keep failing or being refused when it syncs pass after pass then what the sync remembers holds none of that text', async t => {
    const field = 3_000_000;
    const ids = Array.from({ length: 8 }, (_, index) => `held-${index}`);
    const refused = new Set(ids.slice(0, 4));
    let pass = 0;
    const fetchJson = async (_worker, pathname) => {
      // Every pass sends each id with a new megabyte version and title text, as JSON.parse makes it;
      // the first 128 characters of a version, all the library compares, stay the same.
      if (pathname === '/internal/library/manifest')
        return {
          reports: ids.map((id, index) => ({
            id,
            version: parsedText(2_000_000, 'v', String(pass)),
            // Half without a title in the manifest: the sync takes the report's own.
            ...(index % 2 ? {} : { title: parsedText(field, 'm', String(pass)) }),
          })),
        };
      const id = decodeURIComponent(pathname.split('/').pop());
      return {
        report: publishedReport({ id, title: parsedText(field, 'T', id), version: 'v' }),
        // Described as 10 bytes, sent as 3: the copy fails and is tried again.
        artifacts: { md: { size: refused.has(id) ? 3 : 10 } },
      };
    };
    const repository = {
      versions: async () => new Map(),
      upsert: async (_scope, _owner, report) => {
        if (refused.has(report.id))
          throw model.quotaRefusal(
            {
              owner: { reports: 0, bytes: model.QUOTAS.ownerBytes, findings: 0 },
              scope: { reports: 0, bytes: 0, findings: 0 },
            },
            { bytes: 1, findings: 0 },
            model.QUOTAS,
          );
        return { status: 'published', id: report.id };
      },
    };
    let time = 0;
    const { sync } = await setup(t, {
      library: repository,
      fetchJson,
      fetchBinary: async () => ({ body: Buffer.from('# x') }),
      now: () => time,
      quotaProbesPerPass: 100,
    });
    const { retained } = await heapKeptBy(async () => {
      for (; pass < 3; pass++) {
        await sync.syncMember(ALICE.id, ALICE, { force: true });
        time += 61 * 60_000;
      }
      return sync;
    });
    const notice = sync.unpublished(ALICE);
    assert.equal(notice.length, 8, 'four refusals and four repeated failures');
    for (const item of notice) assert.ok(item.title.length <= 200);
    // Three passes brought about 150 MB of text; only bounded copies of it are remembered.
    assert.ok(retained < 8 * MiB, `the sync keeps ${Math.round(retained / MiB)} MiB`);
  });
});

describe('Feature: quotas stop a worker from filling the library', () => {
  it('Scenario: Given a worker that lists new report ids on every pass when it syncs again and again then the library holds no more than the member quota and, once full, new reports are not even fetched', async t => {
    const repository = library(t, { quotas: { ownerReports: 3 } });
    const { sync, fake, lines } = await setup(t, { library: repository });
    const worker = fake(ALICE.id);
    const rotate = () => {
      worker.reports.clear();
      const fresh = [publishedReport({ title: 'Rotated' }), publishedReport({ title: 'Rotated' })];
      for (const report of fresh) worker.publish(report, files());
      return fresh;
    };
    rotate();
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 2);
    rotate();
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), {
      published: 1,
      unchanged: 0,
      refused: 1,
      failed: 0,
      deferred: 0,
    });
    assert.match(lines.at(-1), /you already keep 3 reports in the library/);
    for (let pass = 0; pass < 3; pass++) {
      const fresh = rotate();
      const before = worker.fetched().length;
      assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 2);
      assert.equal(worker.fetched().length, before, 'nothing is fetched while the quota is full');
      assert.deepEqual(
        sync
          .unpublished(ALICE)
          .map(item => item.id)
          .sort(),
        fresh.map(report => report.id).sort(),
      );
    }
    assert.equal((await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 3);
  });

  it('Scenario: Given a member over the quota when a report of the library is deleted then their next sync publishes the waiting report without waiting for the retry time', async t => {
    const repository = library(t, { quotas: { ownerReports: 1 } });
    const { sync, fake } = await setup(t, { library: repository });
    const first = publishedReport({ title: 'First' });
    const second = publishedReport({ title: 'Second' });
    fake(ALICE.id).publish(first, files());
    fake(ALICE.id).publish(second, files());
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 1);
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 1);
    await repository.remove(ACME, first.id, { id: ALICE.id });
    sync.released(ACME);
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 1);
    assert.deepEqual(sync.unpublished(ALICE), []);
  });

  it('Scenario: Given a member near the finding quota when one large report does not fit then only it is refused with its own reason, the smaller reports listed after it are fetched and published, and each retry fetches the large one alone', async t => {
    let time = 1_000_000;
    const repository = library(t, { quotas: { ownerFindings: 100 } });
    const { sync, fake } = await setup(t, { library: repository, now: () => time });
    const findings = count => Array.from({ length: count }, (_, index) => finding(`F-${index}`));
    const reports = {
      existing: publishedReport({ title: 'Existing', findings: findings(96) }),
      big: publishedReport({ title: 'Big import', findings: findings(10) }),
      small1: publishedReport({ title: 'Small one', findings: findings(1) }),
      small2: publishedReport({ title: 'Small two', findings: findings(2) }),
    };
    for (const report of Object.values(reports)) fake(ALICE.id).publish(report, files());
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), {
      published: 3,
      unchanged: 0,
      refused: 1,
      failed: 0,
      deferred: 0,
    });
    assert.deepEqual(
      (await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports.map(r => r.title).sort(),
      ['Existing', 'Small one', 'Small two'],
    );
    assert.deepEqual(sync.unpublished(ALICE), [
      {
        id: reports.big.id,
        title: 'Big import',
        reason:
          'Not published: its 10 findings would take your reports past the 100 findings one member may keep. Delete reports you no longer need from the Report library.',
      },
    ]);
    // Within the retry time nothing is fetched; after it, only the large report is fetched again.
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 1);
    assert.equal(reportFetches(fake(ALICE.id), reports.big.id), 1);
    time += SYNC_DEFAULTS.quotaRetryMs;
    const fetched = fake(ALICE.id).fetched().length;
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 1);
    const again = fake(ALICE.id).fetched().slice(fetched);
    assert.ok(again.includes(`/internal/library/report/${reports.big.id}`));
    assert.ok(
      again.every(url => url.startsWith(`/internal/library/report/${reports.big.id}`)),
      again.join(', '),
    );
    // A new small report is still fetched and published while the large one waits.
    fake(ALICE.id).publish(
      publishedReport({ title: 'Later review', findings: findings(1) }),
      files(),
    );
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 1);
  });

  it('Scenario: Given a worker that lists new report ids on every pass when the member is at the finding quota then each pass fetches at most a few new reports, the rest wait, and a deletion lifts the bound', async t => {
    const repository = library(t, { quotas: { ownerFindings: 2 } });
    const { sync, fake } = await setup(t, { library: repository, maxReportsPerPass: 50 });
    const worker = fake(ALICE.id);
    const held = publishedReport({ title: 'Held' });
    worker.publish(held, files());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    const rotate = () => {
      for (const id of [...worker.reports.keys()]) if (id !== held.id) worker.reports.delete(id);
      for (let index = 0; index < 12; index++)
        worker.publish(publishedReport({ findings: [finding('F-1')] }), files());
    };
    const jsonFetches = () =>
      worker.fetched().filter(url => /^\/internal\/library\/report\/[^/]+$/.test(url)).length;
    rotate();
    let before = jsonFetches();
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), {
      published: 0,
      unchanged: 1,
      refused: 6,
      failed: 0,
      deferred: 6,
    });
    assert.equal(jsonFetches() - before, 6, 'the first refusal, then five more');
    for (let pass = 0; pass < 2; pass++) {
      rotate();
      before = jsonFetches();
      const outcome = await sync.syncMember(ALICE.id, ALICE, { force: true });
      assert.equal(outcome.refused, 5);
      assert.equal(outcome.deferred, 7);
      assert.equal(jsonFetches() - before, 5);
    }
    sync.released(ACME);
    rotate();
    before = jsonFetches();
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).deferred, 6);
    assert.equal(jsonFetches() - before, 6);
  });

  it('Scenario: Given a member over the quota when a report the library already holds changes then the new version is still published', async t => {
    const repository = library(t, { quotas: { ownerReports: 1 } });
    const { sync, fake } = await setup(t, { library: repository });
    const held = publishedReport({ title: 'Held' });
    fake(ALICE.id).publish(held, files());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    fake(ALICE.id).publish(publishedReport({ title: 'Waiting' }), files());
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).refused, 1);
    fake(ALICE.id).publish({ ...held, version: 'v2', title: 'Held, upload finished' }, files());
    const outcome = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.equal(outcome.published, 1);
    assert.deepEqual(
      (await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports.map(r => r.title),
      ['Held, upload finished'],
    );
  });
});

describe('Feature: one slow worker cannot hold the sync of everyone else', () => {
  it('Scenario: Given one member whose worker holds every report answer when every running worker is synced then the other member is published while the first is still waiting', async t => {
    const { sync, repository, fake } = await setup(t, { users: [ALICE, BOB] });
    const held = [];
    let released = false;
    for (let index = 0; index < 5; index++) {
      const report = publishedReport();
      fake(ALICE.id).publish(report, files());
      fake(ALICE.id).override(`GET /internal/library/report/${report.id}`, (_req, res) => {
        if (released) {
          res.writeHead(500);
          res.end();
        } else held.push(res);
      });
    }
    fake(BOB.id).publish(publishedReport({ title: 'From Bob' }), files());
    const sweep = sync.syncRunning();
    const deadline = Date.now() + 3000;
    while (!(await repository.list(ACME, BOB.id, { ...NO_REPORT_FILTERS, mine: true })).total) {
      assert.ok(
        Date.now() < deadline,
        "Bob's report was not published while Alice's worker waited",
      );
      await sleep(10);
    }
    assert.equal(held.length, 1, "Alice's pass is still waiting on her first report");
    released = true;
    for (const res of held.splice(0)) {
      res.writeHead(500);
      res.end();
    }
    await sweep;
  });

  it('Scenario: Given a pass that has used up its time budget when more reports wait then they are deferred to the next pass', async t => {
    let time = 0;
    const repository = library(t);
    const slow = {
      ...repository,
      upsert: async (...args) => {
        time += 600;
        return repository.upsert(...args);
      },
    };
    const { sync, fake } = await setup(t, { library: slow, now: () => time, passBudgetMs: 1000 });
    for (let index = 0; index < 3; index++) fake(ALICE.id).publish(publishedReport(), files());
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), {
      published: 2,
      unchanged: 0,
      refused: 0,
      failed: 0,
      deferred: 1,
    });
    assert.equal((await sync.syncMember(ALICE.id, ALICE, { force: true })).published, 1);
  });

  it('Scenario: Given a report whose answer times out again and again when the worker syncs then the next pass retries it, later passes wait longer and longer, and its owner sees it as not published yet', async t => {
    let time = 0;
    let calls = 0;
    const report = publishedReport({ title: 'Slow report' });
    const { sync, fake } = await setup(t, {
      now: () => time,
      retryBaseMs: 60_000,
      fetchJson: async (worker, pathname, options) => {
        if (pathname === `/internal/library/report/${report.id}`) {
          calls++;
          throw Object.assign(new Error('Your profile did not answer within 30 s'), {
            code: 'worker_timeout',
          });
        }
        return workerJson(worker, pathname, options);
      },
    });
    fake(ALICE.id).publish(report, files());
    const pass = async at => {
      time = at;
      return sync.syncMember(ALICE.id, ALICE, { force: true });
    };
    assert.equal((await pass(0)).failed, 1);
    assert.deepEqual(sync.unpublished(ALICE), [], 'one failure is not worth a notice');
    assert.equal((await pass(0)).failed, 1);
    assert.deepEqual(sync.unpublished(ALICE), [
      {
        id: report.id,
        title: 'Slow report',
        reason:
          'Not published yet: your profile did not answer within 30 s. The library tries again later.',
      },
    ]);
    assert.equal((await pass(59_999)).deferred, 1);
    assert.equal((await pass(60_000)).failed, 1);
    assert.equal((await pass(179_999)).deferred, 1);
    assert.equal((await pass(180_000)).failed, 1);
    assert.equal(calls, 4);
  });

  it('Scenario: Given one member whose worker holds every report call for its whole pass when the periodic sweep comes round again then the other member is still synced every interval', async t => {
    const reads = new Map([
      ['alice', 0],
      ['bob', 0],
    ]);
    const fetchJson = (worker, pathname, { signal, timeoutMs }) => {
      if (pathname === '/internal/library/manifest') {
        reads.set(worker.name, reads.get(worker.name) + 1);
        const reports =
          worker.name === 'alice'
            ? Array.from({ length: 50 }, (_, index) => ({ id: `held-${index}`, version: '1' }))
            : [];
        return Promise.resolve({ reports });
      }
      // Alice's worker holds each report call until it times out, or the sync is closed.
      return new Promise((_resolve, reject) => {
        const fail = code => reject(Object.assign(new Error('held'), { code }));
        const timer = setTimeout(() => fail('worker_timeout'), timeoutMs);
        signal.addEventListener('abort', () => {
          clearTimeout(timer);
          fail('worker_aborted');
        });
      });
    };
    const workers = runningWorkers([
      { user: ALICE, worker: { name: 'alice' } },
      { user: BOB, worker: { name: 'bob' } },
    ]);
    const sync = createLibrarySync({
      library: library(t),
      workers,
      fetchJson,
      log: () => {},
      intervalMs: 50,
      throttleMs: 0,
      passBudgetMs: 10_000,
    });
    t.after(() => sync.close());
    sync.start();
    // Stops as soon as Bob's third pass is read, and never waits past the 700 ms window.
    const windowEnd = Date.now() + 700;
    while (reads.get('bob') < 3 && Date.now() < windowEnd) await sleep(10);
    assert.equal(reads.get('alice'), 1, "Alice's first pass still holds one lane");
    assert.ok(reads.get('bob') >= 3, `Bob was synced ${reads.get('bob')} times in 700 ms`);
  });

  it('Scenario: Given members waiting for a sweep lane behind a slow worker when the sync is closed then the sweep settles at once', async t => {
    const fetchJson = (_worker, _pathname, { signal }) =>
      new Promise((_resolve, reject) =>
        signal.addEventListener('abort', () =>
          reject(Object.assign(new Error('stopped'), { code: 'worker_aborted' })),
        ),
      );
    const workers = runningWorkers([
      { user: ALICE, worker: { name: 'alice' } },
      { user: BOB, worker: { name: 'bob' } },
    ]);
    const sync = createLibrarySync({
      library: library(t),
      workers,
      fetchJson,
      log: () => {},
      intervalMs: 0,
      sweepConcurrency: 1,
    });
    const sweep = sync.syncRunning();
    assert.equal(sync.syncRunning() instanceof Promise, true, 'a second sweep joins the first');
    await sleep(20);
    const started = Date.now();
    await sync.close();
    await sweep;
    assert.ok(Date.now() - started < 2000);
  });

  it('Scenario: Given the sync defaults then members are swept a few at a time and each pass has a time budget', () => {
    assert.ok(SYNC_DEFAULTS.sweepConcurrency > 1);
    assert.ok(SYNC_DEFAULTS.passBudgetMs <= 5 * 60_000);
  });
});

describe('Feature: a report whose own library call fails does not hold up the others', () => {
  /** The library, with report ids whose upsert fails as the team library marks its own failures. */
  function failingFor(t, ids, message = 'The shared library database did not answer in time') {
    const repository = library(t);
    const attempts = new Map();
    return {
      attempts,
      library: {
        ...repository,
        upsert: async (scope, owner, report, artifacts) => {
          attempts.set(report.id, (attempts.get(report.id) || 0) + 1);
          if (ids.has(report.id))
            throw Object.assign(new Error(message), { code: 'timeout', perReport: true });
          return repository.upsert(scope, owner, report, artifacts);
        },
      },
      repository,
    };
  }

  it('Scenario: Given a report whose own publish call times out (perReport) when the worker syncs then the reports after it are published in the same pass, it is retried with back-off, and after two failures its owner sees it as not published yet', async t => {
    let time = 0;
    const big = publishedReport({ title: 'Large import' });
    const small = publishedReport({ title: 'Small model' });
    const failing = failingFor(t, new Set([big.id]));
    const { sync, fake } = await setup(t, {
      library: failing.library,
      now: () => time,
      retryBaseMs: 60_000,
    });
    fake(ALICE.id).publish(big, files());
    fake(ALICE.id).publish(small, files());
    const pass = async at => {
      time = at;
      return sync.syncMember(ALICE.id, ALICE, { force: true });
    };
    assert.deepEqual(await pass(0), {
      published: 1,
      unchanged: 0,
      refused: 0,
      failed: 1,
      deferred: 0,
    });
    assert.deepEqual(
      (await failing.repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports.map(r => r.title),
      ['Small model'],
    );
    assert.deepEqual(sync.unpublished(ALICE), [], 'one failure is not worth a notice');
    assert.equal((await pass(0)).failed, 1, 'the next pass tries it again');
    assert.deepEqual(sync.unpublished(ALICE), [
      {
        id: big.id,
        title: 'Large import',
        reason:
          'Not published yet: the shared library database did not answer in time. The library tries again later.',
      },
    ]);
    assert.equal((await pass(59_999)).deferred, 1, 'then it waits');
    assert.equal((await pass(60_000)).failed, 1);
    assert.equal(failing.attempts.get(big.id), 3);
    assert.equal(failing.attempts.get(small.id), 1);
  });

  it('Scenario: Given two reports in a row whose own calls fail when the worker syncs then the pass ends there as for an outage, both are counted, and the report after them is published once they wait', async t => {
    let time = 0;
    const first = publishedReport({ title: 'First failing' });
    const second = publishedReport({ title: 'Second failing' });
    const after = publishedReport({ title: 'After them' });
    const failing = failingFor(t, new Set([first.id, second.id]), 'The shared library failed');
    const { sync, fake, lines } = await setup(t, {
      library: failing.library,
      now: () => time,
      retryBaseMs: 60_000,
    });
    for (const report of [first, second, after]) fake(ALICE.id).publish(report, files());
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), { failed: true });
    assert.equal(failing.attempts.get(after.id), undefined, 'the pass ended before it');
    assert.match(lines.at(-1), /could not be synced: The shared library failed/);
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), { failed: true });
    assert.deepEqual(
      sync.unpublished(ALICE).map(item => item.title),
      ['First failing', 'Second failing'],
      'both were counted twice',
    );
    const third = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.deepEqual([third.published, third.deferred], [1, 2]);
    assert.deepEqual(
      (await failing.repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports.map(r => r.title),
      ['After them'],
    );
  });

  it('Scenario: Given a library failure that is not marked perReport when the worker syncs then the pass still ends at that report', async t => {
    const repository = library(t);
    const report = publishedReport();
    const { sync, fake } = await setup(t, {
      library: {
        ...repository,
        upsert: async () => {
          throw Object.assign(new Error('lock wait ended'), { code: '55P03' });
        },
      },
    });
    fake(ALICE.id).publish(report, files());
    fake(ALICE.id).publish(publishedReport(), files());
    assert.deepEqual(await sync.syncMember(ALICE.id, ALICE, { force: true }), { failed: true });
    assert.deepEqual(sync.unpublished(ALICE), []);
  });
});

describe('Feature: work that must not run beside a member’s pass', () => {
  it('Scenario: Given a pass of Alice in flight when exclusive work is queued for her and a pass is asked for while it runs then the work waits for the first pass, the next pass waits for the work, and Bob’s chain is not held', async t => {
    const repository = library(t);
    const events = [];
    const gate = () => {
      let open;
      const opened = new Promise(resolve => {
        open = resolve;
      });
      return { opened, open };
    };
    const upsertGate = gate();
    const workGate = gate();
    const held = publishedReport({ title: 'Held' });
    const { sync, fake } = await setup(t, {
      users: [ALICE, BOB],
      library: {
        ...repository,
        upsert: async (scope, owner, report, artifacts) => {
          events.push(`upsert ${report.title}`);
          if (report.id === held.id) await upsertGate.opened;
          return repository.upsert(scope, owner, report, artifacts);
        },
      },
    });
    const seen = async event => {
      for (let waited = 0; !events.includes(event); waited += 5) {
        if (waited > 5000) assert.fail(`timed out waiting for ${event}`);
        await sleep(5);
      }
    };
    fake(ALICE.id).publish(held, files());
    const first = sync.syncMember(ALICE.id, ALICE, { force: true });
    await seen('upsert Held');
    const work = sync.exclusive(ALICE.id, async () => {
      events.push('work starts');
      await workGate.opened;
      events.push('work ends');
      return 3;
    });
    // Bob's chain is his own.
    assert.equal(await sync.exclusive(BOB.id, async () => 'bob'), 'bob');
    await sleep(50);
    assert.deepEqual(events, ['upsert Held'], 'the work waits for the pass in flight');
    upsertGate.open();
    assert.equal((await first).published, 1);
    await seen('work starts');
    fake(ALICE.id).publish(publishedReport({ title: 'Later' }), files());
    const second = sync.syncMember(ALICE.id, ALICE, { force: true });
    await sleep(50);
    assert.deepEqual(events, ['upsert Held', 'work starts'], 'the next pass waits for the work');
    workGate.open();
    assert.equal(await work, 3);
    assert.equal((await second).published, 1);
    assert.deepEqual(events, ['upsert Held', 'work starts', 'work ends', 'upsert Later']);
    await sync.close();
    assert.deepEqual(await sync.exclusive(ALICE.id, async () => 'late'), { skipped: 'closed' });
  });
});

describe('Feature: a report that was just saved is published when it is asked for', () => {
  it('Scenario: Given the sync defaults then a list refresh syncs at most every few seconds, and a request for a missing report at most every two seconds', () => {
    assert.ok(SYNC_DEFAULTS.throttleMs <= 5000, `throttleMs ${SYNC_DEFAULTS.throttleMs}`);
    assert.equal(SYNC_DEFAULTS.urgentFloorMs, 2000);
  });

  it('Scenario: Given a sync moments ago when a scan import saves a report and the next request names it then the worker is synced again at once, but at most once every two seconds', async t => {
    let time = 1_000_000;
    const { sync, repository, fake } = await setup(t, { now: () => time });
    const manifests = () =>
      fake(ALICE.id).requests.filter(request => request.url === '/internal/library/manifest')
        .length;
    await sync.refresh(ALICE);
    const report = publishedReport({ title: 'Just imported' });
    fake(ALICE.id).publish(report, files());
    time += 500;
    await sync.refresh(ALICE);
    assert.equal((await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0, 'throttled');
    await sync.refresh(ALICE, { urgent: true });
    assert.equal(
      (await repository.findings(ACME, ALICE.id, { ...NO_FINDING_FILTERS, report: report.id }))
        .total,
      2,
    );
    const counted = manifests();
    time += 1999;
    await sync.refresh(ALICE, { urgent: true });
    assert.equal(manifests(), counted, 'within two seconds of the last urgent sync');
    time += 1;
    await sync.refresh(ALICE, { urgent: true });
    assert.equal(manifests(), counted + 1);
  });

  it('Scenario: Given a report whose ServiceNow upload is in flight when its status changes moments after a sync and the library is refreshed then the answer waits for one more pass and carries the new status, however many refreshes come at once', async t => {
    const { sync, repository, fake } = await setup(t, {
      throttleMs: 60_000,
      urgentFloorMs: 1000,
      waitMs: 5000,
    });
    const manifests = () =>
      fake(ALICE.id).requests.filter(request => request.url === '/internal/library/manifest')
        .length;
    const upload = state => ({ target: 'servicenow', state, records: [], message: '' });
    const report = publishedReport({ title: 'Scan import', upload: upload('uploading') });
    fake(ALICE.id).publish(report, files());
    await sync.refresh(ALICE);
    const status = async () =>
      (await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports[0].upload.state;
    assert.equal(await status(), 'uploading');
    fake(ALICE.id).publish({ ...report, version: 'v2', upload: upload('succeeded') }, files());
    const before = manifests();
    await Promise.all(Array.from({ length: 5 }, () => sync.refresh(ALICE)));
    assert.equal(await status(), 'succeeded', 'the answer after the refresh is current');
    assert.equal(manifests(), before + 1, 'one pass for all five refreshes');
    // Settled: the next refresh inside the throttle window answers at once again.
    const started = Date.now();
    await sync.refresh(ALICE);
    assert.ok(Date.now() - started < 500, `${Date.now() - started} ms`);
    assert.equal(manifests(), before + 1);
  });

  it('Scenario: Given a refresh the throttle turns away when the worker changes a report right after the last sync then a trailing pass at the end of the window brings it into the library without another request', async t => {
    const { sync, repository, fake } = await setup(t, { throttleMs: 1000 });
    const report = publishedReport({ title: 'First title' });
    fake(ALICE.id).publish(report, files());
    await sync.refresh(ALICE);
    fake(ALICE.id).publish({ ...report, version: 'v2', title: 'Changed title' }, files());
    const started = Date.now();
    await sync.refresh(ALICE);
    assert.ok(Date.now() - started < 500, 'a throttled refresh answers at once');
    const title = async () =>
      (await repository.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports[0].title;
    assert.equal(await title(), 'First title');
    const deadline = Date.now() + 5000;
    while ((await title()) !== 'Changed title') {
      assert.ok(Date.now() < deadline, 'the trailing pass never ran');
      await sleep(20);
    }
  });

  it('Scenario: Given an upload that has been in flight longer than uploadWatchMs when the library is refreshed inside the throttle window then the refresh no longer waits for a pass', async t => {
    const { sync, fake } = await setup(t, {
      throttleMs: 60_000,
      urgentFloorMs: 2000,
      uploadWatchMs: 50,
    });
    fake(ALICE.id).publish(
      publishedReport({ upload: { target: 'servicenow', state: 'uploading', records: [] } }),
      files(),
    );
    await sync.refresh(ALICE);
    await sleep(80);
    const started = Date.now();
    await sync.refresh(ALICE);
    assert.ok(Date.now() - started < 500, `${Date.now() - started} ms`);
  });

  it('Scenario: Given a pass in flight that read the manifest before the report existed when an urgent refresh comes then it waits for that pass and runs one more', async t => {
    const { sync, repository, fake } = await setup(t);
    let release;
    fake(ALICE.id).override('GET /internal/library/manifest', (_req, res) => {
      release = () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"reports":[]}');
      };
    });
    const first = sync.syncMember(ALICE.id, ALICE, { force: true });
    while (!release) await sleep(5);
    const report = publishedReport();
    fake(ALICE.id).publish(report, files());
    fake(ALICE.id).override('GET /internal/library/manifest', null);
    const urgent = sync.refresh(ALICE, { urgent: true });
    release();
    await first;
    await urgent;
    assert.equal(await repository.exists(ACME, report.id), true);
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
