'use strict';

/**
 * The file report library (web/lib/data/report-library-file.cjs): the shared repository contract, then
 * what only files do (layout, privacy, persistence, unreadable files).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  createFileReportLibrary,
  DEFAULT_MAX_CACHED_BYTES,
  DEFAULT_MAX_SCOPE_BYTES,
} = require('../lib/data/report-library-file.cjs');
const { heapKeptBy, parsedText, MiB } = require('./helpers/library-heap.cjs');
const {
  runLibraryConformance,
  publishedReport,
  files,
  finding,
  ACME,
  BETA,
  ALICE,
  BOB,
  CAROL,
  NO_REPORT_FILTERS,
  NO_FINDING_FILTERS,
} = require('./helpers/library-conformance.cjs');

function folder(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-library-file-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return path.join(root, 'library');
}

function walk(root) {
  const found = [];
  const visit = current => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const child = path.join(current, entry.name);
      found.push(child);
      if (entry.isDirectory()) visit(child);
    }
  };
  visit(root);
  return found;
}

runLibraryConformance({
  describe,
  it,
  create: async (t, options = {}) => createFileReportLibrary({ directory: folder(t), ...options }),
});

describe('Feature: the file library on disk', () => {
  it('Scenario: Given a new file library when it is only constructed and read then it creates no folder', async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    assert.equal(fs.existsSync(directory), false);
  });

  it('Scenario: Given a published report and a deleted one when the folder is inspected then every name is a hash, folders are 0700 and files 0600, and no scope, owner or report id is in a path', async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const report = publishedReport();
    const deleted = publishedReport();
    await library.upsert(ACME, ALICE, report, files({ docx: true }));
    await library.upsert(ACME, ALICE, deleted, files());
    await library.remove(ACME, deleted.id, { id: ALICE.id });
    const entries = walk(directory);
    assert.ok(entries.length >= 9);
    assert.equal(entries.filter(entry => entry.endsWith('.jsonl')).length, 1);
    for (const entry of entries) {
      const relative = path.relative(directory, entry);
      for (const id of [report.id, deleted.id, ALICE.id, 'org_Acme123'])
        assert.equal(relative.includes(id), false, relative);
      assert.match(
        path.basename(entry),
        /^(?:[0-9a-f]{64}(?:\.(?:json|jsonl|md|pdf|docx))?|reports|artifacts|deleted)$/,
      );
      if (process.platform !== 'win32') {
        const mode = fs.statSync(entry).mode & 0o777;
        assert.equal(mode, fs.statSync(entry).isDirectory() ? 0o700 : 0o600, relative);
      }
    }
  });

  it('Scenario: Given reports published by one library instance when a new instance reads the folder then it lists, reads and downloads the same reports, and tombstones survive', async t => {
    const directory = folder(t);
    const first = createFileReportLibrary({ directory });
    const kept = publishedReport({ title: 'Kept' });
    const deleted = publishedReport({ title: 'Deleted' });
    await first.upsert(ACME, ALICE, kept, files());
    await first.upsert(ACME, ALICE, deleted, files());
    await first.remove(ACME, deleted.id, { id: ALICE.id });
    const second = createFileReportLibrary({ directory });
    const listed = await second.list(ACME, BOB.id, NO_REPORT_FILTERS);
    assert.deepEqual(
      listed.reports.map(report => report.title),
      ['Kept'],
    );
    assert.equal((await second.get(ACME, kept.id, BOB.id)).findings[0].body.length > 0, true);
    assert.equal((await second.versions(ACME, ALICE.id)).get(deleted.id), 'deleted');
    assert.deepEqual(await second.upsert(ACME, ALICE, deleted, files()), {
      status: 'deleted',
      id: deleted.id,
    });
  });

  it('Scenario: Given a deleted report when the folder is inspected then its files are gone and its record keeps no summary, findings, title, notes or quality issues', async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const report = publishedReport({
      title: 'Sensitive title',
      summary: 'Sensitive summary text',
      conversionNote: 'Sensitive note',
      quality: { status: 'needs-review', issues: ['Sensitive issue'] },
    });
    await library.upsert(ACME, ALICE, report, files({ docx: true }));
    await library.remove(ACME, report.id, { id: ALICE.id });
    const remaining = walk(directory).filter(entry => fs.statSync(entry).isFile());
    assert.equal(remaining.length, 2, 'the tombstone and the list of deleted ids');
    for (const entry of remaining) {
      const stored = fs.readFileSync(entry, 'utf8');
      for (const text of ['Sensitive', 'Body of AR-001'])
        assert.equal(stored.includes(text), false, text);
    }
    const [list] = remaining.filter(entry => entry.endsWith('.jsonl'));
    assert.equal(fs.readFileSync(list, 'utf8'), `\n${JSON.stringify(report.id)}`);
  });

  it('Scenario: Given hundreds of deleted reports, written by this gateway or (with their notes) by an older one, when the company is read then they take almost no memory', async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const noted = () =>
      publishedReport({
        conversionNote: 'n'.repeat(2000),
        quality: {
          status: 'needs-review',
          issues: Array.from({ length: 50 }, () => 'i'.repeat(1000)),
        },
        findings: [],
      });
    for (let index = 0; index < 100; index++) {
      const report = noted();
      await library.upsert(ACME, ALICE, report, files());
      await library.remove(ACME, report.id, { id: ALICE.id });
    }
    assert.ok(library.cacheStats().bytes < 100 * 1024, JSON.stringify(library.cacheStats()));
    // A tombstone an older gateway wrote with the report's notes is read back just as small.
    const [tombstone] = walk(directory).filter(entry => entry.endsWith('.json'));
    const old = JSON.parse(fs.readFileSync(tombstone, 'utf8'));
    fs.writeFileSync(tombstone, JSON.stringify({ ...noted(), ...old, title: 'Old tombstone' }));
    const fresh = createFileReportLibrary({ directory });
    assert.equal((await fresh.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    assert.ok(fresh.cacheStats().bytes < 100 * 1024, JSON.stringify(fresh.cacheStats()));
    assert.equal((await fresh.versions(ACME, ALICE.id)).get(old.id), 'deleted');
  });

  it('Scenario: Given a report file that is not valid JSON when the scope is read then it fails naming only the file name, leaves the file in place, and a later read retries', async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    await library.upsert(ACME, ALICE, publishedReport(), files());
    const [stored] = walk(directory).filter(entry => entry.endsWith('.json'));
    const original = fs.readFileSync(stored, 'utf8');
    fs.writeFileSync(stored, '{ not json');
    const fresh = createFileReportLibrary({ directory });
    await assert.rejects(fresh.list(ACME, ALICE.id, NO_REPORT_FILTERS), error => {
      assert.match(
        error.message,
        /could not be read \([0-9a-f]{64}\.json\); the original was preserved/,
      );
      assert.equal(error.message.includes(directory), false);
      return true;
    });
    assert.equal(fs.readFileSync(stored, 'utf8'), '{ not json');
    fs.writeFileSync(stored, original);
    assert.equal((await fresh.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 1);
  });

  it('Scenario: Given concurrent upserts and a delete for one scope when they settle then they were applied one at a time in call order', async t => {
    const library = createFileReportLibrary({ directory: folder(t) });
    const report = publishedReport();
    const outcomes = await Promise.all([
      library.upsert(ACME, ALICE, { ...report, version: 'v1' }, files()),
      library.upsert(ACME, ALICE, { ...report, version: 'v2', title: 'Second' }, files()),
      library.remove(ACME, report.id, { id: ALICE.id }),
      library.upsert(ACME, ALICE, { ...report, version: 'v3' }, files()),
    ]);
    assert.equal(outcomes[0].status, 'published');
    assert.equal(outcomes[1].status, 'published');
    assert.equal(outcomes[2].deletedBy, ALICE.id);
    assert.equal(outcomes[3].status, 'deleted');
  });

  it('Scenario: Given companies whose records together take more memory than the cache keeps when each is read in turn then the least recently used company leaves memory and still answers from disk', async t => {
    // What one company with one report (same lengths) takes in memory.
    const probe = createFileReportLibrary({ directory: folder(t) });
    await probe.upsert(ACME, ALICE, publishedReport({ title: 'Acme report' }), files());
    const one = probe.cacheStats().bytes;
    assert.ok(one > 0);
    const library = createFileReportLibrary({
      directory: folder(t),
      maxCachedBytes: Math.floor(one * 1.5),
    });
    await library.upsert(ACME, ALICE, publishedReport({ title: 'Acme report' }), files());
    assert.deepEqual(library.cacheStats(), { scopes: 1, findings: 2, bytes: one });
    await library.upsert(BETA, CAROL, publishedReport({ title: 'Beta report' }), files());
    assert.equal(library.cacheStats().scopes, 1, 'Acme was dropped');
    assert.equal(library.cacheStats().findings, 2);
    const acme = await library.list(ACME, BOB.id, NO_REPORT_FILTERS);
    assert.deepEqual(
      acme.reports.map(report => report.title),
      ['Acme report'],
    );
    assert.equal(library.cacheStats().scopes, 1, 'Beta was dropped');
    assert.equal((await library.findings(BETA, CAROL.id, NO_FINDING_FILTERS)).total, 2);
    // A company larger than the whole cache is still kept while it is the one in use.
    const big = publishedReport({ findings: ['A-1', 'A-2', 'A-3', 'A-4'].map(id => finding(id)) });
    await library.upsert(ACME, ALICE, big, files());
    assert.equal(library.cacheStats().findings, 6);
    assert.ok(library.cacheStats().bytes > one * 1.5);
    assert.equal((await library.findings(ACME, ALICE.id, NO_FINDING_FILTERS)).total, 6);
    await library.remove(ACME, big.id, { id: ALICE.id });
    assert.equal(library.cacheStats().findings, 2);
    assert.ok(library.cacheStats().bytes < one * 1.5);
  });

  it('Scenario: Given the memory bound of one library kept in files when a new report would take its records past it then it is refused as scopeMemory, while an update that takes no more memory and another company still publish', async t => {
    const probe = createFileReportLibrary({ directory: folder(t) });
    await probe.upsert(ACME, ALICE, publishedReport(), files());
    const one = probe.cacheStats().bytes;
    const library = createFileReportLibrary({
      directory: folder(t),
      maxScopeBytes: Math.floor(one * 2.5),
      maxOwnerBytes: Math.floor(one * 2.5),
    });
    const first = publishedReport();
    await library.upsert(ACME, ALICE, first, files());
    await library.upsert(ACME, BOB, publishedReport(), files());
    await assert.rejects(library.upsert(ACME, ALICE, publishedReport(), files()), error => {
      assert.equal(error.code, 'library_quota_exceeded');
      assert.equal(error.rejected, true);
      assert.equal(error.quota, 'scopeMemory');
      assert.match(error.message, /^Not published: this library is full on this server/);
      assert.ok(error.message.length <= 300);
      return true;
    });
    assert.equal(
      (await library.upsert(ACME, ALICE, { ...first, version: 'v2' }, files())).status,
      'published',
    );
    assert.equal(
      (await library.upsert(BETA, CAROL, publishedReport(), files())).status,
      'published',
    );
    assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 2);
  });

  it('Scenario: Given one member at their share of a company library kept in files when they publish one more report then it is refused as ownerMemory, while a colleague and an update that takes no more memory still publish', async t => {
    const probe = createFileReportLibrary({ directory: folder(t) });
    await probe.upsert(ACME, ALICE, publishedReport(), files());
    const one = probe.cacheStats().bytes;
    // A member may take half of a company's bound by default: here one and three quarter reports.
    const library = createFileReportLibrary({ directory: folder(t), maxScopeBytes: one * 3.5 });
    const first = publishedReport();
    await library.upsert(ACME, ALICE, first, files());
    await assert.rejects(library.upsert(ACME, ALICE, publishedReport(), files()), error => {
      assert.equal(error.code, 'library_quota_exceeded');
      assert.equal(error.rejected, true);
      assert.equal(error.quota, 'ownerMemory');
      assert.match(error.message, /^Not published: it would take your reports past the /);
      assert.ok(error.message.length <= 300);
      return true;
    });
    assert.equal(
      (await library.upsert(ACME, ALICE, { ...first, version: 'v2' }, files())).status,
      'published',
    );
    for (const colleague of [BOB, CAROL])
      assert.equal(
        (await library.upsert(ACME, colleague, publishedReport(), files())).status,
        'published',
        `${colleague.name} still publishes`,
      );
    // Deleting frees the member's share again.
    await library.remove(ACME, first.id, { id: ALICE.id });
    assert.equal(
      (await library.upsert(ACME, ALICE, publishedReport(), files())).status,
      'published',
    );
    assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 3);
  });

  it('Scenario: Given a personal library kept in files when its only member publishes then no owner share applies: they may fill its bound, and only then is a report refused, as scopeMemory', async t => {
    const probe = createFileReportLibrary({ directory: folder(t) });
    await probe.upsert(ACME, ALICE, publishedReport(), files());
    const one = probe.cacheStats().bytes;
    const options = { directory: folder(t), maxScopeBytes: Math.floor(one * 3.5) };
    const library = createFileReportLibrary(options);
    const mine = `personal:${ALICE.id}`;
    for (let index = 0; index < 3; index++)
      assert.equal(
        (await library.upsert(mine, ALICE, publishedReport(), files())).status,
        'published',
        `report ${index + 1}, past what half the bound holds`,
      );
    await assert.rejects(
      library.upsert(mine, ALICE, publishedReport(), files()),
      error => error.code === 'library_quota_exceeded' && error.quota === 'scopeMemory',
    );
    assert.equal((await library.list(mine, ALICE.id, NO_REPORT_FILTERS)).total, 3);
    // The same reports in a company library stop at the member's half of it.
    const company = createFileReportLibrary({ ...options, directory: folder(t) });
    await company.upsert(ACME, ALICE, publishedReport(), files());
    await assert.rejects(
      company.upsert(ACME, ALICE, publishedReport(), files()),
      error => error.quota === 'ownerMemory',
    );
  });

  it('Scenario: Given a member who published and deleted report after report, many times what their share or their personal library holds, when they publish again then it is published, and after a restart it still is while every deleted id stays refused', async t => {
    const probe = createFileReportLibrary({ directory: folder(t) });
    await probe.upsert(ACME, ALICE, publishedReport(), files());
    const one = probe.cacheStats().bytes;
    // Alice's share of the company holds two and three quarter reports, her own library five and a half.
    const mine = `personal:${ALICE.id}`;
    const options = { directory: folder(t), maxScopeBytes: Math.floor(one * 5.5) };
    const library = createFileReportLibrary(options);
    const deleted = new Map([
      [ACME, []],
      [mine, []],
    ]);
    for (const [scope, reports] of deleted)
      for (let index = 0; index < 40; index++) {
        const report = publishedReport();
        await library.upsert(scope, ALICE, report, files());
        await library.remove(scope, report.id, { id: ALICE.id });
        reports.push(report);
      }
    for (const scope of deleted.keys()) {
      assert.equal(
        (await library.upsert(scope, ALICE, publishedReport(), files())).status,
        'published',
        `${scope}: deleted reports leave room`,
      );
      assert.equal((await library.list(scope, ALICE.id, NO_REPORT_FILTERS)).total, 1);
    }
    const restarted = createFileReportLibrary(options);
    for (const [scope, reports] of deleted) {
      assert.equal(
        (await restarted.upsert(scope, ALICE, publishedReport(), files())).status,
        'published',
        `${scope}: deleted reports read from disk leave room`,
      );
      const known = await restarted.versions(scope, ALICE.id);
      assert.equal(known.size, 42);
      for (const report of reports) {
        assert.equal(known.get(report.id), 'deleted');
        assert.deepEqual(
          await restarted.upsert(scope, ALICE, { ...report, version: 'v2' }, files()),
          { status: 'deleted', id: report.id },
        );
      }
      assert.equal((await restarted.list(scope, ALICE.id, NO_REPORT_FILTERS)).total, 2);
    }
    // A deleted id stays Alice's: another member's worker cannot publish it.
    assert.equal((await restarted.versions(ACME, BOB.id)).size, 0);
    await assert.rejects(
      restarted.upsert(ACME, BOB, deleted.get(ACME)[0], files()),
      error => error.code === 'library_owner_conflict',
    );
  });

  it('Scenario: Given a company in which hundreds of reports were published and deleted when it is cached then the deleted reports take no memory, so the cache bound never drops another company for them, and after a restart each id is still deleted for its owner and refused to anyone else', async t => {
    const probe = createFileReportLibrary({ directory: folder(t) });
    await probe.upsert(BETA, CAROL, publishedReport(), files());
    const one = probe.cacheStats().bytes;
    // Room for Beta's report and Acme's one live report at a time, and nothing more.
    const options = { directory: folder(t), maxCachedBytes: one * 3 };
    const library = createFileReportLibrary(options);
    await library.upsert(BETA, CAROL, publishedReport(), files());
    const reports = [];
    for (let index = 0; index < 300; index++) {
      const report = publishedReport();
      await library.upsert(ACME, ALICE, report, files());
      await library.remove(ACME, report.id, { id: ALICE.id });
      reports.push(report);
    }
    assert.deepEqual(
      library.cacheStats(),
      { scopes: 2, findings: 2, bytes: one },
      'Acme takes nothing and Beta stays cached',
    );
    const known = await library.versions(ACME, ALICE.id);
    assert.equal(known.size, 300);
    assert.ok(reports.every(report => known.get(report.id) === 'deleted'));
    const restarted = createFileReportLibrary(options);
    assert.equal((await restarted.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    assert.deepEqual(restarted.cacheStats(), { scopes: 1, findings: 0, bytes: 0 });
    const reread = await restarted.versions(ACME, ALICE.id);
    assert.equal(reread.size, 300);
    assert.ok(reports.every(report => reread.get(report.id) === 'deleted'));
    assert.deepEqual(await restarted.upsert(ACME, ALICE, reports[0], files()), {
      status: 'deleted',
      id: reports[0].id,
    });
    await assert.rejects(
      restarted.upsert(ACME, BOB, reports[1], files()),
      error => error.code === 'library_owner_conflict',
    );
    assert.equal((await restarted.versions(ACME, BOB.id)).size, 0);
    assert.deepEqual(restarted.cacheStats(), { scopes: 1, findings: 0, bytes: 0 });
  });

  it("Scenario: Given an owner's list of deleted ids that a crash cut short or that misses an id when their worker offers those reports again then each is refused as deleted, the cut line is never read as another id, and the list is repaired, also for a report a colleague deleted", async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const cut = publishedReport();
    const missing = publishedReport();
    const byColleague = publishedReport();
    const reports = [cut, missing, byColleague];
    for (const report of reports) await library.upsert(ACME, ALICE, report, files());
    await library.remove(ACME, cut.id, { id: ALICE.id });
    await library.remove(ACME, missing.id, { id: ALICE.id });
    await library.remove(ACME, byColleague.id, { id: BOB.id, manageFindings: true });
    assert.equal((await library.versions(ACME, BOB.id)).size, 0, 'filed under its owner');
    const lists = walk(directory).filter(entry => entry.endsWith('.jsonl'));
    assert.equal(lists.length, 1);
    // The crash cut the last id short, two characters before its end; the other was never written.
    fs.writeFileSync(
      lists[0],
      `\n${JSON.stringify(byColleague.id)}\n${JSON.stringify(cut.id).slice(0, -2)}`,
    );
    const restarted = createFileReportLibrary({ directory });
    assert.deepEqual(
      [...(await restarted.versions(ACME, ALICE.id))],
      [[byColleague.id, 'deleted']],
    );
    for (const report of reports) {
      await assert.rejects(
        restarted.upsert(ACME, BOB, report, files()),
        error => error.code === 'library_owner_conflict',
      );
      assert.deepEqual(await restarted.upsert(ACME, ALICE, { ...report, version: 'v2' }, files()), {
        status: 'deleted',
        id: report.id,
      });
    }
    const repaired = await createFileReportLibrary({ directory }).versions(ACME, ALICE.id);
    assert.deepEqual([...repaired].sort(), reports.map(report => [report.id, 'deleted']).sort());
    assert.equal((await restarted.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
  });

  it("Scenario: Given a list of deleted ids that cannot be written when a report is deleted then the delete still succeeds, the tombstone refuses the report, and the list is repaired at the owner's next offer once it can be written", async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const report = publishedReport();
    await library.upsert(ACME, ALICE, report, files());
    const [reports] = walk(directory).filter(entry => path.basename(entry) === 'reports');
    // A file where the folder of lists belongs: every append to a list fails.
    const blocker = path.join(path.dirname(reports), 'deleted');
    fs.writeFileSync(blocker, '');
    const removed = await library.remove(ACME, report.id, { id: ALICE.id });
    assert.equal(removed.id, report.id);
    assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    assert.deepEqual(await library.upsert(ACME, ALICE, { ...report, version: 'v2' }, files()), {
      status: 'deleted',
      id: report.id,
    });
    await assert.rejects(
      library.upsert(ACME, BOB, report, files()),
      error => error.code === 'library_owner_conflict',
    );
    fs.rmSync(blocker);
    assert.deepEqual(await library.upsert(ACME, ALICE, { ...report, version: 'v3' }, files()), {
      status: 'deleted',
      id: report.id,
    });
    const restarted = createFileReportLibrary({ directory });
    assert.equal((await restarted.versions(ACME, ALICE.id)).get(report.id), 'deleted');
  });

  it("Scenario: Given an owner's list of deleted ids many times longer than one read of it when versions are read then every id in it is there, whichever read a line was split across", async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const report = publishedReport();
    await library.upsert(ACME, ALICE, report, files());
    await library.remove(ACME, report.id, { id: ALICE.id });
    const [list] = walk(directory).filter(entry => entry.endsWith('.jsonl'));
    // About 380 KiB of ids up to 121 characters long, so reads of 64 KiB end inside some lines.
    const ids = Array.from({ length: 3500 }, (_, index) => `${'d'.repeat(index % 27)}${index}`);
    const padded = ids.map(id => `${id}-${'p'.repeat(90)}`);
    fs.appendFileSync(list, padded.map(id => `\n${JSON.stringify(id)}`).join(''));
    const known = await library.versions(ACME, ALICE.id);
    assert.equal(known.size, padded.length + 1);
    assert.equal(known.get(report.id), 'deleted');
    assert.ok(padded.every(id => known.get(id) === 'deleted'));
  });

  it("Scenario: Given tombstones an older build wrote without listing them, one without an owner, when a new library instance reads the company then the owner's versions say deleted, then and after a restart, and the one without an owner is refused to every member", async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const owned = publishedReport();
    const ownerless = publishedReport();
    const kept = publishedReport();
    for (const report of [owned, ownerless, kept])
      await library.upsert(ACME, ALICE, report, files());
    const fileOf = report =>
      walk(directory)
        .filter(entry => entry.endsWith('.json'))
        .find(entry => JSON.parse(fs.readFileSync(entry, 'utf8')).id === report.id);
    // The report's own file turned into a tombstone, its notes kept, and no list of deleted ids.
    for (const [report, ownerId] of [
      [owned, ALICE.id],
      [ownerless, null],
    ]) {
      const file = fileOf(report);
      const stored = JSON.parse(fs.readFileSync(file, 'utf8'));
      fs.writeFileSync(file, JSON.stringify({ ...stored, ownerId, deletedAt: 1, deletedBy: 'x' }));
    }
    const restarted = createFileReportLibrary({ directory });
    assert.deepEqual(
      [...(await restarted.versions(ACME, ALICE.id))].sort(),
      [
        [kept.id, kept.version],
        [owned.id, 'deleted'],
      ].sort(),
    );
    assert.equal((await restarted.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 1);
    assert.deepEqual(await restarted.upsert(ACME, ALICE, owned, files()), {
      status: 'deleted',
      id: owned.id,
    });
    for (const member of [ALICE, BOB])
      await assert.rejects(
        restarted.upsert(ACME, member, ownerless, files()),
        error => error.code === 'library_owner_conflict',
      );
    const again = createFileReportLibrary({ directory });
    assert.equal((await again.versions(ACME, ALICE.id)).get(owned.id), 'deleted');
    const lists = walk(directory).filter(entry => entry.endsWith('.jsonl'));
    assert.equal(lists.length, 1);
    assert.deepEqual(
      new Set(fs.readFileSync(lists[0], 'utf8').split('\n').filter(Boolean)),
      new Set([JSON.stringify(owned.id)]),
    );
  });

  it('Scenario: Given a member at their share of a library kept in files when the ServiceNow upload outcome of a report it holds changes then the update is published and the card shows it, while a new report, a version with one more finding and an update past the headroom are refused', async t => {
    const many = Array.from({ length: 30 }, (_, index) => finding(`AR-${index}`));
    const record = { number: 'ISST0012345', state: 'uploading' };
    const uploading = {
      state: 'uploading',
      records: [record],
      message: 'Uploading the report to ISST0012345.',
    };
    const probe = createFileReportLibrary({ directory: folder(t) });
    await probe.upsert(
      ACME,
      ALICE,
      publishedReport({ findings: many, upload: uploading }),
      files(),
    );
    const one = probe.cacheStats().bytes;
    // Alice's share (half the bound) holds her two reports; the headroom is a sixteenth of it.
    const library = createFileReportLibrary({ directory: folder(t), maxScopeBytes: one * 4 });
    const held = publishedReport({ findings: many, upload: uploading });
    await library.upsert(ACME, ALICE, held, files());
    await library.upsert(
      ACME,
      ALICE,
      publishedReport({ findings: many, upload: uploading }),
      files(),
    );
    const refusedAs = quota => error =>
      error.code === 'library_quota_exceeded' && error.quota === quota;
    await assert.rejects(
      library.upsert(ACME, ALICE, publishedReport(), files()),
      refusedAs('ownerMemory'),
    );
    const before = library.cacheStats().bytes;
    const warning =
      'The summary work note could not be added: ServiceNow answered HTTP 403 for the update of ISST0012345.';
    const outcome = {
      ...held,
      version: 'v2',
      upload: {
        state: 'succeeded',
        records: [
          {
            ...record,
            state: 'succeeded',
            url: 'https://contoso.service-now.example/nav_to.do?uri=x_isst.do?sys_id=0123456789abcdef',
            message: 'Report attached to ISST0012345',
            warning,
          },
        ],
        message: `Uploaded to ISST0012345, but ${warning}`,
      },
    };
    assert.equal((await library.upsert(ACME, ALICE, outcome, files())).status, 'published');
    const grown = library.cacheStats().bytes - before;
    assert.ok(grown > 0 && grown <= Math.floor((one * 2) / 16), `grew ${grown} bytes`);
    const listed = (await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports.find(
      report => report.id === held.id,
    );
    assert.equal(listed.upload.state, 'succeeded');
    assert.equal(listed.upload.records[0].warning, warning);
    await assert.rejects(
      library.upsert(
        ACME,
        ALICE,
        { ...outcome, version: 'v3', findings: [...many, finding('AR-99')] },
        files(),
      ),
      refusedAs('ownerMemory'),
    );
    // Fifty records with long messages grow it by more than the headroom holds.
    const crowded = Array.from({ length: 50 }, (_, index) => ({
      number: `ISST00${String(index).padStart(5, '0')}`,
      state: 'succeeded',
      message: `Report attached ${'m'.repeat(150)}`,
    }));
    await assert.rejects(
      library.upsert(
        ACME,
        ALICE,
        { ...outcome, version: 'v4', upload: { ...outcome.upload, records: crowded } },
        files(),
      ),
      refusedAs('ownerMemory'),
    );
    assert.equal((await library.versions(ACME, ALICE.id)).get(held.id), 'v2');
  });

  it('Scenario: Given the memory defaults when one company is at its bound and another company is read then both stay in memory, so neither is read again from disk', async t => {
    assert.ok(DEFAULT_MAX_SCOPE_BYTES * 4 <= DEFAULT_MAX_CACHED_BYTES);
    const probe = createFileReportLibrary({ directory: folder(t) });
    await probe.upsert(ACME, ALICE, publishedReport(), files());
    const one = probe.cacheStats().bytes;
    // The defaults, scaled down: a company's bound of three reports, the cache in the same proportion.
    const maxScopeBytes = Math.floor(one * 3.2);
    const library = createFileReportLibrary({
      directory: folder(t),
      maxScopeBytes,
      maxOwnerBytes: maxScopeBytes,
      maxCachedBytes: Math.floor(
        (maxScopeBytes * DEFAULT_MAX_CACHED_BYTES) / DEFAULT_MAX_SCOPE_BYTES,
      ),
    });
    for (let index = 0; index < 3; index++)
      await library.upsert(ACME, ALICE, publishedReport(), files());
    await assert.rejects(
      library.upsert(ACME, BOB, publishedReport(), files()),
      error => error.quota === 'scopeMemory',
    );
    await library.upsert(BETA, CAROL, publishedReport(), files());
    assert.equal((await library.list(ACME, BOB.id, NO_REPORT_FILTERS)).total, 3);
    assert.equal((await library.list(BETA, CAROL.id, NO_REPORT_FILTERS)).total, 1);
    const { scopes, findings } = library.cacheStats();
    assert.deepEqual(
      { scopes, findings },
      { scopes: 2, findings: 8 },
      'neither company was dropped',
    );
  });

  it("Scenario: Given reports whose title, finding title and rule are megabytes long in the worker's JSON when they are published then the memory kept stays near the cache's own estimate", async t => {
    const library = createFileReportLibrary({ directory: folder(t) });
    const field = 2_000_000;
    const { retained } = await heapKeptBy(async () => {
      for (let index = 0; index < 12; index++)
        await library.upsert(
          ACME,
          ALICE,
          publishedReport({
            title: parsedText(field, 'T', String(index)),
            findings: [
              finding('A-1', {
                title: parsedText(field, 't', String(index)),
                rule: parsedText(field, 'r', String(index)),
              }),
            ],
          }),
          files(),
        );
      return library;
    });
    const estimate = library.cacheStats().bytes;
    assert.ok(estimate < MiB);
    // About 72 MB came in; the records keep 500 characters of each title and 300 of the rule.
    assert.ok(
      retained < estimate + 8 * MiB,
      `${Math.round(retained / MiB)} MiB kept against an estimate of ${Math.round(estimate / 1024)} KiB`,
    );
  });

  it('Scenario: Given a worker that fills every field a report without findings may carry when hundreds are published then each takes a few KiB in memory, the memory bound drops other companies, and the reader still shows every note and issue', async t => {
    const huge = () =>
      publishedReport({
        title: 'T'.repeat(500),
        label: 'L'.repeat(200),
        sourceLabel: 'S'.repeat(200),
        conversionNote: 'n'.repeat(2000),
        quality: {
          status: 'needs-review',
          issues: Array.from({ length: 200 }, (_, index) => `${'i'.repeat(995)}${index}`),
          note: 'q'.repeat(2000),
        },
        upload: {
          target: 'servicenow',
          state: 'succeeded',
          message: 'm'.repeat(1000),
          records: Array.from({ length: 50 }, (_, index) => ({
            number: `ISST${index}`,
            state: 'succeeded',
            url: `https://contoso.example/${'u'.repeat(1970)}${index}`,
            message: 'r'.repeat(1000),
            warning: 'w'.repeat(500),
          })),
        },
        findings: [],
      });
    const library = createFileReportLibrary({
      directory: folder(t),
      maxCachedBytes: 4 * 1024 * 1024,
    });
    await library.upsert(BETA, CAROL, publishedReport(), files());
    const first = huge();
    for (let index = 0; index < 300; index++)
      await library.upsert(ACME, ALICE, index ? huge() : first, files());
    const { bytes, scopes } = library.cacheStats();
    assert.ok(bytes / 300 < 48 * 1024, `about ${Math.round(bytes / 300)} bytes a report`);
    assert.equal(scopes, 1, 'Beta was dropped once the records passed the memory bound');
    const read = await library.get(ACME, first.id, BOB.id);
    assert.equal(read.quality.issues.length, 200);
    assert.equal(read.quality.note, 'q'.repeat(2000));
    assert.equal(read.conversionNote, 'n'.repeat(2000));
    const [listed] = (await library.list(ACME, BOB.id, { ...NO_REPORT_FILTERS, limit: 1 })).reports;
    assert.equal(listed.quality.issueCount, 200);
    assert.equal(listed.upload.records.length, 50);
    assert.equal(listed.upload.records[0].warning, 'w'.repeat(500));
    assert.equal(listed.upload.records.at(-1).message, undefined, 'past the upload text budget');
  });

  it('Scenario: Given a member at the report quota on disk when a new library instance reads the folder then the quota still holds', async t => {
    const directory = folder(t);
    const first = createFileReportLibrary({ directory, quotas: { ownerReports: 1 } });
    await first.upsert(ACME, ALICE, publishedReport(), files());
    const second = createFileReportLibrary({ directory, quotas: { ownerReports: 1 } });
    await assert.rejects(
      second.upsert(ACME, ALICE, publishedReport(), files()),
      error => error.code === 'library_quota_exceeded',
    );
  });

  it('Scenario: Given an artifact over the size limit or a relative directory when used then it is refused', async t => {
    const library = createFileReportLibrary({ directory: folder(t), maxArtifactBytes: 8 });
    await assert.rejects(
      library.upsert(ACME, ALICE, publishedReport(), { md: Buffer.from('0123456789') }),
      error => error.code === 'library_artifact_too_large' && /at most 8/.test(error.message),
    );
    assert.throws(() => createFileReportLibrary({ directory: 'relative/library' }), /absolute/);
    assert.throws(
      () => createFileReportLibrary({ directory: folder(t), maxCachedBytes: -1 }),
      /maxCachedBytes/,
    );
    assert.throws(
      () => createFileReportLibrary({ directory: folder(t), maxScopeBytes: 1.5 }),
      /maxScopeBytes/,
    );
    assert.throws(
      () => createFileReportLibrary({ directory: folder(t), quotas: { ownerReports: 0 } }),
      /positive whole number/,
    );
  });
});
