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
const { createFileReportLibrary } = require('../lib/data/report-library-file.cjs');
const {
  runLibraryConformance,
  publishedReport,
  files,
  ACME,
  ALICE,
  BOB,
  NO_REPORT_FILTERS,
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
  create: async t => createFileReportLibrary({ directory: folder(t) }),
});

describe('Feature: the file library on disk', () => {
  it('Scenario: Given a new file library when it is only constructed and read then it creates no folder', async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    assert.equal(fs.existsSync(directory), false);
  });

  it('Scenario: Given a published report when the folder is inspected then every name is a hash, folders are 0700 and files 0600, and no scope or report id is in a path', async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const report = publishedReport();
    await library.upsert(ACME, ALICE, report, files({ docx: true }));
    const entries = walk(directory);
    assert.ok(entries.length >= 6);
    for (const entry of entries) {
      const relative = path.relative(directory, entry);
      assert.equal(relative.includes(report.id), false, relative);
      assert.equal(relative.includes('org_Acme123'), false, relative);
      assert.match(
        path.basename(entry),
        /^(?:[0-9a-f]{64}(?:\.(?:json|md|pdf|docx))?|reports|artifacts)$/,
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

  it('Scenario: Given a deleted report when the folder is inspected then its files are gone and its record keeps no summary or findings', async t => {
    const directory = folder(t);
    const library = createFileReportLibrary({ directory });
    const report = publishedReport({ summary: 'Sensitive summary text' });
    await library.upsert(ACME, ALICE, report, files({ docx: true }));
    await library.remove(ACME, report.id, { id: ALICE.id });
    const remaining = walk(directory).filter(entry => fs.statSync(entry).isFile());
    assert.equal(remaining.length, 1);
    const stored = fs.readFileSync(remaining[0], 'utf8');
    assert.equal(stored.includes('Sensitive summary text'), false);
    assert.equal(stored.includes('Body of AR-001'), false);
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

  it('Scenario: Given an artifact over the size limit or a relative directory when used then it is refused', async t => {
    const library = createFileReportLibrary({ directory: folder(t), maxArtifactBytes: 8 });
    await assert.rejects(
      library.upsert(ACME, ALICE, publishedReport(), { md: Buffer.from('0123456789') }),
      error => error.code === 'library_artifact_too_large' && /at most 8/.test(error.message),
    );
    assert.throws(() => createFileReportLibrary({ directory: 'relative/library' }), /absolute/);
  });
});
