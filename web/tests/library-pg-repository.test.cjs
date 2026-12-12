'use strict';

/**
 * The PostgreSQL report library (web/lib/data/report-library-pg.cjs) over a recording fake database: every
 * statement is parameterized and filtered by scope, and the row-to-answer mapping and the conflict,
 * tombstone and permission branches hold. Behavior against a real server: library-database-integration.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createPgReportLibrary } = require('../lib/data/report-library-pg.cjs');
const {
  publishedReport,
  files,
  ACME,
  ALICE,
  BOB,
  NO_REPORT_FILTERS,
  NO_FINDING_FILTERS,
} = require('./helpers/library-conformance.cjs');

/** A database fake: answer(text, params) returns the rows of each statement; every call is recorded. */
function recordingDb(answer = () => []) {
  const calls = [];
  const run = async (text, params) => {
    calls.push({ text: text.replace(/\s+/g, ' ').trim(), params });
    return { rows: (await answer(text.replace(/\s+/g, ' ').trim(), params)) || [] };
  };
  return {
    calls,
    query: run,
    transaction: async work => {
      calls.push({ text: 'BEGIN', params: [] });
      const result = await work({ query: run });
      calls.push({ text: 'COMMIT', params: [] });
      return result;
    },
  };
}

const HOSTILE = "'; DROP TABLE library_reports; --";

function assertParameterizedAndScoped(calls, scope, secrets = []) {
  for (const call of calls) {
    if (['BEGIN', 'COMMIT'].includes(call.text)) continue;
    assert.ok(Array.isArray(call.params), call.text);
    assert.equal(call.params[0], scope, `the first parameter is the scope: ${call.text}`);
    assert.match(
      call.text,
      /\bscope = \$1\b|VALUES \(\$1,/,
      `filtered or keyed by scope: ${call.text}`,
    );
    for (const secret of [scope, ...secrets])
      assert.equal(call.text.includes(secret), false, `a value entered the SQL text: ${call.text}`);
  }
}

describe('Feature: every statement is parameterized and scoped', () => {
  it('Scenario: Given hostile search text, ids and names when every repository method runs then no value appears in SQL text and each statement binds the scope as $1', async () => {
    const db = recordingDb(text => {
      if (text.startsWith('INSERT INTO library_reports')) return [{ id: 'x' }];
      if (text.startsWith('SELECT count(*)')) return [{ total: '0' }];
      return [];
    });
    const library = createPgReportLibrary({ db });
    const report = publishedReport({ title: HOSTILE, workspace: HOSTILE });
    await library.upsert(ACME, { id: ALICE.id, name: HOSTILE }, report, files({ docx: true }));
    await library.versions(ACME, ALICE.id);
    await library.list(ACME, ALICE.id, {
      ...NO_REPORT_FILTERS,
      q: HOSTILE,
      source: 'scan-import',
      agent: 'appsec-fp-reviewer',
      mine: true,
    });
    for (const disposition of ['UNVERIFIED', 'NONE', HOSTILE])
      await library.findings(ACME, ALICE.id, {
        ...NO_FINDING_FILTERS,
        q: HOSTILE,
        severity: 'HIGH',
        disposition,
        source: 'other',
        report: report.id,
        mine: true,
      });
    await library.facets(ACME, ALICE.id);
    await library.get(ACME, report.id, ALICE.id);
    await library.artifact(ACME, report.id, 'pdf');
    await library.exists(ACME, report.id);
    await library.remove(ACME, report.id, { id: ALICE.id });
    assert.ok(db.calls.length > 15);
    assertParameterizedAndScoped(db.calls, ACME, [HOSTILE, report.id, ALICE.id]);
    const insert = db.calls.find(call => call.text.startsWith('INSERT INTO library_findings'));
    assert.match(insert.text, /VALUES \(\$1, \$2, \$5, .*\$3, \$4\), \(\$1, \$2, /);
  });

  it('Scenario: Given an invalid scope or a malformed report id when a method is called then no statement runs', async () => {
    const db = recordingDb();
    const library = createPgReportLibrary({ db });
    await assert.rejects(library.list("org:org_x' OR 1=1", ALICE.id, NO_REPORT_FILTERS), /scope/);
    assert.equal(await library.get(ACME, '../../etc', ALICE.id), null);
    assert.equal(await library.artifact(ACME, 'a b', 'md'), null);
    assert.equal(await library.artifact(ACME, 'abc', 'exe'), null);
    assert.equal(await library.remove(ACME, 'a/b', { id: ALICE.id }), null);
    assert.deepEqual(db.calls, []);
  });

  it('Scenario: Given more findings than one INSERT batch when a report is upserted then they are inserted in batches of 500 rows', async () => {
    const db = recordingDb(text =>
      text.startsWith('INSERT INTO library_reports') ? [{ id: 'x' }] : [],
    );
    const library = createPgReportLibrary({ db });
    const findings = Array.from({ length: 1201 }, (_, index) => ({
      id: `AR-${index}`,
      title: `Finding ${index}`,
      severity: 'LOW',
    }));
    await library.upsert(ACME, ALICE, publishedReport({ findings }), files());
    const inserts = db.calls.filter(call => call.text.startsWith('INSERT INTO library_findings'));
    assert.deepEqual(
      inserts.map(call => (call.params.length - 4) / 17),
      [500, 500, 201],
    );
  });
});

describe('Feature: the upsert, delete and answer branches', () => {
  it('Scenario: Given the INSERT updates no row because another member owns the id when Alice upserts then it is refused as an owner conflict', async () => {
    const db = recordingDb(text =>
      text.startsWith('SELECT owner_id, deleted_at')
        ? [{ owner_id: BOB.id, deleted_at: null }]
        : [],
    );
    const library = createPgReportLibrary({ db });
    await assert.rejects(
      library.upsert(ACME, ALICE, publishedReport(), files()),
      error => error.code === 'library_owner_conflict',
    );
    assert.equal(
      db.calls.some(call => call.text.startsWith('INSERT INTO library_findings')),
      false,
    );
  });

  it("Scenario: Given the owner's own tombstone when the owner upserts then it answers deleted and writes nothing else", async () => {
    const db = recordingDb(text =>
      text.startsWith('SELECT owner_id, deleted_at')
        ? [{ owner_id: ALICE.id, deleted_at: '1700000000000' }]
        : [],
    );
    const library = createPgReportLibrary({ db });
    const report = publishedReport();
    assert.deepEqual(await library.upsert(ACME, ALICE, report, files()), {
      status: 'deleted',
      id: report.id,
    });
    assert.equal(
      db.calls.some(call =>
        /^(?:DELETE|INSERT INTO library_(?:findings|artifacts))/.test(call.text),
      ),
      false,
    );
  });

  it('Scenario: Given a stored row with string bigints when reports are listed then numbers, formats, quality and URLs are mapped', async () => {
    const id = 'aaaaaaaa-0000-4000-8000-00000000abcd';
    const db = recordingDb(text => {
      if (text.startsWith('SELECT count(*)')) return [{ total: '1' }];
      return [
        {
          id,
          owner_id: BOB.id,
          owner_name: 'Bob Builder',
          agent_id: 'appsec-fp-reviewer',
          label: 'Finding Review',
          title: 'Import',
          source_kind: 'scan-import',
          source_label: 'MobSF import',
          workspace: 'mobile',
          created_at: '1700000000123',
          finding_count: 3,
          severity_counts: { HIGH: 3 },
          upload: {
            target: 'servicenow',
            state: 'succeeded',
            records: [],
            message: 'Uploaded',
            finishedAt: 5,
          },
          local: null,
          quality_status: 'format-checked',
          quality_issue_count: '0',
          has_pdf: true,
          has_docx: false,
        },
      ];
    });
    const result = await createPgReportLibrary({ db }).list(ACME, ALICE.id, NO_REPORT_FILTERS);
    assert.equal(result.total, 1);
    const [report] = result.reports;
    assert.equal(report.createdAt, 1700000000123);
    assert.equal(report.mine, false);
    assert.deepEqual(report.severityCounts, {
      CRITICAL: 0,
      HIGH: 3,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
      UNSPECIFIED: 0,
    });
    assert.deepEqual(report.quality, { status: 'format-checked', issueCount: 0 });
    assert.equal(report.pdfUrl, `/api/library/reports/${id}/pdf`);
    assert.equal(report.previewUrl, `/api/library/reports/${id}`);
    assert.equal(report.upload.state, 'succeeded');
  });

  it('Scenario: Given a report owned by Bob when Alice without manageFindings deletes it then it is refused before anything is deleted', async () => {
    const db = recordingDb(text =>
      text.startsWith('SELECT owner_id FROM') ? [{ owner_id: BOB.id }] : [],
    );
    const library = createPgReportLibrary({ db });
    await assert.rejects(
      library.remove(ACME, 'aaaaaaaa-0000-4000-8000-000000000001', { id: ALICE.id }),
      error => error.status === 403 && error.code === 'library_delete_forbidden',
    );
    assert.equal(
      db.calls.some(call => call.text.startsWith('DELETE') || call.text.startsWith('UPDATE')),
      false,
    );
    assert.match(
      db.calls.find(call => call.text.startsWith('SELECT owner_id')).text,
      /FOR UPDATE$/,
    );
  });

  it('Scenario: Given a database without transaction when the library is created then it is refused', () => {
    assert.throws(() => createPgReportLibrary({ db: { query() {} } }), /query and transaction/);
  });
});
