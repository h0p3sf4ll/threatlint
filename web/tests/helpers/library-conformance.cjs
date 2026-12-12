'use strict';

/**
 * The report library repository contract, as one scenario list that runs against every implementation:
 * the file repository (library-file-repository.test.cjs) and PostgreSQL (the opt-in
 * library-database-integration.test.cjs). Both must answer identically.
 *
 * runLibraryConformance({ describe, it, create }) registers the scenarios; create(t) resolves to a fresh,
 * empty repository and registers its own cleanup on t.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const ACME = 'org:org_Acme123';
const BETA = 'org:org_Beta456';
const ALICE = Object.freeze({ id: '11111111-1111-4111-8111-111111111111', name: 'Alice Analyst' });
const BOB = Object.freeze({ id: '22222222-2222-4222-8222-222222222222', name: 'Bob Builder' });
const CAROL = Object.freeze({ id: '33333333-3333-4333-8333-333333333333', name: 'Carol Beta' });
const PAGE = Object.freeze({ offset: 0, limit: 50 });
const NO_REPORT_FILTERS = Object.freeze({ q: '', source: '', agent: '', mine: false, ...PAGE });
const NO_FINDING_FILTERS = Object.freeze({
  q: '',
  severity: '',
  disposition: '',
  source: '',
  report: '',
  mine: false,
  ...PAGE,
});

let sequence = 0;
/** A distinct report id per call. */
function reportId() {
  sequence++;
  return `aaaaaaaa-0000-4000-8000-${String(sequence).padStart(12, '0')}`;
}

function finding(id, overrides = {}) {
  return {
    id,
    title: `Finding ${id}`,
    severity: 'MEDIUM',
    confidence: 'PLAUSIBLE',
    disposition: '',
    unverified: false,
    evidence: [`src/${id.toLowerCase()}.js:10`],
    located: true,
    body: `- Severity: MEDIUM\n\nBody of ${id}.`,
    rule: `rule.${id.toLowerCase()}`,
    cwe: 'CWE-79',
    scanner: 'semgrep',
    fingerprint: crypto.createHash('sha256').update(id).digest('hex').slice(0, 20),
    ...overrides,
  };
}

/** A valid PublishedReport, as a worker sends it. */
function publishedReport(overrides = {}) {
  const id = overrides.id || reportId();
  return {
    id,
    agentId: 'appsec-code-reviewer',
    label: 'Code review',
    title: 'Checkout service review',
    sourceKind: 'agent-review',
    sourceLabel: 'Code review',
    workspace: 'checkout-service',
    createdAt: 1_700_000_000_000,
    summary: '## Executive summary\n\nTwo findings.',
    quality: { status: 'needs-review', issues: ['AR-002: severity was not explicitly reported.'] },
    conversionNote: '',
    findings: [
      finding('AR-001', { severity: 'HIGH' }),
      finding('AR-002', { severity: 'LOW', disposition: 'TRUE POSITIVE', unverified: true }),
    ],
    local: {
      sessionId: 'bbbbbbbb-0000-4000-8000-000000000001',
      agentId: 'appsec-code-reviewer',
      timestamp: 1_700_000_000_000,
    },
    upload: null,
    version: 'v1',
    ...overrides,
  };
}

function files({ markdown = '# Checkout service review\n\nBody.', pdf = true, docx = false } = {}) {
  return {
    md: Buffer.from(markdown, 'utf8'),
    ...(pdf ? { pdf: Buffer.from('%PDF-1.7 fixture') } : {}),
    ...(docx ? { docx: Buffer.from('PK fixture docx') } : {}),
  };
}

function runLibraryConformance({ describe, it, create }) {
  describe('Feature: publishing and listing shared reports', () => {
    it('Scenario: Given Alice publishes a report when Alice and Bob list the company library then both see it, owned by Alice, mine only for Alice', async t => {
      const library = await create(t);
      const report = publishedReport();
      assert.deepEqual(await library.upsert(ACME, ALICE, report, files()), {
        status: 'published',
        id: report.id,
      });
      const own = await library.list(ACME, ALICE.id, NO_REPORT_FILTERS);
      assert.equal(own.total, 1);
      assert.deepEqual(own.reports[0], {
        id: report.id,
        title: 'Checkout service review',
        label: 'Code review',
        agentId: 'appsec-code-reviewer',
        sourceKind: 'agent-review',
        sourceLabel: 'Code review',
        workspace: 'checkout-service',
        createdAt: 1_700_000_000_000,
        findingCount: 2,
        severityCounts: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 1, INFO: 0, UNSPECIFIED: 0 },
        owner: { id: ALICE.id, name: 'Alice Analyst' },
        mine: true,
        formats: { md: true, pdf: true, docx: false },
        mdUrl: `/api/library/reports/${report.id}/md`,
        pdfUrl: `/api/library/reports/${report.id}/pdf`,
        docxUrl: null,
        previewUrl: `/api/report/${report.local.sessionId}/appsec-code-reviewer/1700000000000/json`,
        sessionId: report.local.sessionId,
        upload: null,
        quality: { status: 'needs-review', issueCount: 1 },
      });
      const other = (await library.list(ACME, BOB.id, NO_REPORT_FILTERS)).reports[0];
      assert.equal(other.mine, false);
      assert.deepEqual(other.owner, { id: ALICE.id, name: 'Alice Analyst' });
      assert.equal(other.previewUrl, `/api/library/reports/${report.id}`);
      assert.equal(other.sessionId, null);
    });

    it('Scenario: Given reports in two companies when each company lists, searches, counts, reads or downloads then it never sees the other company', async t => {
      const library = await create(t);
      const acme = publishedReport({ title: 'Shared title' });
      const beta = publishedReport({ title: 'Shared title' });
      await library.upsert(ACME, ALICE, acme, files());
      await library.upsert(BETA, CAROL, beta, files());
      const acmeList = await library.list(ACME, ALICE.id, { ...NO_REPORT_FILTERS, q: 'shared' });
      assert.deepEqual(
        acmeList.reports.map(report => report.id),
        [acme.id],
      );
      assert.deepEqual(
        (await library.findings(BETA, CAROL.id, NO_FINDING_FILTERS)).findings.map(f => f.reportId),
        [beta.id, beta.id],
      );
      assert.equal((await library.facets(BETA, CAROL.id)).reports, 1);
      assert.equal(await library.get(BETA, acme.id, CAROL.id), null);
      assert.equal(await library.artifact(BETA, acme.id, 'md'), null);
      assert.equal(await library.exists(BETA, acme.id), false);
      assert.deepEqual([...(await library.versions(BETA, ALICE.id))], []);
      assert.equal(
        await library.remove(BETA, acme.id, { id: CAROL.id, manageFindings: true }),
        null,
      );
      assert.equal(await library.exists(ACME, acme.id), true);
    });

    it('Scenario: Given a personal scope and a company scope for the same person when each lists then the reports stay apart', async t => {
      const library = await create(t);
      const personal = `personal:${ALICE.id}`;
      const own = publishedReport();
      await library.upsert(personal, ALICE, own, files());
      assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
      assert.equal((await library.list(personal, ALICE.id, NO_REPORT_FILTERS)).total, 1);
    });

    it('Scenario: Given an invalid scope when any method is called then it throws before reading anything', async t => {
      const library = await create(t);
      for (const scope of ['', 'org:', "org:org_x' OR '1'='1", 'personal:not-a-uuid', 'acme'])
        await assert.rejects(library.list(scope, ALICE.id, NO_REPORT_FILTERS), /scope/);
    });
  });

  describe('Feature: versions, updates, owner conflicts and tombstones', () => {
    it("Scenario: Given published reports when versions are read then each of the owner's ids maps to its version, and other owners' ids are absent", async t => {
      const library = await create(t);
      const a = publishedReport({ version: 'a1' });
      const b = publishedReport({ version: 'b7' });
      await library.upsert(ACME, ALICE, a, files());
      await library.upsert(ACME, BOB, b, files());
      assert.deepEqual(new Map([[a.id, 'a1']]), await library.versions(ACME, ALICE.id));
    });

    it('Scenario: Given a published report when its owner publishes a new version then title, findings and files are replaced and the PDF is gone when no longer sent', async t => {
      const library = await create(t);
      const report = publishedReport();
      await library.upsert(ACME, ALICE, report, files());
      await library.upsert(
        ACME,
        { ...ALICE, name: 'Alice Renamed' },
        { ...report, title: 'Second title', version: 'v2', findings: [finding('AR-009')] },
        files({ markdown: '# Second', pdf: false, docx: true }),
      );
      const [listed] = (await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports;
      assert.equal(listed.title, 'Second title');
      assert.equal(listed.findingCount, 1);
      assert.deepEqual(listed.owner, { id: ALICE.id, name: 'Alice Renamed' });
      assert.deepEqual(listed.formats, { md: true, pdf: false, docx: true });
      assert.equal(await library.artifact(ACME, report.id, 'pdf'), null);
      assert.equal(
        (await library.artifact(ACME, report.id, 'docx')).content.toString(),
        'PK fixture docx',
      );
      assert.deepEqual(
        (await library.findings(ACME, ALICE.id, NO_FINDING_FILTERS)).findings.map(f => f.id),
        ['AR-009'],
      );
      assert.equal((await library.versions(ACME, ALICE.id)).get(report.id), 'v2');
    });

    it("Scenario: Given Alice's report when Bob's worker publishes a report with the same id then it is refused and Alice's report is unchanged", async t => {
      const library = await create(t);
      const report = publishedReport();
      await library.upsert(ACME, ALICE, report, files());
      await assert.rejects(
        library.upsert(ACME, BOB, { ...report, title: 'Hijacked', version: 'v9' }, files()),
        error => error.code === 'library_owner_conflict' && error.rejected === true,
      );
      const [listed] = (await library.list(ACME, BOB.id, NO_REPORT_FILTERS)).reports;
      assert.equal(listed.title, 'Checkout service review');
      assert.equal(listed.owner.id, ALICE.id);
    });

    it('Scenario: Given a deleted report when its owner publishes it again then nothing is stored and versions says deleted', async t => {
      const library = await create(t);
      const report = publishedReport();
      await library.upsert(ACME, ALICE, report, files());
      const tombstone = await library.remove(ACME, report.id, {
        id: ALICE.id,
        manageFindings: false,
      });
      assert.equal(tombstone.id, report.id);
      assert.equal(tombstone.ownerId, ALICE.id);
      assert.equal(tombstone.deletedBy, ALICE.id);
      assert.ok(Number.isSafeInteger(tombstone.deletedAt));
      assert.deepEqual(await library.upsert(ACME, ALICE, { ...report, version: 'v2' }, files()), {
        status: 'deleted',
        id: report.id,
      });
      assert.equal((await library.versions(ACME, ALICE.id)).get(report.id), 'deleted');
      assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
      assert.equal((await library.findings(ACME, ALICE.id, NO_FINDING_FILTERS)).total, 0);
      assert.equal(await library.get(ACME, report.id, ALICE.id), null);
      assert.equal(await library.artifact(ACME, report.id, 'md'), null);
      assert.equal(await library.remove(ACME, report.id, { id: ALICE.id }), null);
    });

    it("Scenario: Given Alice's report when Bob deletes it without manageFindings then it is refused with 403, and with manageFindings it is deleted", async t => {
      const library = await create(t);
      const report = publishedReport();
      await library.upsert(ACME, ALICE, report, files());
      await assert.rejects(
        library.remove(ACME, report.id, { id: BOB.id, manageFindings: false }),
        error => error.status === 403 && error.code === 'library_delete_forbidden',
      );
      assert.equal(await library.exists(ACME, report.id), true);
      const removed = await library.remove(ACME, report.id, { id: BOB.id, manageFindings: true });
      assert.equal(removed.ownerId, ALICE.id);
      assert.equal(removed.deletedBy, BOB.id);
      assert.equal(await library.exists(ACME, report.id), false);
    });

    it('Scenario: Given a PublishedReport for an AVIT batch or one without findings when it is upserted then it is refused', async t => {
      const library = await create(t);
      await assert.rejects(
        library.upsert(ACME, ALICE, publishedReport({ avit: true }), files()),
        error => error.code === 'library_report_avit',
      );
      const { findings: _findings, ...noFindings } = publishedReport();
      await assert.rejects(library.upsert(ACME, ALICE, noFindings, files()), /findings list/);
      await assert.rejects(
        library.upsert(ACME, ALICE, publishedReport(), { pdf: Buffer.from('x') }),
        /no Markdown file/,
      );
      assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 0);
    });
  });

  describe('Feature: filters, order and pages', () => {
    async function seeded(t) {
      const library = await create(t);
      const old = publishedReport({
        title: 'Old import',
        sourceKind: 'scan-import',
        sourceLabel: 'MobSF import',
        agentId: 'appsec-fp-reviewer',
        workspace: 'mobile-app',
        createdAt: 1_600_000_000_000,
        findings: [
          finding('FP-001', { severity: 'CRITICAL', disposition: 'FALSE POSITIVE' }),
          finding('FP-002', { severity: 'HIGH', disposition: 'TRUE POSITIVE', unverified: true }),
        ],
      });
      const recent = publishedReport({
        title: 'Recent review',
        createdAt: 1_700_000_000_000,
        findings: [
          finding('AR-001', { severity: 'HIGH' }),
          finding('AR-002', { severity: 'INFO', location: 'https://app.example.test/login' }),
          finding('AR-002', { severity: 'INFO', title: 'Duplicate id kept' }),
        ],
      });
      await library.upsert(ACME, ALICE, old, files());
      await library.upsert(ACME, BOB, recent, files());
      return { library, old, recent };
    }

    it('Scenario: Given reports from two members when findings are listed then they come CRITICAL first, then newest report, then finding id, duplicates included', async t => {
      const { library, old, recent } = await seeded(t);
      const result = await library.findings(ACME, ALICE.id, NO_FINDING_FILTERS);
      assert.equal(result.total, 5);
      assert.deepEqual(
        result.findings.map(f => [f.id, f.reportId, f.report.mine]),
        [
          ['FP-001', old.id, true],
          ['AR-001', recent.id, false],
          ['FP-002', old.id, true],
          ['AR-002', recent.id, false],
          ['AR-002', recent.id, false],
        ],
      );
      const first = result.findings[0];
      assert.deepEqual(first.report, {
        id: old.id,
        title: 'Old import',
        sourceKind: 'scan-import',
        sourceLabel: 'MobSF import',
        createdAt: 1_600_000_000_000,
        owner: { id: ALICE.id, name: 'Alice Analyst' },
        mine: true,
        previewUrl: `/api/report/${old.local.sessionId}/appsec-code-reviewer/1700000000000/json`,
      });
      assert.equal(first.location, 'src/fp-001.js:10');
      assert.equal(result.findings[3].location, 'https://app.example.test/login');
      assert.equal(Object.hasOwn(first, 'body'), false);
    });

    it('Scenario: Given findings of one severity in one report when they are listed then finding ids come in natural order, FP-2 before FP-10', async t => {
      const library = await create(t);
      const report = publishedReport({
        findings: ['FP-10', 'FP-2', 'FP-1', 'FP-001', 'AR-3'].map(id =>
          finding(id, { severity: 'HIGH' }),
        ),
      });
      await library.upsert(ACME, ALICE, report, files());
      const listed = await library.findings(ACME, ALICE.id, NO_FINDING_FILTERS);
      assert.deepEqual(
        listed.findings.map(f => f.id),
        ['AR-3', 'FP-001', 'FP-1', 'FP-2', 'FP-10'],
      );
    });

    it('Scenario: Given seeded findings when each filter is applied then only matching findings are counted and returned', async t => {
      const { library, recent } = await seeded(t);
      const ids = async filters =>
        (
          await library.findings(ACME, ALICE.id, { ...NO_FINDING_FILTERS, ...filters })
        ).findings.map(f => f.id);
      assert.deepEqual(await ids({ severity: 'HIGH' }), ['AR-001', 'FP-002']);
      assert.deepEqual(await ids({ disposition: 'UNVERIFIED' }), ['FP-002']);
      assert.deepEqual(await ids({ disposition: 'FALSE POSITIVE' }), ['FP-001']);
      assert.deepEqual(await ids({ disposition: 'NONE' }), ['AR-001', 'AR-002', 'AR-002']);
      assert.deepEqual(await ids({ source: 'scan-import' }), ['FP-001', 'FP-002']);
      assert.deepEqual(await ids({ report: recent.id }), ['AR-001', 'AR-002', 'AR-002']);
      assert.deepEqual(await ids({ mine: true }), ['FP-001', 'FP-002']);
      assert.deepEqual(await ids({ q: 'rule.fp-002' }), ['FP-002']);
      assert.deepEqual(await ids({ q: 'old import' }), ['FP-001', 'FP-002']);
      assert.deepEqual(await ids({ q: 'app.example.test' }), ['AR-002']);
      assert.deepEqual(await ids({ q: "%' or 1=1 --" }), []);
      const page = await library.findings(ACME, ALICE.id, {
        ...NO_FINDING_FILTERS,
        offset: 1,
        limit: 2,
      });
      assert.equal(page.total, 5);
      assert.deepEqual(
        page.findings.map(f => f.id),
        ['AR-001', 'FP-002'],
      );
      assert.equal(page.offset, 1);
      assert.equal(page.limit, 2);
    });

    it('Scenario: Given seeded reports when report filters are applied then search, source, agent, mine and pages narrow the newest-first list', async t => {
      const { library, old, recent } = await seeded(t);
      const ids = async filters =>
        (await library.list(ACME, ALICE.id, { ...NO_REPORT_FILTERS, ...filters })).reports.map(
          r => r.id,
        );
      assert.deepEqual(await ids({}), [recent.id, old.id]);
      assert.deepEqual(await ids({ q: 'mobsf' }), [old.id]);
      assert.deepEqual(await ids({ q: 'mobile-app' }), [old.id]);
      assert.deepEqual(await ids({ source: 'agent-review' }), [recent.id]);
      assert.deepEqual(await ids({ agent: 'appsec-fp-reviewer' }), [old.id]);
      assert.deepEqual(await ids({ mine: true }), [old.id]);
      assert.deepEqual(await ids({ offset: 1, limit: 1 }), [old.id]);
      assert.equal(
        (await library.list(ACME, ALICE.id, { ...NO_REPORT_FILTERS, offset: 9 })).total,
        2,
      );
    });

    it('Scenario: Given seeded reports when facets are read then reports, findings, mine, severity, disposition and source are counted', async t => {
      const { library } = await seeded(t);
      assert.deepEqual(await library.facets(ACME, ALICE.id), {
        reports: 2,
        findings: 5,
        mine: { reports: 1, findings: 2 },
        severity: { CRITICAL: 1, HIGH: 2, MEDIUM: 0, LOW: 0, INFO: 2, UNSPECIFIED: 0 },
        disposition: { NONE: 3, UNVERIFIED: 1, 'FALSE POSITIVE': 1, 'TRUE POSITIVE': 1 },
        source: {
          'agent-review': 1,
          'scan-import': 1,
          'scanner-review': 0,
          'mcp-client-review': 0,
          other: 0,
        },
      });
    });
  });

  describe('Feature: reading and downloading', () => {
    it('Scenario: Given a published report when another member reads it then the reader has the Markdown, every finding with its body in report order, and the quality issues', async t => {
      const library = await create(t);
      const report = publishedReport();
      await library.upsert(
        ACME,
        ALICE,
        report,
        files({ markdown: '# Full report\n\nÜnïcode body.' }),
      );
      const read = await library.get(ACME, report.id, BOB.id);
      assert.equal(read.markdown, '# Full report\n\nÜnïcode body.');
      assert.equal(read.summary, '## Executive summary\n\nTwo findings.');
      assert.equal(read.mine, false);
      assert.deepEqual(
        read.findings.map(f => [f.id, f.severity, f.body, f.evidence, f.located]),
        [
          ['AR-001', 'HIGH', '- Severity: MEDIUM\n\nBody of AR-001.', ['src/ar-001.js:10'], true],
          ['AR-002', 'LOW', '- Severity: MEDIUM\n\nBody of AR-002.', ['src/ar-002.js:10'], true],
        ],
      );
      assert.deepEqual(read.quality, {
        status: 'needs-review',
        issues: ['AR-002: severity was not explicitly reported.'],
        issueCount: 1,
      });
      assert.equal(read.findings[1].unverified, true);
      assert.equal(await library.get(ACME, 'aaaaaaaa-0000-4000-8000-999999999999', BOB.id), null);
    });

    it('Scenario: Given a report with a title full of punctuation when a file is downloaded then the bytes, the type and a sanitized file name come back', async t => {
      const library = await create(t);
      const report = publishedReport({ title: 'Löwe "quoted"\r\n/../evil; name' });
      await library.upsert(ACME, ALICE, report, files({ pdf: true }));
      const pdf = await library.artifact(ACME, report.id, 'pdf');
      assert.equal(pdf.content.toString(), '%PDF-1.7 fixture');
      assert.equal(pdf.contentType, 'application/pdf');
      assert.match(pdf.filename, /^[\w.-]+\.pdf$/);
      assert.equal(pdf.filename.includes('..'), false);
      const md = await library.artifact(ACME, report.id, 'md');
      assert.equal(md.contentType, 'text/markdown; charset=utf-8');
      assert.equal(await library.artifact(ACME, report.id, 'docx'), null);
      assert.equal(await library.artifact(ACME, report.id, 'exe'), null);
    });
  });
}

module.exports = {
  runLibraryConformance,
  publishedReport,
  finding,
  files,
  reportId,
  ACME,
  BETA,
  ALICE,
  BOB,
  CAROL,
  NO_REPORT_FILTERS,
  NO_FINDING_FILTERS,
};
