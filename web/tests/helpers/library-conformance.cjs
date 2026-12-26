'use strict';

/**
 * The report library repository contract, as one scenario list that runs against every implementation:
 * the file repository (library-file-repository.test.cjs) and PostgreSQL (the opt-in
 * library-database-integration.test.cjs). Both must answer identically.
 *
 * runLibraryConformance({ describe, it, create }) registers the scenarios; create(t, options) resolves to
 * a fresh, empty repository built with options (for example { quotas }) and registers its own cleanup
 * on t.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const model = require('../../lib/data/library-model.cjs');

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

    it('Scenario: Given findings that other reports have again, moved, twice in a file or elsewhere, when reports are published, changed and deleted, then each finding is counted once per live report that has it', async t => {
      const library = await create(t);
      const at = (id, location, overrides) =>
        finding(id, { rule: 'js.xss', evidence: [], location, ...overrides });
      const counts = async () =>
        Object.fromEntries(
          (await library.findings(ACME, ALICE.id, NO_FINDING_FILTERS)).findings.map(row => [
            row.id,
            row.foundCount,
          ]),
        );
      const first = publishedReport({
        findings: [at('A-1', 'src/a.js:10'), at('A-2', 'src/a.js:20'), at('A-3', 'src/b.js:1')],
      });
      await library.upsert(ACME, ALICE, first, files());
      assert.deepEqual(await counts(), { 'A-1': 1, 'A-2': 1, 'A-3': 1 });
      // Another member's report: the first match again with its line moved, a rule of its own, a title
      // in place of a rule, and a workspace of its own.
      const again = publishedReport({
        findings: [
          at('B-1', 'src/a.js:12-14:3'),
          at('B-2', 'src/a.js:20', { rule: 'js.sqli' }),
          at('B-3', 'https://shop.example.test:8443', { rule: '', title: 'Weak TLS' }),
        ],
      });
      const elsewhere = publishedReport({
        workspace: 'other-service',
        findings: [at('C-1', 'src/a.js:10')],
      });
      await library.upsert(ACME, BOB, again, files());
      await library.upsert(ACME, BOB, elsewhere, files());
      await library.upsert(BETA, CAROL, publishedReport({ findings: first.findings }), files());
      const both = { 'A-1': 2, 'A-2': 1, 'A-3': 1, 'B-1': 2, 'B-2': 1, 'B-3': 1, 'C-1': 1 };
      assert.deepEqual(await counts(), both);
      // A new version of a report that had it already does not count again; what it no longer has does not count.
      await library.upsert(
        ACME,
        BOB,
        { ...again, version: 'v2', findings: [again.findings[0], at('B-4', 'src/b.js:9')] },
        files(),
      );
      const changed = { 'A-1': 2, 'A-2': 1, 'A-3': 2, 'B-1': 2, 'B-4': 2, 'C-1': 1 };
      assert.deepEqual(await counts(), changed);
      await library.remove(ACME, first.id, { id: ALICE.id });
      assert.deepEqual(await counts(), { 'B-1': 1, 'B-4': 1, 'C-1': 1 });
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
        agentId: 'appsec-findings-reviewer',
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
      assert.deepEqual(await ids({ agent: 'appsec-findings-reviewer' }), [old.id]);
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

  describe('Feature: quotas per member and per library', () => {
    const over = error => error.code === 'library_quota_exceeded' && error.rejected === true;

    it('Scenario: Given a member at the report quota when a new report is published then it is refused and nothing is stored, while a new version of a held report and a colleague still publish until the library quota', async t => {
      const library = await create(t, { quotas: { ownerReports: 2, scopeReports: 3 } });
      const first = publishedReport({ title: 'First' });
      await library.upsert(ACME, ALICE, first, files());
      await library.upsert(ACME, ALICE, publishedReport({ title: 'Second' }), files());
      const third = publishedReport({ title: 'Third' });
      await assert.rejects(library.upsert(ACME, ALICE, third, files()), error => {
        assert.ok(over(error));
        assert.equal(error.quota, 'ownerReports');
        assert.match(error.message, /you already keep 2 reports in the library/);
        return true;
      });
      assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 2);
      assert.equal(await library.exists(ACME, third.id), false);
      assert.deepEqual(
        await library.upsert(
          ACME,
          ALICE,
          { ...first, title: 'First, updated', version: 'v2' },
          files(),
        ),
        { status: 'published', id: first.id },
      );
      await library.upsert(ACME, BOB, publishedReport({ title: 'Bob one' }), files());
      await assert.rejects(
        library.upsert(ACME, BOB, publishedReport({ title: 'Bob two' }), files()),
        error => over(error) && error.quota === 'scopeReports',
      );
      // Another company has its own quota.
      await library.upsert(BETA, CAROL, publishedReport(), files());
      // A deleted report no longer counts.
      await library.remove(ACME, first.id, { id: ALICE.id });
      assert.equal((await library.upsert(ACME, ALICE, third, files())).status, 'published');
    });

    it('Scenario: Given byte and finding quotas when versions are published then each costs its files plus its stored text, only the replaced version is left out of the usage, and a version that would pass a quota keeps the old one', async t => {
      const report = publishedReport();
      const textOf = value => model.reportTextBytes(model.normalizePublishedReport(value));
      const text = textOf(report);
      const library = await create(t, {
        quotas: { ownerBytes: text + 100, scopeBytes: 10 * text + 1000 },
      });
      const md = size => ({ md: Buffer.alloc(size, 'm') });
      await library.upsert(ACME, ALICE, report, md(60));
      // Replacing the same report: its own text and 60 bytes are not counted twice.
      await library.upsert(ACME, ALICE, { ...report, version: 'v2' }, md(90));
      await assert.rejects(
        library.upsert(ACME, ALICE, publishedReport(), md(11)),
        error => over(error) && error.quota === 'ownerBytes',
      );
      // More than a minor update (UPDATE_ALLOWANCE) may grow it: no headroom past the quota.
      const tooBig = { ...report, version: 'v3', title: 'Too big' };
      await assert.rejects(
        library.upsert(ACME, ALICE, tooBig, md(model.UPDATE_ALLOWANCE.growth + 200)),
        error => over(error) && error.quota === 'ownerBytes',
      );
      const [kept] = (await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports;
      assert.equal(kept.title, 'Checkout service review');
      assert.equal((await library.versions(ACME, ALICE.id)).get(report.id), 'v2');
      assert.equal((await library.artifact(ACME, report.id, 'md')).content.length, 90);
    });

    it('Scenario: Given a member at their byte quota when the ServiceNow upload outcome of a report the library holds changes then that version is published within the headroom, while a new report and a version with one more finding are refused', async t => {
      const record = { number: 'ISST0012345', state: 'uploading' };
      const report = publishedReport({
        upload: {
          state: 'uploading',
          records: [record],
          message: 'Uploading the report to ISST0012345.',
        },
      });
      const textOf = value => model.reportTextBytes(model.normalizePublishedReport(value));
      const quota = 64 * 1024;
      const library = await create(t, { quotas: { ownerBytes: quota, scopeBytes: 16 * quota } });
      const md = { md: Buffer.alloc(quota - textOf(report), 'm') };
      await library.upsert(ACME, ALICE, report, md);
      await assert.rejects(
        library.upsert(ACME, ALICE, publishedReport(), files()),
        error => over(error) && error.quota === 'ownerBytes',
      );
      const warning =
        'The summary work note could not be added: ServiceNow answered HTTP 403 for the update of ISST0012345.';
      const outcome = {
        ...report,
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
      assert.ok(textOf(outcome) > textOf(report), 'the outcome grows the report');
      assert.deepEqual(await library.upsert(ACME, ALICE, outcome, md), {
        status: 'published',
        id: report.id,
      });
      const [listed] = (await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).reports;
      assert.equal(listed.upload.state, 'succeeded');
      assert.equal(listed.upload.records[0].warning, warning);
      await assert.rejects(
        library.upsert(
          ACME,
          ALICE,
          { ...outcome, version: 'v3', findings: [...report.findings, finding('AR-003')] },
          md,
        ),
        error => over(error) && error.quota === 'ownerBytes',
      );
      assert.equal((await library.versions(ACME, ALICE.id)).get(report.id), 'v2');
    });

    it('Scenario: Given a finding quota when a version with more findings than it allows is published then it is refused and the old version keeps its findings', async t => {
      const library = await create(t, { quotas: { ownerFindings: 3, scopeFindings: 100 } });
      const report = publishedReport();
      await library.upsert(ACME, ALICE, report, files());
      await assert.rejects(
        library.upsert(
          ACME,
          ALICE,
          {
            ...report,
            version: 'v4',
            findings: ['A-1', 'A-2', 'A-3', 'A-4'].map(id => finding(id)),
          },
          files(),
        ),
        error => over(error) && error.quota === 'ownerFindings',
      );
      assert.equal((await library.findings(ACME, ALICE.id, NO_FINDING_FILTERS)).total, 2);
    });

    it('Scenario: Given a byte quota when a report with a tiny Markdown file carries finding bodies, evidence and notes past it then it is refused, and the text of every report already held counts toward the quota', async t => {
      const library = await create(t, { quotas: { ownerBytes: 64 * 1024, scopeBytes: 96 * 1024 } });
      const tiny = { md: Buffer.from('# r') };
      const wordy = (size, title) =>
        publishedReport({
          title,
          conversionNote: 'n'.repeat(1000),
          quality: { status: 'needs-review', issues: ['i'.repeat(1000)] },
          findings: [
            finding('AR-001', { body: 'b'.repeat(size), evidence: ['src/a.js:1'.repeat(40)] }),
          ],
        });
      await assert.rejects(
        library.upsert(ACME, ALICE, wordy(70 * 1024, 'Too wordy'), tiny),
        error => {
          assert.ok(over(error));
          assert.equal(error.quota, 'ownerBytes');
          assert.match(error.message, /its files and findings \(\d+(\.\d)? KiB\)/);
          return true;
        },
      );
      // Each report also carries about 3 KiB of notes: Alice holds about 43 KiB, so 33 more do not
      // fit her 64 KiB; with Bob's 43 KiB held, 13 more fit his own quota but not the company's 96 KiB.
      await library.upsert(ACME, ALICE, wordy(40 * 1024, 'Held'), tiny);
      await assert.rejects(
        library.upsert(ACME, ALICE, wordy(30 * 1024, 'Second'), tiny),
        error => over(error) && error.quota === 'ownerBytes',
      );
      await library.upsert(ACME, BOB, wordy(40 * 1024, 'Bob held'), tiny);
      await assert.rejects(
        library.upsert(ACME, BOB, wordy(10 * 1024, 'Bob second'), tiny),
        error => over(error) && error.quota === 'scopeBytes',
      );
      assert.equal((await library.list(ACME, ALICE.id, NO_REPORT_FILTERS)).total, 2);
    });
  });

  describe('Feature: text every repository can store', () => {
    it('Scenario: Given finding evidence, quality issues and an upload message with lone UTF-16 surrogates when the report is published and read then it is stored with U+FFFD in their place', async t => {
      const library = await create(t);
      const report = JSON.parse(
        JSON.stringify(
          publishedReport({
            title: 'Surrogates \ud800 review',
            quality: { status: 'needs-review', issues: ['bad \udc00 issue'] },
            findings: [finding('AR-001', { evidence: ['src/a.js:1 \ud800'], body: 'Body \udfff' })],
            upload: { state: 'failed', message: 'Not uploaded \ud800', records: [] },
          }),
        ),
      );
      assert.equal((await library.upsert(ACME, ALICE, report, files())).status, 'published');
      const read = await library.get(ACME, report.id, BOB.id);
      assert.equal(read.title, 'Surrogates � review');
      assert.deepEqual(read.findings[0].evidence, ['src/a.js:1 �']);
      assert.equal(read.findings[0].body, 'Body �');
      assert.deepEqual(read.quality.issues, ['bad � issue']);
      assert.equal(read.upload.message, 'Not uploaded �');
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
