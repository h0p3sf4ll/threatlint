'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { AGENT_ALIASES } = require('../lib/agents.cjs');
const { createStore } = require('../lib/store.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');
const { UNAVAILABLE: PDF_UNAVAILABLE } = require('../lib/report-document.cjs');
const {
  createLocalReportLibrary,
  uploadOf,
  versionOf,
  workspaceName,
} = require('../lib/report-library.cjs');
// The rules the local library shares with the gateway's shared library live in the library model.
const {
  parseReportFilters,
  parseFindingFilters,
  findingLocation,
  downloadName,
  compareFindings,
  SOURCE_KINDS,
} = require('../lib/data/library-model.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');

const BASE = Date.UTC(2026, 10, 2, 9, 0, 0);
const PRIVATE_REPO = '/home/alice/private-src/payments-api';

const THREAT_MODEL = `# Threat model

## EXECUTIVE SUMMARY
Two findings in the payments API.

### [TM-001] SQL injection in order search
- Severity: HIGH
- Confidence: CONFIRMED
- Rule: python.sqli
- CWE: CWE-89
Evidence: app/orders.py:42
Proposed fix: parameterize the query.

### [TM-002] Missing rate limit
- Severity: LOW
- Confidence: PLAUSIBLE
Evidence: app/api.py:7
Remediation: add a limiter.
`;

const SCAN_IMPORT = `# Finding review

## EXECUTIVE SUMMARY
Three MobSF findings were triaged.

### [FP-1] Cleartext traffic allowed
- Severity: CRITICAL
- Disposition: TRUE POSITIVE
- Location: \`AndroidManifest.xml\`
- Scanner origin: MobSF
Proposed fix: set usesCleartextTraffic=false. Acceptance: release builds refuse HTTP.

### [FP-10] Debuggable build
- Severity: MEDIUM
- Disposition: FALSE POSITIVE
- Location: \`build.gradle\`
**Evidence**: build.gradle:3 sets debuggable false for release.
**Verified Safe Behavior**: release builds never ship the debug flag.

### [FP-2] Weak hash for session ids
- Severity: MEDIUM
- Disposition: AMBIGUOUS
- Location: \`https://api.contoso.example/login\`
Blocking evidence gap: a runtime capture is needed.
`;

const DOJO_REVIEW = `# Finding review

### [FP-001] Hardcoded secret in settings
- Severity: HIGH
- Disposition: TRUE POSITIVE
- Scanner rule: generic.secrets
Evidence: src/settings.py:12
Proposed fix: move the secret to the vault. Acceptance: no secret in source.
`;

const NO_FINDINGS = '# Code review\n\nNo material findings in the synthetic fixture.\n';

const AVIT_REVIEW = `# Finding review

### [FP-001] AVIT finding that stays in ServiceNow
- Severity: HIGH
- Disposition: TRUE POSITIVE
Evidence: src/avit.py:1
Proposed fix: fix it. Acceptance: tested.
`;

/** One failed upload of the scan-import report, as the snow-upload job records it. */
function failedUpload() {
  return {
    trigger: 'auto',
    state: 'failed',
    records: [
      {
        number: 'ISST0035859',
        state: 'failed',
        step: 'upload-report',
        upstreamStatus: 403,
        code: 'servicenow_forbidden',
        message:
          'Could not upload the report to ISST0035859: the attachment was refused (HTTP 403). Ask a ServiceNow administrator for attachment rights.',
      },
    ],
    message: 'Not uploaded to ISST0035859: the attachment was refused (HTTP 403).',
    attempts: 1,
    startedAt: BASE + 3100,
    finishedAt: BASE + 3200,
  };
}

/**
 * An in-memory store with six saved reports (one in an AVIT batch session), a report writer whose
 * PDF conversion is stubbed, and a scan-import job list the test can change.
 */
async function fixture(t, { convert = convertToPdf } = {}) {
  t.mock.timers.enable({ apis: ['Date'], now: BASE });
  const store = createStore(null);
  const reports = createReportWriter(store, { convertToPdf: convert });
  const sessions = [];
  t.after(() => {
    for (const id of sessions)
      fs.rmSync(path.join(os.tmpdir(), `threatlint-reports-${id}`), {
        recursive: true,
        force: true,
      });
  });
  const session = (repoPath, provenance = null, isTempRepo = false) => {
    const id = store.create(repoPath, isTempRepo);
    sessions.push(id);
    store.sessions.get(id).provenance = provenance;
    return id;
  };
  const save = async (at, agentId, markdown, sessionId, options) => {
    t.mock.timers.setTime(BASE + at);
    return reports.save(agentId, markdown, sessionId, options);
  };

  const payments = session(PRIVATE_REPO);
  const imports = session('/home/alice/.threatlint/workbench/scan-imports', {
    kind: 'scan-import',
    repository: 'Scan imports',
  });
  const dojo = session('/home/alice/.threatlint/workbench/defectdojo-reviews', {
    kind: 'scanner-review',
    tool: 'dojo',
    repository: 'DefectDojo reviews',
  });
  const avit = session('/tmp/threatlint-avit-1/repo', {
    provider: 'github',
    repository: 'contoso/web',
    avit: 'AVIT0001234',
  });
  const clone = session('/tmp/threatlint-clone-9/repo', null, true);

  const legacy = await save(500, 'appsec-code-reviewer', NO_FINDINGS, payments);
  const threat = await save(1000, 'appsec-threat-modeler', THREAT_MODEL, payments, {
    source: { kind: 'agent-review', repository: { kind: 'local-working-tree' } },
  });
  const review = await save(2000, 'appsec-findings-reviewer', DOJO_REVIEW, dojo, {
    title: 'DefectDojo DOJO-7 triage',
    source: {
      kind: 'scanner-review',
      tool: 'dojo',
      reference: 'DOJO-7',
      tuning: { path: 'src/settings.py' },
    },
  });
  const scan = await save(3000, 'appsec-findings-reviewer', SCAN_IMPORT, imports, {
    title: 'MobSF import — app.apk',
    source: { kind: 'scan-import', scanner: 'MobSF', importId: 'job-1', execution: {} },
  });
  const avitReport = await save(4000, 'appsec-findings-reviewer', AVIT_REVIEW, avit);
  const mcp = await save(5000, 'appsec-code-reviewer', NO_FINDINGS, clone, {
    title: 'Client review',
    source: { kind: 'mcp-client-review', execution: 'client-supplied' },
  });

  const jobs = [
    { id: 'job-2', reportId: null, upload: null },
    { id: 'job-1', reportId: scan.id, upload: failedUpload(), servicenow: null },
  ];
  const scanImports = { list: () => jobs };
  const library = createLocalReportLibrary({ store, reports, scanImports });
  return {
    store,
    reports,
    library,
    jobs,
    ids: {
      legacy: legacy.id,
      threat: threat.id,
      review: review.id,
      scan: scan.id,
      avit: avitReport.id,
      mcp: mcp.id,
    },
    saved: { legacy, threat, review, scan, avit: avitReport, mcp },
  };
}

function rejects(work, status, message) {
  assert.throws(work, error => {
    assert.equal(error.status, status);
    if (message instanceof RegExp) assert.match(error.message, message);
    else assert.equal(error.message, message);
    return true;
  });
}

const sha256 = buffer => crypto.createHash('sha256').update(buffer).digest('hex');

describe('Feature: the local report library lists every saved report except AVIT batch reviews', () => {
  it('Scenario: Given reports in four workspaces and an AVIT session, when the library is listed, then it answers newest first without the AVIT report', async t => {
    const { library, ids } = await fixture(t);
    const listed = library.list({});
    assert.deepEqual(
      listed.reports.map(report => report.id),
      [ids.mcp, ids.scan, ids.review, ids.threat, ids.legacy],
    );
    assert.equal(listed.total, 5);
    assert.equal(listed.offset, 0);
    assert.equal(listed.limit, 50);
    assert.deepEqual(listed.unpublished, []);
    assert.equal(
      listed.reports.some(report => report.id === ids.avit),
      false,
    );
  });

  it('Scenario: Given a scan-import report with a failed upload, when it is listed, then the DTO carries the library fields, owner null, mine true and the upload outcome', async t => {
    const { library, ids, saved } = await fixture(t);
    const scan = library.list({ source: 'scan-import' }).reports[0];
    assert.deepEqual(scan, {
      id: ids.scan,
      title: 'MobSF import — app.apk',
      label: 'Finding Review',
      agentId: 'appsec-findings-reviewer',
      sourceKind: 'scan-import',
      sourceLabel: 'MobSF import',
      workspace: 'Scan imports',
      createdAt: BASE + 3000,
      findingCount: 3,
      severityCounts: { CRITICAL: 1, HIGH: 0, MEDIUM: 2, LOW: 0, INFO: 0, UNSPECIFIED: 0 },
      owner: null,
      mine: true,
      formats: { md: true, pdf: true, docx: false },
      mdUrl: `/api/library/reports/${ids.scan}/md`,
      pdfUrl: `/api/library/reports/${ids.scan}/pdf`,
      docxUrl: null,
      previewUrl: `/api/report/${saved.scan.sessionId}/appsec-findings-reviewer/${BASE + 3000}/json`,
      sessionId: saved.scan.sessionId,
      upload: {
        target: 'servicenow',
        state: 'failed',
        records: [
          {
            number: 'ISST0035859',
            state: 'failed',
            message:
              'Could not upload the report to ISST0035859: the attachment was refused (HTTP 403). Ask a ServiceNow administrator for attachment rights.',
          },
        ],
        message: 'Not uploaded to ISST0035859: the attachment was refused (HTTP 403).',
        finishedAt: BASE + 3200,
      },
      quality: { status: 'needs-review', issueCount: saved.scan.quality.issues.length },
    });
  });

  it('Scenario: Given each source kind, when the reports are listed, then the source label and workspace are display names', async t => {
    const { library } = await fixture(t);
    const rows = library
      .list({})
      .reports.map(report => [
        report.sourceKind,
        report.sourceLabel,
        report.workspace,
        report.title,
      ]);
    assert.deepEqual(rows, [
      ['mcp-client-review', 'Code review (MCP client)', 'Cloned repository', 'Client review'],
      ['scan-import', 'MobSF import', 'Scan imports', 'MobSF import — app.apk'],
      ['scanner-review', 'DefectDojo review', 'DefectDojo reviews', 'DefectDojo DOJO-7 triage'],
      ['agent-review', 'Threat model', 'payments-api', 'Threat model'],
      ['other', 'Code review', 'payments-api', 'Code review'],
    ]);
  });

  it('Scenario: Given search text, a source, an agent and mine, when the reports are filtered, then only matching reports are counted and paged', async t => {
    const { library, ids } = await fixture(t);
    const idsOf = query => library.list(query).reports.map(report => report.id);
    assert.deepEqual(idsOf({ q: 'PAYMENTS' }), [ids.threat, ids.legacy]);
    assert.deepEqual(idsOf({ q: 'mobsf' }), [ids.scan]);
    assert.deepEqual(idsOf({ q: 'defectdojo review' }), [ids.review]);
    assert.deepEqual(idsOf({ q: 'finding review' }), [ids.scan, ids.review]);
    assert.deepEqual(idsOf({ source: 'other' }), [ids.legacy]);
    assert.deepEqual(idsOf({ agent: 'appsec-code-reviewer' }), [ids.mcp, ids.legacy]);
    assert.deepEqual(idsOf({ mine: '1' }), idsOf({}));
    assert.deepEqual(idsOf({ q: 'no such report' }), []);
    const page = library.list({ offset: '1', limit: '2', _profile: 'ignored' });
    assert.deepEqual(
      page.reports.map(report => report.id),
      [ids.scan, ids.review],
    );
    assert.deepEqual([page.total, page.offset, page.limit], [5, 1, 2]);
    assert.deepEqual(library.list({ offset: '10' }).reports, []);
  });

  it('Scenario: Given no scan-import job store, when the reports are listed, then no report has an upload', async t => {
    const { store, reports } = await fixture(t);
    const library = createLocalReportLibrary({ store, reports });
    assert.ok(library.list({}).reports.every(report => report.upload === null));
  });
});

describe('Feature: library findings sort by severity, report date and finding id', () => {
  it('Scenario: Given findings across reports, when they are listed, then CRITICAL comes first, then the newer report, then natural finding-id order', async t => {
    const { library, ids } = await fixture(t);
    const listed = library.findings({});
    assert.deepEqual(
      listed.findings.map(finding => [finding.reportId, finding.id]),
      [
        [ids.scan, 'FP-1'],
        [ids.review, 'FP-001'],
        [ids.threat, 'TM-001'],
        [ids.scan, 'FP-2'],
        [ids.scan, 'FP-10'],
        [ids.threat, 'TM-002'],
      ],
    );
    assert.deepEqual([listed.total, listed.offset, listed.limit], [6, 0, 50]);
  });

  it('Scenario: Given a scan-import and an agent finding, when they are listed, then each carries its fields, location and report summary', async t => {
    const { library, ids, saved } = await fixture(t);
    const [first] = library.findings({ severity: 'critical' }).findings;
    assert.deepEqual(first, {
      reportId: ids.scan,
      id: 'FP-1',
      title: 'Cleartext traffic allowed',
      severity: 'CRITICAL',
      confidence: 'UNSPECIFIED',
      disposition: 'TRUE POSITIVE',
      unverified: false,
      rule: '',
      cwe: '',
      scanner: 'MobSF',
      location: 'AndroidManifest.xml',
      fingerprint: saved.scan.findings.find(finding => finding.id === 'FP-1').fingerprint,
      foundCount: 1,
      report: {
        id: ids.scan,
        title: 'MobSF import — app.apk',
        sourceKind: 'scan-import',
        sourceLabel: 'MobSF import',
        createdAt: BASE + 3000,
        owner: null,
        mine: true,
        previewUrl: `/api/report/${saved.scan.sessionId}/appsec-findings-reviewer/${BASE + 3000}/json`,
      },
    });
    const [sqli] = library.findings({ q: 'python.sqli' }).findings;
    assert.equal(sqli.id, 'TM-001');
    assert.equal(sqli.location, 'app/orders.py:42');
    assert.equal(sqli.rule, 'python.sqli');
    assert.equal(sqli.cwe, 'CWE-89');
    assert.equal(sqli.disposition, '');
    assert.equal(sqli.report.sourceKind, 'agent-review');
  });

  it('Scenario: Given the disposition filters, when exact, UNVERIFIED and NONE are asked for, then each answers its findings', async t => {
    const { library } = await fixture(t);
    const idsOf = query => library.findings(query).findings.map(finding => finding.id);
    assert.deepEqual(idsOf({ disposition: 'TRUE POSITIVE' }), ['FP-1', 'FP-001', 'FP-2']);
    assert.deepEqual(idsOf({ disposition: 'false  positive' }), ['FP-10']);
    assert.deepEqual(idsOf({ disposition: 'UNVERIFIED' }), ['FP-2']);
    assert.deepEqual(idsOf({ disposition: 'NONE' }), ['TM-001', 'TM-002']);
    assert.deepEqual(idsOf({ disposition: 'REMEDIATED' }), []);
  });

  it('Scenario: Given search text, a report, a severity and a source, when findings are filtered, then they combine', async t => {
    const { library, ids } = await fixture(t);
    const idsOf = query => library.findings(query).findings.map(finding => finding.id);
    assert.deepEqual(idsOf({ q: 'androidmanifest' }), ['FP-1']);
    assert.deepEqual(idsOf({ q: 'fp-1' }), ['FP-1', 'FP-10']);
    assert.deepEqual(idsOf({ q: 'DOJO-7' }), ['FP-001']);
    assert.deepEqual(idsOf({ q: 'contoso.example' }), ['FP-2']);
    assert.deepEqual(idsOf({ report: ids.threat }), ['TM-001', 'TM-002']);
    assert.deepEqual(idsOf({ report: ids.avit }), []);
    assert.deepEqual(idsOf({ report: ids.scan, severity: 'MEDIUM' }), ['FP-2', 'FP-10']);
    assert.deepEqual(idsOf({ source: 'scanner-review' }), ['FP-001']);
    const page = library.findings({ offset: '4', limit: '1' });
    assert.deepEqual(
      page.findings.map(finding => finding.id),
      ['FP-10'],
    );
    assert.equal(page.total, 6);
  });

  it('Scenario: Given findings of the same severity and report date, when compared, then natural id order and then the report id break the tie', () => {
    const pair = (reportId, id, position = 0) => ({
      finding: { id, severity: 'HIGH', position },
      record: { id: reportId, createdAt: 1 },
    });
    const sorted = [
      pair('b', 'X-1'),
      pair('a', 'X-10'),
      pair('a', 'X-1'),
      pair('a', 'X-2'),
      pair('a', 'X-0'),
    ].sort(compareFindings);
    assert.deepEqual(
      sorted.map(item => `${item.record.id}/${item.finding.id}`),
      ['a/X-0', 'a/X-1', 'b/X-1', 'a/X-2', 'a/X-10'],
    );
  });
});

describe('Feature: library facets count reports and findings for the filters and nav count', () => {
  it('Scenario: Given the saved reports, when the facets are read, then totals, severities, dispositions and sources are counted', async t => {
    const { library } = await fixture(t);
    assert.deepEqual(library.facets(), {
      reports: 5,
      findings: 6,
      mine: { reports: 5, findings: 6 },
      severity: { CRITICAL: 1, HIGH: 2, MEDIUM: 2, LOW: 1, INFO: 0, UNSPECIFIED: 0 },
      disposition: { NONE: 2, UNVERIFIED: 1, 'TRUE POSITIVE': 3, 'FALSE POSITIVE': 1 },
      source: {
        'agent-review': 1,
        'scan-import': 1,
        'scanner-review': 1,
        'mcp-client-review': 1,
        other: 1,
      },
    });
  });

  it('Scenario: Given a report of a runtime and of a security scan, when they are listed, counted and filtered, then each has its own source', async t => {
    const { library, reports, store } = await fixture(t);
    const [payments] = store.sessions.keys();
    for (const kind of ['runtime-scan', 'security-scan']) {
      const { id } = await reports.save('appsec-code-reviewer', NO_FINDINGS, payments, {
        source: { kind },
      });
      const listed = library.list({ source: kind }).reports;
      assert.deepEqual(
        listed.map(report => [report.id, report.sourceKind]),
        [[id, kind]],
      );
      assert.equal(library.facets().source[kind], 1);
    }
    assert.deepEqual(Object.keys(library.facets().source).sort(), [...SOURCE_KINDS].sort());
  });
});

describe('Feature: library queries are validated with specific messages', () => {
  const parse = (query, kind) =>
    kind === 'reports' ? parseReportFilters(query) : parseFindingFilters(query);
  const cases = [
    ['limit 0', { limit: '0' }, 'reports', 'limit must be a whole number from 1 to 200'],
    ['limit 201', { limit: '201' }, 'findings', 'limit must be a whole number from 1 to 200'],
    [
      'a fractional limit',
      { limit: '2.5' },
      'reports',
      'limit must be a whole number from 1 to 200',
    ],
    [
      'a negative offset',
      { offset: '-1' },
      'reports',
      'offset must be a whole number from 0 to 1000000',
    ],
    ['a hexadecimal offset', { offset: '0x10' }, 'findings', /^offset must be a whole number/],
    [
      'an unknown source',
      { source: 'avit' },
      'reports',
      /^Unknown source 'avit'\. Use agent-review, /,
    ],
    [
      'an unknown severity',
      { severity: 'SEVERE' },
      'findings',
      /^Unknown severity 'SEVERE'\. Use /,
    ],
    ['a disposition with symbols', { disposition: 'TP;--' }, 'findings', /^disposition must be/],
    ['a repeated q', { q: ['a', 'b'] }, 'reports', 'Give the q filter once, as plain text'],
    [
      'a long q',
      { q: 'x'.repeat(201) },
      'findings',
      'The search text is longer than 200 characters',
    ],
    ['mine=yes', { mine: 'yes' }, 'reports', 'mine must be 1 or 0'],
    ['a path as agent', { agent: '../x' }, 'reports', /^Unknown agent '\.\.\/x'$/],
    ['a path as report', { report: '../x' }, 'findings', 'Unknown report id'],
  ];
  for (const [name, query, kind, message] of cases) {
    it(`Scenario: Given ${name}, when the ${kind} query is parsed, then it is refused with 400`, () =>
      rejects(() => parse(query, kind), 400, message));
  }

  it('Scenario: Given an empty query, when it is parsed, then the defaults apply', () => {
    assert.deepEqual(parseFindingFilters({}), {
      q: '',
      source: '',
      mine: false,
      offset: 0,
      limit: 50,
      severity: '',
      disposition: '',
      report: '',
    });
    assert.deepEqual(parseReportFilters({ q: '  Mixed Case ', mine: 'true', limit: '200' }), {
      q: 'mixed case',
      source: '',
      mine: true,
      offset: 0,
      limit: 200,
      agent: '',
    });
  });
});

describe('Feature: the library reader payload works with the existing report reader', () => {
  it('Scenario: Given a scan-import report, when its reader payload is read, then it has the reader fields and the library fields', async t => {
    const { library, ids, saved } = await fixture(t);
    const payload = library.get(ids.scan);
    const listed = library.list({ source: 'scan-import' }).reports[0];
    for (const [key, value] of Object.entries(listed)) {
      if (key === 'quality') continue;
      assert.deepEqual(payload[key], value, key);
    }
    assert.match(payload.markdown, /^# Finding Review/);
    assert.equal(payload.summary, saved.scan.summary);
    assert.deepEqual(
      payload.findings.map(finding => [finding.id, finding.location]),
      [
        ['FP-1', 'AndroidManifest.xml'],
        ['FP-10', 'build.gradle:3'],
        ['FP-2', 'https://api.contoso.example/login'],
      ],
    );
    assert.match(payload.findings[0].body, /usesCleartextTraffic/);
    assert.deepEqual(payload.quality, {
      ...saved.scan.quality,
      issueCount: saved.scan.quality.issues.length,
    });
    assert.deepEqual(payload.source, { kind: 'scan-import', scanner: 'MobSF', importId: 'job-1' });
    assert.equal(payload.timestamp, BASE + 3000);
    assert.equal(payload.hasPdf, true);
    assert.equal(payload.hasDocx, false);
    assert.equal(payload.conversionNote, null);
  });

  it('Scenario: Given an AVIT, an unknown and a malformed id, when the reader payload is read, then each is 404 Report not found in the library', async t => {
    const { library, ids } = await fixture(t);
    for (const id of [ids.avit, crypto.randomUUID(), '../sessions.json', ''])
      rejects(() => library.get(id), 404, 'Report not found in the library');
  });

  it('Scenario: Given a report whose Markdown was removed, when its reader payload is read, then it is 404 with what to do', async t => {
    const { library, ids, saved } = await fixture(t);
    fs.rmSync(saved.threat.mdPath);
    rejects(() => library.get(ids.threat), 404, /no longer on disk\. Delete the report/);
  });
});

describe('Feature: library downloads name the file behind each format', () => {
  it('Scenario: Given a titled report with a PDF, when md and pdf are asked for, then each names its file, type and slugged filename', async t => {
    const { library, ids, saved } = await fixture(t);
    assert.deepEqual(library.file(ids.scan, 'md'), {
      path: saved.scan.mdPath,
      contentType: 'text/markdown; charset=utf-8',
      filename: 'MobSF-import-app.apk.md',
    });
    assert.deepEqual(library.file(ids.scan, 'pdf'), {
      path: saved.scan.pdfPath,
      contentType: 'application/pdf',
      filename: 'MobSF-import-app.apk.pdf',
    });
    // An untitled report is named after its listed title, the agent's label, as in the web library.
    assert.equal(library.file(ids.threat, 'md').filename, 'Threat-model.md');
  });

  it('Scenario: Given unavailable formats, when they are asked for, then each answers why', async t => {
    const { library, ids, saved } = await fixture(t);
    rejects(() => library.file(ids.scan, 'docx'), 404, /^Word files exist only for reports saved/);
    rejects(
      () => library.file(ids.scan, 'html'),
      404,
      "Unknown report format 'html'. Use md, pdf or docx",
    );
    rejects(() => library.file(ids.avit, 'md'), 404, 'Report not found in the library');
    fs.rmSync(saved.scan.pdfPath);
    rejects(
      () => library.file(ids.scan, 'pdf'),
      404,
      /^The saved PDF for this report is no longer/,
    );
  });

  it('Scenario: Given the PDF converter failed, when the PDF is asked for, then the conversion note explains it', async t => {
    const { library, ids } = await fixture(t, {
      convert: async () => {
        throw new Error('python missing');
      },
    });
    const listed = library.list({ q: 'mobsf' }).reports[0];
    assert.deepEqual(listed.formats, { md: true, pdf: false, docx: false });
    assert.equal(listed.pdfUrl, null);
    rejects(() => library.file(ids.scan, 'pdf'), 404, PDF_UNAVAILABLE);
  });

  it('Scenario: Given titles with symbols, when a filename is made, then it is a safe slug or the fallback', () => {
    assert.equal(downloadName('MobSF import — app.apk', 'x', 'pdf'), 'MobSF-import-app.apk.pdf');
    assert.equal(downloadName('../../etc/passwd', 'x', 'md'), 'etc-passwd.md');
    assert.equal(downloadName('.hidden report.', 'x', 'md'), 'hidden-report.md');
    assert.equal(downloadName('', 'abcdef12-0000', 'md'), 'threatlint-report-abcdef12.md');
    assert.equal(downloadName(null, 'abcdef12-0000', 'md'), 'threatlint-report-abcdef12.md');
  });
});

describe('Feature: deleting a library report removes the local copy', () => {
  it('Scenario: Given a report, when it is deleted, then its entry and files are gone and a second delete is 404', async t => {
    const { library, store, ids, saved } = await fixture(t);
    assert.deepEqual(library.remove(ids.threat), { ok: true });
    const session = store.sessions.get(saved.threat.sessionId);
    assert.equal(
      session.reports.some(report => report.id === ids.threat),
      false,
    );
    assert.equal(fs.existsSync(saved.threat.mdPath), false);
    assert.equal(fs.existsSync(saved.threat.pdfPath), false);
    rejects(() => library.remove(ids.threat), 404, 'Report not found in the library');
    assert.equal(library.facets().reports, 4);
  });

  it('Scenario: Given an AVIT report, when it is deleted through the library, then it is 404 and kept', async t => {
    const { library, reports, ids } = await fixture(t);
    rejects(() => library.remove(ids.avit), 404, 'Report not found in the library');
    assert.ok(reports.find(ids.avit));
  });

  it('Scenario: Given storage that refuses the delete, when a report is deleted, then it is 500 with what to check', async t => {
    const { store, reports, ids } = await fixture(t);
    const refusing = {
      ...reports,
      remove: () => {
        throw Object.assign(new Error('EACCES: permission denied, /home/alice/x'), {
          code: 'EACCES',
        });
      },
    };
    const library = createLocalReportLibrary({ store, reports: refusing });
    rejects(
      () => library.remove(ids.threat),
      500,
      'The saved report could not be deleted. Check that the local report storage is writable.',
    );
  });
});

describe('Feature: the worker manifest versions each publishable report', () => {
  it('Scenario: Given the saved reports, when the manifest is read, then each listed report has a stable version and its title', async t => {
    const { library, ids } = await fixture(t);
    const manifest = library.manifest();
    assert.deepEqual(
      manifest.reports.map(entry => entry.id).sort(),
      [ids.legacy, ids.threat, ids.review, ids.scan, ids.mcp].sort(),
    );
    for (const entry of manifest.reports) {
      assert.match(entry.version, /^[0-9a-f]{24}$/);
      assert.deepEqual(Object.keys(entry), ['id', 'version', 'title']);
      assert.equal(
        entry.title,
        library.list({}).reports.find(report => report.id === entry.id).title,
      );
    }
    assert.deepEqual(library.manifest(), manifest);
  });

  it('Scenario: Given a report with a very long title, when the manifest is read, then its title is cut to 120 characters so the manifest stays small', async t => {
    const { library, ids, saved } = await fixture(t);
    saved.threat.title = `Threat model ${'x'.repeat(300)}`;
    const entry = library.manifest().reports.find(item => item.id === ids.threat);
    assert.equal(entry.title.length, 120);
    assert.ok(entry.title.startsWith('Threat model xxx'));
  });

  it('Scenario: Given a change to the upload, the title or a finding, when the manifest is read again, then only that report changes version', async t => {
    const { library, jobs, ids, saved } = await fixture(t);
    const versions = () =>
      Object.fromEntries(library.manifest().reports.map(entry => [entry.id, entry.version]));
    const before = versions();
    jobs[1].upload = { ...failedUpload(), state: 'succeeded', message: 'Uploaded.' };
    const afterUpload = versions();
    assert.notEqual(afterUpload[ids.scan], before[ids.scan]);
    assert.equal(afterUpload[ids.threat], before[ids.threat]);
    saved.threat.title = 'Payments threat model';
    const afterTitle = versions();
    assert.notEqual(afterTitle[ids.threat], afterUpload[ids.threat]);
    assert.equal(afterTitle[ids.review], before[ids.review]);
    saved.review.findings[0].disposition = 'FALSE POSITIVE';
    const afterFinding = versions();
    assert.notEqual(afterFinding[ids.review], afterTitle[ids.review]);
    assert.equal(afterFinding[ids.scan], afterUpload[ids.scan]);
    // A report stored under a retired agent id keeps the version it had before the rename, so the
    // gateway does not publish it again over its stored row.
    saved.review.agentId = 'appsec-fp-reviewer';
    assert.equal(versions()[ids.review], afterFinding[ids.review]);
  });

  it('Scenario: Given a record of a renamed agent, when it is versioned, then the version is the one an earlier release computed under the retired id', () => {
    for (const [retired, current] of Object.entries(AGENT_ALIASES)) {
      const record = {
        id: 'r1',
        agentId: current,
        title: 'T',
        local: { sessionId: 's', agentId: current, timestamp: 7 },
      };
      const earlier = { ...record, agentId: retired, local: { ...record.local, agentId: retired } };
      const expected = crypto
        .createHash('sha256')
        .update(JSON.stringify([1, earlier]))
        .digest('hex')
        .slice(0, 24);
      assert.equal(versionOf(record), expected);
      assert.equal(versionOf(earlier), expected);
    }
  });

  it('Scenario: Given a report whose Markdown is gone, when the manifest is read, then it is left out', async t => {
    const { library, ids, saved } = await fixture(t);
    fs.rmSync(saved.legacy.mdPath);
    assert.equal(
      library.manifest().reports.some(entry => entry.id === ids.legacy),
      false,
    );
  });

  it('Scenario: Given reports saved at different times, when the manifest is read from a moment on, then it lists the reports created since, plus the earlier ones it is also asked for (the team library holds them), and never an AVIT review or an unknown id', async t => {
    const { library, ids, saved } = await fixture(t);
    const listed = options =>
      library
        .manifest(options)
        .reports.map(entry => entry.id)
        .sort();
    const since = BASE + 2000;
    assert.deepEqual(listed({ since }), [ids.review, ids.scan, ids.mcp].sort());
    const also = new Set([ids.legacy, ids.avit, 'not-saved-here']);
    assert.deepEqual(listed({ since, also }), [ids.legacy, ids.review, ids.scan, ids.mcp].sort());
    assert.deepEqual(listed({ since: null, also }), listed());
    // An earlier report listed this way carries its current version, as any other entry.
    saved.legacy.title = 'Renamed since it was shared';
    const entry = library.manifest({ since, also }).reports.find(item => item.id === ids.legacy);
    assert.equal(
      entry.version,
      library.manifest().reports.find(item => item.id === ids.legacy).version,
    );
    assert.equal(entry.title, 'Renamed since it was shared');
  });
});

describe('Feature: reports stamped for an organization are kept apart', () => {
  const PROJECT = 'abcdefghijklmnopqrst.supabase.co';
  const OTHER_PROJECT = 'zyxwvutsrqponmlkjihg.supabase.co';
  const ACME = `org_${'a'.repeat(32)}`;
  const BETA = `org_${'b'.repeat(32)}`;
  const ALICE = '583231';
  const BOB = '1024025';
  const alice = (org, project = PROJECT) => ({ project, githubId: ALICE, org });
  const mark = (report, stamp) => (report.organization = { ...stamp, at: BASE });
  const idsOf = answer => answer.reports.map(report => report.id).sort();

  it('Scenario: Given one report stamped for Acme and one by another person, when the manifest and countBefore are read without a stamp, then neither offers them, also when the library is said to hold them', async t => {
    const { library, ids, saved } = await fixture(t);
    const until = BASE + 10_000;
    assert.equal(library.countBefore(until), 5);
    mark(saved.threat, alice(ACME));
    mark(saved.scan, { ...alice(ACME), githubId: BOB });
    const rest = [ids.legacy, ids.review, ids.mcp].sort();
    assert.deepEqual(idsOf(library.manifest()), rest);
    assert.deepEqual(idsOf(library.manifest({ since: 0 })), rest);
    const also = new Set([ids.threat, ids.scan]);
    assert.deepEqual(idsOf(library.manifest({ since: until, also })), []);
    assert.equal(library.countBefore(until), 3);
    // Nor is it the person's own work: no answer without a stamp has it.
    assert.deepEqual(idsOf(library.list({})), rest);
    assert.equal(library.facets().reports, 3);
    for (const id of [ids.threat, ids.scan]) {
      assert.equal(
        library.findings({}).findings.some(finding => finding.reportId === id),
        false,
      );
      assert.throws(() => library.get(id), { status: 404 });
      assert.throws(() => library.file(id, 'md'), { status: 404 });
      assert.throws(() => library.remove(id), { status: 404 });
      assert.equal(library.holds(id), false);
      assert.equal(library.published(id).report.id, id, 'what the publisher reads by id');
      assert.ok(library.bytes(id, 'md').path);
    }
  });

  it('Scenario: Given stamps that differ in one part each, when the library is asked for one stamp, then only the exact match is listed, counted and offered', async t => {
    const { library, ids, saved } = await fixture(t);
    mark(saved.threat, alice(ACME));
    mark(saved.scan, alice(BETA));
    mark(saved.review, { ...alice(ACME), githubId: BOB });
    mark(saved.mcp, alice(ACME, OTHER_PROJECT));
    const stamp = alice(ACME);
    assert.deepEqual(idsOf(library.manifest({ stamp })), [ids.threat]);
    assert.deepEqual(
      idsOf(library.manifest({ stamp, since: BASE + 9000, also: new Set([ids.scan]) })),
      [],
    );
    assert.deepEqual(idsOf(library.list({}, { stamp })), [ids.threat]);
    assert.equal(library.list({ q: 'mobsf' }, { stamp }).total, 0);
    const { findings } = library.findings({}, { stamp });
    assert.deepEqual([...new Set(findings.map(finding => finding.reportId))], [ids.threat]);
    assert.equal(library.facets({ stamp }).reports, 1);
    assert.deepEqual(library.stampOf(ids.threat), { ...stamp, at: BASE });
    for (const id of [ids.legacy, ids.avit, 'not-saved-here', null])
      assert.equal(library.stampOf(id), null);
  });

  it('Scenario: Given a stamp to filter by that is not whole, when any answer is asked for it, then it is an error and never every report', async t => {
    const { library, ids, saved } = await fixture(t);
    for (const stamp of [null, {}, ACME, { ...alice(ACME), org: null }]) {
      assert.throws(() => library.manifest({ stamp }), TypeError);
      assert.throws(() => library.list({}, { stamp }), TypeError);
      assert.throws(() => library.findings({}, { stamp }), TypeError);
      assert.throws(() => library.facets({ stamp }), TypeError);
      assert.throws(() => library.get(ids.threat, { stamp }), TypeError);
      assert.throws(() => library.hasUndelivered(stamp), TypeError);
      assert.throws(() => library.markDelivered(stamp, new Map()), TypeError);
    }
    assert.ok(Object.values(saved).every(report => !Object.hasOwn(report, 'organization')));
  });

  it('Scenario: Given a stamp this build cannot read, when the reports are offered, counted or filtered, then it belongs to nobody', async t => {
    const { library, ids, saved } = await fixture(t);
    saved.threat.organization = { project: PROJECT, org: ACME };
    assert.equal(idsOf(library.manifest()).includes(ids.threat), false);
    assert.deepEqual(idsOf(library.manifest({ stamp: alice(ACME) })), []);
    assert.equal(library.countBefore(BASE + 10_000), 4);
    assert.equal(library.list({}).total, 4);
    assert.equal(library.stampOf(ids.threat), null);
    assert.equal(library.waiting(alice(ACME)).size, 0);
  });

  it('Scenario: Given reports for two organizations, another project and another person, when what waits is read, then it is the person\u2019s in this project, by organization, until it is delivered', async t => {
    const { library, ids, saved, store } = await fixture(t);
    mark(saved.legacy, alice(ACME));
    mark(saved.threat, alice(ACME));
    mark(saved.scan, alice(BETA));
    mark(saved.mcp, alice(BETA, OTHER_PROJECT));
    mark(saved.review, { ...alice(BETA), githubId: BOB });
    const waiting = () =>
      Object.fromEntries([...library.waiting(alice())].map(([org, list]) => [org, list.sort()]));
    assert.deepEqual(waiting(), { [ACME]: [ids.legacy, ids.threat].sort(), [BETA]: [ids.scan] });
    const stamp = alice(ACME);
    const { version } = library.published(ids.threat).report;
    const saves = t.mock.method(store, 'save');
    // The scan is Beta's: Acme's library says nothing about it.
    const known = new Map([
      [ids.threat, version],
      [ids.scan, version],
      ['not-saved-here', version],
    ]);
    saves.mock.mockImplementationOnce(undo => {
      undo();
      throw new RangeError('Invalid string length');
    });
    assert.throws(() => library.markDelivered(stamp, known), RangeError);
    assert.deepEqual(waiting()[ACME], [ids.legacy, ids.threat].sort(), 'no room: noted later');
    saves.mock.resetCalls();
    library.markDelivered(stamp, known);
    library.markDelivered(stamp, known);
    assert.equal(saves.mock.callCount(), 1, 'saved only when it is news');
    assert.deepEqual(waiting(), { [ACME]: [ids.legacy], [BETA]: [ids.scan] });
    assert.deepEqual(idsOf(library.list({}, { stamp, waiting: true })), [ids.legacy]);
    assert.deepEqual(idsOf(library.list({}, { stamp })), [ids.legacy, ids.threat].sort());
    assert.equal(library.holds(ids.threat, { stamp, waiting: true }), false);
    assert.equal(library.holds(ids.threat, { stamp }), true);
    assert.equal('delivered' in library.get(ids.threat, { stamp }), false, 'never shown');
    assert.equal(library.published(ids.threat).report.version, version, 'nor part of the version');
    fs.rmSync(saved.legacy.mdPath);
    assert.deepEqual(waiting(), { [BETA]: [ids.scan] });
  });

  it('Scenario: Given a delivered report, when it changes or is deleted in its library, then only the change has to be delivered', async t => {
    const { library, ids, saved } = await fixture(t);
    const stamp = alice(ACME);
    assert.equal(library.hasUndelivered(stamp), false);
    mark(saved.threat, stamp);
    assert.equal(library.hasUndelivered(stamp), true);
    library.markDelivered(
      stamp,
      new Map([[ids.threat, library.published(ids.threat).report.version]]),
    );
    assert.equal(library.hasUndelivered(stamp), false);
    assert.equal(library.hasUndelivered(alice(BETA)), false);
    saved.threat.title = 'Another title';
    assert.equal(library.hasUndelivered(stamp), true);
    assert.equal(library.waiting(alice()).size, 0, 'an earlier version is there');
    library.markDelivered(stamp, new Map([[ids.threat, 'deleted']]));
    assert.equal(library.hasUndelivered(stamp), false);
    assert.equal(library.waiting(alice()).size, 0);
  });
});

describe('Feature: the worker publishes one report with its artifact hashes', () => {
  it('Scenario: Given a scan-import report, when it is published, then the PublishedReport and the artifact sizes and hashes match the files', async t => {
    const { library, ids, saved } = await fixture(t);
    const { report, artifacts } = library.published(ids.scan);
    assert.deepEqual(Object.keys(report), [
      'id',
      'agentId',
      'label',
      'title',
      'sourceKind',
      'sourceLabel',
      'workspace',
      'createdAt',
      'summary',
      'quality',
      'conversionNote',
      'findings',
      'local',
      'upload',
      'version',
    ]);
    assert.equal(report.id, ids.scan);
    assert.equal(report.sourceLabel, 'MobSF import');
    assert.equal(report.workspace, 'Scan imports');
    assert.equal(report.summary, saved.scan.summary);
    assert.deepEqual(report.quality, saved.scan.quality);
    assert.deepEqual(report.local, {
      sessionId: saved.scan.sessionId,
      agentId: 'appsec-findings-reviewer',
      timestamp: BASE + 3000,
    });
    assert.equal(report.upload.state, 'failed');
    assert.equal(
      report.version,
      library.manifest().reports.find(entry => entry.id === ids.scan).version,
    );
    assert.deepEqual(
      report.findings.map(finding => [finding.id, finding.location, Boolean(finding.body)]),
      [
        ['FP-1', 'AndroidManifest.xml', true],
        ['FP-10', 'build.gradle:3', true],
        ['FP-2', 'https://api.contoso.example/login', true],
      ],
    );
    const md = fs.readFileSync(saved.scan.mdPath);
    const pdf = fs.readFileSync(saved.scan.pdfPath);
    assert.deepEqual(artifacts, {
      md: { size: md.length, sha256: sha256(md) },
      pdf: { size: pdf.length, sha256: sha256(pdf) },
      docx: null,
    });
    assert.deepEqual(library.bytes(ids.scan, 'pdf').path, saved.scan.pdfPath);
  });

  it('Scenario: Given an AVIT report or a report without Markdown, when it is published, then it is 404', async t => {
    const { library, ids, saved } = await fixture(t);
    rejects(() => library.published(ids.avit), 404, 'Report not found in the library');
    fs.rmSync(saved.threat.mdPath);
    rejects(() => library.published(ids.threat), 404, /no longer on disk/);
  });
});

describe('Feature: no library answer carries a local path', () => {
  it('Scenario: Given reports under private folders, when every library answer is serialized, then no repository, report or temporary path appears', async t => {
    const { library, ids } = await fixture(t);
    const answers = JSON.stringify([
      library.list({}),
      library.findings({}),
      library.facets(),
      library.manifest(),
      ...Object.values(ids)
        .filter(id => id !== ids.avit)
        .flatMap(id => [library.get(id), library.published(id)]),
    ]);
    for (const fragment of [
      '/home/alice',
      'private-src',
      '.threatlint',
      'threatlint-reports-',
      'threatlint-clone-9',
      os.tmpdir(),
      fs.realpathSync(os.tmpdir()),
      '"mdPath"',
      '"pdfPath"',
      '"docxPath"',
      '"repoPath"',
      '"tuning"',
      'AVIT0001234',
    ])
      assert.equal(answers.includes(fragment), false, fragment);
  });
});

describe('Feature: workspace names, finding locations and uploads are derived defensively', () => {
  it('Scenario: Given session shapes, when the workspace is named, then it is a label or the last folder name, never a path', () => {
    const cases = [
      [{ provenance: { repository: 'contoso/payments' }, repoPath: '/x/y' }, 'contoso/payments'],
      [{ provenance: { repository: '/home/alice/src/api' }, repoPath: '/x/y' }, 'api'],
      [{ provenance: { repository: 'C:\\Users\\alice\\api' }, repoPath: '/x' }, 'api'],
      [{ provenance: null, repoPath: '/home/alice/src/web-app/' }, 'web-app'],
      [{ provenance: null, repoPath: 'C:\\Users\\alice\\src\\desk' }, 'desk'],
      [
        { provenance: null, repoPath: '/tmp/threatlint-a/repo', isTempRepo: true },
        'Cloned repository',
      ],
      [{ provenance: null, repoPath: '' }, 'Workspace'],
    ];
    for (const [session, expected] of cases) assert.equal(workspaceName(session), expected);
  });

  it('Scenario: Given finding shapes, when the location is read, then evidence wins, then the Location line, else null', () => {
    assert.equal(findingLocation({ evidence: ['a.py:1', 'b.py:2'], body: '' }), 'a.py:1');
    assert.equal(
      findingLocation({ evidence: [], body: '- Location: `https://x.example/`' }),
      'https://x.example/',
    );
    assert.equal(findingLocation({ evidence: [], body: 'nothing here' }), null);
    assert.equal(findingLocation({}), null);
  });

  it('Scenario: Given a job posted before uploads were tracked, when its upload is read, then the confirmed post becomes the upload', () => {
    const job = {
      servicenow: {
        postedAt: 1700,
        ok: true,
        actions: [
          {
            number: 'ISST0000001',
            action: 'attached',
            url: 'https://contoso.service-now.example/nav_to.do?uri=x',
            detail: 'Attached report.pdf. No ticket fields were changed.',
          },
        ],
      },
    };
    assert.deepEqual(uploadOf(job), {
      target: 'servicenow',
      state: 'succeeded',
      records: [
        {
          number: 'ISST0000001',
          state: 'succeeded',
          url: 'https://contoso.service-now.example/nav_to.do?uri=x',
          message: 'Attached report.pdf. No ticket fields were changed.',
        },
      ],
      message: 'Uploaded to ISST0000001.',
      finishedAt: 1700,
    });
    const failed = uploadOf({
      servicenow: {
        postedAt: 1800,
        ok: false,
        actions: [
          { number: 'AVIT0000002', error: 'denied', detail: 'Could not close (HTTP 403).' },
        ],
      },
    });
    assert.equal(failed.state, 'failed');
    assert.equal(failed.message, 'Not uploaded to AVIT0000002: Could not close (HTTP 403).');
    assert.equal(uploadOf({ servicenow: null }), null);
    assert.equal(uploadOf({}), null);
  });

  it('Scenario: Given an upload whose report was attached but whose summary step failed, when it is read, then the record stays succeeded with its URL and bounded warning', () => {
    const upload = uploadOf({
      upload: {
        trigger: 'auto',
        state: 'succeeded',
        message: 'Uploaded to ISST0035859, but the summary could not be attached.',
        attempts: 1,
        startedAt: 1,
        finishedAt: 2,
        records: [
          {
            number: 'ISST0035859',
            state: 'succeeded',
            url: 'https://contoso.service-now.example/nav_to.do?uri=x',
            step: 'upload-summary',
            warning: `Could not attach the summary to ISST0035859 (HTTP 403). ${'y'.repeat(600)}`,
          },
        ],
      },
    });
    assert.equal(upload.state, 'succeeded');
    assert.equal(upload.message, 'Uploaded to ISST0035859, but the summary could not be attached.');
    const [record] = upload.records;
    assert.equal(record.state, 'succeeded');
    assert.equal(record.url, 'https://contoso.service-now.example/nav_to.do?uri=x');
    assert.equal(record.warning.length, 500);
    assert.match(record.warning, /^Could not attach the summary to ISST0035859 \(HTTP 403\)\./);
  });

  it('Scenario: Given a malformed upload, when it is read, then unsafe links and unknown states are not passed on', () => {
    const upload = uploadOf({
      upload: {
        state: 'exploded',
        records: [
          { number: 'ISST1', state: 'weird', url: 'javascript:alert(1)' },
          { number: '', state: 'succeeded' },
          null,
          { number: 'ISST2', state: 'succeeded', url: 'https://x.example/r', message: 7 },
        ],
        message: 42,
        finishedAt: 'later',
      },
    });
    assert.deepEqual(upload, {
      target: 'servicenow',
      state: 'failed',
      records: [
        { number: 'ISST1', state: 'failed' },
        { number: 'ISST2', state: 'succeeded', url: 'https://x.example/r' },
      ],
      message: '',
      finishedAt: null,
    });
  });

  it('Scenario: Given a store and report writer are missing, when the library is created, then it says what it needs', () => {
    assert.throws(() => createLocalReportLibrary({}), {
      name: 'TypeError',
      message: 'createLocalReportLibrary needs the Workbench store and report writer',
    });
  });
});
