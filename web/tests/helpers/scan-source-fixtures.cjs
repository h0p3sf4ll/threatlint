'use strict';

/**
 * One synthetic upload for every supported scan-report source:format pair, and observe(), which records everything a
 * source decides about an import: detection, the extracted target and ids, the report title, the full report
 * Markdown, the source-dependent triage prompt line, the job titles, the persisted job source and the saved report's
 * source.scanner. The goldens in fixtures/scan-import/source-goldens.json were recorded with observe() on the code
 * before the scan-source catalog existed, so any byte of drift in a source's output fails a test.
 *
 * Everything here is synthetic (no real scan reports), runs no model (the triage model is a stub override) and sends
 * no requests. Callers set THREATLINT_HOME to a temporary directory before requiring scan-import.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { makePdf, page } = require('./pdf-fixture.cjs');
const { makeXlsx } = require('./xlsx-fixture.cjs');

const FIXTURES = path.join(__dirname, '..', 'fixtures', 'scan-import');
const file = name => () => fs.readFileSync(path.join(FIXTURES, name));
const jsonUpload = value => () => Buffer.from(JSON.stringify(value, null, 2));
const UPLOADED_AT = new Date('2026-11-01T12:00:00.000Z');
const GOLDEN_FILE = path.join(FIXTURES, 'source-goldens.json');

// Synthetic Invicti "Detailed Scan Report" PDF (the layout scan-import-pdf.test.cjs uses).
const invictiPdf = () =>
  makePdf([
    page([
      [40, 9, '10/20/2026 09:00 AM (UTC)'],
      [40, 18, 'Detailed Scan Report'],
      [40, 9, 'https://shop.example.test/'],
      [40, 9, 'Scan Time : 10/20/2026 08:55 AM'],
      [560, 9, '1/3'],
      [40, 14, '1. HTTP Strict Transport Security (HSTS)'],
      [40, 14, 'Policy Not Enabled'],
      [40, 9, 'MEDIUM 1 CONFIRMED 1'],
      [40, 9, 'The target website lacks an HSTS policy.'],
      [40, 12, 'Impact'],
      [40, 9, 'Traffic can be downgraded to HTTP.'],
      [40, 12, 'Vulnerabilities'],
      [40, 9, '1.1. https://shop.example.test/account'],
      [40, 9, 'CONFIRMED'],
      [40, 9, 'Request Response'],
      [40, 9, 'Request'],
      [40, 9, 'GET /account HTTP/1.1'],
      [40, 9, 'Host: shop.example.test'],
      [40, 9, 'Response'],
      [40, 9, 'HTTP/1.1 200 OK'],
      [40, 12, 'Remedy'],
      [40, 9, 'Send a Strict-Transport-Security header.'],
      [40, 12, 'CLASSIFICATION'],
      [40, 9, 'CWE 523'],
    ]),
  ]);

// Synthetic MobSF iOS PDF: a heading, a table header and two findings.
const cells = (gap, ...columns) => [0, 9, columns, gap];
const mobsfPdf = () =>
  makePdf([
    page([
      [40, 27, 'IOS STATIC ANALYSIS REPORT'],
      [40, 12, 'App Name: Example Demo'],
      [40, 12, 'Identifier: test.example.demo'],
      [40, 12, 'Version: 2.4.1'],
      [40, 12, 'Scan Date: Oct. 22, 2026, 5:11 p.m.'],
      [68, 22, 'IPA BINARY CODE ANALYSIS', 40],
      [
        0,
        12,
        [
          [50, 'NO'],
          [88, 'ISSUE'],
          [205, 'SEVERITY'],
          [275, 'STANDARDS'],
          [392, 'DESCRIPTION'],
        ],
        40,
      ],
      cells(34, [275, 'CWE: CWE-676 - Use of']),
      cells(13, [275, 'Potentially Dangerous Function']),
      cells(
        7,
        [50, '1'],
        [88, 'Binary makes use of'],
        [205, 'high'],
        [392, 'The binary may contain insecure APIs.'],
      ),
      cells(7, [88, 'insecure API(s)'], [275, 'OWASP MASVS: MSTG-']),
      cells(13, [275, 'CODE-8']),
      cells(32, [275, 'CWE: CWE-532 Insertion of Sensitive']),
      cells(
        7,
        [50, '2'],
        [88, 'Binary makes use of Logging function'],
        [205, 'info'],
        [392, 'The binary may use NSLog.'],
      ),
      cells(13, [275, 'OWASP MASVS: MSTG-STORAGE-3']),
    ]),
  ]);

// Synthetic scanner-neutral PDF: a target page and one finding block.
const genericPdf = () =>
  makePdf([
    page([
      [40, 18, 'Detailed Scan Report'],
      [40, 10, 'Target: portal.example.test'],
    ]),
    page([
      [40, 14, 'Finding: Missing transport policy'],
      [40, 10, 'Severity: High'],
      [40, 10, 'Description: The deployment does not declare'],
      [40, 10, 'a transport policy.'],
      [40, 10, 'Affected file: config/web.conf:17'],
      [40, 10, 'CWE: CWE-319'],
      [40, 10, 'Remediation: Declare the transport policy in the web configuration.'],
    ]),
  ]);

const sarifRun = (driver, results, extra = {}) => ({
  version: '2.1.0',
  runs: [
    {
      tool: { driver },
      invocations: [{ endTimeUtc: '2026-10-30T08:00:00Z' }],
      results,
      ...extra,
    },
  ],
});
const sarifResult = (ruleId, text, uri, startLine, more = {}) => ({
  ruleId,
  level: 'warning',
  message: { text },
  locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine } } }],
  ...more,
});

const semgrep = {
  version: '1.90.0',
  paths: { scanned: ['services/api'] },
  results: [
    {
      check_id: 'javascript.express.security.audit.xss.direct-response-write',
      path: 'services/api/routes/search.js',
      start: { line: 41 },
      extra: {
        message: 'User input reaches res.send without encoding.',
        severity: 'ERROR',
        fingerprint: 'fp-semgrep-0001',
        metadata: { cwe: ['CWE-79: Improper Neutralization of Input'] },
      },
    },
    {
      check_id: 'javascript.lang.security.audit.path-traversal',
      path: 'services/api/routes/files.js',
      start: { line: 12 },
      extra: { message: 'A request path joins a filesystem path.', severity: 'WARNING' },
    },
  ],
};
const trivy = {
  SchemaVersion: 2,
  ArtifactName: 'registry.example.test/shop:1.4.0',
  CreatedAt: '2026-10-29T10:00:00Z',
  Results: [
    {
      Target: 'app/package-lock.json',
      Vulnerabilities: [
        {
          VulnerabilityID: 'CVE-2026-0001',
          PkgName: 'synthetic-lib',
          InstalledVersion: '1.0.0',
          FixedVersion: '1.0.1',
          Severity: 'HIGH',
          Title: 'synthetic-lib: prototype pollution',
          Description: 'A crafted object pollutes Object.prototype.',
        },
      ],
      Misconfigurations: [
        {
          ID: 'DS002',
          Title: 'Image user should not be root',
          Severity: 'MEDIUM',
          Message: 'Specify a non-root USER.',
          Resolution: 'Add a USER instruction.',
          CauseMetadata: { StartLine: 3 },
        },
      ],
    },
  ],
};
const plainSarif = sarifRun(
  {
    name: 'Bandit',
    rules: [{ id: 'B602', shortDescription: { text: 'subprocess with shell=True' } }],
  },
  [sarifResult('B602', 'subprocess call with shell=True identified.', 'tools/run.py', 18)],
);
const codesonar = sarifRun(
  {
    name: 'CodeSonar',
    organization: 'CodeSecure',
    rules: [
      {
        id: 'BUF.OVERRUN',
        shortDescription: { text: 'Buffer Overrun' },
        properties: { tags: ['external/cwe/cwe-120'] },
      },
    ],
  },
  [
    sarifResult('BUF.OVERRUN', 'Buffer overrun in copy_name.', 'src/name.c', 77, {
      properties: { rank: 12, warningClass: 'Buffer Overrun', priority: 'P1' },
    }),
  ],
);
const saist = sarifRun(
  {
    name: 'Datadog SAIST',
    rules: [{ id: 'sql-injection', shortDescription: { text: 'SQL injection' } }],
  },
  [
    sarifResult('sql-injection', 'Query built from request input.', 'app/db.py', 33, {
      properties: { aiVerdict: 'true_positive', aiConfidence: 'high' },
    }),
  ],
);
const abapSarif = sarifRun(
  {
    name: 'OWASP ABAP Code Scanner',
    rules: [{ id: 'CheckHardcodedUrls', properties: { tags: ['external/cwe/cwe-200'] } }],
  },
  [sarifResult('CheckHardcodedUrls', 'Hardcoded URL found.', 'zfi/zcl_http.abap', 9)],
);
const ABAP_HEADER = ['Severity', 'Title', 'File Path', 'Line Number', 'Message'];
const tickets = {
  tracker: 'jira',
  target: 'SHOP project',
  threatlintFindings: [
    {
      id: 'SHOP-101',
      rule: 'xss',
      title: 'Reflected XSS in search',
      severity: 'HIGH',
      description: 'Search echoes q unencoded.',
      file: 'web/search.js',
      line: 20,
      scanner: 'semgrep',
    },
    {
      id: 'SHOP-102',
      title: 'Verbose error pages',
      severity: 'LOW',
      description: 'Stack traces are shown to users.',
    },
  ],
};

/** Every source:format pair the importer supports, in PARSERS order, with one synthetic upload each. */
const PAIRS = Object.freeze([
  { source: 'invicti', format: 'xml', filename: 'invicti.xml', build: file('invicti.xml') },
  { source: 'invicti', format: 'json', filename: 'invicti.json', build: file('invicti.json') },
  { source: 'invicti', format: 'pdf', filename: 'invicti.pdf', build: invictiPdf },
  { source: 'mobsf', format: 'json', filename: 'mobsf.json', build: file('mobsf.json') },
  { source: 'mobsf', format: 'pdf', filename: 'mobsf.pdf', build: mobsfPdf },
  { source: 'tickets', format: 'json', filename: 'tickets.json', build: jsonUpload(tickets) },
  { source: 'semgrep', format: 'json', filename: 'semgrep.json', build: jsonUpload(semgrep) },
  { source: 'trivy', format: 'json', filename: 'trivy.json', build: jsonUpload(trivy) },
  { source: 'sarif', format: 'json', filename: 'bandit.sarif', build: jsonUpload(plainSarif) },
  {
    source: 'codesonar',
    format: 'json',
    filename: 'codesonar.sarif',
    build: jsonUpload(codesonar),
  },
  {
    source: 'datadog-saist',
    format: 'json',
    filename: 'saist.sarif',
    build: jsonUpload(saist),
  },
  {
    source: 'owasp-abap',
    format: 'json',
    filename: 'abap.sarif',
    build: jsonUpload(abapSarif),
  },
  {
    source: 'owasp-abap',
    format: 'xlsx',
    filename: 'abap_security_scan_report.xlsx',
    build: () =>
      makeXlsx([
        ABAP_HEADER,
        [
          'High',
          'OS Command Injection Vulnerability in CALL SYSTEM statement',
          '/scan/zfi/zrun.abap',
          '40',
          "CALL 'SYSTEM' ID 'COMMAND' FIELD lv_cmd.",
        ],
      ]),
  },
  {
    source: 'defectdojo',
    format: 'json',
    filename: 'dojo.json',
    build: file('defectdojo-findings.json'),
  },
  {
    source: 'sonarqube',
    format: 'json',
    filename: 'sonar.json',
    build: file('sonarqube-issues.json'),
  },
  { source: 'generic', format: 'pdf', filename: 'report.pdf', build: genericPdf },
]);
const pairKey = pair => `${pair.source}:${pair.format}`;

/** The triage userMessage the model would receive, captured through a stub override (no model, no request). */
async function capturePrompt(scan, parsed, filename) {
  const seen = [];
  await scan.triage(parsed, {
    settings: { provider: 'lmstudio', model: 'stub' },
    emptyRepo: os.tmpdir(),
    filename,
    override: async args => {
      seen.push(args.userMessage);
      return '{"verdicts":[]}';
    },
  });
  return seen[0];
}

/** Runs the upload through createScanImports with no model and records the job and report source fields. */
async function observeJob(scan, pair, content) {
  const { createStore } = require('../../lib/store.cjs');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-source-'));
  const saved = [];
  const reports = {
    save: async (agentId, markdown, sessionId, meta) => {
      saved.push(meta);
      return { id: `report-${saved.length}`, pdfPath: null };
    },
    find: () => null,
  };
  const imports = scan.createScanImports({ store: createStore(root), reports });
  try {
    const events = [];
    imports.subscribe(event => events.push(event));
    const created = await imports.create({ filename: pair.filename, content });
    await created.done;
    const persisted = JSON.parse(fs.readFileSync(path.join(root, 'scan-imports.json'), 'utf8'));
    const job = imports.get(created.job.id);
    // A report with no scan date is titled with the upload day, which is the day the test runs.
    const uploadDay = new Date(job.createdAt).toISOString().slice(0, 10);
    return {
      queuedTitle: events[0]?.scanImport.title,
      status: job.status,
      title: job.title.replace(` — ${uploadDay} (`, ' — <upload day> ('),
      persistedSource: persisted.find(item => item.id === created.job.id)?.source,
      reportScanner: saved[0]?.source.scanner,
    };
  } finally {
    await imports.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
}

/** Everything a source decides about one upload, as recorded in the goldens. */
async function observe(scan, pair) {
  const content = await pair.build();
  const detected = await scan.readReport(content, 'auto');
  const parsed = scan.extract(detected);
  const prompt = await capturePrompt(scan, parsed, pair.filename);
  return {
    detected: { source: detected.source, format: detected.format },
    extract: {
      target: parsed.target ?? null,
      host: parsed.host ?? null,
      scanDate: parsed.scanDate ?? null,
      app: parsed.app || null,
      total: parsed.total,
      findings: parsed.findings.map(finding => ({
        id: finding.id,
        originalId: finding.originalId,
        scanner: finding.scanner ?? null,
      })),
    },
    title: scan.reportTitle(parsed, null, UPLOADED_AT),
    markdown: scan.reportMarkdown(parsed, new Map(), {
      filename: pair.filename,
      workspace: null,
      model: null,
      warning: null,
      uploadedAt: UPLOADED_AT,
    }),
    promptFirstLine: prompt.split('\n')[0],
    job: await observeJob(scan, pair, content),
  };
}

/**
 * A pair's whole extract() output as fixtures/scan-import/extract-goldens.json records it under
 * pairs[pairKey(pair)]: the parsed report through JSON, so undefined fields drop out. To record a new
 * pair, add the printed value of JSON.stringify(await extractGolden(scan, pair), null, 2) to that file.
 */
async function extractGolden(scan, pair) {
  return JSON.parse(
    JSON.stringify(scan.extract(await scan.readReport(await pair.build(), 'auto'))),
  );
}

module.exports = {
  PAIRS,
  pairKey,
  observe,
  extractGolden,
  capturePrompt,
  UPLOADED_AT,
  GOLDEN_FILE,
};
