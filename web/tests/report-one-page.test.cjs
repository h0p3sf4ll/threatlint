'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { parseReport } = require('../lib/reports.cjs');
const { primaryFinding } = require('../lib/report-one-page.cjs');
const onePager = require('../lib/one-pager.cjs');
const { renderConsolidated } = require('../lib/review-evidence.cjs');
const { createWorkbench } = require('../server.js');
const { usePython } = require('./helpers/test-python.cjs');

// The real one-page PDF is rendered here (the one-pager command); Python may run nothing else.
usePython();

const REVIEW = [
  '# Finding Review: Example deployment',
  '',
  '#### [FR-001] — Debug mode is enabled',
  '',
  '**Severity**: HIGH',
  '**Disposition**: TRUE POSITIVE',
  '**Confidence**: CONFIRMED',
  '**Finding and impact**: Error details can reveal internal configuration.',
  '**Evidence**: The deployed setting is recorded at `server/settings.py:12`.',
  '',
  '```python',
  'DEBUG = True',
  '```',
  '',
  '**Proposed fix**: Disable debug mode in production.',
  '**Proposed fix patch**:',
  '',
  '```diff',
  '@@ -12 +12 @@',
  '-DEBUG = True',
  '+DEBUG = False',
  '```',
  '',
  '#### [FR-002] — Candidate missing deployment evidence',
  '',
  '**Severity**: CRITICAL',
  '**Disposition**: TRUE POSITIVE',
  '**Decision basis**: CONSERVATIVE DEFAULT',
  '**Evidence**: Recorded response only.',
  '```http',
  'HTTP/1.1 200 OK',
  '```',
  '',
  '**Resolution plan**: Check the deployed configuration.',
  '',
].join('\n');

test('the default one-page summary covers the most severe genuine finding', () => {
  const { findings } = parseReport(REVIEW, 'appsec-findings-reviewer');
  assert.equal(primaryFinding(findings).id, 'FR-001');
  assert.equal(
    primaryFinding([
      { id: 'A-1', disposition: 'FALSE POSITIVE', severity: 'CRITICAL' },
      { id: 'A-2', severity: 'LOW' },
    ]).id,
    'A-2',
  );
});

test('a saved report downloads a one-page PDF for the default or selected finding', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-test-onepager-'));
  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo);
  const workbench = createWorkbench({
    storageDir: dir,
    integrations: { convertToPdf: async () => {} },
  });
  try {
    const sessionId = workbench.store.create(repo);
    const report = await workbench.generateReport('appsec-findings-reviewer', REVIEW, sessionId);
    await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
    const { port } = workbench.server.address();
    const url = `http://127.0.0.1:${port}/api/report/${sessionId}/${report.agentId}/${report.timestamp}/onepager`;
    const response = await fetch(url);
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /application\/pdf/);
    assert.match(
      response.headers.get('content-disposition'),
      /ONE PAGER SUMMARY\] FR-001-threatlint-review\.pdf/,
    );
    const pdf = Buffer.from(await response.arrayBuffer());
    assert.equal(pdf.subarray(0, 5).toString(), '%PDF-');
    assert.equal(pdf.toString('latin1').split('/Type /Page ').length - 1, 1);
    const other = await fetch(url + '?finding=FR-002');
    assert.equal(other.status, 200);
    assert.match(other.headers.get('content-disposition'), /FR-002-threatlint-review\.pdf/);
    assert.equal((await fetch(url + '?finding=FR-999')).status, 404);
    assert.equal(
      (await fetch(url.replace('/onepager', '/pptx'))).status,
      404,
      'the PowerPoint export was removed',
    );
    // A report stored under the retired agent id opens from an old link and a current one, and
    // the reader is sent the current id only.
    report.agentId = 'appsec-fp-reviewer';
    for (const agentId of ['appsec-fp-reviewer', 'appsec-findings-reviewer']) {
      const base = `http://127.0.0.1:${port}/api/report/${sessionId}/${agentId}/${report.timestamp}`;
      const reader = await fetch(`${base}/json`);
      assert.equal(reader.status, 200, agentId);
      const body = await reader.text();
      assert.equal(JSON.parse(body).agentId, 'appsec-findings-reviewer');
      assert.equal(body.includes('appsec-fp-reviewer'), false);
      assert.equal(await (await fetch(`${base}/md`)).text(), REVIEW);
    }
  } finally {
    await workbench.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// The synthetic Threat Model and Architecture Review fixtures the Python one-pager suite uses.
const fixture = name =>
  fs.readFileSync(path.join(__dirname, '..', '..', 'tests', 'fixtures', name), 'utf8');
const NO_MATERIAL_FINDINGS =
  '# AppSec Architecture Review: demo\n**Date**: 2026-12-11\n\nNo material findings in the inspected scope.\n';
// A Threat Model run by several workers or an ensemble is saved as the consolidated report, whose
// title and Reviewed by line name neither review type.
const consolidated = findings =>
  renderConsolidated({
    agentId: 'appsec-threat-modeler',
    participants: [{ id: 'one', provider: 'fixture', model: 'fixture' }],
    assessments: [],
    findings,
    inventory: null,
    scopePlan: { requested: 2, scopes: [] },
  });
const CONSOLIDATED_FINDING = {
  id: 'OR-001',
  title: 'Unsigned webhook reaches the ledger',
  severity: 'HIGH',
  confidence: 'PLAUSIBLE',
  disposition: '',
  status: 'requires-verification',
  conflicts: { severity: false, confidence: false, disposition: false },
  evidence: [{ path: 'src/webhook.js', line: 12, verified: true, quote: 'ledger.post(body)' }],
  observations: [],
  challenges: [],
  assumptions: [],
};

async function reviewWorkbench(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-test-onepager-'));
  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo);
  const workbench = createWorkbench({
    storageDir: dir,
    integrations: { convertToPdf: async () => {} },
  });
  t.after(async () => {
    await workbench.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const sessionId = workbench.store.create(repo);
  await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
  const { port } = workbench.server.address();
  return async (agentId, markdown) => {
    const report = await workbench.generateReport(agentId, markdown, sessionId);
    return {
      report,
      url: `http://127.0.0.1:${port}/api/report/${sessionId}/${agentId}/${report.timestamp}/onepager`,
    };
  };
}

test('Given a Threat Model or Architecture Review, consolidated or not, when its one pager is downloaded, then the whole review is asked for and a finding is refused', async t => {
  const asked = [];
  t.mock.method(onePager, 'render', async (mdPath, options) => {
    asked.push(options);
    return Buffer.from('%PDF-1.4 stub');
  });
  const save = await reviewWorkbench(t);
  for (const [agentId, markdown, review] of [
    ['appsec-threat-modeler', fixture('threat-model-report.md'), 'threat-model'],
    ['appsec-threat-modeler', consolidated([CONSOLIDATED_FINDING]), 'threat-model'],
    [
      'appsec-architecture-reviewer',
      fixture('architecture-review-report.md'),
      'architecture-review',
    ],
    ['appsec-architecture-reviewer', NO_MATERIAL_FINDINGS, 'architecture-review'],
  ]) {
    const { report, url } = await save(agentId, markdown);
    asked.length = 0;
    const response = await fetch(url);
    assert.equal(response.status, 200, agentId);
    assert.match(
      response.headers.get('content-disposition'),
      new RegExp(`ONE PAGER SUMMARY\\] ${agentId}-${report.timestamp}-threatlint-review\\.pdf`),
    );
    assert.deepEqual(asked, [{ review }], agentId);
    for (const finding of ['TM-002', 'SA-002', 'OR-001', '']) {
      const refused = await fetch(`${url}?finding=${finding}`);
      assert.equal(refused.status, 400, `${agentId} ${finding}`);
      assert.deepEqual(await refused.json(), {
        error: 'A Threat Model or Architecture Review has one page for the whole review',
      });
    }
    assert.equal(asked.length, 1, 'a refused finding renders nothing');
  }
});

test('Given a saved Threat Model or Architecture Review, when its one pager is downloaded, then the Python command draws one page for the whole review', async t => {
  const save = await reviewWorkbench(t);
  for (const [agentId, markdown, title] of [
    ['appsec-threat-modeler', fixture('threat-model-report.md'), 'Threat Model Summary'],
    ['appsec-threat-modeler', consolidated([CONSOLIDATED_FINDING]), 'Threat Model Summary'],
    [
      'appsec-architecture-reviewer',
      fixture('architecture-review-report.md'),
      'Architecture Review Summary',
    ],
    ['appsec-architecture-reviewer', NO_MATERIAL_FINDINGS, 'Architecture Review Summary'],
  ]) {
    const { report, url } = await save(agentId, markdown);
    const response = await fetch(url);
    assert.equal(
      response.status,
      200,
      `${agentId}: ${response.status === 200 ? '' : await response.text()}`,
    );
    assert.match(
      response.headers.get('content-disposition'),
      new RegExp(`ONE PAGER SUMMARY\\] ${agentId}-${report.timestamp}-threatlint-review\\.pdf`),
    );
    const pdf = Buffer.from(await response.arrayBuffer());
    assert.equal(pdf.subarray(0, 5).toString(), '%PDF-');
    assert.equal(pdf.toString('latin1').split('/Type /Page ').length - 1, 1);
    assert.ok(pdf.toString('latin1').includes(title), `${agentId}: ${title}`);
  }
  // A consolidated review with no finding and no "No material findings" line has nothing to summarize.
  const { url } = await save('appsec-threat-modeler', consolidated([]));
  const empty = await fetch(url);
  assert.equal(empty.status, 409);
  assert.equal((await empty.json()).code, 'one_pager_no_findings');
});

test('Given a specialist security review, when its one pager is downloaded, then the whole review is asked for by default and a named finding gets its own page', async t => {
  const asked = [];
  t.mock.method(onePager, 'render', async (mdPath, options) => {
    asked.push(options);
    return Buffer.from('%PDF-1.4 stub');
  });
  const save = await reviewWorkbench(t);
  const { report, url } = await save('appsec-auth-reviewer', fixture('security-review-report.md'));
  const response = await fetch(url);
  assert.equal(response.status, 200);
  assert.match(
    response.headers.get('content-disposition'),
    new RegExp(
      `ONE PAGER SUMMARY\\] appsec-auth-reviewer-${report.timestamp}-threatlint-review\\.pdf`,
    ),
  );
  assert.deepEqual(asked, [{ review: 'security-review' }]);
  asked.length = 0;
  const finding = await fetch(`${url}?finding=AU-002`);
  assert.equal(finding.status, 200);
  assert.deepEqual(asked, [{ findingId: 'AU-002' }]);
  assert.match(finding.headers.get('content-disposition'), /\] AU-002-threatlint-review\.pdf/);
  // A Finding Review keeps the page for its top finding.
  asked.length = 0;
  const triage = await save('appsec-findings-reviewer', REVIEW);
  assert.equal((await fetch(triage.url)).status, 200);
  assert.deepEqual(asked, [{ findingId: 'FR-001' }]);
});

test('Given a saved specialist security review, when its one pager is downloaded, then the Python command draws one page for the whole review', async t => {
  const save = await reviewWorkbench(t);
  const { url } = await save('appsec-auth-reviewer', fixture('security-review-report.md'));
  const response = await fetch(url);
  assert.equal(response.status, 200, response.status === 200 ? '' : await response.text());
  const pdf = Buffer.from(await response.arrayBuffer()).toString('latin1');
  assert.equal(pdf.split('/Type /Page ').length - 1, 1);
  assert.ok(pdf.includes('Auth Security Review Summary'));
});

test('Given a specialist review whose header does not name its reviewer, when its one pager is downloaded, then the server still asks Python for the whole review', async t => {
  const save = await reviewWorkbench(t);
  const markdown = fixture('security-review-report.md').replace(
    '**Reviewed by**: appsec-auth-reviewer\n',
    '',
  );
  assert.ok(!markdown.includes('Reviewed by'));
  const { url } = await save('appsec-auth-reviewer', markdown);
  const response = await fetch(url);
  assert.equal(response.status, 200, response.status === 200 ? '' : await response.text());
  const pdf = Buffer.from(await response.arrayBuffer()).toString('latin1');
  assert.ok(pdf.includes('Auth Security Review Summary'));
});

test('Given a clean secrets scan in its template, when it is saved and its one pager is downloaded, then it is flagged as nothing material and gets a page', async t => {
  const save = await reviewWorkbench(t);
  const { report, url } = await save(
    'appsec-secrets-scanner',
    [
      '# Secrets Scan: demo',
      '**Reviewed by**: appsec-secrets-scanner',
      '',
      '## TIER 1 — EXECUTIVE SUMMARY',
      '',
      '### Secrets Risk Level',
      '',
      '**CLEAN**',
      '',
      'No hardcoded credentials were found in the working tree or history.',
      '',
      '## TIER 2 — TECHNICAL REVIEW',
      '',
      '### Findings',
      '',
      'None.',
      '',
    ].join('\n'),
  );
  assert.equal(report.noMaterial, true);
  assert.equal(report.quality.status, 'format-checked');
  const response = await fetch(url);
  assert.equal(response.status, 200, response.status === 200 ? '' : await response.text());
  const pdf = Buffer.from(await response.arrayBuffer()).toString('latin1');
  assert.ok(pdf.includes('Secrets Scan Summary'));
});
