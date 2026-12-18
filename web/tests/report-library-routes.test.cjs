'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { startWorkbench } = require('./helpers/workbench.cjs');

const THREAT_MODEL = `# Threat model

## EXECUTIVE SUMMARY
One finding.

### [TM-001] SQL injection in order search
- Severity: HIGH
- Confidence: CONFIRMED
Evidence: app/orders.py:42
Proposed fix: parameterize the query.
`;

const AVIT_REVIEW = `# Finding review

### [FP-001] AVIT finding that stays in ServiceNow
- Severity: CRITICAL
- Disposition: TRUE POSITIVE
Evidence: src/avit.py:1
Proposed fix: fix it. Acceptance: tested.
`;

/**
 * A Workbench (desktop, or a profile worker with a launch token) holding one titled threat model in
 * a private workspace folder and one AVIT batch review. Sessions are created through the store so
 * the same setup works in worker mode, where every request needs the token.
 */
async function libraryWorkbench(t, { worker = false } = {}) {
  const token = crypto.randomBytes(16).toString('hex');
  const harness = await startWorkbench(t, {
    env: worker
      ? { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token }
      : { THREATLINT_PROFILE_WORKER: undefined },
  });
  const { store, generateReport } = harness.workbench;
  const repoPath = path.join(harness.root, 'private-folder', 'payments-api');
  fs.mkdirSync(repoPath, { recursive: true });
  const workspace = store.create(repoPath);
  const report = await generateReport('appsec-threat-modeler', THREAT_MODEL, workspace, {
    title: 'Payments threat model',
    source: { kind: 'agent-review', repository: { kind: 'local-working-tree' } },
  });
  const avitSession = store.create(path.join(harness.root, 'avit-checkout'), true);
  store.sessions.get(avitSession).provenance = { repository: 'contoso/web', avit: 'AVIT0009999' };
  const avit = await generateReport('appsec-findings-reviewer', AVIT_REVIEW, avitSession);
  const headers = worker ? { 'x-threatlint-worker': token } : {};
  const call = (method, route) => harness.request(method, route, undefined, headers);
  const download = route => fetch(harness.base + route, { headers });
  return { harness, report, avit, call, download, repoPath };
}

describe('Feature: the desktop Workbench serves the report library API', () => {
  it('Scenario: Given a saved report and an AVIT review, when the library lists, facets and findings are read, then only the report appears and nothing is unpublished', async t => {
    const { call, report } = await libraryWorkbench(t);
    const listed = await call('GET', '/api/library/reports?_profile=ignored');
    assert.equal(listed.status, 200);
    assert.equal(listed.headers.get('cache-control'), 'no-store');
    assert.deepEqual(
      listed.body.reports.map(item => [item.id, item.title, item.workspace, item.mine]),
      [[report.id, 'Payments threat model', 'payments-api', true]],
    );
    assert.deepEqual([listed.body.total, listed.body.offset, listed.body.limit], [1, 0, 50]);
    // The desktop library holds every saved report: nothing is ever left unpublished.
    assert.deepEqual(listed.body.unpublished, []);
    const findings = await call('GET', '/api/library/findings?severity=HIGH');
    assert.equal(findings.status, 200);
    assert.deepEqual(
      findings.body.findings.map(item => [item.reportId, item.id, item.location]),
      [[report.id, 'TM-001', 'app/orders.py:42']],
    );
    const facets = await call('GET', '/api/library/facets');
    assert.equal(facets.status, 200);
    assert.equal(facets.body.reports, 1);
    assert.equal(facets.body.findings, 1);
    assert.equal(facets.body.severity.CRITICAL, 0);
  });

  it('Scenario: Given a saved report, when its library reader payload is read, then it has every field of the existing reader JSON and the library fields', async t => {
    const { call, report } = await libraryWorkbench(t);
    const payload = await call('GET', `/api/library/reports/${report.id}`);
    assert.equal(payload.status, 200);
    assert.equal(payload.body.previewUrl.endsWith('/json'), true);
    const reader = await call('GET', payload.body.previewUrl);
    assert.equal(reader.status, 200);
    // Downloads point at the library, findings gain a location, quality gains issueCount and the
    // source keeps only its display fields; every other reader field is the same.
    const differs = new Set(['mdUrl', 'pdfUrl', 'docxUrl', 'findings', 'quality', 'source']);
    for (const key of Object.keys(reader.body)) {
      assert.ok(Object.hasOwn(payload.body, key), key);
      if (!differs.has(key)) assert.deepEqual(payload.body[key], reader.body[key], key);
    }
    assert.deepEqual(
      payload.body.findings.map(({ location, ...finding }) => finding),
      reader.body.findings,
    );
    assert.deepEqual(payload.body.findings[0].location, 'app/orders.py:42');
    assert.deepEqual(payload.body.quality, { ...reader.body.quality, issueCount: 0 });
    assert.deepEqual(payload.body.source, { kind: reader.body.source.kind });
    assert.equal(payload.body.mdUrl, `/api/library/reports/${report.id}/md`);
    assert.equal(payload.body.sessionId, report.sessionId);
    assert.equal(payload.body.owner, null);
  });

  it('Scenario: Given a saved threat model with no material findings, when its library reader payload is read, then noMaterial is true, as the reader JSON says', async t => {
    const { call, harness, repoPath } = await libraryWorkbench(t);
    const { store, generateReport } = harness.workbench;
    const clean = await generateReport(
      'appsec-threat-modeler',
      '# Threat model\n\n## EXECUTIVE SUMMARY\nNo material findings.\n',
      store.create(path.join(repoPath, '..', 'clean-api')),
      { title: 'Clean threat model' },
    );
    const payload = await call('GET', `/api/library/reports/${clean.id}`);
    assert.equal(payload.status, 200);
    assert.deepEqual(payload.body.findings, []);
    assert.equal(payload.body.noMaterial, true);
    assert.equal((await call('GET', payload.body.previewUrl)).body.noMaterial, true);
  });

  it('Scenario: Given a saved report, when Markdown and PDF are downloaded, then each is an attachment named from the title', async t => {
    const { download, report } = await libraryWorkbench(t);
    const md = await download(`/api/library/reports/${report.id}/md`);
    assert.equal(md.status, 200);
    assert.match(md.headers.get('content-type'), /^text\/markdown/);
    assert.match(
      md.headers.get('content-disposition'),
      /^attachment; filename="?Payments-threat-model\.md"?$/,
    );
    assert.equal(await md.text(), THREAT_MODEL);
    const pdf = await download(`/api/library/reports/${report.id}/pdf`);
    assert.equal(pdf.status, 200);
    assert.equal(pdf.headers.get('content-type'), 'application/pdf');
    assert.match(
      pdf.headers.get('content-disposition'),
      /^attachment; filename="?Payments-threat-model\.pdf"?$/,
    );
    assert.equal(await pdf.text(), '%PDF-test');
  });

  it('Scenario: Given unavailable downloads and bad queries, when they are requested, then each answers a specific JSON error', async t => {
    const { call, report, avit } = await libraryWorkbench(t);
    const cases = [
      [`/api/library/reports/${report.id}/docx`, 404, /^Word files exist only/],
      [
        `/api/library/reports/${report.id}/html`,
        404,
        /^Unknown report format 'html'\. Use md, pdf or docx$/,
      ],
      [`/api/library/reports/${avit.id}/md`, 404, /^Report not found in the library$/],
      [`/api/library/reports/${avit.id}`, 404, /^Report not found in the library$/],
      ['/api/library/reports?limit=500', 400, /^limit must be a whole number from 1 to 200$/],
      ['/api/library/findings?severity=SEVERE', 400, /^Unknown severity 'SEVERE'\. Use /],
      ['/api/library/findings?q=a&q=b', 400, /^Give the q filter once, as plain text$/],
    ];
    for (const [route, status, message] of cases) {
      const answer = await call('GET', route);
      assert.equal(answer.status, status, route);
      assert.match(answer.body.error, message, route);
    }
  });

  it('Scenario: Given a saved report and an AVIT review, when each is deleted through the library, then the report is removed and the AVIT review is not found', async t => {
    const { call, report, avit, harness } = await libraryWorkbench(t);
    const refused = await call('DELETE', `/api/library/reports/${avit.id}`);
    assert.equal(refused.status, 404);
    const deleted = await call('DELETE', `/api/library/reports/${report.id}`);
    assert.equal(deleted.status, 200);
    assert.deepEqual(deleted.body, { ok: true });
    assert.equal(fs.existsSync(report.mdPath), false);
    assert.equal((await call('GET', `/api/library/reports/${report.id}`)).status, 404);
    assert.equal((await call('GET', '/api/library/reports')).body.total, 0);
    const sessionReports = await call('GET', `/api/session/${report.sessionId}/reports`);
    assert.deepEqual(sessionReports.body, []);
    assert.ok(harness.workbench.store.sessions.get(avit.sessionId).reports.length);
  });

  it('Scenario: Given library answers, when they are serialized, then no local folder or report path appears', async t => {
    const { call, report, harness, repoPath } = await libraryWorkbench(t);
    const answers = JSON.stringify(
      await Promise.all(
        [
          '/api/library/reports',
          '/api/library/findings',
          '/api/library/facets',
          `/api/library/reports/${report.id}`,
        ].map(route => call('GET', route).then(answer => answer.body)),
      ),
    );
    for (const fragment of [harness.root, repoPath, 'private-folder', report.mdPath, 'AVIT0009999'])
      assert.equal(answers.includes(fragment), false, fragment);
  });

  it('Scenario: Given a desktop Workbench, when each worker-only library route is called, then it answers 404 Not found', async t => {
    const { call, report } = await libraryWorkbench(t);
    for (const [method, route] of [
      ['GET', '/internal/library/manifest'],
      ['GET', `/internal/library/report/${report.id}`],
      ['GET', `/internal/library/report/${report.id}/md`],
      ['DELETE', `/internal/library/report/${report.id}`],
    ]) {
      const answer = await call(method, route);
      assert.equal(answer.status, 404, route);
      assert.deepEqual(answer.body, { error: 'Not found' }, route);
    }
    assert.equal(fs.existsSync(report.mdPath), true);
  });
});

describe('Feature: a profile worker lets the gateway pull its library', () => {
  it('Scenario: Given a worker, when the library routes are called without the launch token, then they are refused', async t => {
    const { harness, report } = await libraryWorkbench(t, { worker: true });
    for (const route of ['/internal/library/manifest', `/internal/library/report/${report.id}`]) {
      const refused = await harness.request('GET', route);
      assert.equal(refused.status, 403, route);
    }
  });

  it('Scenario: Given a worker with a report and an AVIT review, when the gateway reads the manifest and the report, then only the report is published with its artifact hashes', async t => {
    const { call, report, avit } = await libraryWorkbench(t, { worker: true });
    const manifest = await call('GET', '/internal/library/manifest');
    assert.equal(manifest.status, 200);
    assert.deepEqual(
      manifest.body.reports.map(entry => [entry.id, entry.title]),
      [[report.id, 'Payments threat model']],
    );
    const published = await call('GET', `/internal/library/report/${report.id}`);
    assert.equal(published.status, 200);
    assert.equal(published.body.report.id, report.id);
    assert.equal(published.body.report.title, 'Payments threat model');
    assert.equal(published.body.report.workspace, 'payments-api');
    assert.equal(published.body.report.version, manifest.body.reports[0].version);
    assert.deepEqual(published.body.report.local, {
      sessionId: report.sessionId,
      agentId: 'appsec-threat-modeler',
      timestamp: report.timestamp,
    });
    const markdown = Buffer.from(THREAT_MODEL);
    assert.deepEqual(published.body.artifacts.md, {
      size: markdown.length,
      sha256: crypto.createHash('sha256').update(markdown).digest('hex'),
    });
    assert.equal(published.body.artifacts.pdf.size, '%PDF-test'.length);
    assert.equal(published.body.artifacts.docx, null);
    const hidden = await call('GET', `/internal/library/report/${avit.id}`);
    assert.equal(hidden.status, 404);
    assert.deepEqual(hidden.body, { error: 'Report not found in the library' });
  });

  it('Scenario: Given a worker, when the gateway fetches each artifact, then the raw bytes come with their Content-Type', async t => {
    const { download, report, avit } = await libraryWorkbench(t, { worker: true });
    const md = await download(`/internal/library/report/${report.id}/md`);
    assert.equal(md.status, 200);
    assert.equal(md.headers.get('content-type'), 'text/markdown; charset=utf-8');
    assert.equal(await md.text(), THREAT_MODEL);
    const pdf = await download(`/internal/library/report/${report.id}/pdf`);
    assert.equal(pdf.status, 200);
    assert.equal(pdf.headers.get('content-type'), 'application/pdf');
    assert.deepEqual(Buffer.from(await pdf.arrayBuffer()), Buffer.from('%PDF-test'));
    const docx = await download(`/internal/library/report/${report.id}/docx`);
    assert.equal(docx.status, 404);
    assert.match((await docx.json()).error, /^Word files exist only/);
    assert.equal((await download(`/internal/library/report/${avit.id}/md`)).status, 404);
  });

  it('Scenario: Given a worker, when the gateway deletes the local copy, then it is removed and left out of the manifest', async t => {
    const { call, report } = await libraryWorkbench(t, { worker: true });
    const deleted = await call('DELETE', `/internal/library/report/${report.id}`);
    assert.equal(deleted.status, 200);
    assert.deepEqual(deleted.body, { ok: true });
    assert.equal(fs.existsSync(report.mdPath), false);
    assert.deepEqual((await call('GET', '/internal/library/manifest')).body, { reports: [] });
    const again = await call('DELETE', `/internal/library/report/${report.id}`);
    assert.equal(again.status, 404);
    assert.deepEqual(again.body, { error: 'Report not found in the library' });
  });
});
