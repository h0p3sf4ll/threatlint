'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const { Worker } = require('node:worker_threads');
const { parseReport } = require('../lib/reports.cjs');

describe('Production report parser', () => {
  it('retains complete fixes and regression fixtures, ignoring headings inside code fences', () => {
    const parsed = parseReport(
      fs.readFileSync(path.join(__dirname, '../examples/fp-review.md'), 'utf8'),
      'appsec-findings-reviewer',
    );
    assert.equal(parsed.findings.length, 2);
    assert.equal(parsed.findings[0].disposition, 'TRUE POSITIVE');
    assert.equal(parsed.findings[0].severity, 'HIGH');
    assert.match(parsed.findings[0].body, /PROPOSED — NOT APPLIED/);
    assert.match(parsed.findings[0].body, /Acceptance Criteria/);
    assert.match(parsed.findings[1].body, /# ruleid: example.sql-query-construction/);
    assert.match(parsed.findings[1].body, /Approval and Rollback/);
    assert.doesNotMatch(parsed.findings[1].body, /TIER 3/);
    assert.deepEqual(parsed.quality.issues, []);
  });
  it('accepts a URL or file Location as evidence for runtime and mobile findings, but still flags none', () => {
    const report = location =>
      `#### [FR-001] — Header\n**Severity**: INFO\n**Confidence**: CONFIRMED\n**Evidence**:\n\n${location}\n`;
    assert.deepEqual(
      parseReport(report('- Location: `https://shop.example.test/`')).quality.issues,
      [],
    );
    assert.deepEqual(parseReport(report('- Location: `AndroidManifest.xml`')).quality.issues, []);
    assert.deepEqual(parseReport(report('No location.')).quality.issues, [
      'FR-001: no path:line evidence was detected.',
    ]);
  });
  it('does not interpret code-fenced finding headers as actual findings', () => {
    const report =
      '## Executive Summary\nNo material findings.\n```md\n#### [FR-999] — example\n```';
    assert.equal(parseReport(report).findings.length, 0);
  });
  it('supports both common bold-field conventions and table fields', () => {
    const report =
      '#### [CR-001] — Query boundary\n**Severity:** HIGH\n**Confidence**: PLAUSIBLE\n| Evidence | src/query.js:21 |\n| Mitigation | Bind values |';
    const finding = parseReport(report).findings[0];
    assert.equal(finding.severity, 'HIGH');
    assert.equal(finding.confidence, 'PLAUSIBLE');
    assert.deepEqual(finding.evidence, ['src/query.js:21']);
  });
  it('labels the Finding Review and warns about missing evidence and fix criteria', () => {
    const report =
      '#### [FR-001] — Unsubstantiated\n**Disposition**: TRUE POSITIVE\n**Severity**: HIGH';
    const parsed = parseReport(report, 'appsec-findings-reviewer');
    assert.equal(parsed.markdown, '# Finding Review\n\n' + report);
    assert.equal(parsed.quality.status, 'needs-review');
    assert.ok(parsed.quality.issues.some(issue => issue.includes('evidence')));
    assert.ok(parsed.quality.issues.some(issue => issue.includes('remediation')));
  });
  it('Given the Threat Model and Architecture Review fixtures, when parsed, then no format item is raised', () => {
    for (const [agentId, file] of [
      ['appsec-threat-modeler', 'threat-model-report.md'],
      ['appsec-architecture-reviewer', 'architecture-review-report.md'],
    ]) {
      const markdown = fs.readFileSync(
        path.join(__dirname, '..', '..', 'tests', 'fixtures', file),
        'utf8',
      );
      const parsed = parseReport(markdown, agentId);
      assert.equal(parsed.findings.length, 3, agentId);
      assert.deepEqual(parsed.quality.issues, [], agentId);
      assert.equal(parsed.quality.status, 'format-checked', agentId);
    }
  });
  it('Given a THEORETICAL finding with runtime evidence and no fix, when parsed, then only a review agent needs no remediation', () => {
    const report = id =>
      `#### [${id}] — Unconfirmed path\n**Severity**: LOW\n**Confidence**: THEORETICAL\n` +
      '**Evidence**: `src/app.js:2`\n**Runtime evidence needed**: The deployed gateway configuration.\n';
    for (const [agentId, id] of [
      ['appsec-threat-modeler', 'TM-001'],
      ['appsec-architecture-reviewer', 'SA-001'],
    ])
      assert.deepEqual(parseReport(report(id), agentId).quality.issues, [], agentId);
    assert.deepEqual(parseReport(report('CR-001'), 'appsec-code-reviewer').quality.issues, [
      'CR-001: proposed remediation was not detected.',
    ]);
    assert.deepEqual(
      parseReport(report('TM-001').replace('THEORETICAL', 'PLAUSIBLE'), 'appsec-threat-modeler')
        .quality.issues,
      ['TM-001: proposed remediation was not detected.'],
    );
  });
  it('reads a large report with little memory: fenced code is not replaced a character at a time', async () => {
    const reader = `
      const { workerData, parentPort } = require('node:worker_threads');
      const code = 'x'.repeat(8_000_000);
      const text = '# Finding Review\\n#### [FR-001] — First\\n~~~~\\n' + code + '\\n~~~~\\n**Severity**: LOW';
      const { findings } = require(workerData).parseReport(text, 'appsec-findings-reviewer');
      parentPort.postMessage(findings.map(({ severity, body }) => [severity, body.length]));`;
    const worker = new Worker(reader, {
      eval: true,
      workerData: require.resolve('../lib/reports.cjs'),
      resourceLimits: { maxOldGenerationSizeMb: 128 },
    });
    const [findings] = await once(worker, 'message');
    assert.deepEqual(findings, [['LOW', 8_000_000 + '~~~~\n\n~~~~\n**Severity**: LOW'.length]]);
  });
  it('removes the blank lines around a finding in linear time', () => {
    const lines = 'x' + '\n'.repeat(100_000) + 'x';
    const started = performance.now();
    const { findings } = parseReport(`#### [TM-001] — First\n \n  ${lines}  \n\t\n`);
    assert.ok(performance.now() - started < 5000);
    assert.equal(findings[0].body, `  ${lines}  `);
  });
  it('flags duplicate IDs and never invents evidence or a clean security verdict', () => {
    const parsed = parseReport('#### [TM-001] — First\nbody\n#### [TM-001] — Second\nbody');
    assert.ok(parsed.quality.issues.some(issue => issue.includes('Duplicate')));
    assert.deepEqual(parsed.findings[0].evidence, []);
    assert.equal(parsed.findings[0].severity, 'UNSPECIFIED');
  });
});
