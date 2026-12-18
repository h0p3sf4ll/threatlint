'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const onePager = require('../lib/one-pager.cjs');
const { usePython } = require('./helpers/test-python.cjs');

// The renderer scenario runs the real one-pager command; Python may run nothing else.
usePython();

const EXAMPLE = path.join(__dirname, '../examples/fp-review.md');

test('the summary is named after its Word report', () => {
  assert.equal(
    onePager.attachmentName('AVIT0000001-threatlint-fp-review-20261126T015900123456Z.docx'),
    '[ONE PAGER SUMMARY] AVIT0000001-threatlint-fp-review-20261126T015900123456Z.pdf',
  );
});

test('the Python renderer produces a one-page PDF for the selected finding', async () => {
  const file = await onePager.attachment(EXAMPLE, 'AVIT0000001-threatlint-fp-review.docx', {
    avit: 'AVIT0000001',
    findingId: 'FR-002',
  });
  assert.equal(file.type, 'application/pdf');
  assert.equal(file.content.subarray(0, 5).toString(), '%PDF-');
  assert.equal(file.content.toString('latin1').split('/Type /Page ').length - 1, 1);
});

test('the CLI receives the report, AVIT, and a validated finding id, and its temporary file is removed', async () => {
  let seen;
  const runCli = async args => {
    seen = args;
    fs.writeFileSync(args[2], '%PDF-1.4 stub');
    return { code: 0, stdout: args[2], stderr: '' };
  };
  const content = await onePager.render(EXAMPLE, {
    avit: 'AVIT0000001',
    findingId: 'FR-001',
    runCli,
  });
  assert.equal(content.toString(), '%PDF-1.4 stub');
  assert.deepEqual(
    [seen[0], seen[1], ...seen.slice(3)],
    ['one-pager', EXAMPLE, '--avit', 'AVIT0000001', '--finding', 'FR-001'],
  );
  assert.equal(fs.existsSync(path.dirname(seen[2])), false);
  await onePager.render(EXAMPLE, { findingId: '--finding; rm', runCli });
  assert.ok(!seen.includes('--finding'), 'an invalid finding id is never passed to the CLI');
});

test('a failed render blocks posting, and only a report without findings may go without a summary', async () => {
  const failing = async () => ({
    code: 1,
    stdout: '',
    stderr: 'ERROR: The report has no finding FR-404',
  });
  await assert.rejects(
    onePager.attachment(EXAMPLE, 'A.docx', { runCli: failing }),
    error =>
      error.status === 500 &&
      /nothing was posted: The report has no finding FR-404/.test(error.message),
  );
  await assert.rejects(
    onePager.optionalAttachment(EXAMPLE, 'A.docx', { runCli: failing }),
    /nothing was posted/,
  );
  const empty = async () => ({
    code: 3,
    stdout: '',
    stderr: 'ERROR: The report has no structured finding to summarize',
  });
  assert.equal(await onePager.optionalAttachment(EXAMPLE, 'A.docx', { runCli: empty }), null);
  await assert.rejects(
    onePager.attachment(EXAMPLE, 'A.docx', { runCli: empty }),
    error => error.code === 'one_pager_no_findings',
  );
  const notPdf = async args => {
    fs.writeFileSync(args[2], 'not a pdf');
    return { code: 0, stdout: '', stderr: '' };
  };
  await assert.rejects(
    onePager.attachment(EXAMPLE, 'A.docx', { runCli: notPdf }),
    /could not be generated/,
  );
  await assert.rejects(
    onePager.render(path.join(os.tmpdir(), 'missing-report.md')),
    error => error.status === 409,
  );
});

test('Given the two review agents, when their kind is read, then each names its review page and no other agent does', () => {
  assert.equal(onePager.reviewKind('appsec-threat-modeler'), 'threat-model');
  assert.equal(onePager.reviewKind('appsec-architecture-reviewer'), 'architecture-review');
  for (const agentId of [
    'appsec-findings-reviewer',
    'appsec-code-reviewer',
    'constructor',
    '',
    undefined,
  ])
    assert.equal(onePager.reviewKind(agentId), '', String(agentId));
});

test('Given a review kind, when the summary is rendered, then the CLI is asked for the whole review and never for a finding', async () => {
  const seen = [];
  const runCli = async args => {
    seen.push(args.slice(3));
    fs.writeFileSync(args[2], '%PDF-1.4 stub');
    return { code: 0, stdout: '', stderr: '' };
  };
  await onePager.render(EXAMPLE, { review: 'threat-model', runCli });
  await onePager.render(EXAMPLE, { review: 'architecture-review', findingId: 'SA-001', runCli });
  await onePager.render(EXAMPLE, { review: 'security-review', findingId: 'AU-001', runCli });
  await onePager.render(EXAMPLE, { review: '--review; rm', findingId: 'FR-001', runCli });
  assert.deepEqual(seen, [
    ['--review', 'threat-model'],
    ['--review', 'architecture-review'],
    ['--review', 'security-review'],
    ['--finding', 'FR-001'],
  ]);
});

// The browser decides which reports offer a whole-review page, and the Python command draws it:
// both keep their own copy of the list, read here as text.
test('Given the review agents, when the server, the reader and the Python page list them, then all three name the same agents and kinds', () => {
  const read = file => fs.readFileSync(path.join(__dirname, '..', '..', file), 'utf8');
  const server = [...onePager.REVIEW_AGENTS].sort();
  const reader = /\bWHOLE_REVIEW_ONE_PAGER = new Set\(\[([^\]]*)\]\)/.exec(
    read('web/public/workbench-reports.js'),
  );
  assert.ok(reader, 'workbench-reports.js lists WHOLE_REVIEW_ONE_PAGER');
  assert.deepEqual([...reader[1].matchAll(/'([^']+)'/g)].map(match => match[1]).sort(), server);
  const specialists = /\bSECURITY_REVIEW_ONE_PAGER = new Set\(\[([^\]]*)\]\)/.exec(
    read('web/public/workbench-reports.js'),
  );
  assert.ok(specialists, 'workbench-reports.js lists SECURITY_REVIEW_ONE_PAGER');
  assert.deepEqual(
    [...specialists[1].matchAll(/'([^']+)'/g)].map(match => match[1]).sort(),
    [...onePager.SECURITY_REVIEWERS].sort(),
  );
  const python = read('src/threatlint/review_one_pager.py');
  const agents = /^AGENTS\b[^=\n]*=\s*\{([^}]*)\}/m.exec(python);
  assert.ok(agents, 'review_one_pager.py defines AGENTS');
  const constant = name => new RegExp(`^${name}\\b[^=\\n]*=\\s*"([^"]+)"`, 'm').exec(python)?.[1];
  const entries = [...agents[1].matchAll(/["']([\w-]+)["']\s*:\s*(?:["']([\w-]+)["']|(\w+))/g)].map(
    ([, agentId, literal, name]) => [agentId, literal || constant(name)],
  );
  // AGENTS adds every SECURITY_REVIEWERS agent with one kind: **dict.fromkeys(SECURITY_REVIEWERS, KIND).
  const fromKeys = /\*\*dict\.fromkeys\(SECURITY_REVIEWERS,\s*(\w+)\)/.exec(agents[1]);
  const reviewers = /^SECURITY_REVIEWERS\b[^=\n]*=\s*\(([^)]*)\)/m.exec(python);
  assert.ok(fromKeys && reviewers, 'review_one_pager.py adds SECURITY_REVIEWERS to AGENTS');
  for (const [, agentId] of reviewers[1].matchAll(/"([\w-]+)"/g))
    entries.push([agentId, constant(fromKeys[1])]);
  const pageAgents = [...server, ...onePager.SECURITY_REVIEWERS].sort();
  assert.deepEqual(
    entries.sort(([left], [right]) => left.localeCompare(right)),
    pageAgents.map(agentId => [agentId, onePager.summaryKind(agentId)]),
  );
  // Which reviews with no finding still have a page: the reader offers exactly what Python draws.
  const pythonPattern = /^_NO_MATERIAL = re\.compile\(\s*r"\(\?im\)(.+)"\s*\)/m.exec(python);
  const readerPattern = /\bNO_MATERIAL_FINDINGS =\s*\/(.+)\/im;/.exec(
    read('web/public/workbench-reports.js'),
  );
  assert.ok(pythonPattern && readerPattern, 'both files define the no-material-findings pattern');
  assert.equal(readerPattern[1], pythonPattern[1]);
  assert.equal(onePager.NO_MATERIAL.source, pythonPattern[1]);
  assert.equal(onePager.NO_MATERIAL.flags, 'im');
});

// The pattern runs on every saved report with no parsed finding; a long run of spaces must not stall
// the server (each quantifier before "risk level" starts on a different character).
test('Given a report with a long run of spaces, when the no-material pattern reads it, then it finishes quickly', () => {
  for (const line of [
    ' '.repeat(200_000),
    `### ${' '.repeat(200_000)}`,
    `- ${' '.repeat(200_000)}x`,
    `**${' '.repeat(200_000)}`,
  ]) {
    const started = process.hrtime.bigint();
    assert.equal(onePager.NO_MATERIAL.test(`# Review\n\n${line}\n`), false);
    assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 250);
  }
});
