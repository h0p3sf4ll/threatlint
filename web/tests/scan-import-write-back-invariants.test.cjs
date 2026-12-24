'use strict';

/**
 * Feature: scan-import write-back to ServiceNow, DefectDojo and SonarQube, pinned as it is today.
 *
 * The rows post() and postScanner() report when several targets are posted and some fail, what is
 * persisted for them, the SonarQube report-location rule, the refusals given before any tracker is
 * contacted, and every outcome branch of the Semgrep shared-review bridge. The trackers are fakes
 * on a fetch seam, the one-page summary renderer is stubbed and the Python CLI is a fake; nothing
 * reaches the network or starts an interpreter.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-write-back-'));
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');
process.env.THREATLINT_SONAR_URL = 'https://sonar.example.test';
process.env.THREATLINT_SONAR_TOKEN = 'squ_fixtureSonarToken0001';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const scan = require('../lib/scan-import.cjs');
const servicenow = require('../lib/servicenow.cjs');
const onePager = require('../lib/one-pager.cjs');
const { createStore } = require('../lib/store.cjs');

after(() => {
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const CREDENTIALS = {
  instance: 'https://example.service-now.com',
  clientId: 'id',
  clientSecret: 'secret',
};
const SEMGREP_AVIT = 'AVIT0042599';
const HIDDEN_AVIT = 'AVIT0042600';
const CLOSING_AVIT = 'AVIT0042601';
const KEPT_AVIT = 'AVIT0042602';
const BLOCKED_REASON = 'Semgrep triage blocked. Peer findings share the fingerprint.';
const LOCATION_RULE = 'The report location must be an https:// URL';
const json = body => ({ ok: true, status: 200, json: async () => body });
const missing = () => ({ ok: false, status: 404, json: async () => ({}) });

/** ServiceNow with one behaviour per AVIT: a Semgrep source, unreadable, closes, or keeps its state. */
function fakeServiceNow(calls) {
  const AVITS = {
    [SEMGREP_AVIT]: { sysId: 'a'.repeat(32), source: 'Semgrep SAST' },
    [CLOSING_AVIT]: { sysId: 'b'.repeat(32), source: '' },
    [KEPT_AVIT]: { sysId: 'c'.repeat(32), source: '', keepState: '1' },
  };
  let uploads = 0;
  return async (url, options = {}) => {
    calls.push({ url, options });
    const target = new URL(url);
    if (url.endsWith('/oauth_token.do')) return json({ access_token: 'snow-token' });
    if (target.pathname === '/api/now/attachment/file')
      return json({ result: { sys_id: (++uploads).toString(16).padStart(32, 'd') } });
    if (target.pathname === '/api/now/attachment') return json({ result: [] });
    const table = `/api/now/table/${servicenow.AVIT_TABLE}`;
    if (options.method === 'PATCH' && target.pathname.startsWith(`${table}/`)) {
      const sysId = target.pathname.split('/').pop();
      const avit = Object.values(AVITS).find(item => item.sysId === sysId);
      const body = JSON.parse(options.body);
      return json({ result: { state: avit.keepState || body.state, substate: body.substate } });
    }
    if (target.pathname === table) {
      const number = target.searchParams.get('sysparm_query').slice('number='.length);
      const avit = AVITS[number];
      if (!avit) return json({ result: [] });
      return json({
        result: [
          {
            sys_id: { value: avit.sysId, display_value: avit.sysId },
            number: { value: number },
            source: { value: avit.source, display_value: avit.source },
          },
        ],
      });
    }
    throw new Error(`unexpected ${url}`);
  };
}

/** SonarQube where issue key ...02 is unknown and every other issue accepts a comment and a transition. */
function fakeSonar(calls) {
  return async (url, options = {}) => {
    const params = Object.fromEntries(new URLSearchParams(options.body || ''));
    calls.push({ url, params });
    if (params.issue === 'AYxExampleKey02') return missing();
    if (url.endsWith('/api/issues/do_transition'))
      return json({ issue: { resolution: 'FALSE-POSITIVE' } });
    return json({});
  };
}

/** The Python CLI's shared review, blocked for the Semgrep AVIT. */
const blockedCli = async () => ({
  code: 1,
  stderr: '',
  stdout: JSON.stringify({
    type: 'finding_review_result',
    completed: 0,
    blocked: 1,
    failed: 0,
    outcomes: [
      {
        avit: SEMGREP_AVIT,
        status: 'blocked',
        reason: BLOCKED_REASON,
        completed: false,
        disposition: 'FALSE POSITIVE',
      },
    ],
  }),
});

const FINDINGS = [
  { id: 'FR-001', originalId: 'orig-1', title: 'One', disposition: 'FALSE POSITIVE' },
  { id: 'FR-002', originalId: 'orig-2', title: 'Two', disposition: 'TRUE POSITIVE' },
  { id: 'FR-003', originalId: 'orig-3', title: 'Three', disposition: 'FALSE POSITIVE' },
];

/**
 * A finished import, as a restarted Workbench reads it from scan-imports.json, with its report on disk.
 * options.pdf false leaves the report without a PDF; options.title replaces the job title; options.fields
 * are more fields of the job.
 */
function finishedImport(
  t,
  { calls = [], fetchImpl, pdf = true, title, source = 'invicti', fields = {} } = {},
) {
  const root = fs.mkdtempSync(path.join(SANDBOX, 'store-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const mdPath = path.join(root, 'review.md');
  const pdfPath = path.join(root, 'review.pdf');
  fs.writeFileSync(mdPath, '# Finding Review\n');
  if (pdf) fs.writeFileSync(pdfPath, '%PDF-test');
  const job = {
    id: 'job-1',
    status: 'done',
    source,
    format: 'json',
    title: title || 'Invicti import - scan.json',
    findings: FINDINGS,
    reportId: 'report-1',
    avit: null,
    servicenow: null,
    scanners: {},
    createdAt: 1,
    ...fields,
  };
  fs.writeFileSync(path.join(root, 'scan-imports.json'), JSON.stringify([job]));
  const reports = {
    find: id => (id === 'report-1' ? { report: { mdPath, pdfPath } } : null),
    metadata: () => ({}),
    save: async () => {
      throw new Error('not used');
    },
  };
  t.mock.method(onePager, 'attachment', async (_mdPath, name) => ({
    name: `[ONE PAGER SUMMARY] ${name}`,
    content: Buffer.from('%PDF-one-pager'),
    type: 'application/pdf',
  }));
  const imports = scan.createScanImports({
    store: createStore(root),
    reports,
    integrations: { fetchImpl: fetchImpl || fakeServiceNow(calls), threatlintCli: blockedCli },
  });
  t.after(() => imports.close());
  return { imports, pdfPath };
}

const refusal = promise =>
  promise.then(
    () => null,
    error => ({ status: error.status, message: error.message, code: error.code }),
  );

describe('Feature: a ServiceNow post to several AVITs reports every outcome', () => {
  it('Scenario: Given three AVITs where one review is blocked and one AVIT is unreadable, when the post is confirmed, then each gets its row, ok is false and the persisted actions carry no sysId', async t => {
    const { imports } = finishedImport(t);
    const result = await imports.post('job-1', {
      confirm: true,
      provider: 'codex',
      avit: `FR-001=${SEMGREP_AVIT}\nFR-002=${HIDDEN_AVIT}\nFR-003=${CLOSING_AVIT}`,
      servicenow: CREDENTIALS,
    });
    assert.equal(result.ok, false);
    const [blocked, unreadable, closed] = result.actions;
    const blockedMessage = `${SEMGREP_AVIT} · FALSE POSITIVE · ${BLOCKED_REASON}`;
    assert.deepEqual(blocked, {
      avit: SEMGREP_AVIT,
      number: SEMGREP_AVIT,
      action: 'blocked',
      disposition: 'FALSE POSITIVE',
      findings: ['FR-001'],
      detail: blockedMessage,
      error: blockedMessage,
      code: 'avit_review_blocked',
    });
    assert.deepEqual(Object.keys(unreadable), [
      'avit',
      'number',
      'action',
      'disposition',
      'findings',
      'detail',
      'error',
      'code',
    ]);
    assert.equal(unreadable.action, 'error');
    assert.equal(unreadable.code, 'avit_unreadable');
    assert.equal(unreadable.disposition, 'TRUE POSITIVE');
    assert.deepEqual(unreadable.findings, ['FR-002']);
    assert.equal(unreadable.detail, unreadable.error);
    assert.match(unreadable.error, /^AVIT not readable by the integration account: /);
    assert.equal(closed.action, 'closed');
    assert.equal(closed.number, CLOSING_AVIT);
    assert.deepEqual(closed.findings, ['FR-003']);
    assert.equal(closed.sysId, 'b'.repeat(32));
    assert.equal(
      closed.detail,
      `Attached ${CLOSING_AVIT}-threatlint-fp-review.pdf, [ONE PAGER SUMMARY] ${CLOSING_AVIT}-threatlint-fp-review.pdf; closed as false positive`,
    );
    const job = imports.get('job-1');
    assert.equal(job.servicenow.ok, false);
    assert.equal(job.number, null);
    assert.deepEqual(job.avit, {
      'FR-001': SEMGREP_AVIT,
      'FR-002': HIDDEN_AVIT,
      'FR-003': CLOSING_AVIT,
    });
    assert.deepEqual(
      job.servicenow.actions,
      result.actions.map(({ sysId, ...action }) => action),
    );
    assert.ok(job.servicenow.actions.every(action => !('sysId' in action)));
  });

  it('Scenario: Given one AVIT for the whole upload that is unreadable, when the post is confirmed, then its error is the response and nothing is persisted', async t => {
    const { imports } = finishedImport(t);
    const outcome = await refusal(
      imports.post('job-1', { confirm: true, avit: HIDDEN_AVIT, servicenow: CREDENTIALS }),
    );
    assert.equal(outcome.status, 404);
    assert.equal(outcome.code, 'avit_unreadable');
    assert.equal(imports.get('job-1').servicenow, null);
  });

  it('Scenario: Given an AVIT whose close ServiceNow does not apply, when the post is confirmed, then the detail names the state ServiceNow kept', async t => {
    const { imports } = finishedImport(t);
    const result = await imports.post('job-1', {
      confirm: true,
      avit: `FR-001=${KEPT_AVIT}`,
      servicenow: CREDENTIALS,
    });
    assert.equal(result.ok, false);
    assert.equal(result.actions[0].action, 'close not applied');
    assert.equal(
      result.actions[0].detail,
      `Attached ${KEPT_AVIT}-threatlint-fp-review.pdf, [ONE PAGER SUMMARY] ${KEPT_AVIT}-threatlint-fp-review.pdf; ServiceNow kept state 1 / 3 (pending approval?)`,
    );
  });

  it('Scenario: Given an AVIT whose close ServiceNow does not apply, when the post is confirmed, then the job’s upload does not read as a full success: the AVIT has the report and is linked, and the line says the closure was not applied', async t => {
    const { imports } = finishedImport(t);
    await imports.post('job-1', {
      confirm: true,
      avit: `FR-001=${KEPT_AVIT}`,
      servicenow: CREDENTIALS,
    });
    const { upload } = imports.get('job-1');
    const [record] = upload.records;
    const warning =
      'the false-positive closure was not applied: ServiceNow kept state 1 / 3 (pending approval?). Check the AVIT in ServiceNow, then post again if it is still open.';
    assert.deepEqual(
      [upload.state, record.number, record.state, record.warning, upload.message],
      ['succeeded', KEPT_AVIT, 'succeeded', warning, `Uploaded to ${KEPT_AVIT}, but ${warning}`],
    );
    assert.match(record.url, /^https:\/\//);
    assert.deepEqual([upload.retryable, upload.completable], [false, false]);
  });

  for (const [name, avit, message] of [
    [
      'a finding id that is not in this upload',
      `FR-009=${CLOSING_AVIT}`,
      "No finding FR-009 in this upload (use an FR-NNN id or the scanner's original id)",
    ],
    [
      'two AVITs without a mapping',
      `${SEMGREP_AVIT} ${CLOSING_AVIT}`,
      'Several AVITs need a mapping: give finding-id=AVIT pairs (e.g. FR-001=AVIT0042599), or one AVIT for the whole upload',
    ],
  ])
    it(`Scenario: Given ${name}, when the post is confirmed, then it is refused with 400 before ServiceNow is contacted`, async t => {
      const calls = [];
      const { imports } = finishedImport(t, { calls });
      const outcome = await refusal(
        imports.post('job-1', { confirm: true, avit, servicenow: CREDENTIALS }),
      );
      assert.deepEqual(outcome, { status: 400, message, code: undefined });
      assert.deepEqual(calls, []);
    });
});

describe('Feature: verdicts that are only in the report are not posted', () => {
  for (const [name, method, source, body] of [
    ['an AVIT', 'post', 'invicti', { avit: CLOSING_AVIT }],
    ['the AVIT of a finding', 'post', 'invicti', { avit: `FR-001=${CLOSING_AVIT}` }],
    ['a SonarQube issue', 'postScanner', 'invicti', { tool: 'sonar', references: 'SONAR-AYx01' }],
    ['the tool they came from', 'postScanner', 'dojo', { tool: 'dojo' }],
  ])
    it(`Scenario: Given an import whose findings the saved list had no room for, when a post to ${name} is confirmed, then it is refused with 409, and nothing is sent or recorded`, async t => {
      const calls = [];
      const fields = { findings: [], counts: { total: 3, tp: 1, fp: 2, unverified: 0 } };
      const { imports } = finishedImport(t, { calls, source, fields });
      const before = imports.get('job-1');
      const post = imports[method]('job-1', { confirm: true, servicenow: CREDENTIALS, ...body });
      const { status, message } = await refusal(post);
      assert.equal(status, 409);
      assert.match(message, /no room for these findings: they are only in the report\.$/);
      assert.deepEqual([calls, imports.get('job-1')], [[], before]);
    });
});

describe('Feature: a scanner post to several references reports every outcome', () => {
  const REFERENCES = 'FR-001=SONAR-AYxExampleKey01\nFR-002=SONAR-AYxExampleKey02';

  it('Scenario: Given two SonarQube references where one is unknown, when the post is confirmed, then each gets its row, ok is false and the persisted actions carry no note', async t => {
    const calls = [];
    const { imports } = finishedImport(t, { fetchImpl: fakeSonar(calls) });
    const result = await imports.postScanner('job-1', {
      confirm: true,
      tool: 'sonar',
      references: REFERENCES,
    });
    assert.equal(result.ok, false);
    assert.equal(result.tool, 'sonar');
    const [closed, failed] = result.actions;
    assert.equal(closed.action, 'closed');
    assert.equal(closed.number, 'SONAR-AYxExampleKey01');
    assert.equal(closed.detail, 'marked false positive / safe');
    assert.equal(typeof closed.note, 'string');
    assert.deepEqual(failed, {
      reference: 'SONAR-AYxExampleKey02',
      number: 'SONAR-AYxExampleKey02',
      action: 'error',
      disposition: 'TRUE POSITIVE',
      findings: ['FR-002'],
      detail: 'SONAR-AYxExampleKey02 was not found or is not readable with this token',
      error: 'SONAR-AYxExampleKey02 was not found or is not readable with this token',
      code: 'finding_unreadable',
    });
    const persisted = imports.get('job-1').scanners.sonar;
    assert.equal(persisted.ok, false);
    assert.deepEqual(
      persisted.actions,
      result.actions.map(({ note, ...action }) => action),
    );
    assert.ok(persisted.actions.every(action => !('note' in action)));
  });

  it('Scenario: Given one unknown SonarQube reference for the whole upload, when the post is confirmed, then its error is the response and nothing is persisted', async t => {
    const { imports } = finishedImport(t, { fetchImpl: fakeSonar([]) });
    const outcome = await refusal(
      imports.postScanner('job-1', {
        confirm: true,
        tool: 'sonar',
        references: 'SONAR-AYxExampleKey02',
      }),
    );
    assert.deepEqual(outcome, {
      status: 404,
      message: 'SONAR-AYxExampleKey02 was not found or is not readable with this token',
      code: 'finding_unreadable',
    });
    assert.deepEqual(imports.get('job-1').scanners, {});
  });
});

describe('Feature: the SonarQube comment names where the report lives', () => {
  const post = (imports, reportUrl) =>
    imports.postScanner('job-1', {
      confirm: true,
      tool: 'sonar',
      references: 'SONAR-AYxExampleKey01',
      ...(reportUrl === undefined ? {} : { reportUrl }),
    });
  const commentOf = calls => calls.find(call => call.url.endsWith('/add_comment')).params.text;

  for (const reportUrl of [
    'http://reports.example.test/r',
    'https://user:pass@reports.example.test/r',
    'https://user@reports.example.test/r',
    'not a url',
  ])
    it(`Scenario: Given the report location ${JSON.stringify(reportUrl)}, when the post is confirmed, then it is refused with 400 before SonarQube is contacted`, async t => {
      const calls = [];
      const { imports } = finishedImport(t, { fetchImpl: fakeSonar(calls) });
      assert.deepEqual(await refusal(post(imports, reportUrl)), {
        status: 400,
        message: LOCATION_RULE,
        code: undefined,
      });
      assert.deepEqual(calls, []);
    });

  it('Scenario: Given an https report location, when the post is confirmed, then the comment names that URL', async t => {
    const calls = [];
    const { imports } = finishedImport(t, { fetchImpl: fakeSonar(calls) });
    await post(imports, 'https://reports.example.test/r?id=1');
    assert.ok(commentOf(calls).endsWith('Full report: https://reports.example.test/r?id=1.'));
  });

  for (const reportUrl of [undefined, ''])
    it(`Scenario: Given the report location ${JSON.stringify(reportUrl)} and a 250-character title, when the post is confirmed, then the comment names the Workbench report by the first 200 characters and its PDF`, async t => {
      const calls = [];
      const title = `${'T'.repeat(199)}U${'V'.repeat(50)}`;
      const { imports } = finishedImport(t, { fetchImpl: fakeSonar(calls), title });
      await post(imports, reportUrl);
      assert.ok(
        commentOf(calls).endsWith(
          `Full report: Threatlint Workbench report "${'T'.repeat(199)}U" (Findings; PDF review.pdf).`,
        ),
      );
    });

  it('Scenario: Given no report location and a report without a PDF, when the post is confirmed, then the comment says the PDF is unavailable', async t => {
    const calls = [];
    const { imports } = finishedImport(t, { fetchImpl: fakeSonar(calls), pdf: false });
    await post(imports);
    assert.ok(
      commentOf(calls).endsWith(
        'Full report: Threatlint Workbench report "Invicti import - scan.json" (Findings; PDF unavailable).',
      ),
    );
  });
});

describe('Feature: every outcome of the Semgrep shared-review bridge', () => {
  const AVIT = SEMGREP_AVIT;
  const review = (cli, body = { provider: 'codex' }) =>
    scan.reviewSemgrepAvit(AVIT, {
      body,
      credentials: CREDENTIALS,
      integrations: { threatlintCli: async () => cli },
    });
  const summary = (outcome, extra = {}) =>
    JSON.stringify({
      type: 'finding_review_result',
      ...extra,
      outcomes: [{ avit: AVIT, ...outcome }],
    });

  for (const provider of [undefined, 'openai', 'bedrock'])
    it(`Scenario: Given the provider ${provider}, when the shared review is asked for, then it is refused with 412`, async () => {
      assert.deepEqual(await refusal(review({ code: 0, stdout: '' }, { provider })), {
        status: 412,
        message:
          'Semgrep false positives require a configured Claude, Codex, or Copilot provider for the shared Finding Review and rule-tuning workflow.',
        code: undefined,
      });
    });

  it('Scenario: Given the CLI reports the review blocked for this AVIT, when it exits 1, then the refusal is 409 avit_review_blocked naming the AVIT and the reason', async () => {
    assert.deepEqual(await refusal(review(await blockedCli())), {
      status: 409,
      message: `${AVIT} · FALSE POSITIVE · ${BLOCKED_REASON}`,
      code: 'avit_review_blocked',
    });
  });

  it('Scenario: Given a review result for another AVIT, when the CLI exits 1, then the refusal is 502 inconsistent outcomes', async () => {
    const stdout = JSON.stringify({
      type: 'finding_review_result',
      outcomes: [{ avit: CLOSING_AVIT, completed: true, disposition: 'TRUE POSITIVE' }],
    });
    assert.deepEqual(await refusal(review({ code: 1, stdout, stderr: '' })), {
      status: 502,
      message: `Shared Finding Review returned inconsistent outcomes for ${AVIT}.`,
      code: undefined,
    });
  });

  it('Scenario: Given the CLI fails without a review result, when it exits 2, then the refusal is 502 naming its error and saying nothing more was sent', async () => {
    assert.deepEqual(
      await refusal(review({ code: 2, stdout: 'starting\n', stderr: 'ERROR: boom happened\n' })),
      {
        status: 502,
        message:
          'Shared Finding Review did not complete: boom happened. No additional ServiceNow update was attempted.',
        code: undefined,
      },
    );
  });

  for (const [name, outcome] of [
    ['an incomplete outcome', { completed: false, disposition: 'TRUE POSITIVE' }],
    ['an ambiguous outcome', { completed: true, disposition: 'AMBIGUOUS' }],
  ])
    it(`Scenario: Given ${name}, when the CLI exits 0, then the refusal is 502 no complete binary outcome`, async () => {
      assert.deepEqual(await refusal(review({ code: 0, stdout: summary(outcome), stderr: '' })), {
        status: 502,
        message:
          'Shared Finding Review returned no complete binary outcome; inspect its ServiceNow and Semgrep results before retrying.',
        code: undefined,
      });
    });

  it('Scenario: Given a FALSE POSITIVE without the attachment and closure receipts, when the CLI exits 0, then the refusal is 502 did not confirm both', async () => {
    const stdout = `✓ Attached report.pdf\n${summary({ completed: true, disposition: 'FALSE POSITIVE', kind: 'sast' })}`;
    assert.deepEqual(await refusal(review({ code: 0, stdout, stderr: '' })), {
      status: 502,
      message:
        'The shared review did not confirm both report attachment and false-positive closure. Inspect the tracker receipt before retrying.',
      code: undefined,
    });
  });

  it('Scenario: Given a closed FALSE POSITIVE whose Semgrep step failed, when the CLI exits 1, then the AVIT is reported closed with the Semgrep reason', async () => {
    const reason = 'Semgrep could not publish the tuned rule.';
    const stdout = `✓ Attached report.pdf\n✓ Closed as false positive\n${summary({ status: 'semgrep_error', closed: true, disposition: 'FALSE POSITIVE', reason })}`;
    assert.deepEqual(await review({ code: 1, stdout, stderr: '' }), {
      avit: AVIT,
      disposition: 'FALSE POSITIVE',
      closed: true,
      leftOpen: false,
      action: 'closed',
      attachments: [],
      error: reason,
      detail: `PDF report attached. Closed as false positive. ${reason}`,
      tuned: false,
    });
  });

  it('Scenario: Given a completed TRUE POSITIVE, when the CLI exits 0, then the AVIT is reported noted and left open', async () => {
    const stdout = summary({ completed: true, disposition: 'TRUE POSITIVE', kind: 'sast' });
    assert.deepEqual(await review({ code: 0, stdout, stderr: '' }), {
      avit: AVIT,
      disposition: 'TRUE POSITIVE',
      unverified: false,
      closed: false,
      leftOpen: true,
      action: 'noted',
      attachments: [],
      detail: 'Report attached. True positive left open.',
      tuned: false,
      scannerWarning: false,
    });
  });

  for (const [name, extra, detail, warning] of [
    [
      'a fix PR blocked without unverified evidence',
      { kind: 'sast', pull_request: { status: 'blocked', reason: 'Patch does not apply' } },
      'Report attached. True positive left open. Fix PR not prepared: Patch does not apply',
      true,
    ],
    [
      'a fix PR blocked pending evidence',
      {
        kind: 'sast',
        unverified: true,
        pull_request: { status: 'blocked', reason: 'Caller unchecked' },
      },
      'Report attached. True positive left open. Fix PR blocked pending evidence: Caller unchecked',
      false,
    ],
    [
      'a skipped Secrets fix PR',
      { kind: 'secrets', pull_request: { status: 'skipped', reason: 'Rotate the credential' } },
      'Report attached. True positive left open. Fix PR: Rotate the credential',
      false,
    ],
  ])
    it(`Scenario: Given a completed TRUE POSITIVE with ${name}, when the CLI exits 0, then the detail names the fix PR and only a fix that was not prepared is a warning`, async () => {
      const stdout = summary({ completed: true, disposition: 'TRUE POSITIVE', ...extra });
      const result = await review({ code: 0, stdout, stderr: '' });
      assert.equal(result.detail, detail);
      assert.equal(result.leftOpen, true);
      assert.equal(result.scannerWarning, false);
      assert.equal(result.fixPrWarning, warning || undefined);
    });

  it('Scenario: Given a closed SAST FALSE POSITIVE, when tuning is or is not verified, then the detail says which and an untuned rule is a scanner warning', async () => {
    const receipts = '✓ Attached report.pdf\n✓ Closed as false positive\n';
    const outcome = { completed: true, disposition: 'FALSE POSITIVE', kind: 'sast' };
    const tuned = await review({
      code: 0,
      stdout: `${receipts}✓ Rule tuning verified: rule-1\n${summary(outcome)}`,
      stderr: '',
    });
    assert.equal(
      tuned.detail,
      'PDF report attached. Closed as false positive. Semgrep rule tuning verified.',
    );
    assert.equal(tuned.scannerWarning, false);
    const untuned = await review({
      code: 0,
      stdout: `${receipts}! Rule not tuned: no matching rule\n${summary(outcome)}`,
      stderr: '',
    });
    assert.equal(
      untuned.detail,
      'PDF report attached. Closed as false positive. Rule not tuned. no matching rule',
    );
    assert.equal(untuned.scannerWarning, true);
  });
});
