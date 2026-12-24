'use strict';
// Never read the developer's saved ~/.threatlint config.
process.env.THREATLINT_HOME = require('node:fs').mkdtempSync(
  require('node:path').join(require('node:os').tmpdir(), 'threatlint-home-'),
);
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { WebSocket } = require('ws');
const { createWorkbench } = require('../server.js');
const { resolveAvit } = require('../lib/servicenow.cjs');
const {
  matchFindings,
  ignoreAsFalsePositive,
  validateTarget,
} = require('../lib/semgrep-cloud.cjs');
const { avitFor } = require('../lib/routes/triage.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');
const { usePython } = require('./helpers/test-python.cjs');

// The real one-page PDF is rendered here (the one-pager command); Python may run nothing else.
usePython();

const INSTANCE = 'https://example.service-now.com';
const SYS_ID = 'a'.repeat(32);
const json = body => ({ ok: true, status: 200, json: async () => body });
const CREDENTIALS = { instance: INSTANCE, clientId: 'id', clientSecret: 'secret' };

// The default AVIT has no SCM tool or repository: a code-scanner AVIT (scm: true) needs the Semgrep review.
// resolveAvit reads neither sys_choice (the false-positive codes are fixed, see falsePositiveCodes) nor the
// AVR CodeSecurity view, so this fake answers neither: such a request fails as unexpected.
function fakeServiceNow(calls, { storedState = '3', attachments = [], scm = false } = {}) {
  return async (url, options = {}) => {
    calls.push({ url, options });
    if (url.endsWith('/oauth_token.do')) return json({ access_token: 'snow-token' });
    if (url.includes('/api/now/attachment/file')) {
      const name = new URL(url).searchParams.get('file_name');
      attachments.push({
        sys_id: 'b'.repeat(32),
        file_name: name,
        table_name: 'sn_vul_app_vulnerable_item',
        table_sys_id: SYS_ID,
      });
      return json({ result: { sys_id: 'b'.repeat(32) } });
    }
    if (options.method === 'DELETE' && url.includes('/api/now/attachment/')) {
      const id = url.split('/').pop();
      attachments.splice(0, attachments.length, ...attachments.filter(row => row.sys_id !== id));
      return json({});
    }
    if (url.includes('/api/now/attachment?'))
      return json({ result: attachments.map(row => ({ ...row })) });
    if (options.method === 'PATCH')
      return json({ result: { number: 'AVIT000000000010001', state: storedState, substate: '3' } });
    if (url.includes('/api/now/table/sn_vul_app_vulnerable_item'))
      return json({
        result: [
          {
            sys_id: { value: SYS_ID, display_value: SYS_ID },
            number: { value: 'AVIT000000000010001' },
            state: { value: '1' },
            ...(scm
              ? { u_scm_tool: { display_value: 'ADO' }, u_repository: { display_value: 'web' } }
              : {}),
          },
        ],
      });
    throw new Error(`unexpected ${url}`);
  };
}

const SEMGREP_FINDINGS = [
  {
    id: 101,
    rule_name: 'javascript.express.security.audit.xss.direct-response-write',
    location: { file_path: 'src/routes/view.js', line: 42 },
    ref: 'main',
    status: 'open',
  },
  {
    id: 102,
    rule_name: 'javascript.express.security.audit.xss.direct-response-write',
    location: { file_path: 'src/routes/other.js', line: 42 },
    ref: 'main',
    status: 'open',
  },
  {
    id: 103,
    rule_name: 'javascript.lang.security.audit.other-rule',
    location: { file_path: 'src/routes/view.js', line: 42 },
    ref: 'main',
    status: 'open',
  },
];
function fakeSemgrep(calls) {
  return async (url, options = {}) => {
    calls.push({ url, options });
    if (url.endsWith('/api/v1/deployments'))
      return json({ deployments: [{ id: 1, slug: 'acme', name: 'Acme' }] });
    if (url.includes('/findings?')) return json({ findings: SEMGREP_FINDINGS });
    if (url.endsWith('/triage')) {
      const body = JSON.parse(options.body);
      return json({ num_triaged: body.issue_ids.length, triaged_issues: body.issue_ids });
    }
    throw new Error(`unexpected ${url}`);
  };
}

describe('Closing an AVIT as a false positive', () => {
  it('attaches the report before closing, adds the Threatlint note, and sets the false-positive state and substate codes', async t => {
    // falsePositiveCodes reads these on every call: unset them here, so the default codes apply whatever
    // the developer's environment holds, and restore them afterwards.
    for (const name of ['THREATLINT_SNOW_FP_STATE', 'THREATLINT_SNOW_FP_SUBSTATE']) {
      const saved = process.env[name];
      delete process.env[name];
      t.after(() => {
        if (saved === undefined) delete process.env[name];
        else process.env[name] = saved;
      });
    }
    const calls = [];
    const result = await resolveAvit(
      CREDENTIALS,
      'avit000000000010001',
      {
        disposition: 'FALSE POSITIVE',
        files: [
          {
            name: 'AVIT000000000010001-threatlint-fp-review.docx',
            content: Buffer.from('PK-docx'),
            type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          },
        ],
      },
      { fetchImpl: fakeServiceNow(calls) },
    );
    assert.equal(result.closed, true);
    assert.equal(result.avit, 'AVIT000000000010001');
    const attach = calls.findIndex(call => call.url.includes('/api/now/attachment/file'));
    const patch = calls.findIndex(call => call.options.method === 'PATCH');
    assert.ok(attach > 0 && patch > attach, 'report is attached before the state change');
    assert.match(calls[attach].url, /table_name=sn_vul_app_vulnerable_item/);
    assert.match(calls[attach].url, /file_name=AVIT000000000010001-threatlint-fp-review\.docx/);
    assert.match(calls[attach].url, new RegExp(`table_sys_id=${SYS_ID}`));
    assert.ok(calls[patch].url.includes(`/api/now/table/sn_vul_app_vulnerable_item/${SYS_ID}`));
    const update = JSON.parse(calls[patch].options.body);
    assert.deepEqual(
      { state: update.state, substate: update.substate },
      { state: '3', substate: '3' },
    );
    assert.match(update.work_notes, /Closed by Threatlint/);
    assert.ok(calls.every(call => call.options.redirect === 'error'));
  });
  it('deletes earlier Threatlint reports for the AVIT before attaching the new one, keeping unrelated files', async () => {
    const calls = [];
    const row = (file_name, id) => ({
      sys_id: id.repeat(32),
      file_name,
      table_name: 'sn_vul_app_vulnerable_item',
      table_sys_id: SYS_ID,
    });
    const unrelated = row('scanner-export.csv', '1');
    const otherAvit = row('AVIT000000000099999-threatlint-fp-review.docx', '2');
    const attachments = [
      row('AVIT000000000010001-threatlint-fp-review.docx', 'c'),
      row('AVIT000000000010001-threatlint-fp-review-20261120T100000000000Z.docx', 'd'),
      row(
        '[ONE PAGER SUMMARY] AVIT000000000010001-threatlint-fp-review-20261120T100000000000Z.pdf',
        'e',
      ),
      unrelated,
      otherAvit,
    ];
    const name = 'AVIT000000000010001-threatlint-fp-review.docx';
    const result = await resolveAvit(
      CREDENTIALS,
      'AVIT000000000010001',
      {
        disposition: 'FALSE POSITIVE',
        files: [{ name, content: Buffer.from('PK-new'), type: 'application/octet-stream' }],
      },
      { fetchImpl: fakeServiceNow(calls, { attachments }) },
    );
    const deletes = calls
      .filter(call => call.options.method === 'DELETE')
      .map(call => call.url.split('/').pop());
    assert.deepEqual(deletes, ['c'.repeat(32), 'd'.repeat(32), 'e'.repeat(32)]);
    const lastDelete = calls.findLastIndex(call => call.options.method === 'DELETE');
    const upload = calls.findIndex(call => call.url.includes('/api/now/attachment/file'));
    assert.ok(upload > lastDelete, 'earlier reports are removed before the new upload');
    assert.deepEqual(
      attachments.map(item => item.file_name),
      ['scanner-export.csv', 'AVIT000000000099999-threatlint-fp-review.docx', name],
    );
    assert.deepEqual(result.attachments, [{ name, sysId: 'b'.repeat(32) }]);
  });
  it('uploads nothing and leaves the AVIT open when an earlier report cannot be deleted', async () => {
    const calls = [];
    const attachments = [
      {
        sys_id: 'c'.repeat(32),
        file_name: 'AVIT000000000010001-threatlint-fp-review.docx',
        table_name: 'sn_vul_app_vulnerable_item',
        table_sys_id: SYS_ID,
      },
    ];
    const base = fakeServiceNow(calls, { attachments });
    const denied = async (url, options = {}) =>
      options.method === 'DELETE'
        ? (calls.push({ url, options }), { ok: false, status: 403, json: async () => ({}) })
        : base(url, options);
    await assert.rejects(
      resolveAvit(
        CREDENTIALS,
        'AVIT000000000010001',
        {
          disposition: 'FALSE POSITIVE',
          files: [
            {
              name: 'AVIT000000000010001-threatlint-fp-review.docx',
              content: Buffer.from('PK'),
              type: 'application/octet-stream',
            },
          ],
        },
        { fetchImpl: denied },
      ),
      /Could not remove the previous Threatlint report.*no new report was uploaded/,
    );
    assert.ok(
      !calls.some(call => call.url.includes('/attachment/file') || call.options.method === 'PATCH'),
    );
    assert.equal(attachments.length, 1);
  });
  it('uploads the replacement when a timed-out delete actually removed the earlier report', async () => {
    const calls = [];
    const attachments = [
      {
        sys_id: 'c'.repeat(32),
        file_name: 'AVIT000000000010001-threatlint-fp-review.docx',
        table_name: 'sn_vul_app_vulnerable_item',
        table_sys_id: SYS_ID,
      },
    ];
    const base = fakeServiceNow(calls, { attachments });
    const lostReply = async (url, options = {}) => {
      if (options.method !== 'DELETE') return base(url, options);
      await base(url, options); // ServiceNow removes it, but the reply never arrives.
      throw Object.assign(new Error('The read operation timed out'), { name: 'TimeoutError' });
    };
    const name = 'AVIT000000000010001-threatlint-fp-review.docx';
    const result = await resolveAvit(
      CREDENTIALS,
      'AVIT000000000010001',
      {
        disposition: 'FALSE POSITIVE',
        files: [{ name, content: Buffer.from('PK'), type: 'application/octet-stream' }],
      },
      { fetchImpl: lostReply },
    );
    assert.deepEqual(result.attachments, [{ name, sysId: 'b'.repeat(32) }]);
    assert.deepEqual(
      attachments.map(row => row.sys_id),
      ['b'.repeat(32)],
    );
  });
  it('reports a closure ServiceNow did not apply instead of claiming success', async () => {
    const result = await resolveAvit(
      CREDENTIALS,
      'AVIT000000000010001',
      { disposition: 'FALSE POSITIVE', files: [] },
      { fetchImpl: fakeServiceNow([], { storedState: '1' }) },
    );
    assert.equal(result.closed, false);
    assert.equal(result.state, '1');
  });
  it('Scenario: Given an AVIT with no SCM tool or repository, when it is closed as a false positive without a Semgrep reviewer, then it closes', async () => {
    const result = await resolveAvit(
      CREDENTIALS,
      'AVIT000000000010001',
      {
        disposition: 'FALSE POSITIVE',
        files: [{ name: 'f.docx', content: Buffer.from('x'), type: 'application/octet-stream' }],
      },
      { fetchImpl: fakeServiceNow([]) },
    );
    assert.equal(result.closed, true);
  });
  it('refuses a code-scanner AVIT without the Semgrep review, attaching nothing', async () => {
    const calls = [];
    await assert.rejects(
      resolveAvit(
        CREDENTIALS,
        'AVIT000000000010001',
        {
          disposition: 'FALSE POSITIVE',
          files: [{ name: 'f.docx', content: Buffer.from('x'), type: 'application/octet-stream' }],
        },
        { fetchImpl: fakeServiceNow(calls, { scm: true }) },
      ),
      error =>
        error.status === 409 && /requires the shared Finding Review workflow/.test(error.message),
    );
    assert.ok(
      !calls.some(call => call.url.includes('/attachment') || call.options.method === 'PATCH'),
    );
  });
  it('requires exactly one AVIT per finding', () => {
    assert.equal(
      avitFor({
        id: 'FR-001',
        title: 't',
        body: '**Original finding**: AVIT000000000010001; rule.x.y',
      }),
      'AVIT000000000010001',
    );
    assert.throws(
      () =>
        avitFor({
          id: 'FR-001',
          title: 't',
          body: '**Original finding**: AVIT000000000010001, AVIT000000000010002',
        }),
      /several AVITs/,
    );
    assert.throws(
      () => avitFor({ id: 'FR-001', title: 't', body: 'no reference' }),
      /does not reference/,
    );
  });
});

describe('Semgrep false-positive tuning', () => {
  it('matches only the same rule, project, and file', async () => {
    const calls = [];
    const target = validateTarget({
      rule: 'xss.direct-response-write',
      repo: 'acme/web',
      path: './src/routes/view.js',
      line: 41,
    });
    const { deployment, matches } = await matchFindings('token', target, {
      fetchImpl: fakeSemgrep(calls),
    });
    assert.equal(deployment.slug, 'acme');
    assert.deepEqual(
      matches.map(match => match.id),
      [101],
    );
    assert.match(calls[1].url, /repos=acme%2Fweb/);
    assert.match(calls[1].url, /status=open/);
    assert.equal(calls[1].options.headers.Authorization, 'Bearer token');
  });
  it('ignores the confirmed IDs as false_positive with a note', async () => {
    const calls = [];
    const result = await ignoreAsFalsePositive(
      'token',
      'acme',
      [101],
      'False positive per Threatlint',
      { fetchImpl: fakeSemgrep(calls) },
    );
    assert.equal(result.triaged, 1);
    assert.deepEqual(JSON.parse(calls[0].options.body), {
      issue_type: 'sast',
      issue_ids: [101],
      new_triage_state: 'ignored',
      new_triage_reason: 'false_positive',
      new_note: 'False positive per Threatlint',
    });
  });
  it('rejects targets that are too broad to tune safely', () => {
    assert.throws(() => validateTarget({ rule: 'x', repo: 'acme/web', path: 'a.js' }), /rule ID/);
    assert.throws(() => validateTarget({ rule: 'a.b.c', repo: 'acme/web', path: '' }), /file path/);
    assert.throws(
      () => validateTarget({ rule: 'a.b.c', repo: 'acme/web', path: '../etc/passwd' }),
      /file path/,
    );
  });
});

describe('False-positive action routes', () => {
  const report = [
    '# FP Review',
    '',
    '## TIER 1 — EXECUTIVE SUMMARY',
    'Two findings.',
    '',
    '## TIER 2 — DETAILED FINDINGS',
    '',
    '#### [FR-001] — Escaped template output flagged as XSS',
    '**Original finding**: AVIT000000000010001; xss.direct-response-write; src/routes/view.js:42',
    '**Disposition**: FALSE POSITIVE',
    '**Severity**: LOW',
    '**Confidence**: CONFIRMED',
    '**Evidence**: src/routes/view.js:42 — escaped',
    '**Verified Safe Behavior**: The template escapes this value for the HTML text context on every path.',
    'Blast radius: one rule.',
    '',
    '#### [FR-002] — Real injection',
    '**Original finding**: AVIT000000000010002',
    '**Disposition**: TRUE POSITIVE',
    '**Severity**: HIGH',
    '**Confidence**: CONFIRMED',
    '**Evidence**: src/routes/view.js:50',
    '### Proposed Fix',
    'x',
    '### Regression Tests',
    'acceptance',
    '',
  ].join('\n');
  let instance, base, root, storage, reportId;
  const snowCalls = [],
    semgrepCalls = [],
    cliCalls = [];
  let sharedFailure = false;
  before(async () => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-triage-repo-'));
    storage = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-triage-store-'));
    const snow = fakeServiceNow(snowCalls, { scm: true }),
      sg = fakeSemgrep(semgrepCalls);
    instance = createWorkbench({
      storageDir: storage,
      runProvider: async args => {
        args.onEvent({ type: 'text_chunk', text: report });
        return report;
      },
      integrations: {
        convertToPdf,
        threatlintCli: async (args, options) => {
          cliCalls.push({ args, options });
          return sharedFailure
            ? { code: 1, stdout: '', stderr: 'Synthetic tuning proof failed' }
            : {
                code: 0,
                stderr: '',
                stdout:
                  '  ✓ Attached report\n  ✓ Closed as false positive\n  ✓ Rule tuning verified: acme.xss.tuned\n' +
                  JSON.stringify({
                    type: 'finding_review_result',
                    outcomes: [
                      {
                        avit: 'AVIT000000000010001',
                        completed: true,
                        disposition: 'FALSE POSITIVE',
                        kind: 'sast',
                      },
                    ],
                  }) +
                  '\n',
              };
        },
        semgrepVersion: async () => '1.99.0',
        semgrepToken: async () => 'sg-token',
        fetchImpl: (url, options) =>
          (new URL(url).origin === 'https://semgrep.dev' ? sg : snow)(url, options),
      },
    });
    await new Promise(resolve => instance.server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${instance.server.address().port}`;
    const { sessionId } = await post('/api/session/local', { repoPath: root });
    const socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    reportId = await new Promise((resolve, reject) => {
      const timeout = setTimeout(
        () => reject(new Error('FP review fixture did not complete')),
        15_000,
      );
      socket.on('message', raw => {
        const event = JSON.parse(raw);
        if (event.type === 'agent_complete') {
          clearTimeout(timeout);
          resolve(event.report.id);
        }
        if (event.type === 'error' || event.type === 'agent_error') {
          clearTimeout(timeout);
          reject(new Error(event.message));
        }
      });
      socket.send(
        JSON.stringify({
          action: 'run_pipeline',
          sessionId,
          agentIds: ['appsec-findings-reviewer'],
          provider: 'lmstudio',
          model: 'test-fixture',
          target: 'findings in repo',
        }),
      );
    });
    socket.close();
  });
  after(async () => {
    await instance.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(storage, { recursive: true, force: true });
  });
  async function post(route, payload) {
    const response = await fetch(base + route, {
      method: 'POST',
      body: JSON.stringify(payload),
      headers: { 'Content-Type': 'application/json' },
    });
    const body = await response.json();
    return response.ok ? body : Object.assign(new Error(body.error), { status: response.status });
  }

  it('requires a shared-review provider before closing a code-scanner FP', async () => {
    const result = await post('/api/servicenow/close-false-positive', {
      reportId,
      findingId: 'FR-001',
      servicenow: CREDENTIALS,
    });
    assert.equal(result.status, 412);
    assert.match(result.message, /shared Finding Review/);
    assert.equal(cliCalls.length, 0);
    assert.equal(
      snowCalls.filter(
        call => call.options.method === 'PATCH' || call.url.includes('/attachment/file'),
      ).length,
      0,
    );
  });
  it('uses the shared executor to attach, close, and prove tuning before declaring success', async () => {
    const result = await post('/api/servicenow/close-false-positive', {
      reportId,
      findingId: 'FR-001',
      servicenow: CREDENTIALS,
      provider: 'claude-code',
    });
    assert.equal(result.closed, true);
    assert.equal(result.tuned, true);
    assert.deepEqual(cliCalls.at(-1).args.slice(0, 8), [
      'run',
      'fp-review',
      '--provider',
      'claude-code',
      '--avit',
      'AVIT000000000010001',
      '--resolve-avits',
      '--yes',
    ]);
    assert.match(result.detail, /tuning verified/);
    assert.equal(
      snowCalls.filter(
        call => call.options.method === 'PATCH' || call.url.includes('/attachment/file'),
      ).length,
      0,
      'no direct mutation bypasses the shared executor',
    );
  });
  it('does not attempt extra closure after a shared tuning failure', async () => {
    sharedFailure = true;
    try {
      const result = await post('/api/servicenow/close-false-positive', {
        reportId,
        findingId: 'FR-001',
        servicenow: CREDENTIALS,
        provider: 'claude-code',
      });
      assert.equal(result.status, 502);
      assert.match(result.message, /did not complete/);
      assert.equal(
        snowCalls.filter(
          call => call.options.method === 'PATCH' || call.url.includes('/attachment/file'),
        ).length,
        0,
      );
    } finally {
      sharedFailure = false;
    }
  });
  it('refuses findings that are not FALSE POSITIVE', async () => {
    const error = await post('/api/servicenow/close-false-positive', {
      reportId,
      findingId: 'FR-002',
      servicenow: CREDENTIALS,
    });
    assert.equal(error.status, 400);
    assert.match(error.message, /TRUE POSITIVE, not FALSE POSITIVE/);
  });
  it('ignores only Semgrep findings inside the narrow match, even if other IDs are sent', async () => {
    const target = {
      rule: 'xss.direct-response-write',
      repo: 'acme/web',
      path: 'src/routes/view.js',
      line: 42,
    };
    const preview = await post('/api/semgrep/false-positive/matches', {
      reportId,
      findingId: 'FR-001',
      target,
    });
    assert.deepEqual(
      preview.matches.map(match => match.id),
      [101],
    );
    const result = await post('/api/semgrep/false-positive/ignore', {
      reportId,
      findingId: 'FR-001',
      target: { ...target, deployment: 'acme' },
      issueIds: [101, 102, 103],
    });
    assert.deepEqual(result.issueIds, [101]);
    const triage = JSON.parse(
      semgrepCalls.findLast(call => call.url.endsWith('/triage')).options.body,
    );
    assert.deepEqual(triage.issue_ids, [101]);
    assert.match(triage.new_note, /FR-001 \(ServiceNow AVIT000000000010001\)/);
  });
});
