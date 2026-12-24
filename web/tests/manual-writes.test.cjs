'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Never read the developer's saved ~/.threatlint config. The saved ServiceNow instance is the one Sidekick and
// Semgrep tuning from Findings write to, so it keys their records as a set keys its AVITs.
process.env.THREATLINT_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));
const INSTANCE = 'https://example.service-now.com';
process.env.THREATLINT_SNOW_INSTANCE = INSTANCE;

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createWorkbench } = require('../server.js');
const { createClaims, claimKey, scannerClaimKey } = require('../lib/review-claims.cjs');
const { createUpdateLane } = require('../lib/concurrency.cjs');
const { NO_HANDOFF } = require('../lib/scm-handoff.cjs');
const { until, holdLane } = require('./helpers/wait.cjs');
const {
  createManualWrites,
  serviceNowRecord,
  scannerRecord,
  serviceNowInstance,
} = require('../lib/manual-writes.cjs');
const scanners = require('../lib/scanners.cjs');

const SONAR = 'https://sonar.example.test';
const AVIT = 'AVIT000000000010001';
const OTHER_AVIT = 'AVIT000000000010002';
const SCTASK = 'SCTASK0012345';
const SONAR_ISSUE = 'SONAR-AYxExampleKey01';
const SYS_ID = 'c'.repeat(32);
const CREDENTIALS = { instance: INSTANCE, clientId: 'id', clientSecret: 'secret' };
const HELD = 'record_in_review_set';

/** Set 3 (or `name`) holding `keys` until it leaves. */
function holding(claims, keys, name = 'Set 3') {
  const member = claims.join({ runId: name.toLowerCase().replace(/\W+/g, '-'), name });
  for (const key of keys) assert.equal(member.claim(key).owned, true);
  return member;
}

describe('Feature: what a writer outside review sets learns from the claims', () => {
  it('Scenario: Given a set holding a record, when a writer outside the sets asks, then it is told that set until the set decides or lets go of it', () => {
    const claims = createClaims();
    const key = claimKey(INSTANCE, AVIT);
    assert.equal(claims.holder(key), null);
    const set = claims.join({ runId: 'three', name: 'Set 3' });
    const claim = set.claim(key);
    assert.deepEqual(claims.holder(key), { runId: 'three', name: 'Set 3' });
    assert.deepEqual(
      claims.heldWhere(held => held.startsWith(`${INSTANCE}|`)),
      { key, owner: { runId: 'three', name: 'Set 3' } },
    );
    assert.equal(
      claims.heldWhere(held => held.startsWith('https://other.service-now.com|')),
      null,
    );
    claim.release({ type: 'avit_item', avit: AVIT, stage: 'done', done: true });
    assert.equal(claims.holder(key), null, 'a record a set has decided is free to update');
    assert.equal(
      claims.heldWhere(() => true),
      null,
    );
    const rerun = holding(claims, [key], 'Set 4');
    assert.equal(claims.holder(key).name, 'Set 4', 'a set reviewing it again holds it again');
    rerun.leave();
    set.leave();
    assert.equal(claims.holder(key), null, 'leaving lets go of what a set holds');
  });
});

describe('Feature: the guard on writes outside review sets', () => {
  it('Scenario: Given Set 3 holds an AVIT, when a person writes to it, then the write is refused with 409 naming Set 3 and never runs', async () => {
    const claims = createClaims();
    const guard = createManualWrites({ claims, lane: createUpdateLane() });
    const set = holding(claims, [claimKey(INSTANCE, AVIT)]);
    let ran = false;
    await assert.rejects(
      guard.run([serviceNowRecord(INSTANCE, AVIT.toLowerCase())], () => {
        ran = true;
      }),
      error =>
        error.status === 409 &&
        error.code === HELD &&
        error.message === `Set 3 is updating ${AVIT}; try again when it finishes.`,
    );
    assert.equal(ran, false);
    set.leave();
    assert.equal(await guard.run([serviceNowRecord(INSTANCE, AVIT)], () => 'written'), 'written');
  });

  it('Scenario: Given two sets hold records a write names, when it is refused, then each set is named with what it holds', () => {
    const claims = createClaims();
    const guard = createManualWrites({ claims });
    const one = holding(claims, [claimKey(INSTANCE, AVIT), claimKey(INSTANCE, OTHER_AVIT)]);
    const two = holding(claims, [scannerClaimKey('sonar', SONAR, SONAR_ISSUE)], 'Set 4 · Nightly');
    assert.throws(
      () =>
        guard.check([
          serviceNowRecord(INSTANCE, AVIT),
          serviceNowRecord(INSTANCE, OTHER_AVIT),
          scannerRecord('sonar', SONAR, SONAR_ISSUE),
          serviceNowRecord(INSTANCE, SCTASK),
        ]),
      {
        status: 409,
        message: `Set 3 is updating ${AVIT}, ${OTHER_AVIT}; Set 4 · Nightly is reviewing ${SONAR_ISSUE}; try again when they finish.`,
      },
    );
    one.leave();
    two.leave();
  });

  it('Scenario: Given the update lane is busy, when a write to a free record arrives, then it waits for its turn and runs once the lane frees', async () => {
    const claims = createClaims();
    const lane = createUpdateLane();
    const guard = createManualWrites({ claims, lane });
    const release = await holdLane(lane);
    let ran = false;
    const write = guard.run([serviceNowRecord(INSTANCE, AVIT)], async () => {
      ran = true;
      return 'written';
    });
    await until(() => lane.queued === 1, 'the write to wait in the lane');
    assert.equal(ran, false, 'nothing runs alongside the update in progress');
    await release();
    assert.equal(await write, 'written');
    assert.equal(ran, true);
  });

  it('Scenario: Given a write waiting for the lane, when a set claims its record meanwhile, then the write is refused at its turn and never runs', async () => {
    const claims = createClaims();
    const lane = createUpdateLane();
    const guard = createManualWrites({ claims, lane });
    const release = await holdLane(lane);
    let ran = false;
    const write = guard.run([serviceNowRecord(INSTANCE, AVIT)], () => {
      ran = true;
    });
    await until(() => lane.queued === 1, 'the write to wait in the lane');
    const set = holding(claims, [claimKey(INSTANCE, AVIT)], 'Set 5');
    await release();
    await assert.rejects(write, {
      status: 409,
      message: /^Set 5 is updating AVIT000000000010001;/,
    });
    assert.equal(ran, false);
    set.leave();
  });

  it('Scenario: Given a write that names its records by query, when any set holds a record on that instance, then it is refused with that record and how to go ahead', () => {
    const claims = createClaims();
    const guard = createManualWrites({ claims });
    const elsewhere = holding(claims, [claimKey('https://other.service-now.com', AVIT)], 'Set 2');
    const scope = serviceNowInstance(INSTANCE, 'Select the AVITs instead.');
    assert.doesNotThrow(() => guard.check([scope]), 'a record on another instance is not reached');
    const set = holding(claims, [claimKey(INSTANCE, OTHER_AVIT)]);
    assert.throws(() => guard.check([scope]), {
      status: 409,
      message: `Set 3 is updating ${OTHER_AVIT}; try again when it finishes. Select the AVITs instead.`,
    });
    set.leave();
    elsewhere.leave();
  });

  it('Scenario: Given a write waiting for the lane, when it is cancelled, then it leaves the lane and never runs', async () => {
    const lane = createUpdateLane();
    const guard = createManualWrites({ lane });
    const release = await holdLane(lane);
    const controller = new AbortController();
    let ran = false;
    const write = guard.run(
      [],
      () => {
        ran = true;
      },
      { signal: controller.signal },
    );
    await until(() => lane.queued === 1, 'the write to wait in the lane');
    controller.abort();
    await assert.rejects(write, { name: 'AbortError' });
    assert.equal(lane.queued, 0);
    await release();
    assert.equal(ran, false);
  });
});

// ── The Workbench's writers ────────────────────────────────────────────────

const REVIEW = [
  '# Finding Review',
  '',
  '## TIER 1 — EXECUTIVE SUMMARY',
  'Two findings.',
  '',
  '## TIER 2 — DETAILED FINDINGS',
  '',
  '#### [FR-001] — Escaped template output flagged as XSS',
  `**Original finding**: ${AVIT}; xss.direct-response-write; src/routes/view.js:42`,
  '**Disposition**: FALSE POSITIVE',
  '**Severity**: LOW',
  '**Confidence**: CONFIRMED',
  '**Evidence**: src/routes/view.js:42 — escaped',
  '**Verified Safe Behavior**: The template escapes this value for the HTML text context on every path.',
  'Blast radius: one rule.',
  '',
  '#### [FR-002] — Bound query parameter flagged as SQL injection',
  `**Original finding**: ${SONAR_ISSUE}`,
  '**Disposition**: FALSE POSITIVE',
  '**Severity**: LOW',
  '**Confidence**: CONFIRMED',
  '**Evidence**: src/app/search.py:42 — bound parameter',
  '**Verified Safe Behavior**: The query binds this value as a parameter on every path.',
  'Blast radius: one rule.',
  '',
].join('\n');

const json = body => ({
  ok: true,
  status: 200,
  json: async () => body,
  text: async () => JSON.stringify(body),
});

/** ServiceNow (attachments only), Semgrep and SonarQube, recording every request by service. */
function fakeServices(calls) {
  return async (url, options = {}) => {
    const parsed = new URL(url);
    if (parsed.host === 'example.service-now.com') {
      calls.servicenow.push({ url, options });
      if (parsed.pathname === '/oauth_token.do') return json({ access_token: 'snow-token' });
      if (parsed.pathname.startsWith('/api/now/table/')) {
        const number = /number=([A-Z0-9]+)/.exec(parsed.searchParams.get('sysparm_query'))?.[1];
        const table = parsed.pathname.split('/').pop();
        return json({
          result: [
            {
              sys_id: { value: SYS_ID, display_value: SYS_ID },
              number: { value: number, display_value: number },
              sys_class_name: { value: table, display_value: table },
            },
          ],
        });
      }
      if (parsed.pathname === '/api/now/attachment') return json({ result: [] });
      if (parsed.pathname === '/api/now/attachment/file')
        return json({ result: { sys_id: 'b'.repeat(32) } });
    }
    if (parsed.host === 'semgrep.dev') {
      calls.semgrep.push({ url, options });
      if (parsed.pathname.endsWith('/deployments'))
        return json({ deployments: [{ id: 1, slug: 'example', name: 'Example' }] });
      if (parsed.pathname.endsWith('/findings'))
        return json({
          findings: [
            {
              id: 101,
              rule_name: 'javascript.express.security.audit.xss.direct-response-write',
              location: { file_path: 'src/routes/view.js', line: 42 },
              ref: 'main',
              status: 'open',
            },
          ],
        });
      if (parsed.pathname.endsWith('/triage')) {
        const body = JSON.parse(options.body);
        return json({ num_triaged: body.issue_ids.length, triaged_issues: body.issue_ids });
      }
    }
    if (parsed.host === 'sonar.example.test') {
      calls.sonar.push({ url, options });
      return json({});
    }
    throw new Error(`unexpected ${options.method || 'GET'} ${url}`);
  };
}

describe('Feature: Workbench writes outside review sets respect the sets and the update lane', () => {
  const claims = createClaims();
  const updateLane = createUpdateLane();
  const calls = { servicenow: [], semgrep: [], sonar: [], cli: [], sidekick: [], handed: [] };
  let workbench, base, root, storage, reportId, importId;

  const api = async (route, payload) => {
    const response = await fetch(base + route, {
      ...(payload !== undefined ? { method: 'POST', body: JSON.stringify(payload) } : {}),
      headers: { 'Content-Type': 'application/json' },
    });
    return { status: response.status, body: await response.json() };
  };
  /** A request that must wait for the lane: it is sent once the lane is held, and found waiting in it. */
  async function waitsForLane(route, payload, service) {
    const release = await holdLane(updateLane);
    const before = calls[service].length;
    const pending = api(route, payload);
    await until(() => updateLane.queued === 1, `${route} to wait in the update lane`);
    assert.equal(
      calls[service].length,
      before,
      'nothing is written while a set update holds the lane',
    );
    await release();
    const result = await pending;
    return { ...result, writes: calls[service].slice(before) };
  }

  before(async () => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-manual-writes-repo-'));
    storage = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-manual-writes-store-'));
    scanners.writeConfig('sonar', { url: SONAR, token: 'squ_example_token_0123' });
    workbench = createWorkbench({
      storageDir: storage,
      claims,
      updateLane,
      // Scan-import triage: every finding of the upload is a reviewed false positive.
      runProvider: async args => {
        const ids = [...new Set(args.userMessage.match(/"id":"FR-\d{3}"/g) || [])].map(item =>
          item.slice(6, -1),
        );
        return `\`\`\`json\n${JSON.stringify({
          verdicts: ids.map(id => ({
            id,
            disposition: 'FALSE POSITIVE',
            severity: 'LOW',
            confidence: 'CONFIRMED',
            rationale: 'The reviewed evidence supports this verdict.',
            evidence: 'src/app/search.py:42 was inspected.',
            verifiedSafeBehavior: 'The query binds this value as a parameter on every path.',
            proposedFix: 'None needed.',
            acceptanceCriteria: ['Rescan is clean'],
          })),
        })}\n\`\`\``;
      },
      integrations: {
        // No PDF: a review then goes to ServiceNow as Markdown alone, with no one-page summary to render in Python.
        convertToPdf: async () => {},
        fetchImpl: fakeServices(calls),
        semgrepToken: async () => 'sg-token',
        threatlintCli: async args => {
          calls.cli.push(args);
          if (args[1] === 'resolve')
            return {
              code: 0,
              stdout: `  ✓ Comment added\n${JSON.stringify({ reference: args[2], action: 'closed', closed: true })}\n`,
              stderr: '',
            };
          throw new Error(`unexpected threatlint ${args.join(' ')}`);
        },
        scmCredentials: async asked => {
          calls.handed.push(asked);
          return NO_HANDOFF;
        },
        sidekickCli: async args => {
          calls.sidekick.push(args);
          return { code: 0, json: { closed: 1, failed: 0, reopened: 1, triaged: 1 } };
        },
      },
    });
    await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${workbench.server.address().port}`;
    const { sessionId } = (await api('/api/session/local', { repoPath: root })).body;
    reportId = (await workbench.generateReport('appsec-findings-reviewer', REVIEW, sessionId)).id;
    const uploaded = await api('/api/scan-import', {
      filename: 'sonarqube-issues.json',
      content: fs
        .readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'sonarqube-issues.json'))
        .toString('base64'),
    });
    assert.equal(uploaded.status, 201, JSON.stringify(uploaded.body));
    importId = uploaded.body.id;
    await workbench.scanImports.idle();
    assert.equal((await api(`/api/scan-import/${importId}`)).body.status, 'done');
  });
  after(async () => {
    await workbench.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(storage, { recursive: true, force: true });
  });

  describe('Findings triage', () => {
    const attach = () => ({ reportId, number: AVIT, confirm: true, servicenow: CREDENTIALS });

    it('Scenario: Given Set 3 is updating an AVIT, when its review is attached from Findings, then the attachment is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [claimKey(INSTANCE, AVIT)]);
      const before = calls.servicenow.length;
      const refused = await api('/api/servicenow/attach-review', attach());
      set.leave();
      assert.equal(refused.status, 409);
      assert.equal(refused.body.code, 'record_in_review_set');
      assert.equal(refused.body.error, `Set 3 is updating ${AVIT}; try again when it finishes.`);
      assert.equal(calls.servicenow.length, before, 'nothing reached ServiceNow');
    });

    it('Scenario: Given no set holds the AVIT, when its review is attached from Findings, then the attachment waits for the update lane and then goes through', async () => {
      const result = await waitsForLane('/api/servicenow/attach-review', attach(), 'servicenow');
      assert.equal(result.status, 200, JSON.stringify(result.body));
      assert.equal(result.body.actions[0].action, 'attached');
      assert.ok(
        result.writes.some(call => new URL(call.url).pathname === '/api/now/attachment/file'),
      );
    });

    it('Scenario: Given Set 3 is updating an AVIT, when it is closed as a false positive from Findings, then the closure is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [claimKey(INSTANCE, AVIT)]);
      const before = calls.servicenow.length;
      const refused = await api('/api/servicenow/close-false-positive', {
        reportId,
        findingId: 'FR-001',
        servicenow: CREDENTIALS,
      });
      set.leave();
      assert.equal(refused.status, 409);
      assert.match(refused.body.error, /^Set 3 is updating AVIT000000000010001; try again/);
      assert.equal(calls.servicenow.length, before);
    });

    const ignore = () => ({
      reportId,
      findingId: 'FR-001',
      target: {
        rule: 'xss.direct-response-write',
        repo: 'example/web',
        path: 'src/routes/view.js',
        line: 42,
      },
      issueIds: [101],
    });
    it('Scenario: Given Set 3 is updating an AVIT, when its Semgrep finding is ignored from Findings, then the tuning is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [claimKey(INSTANCE, AVIT)]);
      const before = calls.semgrep.length;
      const refused = await api('/api/semgrep/false-positive/ignore', ignore());
      set.leave();
      assert.equal(refused.status, 409);
      assert.match(refused.body.error, /^Set 3 is updating AVIT000000000010001; try again/);
      assert.equal(calls.semgrep.length, before, 'nothing reached Semgrep');
    });

    it('Scenario: Given no set holds the AVIT, when its Semgrep finding is ignored from Findings, then the tuning waits for the update lane and then goes through', async () => {
      const result = await waitsForLane('/api/semgrep/false-positive/ignore', ignore(), 'semgrep');
      assert.equal(result.status, 200, JSON.stringify(result.body));
      assert.ok(result.writes.some(call => call.url.endsWith('/triage')));
    });
  });

  describe('Sidekick', () => {
    const job = async id => (await api(`/api/sidekick/jobs/${id}`)).body;
    /** The job once it has left `state`, as the page's poll sees it. */
    async function settled(id, state) {
      let current = await job(id);
      for (let tries = 0; tries < 500 && current.state === state; tries++) {
        await new Promise(resolve => setTimeout(resolve, 10));
        current = await job(id);
      }
      return current;
    }
    const close = {
      kind: 'avit-close',
      reason: 'Repository retired',
      records: [{ sysId: 'a'.repeat(32), number: AVIT, state: '1', active: 'true' }],
    };

    it('Scenario: Given a job and a list of what is kept here, when each runs, then the job’s source tokens are asked for what it was started for, and the list asks for none', async () => {
      calls.handed.length = 0;
      await api('/api/sidekick/runs');
      assert.deepEqual(calls.handed, []);
      const started = await api('/api/sidekick/jobs', close);
      assert.equal((await settled(started.body.jobId, 'running')).state, 'done');
      assert.deepEqual(calls.handed, [{ work: null }]);
    });

    it('Scenario: Given Set 3 is updating a selected AVIT, when Sidekick closes the selection, then the closure is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [claimKey(INSTANCE, AVIT)]);
      const before = calls.sidekick.length;
      const refused = await api('/api/sidekick/jobs', close);
      set.leave();
      assert.equal(refused.status, 409);
      assert.equal(refused.body.error, `Set 3 is updating ${AVIT}; try again when it finishes.`);
      assert.equal(calls.sidekick.length, before, 'no closure job ran');
    });

    it('Scenario: Given Set 3 is updating an AVIT on the instance, when Sidekick closes every AVIT matching a query, then the closure is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [claimKey(INSTANCE, OTHER_AVIT)]);
      const refused = await api('/api/sidekick/jobs', {
        kind: 'avit-close',
        reason: 'Repository retired',
        conditions: [{ field: 'active', operator: '=', value: 'true' }],
      });
      set.leave();
      assert.equal(refused.status, 409);
      assert.match(
        refused.body.error,
        /^Set 3 is updating AVIT000000000010002; try again when it finishes\. .*select the AVITs to close instead/,
      );
    });

    it('Scenario: Given Set 3 is updating an AVIT on the instance, when Sidekick reverses a closure, then the reversal is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [claimKey(INSTANCE, OTHER_AVIT)]);
      const refused = await api('/api/sidekick/jobs', {
        kind: 'avit-reverse',
        actionId: 'd'.repeat(32),
        reason: 'Closed by mistake',
      });
      set.leave();
      assert.equal(refused.status, 409);
      assert.match(refused.body.error, /^Set 3 is updating AVIT000000000010002;.* by record ID/);
    });

    it('Scenario: Given no set holds the selected AVITs, when Sidekick closes them, then the job waits for the update lane, says so, and then runs', async () => {
      const release = await holdLane(updateLane);
      const before = calls.sidekick.length;
      const started = await api('/api/sidekick/jobs', close);
      assert.equal(started.status, 200, JSON.stringify(started.body));
      const { jobId } = started.body;
      await until(() => updateLane.queued === 1, 'the closure to wait in the update lane');
      const waiting = await job(jobId);
      assert.equal(waiting.state, 'running');
      assert.match(waiting.progress.detail, /^Waiting for another service update to finish/);
      assert.equal(calls.sidekick.length, before, 'the closure has not started');
      await release();
      const finished = await settled(jobId, 'running');
      assert.equal(finished.state, 'done', JSON.stringify(finished));
      assert.equal(finished.progress, null);
      assert.equal(calls.sidekick.at(-1)[0], 'avit-close');
    });

    it('Scenario: Given a Sidekick job waiting for the update lane, when it is stopped, then it ends cancelled and never runs', async () => {
      const release = await holdLane(updateLane);
      const before = calls.sidekick.length;
      const { jobId } = (
        await api('/api/sidekick/jobs', {
          kind: 'triage',
          project: 'example/web',
          mode: 'sast',
          rule: 'javascript.express.security.audit.xss.direct-response-write',
          note: 'Reviewed false positive',
        })
      ).body;
      await until(() => updateLane.queued === 1, 'the triage to wait in the update lane');
      await api(`/api/sidekick/jobs/${jobId}/cancel`, {});
      const stopped = await settled(jobId, 'cancelling');
      assert.equal(stopped.state, 'cancelled');
      assert.equal(stopped.error, null);
      assert.equal(updateLane.queued, 0, 'the job left the lane');
      await release();
      assert.equal(calls.sidekick.length, before, 'the triage never ran');
    });
  });

  describe('Posting a scan import', () => {
    it('Scenario: Given Set 3 is reviewing a SonarQube issue, when the import is posted to SonarQube, then nothing is posted and the post is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [scannerClaimKey('sonar', SONAR, SONAR_ISSUE)]);
      const before = calls.sonar.length;
      const refused = await api(`/api/scan-import/${importId}/scanner`, {
        tool: 'sonar',
        confirm: true,
      });
      set.leave();
      assert.equal(refused.status, 409);
      assert.equal(
        refused.body.error,
        `Set 3 is reviewing ${SONAR_ISSUE}; try again when it finishes.`,
      );
      assert.equal(calls.sonar.length, before, 'no issue of the import was posted');
    });

    it('Scenario: Given no set holds its issues, when the import is posted to SonarQube, then the post waits for the update lane and then goes through', async () => {
      const result = await waitsForLane(
        `/api/scan-import/${importId}/scanner`,
        { tool: 'sonar', confirm: true },
        'sonar',
      );
      assert.equal(result.status, 200, JSON.stringify(result.body));
      assert.ok(result.writes.some(call => call.url.endsWith('/api/issues/add_comment')));
    });

    it('Scenario: Given Set 3 is updating a task, when the import is attached to it in ServiceNow, then the post is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [claimKey(INSTANCE, SCTASK)]);
      const before = calls.servicenow.length;
      const refused = await api(`/api/scan-import/${importId}/servicenow`, {
        confirm: true,
        number: SCTASK,
        servicenow: CREDENTIALS,
      });
      set.leave();
      assert.equal(refused.status, 409);
      assert.equal(refused.body.error, `Set 3 is updating ${SCTASK}; try again when it finishes.`);
      assert.equal(calls.servicenow.length, before);
    });

    it('Scenario: Given no set holds the task, when the import is attached to it in ServiceNow, then the post waits for the update lane and then goes through', async () => {
      const result = await waitsForLane(
        `/api/scan-import/${importId}/servicenow`,
        { confirm: true, number: SCTASK, servicenow: CREDENTIALS },
        'servicenow',
      );
      assert.equal(result.status, 200, JSON.stringify(result.body));
      assert.deepEqual(
        [result.body.actions[0].number, result.body.actions[0].action],
        [SCTASK, 'attached'],
      );
    });
  });

  describe('Posting a DefectDojo or SonarQube result', () => {
    const resolve = () => ({ reportId, reference: SONAR_ISSUE, confirm: true });

    it('Scenario: Given Set 3 is reviewing a SonarQube issue, when its reviewed result is posted, then the post is refused with 409 naming Set 3', async () => {
      const set = holding(claims, [scannerClaimKey('sonar', SONAR, SONAR_ISSUE)]);
      const before = calls.cli.length;
      const refused = await api('/api/scanners/sonar/resolve', resolve());
      set.leave();
      assert.equal(refused.status, 409);
      assert.equal(
        refused.body.error,
        `Set 3 is reviewing ${SONAR_ISSUE}; try again when it finishes.`,
      );
      assert.equal(calls.cli.length, before, 'threatlint sonar resolve never ran');
    });

    it('Scenario: Given no set holds the issue, when its reviewed result is posted, then the post waits for the update lane and then goes through', async () => {
      const result = await waitsForLane('/api/scanners/sonar/resolve', resolve(), 'cli');
      assert.equal(result.status, 200, JSON.stringify(result.body));
      assert.deepEqual(result.writes.at(-1).slice(0, 3), ['sonar', 'resolve', SONAR_ISSUE]);
    });
  });
});
