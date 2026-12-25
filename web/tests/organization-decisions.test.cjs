'use strict';

/**
 * Feature: the triage decisions of an organization (lib/shared-decisions.cjs and
 * lib/routes/organization-decisions.cjs): with Acme open the Workbench reads and records them at the
 * project, for the page and for MCP, and keeps none of its own; with none open nothing of that
 * happens. A whole Workbench over the project in memory (helpers/organizations-computer.cjs). The
 * project's own rules are in helpers/organizations-conformance.cjs, and what is kept in memory in
 * organization-data.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { computer, MODEL, OCTOCAT, ALICE_GITHUB } = require('./helpers/organizations-computer.cjs');
const { callMcp, callStdio } = require('./helpers/mcp-call.cjs');
const { callName } = require('./helpers/supabase-orgs-fake.cjs');
const { verifiedEvidence } = require('./helpers/intelligence-ledger.cjs');

const REPORT = `# Code review

### [CR-001] SQL injection
- Severity: HIGH
Evidence: api.js:10

### [CR-002] Missing owner check
- Severity: MEDIUM
Evidence: api.js:20
`;
const truePositive = (more = {}) => ({
  disposition: 'TRUE POSITIVE',
  reason: 'The caller controls the text of the query.',
  newEvidence: [verifiedEvidence('db.query(text)')],
  basis: [{ claim: 'Nothing binds the parameter.', evidenceIds: [0] }],
  ...more,
});
const falsePositive = (more = {}) => ({
  ...truePositive({ disposition: 'FALSE POSITIVE', reason: 'The driver binds every value.' }),
  safeBehavior: 'The query text is a constant.',
  ...more,
});

/** Work in the workspace of c: its report, its ledger and its decisions. */
function workspaceOf(c, sessionId) {
  const query = `sessionId=${sessionId}`;
  const here = { sessionId };
  const ok = async (route, body) => {
    const answer = await c.harness.api(route, body);
    assert.equal(answer.status, 200, `${route}: ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  /** A new report with REPORT's findings; with an organization open it is delivered too. */
  here.report = async organization => {
    const events = await c.harness.run(await c.harness.connect(), {
      ...{ action: 'run_pipeline', sessionId, agentIds: ['appsec-code-reviewer'], ...MODEL },
      ...(organization ? { organization: organization.id } : {}),
    });
    assert.equal(events.at(-1).status, 'complete', JSON.stringify(events.at(-1)));
    const report = (await ok(`/api/session/${sessionId}/reports`))[0];
    if (organization) await ok(`/api/library/reports/${report.id}`);
    return report;
  };
  here.sync = () => ok('/api/intelligence/sync', { sessionId });
  here.overview = () => ok(`/api/intelligence/overview?${query}`);
  here.finding = async (id = 'CR-001') =>
    (await here.overview()).findings.find(item => item.sourceFindingId === id);
  here.review = (finding, review) =>
    c.harness.api(`/api/intelligence/findings/${finding.id}/reviews`, { sessionId, ...review });
  /** What the ledger's files of this computer hold of any decision. */
  here.kept = () =>
    fs
      .readdirSync(c.harness.storage)
      .filter(name => name.startsWith('finding-intelligence'))
      .flatMap(name =>
        JSON.parse(fs.readFileSync(`${c.harness.storage}/${name}`, 'utf8')).findings.flatMap(
          ({ reviewHistory }) => reviewHistory,
        ),
      );
  return here;
}

/** Two findings with one ID, title and place: only the text tells them apart. */
const LOOK_ALIKES = `# Code review
${['search', 'export']
  .map(
    where => `
### [CR-001] SQL injection
- Severity: HIGH
Evidence: api.js:10

It is in the ${where}.
`,
  )
  .join('')}`;

/** The octocat has Acme open, with a delivered report whose findings are in the ledger. */
async function inAcme(t, prepare = () => {}, markdown = REPORT) {
  const c = await computer(t, { runProvider: async () => markdown });
  prepare(c.project.stub.failures);
  await c.signIn(OCTOCAT);
  await c.open(c.acme);
  const { sessionId } = await c.harness.createWorkspace('api');
  const work = workspaceOf(c, sessionId);
  const report = await work.report(c.acme);
  await work.sync();
  const here = { ...c, ...work, report };
  /** Alice decides on her own computer, from the newest decision. */
  here.alice = async (more = {}, position = 0) => {
    const ask = async (name, args) =>
      (await c.project.call(ALICE_GITHUB, name, { p_org: c.acme.id, ...args })).body;
    const { version, findings } = await ask('threatlint_report_decisions', { p_report: report.id });
    const from = findings.find(each => each.positions.includes(position))?.decisions.at(-1) ?? null;
    const current = version ?? c.project.report(c.acme, report.id).version;
    return ask('threatlint_record_decision', {
      p_findings: [{ report: report.id, version: current, position, from }],
      p_decision: {
        ...{ disposition: 'TRUE POSITIVE', reason: 'Read by Alice.', safeBehavior: '' },
        evidence: [
          {
            ...{ path: 'api.js', line: 11, reference: '', quote: 'run(text)', kind: 'source' },
            ...{ verified: true, method: 'Read the source', refutes: null },
          },
        ],
        basis: [{ claim: 'It is reachable.', evidence: [{ decision: null, position: 0 }] }],
        ...more,
      },
    });
  };
  return here;
}
/** The project answers these functions with 503 from now on; the answer puts them back. */
function without({ project }, ...names) {
  const { failures } = project.stub;
  const called = names.map(name => callName(`threatlint_${name}`));
  for (const name of called) failures[name] = () => ({ status: 503, body: {} });
  return () => called.forEach(name => delete failures[name]);
}
const newestOf = ({ id, reviewHistory }) => ({ from: { [id]: reviewHistory.at(-1)?.id ?? null } });
const shownBy = ({ by, disposition }) => `${disposition} @${by.login}`;
const refusedAs = ({ status, body }, code, pattern) => {
  assert.equal(body.code, code, JSON.stringify(body));
  assert.equal(status, code === undefined ? 400 : 409);
  assert.match(body.error, pattern);
};

describe('Feature: with an organization open, a decision is everyone’s', () => {
  it('Scenario: Given a finding of a report in Acme, when members decide it in turn, then each sees the newest and its history, and this computer keeps none of it', async t => {
    const here = await inAcme(t);
    const { body: decided, status } = await here.review(await here.finding(), truePositive());
    assert.equal(status, 200, JSON.stringify(decided));
    assert.deepEqual(decided.reviewHistory.map(shownBy), ['TRUE POSITIVE @octocat']);
    assert.equal(here.project.decisions.length, 1);

    await here.alice({ disposition: 'FALSE POSITIVE', safeBehavior: 'The text is a constant.' });
    const finding = await here.finding();
    assert.equal(finding.disposition, 'FALSE POSITIVE');
    const [first, second] = finding.reviewHistory;
    assert.deepEqual([first.id, second.id, second.basis[0].id], ['d1', 'd2', 'd2.b0']);
    assert.match(shownBy(second), /^FALSE POSITIVE @alice/);
    assert.ok(finding.evidence.some(item => item.id === 'd2.e0' && item.quote === 'run(text)'));

    // Reopened with evidence that refutes what Alice relied on, and that cites hers too.
    const reopened = await here.review(
      finding,
      truePositive({
        newEvidence: [verifiedEvidence('text = request.query', { line: 12, refutes: 'd2.b0' })],
        basis: [{ claim: 'The text comes from the request.', evidenceIds: [0, 'd2.e0'] }],
        from: { [finding.id]: 'd2' },
      }),
    );
    assert.equal(reopened.status, 200, JSON.stringify(reopened.body));
    assert.deepEqual(here.project.decisions[2].basis[0].evidence, [
      { decision: 2, position: 0 },
      { decision: 3, position: 0 },
    ]);
    assert.deepEqual(here.kept(), []);

    const { body: newest } = await here.harness.api('/api/organization/decisions');
    assert.deepEqual(
      newest.findings.map(({ report, findingId, disposition }) => [report, findingId, disposition]),
      [[here.report.id, 'CR-001', 'TRUE POSITIVE']],
    );
    const { body: history } = await here.harness.api(
      `/api/organization/decisions/${here.report.id}`,
    );
    assert.deepEqual(history.findings[0].decisions, [1, 2, 3]);
    assert.equal(history.decisions[1].safeBehavior, 'The text is a constant.');
    const elsewhere = await here.harness.api('/api/organization/decisions?organization=none');
    refusedAs(elsewhere, 'organization_changed', /has changed/);
  });

  it('Scenario: Given a decision that came after the page was opened, when an older page records its own, then nothing is recorded and the page is told whose it was', async t => {
    const here = await inAcme(t);
    const opened = await here.finding();
    await here.alice();
    const from = { [opened.id]: null };
    const told = /^@alice\S* decided this after you opened it\. Nothing was recorded\./;
    // Alice's decision is not known here yet, and then it is.
    refusedAs(await here.review(opened, truePositive({ from })), 'changed_meanwhile', told);
    refusedAs(await here.review(opened, truePositive({ from })), 'changed_meanwhile', told);
    // Also once this Workbench knows it: an older page, or a caller that does not say what it saw.
    const seen = await here.finding();
    for (const more of [{ from }, { from: undefined }, { from: {} }])
      refusedAs(await here.review(opened, truePositive(more)), 'changed_meanwhile', told);
    assert.equal(here.project.decisions.length, 1);
    const next = await here.review(seen, truePositive({ from: { [seen.id]: 'd1' } }));
    assert.equal(next.status, 200, JSON.stringify(next.body));
  });

  it('Scenario: Given the ledger’s rules about evidence, when a decision breaks one, then it is refused in the same words as before, against the organization’s newest decision', async t => {
    const here = await inAcme(t);
    await here.alice({ disposition: 'FALSE POSITIVE', safeBehavior: 'The text is a constant.' });
    const finding = await here.finding();
    for (const [review, pattern] of [
      [falsePositive({ safeBehavior: '' }), /needs verified safe behavior/],
      [truePositive(), /requires new verified evidence refuting its original decision basis/],
      [truePositive({ disposition: 'REMEDIATED' }), /requires new verified/],
      [
        falsePositive({
          newEvidence: [verifiedEvidence('x', { refutes: 'basis_0' })],
        }),
        /refutes a decision basis that this finding does not have/,
      ],
      [falsePositive({ from: { [finding.id]: 'rv_1' } }), /Name the decision/],
      [{}, /Choose TRUE POSITIVE/],
    ])
      refusedAs(
        await here.review(finding, { ...newestOf(finding), ...review }),
        undefined,
        pattern,
      );
    assert.equal(here.project.decisions.length, 1);
  });

  it('Scenario: Given several findings, when they are resolved together or over MCP, then it is one decision about all of them, or none', async t => {
    const here = await inAcme(t);
    const ids = (await here.overview()).findings.map(({ id }) => id);
    assert.equal(ids.length, 2);
    const review = {
      reason: 'The query is parameterized in the release.',
      newEvidence: [verifiedEvidence('db.query(text, [id])', { kind: 'remediation' })],
      basis: [{ claim: 'The fix is in place.', evidenceIds: [0] }],
    };
    const resolve = more =>
      here.harness.api('/api/intelligence/findings/resolve', {
        ...{ sessionId: here.sessionId, findingIds: ids, confirm: true },
        review: { ...review, ...more },
      });
    await here.alice({}, 1);
    refusedAs(await resolve({ from: {} }), 'changed_meanwhile', /^@alice/);
    const from = { [ids[0]]: null, [ids[1]]: 'd1' };
    const { body, status } = await resolve({ from });
    assert.equal(status, 200, JSON.stringify(body));
    assert.deepEqual(
      body.resolved.map(({ reviewHistory }) => reviewHistory.at(-1).id),
      ['d2', 'd2'],
    );
    assert.equal(here.project.decisions[1].findings.length, 2);

    const call = callMcp(here.harness);
    const named = { sessionId: here.sessionId, findingId: ids[0] };
    const { result } = await call('get_finding', named);
    assert.equal((result.finding ?? result).reviewHistory.at(-1).by.login, 'octocat');
    const refutes = 'd2.b0';
    const reopened = await call('review_finding', {
      ...{ ...named, confirm: true },
      review: truePositive({
        newEvidence: [verifiedEvidence('db.query(text) again', { refutes })],
      }),
    });
    assert.equal(reopened.result?.reviewId, 'd3', JSON.stringify(reopened));
  });

  it('Scenario: Given a finding that no report in Acme’s library has, when it is decided, then it is refused and not kept here either', async t => {
    const here = await inAcme(t);
    const { sessionId } = here;
    const imported = await here.harness.api('/api/intelligence/ingestions', {
      ...{ sessionId, source: 'guard', sourceId: 'scan-1' },
      findings: [{ ruleId: 'missing-auth', title: 'From a scan', severity: 'LOW', path: 'a.js' }],
    });
    assert.equal(imported.status, 201, JSON.stringify(imported.body));
    const scanned = (await here.overview()).findings.find(({ title }) => title === 'From a scan');
    refusedAs(await here.review(scanned, truePositive()), 'not_shared', /from a scan or an import/);
    const finding = await here.finding();
    await here.project.call(ALICE_GITHUB, 'threatlint_delete_report', {
      ...{ p_org: here.acme.id, p_id: here.report.id },
    });
    refusedAs(await here.review(finding, truePositive()), 'not_delivered', /is not in the library/);
    assert.deepEqual([here.project.decisions.length, here.kept()], [0, []]);
  });

  it('Scenario: Given a viewer, when they read and decide, then they see every decision and record none', async t => {
    const here = await inAcme(t);
    const finding = await here.finding();
    await here.alice();
    here.project.member(here.acme, OCTOCAT, 'viewer');
    await here.refresh();
    const { status, body } = await here.review(finding, truePositive());
    assert.deepEqual([status, body.code], [403, 'role_forbidden']);
    const history = await here.harness.api(`/api/organization/decisions/${here.report.id}`);
    assert.equal(history.body.decisions[0].reason, 'Read by Alice.');
  });
});

describe('Feature: a decision is made from the one that was read', () => {
  it('Scenario: Given an MCP client that read a finding, and one connected through stdio, when a colleague decides and the page reads that, then the client is refused until it has read it too, and so is a client that never did', async t => {
    const here = await inAcme(t);
    const [reader, nameless] = [{}, { isNamed: false }].map(options =>
      callMcp(here.harness, options),
    );
    const other = callStdio(here.harness);
    const { id } = await here.finding();
    const named = { sessionId: here.sessionId, findingId: id };
    const review = (call, more) =>
      call('review_finding', { ...named, confirm: true, review: truePositive(more) });
    assert.equal((await reader('get_finding', named)).result.reviewHistory.length, 0);
    await here.alice();
    await here.finding();
    const told = /^@alice\S* decided this after you opened it\. Nothing was recorded\./;
    for (const call of [reader, other, nameless]) assert.match((await review(call)).refused, told);
    // Its evidence says nothing about the decision; its history, a list, and an own review do.
    await reader('get_finding', { ...named, section: 'evidence' });
    assert.match((await review(reader)).refused, told);
    await reader('get_finding', { ...named, section: 'reviewHistory' });
    assert.equal((await review(reader)).result?.reviewId, 'd2');
    assert.equal((await review(reader, { reason: 'Again.' })).result?.reviewId, 'd3');
    await other('list_findings', { sessionId: here.sessionId, limit: 5 });
    assert.equal((await review(other)).result?.reviewId, 'd4');
    assert.match((await review(reader)).refused, /^@octocat decided this/);
    assert.equal(here.project.decisions.length, 4);
  });

  it('Scenario: Given findings that look the same and one that a colleague decided, when they are shown and decided, then each has its own decision, and nobody decides about both unknowingly', async t => {
    const here = await inAcme(t, undefined, LOOK_ALIKES);
    await here.alice({ disposition: 'FALSE POSITIVE', safeBehavior: 'It is a constant.' }, 1);
    const finding = await here.finding();
    const groups = ({ lookAlikes }) =>
      lookAlikes.map(({ places, reviewHistory }) => [places, reviewHistory.map(({ id }) => id)]);
    assert.deepEqual(groups(finding), [
      [1, ['d1']],
      [1, []],
    ]);
    assert.deepEqual([finding.disposition, finding.reviewHistory], ['UNREVIEWED', []]);
    const decide = (from, more) =>
      here.review(finding, truePositive({ from: from && { [finding.id]: from.id }, ...more }));
    // Without a word on which one it is about, or with an older decision than theirs.
    for (const from of [undefined, { id: 'd9' }])
      refusedAs(await decide(from), 'changed_meanwhile', /^@alice/);
    const call = callMcp(here.harness);
    const named = { sessionId: here.sessionId, findingId: finding.id };
    await call('get_finding', named);
    const { refused } = await call('review_finding', {
      ...{ ...named, confirm: true, review: truePositive() },
    });
    assert.match(refused, /^@alice/);

    const { status, body } = await decide({ id: null });
    assert.equal(status, 200, JSON.stringify(body));
    const placesOf = ({ findings }) => findings.map(({ position }) => position);
    assert.deepEqual(here.project.decisions.map(placesOf), [[1], [0]]);
    assert.deepEqual(groups(body), [
      [1, ['d2']],
      [1, ['d1']],
    ]);
    // The rules about evidence are about the decision of that one alone.
    refusedAs(await decide({ id: 'd1' }), undefined, /requires new verified evidence refuting/);
    const refuting = [verifiedEvidence('run(input)', { refutes: 'd1.b0' })];
    const reopened = await decide({ id: 'd1' }, { newEvidence: refuting });
    assert.equal(reopened.status, 200, JSON.stringify(reopened.body));
    assert.deepEqual(here.project.decisions.map(placesOf), [[1], [0], [1]]);
    assert.equal((await here.finding()).disposition, 'TRUE POSITIVE', 'both are, by now');
  });
});

describe('Feature: decisions without the project', () => {
  it('Scenario: Given only the decisions cannot be read, when findings are shown, then the evidence is there without any finding looking undecided, and what needs no decision works', async t => {
    const here = await inAcme(t);
    const finding = await here.finding();
    await here.alice();
    const { sessionId } = here;
    const call = callMcp(here.harness);
    const lost = 'The decisions of Acme cannot be read right now. Try again in a minute.';
    // The newest are known, and not the history of this report.
    const history = without(here, 'report_decisions');
    const [known] = (await here.overview()).findings.filter(({ id }) => id === finding.id);
    assert.deepEqual(known.decisionUnread.lastKnown.map(shownBy), ['TRUE POSITIVE @alice-acme']);
    assert.match((await call('list_findings', { sessionId })).refused, /cannot be read right now/);
    history();

    // Another start of the Workbench, so to say: nothing is known.
    await here.closeOrganization();
    await here.open(here.acme);
    const restore = without(here, 'decisions');
    for (const read of [here.overview, async () => (await here.sync()).overview]) {
      const { findings, summary, decisions, trends, repositories } = await read();
      assert.deepEqual([decisions.unread, decisions.at, decisions.current], [lost, null, false]);
      assert.deepEqual(
        findings.map(({ disposition, decisionUnread }) => [disposition, decisionUnread.lastKnown]),
        Array(2).fill(['DECISION NOT READ', []]),
      );
      for (const counted of [summary, trends.at(-1), repositories[0].branches[0]])
        assert.deepEqual([counted.decisionsUnread, counted.open], [2, 0]);
    }
    const one = await here.harness.api(
      `/api/intelligence/findings/${finding.id}?sessionId=${sessionId}`,
    );
    assert.deepEqual(one.body.decisionUnread, { lastKnown: [] });
    const { status, body } = await here.harness.api('/api/metrics/overview');
    assert.deepEqual(
      [status, body.decisions, body.decisionsUnread],
      [200, null, true],
      JSON.stringify(body),
    );
    const file = await here.harness.request('GET', '/api/metrics/export');
    assert.match(file.headers.get('content-disposition'), /acme-without-decisions\.csv"$/);

    const confirm = true;
    assert.equal((await call('sync_reports', { sessionId, confirm })).result?.duplicates, 1);
    const imported = { findings: [{ ruleId: 'r', title: 'From a scan', path: 'a.js' }] };
    const scan = { sessionId, confirm, source: 'guard', sourceId: 's', ...imported };
    assert.equal((await call('ingest_findings', scan)).result?.duplicate, false);
    const named = { sessionId, findingId: finding.id };
    for (const [tool, args] of [
      ['list_findings', { sessionId }],
      ['get_finding', named],
      ['review_finding', { ...named, confirm, review: truePositive() }],
    ])
      assert.equal((await call(tool, args)).refused, lost, tool);
    const refused = await here.review(finding, truePositive());
    assert.deepEqual([refused.status, refused.body.code], [503, 'needs_connection']);
    restore();
    assert.equal((await here.finding()).disposition, 'TRUE POSITIVE');
    // Who is no member any more is not shown the evidence instead.
    here.project.end(here.acme, OCTOCAT);
    const gone = await here.harness.api(`/api/intelligence/overview?sessionId=${sessionId}`);
    assert.deepEqual([gone.status, gone.body.code], [403, 'not_member'], JSON.stringify(gone.body));
  });

  it('Scenario: Given a project without migration 0006, when findings are shown and decided, then none has a decision, and the page says who has to update it', async t => {
    const here = await inAcme(t, failures => {
      for (const name of ['decisions', 'report_decisions', 'record_decision'])
        failures[callName(`threatlint_${name}`)] = () => ({
          ...{ status: 404, body: { code: 'PGRST202', message: 'Could not find the function' } },
        });
    });
    const { body } = await here.harness.api('/api/organization/decisions');
    assert.deepEqual([body.available, body.findings], [false, []]);
    assert.match(body.notice, /^The library of Acme cannot keep shared decisions yet\./);
    const { decisions } = await here.overview();
    assert.equal(decisions.available, false);
    const answer = await here.review(await here.finding(), truePositive());
    refusedAs(answer, 'library_outdated', /The library owner has to update it\.$/);
    assert.deepEqual(here.kept(), []);
    assert.equal((await here.harness.api('/api/metrics/overview')).status, 200);
  });

  it('Scenario: Given no connection, when findings are shown and decided, then the last known decisions say that they are, and nothing is recorded here', async t => {
    const here = await inAcme(t);
    await here.alice();
    const finding = await here.finding();
    here.project.stub.failures[callName('threatlint_organization_state')] =
      here.project.stub.failures[callName('threatlint_get_report')] = () => ({
        status: 503,
        body: {},
      });
    const { decisions, findings } = await here.overview();
    assert.deepEqual([decisions.current, decisions.change], [false, 1]);
    assert.equal(findings.find(({ id }) => id === finding.id).disposition, 'TRUE POSITIVE');
    const { status, body } = await here.review(finding, truePositive(newestOf(finding)));
    assert.deepEqual([status, body.code], [503, 'needs_connection']);
    assert.deepEqual([here.project.decisions.length, here.kept()], [1, []]);
  });

  it('Scenario: Given a person’s own work, when they decide and then open Acme, then the decision stays on this computer and is never sent', async t => {
    const c = await computer(t, { runProvider: async () => REPORT });
    const { sessionId } = await c.harness.createWorkspace('own');
    const own = workspaceOf(c, sessionId);
    await own.report();
    await own.sync();
    const { status, body } = await own.review(await own.finding(), truePositive());
    assert.equal(status, 200, JSON.stringify(body));
    assert.equal((await own.overview()).decisions, undefined);
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    assert.equal(
      (await c.harness.api(`/api/intelligence/overview?sessionId=${sessionId}`)).status,
      404,
    );
    await c.closeOrganization();
    assert.equal((await own.finding()).disposition, 'TRUE POSITIVE');
    assert.equal((await c.harness.api('/api/organization/decisions')).status, 404);
    assert.deepEqual([c.project.decisions.length, own.kept().length], [0, 1]);
  });
});
