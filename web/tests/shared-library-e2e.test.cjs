'use strict';

/**
 * Feature: the team's shared report library end to end: Workbenches signed in to a Supabase project
 * whose database runs the REAL migrations (every deploy/supabase/migrations/*.sql, in order) on
 * PostgreSQL, behind the emulated Auth, PostgREST and Storage of helpers/supabase-pg.cjs. The
 * Workbenches are real (helpers/workbench.cjs) and run the real modules (lib/shared-library/*), with
 * integrations.sharedLibrary.fetchImpl pointed at the emulator and THREATLINT_SUPABASE_* set; row
 * level security, the grants and the security definer functions decide every answer.
 *
 * Nothing is deleted: a deleted report keeps its versions and findings, and files no live report uses
 * (a deleted report's and a replaced version's at once, an upload no publication counted an hour
 * after it) are moved into the bucket's archive (archive/<plan id>/<uid>/…) with Storage's move, where no member reaches them. A
 * member the owner removes keeps their membership row, ended.
 *
 * The people: Alice and Bob are members; Carol has an account but no membership; Dave has no account.
 *
 * Opt-in like shared-library-rls.test.cjs: every scenario is skipped unless THREATLINT_TEST_DATABASE_URL
 * names a loopback postgres:// server whose role is a superuser (each scenario creates and drops its
 * own database). Nothing reaches the network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { supabaseProject, SKIP, PROJECT_ENV } = require('./helpers/supabase-pg.cjs');
const { publishedReport } = require('./helpers/library-conformance.cjs');
const { SCOPE } = require('../lib/shared-library/repository.cjs');
const { OFFLINE_NOTICE, SIGNED_OUT_NOTICE } = require('../lib/shared-library/switch.cjs');
const { TEXTS, NOTICES } = require('../lib/shared-library/session.cjs');
const { SYNC_DEFAULTS } = require('../lib/gateway/library-sync.cjs');

const ALICE = Object.freeze({
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Alice',
  email: 'alice@example.com',
});
const BOB = Object.freeze({
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Bob',
  email: 'bob@example.com',
});
const CAROL = Object.freeze({
  id: '33333333-3333-4333-8333-333333333333',
  name: 'Carol',
  email: 'carol@example.com',
});
const DAVE = Object.freeze({ email: 'dave@example.com' });

const THREAT_MODEL = `# Threat model

## EXECUTIVE SUMMARY
Two findings.

### [TM-001] SQL injection in order search
- Severity: HIGH
- Confidence: CONFIRMED
Evidence: app/orders.py:42
Proposed fix: parameterize the query.

### [TM-002] Verbose errors leak stack traces
- Severity: LOW
- Confidence: PLAUSIBLE
Evidence: app/errors.py:7
Proposed fix: return a generic error page.
`;

const AVIT_REVIEW = `# Finding review

### [FP-001] AVIT finding that stays in ServiceNow
- Severity: CRITICAL
- Disposition: TRUE POSITIVE
Evidence: src/avit.py:1
Proposed fix: fix it. Acceptance: tested.
`;

async function until(check, what, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await delay(25);
  }
}

/** The team's project with Alice and Bob as members and Carol as a user who is not one. */
function teamProject(t, settings = {}) {
  return supabaseProject(t, { users: [CAROL], members: [ALICE, BOB], ...settings });
}

/**
 * A desktop Workbench of the team's project. Its publish passes come only when a scenario asks
 * (POST /api/shared-library/sync, or a library read's catch-up), so every step is deterministic.
 */
async function teamWorkbench(t, project, { timings = {} } = {}) {
  const harness = await startWorkbench(t, {
    env: { ...PROJECT_ENV, THREATLINT_PROFILE_WORKER: undefined },
    integrations: {
      sharedLibrary: {
        fetchImpl: project.fetchImpl,
        now: project.now,
        timings: { debounceMs: 600_000, intervalMs: 600_000, ...timings },
      },
    },
  });
  // Closed before the project's database is dropped, so no pass of it meets a dropped database.
  project.db.beforeDrop.push(() => harness.close());
  return harness;
}

/** Saves a threat model (or an AVIT batch review) in a workspace of its own. */
async function saveReport(harness, title, { avit = false, markdown = THREAT_MODEL } = {}) {
  const { store, generateReport } = harness.workbench;
  const folder = path.join(harness.root, 'workspaces', title.replace(/\W+/g, '-'));
  fs.mkdirSync(folder, { recursive: true });
  const workspace = store.create(folder, avit);
  if (avit)
    store.sessions.get(workspace).provenance = { repository: 'example/web', avit: 'AVIT0009999' };
  const report = await generateReport(
    avit ? 'appsec-fp-reviewer' : 'appsec-threat-modeler',
    avit ? AVIT_REVIEW : markdown,
    workspace,
    avit ? {} : { title, source: { kind: 'agent-review' } },
  );
  // The next report's timestamp is later, so consent's shareFrom tells them apart.
  await delay(5);
  return report;
}

/** Signs in over the routes with the code the project mailed; answers the verify response. */
async function signIn(harness, project, person) {
  const sent = await harness.api('/api/shared-library/code', { email: person.email });
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.equal(sent.body.state, 'code_sent');
  const code = project.lastCode(person.email);
  assert.match(code, /^\d{6}$/);
  return harness.api('/api/shared-library/verify', { email: person.email, code });
}

/** Signs in as a member and answers the consent question; the status is active. */
async function signInAsMember(harness, project, person, { shareExisting = false } = {}) {
  const verified = await signIn(harness, project, person);
  assert.equal(verified.status, 200, JSON.stringify(verified.body));
  const consented = await harness.api('/api/shared-library/consent', { shareExisting });
  assert.equal(consented.status, 200, JSON.stringify(consented.body));
  assert.equal(consented.body.active, true);
  return consented.body;
}

/** Starts a pass and waits until the shared library holds every report at its current version. */
async function published(harness, project, reports) {
  await harness.api('/api/shared-library/sync', {});
  for (const report of [reports].flat())
    await until(async () => {
      const row = await project.reportRow(report.id);
      return row && row.deleted_at === null ? row : null;
    }, `report ${report.id} in the shared library`);
}

/** Starts a pass and waits until the status reports one that refused at least one report. */
async function refusedPass(harness) {
  await harness.api('/api/shared-library/sync', {});
  return until(async () => {
    const { body } = await harness.api('/api/shared-library');
    return body.lastSync?.refused >= 1 ? body : null;
  }, 'a pass that refused a report');
}

/** The version of report id the shared library holds (null when it holds none). */
async function heldVersion(project, id) {
  return (await project.reportRow(id))?.version ?? null;
}

/** The live names user uid's archived files came from (archive/<plan id>/<name>), in byte order. */
async function archivedFrom(project, uid) {
  return (await project.archivedNames(uid))
    .map(name => name.replace(/^archive\/[0-9]+\//, ''))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** How many sessions of the project's database wait for an advisory lock (a publish's). */
async function lockWaiters(project) {
  const { rows } = await project.db.query(
    `SELECT count(*)::int AS n FROM pg_locks
     WHERE locktype = 'advisory' AND NOT granted
       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
  );
  return rows[0].n;
}

/** The plain sign-in file of a Workbench without a secret box (npm start). */
function signInFile(harness) {
  return JSON.parse(fs.readFileSync(path.join(harness.storage, 'shared-library.json'), 'utf8'));
}

/**
 * Another installation of person (a second computer), through the real modules and no Workbench:
 * { session, repository }, signed in with an emailed code.
 */
async function installation(t, project, person) {
  const { createSupabaseClient } = require('../lib/shared-library/client.cjs');
  const { createSharedSession } = require('../lib/shared-library/session.cjs');
  const { createSupabaseRepository } = require('../lib/shared-library/repository.cjs');
  const storageDir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'threatlint-e2e-'));
  t.after(() => fs.rmSync(storageDir, { recursive: true, force: true }));
  const config = {
    url: project.url,
    key: project.key,
    host: new URL(project.url).host,
  };
  const client = createSupabaseClient({ ...config, fetchImpl: project.fetchImpl });
  const logs = [];
  const session = createSharedSession({
    config,
    storageDir,
    client,
    now: project.now,
    log: line => logs.push(line),
  });
  // The project sends one code a minute to an address.
  project.advance(61_000);
  await session.requestCode(person.email);
  await session.verifyCode(person.email, project.lastCode(person.email));
  const repository = createSupabaseRepository({ client, session, log: line => logs.push(line) });
  return { session, repository, logs };
}

const ids = items => items.map(item => item.id).sort();

describe(
  'Feature: a member signs in to the team library with an emailed code',
  { skip: SKIP },
  () => {
    it('Scenario: Given Alice is a member with a report saved, when she asks for a code and signs in with the code the project mailed, then she is signed in and asked whether to share it', async t => {
      const project = await teamProject(t);
      const alice = await teamWorkbench(t, project);
      await saveReport(alice, 'Saved before signing in');
      const off = await alice.api('/api/shared-library');
      assert.equal(off.body.state, 'signed_out');
      assert.equal(off.body.project, 'abcdefghijklmnopqrst.supabase.co');

      const sent = await alice.api('/api/shared-library/code', { email: ALICE.email });
      assert.equal(sent.status, 200);
      assert.equal(sent.body.state, 'code_sent');
      assert.equal(sent.body.email, ALICE.email);
      assert.equal(project.mail.length, 1);
      // A second code within a minute is the project's rate limit.
      const again = await alice.api('/api/shared-library/code', { email: ALICE.email });
      assert.equal(again.status, 429);
      assert.equal(again.body.error, TEXTS.rate_limited());

      const wrong = await alice.api('/api/shared-library/verify', {
        email: ALICE.email,
        code: project.lastCode(ALICE.email) === '000000' ? '111111' : '000000',
      });
      assert.equal(wrong.status, 400);
      assert.equal(wrong.body.code, 'otp_expired');
      assert.equal(wrong.body.error, TEXTS.otp_expired());

      const verified = await alice.api('/api/shared-library/verify', {
        email: ALICE.email,
        code: project.lastCode(ALICE.email),
      });
      assert.equal(verified.status, 200, JSON.stringify(verified.body));
      assert.equal(verified.body.state, 'signed_in');
      assert.deepEqual(verified.body.user, { id: ALICE.id, name: 'Alice', email: ALICE.email });
      assert.deepEqual(verified.body.consent, { needed: true, existing: 1 });
      assert.equal(verified.body.active, false);
      assert.equal(verified.body.protection, 'file');
      assert.equal(JSON.stringify(verified.body).includes('sb-'), false, 'no token in the status');
      // A code is used once.
      const reused = await alice.api('/api/shared-library/verify', {
        email: ALICE.email,
        code: project.lastCode(ALICE.email),
      });
      assert.equal(reused.status, 400);
      assert.equal(reused.body.code, 'otp_expired');

      const consented = await alice.api('/api/shared-library/consent', { shareExisting: false });
      assert.equal(consented.body.active, true);
      assert.equal(consented.body.consent, undefined);
      // The sign-in file is private to the user and holds the session for this project.
      const file = path.join(alice.storage, 'shared-library.json');
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
      assert.equal(saved.project, 'abcdefghijklmnopqrst.supabase.co');
      assert.equal(saved.session.userId, ALICE.id);
    });

    it('Scenario: Given Carol has an account but no membership, when she signs in, then she is told she is not a member and the library lists nothing of the team', async t => {
      const project = await teamProject(t);
      const alice = await teamWorkbench(t, project);
      await signInAsMember(alice, project, ALICE);
      const report = await saveReport(alice, 'Alice model');
      await published(alice, project, report);

      const carol = await teamWorkbench(t, project);
      const verified = await signIn(carol, project, CAROL);
      assert.equal(verified.status, 403);
      assert.equal(verified.body.code, 'not_member');
      assert.equal(verified.body.error, TEXTS.not_member(CAROL.email));
      const status = await carol.api('/api/shared-library');
      assert.equal(status.body.state, 'not_member');
      assert.equal(status.body.active, false);
      assert.equal(status.body.user, null);
      const consent = await carol.api('/api/shared-library/consent', { shareExisting: true });
      assert.equal(consent.status, 409);
      for (const route of ['/api/library/reports', '/api/library/findings'])
        assert.equal((await carol.api(route)).body.total, 0, route);
      assert.equal((await carol.api('/api/library/facets')).body.reports, 0);
      assert.equal((await carol.api(`/api/library/reports/${report.id}`)).status, 404);
    });

    it('Scenario: Given Dave has no account, when he asks for a code, then he is told he has no account in this library', async t => {
      const project = await teamProject(t);
      const dave = await teamWorkbench(t, project);
      const sent = await dave.api('/api/shared-library/code', { email: DAVE.email });
      assert.equal(sent.status, 403);
      assert.equal(sent.body.code, 'otp_disabled');
      assert.equal(sent.body.error, TEXTS.otp_disabled(DAVE.email));
      assert.equal(project.mail.length, 0);
      assert.equal((await dave.api('/api/shared-library')).body.state, 'signed_out');
    });
  },
);

describe('Feature: members publish their reports and read everyone’s', { skip: SKIP }, () => {
  it('Scenario: Given Alice shares only new reports and Bob shares his existing ones, when both publish, then each lists the other’s reports and findings named by their owner', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project);
    const bob = await teamWorkbench(t, project);
    const aliceBefore = await saveReport(alice, 'Alice before');
    const bobBefore = await saveReport(bob, 'Bob before');
    await signInAsMember(alice, project, ALICE, { shareExisting: false });
    await signInAsMember(bob, project, BOB, { shareExisting: true });
    const aliceAfter = await saveReport(alice, 'Alice after');
    await published(alice, project, aliceAfter);
    await published(bob, project, bobBefore);
    assert.equal(await project.reportRow(aliceBefore.id), null, 'saved before consent: not shared');

    const listed = await bob.api('/api/library/reports');
    assert.equal(listed.status, 200, JSON.stringify(listed.body));
    assert.equal(listed.body.total, 2);
    assert.deepEqual(
      listed.body.reports.map(item => [item.id, item.title, item.owner, item.mine]).sort(),
      [
        [aliceAfter.id, 'Alice after', { id: ALICE.id, name: 'Alice' }, false],
        [bobBefore.id, 'Bob before', { id: BOB.id, name: 'Bob' }, true],
      ].sort(),
    );
    assert.deepEqual(listed.body.unpublished, []);
    assert.equal(listed.body.notice, undefined);
    const alicesInBobs = listed.body.reports.find(item => item.id === aliceAfter.id);
    assert.deepEqual(alicesInBobs.formats, { md: true, pdf: true, docx: false });
    assert.equal(alicesInBobs.findingCount, 2);
    assert.equal(alicesInBobs.sessionId, null, 'another member’s report has no local session');

    const mine = await bob.api('/api/library/reports?mine=1');
    assert.deepEqual(ids(mine.body.reports), [bobBefore.id]);

    const findings = await bob.api('/api/library/findings');
    assert.equal(findings.status, 200, JSON.stringify(findings.body));
    assert.equal(findings.body.total, 4);
    assert.deepEqual(
      findings.body.findings.map(item => [
        item.reportId,
        item.id,
        item.severity,
        item.report.owner.name,
        item.report.mine,
      ]),
      [
        [aliceAfter.id, 'TM-001', 'HIGH', 'Alice', false],
        [bobBefore.id, 'TM-001', 'HIGH', 'Bob', true],
        [aliceAfter.id, 'TM-002', 'LOW', 'Alice', false],
        [bobBefore.id, 'TM-002', 'LOW', 'Bob', true],
      ].sort((a, b) => (a[2] === b[2] ? 0 : a[2] === 'HIGH' ? -1 : 1)),
    );
    const high = await bob.api('/api/library/findings?severity=HIGH');
    assert.equal(high.body.total, 2);

    const facets = await bob.api('/api/library/facets');
    assert.equal(facets.status, 200, JSON.stringify(facets.body));
    assert.equal(facets.body.reports, 2);
    assert.equal(facets.body.findings, 4);
    assert.deepEqual(facets.body.mine, { reports: 1, findings: 2 });
    assert.equal(facets.body.severity.HIGH, 2);
    assert.equal(facets.body.source['agent-review'], 2);

    // Alice sees the same library from her side.
    const alices = await alice.api('/api/library/reports');
    assert.deepEqual(
      alices.body.reports.map(item => [item.id, item.mine]).sort(),
      [
        [aliceAfter.id, true],
        [bobBefore.id, false],
      ].sort(),
    );
    const own = alices.body.reports.find(item => item.id === aliceAfter.id);
    assert.ok(own.sessionId, 'her own report keeps its local session on her computer');

    const reader = await bob.api(`/api/library/reports/${aliceAfter.id}`);
    assert.equal(reader.status, 200, JSON.stringify(reader.body));
    assert.equal(reader.body.markdown, THREAT_MODEL);
    assert.equal(reader.body.owner?.name, 'Alice');
    assert.equal(reader.body.mine, false);
  });

  it('Scenario: Given Alice published a report with its PDF, when Bob downloads it, then he gets her Markdown and PDF', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project);
    const bob = await teamWorkbench(t, project);
    await signInAsMember(alice, project, ALICE);
    await signInAsMember(bob, project, BOB);
    const report = await saveReport(alice, 'Downloadable model');
    await published(alice, project, report);

    const md = await fetch(`${bob.base}/api/library/reports/${report.id}/md`);
    assert.equal(md.status, 200);
    assert.match(md.headers.get('content-type'), /^text\/markdown/);
    assert.match(md.headers.get('content-disposition'), /^attachment; filename="?Downloadable/);
    assert.equal(await md.text(), fs.readFileSync(report.mdPath, 'utf8'));
    const pdf = await fetch(`${bob.base}/api/library/reports/${report.id}/pdf`);
    assert.equal(pdf.status, 200);
    assert.equal(pdf.headers.get('content-type'), 'application/pdf');
    assert.deepEqual(Buffer.from(await pdf.arrayBuffer()), fs.readFileSync(report.pdfPath));
    const word = await bob.api(`/api/library/reports/${report.id}/docx`);
    assert.equal(word.status, 404);
  });
});

describe(
  'Feature: only the owner deletes a shared report, and a deleted report stays deleted',
  { skip: SKIP },
  () => {
    it('Scenario: Given Alice published a report, when Bob deletes it and then Alice does, then Bob is refused, Alice’s delete leaves a tombstone that keeps its version and findings, its files move to the archive and it is never published again', async t => {
      const project = await teamProject(t);
      const alice = await teamWorkbench(t, project);
      const bob = await teamWorkbench(t, project);
      await signInAsMember(alice, project, ALICE);
      await signInAsMember(bob, project, BOB);
      const report = await saveReport(alice, 'Doomed model');
      await published(alice, project, report);
      const folder = `${ALICE.id}/${report.id}/`;
      const version = await heldVersion(project, report.id);
      assert.deepEqual(await project.objectNames(folder), [
        `${folder}${version}/report.md`,
        `${folder}${version}/report.pdf`,
      ]);

      const refused = await bob.request('DELETE', `/api/library/reports/${report.id}`);
      assert.equal(refused.status, 403);
      assert.equal(refused.body.code, 'library_delete_forbidden');
      assert.equal(refused.body.error, 'Only Alice can delete this report');
      assert.equal((await project.reportRow(report.id)).deleted_at, null);
      assert.equal((await project.objectNames(folder)).length, 2);

      const deleted = await alice.request('DELETE', `/api/library/reports/${report.id}`);
      assert.equal(deleted.status, 200, JSON.stringify(deleted.body));
      assert.deepEqual(deleted.body, { ok: true });
      const tombstone = await project.reportRow(report.id);
      assert.equal(typeof tombstone.deleted_at, 'string', 'deleted_at is set (bigint)');
      // Nothing is deleted: the version and its findings stay, hidden from every member.
      assert.equal(tombstone.version, version);
      const findings = await project.db.query(
        `SELECT count(*)::int AS n FROM public.threatlint_findings
         WHERE version_id = (SELECT id FROM public.threatlint_report_versions
                             WHERE report_id = $1 AND version = $2)`,
        [report.id, version],
      );
      assert.equal(findings.rows[0].n, 2);
      // Its files moved into the archive, bytes and all.
      assert.deepEqual(await project.objectNames(folder), []);
      assert.equal(
        [...project.objects.keys()].some(name => name.startsWith(folder)),
        false,
      );
      assert.deepEqual(await archivedFrom(project, ALICE.id), [
        `${folder}${version}/report.md`,
        `${folder}${version}/report.pdf`,
      ]);
      for (const name of await project.archivedNames(ALICE.id))
        assert.equal(project.objects.has(name), true, name);
      assert.equal(fs.existsSync(report.mdPath), false, 'Alice’s own copy goes too');

      // Bob no longer sees it anywhere.
      assert.deepEqual((await bob.api('/api/library/reports')).body.reports, []);
      assert.equal((await bob.api('/api/library/findings')).body.total, 0);
      assert.equal((await bob.api(`/api/library/reports/${report.id}`)).status, 404);
      assert.equal((await bob.api(`/api/library/reports/${report.id}/md`)).status, 404);
      const again = await alice.request('DELETE', `/api/library/reports/${report.id}`);
      assert.equal(again.status, 404);

      // A second computer of Alice's that still holds the report publishes it: the tombstone answers.
      const laptop = await installation(t, project, ALICE);
      const republished = await laptop.repository.upsert(
        SCOPE,
        { id: ALICE.id },
        publishedReport({ id: report.id, version: 'abcdef0123456789abcdef01' }),
        { md: Buffer.from('# Doomed model\n') },
      );
      assert.deepEqual(republished, { status: 'deleted', id: report.id });
      // No publication counted its upload: it stays, unpublished, until an hour after it, and then
      // Alice's sweep moves it into the archive too.
      const late = `${folder}abcdef0123456789abcdef01/report.md`;
      assert.deepEqual(await project.objectNames(folder), [late]);
      assert.equal(await laptop.repository.sweep(), 0);
      await project.ageObjects(2 * 3600 * 1000, [late]);
      assert.equal(await laptop.repository.sweep(), 1);
      assert.deepEqual(
        await project.objectNames(folder),
        [],
        'its upload moved to the archive too',
      );
      assert.deepEqual(
        await archivedFrom(project, ALICE.id),
        [`${folder}${version}/report.md`, `${folder}${version}/report.pdf`, late].sort(),
      );
      assert.equal((await project.reportRow(report.id)).version, version);
      const held = await laptop.repository.versions(SCOPE, ALICE.id);
      assert.equal(held.get(report.id), 'deleted');
    });
  },
);

describe('Feature: a changed report is published as a new version', { skip: SKIP }, () => {
  it('Scenario: Given Alice published a report, when she changes it, then the library holds the new version and the old version’s files move to the archive', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project);
    const bob = await teamWorkbench(t, project);
    await signInAsMember(alice, project, ALICE);
    await signInAsMember(bob, project, BOB);
    const report = await saveReport(alice, 'Evolving model');
    await published(alice, project, report);
    const first = await heldVersion(project, report.id);

    const { store } = alice.workbench;
    const saved = store.sessions.get(report.sessionId).reports.find(item => item.id === report.id);
    saved.title = 'Evolved model';
    saved.findings[1].disposition = 'FALSE POSITIVE';
    store.save();
    await alice.api('/api/shared-library/sync', {});
    const second = await until(async () => {
      const version = await heldVersion(project, report.id);
      return version !== first ? version : null;
    }, 'the new version');
    const folder = `${ALICE.id}/${report.id}/`;
    // Right after the publish, with no wait for the files to age: no live version uses them.
    await until(
      async () => (await project.objectNames(`${folder}${first}/`)).length === 0,
      'the old version’s files to move',
    );
    assert.deepEqual(await project.objectNames(folder), [
      `${folder}${second}/report.md`,
      `${folder}${second}/report.pdf`,
    ]);
    assert.deepEqual(await archivedFrom(project, ALICE.id), [
      `${folder}${first}/report.md`,
      `${folder}${first}/report.pdf`,
    ]);
    const row = await project.reportRow(report.id);
    assert.equal(row.title, 'Evolved model');
    assert.notEqual(row.published_at, null);

    const listed = await bob.api('/api/library/reports');
    assert.deepEqual(
      listed.body.reports.map(item => [item.id, item.title]),
      [[report.id, 'Evolved model']],
    );
    const fp = await bob.api('/api/library/findings?disposition=FALSE%20POSITIVE');
    assert.deepEqual(
      fp.body.findings.map(item => [item.reportId, item.id]),
      [[report.id, 'TM-002']],
    );
    const md = await fetch(`${bob.base}/api/library/reports/${report.id}/md`);
    assert.equal(md.status, 200);
    assert.equal(await md.text(), THREAT_MODEL);
  });
});

describe('Feature: what is never published, and what is refused', { skip: SKIP }, () => {
  it('Scenario: Given an AVIT batch review and a report, when Alice shares everything, then the AVIT review is neither published, uploaded nor listed as unpublished', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project);
    const avit = await saveReport(alice, 'AVIT review', { avit: true });
    const report = await saveReport(alice, 'Shared model');
    await signInAsMember(alice, project, ALICE, { shareExisting: true });
    await published(alice, project, report);
    assert.equal(await project.reportRow(avit.id), null);
    assert.equal(
      project.calls.some(call => call.includes(avit.id)),
      false,
    );
    const listed = await alice.api('/api/library/reports');
    assert.deepEqual(ids(listed.body.reports), [report.id]);
    assert.deepEqual(listed.body.unpublished, []);
  });

  it('Scenario: Given Alice published a report, when Bob’s Workbench holds a report with the same id, then his is refused as another member’s and listed as unpublished, and Alice’s stays hers', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project);
    const bob = await teamWorkbench(t, project);
    await signInAsMember(alice, project, ALICE);
    await signInAsMember(bob, project, BOB);
    const report = await saveReport(alice, 'Alice model');
    await published(alice, project, report);
    const copy = await saveReport(bob, 'Bob copy');
    const { store } = bob.workbench;
    store.sessions.get(copy.sessionId).reports.find(item => item.id === copy.id).id = report.id;
    store.save();

    await bob.api('/api/shared-library/sync', {});
    const status = await until(async () => {
      const { body } = await bob.api('/api/shared-library');
      return body.lastSync?.refused >= 1 ? body : null;
    }, 'a pass that refused Bob’s copy');
    assert.equal(status.state, 'signed_in', 'Bob is still a member');
    const listed = await bob.api('/api/library/reports');
    assert.deepEqual(
      listed.body.unpublished.map(item => [item.id, item.reason]),
      [[report.id, 'Not published: another member already published a report with this id']],
    );
    const row = await project.reportRow(report.id);
    assert.equal(row.owner_id, ALICE.id);
    assert.deepEqual(await project.objectNames(`${BOB.id}/`), []);
  });

  it('Scenario: Given the owner removes Bob from the library, when his Workbench next publishes, then it learns he is no longer a member and answers from his own computer', async t => {
    const project = await teamProject(t);
    const bob = await teamWorkbench(t, project);
    await signInAsMember(bob, project, BOB);
    const first = await saveReport(bob, 'Before removal');
    await published(bob, project, first);
    await project.removeMember(BOB.id);
    // The owner ends the membership; its row stays, with deleted_at, and so does Bob's report.
    const memberships = await project.db.query(
      'SELECT deleted_at FROM public.threatlint_members WHERE user_id = $1',
      [BOB.id],
    );
    assert.equal(memberships.rows.length, 1);
    assert.notEqual(memberships.rows[0].deleted_at, null);
    assert.equal((await project.reportRow(first.id)).deleted_at, null);
    // Until his Workbench asks again, the library simply shows him nothing.
    assert.equal((await bob.api('/api/library/reports')).body.total, 0);

    const second = await saveReport(bob, 'After removal');
    await bob.api('/api/shared-library/sync', {});
    const status = await until(async () => {
      const { body } = await bob.api('/api/shared-library');
      return body.state === 'not_member' ? body : null;
    }, 'Bob’s Workbench to see he is no longer a member');
    assert.equal(status.active, false);
    assert.equal(await project.reportRow(second.id), null);
    assert.deepEqual(
      await project.objectNames(`${BOB.id}/${second.id}/`),
      [],
      'the upload is refused',
    );
    const listed = await bob.api('/api/library/reports');
    assert.deepEqual(ids(listed.body.reports), [first.id, second.id].sort());
    assert.equal(listed.body.reports[0].owner, null, 'local mode');
  });

  it('Scenario: Given Alice already keeps 2000 reports in the library, when she saves one more and syncs, then it is refused with the library’s own quota text, which says “Not published:” once, and its uploads stay until a sweep an hour later moves them to the archive', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project);
    await signInAsMember(alice, project, ALICE);
    await project.seedReports(ALICE.id, 2000);
    const report = await saveReport(alice, 'One report too many');
    await refusedPass(alice);
    const listed = await alice.api('/api/library/reports');
    assert.deepEqual(
      listed.body.unpublished.map(item => item.id),
      [report.id],
    );
    const [{ reason }] = listed.body.unpublished;
    assert.match(reason, /^Not published: you already keep 2000 reports in the library/);
    assert.equal(reason.match(/Not published:/g).length, 1, reason);
    assert.equal(await project.reportRow(report.id), null);
    // Nothing is deleted: the refused publish's uploads stay in her folder for now.
    const folder = `${ALICE.id}/${report.id}/`;
    const uploads = await project.objectNames(folder);
    assert.deepEqual(
      uploads.map(name => name.slice(folder.length).replace(/^[0-9a-f]{24}\//, '')),
      ['report.md', 'report.pdf'],
    );

    // An hour after their upload, a sweep of hers (here her laptop's) moves them into the archive.
    await project.ageObjects(3_600_001);
    const laptop = await installation(t, project, ALICE);
    assert.equal(await laptop.repository.sweep(), 2);
    assert.deepEqual(await project.objectNames(folder), []);
    assert.deepEqual(await archivedFrom(project, ALICE.id), uploads);
  });

  it('Scenario: Given Alice’s folder in the bucket already holds 6100 files, when she saves a report and syncs, then it is refused for the storage limit and not as another member’s, and once files move to the archive and the quota wait has passed it is published', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project);
    await signInAsMember(alice, project, ALICE);
    await project.db.query(
      `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
       SELECT 'threatlint-reports', $1 || '/seed-' || g || '/aaaaaaaaaaaaaaaaaaaaaaaa/report.md', $1,
         '{"size": 1, "mimetype": "text/markdown"}'
       FROM generate_series(1, 6100) g`,
      [ALICE.id],
    );
    const report = await saveReport(alice, 'Over the storage limit');
    const status = await refusedPass(alice);
    assert.equal(status.state, 'signed_in', 'Alice is still a member');
    const listed = await alice.api('/api/library/reports');
    assert.deepEqual(
      listed.body.unpublished.map(item => item.id),
      [report.id],
    );
    const [{ reason }] = listed.body.unpublished;
    assert.match(reason, /^Not published: the shared library’s storage refused its files/);
    assert.doesNotMatch(reason, /another member/);
    assert.equal(await project.reportRow(report.id), null);

    // Space is freed: the files move into the archive, which her folder's limit does not count (as
    // her deletes and sweeps move them; nothing is deleted). The report waits for the quota wait.
    await project.db.query(
      `UPDATE storage.objects SET name = 'archive/0/' || name
       WHERE bucket_id = 'threatlint-reports' AND name LIKE $1`,
      [`${ALICE.id}/seed-%`],
    );
    project.advance(SYNC_DEFAULTS.quotaRetryMs + 1000);
    await published(alice, project, report);
    assert.deepEqual((await alice.api('/api/library/reports')).body.unpublished, []);
  });
});

describe(
  'Feature: a publish that waits for the member’s lock is tried again, never refused',
  { skip: SKIP },
  () => {
    it('Scenario: Given another publish of Alice’s holds her publish lock, when her Workbench syncs a report, then the publish gives up after about 3 s without a refusal and keeps its uploads, and once the lock is free the next pass publishes the report with them', async t => {
      const project = await teamProject(t);
      const alice = await teamWorkbench(t, project);
      await signInAsMember(alice, project, ALICE);
      const report = await saveReport(alice, 'Locked model');
      const holder = await project.db.pool.connect();
      const folder = `${ALICE.id}/${report.id}/`;
      let holding = false,
        before = 0,
        uploads = [];
      try {
        await holder.query('BEGIN');
        await holder.query(
          "SELECT pg_advisory_xact_lock(hashtext('threatlint_publish'), hashtext($1))",
          [ALICE.id],
        );
        holding = true;
        before = project.calls.length;
        const started = Date.now();
        await alice.api('/api/shared-library/sync', {});
        await until(
          () => project.calls.slice(before).includes('rpc:threatlint_publish_report'),
          'the publish',
        );
        // The publish waits for the lock in the database, then gives up after its 3 s lock_timeout.
        await until(
          async () => (await lockWaiters(project)) > 0,
          'the publish to wait for the lock',
        );
        await until(
          async () => (await lockWaiters(project)) === 0,
          'the publish to give up waiting for the lock',
          20_000,
        );
        const waited = Date.now() - started;
        assert.ok(waited >= 2500, `the publish waited for the lock (${waited} ms)`);
        assert.equal(await project.reportRow(report.id), null);
        // Nothing is deleted: the uploads stay, and the next publish finds them there.
        uploads = await project.objectNames(folder);
        assert.deepEqual(
          uploads.map(name => name.slice(folder.length).replace(/^[0-9a-f]{24}\//, '')),
          ['report.md', 'report.pdf'],
          'a cancelled publish recorded nothing, and its uploads stay',
        );
        assert.equal(
          (await alice.api('/api/shared-library')).body.lastSync?.refused ?? 0,
          0,
          'nothing was refused',
        );
        await holder.query('COMMIT');
        holding = false;
      } finally {
        if (holding) await holder.query('ROLLBACK').catch(() => {});
        holder.release();
      }
      await published(alice, project, report);
      const listed = await alice.api('/api/library/reports');
      assert.deepEqual(listed.body.unpublished, []);
      assert.deepEqual(ids(listed.body.reports), [report.id]);
      assert.deepEqual(await project.objectNames(folder), uploads);
      // From the cancelled publish to the published one, no file was moved or removed.
      assert.deepEqual(
        project.calls
          .slice(before)
          .filter(call => call.startsWith('move:') || call.startsWith('remove:')),
        [],
      );
    });
  },
);

describe(
  'Feature: the sign-in lasts while its tokens are refreshed, and ends when they are reused',
  { skip: SKIP },
  () => {
    it('Scenario: Given the project no longer accepts Alice’s access token, when she reads and downloads, then her Workbench refreshes once and answers from the team library', async t => {
      const project = await teamProject(t);
      const alice = await teamWorkbench(t, project);
      await signInAsMember(alice, project, ALICE);
      const report = await saveReport(alice, 'Refreshed model');
      await published(alice, project, report);
      const before = signInFile(alice).session.refreshToken;

      project.expireAccessTokens();
      const listed = await alice.api('/api/library/reports');
      assert.equal(listed.status, 200);
      assert.equal(listed.body.notice, undefined);
      assert.deepEqual(ids(listed.body.reports), [report.id]);
      const after = signInFile(alice).session.refreshToken;
      assert.notEqual(after, before, 'the rotated refresh token was saved');

      // Storage answers an expired token with HTTP 400 InvalidJWT: refreshed the same way.
      project.expireAccessTokens();
      const md = await fetch(`${alice.base}/api/library/reports/${report.id}/md`);
      assert.equal(md.status, 200);
      assert.equal(await md.text(), THREAT_MODEL);
      assert.notEqual(signInFile(alice).session.refreshToken, after);
      assert.equal((await alice.api('/api/shared-library')).body.state, 'signed_in');
    });

    it('Scenario: Given Alice’s access token has expired on both clocks, when she reads, then the Workbench refreshes first and keeps her signed in', async t => {
      const project = await teamProject(t);
      const alice = await teamWorkbench(t, project);
      await signInAsMember(alice, project, ALICE);
      const before = signInFile(alice).session;
      project.advance(2 * 3600 * 1000);
      const listed = await alice.api('/api/library/reports');
      assert.equal(listed.status, 200);
      assert.equal(listed.body.notice, undefined);
      const after = signInFile(alice).session;
      assert.notEqual(after.refreshToken, before.refreshToken);
      assert.ok(after.expiresAt > project.now());
    });

    it('Scenario: Given a copy of Alice’s refresh token was used twice elsewhere, when her Workbench refreshes with it, then the project revokes the session and she is signed out', async t => {
      const project = await teamProject(t);
      const alice = await teamWorkbench(t, project);
      await signInAsMember(alice, project, ALICE);
      const report = await saveReport(alice, 'Model before the reuse');
      await published(alice, project, report);
      const stolen = signInFile(alice).session.refreshToken;
      const refresh = async token => {
        const answer = await project.fetchImpl(
          `${project.url}/auth/v1/token?grant_type=refresh_token`,
          {
            method: 'POST',
            headers: {
              apikey: project.key,
              'Content-Type': 'application/json',
              'X-Supabase-Api-Version': '2024-01-01',
            },
            body: JSON.stringify({ refresh_token: token }),
          },
        );
        return { status: answer.status, body: await answer.json() };
      };
      // Another process rotates the copy twice: Alice's token is now the grandparent.
      const second = await refresh(stolen);
      assert.equal(second.status, 200);
      const third = await refresh(second.body.refresh_token);
      assert.equal(third.status, 200);
      project.advance(11_000);
      // Alice's access token expires, so her next read refreshes with her (reused) token.
      project.advance(3600 * 1000);
      const listed = await alice.api('/api/library/reports');
      assert.equal(listed.status, 200, JSON.stringify(listed.body));
      assert.equal(listed.body.notice, SIGNED_OUT_NOTICE, 'signed out (and told so), not offline');
      assert.deepEqual(
        listed.body.reports.map(item => [item.id, item.owner]),
        [[report.id, null]],
        'signed out, the library is this computer’s again',
      );
      // Every later read says so too, until she signs in again.
      const findings = await alice.api('/api/library/findings');
      assert.equal(findings.body.notice, SIGNED_OUT_NOTICE);
      assert.equal(findings.body.total, 2);
      const status = await alice.api('/api/shared-library');
      assert.equal(status.body.state, 'signed_out');
      assert.equal(status.body.notice, NOTICES.signedOut);
      assert.equal(status.body.active, false);
      assert.equal(signInFile(alice).session, null);
      // Every holder of the session is signed out: past the reuse interval, the copy's newest
      // token is refused too.
      project.advance(11_000);
      const copy = await refresh(third.body.refresh_token);
      assert.equal(copy.status, 400);
      assert.equal(copy.body.code, 'refresh_token_already_used');
    });

    it('Scenario: Given Alice’s access token has expired, when she signs out, then the Workbench refreshes, ends the session at the project and forgets it', async t => {
      const project = await teamProject(t);
      const alice = await teamWorkbench(t, project);
      await signInAsMember(alice, project, ALICE);
      const token = signInFile(alice).session.refreshToken;
      assert.equal(project.liveSessions(ALICE.id), 1);
      project.advance(2 * 3600 * 1000);
      const out = await alice.api('/api/shared-library/sign-out', {});
      assert.equal(out.status, 200);
      assert.equal(out.body.state, 'signed_out');
      assert.equal(out.body.notice, undefined);
      assert.equal(project.liveSessions(ALICE.id), 0);
      assert.equal(signInFile(alice).session, null);
      const replay = await project.fetchImpl(
        `${project.url}/auth/v1/token?grant_type=refresh_token`,
        {
          method: 'POST',
          headers: { apikey: project.key, 'Content-Type': 'application/json' },
          body: JSON.stringify({ refresh_token: token }),
        },
      );
      assert.equal(replay.status, 400);
      assert.equal((await replay.json()).error_code, 'refresh_token_not_found');
    });
  },
);

describe('Feature: offline, the library answers from this computer', { skip: SKIP }, () => {
  it('Scenario: Given Alice and Bob published, when the project cannot be reached, then Alice’s reads answer her own reports with the notice and her delete is unavailable, and online again the team library answers', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project);
    const bob = await teamWorkbench(t, project);
    await signInAsMember(alice, project, ALICE);
    await signInAsMember(bob, project, BOB);
    const own = await saveReport(alice, 'Alice offline model');
    const other = await saveReport(bob, 'Bob model');
    await published(alice, project, own);
    await published(bob, project, other);

    project.offline = true;
    const listed = await alice.api('/api/library/reports');
    assert.equal(listed.status, 200);
    assert.equal(listed.body.notice, OFFLINE_NOTICE);
    assert.deepEqual(
      listed.body.reports.map(item => [item.id, item.owner, item.mine]),
      [[own.id, { id: ALICE.id, name: 'Alice' }, true]],
    );
    const findings = await alice.api('/api/library/findings');
    assert.equal(findings.body.notice, OFFLINE_NOTICE);
    assert.equal(findings.body.total, 2);
    const facets = await alice.api('/api/library/facets');
    assert.equal(facets.body.notice, OFFLINE_NOTICE);
    const reader = await alice.api(`/api/library/reports/${own.id}`);
    assert.equal(reader.status, 200);
    assert.equal(reader.body.notice, OFFLINE_NOTICE);
    const md = await fetch(`${alice.base}/api/library/reports/${own.id}/md`);
    assert.equal(await md.text(), THREAT_MODEL);
    const refused = await alice.request('DELETE', `/api/library/reports/${own.id}`);
    assert.equal(refused.status, 503);
    assert.equal(refused.body.code, 'library_unavailable');
    assert.equal(fs.existsSync(own.mdPath), true);
    assert.equal((await alice.api('/api/shared-library')).body.state, 'signed_in');

    project.offline = false;
    const online = await alice.api('/api/library/reports');
    assert.equal(online.body.notice, undefined);
    assert.deepEqual(ids(online.body.reports), [own.id, other.id].sort());
  });
});

describe('Feature: files no live report uses are swept into the archive', { skip: SKIP }, () => {
  it('Scenario: Given files of Alice’s that no report version uses, when her Workbench sweeps, then the old ones move to the archive and her live files, fresh uploads and Bob’s files stay', async t => {
    const project = await teamProject(t);
    const alice = await teamWorkbench(t, project, { timings: { sweepMs: 0 } });
    const bob = await teamWorkbench(t, project);
    await signInAsMember(alice, project, ALICE);
    await signInAsMember(bob, project, BOB);
    const report = await saveReport(alice, 'Live model');
    await published(alice, project, report);
    const other = await saveReport(bob, 'Bob model');
    await published(bob, project, other);
    const version = await heldVersion(project, report.id);
    const stray = (owner, id, v, format = 'md') => `${owner}/${id}/${v}/report.${format}`;
    const old = [
      stray(ALICE.id, 'refused-report', 'aaaaaaaaaaaaaaaaaaaaaaaa'),
      stray(ALICE.id, report.id, 'bbbbbbbbbbbbbbbbbbbbbbbb', 'pdf'),
    ];
    const fresh = stray(ALICE.id, 'pending-report', 'cccccccccccccccccccccccc');
    const bobs = stray(BOB.id, 'bob-refused', 'dddddddddddddddddddddddd');
    // Left behind as a refused publish or a failed move leaves them (the owner's view of the bucket).
    for (const name of [...old, fresh, bobs]) {
      const owner = name.split('/')[0];
      await project.db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         VALUES ('threatlint-reports', $1, $2, '{"size": 9, "mimetype": "text/markdown"}')`,
        [name, owner],
      );
      project.objects.set(name, { bytes: Buffer.from('# Stray\n'), contentType: 'text/markdown' });
    }
    await project.ageObjects(2 * 3600 * 1000, [
      ...old,
      bobs,
      stray(ALICE.id, report.id, version),
      stray(ALICE.id, report.id, version, 'pdf'),
    ]);

    await alice.api('/api/shared-library/sync', {});
    await until(
      async () => !(await project.objectNames(`${ALICE.id}/`)).some(name => old.includes(name)),
      'the sweep',
    );
    assert.deepEqual(
      await project.objectNames(`${ALICE.id}/`),
      [
        fresh,
        stray(ALICE.id, report.id, version),
        stray(ALICE.id, report.id, version, 'pdf'),
      ].sort(),
    );
    assert.ok((await project.objectNames(`${BOB.id}/`)).includes(bobs));
    for (const name of old) assert.equal(project.objects.has(name), false);
    assert.deepEqual(await archivedFrom(project, ALICE.id), [...old].sort());
    for (const name of await project.archivedNames(ALICE.id))
      assert.equal(project.objects.has(name), true, name);
    // Bob still reads Alice's live report.
    const md = await fetch(`${bob.base}/api/library/reports/${report.id}/md`);
    assert.equal(md.status, 200);
  });

  it('Scenario: Given a version’s file uploaded over an hour ago and never published, when it is uploaded again, then the project keeps the file as it was, Alice’s sweep moves it to the archive, and once a later publish uploads it again Bob downloads it', async t => {
    const project = await teamProject(t);
    const bob = await teamWorkbench(t, project);
    await signInAsMember(bob, project, BOB);
    const laptop = await installation(t, project, ALICE);
    const report = publishedReport({ id: 'reuploaded-model', version: 'abcdef0123456789abcdef01' });
    const markdown = Buffer.from('# Re-uploaded model\n');
    const folder = `${ALICE.id}/${report.id}/`;
    const name = `${folder}${report.version}/report.md`;
    // As the client uploads (never over an existing file): an unclear publish left it; a later pass
    // uploads it again.
    const upload = () =>
      laptop.session.withToken(token =>
        project.fetchImpl(`${project.url}/storage/v1/object/threatlint-reports/${name}`, {
          method: 'POST',
          headers: {
            apikey: project.key,
            Authorization: `Bearer ${token}`,
            'Content-Type': 'text/markdown',
            'x-upsert': 'false',
          },
          body: markdown,
        }),
      );
    assert.equal((await upload()).status, 200);
    await project.ageObjects(2 * 3600 * 1000, [name]);
    const again = await upload();
    assert.equal(again.ok, false);
    const duplicate = await again.json();
    assert.deepEqual([duplicate.statusCode, duplicate.error], ['409', 'Duplicate']);
    // The refused upload did not make the file new: it is an hour old and unpublished.
    assert.equal(await laptop.repository.sweep(), 1);
    assert.deepEqual(await project.objectNames(folder), []);
    assert.deepEqual(await archivedFrom(project, ALICE.id), [name]);

    // The name is free again: the publish uploads the file anew and records the version.
    const answer = await laptop.repository.upsert(SCOPE, { id: ALICE.id }, report, {
      md: markdown,
    });
    assert.equal(answer.status, 'published');
    assert.deepEqual(await project.objectNames(folder), [name]);
    const md = await fetch(`${bob.base}/api/library/reports/${report.id}/md`);
    assert.equal(md.status, 200);
    assert.equal(await md.text(), markdown.toString());
  });
});
