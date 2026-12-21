'use strict';

/**
 * Feature: a signed-in member's reports are published to the team library (lib/shared-library/
 * publisher.cjs), by the web gateway's own sync (gateway/library-sync.cjs) reading this Workbench's
 * local library in-process. Consent decides whether reports saved before signing in go too, AVIT
 * reviews never do, a saved report goes after a short quiet period, and a Workbench that never
 * listens (the default one requiring server.js builds) does nothing at all.
 *
 * The project is the fake behind integrations.sharedLibrary.fetchImpl (helpers/supabase-fake.cjs).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { startWorkbench, offlineIntegrations } = require('./helpers/workbench.cjs');
const {
  fakeSupabase,
  sealedSessionTokens,
  ALICE,
  BOB,
  CODE,
  PROJECT_ENV,
} = require('./helpers/supabase-fake.cjs');
const { createSharedLibrary } = require('../lib/shared-library/index.cjs');
const { createSharedPublisher } = require('../lib/shared-library/publisher.cjs');
const { unsharedNotice } = require('../lib/shared-library/switch.cjs');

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

async function until(check, what, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await delay(20);
  }
}

async function teamWorkbench(t, { timings = {}, project = fakeSupabase(), fetchImpl } = {}) {
  const harness = await startWorkbench(t, {
    env: { ...PROJECT_ENV, THREATLINT_PROFILE_WORKER: undefined },
    integrations: {
      sharedLibrary: { fetchImpl: fetchImpl || project.fetchImpl, timings },
    },
  });
  return { harness, project };
}

/**
 * The project's fetchImpl, except that a request hold(url, init) picks is held: unanswered until
 * released (it is then answered by the project) or until the client's timeout aborts it. Held
 * requests reach the project (and its calls) only when released.
 */
function holding(project, hold) {
  const held = [];
  const fetchImpl = (url, init = {}) => {
    if (!hold(String(url), init)) return project.fetchImpl(url, init);
    return new Promise((resolve, reject) => {
      held.push({ url: String(url), release: () => resolve(project.fetchImpl(url, init)) });
      init.signal?.addEventListener(
        'abort',
        () =>
          reject(Object.assign(new Error('This operation was aborted'), { name: 'AbortError' })),
        { once: true },
      );
    });
  };
  return { fetchImpl, held };
}

const isPublish = url => url.endsWith('/rest/v1/rpc/threatlint_publish_report');
const isUpload = url => url.includes('/storage/v1/object/threatlint-reports/');

/** Saves a threat model (or an AVIT batch review) in a workspace of its own. */
async function saveReport(harness, title, { avit = false } = {}) {
  const { store, generateReport } = harness.workbench;
  const folder = path.join(harness.root, 'workspaces', title.replace(/\W+/g, '-'));
  fs.mkdirSync(folder, { recursive: true });
  const workspace = store.create(folder, avit);
  if (avit)
    store.sessions.get(workspace).provenance = {
      repository: 'example/web',
      avit: 'AVIT0009999',
    };
  const report = await generateReport(
    avit ? 'appsec-findings-reviewer' : 'appsec-threat-modeler',
    avit ? AVIT_REVIEW : THREAT_MODEL,
    workspace,
    avit ? {} : { title, source: { kind: 'agent-review' } },
  );
  // The next report's timestamp is later, so shareFrom tells them apart.
  await delay(5);
  return report;
}

async function signIn(harness, { shareExisting }) {
  await harness.api('/api/shared-library/code', { email: ALICE.email });
  const verified = await harness.api('/api/shared-library/verify', {
    email: ALICE.email,
    code: CODE,
  });
  assert.equal(verified.status, 200, JSON.stringify(verified.body));
  const consented = await harness.api('/api/shared-library/consent', { shareExisting });
  assert.equal(consented.body.active, true);
}

/** Starts a pass and waits until the status reports one that ended after it was asked for. */
async function passed(harness) {
  const before = (await harness.api('/api/shared-library')).body.lastSync?.at ?? -1;
  await harness.api('/api/shared-library/sync', {});
  return until(async () => {
    const { body } = await harness.api('/api/shared-library');
    return body.lastSync && body.lastSync.at > before ? body.lastSync : null;
  }, 'a pass');
}

/** Starts a pass and waits until the status reports one that published at least `published`. */
async function synced(harness, published) {
  await harness.api('/api/shared-library/sync', {});
  return until(async () => {
    const { body } = await harness.api('/api/shared-library');
    return body.lastSync?.published >= published ? body.lastSync : null;
  }, `a pass that published ${published}`);
}

const publishedIds = project => project.published.map(({ report }) => report.id).sort();

describe('Feature: consent decides which reports are shared', () => {
  it('Scenario: Given a report saved before signing in, when the member shares only new reports, then only the report saved afterwards is published', async t => {
    const { harness, project } = await teamWorkbench(t);
    const before = await saveReport(harness, 'Saved before');
    await signIn(harness, { shareExisting: false });
    const after = await saveReport(harness, 'Saved after');
    const lastSync = await synced(harness, 1);
    assert.deepEqual(publishedIds(project), [after.id]);
    assert.equal(publishedIds(project).includes(before.id), false);
    assert.equal(typeof lastSync.at, 'number');
    assert.deepEqual([lastSync.published, lastSync.refused, lastSync.failed], [1, 0, 0]);
  });

  it('Scenario: Given reports saved before signing in, when the member also shares existing reports, then every report is published with its Markdown and PDF', async t => {
    const { harness, project } = await teamWorkbench(t);
    const first = await saveReport(harness, 'First model');
    const second = await saveReport(harness, 'Second model');
    await signIn(harness, { shareExisting: true });
    await synced(harness, 2);
    assert.deepEqual(publishedIds(project), [first.id, second.id].sort());
    const [published] = project.published;
    const prefix = `${ALICE.id}/${published.report.id}/${published.report.version}/report.`;
    assert.ok(project.objects.has(`${prefix}md`));
    assert.ok(project.objects.has(`${prefix}pdf`));
    assert.equal(
      published.report.title === 'First model' || published.report.title === 'Second model',
      true,
    );
  });

  it('Scenario: Given a report saved before signing in and only new reports shared, when the library is read, then the status, the reports and the findings say one report is not shared; when the member shares it too, then a pass publishes it without a request, the notice is gone and "only new" no longer narrows it', async t => {
    const { harness, project } = await teamWorkbench(t, { timings: { debounceMs: 30 } });
    const before = await saveReport(harness, 'Saved before');
    await signIn(harness, { shareExisting: false });
    const after = await saveReport(harness, 'Saved after');
    await until(() => publishedIds(project).includes(after.id), 'the report saved afterwards');
    assert.equal((await harness.api('/api/shared-library')).body.unshared, 1);
    const listed = await harness.api('/api/library/reports');
    assert.equal(listed.body.notice, unsharedNotice(1));
    assert.deepEqual(
      listed.body.reports.map(item => item.id),
      [after.id],
    );
    assert.equal((await harness.api('/api/library/findings')).body.notice, unsharedNotice(1));

    const widened = await harness.api('/api/shared-library/consent', { shareExisting: true });
    assert.equal(widened.status, 200);
    assert.equal(widened.body.unshared, 0);
    // The widened consent starts a pass itself (the library reads above leave a trailing pass only
    // at the end of their 3 s window).
    await until(
      () => publishedIds(project).includes(before.id),
      'the earlier report, published without a request',
      2000,
    );
    const narrowed = await harness.api('/api/shared-library/consent', { shareExisting: false });
    assert.equal(narrowed.body.unshared, 0, 'an answer never narrows it; only a new sign-in does');
    const again = await harness.api('/api/library/reports');
    assert.equal(again.body.notice, undefined);
    assert.deepEqual(again.body.reports.map(item => item.id).sort(), [before.id, after.id].sort());
  });

  it('Scenario: Given an AVIT batch review and a report, when everything is shared, then the AVIT review is neither published nor listed as unpublished', async t => {
    const { harness, project } = await teamWorkbench(t);
    const avit = await saveReport(harness, 'AVIT review', { avit: true });
    const report = await saveReport(harness, 'Shared model');
    await signIn(harness, { shareExisting: true });
    await synced(harness, 1);
    assert.deepEqual(publishedIds(project), [report.id]);
    assert.equal(publishedIds(project).includes(avit.id), false);
    const listed = await harness.api('/api/library/reports');
    assert.deepEqual(listed.body.unpublished, []);
    assert.deepEqual(
      listed.body.reports.map(item => item.id),
      [report.id],
    );
  });

  it('Scenario: Given a report saved before Bob signed in here, when Alice signs in and shares only new reports, then the store is restricted, nothing counts as waiting to be shared and no notice offers it, and the report is never published', async t => {
    const { harness, project } = await teamWorkbench(t, { timings: { debounceMs: 30 } });
    const before = await saveReport(harness, 'Saved before anyone signed in');
    await harness.api('/api/shared-library/code', { email: BOB.email });
    await harness.api('/api/shared-library/verify', { email: BOB.email, code: CODE });
    await harness.api('/api/shared-library/consent', { shareExisting: false });
    await harness.api('/api/shared-library/sign-out', {});
    await signIn(harness, { shareExisting: false });
    const status = (await harness.api('/api/shared-library')).body;
    assert.equal(status.active, true);
    assert.equal(status.restricted, true);
    assert.equal(status.unshared, 0, 'the earlier report can never be shared from this store');
    const after = await saveReport(harness, 'Saved by Alice');
    await until(() => publishedIds(project).includes(after.id), 'her new report');
    const listed = await harness.api('/api/library/reports');
    assert.equal(listed.body.notice, undefined);
    assert.equal(publishedIds(project).includes(before.id), false);
  });
});

describe('Feature: a saved report is published after a quiet period', () => {
  it('Scenario: Given an active member, when a report is saved, then it is published without a request', async t => {
    const { harness, project } = await teamWorkbench(t, { timings: { debounceMs: 30 } });
    await signIn(harness, { shareExisting: false });
    const report = await saveReport(harness, 'Saved while signed in');
    await until(() => publishedIds(project).includes(report.id), 'the debounced pass');
  });

  it('Scenario: Given a member who is signed out, when a report is saved, then nothing is published and the project is not called', async t => {
    const { harness, project } = await teamWorkbench(t, { timings: { debounceMs: 10 } });
    await saveReport(harness, 'Saved while signed out');
    await delay(100);
    assert.deepEqual(project.published, []);
    assert.deepEqual(project.calls, []);
  });
});

describe('Feature: one report whose own publish fails does not hold up the others', () => {
  it('Scenario: Given two reports where the first one’s publish never answers in time, when passes run, then the second is published by the first pass and after two passes the first is listed as not published yet', async t => {
    const project = fakeSupabase();
    let slow = null;
    const { fetchImpl } = holding(
      project,
      (url, init) => isPublish(url) && slow && JSON.parse(init.body).p_report.id === slow.id,
    );
    const { harness } = await teamWorkbench(t, {
      project,
      fetchImpl,
      timings: { requestMs: 100, debounceMs: 600_000 },
    });
    slow = await saveReport(harness, 'Large import');
    const small = await saveReport(harness, 'Small model');
    await signIn(harness, { shareExisting: true });
    const first = await passed(harness);
    assert.deepEqual([first.published, first.failed], [1, 1]);
    assert.deepEqual(publishedIds(project), [small.id]);
    assert.deepEqual((await harness.api('/api/library/reports')).body.unpublished, []);
    const second = await passed(harness);
    assert.deepEqual([second.published, second.failed], [0, 1]);
    const listed = await harness.api('/api/library/reports');
    assert.deepEqual(listed.body.unpublished, [
      {
        id: slow.id,
        title: 'Large import',
        reason:
          'Not published yet: the shared library database did not answer in time. The library tries again later.',
      },
    ]);
  });
});

describe('Feature: a change made during a pass is published by the catch-up', () => {
  it('Scenario: Given a pass whose upload is slow, when another report is saved while it runs, then that report is published without waiting for the interval', async t => {
    const project = fakeSupabase();
    let holdNext = false;
    const { fetchImpl, held } = holding(project, url => {
      if (!holdNext || !isUpload(url)) return false;
      holdNext = false;
      return true;
    });
    const { harness } = await teamWorkbench(t, {
      project,
      fetchImpl,
      timings: { debounceMs: 30, intervalMs: 3_600_000 },
    });
    await signIn(harness, { shareExisting: false });
    holdNext = true;
    const first = await saveReport(harness, 'First while signed in');
    await until(() => held.length === 1, 'the first upload');
    const second = await saveReport(harness, 'Saved during the pass');
    // Its debounce joins the catch-up in flight.
    await delay(100);
    held[0].release();
    await until(
      () => publishedIds(project).includes(second.id),
      'the report saved during the pass',
      3000,
    );
    assert.ok(publishedIds(project).includes(first.id));
  });

  it('Scenario: Given a Sync now whose catch-up is sweeping unused files, when another report is saved and Sync now is asked again, then that report is published once the sweep ends', async t => {
    const project = fakeSupabase();
    let holdSweep = false;
    const { fetchImpl, held } = holding(project, url => {
      const sweep = holdSweep && url.endsWith('/rest/v1/rpc/threatlint_stale_objects');
      if (sweep) holdSweep = false;
      return sweep;
    });
    const { harness } = await teamWorkbench(t, {
      project,
      fetchImpl,
      timings: { debounceMs: 600_000, intervalMs: 3_600_000, sweepMs: 0 },
    });
    await signIn(harness, { shareExisting: false });
    const first = await saveReport(harness, 'Published before the sweep');
    holdSweep = true;
    await harness.api('/api/shared-library/sync', {});
    await until(() => held.length === 1, 'the sweep');
    assert.deepEqual(publishedIds(project), [first.id]);

    const second = await saveReport(harness, 'Saved during the sweep');
    // This Sync now joins the catch-up in flight, whose passes ended before the report was saved.
    await harness.api('/api/shared-library/sync', {});
    held[0].release();
    await until(
      () => publishedIds(project).includes(second.id),
      'the report saved during the sweep',
      3000,
    );
    assert.deepEqual(publishedIds(project), [first.id, second.id].sort());
  });
});

describe('Feature: the publisher keeps to the member and to its own timing', () => {
  it('Scenario: Given an active member whom the owner removes, when the membership is re-read at its interval, then publishing stops before any publish call', async t => {
    const { harness, project } = await teamWorkbench(t, {
      timings: { debounceMs: 600_000, intervalMs: 40, membershipMs: 0 },
    });
    await signIn(harness, { shareExisting: false });
    project.members.delete(ALICE.id);
    await saveReport(harness, 'After removal');
    const status = await until(async () => {
      const { body } = await harness.api('/api/shared-library');
      return body.state === 'not_member' ? body : null;
    }, 'the membership re-read');
    assert.equal(status.active, false);
    await delay(150);
    assert.equal(project.calls.includes('rpc:threatlint_publish_report'), false);
    assert.deepEqual(project.published, []);
  });

  it('Scenario: Given a sweep of unused files in flight, when a library read asks for a report the library lacks, then its pass waits for the sweep to finish', async t => {
    const project = fakeSupabase();
    const events = [];
    let holdSweep = false;
    const { fetchImpl, held } = holding(project, url => {
      const sweep = holdSweep && url.endsWith('/rest/v1/rpc/threatlint_stale_objects');
      if (sweep) holdSweep = false;
      return sweep;
    });
    const traced = async (url, init) => {
      const name = /\/rpc\/([a-z_]+)$/.exec(String(url))?.[1];
      if (name) events.push(`start ${name}`);
      const answer = await fetchImpl(url, init);
      if (name) events.push(`end ${name}`);
      return answer;
    };
    const { harness } = await teamWorkbench(t, {
      project,
      fetchImpl: traced,
      timings: { debounceMs: 600_000, sweepMs: 0 },
    });
    await signIn(harness, { shareExisting: false });
    holdSweep = true;
    await harness.api('/api/shared-library/sync', {});
    await until(() => held.length === 1, 'the sweep');
    events.length = 0;
    const read = harness.api('/api/library/findings?report=not-published-yet');
    await delay(150);
    assert.deepEqual(events, [], 'no pass runs beside the sweep');
    held[0].release();
    assert.equal((await read).status, 200);
    assert.deepEqual(events.slice(0, 3), [
      'end threatlint_stale_objects',
      'start threatlint_my_versions',
      'end threatlint_my_versions',
    ]);
  });

  it('Scenario: Given a pass in flight, when the Workbench closes, then close resolves within its wait and nothing more is asked of the project once that pass ends', async t => {
    const project = fakeSupabase();
    const { fetchImpl, held } = holding(project, url => isPublish(url));
    const { harness } = await teamWorkbench(t, {
      project,
      fetchImpl,
      timings: { debounceMs: 600_000, closeWaitMs: 200, requestMs: 10_000 },
    });
    await signIn(harness, { shareExisting: false });
    await saveReport(harness, 'Pending model');
    await saveReport(harness, 'Next model');
    await harness.api('/api/shared-library/sync', {});
    await until(() => held.length === 1, 'the first publish');
    const started = Date.now();
    await harness.workbench.close();
    assert.ok(Date.now() - started < 3000, 'close() waited at most its bound');
    const calls = project.calls.length;
    held[0].release();
    await delay(200);
    assert.deepEqual(project.calls.slice(calls), ['rpc:threatlint_publish_report']);
  });
});

/**
 * A publisher over a stand-in session that is signed in without a library membership (member() is
 * null, so it is never active), with membership as its status says, and a fake clock: the interval
 * is node:test's mocked setInterval and now() the test's own. Counts the session's status reads
 * (every interval reads it, so they prove the interval ran) and its membership checks.
 */
function signedInWithoutMember(t, { membership }) {
  t.mock.timers.enable({ apis: ['setInterval'] });
  let clock = 1_765_700_000_000;
  const counts = { status: 0, checkMembership: 0 };
  const session = {
    status() {
      counts.status++;
      return {
        state: 'signed_in',
        active: false,
        ...(membership === undefined ? {} : { membership }),
      };
    },
    member: () => null,
    load: async () => {},
    checkMembership: async () => {
      counts.checkMembership++;
      return null;
    },
    onChange: () => () => {},
    shareFrom: () => null,
    origin: () => '00000000-0000-4000-8000-000000000000',
  };
  const timings = { intervalMs: 60_000, membershipMs: 600_000, debounceMs: 600_000 };
  const publisher = createSharedPublisher({
    session,
    repository: { upsert: async () => {}, versions: async () => [] },
    localLibrary: { manifest: () => ({ reports: [] }) },
    now: () => clock,
    log: () => {},
    timings,
  });
  t.after(() => publisher.close());
  /** One interval on the fake clock, then the work it started. */
  async function interval() {
    const before = counts.status;
    clock += timings.intervalMs;
    t.mock.timers.tick(timings.intervalMs);
    for (let turn = 0; turn < 3; turn++) await new Promise(resolve => setImmediate(resolve));
    assert.ok(counts.status > before, 'the interval ran');
  }
  return { publisher, counts, timings, interval, advance: ms => (clock += ms) };
}

describe('Feature: a membership that does not apply is not waited for at every interval', () => {
  it('Scenario: Given a GitHub sign-in on a 0004 project (membership none), when three intervals pass, then the membership is checked only at start, and again once its period has passed', async t => {
    const { publisher, counts, timings, interval, advance } = signedInWithoutMember(t, {
      membership: 'none',
    });
    await publisher.start();
    assert.equal(counts.checkMembership, 1, 'start checks once');
    for (let pass = 0; pass < 3; pass++) await interval();
    assert.equal(counts.checkMembership, 1, 'no interval asked again within the period');
    advance(timings.membershipMs - 3 * timings.intervalMs);
    await interval();
    assert.equal(counts.checkMembership, 2, 'the period has passed');
    await publisher.close();
  });

  it('Scenario: Given a sign-in whose membership is not known yet (no membership field), when three intervals pass, then the membership is checked at every one', async t => {
    const { publisher, counts, interval } = signedInWithoutMember(t, { membership: undefined });
    await publisher.start();
    assert.equal(counts.checkMembership, 1);
    for (let pass = 0; pass < 3; pass++) await interval();
    assert.equal(counts.checkMembership, 4);
    await publisher.close();
  });
});

/** The shared library alone, as server.js builds it, over a stand-in local library with no reports. */
function sharedAlone(t, { fetchImpl, timings = {}, scanImports = null, storageDir, now }) {
  const directory = storageDir || fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-shared-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const empty = { reports: [], total: 0, offset: 0, limit: 50, unpublished: [] };
  const localLibrary = {
    manifest: () => ({ reports: [] }),
    list: () => empty,
    findings: () => ({ findings: [], total: 0, offset: 0, limit: 50 }),
    facets: () => ({}),
    holds: () => false,
  };
  const logs = [];
  const shared = createSharedLibrary({
    storageDir: directory,
    localLibrary,
    scanImports,
    integrations: { sharedLibrary: { fetchImpl, timings, ...(now ? { now } : {}) } },
    env: { ...PROJECT_ENV },
    log: line => logs.push(line),
  });
  t.after(() => shared.close());
  return { shared, storageDir: directory, logs };
}

/**
 * A publisher over a stand-in session whose member Alice is active with her consent narrowed to
 * SIGNED_IN (a sign-in after an earlier answer), a stand-in local library holding reports ({ id,
 * createdAt (ms after SIGNED_IN), version }) whose manifest honours since and also as
 * lib/report-library.cjs does, and a stand-in team library holding held (id -> version, or
 * 'deleted'). Every call is recorded in order: versions, manifest (with the ids it listed) and the
 * publish of each listed report (the local library answers 404 for it, so library-sync counts it
 * unchanged and goes on).
 */
function narrowedMember(t, { reports, held, restricted = false, manifestFails = 0 }) {
  const SIGNED_IN = 1_765_700_000_000;
  const calls = [];
  let failing = manifestFails;
  const session = {
    status: () => ({ state: 'signed_in', active: true, restricted }),
    member: () => ({ id: ALICE.id, name: 'Alice', email: ALICE.email }),
    load: async () => {},
    checkMembership: async () => null,
    onChange: () => () => {},
    shareFrom: () => SIGNED_IN,
    origin: () => '00000000-0000-4000-8000-000000000000',
  };
  const local = reports.map(report => ({ ...report, createdAt: SIGNED_IN + report.createdAt }));
  const publisher = createSharedPublisher({
    session,
    repository: {
      versions: async (_scope, ownerId) => {
        assert.equal(ownerId, ALICE.id);
        calls.push('versions');
        return new Map(Object.entries(held));
      },
      upsert: async () => assert.fail('the local library answers no report'),
      sweep: async () => 0,
    },
    localLibrary: {
      manifest({ since = null, also = null } = {}) {
        if (failing > 0) {
          failing--;
          calls.push('manifest failed');
          throw new Error('the report library could not be read');
        }
        const listed = local
          .filter(report => since === null || report.createdAt >= since || also?.has(report.id))
          .map(report => ({ id: report.id, version: report.version, title: report.id }));
        calls.push(`manifest ${listed.map(report => report.id).join(' ')}`);
        return { reports: listed };
      },
      published: id => {
        calls.push(`publish ${id}`);
        throw Object.assign(new Error('gone'), { status: 404 });
      },
      countBefore: (since, { except = null } = {}) =>
        local.filter(report => report.createdAt < since && !except?.has(report.id)).length,
    },
    now: () => SIGNED_IN + 60_000,
    log: () => {},
    timings: { debounceMs: 3_600_000, intervalMs: 3_600_000, sweepMs: 3_600_000 },
  });
  t.after(() => publisher.close());
  return { publisher, calls };
}

describe('Feature: a report the member shared keeps being published after a new sign-in', () => {
  const REPORTS = [
    // Shared before she signed in again; its PDF was made since, so it has a new version.
    { id: 'shared-earlier', createdAt: -3000, version: 'v2' },
    // Shared, then deleted from the team library by her.
    { id: 'deleted-earlier', createdAt: -2000, version: 'v1' },
    // Saved while she was signed out: never shared.
    { id: 'never-shared', createdAt: -1000, version: 'v1' },
    { id: 'saved-since', createdAt: 1000, version: 'v1' },
  ];
  const HELD = { 'shared-earlier': 'v1', 'deleted-earlier': 'deleted' };

  for (const restricted of [false, true])
    it(`Scenario: Given reports saved before Alice signed in again, one in the team library in an older version and one she deleted there, on a store ${restricted ? 'someone else has used' : 'only she has used'}, when the first pass after a launch runs, then her versions are read once, before the manifest, which lists the one she shared with the new one, and never the report she did not share`, async t => {
      const { publisher, calls } = narrowedMember(t, { reports: REPORTS, held: HELD, restricted });
      await publisher.start();
      await publisher.syncNow();
      // The pass takes the read made for its manifest as its own: the team library is asked once,
      // as a pass always did.
      assert.deepEqual(calls, [
        'versions',
        'manifest shared-earlier deleted-earlier saved-since',
        'publish shared-earlier',
        'publish saved-since',
      ]);
      assert.equal(publisher.unshared(), restricted ? 0 : 1, 'only the report never shared waits');
      calls.length = 0;
      await publisher.syncNow();
      assert.deepEqual(
        calls.slice(0, 2),
        ['manifest shared-earlier deleted-earlier saved-since', 'versions'],
        'what the library holds is known now: no read before the manifest',
      );
    });

  it('Scenario: Given the first pass read her versions for its manifest and then could not read the manifest, when the next pass runs, then it reads her versions again itself, after its manifest', async t => {
    const { publisher, calls } = narrowedMember(t, {
      reports: REPORTS,
      held: HELD,
      manifestFails: 1,
    });
    await publisher.start();
    await publisher.syncNow();
    assert.deepEqual(calls, ['versions', 'manifest failed']);
    calls.length = 0;
    await publisher.syncNow();
    assert.deepEqual(calls.slice(0, 2), [
      'manifest shared-earlier deleted-earlier saved-since',
      'versions',
    ]);
  });

  it('Scenario: Given no report saved here before her latest sign-in, when a pass runs, then her versions are read once, after the manifest, as before', async t => {
    const { publisher, calls } = narrowedMember(t, {
      reports: [{ id: 'saved-since', createdAt: 1000, version: 'v1' }],
      held: {},
    });
    await publisher.start();
    await publisher.syncNow();
    assert.deepEqual(calls, ['manifest saved-since', 'versions', 'publish saved-since']);
  });
});

describe('Feature: the shared library’s own wiring', () => {
  it('Scenario: Given an active member, when a scan import reports a change, then a pass runs', async t => {
    const project = fakeSupabase();
    const listeners = new Set();
    const scanImports = {
      subscribe: listener => {
        listeners.add(listener);
        return () => listeners.delete(listener);
      },
    };
    const { shared } = sharedAlone(t, {
      fetchImpl: project.fetchImpl,
      scanImports,
      timings: { debounceMs: 20, intervalMs: 3_600_000 },
    });
    await shared.start();
    await shared.requestCode(ALICE.email);
    await shared.verifyCode(ALICE.email, CODE);
    await shared.consent(false);
    const passes = () => project.calls.filter(call => call === 'rpc:threatlint_my_versions').length;
    await until(() => passes() === 1, 'the pass of becoming active');
    await delay(60);
    assert.equal(passes(), 1);
    for (const listener of listeners) listener({ type: 'scan-import', status: 'saved' });
    await until(() => passes() === 2, 'the pass after the scan import');
    await shared.close();
    assert.equal(listeners.size, 0, 'close unsubscribes');
  });

  it('Scenario: Given a saved sign-in whose access token has expired, when the Workbench closes while start’s refresh is in flight, then close resolves only after the rotated token is saved, and nothing is written after it', async t => {
    const project = fakeSupabase();
    const signedIn = await project.fetchImpl(`${project.url}/auth/v1/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'email', email: ALICE.email, token: CODE }),
    });
    const tokens = await signedIn.json();
    const storageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-shared-'));
    const file = path.join(storageDir, 'shared-library.json');
    const host = new URL(project.url).host;
    fs.writeFileSync(
      file,
      `${JSON.stringify({
        version: 1,
        project: host,
        consent: { [`${host}|${ALICE.id}`]: 0 },
        session: {
          protection: 'file',
          email: ALICE.email,
          userId: ALICE.id,
          refreshToken: tokens.refresh_token,
          accessToken: tokens.access_token,
          expiresAt: 0,
          member: { name: ALICE.name, email: ALICE.email },
        },
      })}\n`,
    );
    const { fetchImpl, held } = holding(project, url => url.includes('/auth/v1/token'));
    const { shared } = sharedAlone(t, {
      fetchImpl,
      storageDir,
      timings: { debounceMs: 600_000 },
    });
    const starting = shared.start();
    await until(() => held.length === 1, 'the refresh at start');
    let closed = false;
    const closing = shared.close().then(() => {
      closed = true;
    });
    await delay(100);
    assert.equal(closed, false, 'close waits for the refresh in flight');
    held[0].release();
    await closing;
    // The legacy plain pair was stored again sealed at load; the rotated one is sealed too.
    const { refreshToken } = sealedSessionTokens(file, host);
    assert.notEqual(refreshToken, tokens.refresh_token, 'the rotated token is saved');
    assert.equal(project.refreshTokens.has(refreshToken), true);
    fs.rmSync(storageDir, { recursive: true, force: true });
    await starting;
    await delay(200);
    assert.equal(fs.existsSync(storageDir), false, 'nothing recreated the folder after close');
  });
});

describe('Feature: closing waits for a refresh a read started', () => {
  it('Scenario: Given a member whose access token expires after start, when a download refreshes it and the Workbench closes meanwhile, then close resolves only after the rotated token is saved', async t => {
    const project = fakeSupabase();
    const signedIn = await project.fetchImpl(`${project.url}/auth/v1/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'email', email: ALICE.email, token: CODE }),
    });
    const tokens = await signedIn.json();
    const storageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-shared-'));
    const file = path.join(storageDir, 'shared-library.json');
    const host = new URL(project.url).host;
    let clock = Date.now();
    fs.writeFileSync(
      file,
      `${JSON.stringify({
        version: 1,
        project: host,
        consent: { [`${host}|${ALICE.id}`]: 0 },
        session: {
          protection: 'file',
          email: ALICE.email,
          userId: ALICE.id,
          refreshToken: tokens.refresh_token,
          accessToken: tokens.access_token,
          expiresAt: clock + 3_600_000,
          member: { name: ALICE.name, email: ALICE.email },
        },
      })}\n`,
    );
    // Only the download's refresh is held: a second refresh is not part of this scenario.
    const { fetchImpl, held } = holding(
      project,
      url => url.includes('/auth/v1/token') && held.length === 0,
    );
    const { shared } = sharedAlone(t, {
      fetchImpl,
      storageDir,
      now: () => clock,
      timings: { debounceMs: 600_000 },
    });
    await shared.start();
    assert.equal(held.length, 0, 'the token was still valid at start');
    // Two hours on: the download's first call refreshes the token, outside any publish pass.
    clock += 7_200_000;
    const download = shared.library
      .file('a1b2c3d4-0000-4000-8000-000000000001', 'md')
      .catch(error => error);
    await until(() => held.length === 1, 'the refresh the download started');
    let closed = false;
    const closing = shared.close().then(() => {
      closed = true;
    });
    await delay(100);
    assert.equal(closed, false, 'close waits for the refresh in flight');
    held[0].release();
    await closing;
    // The legacy plain pair was stored again sealed at load; the rotated one is sealed too.
    const { refreshToken } = sealedSessionTokens(file, host);
    assert.notEqual(refreshToken, tokens.refresh_token, 'the rotated token is saved');
    assert.equal(project.refreshTokens.has(refreshToken), true);
    await download;
  });
});

describe('Feature: a Workbench that never listens stays inert', () => {
  it('Scenario: Given a configured project and a saved sign-in, when a Workbench is built but never listens, then it reads no sign-in, starts no timer and calls nothing', async t => {
    // A listening harness owns the private home and environment; the inert Workbench is a second one.
    const { harness } = await teamWorkbench(t);
    const project = fakeSupabase();
    const storageDir = path.join(harness.root, 'inert');
    fs.mkdirSync(storageDir);
    const file = path.join(storageDir, 'shared-library.json');
    // A sign-in to another project: reading it would discard it and rewrite the file.
    const saved = `${JSON.stringify({
      version: 1,
      project: 'elsewhere.example',
      session: {
        protection: 'file',
        email: ALICE.email,
        userId: ALICE.id,
        refreshToken: 'saved-refresh',
        accessToken: 'saved-access',
        expiresAt: 0,
      },
    })}\n`;
    fs.writeFileSync(file, saved);
    const timers = [];
    const original = { setTimeout: globalThis.setTimeout, setInterval: globalThis.setInterval };
    for (const name of Object.keys(original))
      globalThis[name] = (...args) => {
        const stack = new Error().stack || '';
        if (/shared-library|library-sync/.test(stack)) timers.push(name);
        return original[name](...args);
      };
    let inert;
    try {
      const { createWorkbench } = require('../server.js');
      inert = createWorkbench({
        storageDir,
        runProvider: async () => '',
        integrations: offlineIntegrations({ sharedLibrary: { fetchImpl: project.fetchImpl } }),
      });
      inert.store.save();
      await delay(50);
    } finally {
      Object.assign(globalThis, original);
    }
    try {
      assert.equal(inert.server.listening, false);
      assert.deepEqual(timers, []);
      assert.deepEqual(project.calls, []);
      // The file of another project was not rewritten: the session was never even read.
      assert.equal(fs.readFileSync(file, 'utf8'), saved);
    } finally {
      await inert.close();
    }
  });
});
