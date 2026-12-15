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
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { startWorkbench, offlineIntegrations } = require('./helpers/workbench.cjs');
const { fakeSupabase, ALICE, CODE, PROJECT_ENV } = require('./helpers/supabase-fake.cjs');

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

async function teamWorkbench(t, { timings = {} } = {}) {
  const project = fakeSupabase();
  const harness = await startWorkbench(t, {
    env: { ...PROJECT_ENV, THREATLINT_PROFILE_WORKER: undefined },
    integrations: { sharedLibrary: { fetchImpl: project.fetchImpl, timings } },
  });
  return { harness, project };
}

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
    avit ? 'appsec-fp-reviewer' : 'appsec-threat-modeler',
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
