'use strict';

/**
 * Feature: another person signing in on this computer never publishes the reports someone else
 * saved here (the team library's sharing rule: web/lib/shared-library/sharing-rule.cjs, enforced by
 * session.cjs and publisher.cjs in the email and the GitHub sign-in alike).
 *
 * The email sign-in runs against the fake project of helpers/supabase-fake.cjs: through a listening
 * Workbench where a report really is published or not, else through the shared library alone
 * (createSharedLibrary, as server.js builds it) over a stand-in local library. The GitHub sign-in
 * runs against the local stub of helpers/supabase-auth-stub.cjs, with the session and the publisher
 * made directly, as the Workbench's GitHub routes will drive them. No scenario reaches the network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { startWorkbench, offlineIntegrations } = require('./helpers/workbench.cjs');
const { migrateDesktopStores } = require('../desktop/store-migration.cjs');
const { fakeSupabase, ALICE, BOB, CODE, PROJECT_ENV } = require('./helpers/supabase-fake.cjs');
const {
  startSupabaseAuthStub,
  OCTOCAT,
  ALICE_GITHUB,
  HOST,
} = require('./helpers/supabase-auth-stub.cjs');
const { createSharedLibrary } = require('../lib/shared-library/index.cjs');
const {
  createSharedSession,
  TEXTS,
  NOTICES,
  PAUSED_CONSENT,
} = require('../lib/shared-library/session.cjs');
const { createSharedPublisher } = require('../lib/shared-library/publisher.cjs');
const { createSupabaseClient } = require('../lib/shared-library/client.cjs');
const { callbackQuery } = require('../lib/shared-library/github-sign-in.cjs');
const {
  legacyProfileId,
  adoptedProfile,
  UNKNOWN_PROFILE,
} = require('../lib/shared-library/legacy-profile.cjs');
const { unsharedNotice } = require('../lib/shared-library/switch.cjs');
const {
  FILE: PEOPLE_FILE,
  MAX_PEOPLE,
  REASONS,
  entriesOf,
  readPeople,
  writePeople,
  applySharingRule,
} = require('../lib/shared-library/sharing-rule.cjs');

const REFUSED = Object.freeze({
  status: 409,
  code: 'earlier_reports_not_yours',
  error:
    'Reports saved on this computer before you signed in stay on this computer, because someone else has used Threatlint here.',
});
/** Another person of this project: a user id no fixture signs in with. */
const CAROL_ID = '44444444-4444-4444-8444-444444444444';
const START = 1_765_700_000_000;
const PORT = 41234;

const THREAT_MODEL = `# Threat model

## EXECUTIVE SUMMARY
One finding.

### [TM-001] SQL injection in order search
- Severity: HIGH
- Confidence: CONFIRMED
Evidence: app/orders.py:42
Proposed fix: parameterize the query.
`;

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-sharing-rule-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const peopleFile = storageDir => path.join(storageDir, PEOPLE_FILE);
/** A user id of this project for person n (never one of the fixtures'). */
const someone = n => `user:55555555-5555-4555-8555-${String(n).padStart(12, '0')}`;

async function until(check, what, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await delay(20);
  }
}

async function rejection(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail('expected a refusal');
}

describe('Feature: the people file records who has used this store', () => {
  it('Scenario: Given a GitHub and an email sign-in, when their entries are written, then the file is version 1 at mode 0600, read back as written, and no temporary file is left', t => {
    const storageDir = path.join(temporary(t), 'store');
    assert.deepEqual(entriesOf({ userId: OCTOCAT.userId, githubId: OCTOCAT.githubId }), [
      'github:583231',
      `user:${OCTOCAT.userId}`,
    ]);
    assert.deepEqual(entriesOf({ userId: ALICE.id.toUpperCase(), githubId: null }), [
      `user:${ALICE.id}`,
    ]);
    const people = [...entriesOf(OCTOCAT), `user:${ALICE.id}`];
    writePeople(storageDir, { people, restricted: false });
    assert.deepEqual(readJson(peopleFile(storageDir)), { version: 1, people, restricted: false });
    assert.deepEqual(readPeople(storageDir), {
      people,
      restricted: false,
      adoptedFrom: null,
      readable: true,
    });
    assert.deepEqual(fs.readdirSync(storageDir), [PEOPLE_FILE]);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(peopleFile(storageDir)).mode & 0o777, 0o600);
      assert.equal(fs.statSync(storageDir).mode & 0o777, 0o700);
    }
  });

  it('Scenario: Given no file, when it is read, then nobody has used the store and it is not restricted', t => {
    assert.deepEqual(readPeople(temporary(t)), {
      people: [],
      restricted: false,
      adoptedFrom: null,
      readable: true,
    });
  });

  it('Scenario: Given the folder an adopted store came from, when it is written, then it is kept and read back; "unknown" names no folder and is never written', t => {
    const storageDir = temporary(t);
    const folder = legacyProfileId(OCTOCAT.githubId);
    writePeople(storageDir, { people: [], restricted: false, adoptedFrom: folder });
    assert.deepEqual(readJson(peopleFile(storageDir)), {
      version: 1,
      people: [],
      restricted: false,
      adoptedFrom: folder,
    });
    assert.deepEqual(readPeople(storageDir), {
      people: [],
      restricted: false,
      adoptedFrom: folder,
      readable: true,
    });
    writePeople(storageDir, { people: [], restricted: true, adoptedFrom: UNKNOWN_PROFILE });
    assert.deepEqual(readJson(peopleFile(storageDir)), {
      version: 1,
      people: [],
      restricted: true,
    });
  });

  it('Scenario: Given content this build cannot read fully, when it is read, then the store is restricted, keeping the entries it can read', t => {
    const storageDir = temporary(t);
    const valid = 'github:583231';
    for (const [content, people] of [
      ['{not json', []],
      ['[]', []],
      [JSON.stringify({ version: 2, people: [valid], restricted: false }), [valid]],
      [JSON.stringify({ version: 1, people: 'github:583231', restricted: false }), []],
      [
        JSON.stringify({
          version: 1,
          people: [valid, 'email:alice@example.com'],
          restricted: false,
        }),
        [valid],
      ],
      [JSON.stringify({ version: 1, people: [valid, 42], restricted: false }), [valid]],
      [JSON.stringify({ version: 1, people: [valid] }), [valid]],
      [JSON.stringify({ version: 1, people: [valid], restricted: 'no' }), [valid]],
      [
        JSON.stringify({ version: 1, people: [valid], restricted: false, adoptedFrom: 'unknown' }),
        [valid],
      ],
      [
        JSON.stringify({
          version: 1,
          people: [valid],
          restricted: false,
          adoptedFrom: 'A'.repeat(32),
        }),
        [valid],
      ],
      [
        JSON.stringify({
          version: 1,
          people: Array.from({ length: MAX_PEOPLE + 1 }, (_, n) => someone(n)),
          restricted: false,
        }),
        Array.from({ length: MAX_PEOPLE }, (_, n) => someone(n)),
      ],
    ]) {
      fs.writeFileSync(peopleFile(storageDir), content);
      assert.deepEqual(
        readPeople(storageDir),
        { people, restricted: true, adoptedFrom: null, readable: true },
        content,
      );
    }
  });

  it('Scenario: Given a file that cannot be read at all, when it is read, then it says nothing and is marked as not to be written over (the session restricts the store while that lasts)', t => {
    const storageDir = temporary(t);
    fs.mkdirSync(peopleFile(storageDir));
    assert.deepEqual(readPeople(storageDir), {
      people: [],
      restricted: false,
      adoptedFrom: null,
      readable: false,
    });
  });
});

describe('Feature: the rule decides when a store is restricted, for good', () => {
  const octocat = { userId: OCTOCAT.userId, githubId: OCTOCAT.githubId };
  const alice = { userId: ALICE_GITHUB.userId, githubId: ALICE_GITHUB.githubId };
  const empty = { people: [], restricted: false, adoptedFrom: null };

  it('Scenario: Given the store’s first sign-in or the same person again, when the rule is applied, then the person is listed once and the store is not restricted', () => {
    const first = applySharingRule(empty, { person: octocat, record: true });
    assert.deepEqual(first, {
      people: entriesOf(octocat),
      restricted: false,
      adoptedFrom: null,
      reasons: [],
    });
    const again = applySharingRule(first, { person: octocat, record: true });
    assert.deepEqual(again, first);
    const ownConsent = applySharingRule(first, {
      person: octocat,
      otherUsers: [OCTOCAT.userId.toUpperCase()],
    });
    assert.deepEqual(ownConsent, first, 'their own consent key is not someone else’s');
  });

  it('Scenario: Given each way someone else has used the store, when the rule is applied, then it is restricted with that reason', () => {
    const octocatHere = applySharingRule(empty, { person: octocat, record: true });
    for (const [what, current, options, reasons] of [
      [
        '(a) another person in the people file',
        octocatHere,
        { person: alice, record: true },
        [REASONS.anotherPerson],
      ],
      [
        '(a) at a consent answer',
        octocatHere,
        { person: alice, record: false },
        [REASONS.anotherPerson],
      ],
      [
        '(a) an email sign-in of a linked member, whose GitHub account is not known',
        applySharingRule(empty, { person: alice, record: true }),
        { person: { userId: alice.userId, githubId: null }, record: true },
        [REASONS.anotherPerson],
      ],
      [
        '(b) another user of this project in the sign-in file',
        empty,
        { person: alice, otherUsers: [CAROL_ID], record: true },
        [REASONS.anotherUser],
      ],
      [
        '(c) an adopted store and an email sign-in',
        empty,
        {
          person: { userId: ALICE.id, githubId: null },
          adoptedFrom: legacyProfileId(OCTOCAT.githubId),
          record: true,
        },
        [REASONS.adopted],
      ],
      [
        '(c) an adopted store of another GitHub account',
        empty,
        { person: alice, adoptedFrom: legacyProfileId(OCTOCAT.githubId), record: true },
        [REASONS.adopted],
      ],
      [
        '(b) a replaced sign-in of another person, listed so it is not forgotten',
        empty,
        { person: alice, otherUsers: [OCTOCAT.userId], others: entriesOf(octocat), record: true },
        [REASONS.anotherPerson, REASONS.anotherUser],
      ],
      [
        '(c) a store adopted from a folder whose id is not known, even for a GitHub sign-in',
        empty,
        { person: alice, adoptedFrom: UNKNOWN_PROFILE, record: true },
        [REASONS.adopted],
      ],
      [
        '(d) one person more than the file lists',
        {
          people: Array.from({ length: MAX_PEOPLE - 1 }, (_, n) => someone(n)),
          restricted: false,
        },
        { person: alice, record: true },
        [REASONS.anotherPerson, REASONS.tooMany],
      ],
    ]) {
      const next = applySharingRule(current, options);
      assert.equal(next.restricted, true, what);
      assert.deepEqual(next.reasons, reasons, what);
      assert.ok(next.people.length <= MAX_PEOPLE, what);
    }
  });

  it('Scenario: Given a linked member’s GitHub sign-in this store keeps, when she signs in with a code, then her GitHub entry is hers (rule a), but on an adopted store an email sign-in is still refused (rule c)', () => {
    const githubHere = applySharingRule(empty, { person: alice, record: true });
    const byEmail = { userId: alice.userId, githubId: null, linkedGitHubId: alice.githubId };
    assert.deepEqual(applySharingRule(githubHere, { person: byEmail, record: true }), {
      ...githubHere,
      reasons: [],
    });
    const adopted = applySharingRule(githubHere, {
      person: byEmail,
      adoptedFrom: legacyProfileId(alice.githubId),
      record: true,
    });
    assert.deepEqual(adopted.reasons, [REASONS.adopted]);
    const someoneElse = { ...byEmail, linkedGitHubId: OCTOCAT.githubId };
    assert.deepEqual(applySharingRule(githubHere, { person: someoneElse, record: true }).reasons, [
      REASONS.anotherPerson,
    ]);
  });

  it('Scenario: Given 19 people listed, when a GitHub account is recorded, then the file keeps 20 entries and the one that did not fit makes the store restricted', () => {
    const current = {
      people: Array.from({ length: MAX_PEOPLE - 1 }, (_, n) => someone(n)),
      restricted: false,
    };
    const next = applySharingRule(current, { person: alice, record: true });
    assert.equal(next.people.length, MAX_PEOPLE);
    assert.equal(next.people.at(-1), `github:${ALICE_GITHUB.githubId}`);
    assert.equal(next.people.includes(`user:${ALICE_GITHUB.userId}`), false);
  });

  it('Scenario: Given the adopted folder of this GitHub account, when it signs in, then the store is not restricted', () => {
    const next = applySharingRule(empty, {
      person: alice,
      adoptedFrom: legacyProfileId(ALICE_GITHUB.githubId),
      record: true,
    });
    assert.deepEqual(next, {
      people: entriesOf(alice),
      restricted: false,
      adoptedFrom: null,
      reasons: [],
    });
  });

  it('Scenario: Given a restricted store, when only its own person signs in again, then it stays restricted, with no new reason, and a consent answer lists nobody', () => {
    const kept = legacyProfileId(OCTOCAT.githubId);
    const restricted = { people: entriesOf(octocat), restricted: true, adoptedFrom: kept };
    const next = applySharingRule(restricted, { person: octocat, record: true });
    assert.deepEqual(next, {
      people: entriesOf(octocat),
      restricted: true,
      adoptedFrom: kept,
      reasons: [],
    });
    const answered = applySharingRule(empty, { person: octocat, record: false });
    assert.deepEqual(answered, { people: [], restricted: false, adoptedFrom: null, reasons: [] });
  });
});

// ── The email sign-in through a listening Workbench ─────────────────────────────────────────────

/** more: further integrations.sharedLibrary options (adoptedFrom, as desktop/main.cjs passes it). */
async function teamWorkbench(t, project, timings = {}, more = {}) {
  return startWorkbench(t, {
    env: { ...PROJECT_ENV, THREATLINT_PROFILE_WORKER: undefined },
    integrations: { sharedLibrary: { fetchImpl: project.fetchImpl, timings, ...more } },
  });
}

/** Saves a threat model in a workspace of its own; the next one is saved later. */
async function saveReport(harness, title) {
  const { store, generateReport } = harness.workbench;
  const folder = path.join(harness.root, 'workspaces', title.replace(/\W+/g, '-'));
  fs.mkdirSync(folder, { recursive: true });
  const workspace = store.create(folder, false);
  const report = await generateReport('appsec-threat-modeler', THREAT_MODEL, workspace, {
    title,
    source: { kind: 'agent-review' },
  });
  // A sign-in right after is later than the report, so shareFrom tells them apart.
  await delay(5);
  return report;
}

/** Signs user in with the code; answers the status. */
async function signIn(harness, user) {
  const sent = await harness.api('/api/shared-library/code', { email: user.email });
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  const verified = await harness.api('/api/shared-library/verify', {
    email: user.email,
    code: CODE,
  });
  assert.equal(verified.status, 200, JSON.stringify(verified.body));
  return verified.body;
}

async function signOut(harness) {
  const answer = await harness.api('/api/shared-library/sign-out', {});
  assert.equal(answer.body.state, 'signed_out');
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

const publishedIds = project => project.published.map(({ report }) => report.id);

describe('Feature: a member who returns after someone else never publishes what was saved meanwhile', () => {
  it('Scenario: Given Alice shared everything and signed out, and Bob signed in, saved a report and signed out, when Alice signs in again, then Bob’s report is never published as hers, she cannot share it, and her new reports still are', async t => {
    const project = fakeSupabase();
    const harness = await teamWorkbench(t, project, { debounceMs: 30 });
    await signIn(harness, ALICE);
    const all = await harness.api('/api/shared-library/consent', { shareExisting: true });
    assert.equal(all.body.active, true);
    await signOut(harness);

    const bob = await signIn(harness, BOB);
    assert.deepEqual(bob.consent, { needed: true, existing: 0 });
    assert.equal(bob.restricted, true, 'Alice has used this store');
    const theirs = await saveReport(harness, 'Saved by Bob');
    await signOut(harness);

    const alice = await signIn(harness, ALICE);
    assert.equal(alice.active, true, 'her earlier answer stands, narrowed to this sign-in');
    assert.equal(alice.restricted, true);
    assert.equal(alice.unshared, 0);
    const stored = readJson(path.join(harness.storage, 'shared-library.json'));
    assert.ok(stored.consent[`${HOST}|${ALICE.id}`] > 0, 'her consent moved up to the sign-in');
    const mine = await saveReport(harness, 'Saved by Alice afterwards');
    await until(() => publishedIds(project).includes(mine.id), 'her new report');
    const pass = await passed(harness);
    assert.equal(pass.published + pass.unchanged, 1, 'the manifest listed her new report only');
    assert.equal(publishedIds(project).includes(theirs.id), false);

    const refused = await harness.api('/api/shared-library/consent', { shareExisting: true });
    assert.deepEqual(
      { status: refused.status, code: refused.body.code, error: refused.body.error },
      REFUSED,
    );
    await passed(harness);
    assert.equal(publishedIds(project).includes(theirs.id), false);
    assert.deepEqual(readJson(peopleFile(harness.storage)), {
      version: 1,
      people: [`user:${ALICE.id}`, `user:${BOB.id}`],
      restricted: true,
    });
  });

  it('Scenario: Given Alice shared everything and signed out, when a report is saved with nobody signed in and she signs in again, then it is not published until she chooses to share it, which she may (nobody else has used the store)', async t => {
    const project = fakeSupabase();
    const harness = await teamWorkbench(t, project, { debounceMs: 30 });
    await signIn(harness, ALICE);
    await harness.api('/api/shared-library/consent', { shareExisting: true });
    await signOut(harness);
    const anonymous = await saveReport(harness, 'Saved while nobody was signed in');

    const alice = await signIn(harness, ALICE);
    assert.equal(alice.active, true);
    assert.equal(alice.restricted, false);
    assert.equal(alice.unshared, 1, 'the report saved meanwhile waits for her answer');
    const mine = await saveReport(harness, 'Saved after signing in again');
    await until(() => publishedIds(project).includes(mine.id), 'her new report');
    const pass = await passed(harness);
    assert.equal(pass.published + pass.unchanged, 1, 'the manifest listed her new report only');
    assert.equal(publishedIds(project).includes(anonymous.id), false);
    const listed = await harness.api('/api/library/reports');
    assert.equal(listed.body.notice, unsharedNotice(1));

    const widened = await harness.api('/api/shared-library/consent', { shareExisting: true });
    assert.equal(widened.status, 200);
    assert.equal(widened.body.unshared, 0);
    await until(() => publishedIds(project).includes(anonymous.id), 'the report she shared');
    assert.deepEqual(readJson(peopleFile(harness.storage)), {
      version: 1,
      people: [`user:${ALICE.id}`],
      restricted: false,
    });
  });
});

describe('Feature: a member who signs in again is told only about reports that really are not shared', () => {
  it('Scenario: Given Alice shared everything and her report was published, when she signs out, a report is saved meanwhile and she signs in again, then only that one counts as not shared, and the library notice says one', async t => {
    const project = fakeSupabase();
    const harness = await teamWorkbench(t, project, { debounceMs: 30 });
    await signIn(harness, ALICE);
    await harness.api('/api/shared-library/consent', { shareExisting: true });
    const shared = await saveReport(harness, 'Saved and shared by Alice');
    await until(() => publishedIds(project).includes(shared.id), 'her shared report');
    // No further pass: the one that published it read the library's versions before it did.
    await until(async () => {
      const { lastSync } = (await harness.api('/api/shared-library')).body;
      return lastSync?.published === 1;
    }, 'the pass that published it');
    await signOut(harness);

    const again = await signIn(harness, ALICE);
    assert.equal(again.active, true);
    assert.equal(again.restricted, false);
    assert.equal(again.unshared, 0, 'her report is in the team library already');
    const listed = await harness.api('/api/library/reports');
    assert.equal(listed.body.notice, undefined);
    assert.ok(listed.body.reports.some(item => item.id === shared.id));

    await signOut(harness);
    const meanwhile = await saveReport(harness, 'Saved while she was signed out');
    const third = await signIn(harness, ALICE);
    assert.equal(third.unshared, 1, 'only the report saved meanwhile waits for her answer');
    assert.equal((await harness.api('/api/library/reports')).body.notice, unsharedNotice(1));
    assert.equal(publishedIds(project).includes(meanwhile.id), false);
  });

  for (const [what, between, restricted] of [
    ['nobody else signs in', async () => {}, false],
    [
      'Bob signs in and out',
      async harness => {
        await signIn(harness, BOB);
        await signOut(harness);
      },
      true,
    ],
  ])
    it(`Scenario: Given Alice shared everything and her report was published, when she signs out, ${what}, a report is saved with nobody signed in and she signs in again, then a later version of her report is still published, and the report saved meanwhile is not`, async t => {
      const project = fakeSupabase();
      const harness = await teamWorkbench(t, project, { debounceMs: 30 });
      await signIn(harness, ALICE);
      await harness.api('/api/shared-library/consent', { shareExisting: true });
      const shared = await saveReport(harness, 'Saved and shared by Alice');
      await until(() => project.reports.get(shared.id)?.version, 'her shared report');
      const first = project.reports.get(shared.id).version;
      await signOut(harness);
      await between(harness);
      const meanwhile = await saveReport(harness, 'Saved while she was signed out');

      const again = await signIn(harness, ALICE);
      assert.equal(again.active, true);
      assert.equal(again.restricted, restricted);
      // Her report changes after her new sign-in: a new title and a finding marked false positive.
      const { store } = harness.workbench;
      const saved = store.sessions
        .get(shared.sessionId)
        .reports.find(item => item.id === shared.id);
      saved.title = 'Shared by Alice, then revised';
      saved.findings[0].disposition = 'FALSE POSITIVE';
      store.save();
      const second = await until(() => {
        const version = project.reports.get(shared.id).version;
        return version !== first ? version : null;
      }, 'the new version of her report');
      assert.equal(project.reports.get(shared.id).title, 'Shared by Alice, then revised');
      assert.equal(project.reports.get(shared.id).owner_id, ALICE.id);
      const status = (await harness.api('/api/shared-library')).body;
      assert.equal(status.unshared, restricted ? 0 : 1, 'only the report saved meanwhile waits');
      await passed(harness);
      assert.equal(project.reports.get(shared.id).version, second);
      assert.equal(publishedIds(project).includes(meanwhile.id), false);
    });
});

describe('Feature: the routes refuse to share earlier reports from a restricted store', () => {
  /**
   * Each way a store becomes restricted that a running Workbench can meet: setup(harness) runs after
   * a report was saved with nobody signed in, before Alice signs in.
   */
  const CASES = [
    [
      'an adopted store and an email sign-in',
      { adoptedFrom: legacyProfileId(OCTOCAT.githubId) },
      async () => {},
    ],
    [
      'another member signed in before and never answered',
      {},
      async harness => {
        await signIn(harness, BOB);
        await signOut(harness);
      },
    ],
    [
      'more people than the file lists',
      {},
      async harness =>
        writePeople(harness.storage, {
          people: Array.from({ length: MAX_PEOPLE }, (_, n) => someone(n)),
          restricted: false,
        }),
    ],
  ];

  for (const [what, options, setup] of CASES)
    it(`Scenario: Given ${what}, when Alice signs in and asks to share earlier reports, then the route answers 409 with the error and its code, the status says restricted with nothing to share, and only her new reports are published`, async t => {
      const project = fakeSupabase();
      const harness = await teamWorkbench(t, project, { debounceMs: 30 }, options);
      const earlier = await saveReport(harness, 'Saved before Alice signed in');
      await setup(harness);
      const alice = await signIn(harness, ALICE);
      assert.equal(alice.restricted, true, what);
      assert.deepEqual(alice.consent, { needed: true, existing: 0 }, `${what}: no "share all"`);

      const refused = await harness.api('/api/shared-library/consent', { shareExisting: true });
      assert.equal(refused.status, REFUSED.status, what);
      assert.deepEqual(refused.body, { error: REFUSED.error, code: REFUSED.code }, what);
      const status = (await harness.api('/api/shared-library')).body;
      assert.equal(status.restricted, true, what);
      assert.equal(status.active, false, `${what}: the question is still open`);
      assert.deepEqual(status.consent, { needed: true, existing: 0 }, what);

      const answered = await harness.api('/api/shared-library/consent', { shareExisting: false });
      assert.equal(answered.status, 200, what);
      assert.equal(answered.body.active, true, what);
      assert.equal(answered.body.restricted, true, what);
      assert.equal(answered.body.unshared, 0, what);
      assert.equal((await harness.api('/api/shared-library')).body.unshared, 0, what);
      const mine = await saveReport(harness, 'Saved by Alice');
      await until(() => publishedIds(project).includes(mine.id), `${what}: her new report`);
      await passed(harness);
      assert.equal((await harness.api('/api/library/reports')).body.notice, undefined, what);
      assert.equal(publishedIds(project).includes(earlier.id), false, what);
    });
});

// ── The email sign-in through the shared library alone ──────────────────────────────────────────

/** How many reports the stand-in local library holds from before any consent's shareFrom. */
const EARLIER = 3;

/**
 * The shared library as server.js builds it, over a stand-in local library that lists no report to
 * publish but holds EARLIER reports from before any sign-in (so unshared() is EARLIER unless the
 * rule says 0). No pass runs: the timers are an hour.
 */
function libraryAlone(t, { project, storageDir, adoptedFrom = null }) {
  const empty = { reports: [], total: 0, offset: 0, limit: 50, unpublished: [] };
  const localLibrary = {
    manifest: () => ({ reports: [] }),
    countBefore: since => (since > 0 ? EARLIER : 0),
    list: () => empty,
    findings: () => ({ findings: [], total: 0, offset: 0, limit: 50 }),
    facets: () => ({}),
    holds: () => false,
  };
  const logs = [];
  const shared = createSharedLibrary({
    storageDir,
    localLibrary,
    integrations: {
      sharedLibrary: {
        fetchImpl: project.fetchImpl,
        timings: { debounceMs: 3_600_000, intervalMs: 3_600_000 },
        ...(adoptedFrom ? { adoptedFrom } : {}),
      },
    },
    env: { ...PROJECT_ENV },
    log: line => logs.push(line),
  });
  t.after(() => shared.close());
  return { shared, logs };
}

async function emailSignIn(shared, user) {
  await shared.requestCode(user.email);
  return shared.verifyCode(user.email, CODE);
}

/** consent(true) is refused with earlier_reports_not_yours; "only new" is answered, sharing none earlier. */
async function assertRestricted(shared, what) {
  const error = await rejection(shared.consent(true));
  assert.deepEqual({ status: error.status, code: error.code, error: error.message }, REFUSED, what);
  assert.equal(error.message, TEXTS.earlier_reports_not_yours());
  assert.equal(shared.status().restricted, true, what);
  const answered = await shared.consent(false);
  assert.equal(answered.active, true, what);
  assert.equal(answered.restricted, true, what);
  assert.equal(answered.unshared, 0, what);
}

describe('Feature: a store someone else has used never shares reports saved before a sign-in', () => {
  it('Scenario: Given only this member has used the store, when they share only new reports, then the earlier ones are counted, and they may still share them', async t => {
    const storageDir = temporary(t);
    const { shared } = libraryAlone(t, { project: fakeSupabase(), storageDir });
    await shared.start();
    await emailSignIn(shared, ALICE);
    const answered = await shared.consent(false);
    assert.equal(answered.restricted, false);
    assert.equal(answered.unshared, EARLIER);
    const widened = await shared.consent(true);
    assert.equal(widened.restricted, false);
    assert.equal(widened.unshared, 0);
    assert.deepEqual(readJson(peopleFile(storageDir)), {
      version: 1,
      people: [`user:${ALICE.id}`],
      restricted: false,
    });
  });

  it('Scenario: Given an older build left another member’s consent for this project, when Alice signs in, then the store is restricted; a consent of another project does not count', async t => {
    const write = (storageDir, consent) =>
      fs.writeFileSync(
        path.join(storageDir, 'shared-library.json'),
        `${JSON.stringify({ version: 1, origin: null, project: HOST, bannerDismissed: false, consent, session: null })}\n`,
      );
    const storageDir = temporary(t);
    write(storageDir, { [`${HOST}|${CAROL_ID}`]: 0 });
    const { shared, logs } = libraryAlone(t, { project: fakeSupabase(), storageDir });
    await shared.start();
    const status = await emailSignIn(shared, ALICE);
    assert.equal(status.restricted, true);
    assert.ok(logs.some(line => line.includes(`(${REASONS.anotherUser})`)));
    assert.equal(
      logs.some(line => line.includes(CAROL_ID) || line.includes(ALICE.id)),
      false,
      'the log names nobody',
    );
    await assertRestricted(shared, 'another user’s consent');

    const elsewhere = temporary(t);
    write(elsewhere, { [`bbbbbbbbbbbbbbbbbbbb.supabase.co|${CAROL_ID}`]: 0 });
    const other = libraryAlone(t, { project: fakeSupabase(), storageDir: elsewhere });
    await other.shared.start();
    assert.equal((await emailSignIn(other.shared, ALICE)).restricted, false);
  });

  it('Scenario: Given an older build left another member signed in who never answered, when Alice signs in in their place, then the store is restricted', async t => {
    const storageDir = temporary(t);
    const project = fakeSupabase();
    const first = libraryAlone(t, { project, storageDir });
    await first.shared.start();
    await emailSignIn(first.shared, BOB);
    await first.shared.close();
    // The older build kept no people file.
    fs.rmSync(peopleFile(storageDir));
    const { shared } = libraryAlone(t, { project, storageDir });
    await shared.start();
    assert.equal(shared.status().restricted, false, 'a restart changes nothing');
    const status = await emailSignIn(shared, ALICE);
    assert.equal(status.restricted, true);
    await assertRestricted(shared, 'a replaced sign-in of another user');
  });

  it('Scenario: Given a store adopted from an 18 December account folder, when someone signs in with an email code, then the store is restricted: only that GitHub account may share what it holds', async t => {
    const storageDir = temporary(t);
    const { shared } = libraryAlone(t, {
      project: fakeSupabase(),
      storageDir,
      adoptedFrom: legacyProfileId(ALICE_GITHUB.githubId),
    });
    await shared.start();
    const status = await emailSignIn(shared, ALICE);
    assert.equal(status.restricted, true);
    await assertRestricted(shared, 'an adopted store and an email sign-in');
  });

  it('Scenario: Given 20 other people listed, when Alice signs in, then the store is restricted and the file still lists 20', async t => {
    const storageDir = temporary(t);
    const others = Array.from({ length: MAX_PEOPLE }, (_, n) => someone(n));
    writePeople(storageDir, { people: others, restricted: false });
    const { shared, logs } = libraryAlone(t, { project: fakeSupabase(), storageDir });
    await shared.start();
    assert.equal((await emailSignIn(shared, ALICE)).restricted, true);
    assert.ok(logs.some(line => line.includes(REASONS.tooMany)));
    assert.deepEqual(readJson(peopleFile(storageDir)), {
      version: 1,
      people: others,
      restricted: true,
    });
    await assertRestricted(shared, 'more than 20 people');
  });

  it('Scenario: Given a restricted store, when an older build rewrites the sign-in file with only its own fields and Alice’s session, then after the upgrade the store is still restricted', async t => {
    const storageDir = temporary(t);
    const project = fakeSupabase();
    const first = libraryAlone(t, { project, storageDir });
    await first.shared.start();
    await emailSignIn(first.shared, ALICE);
    await first.shared.consent(false);
    await emailSignIn(first.shared, BOB);
    await emailSignIn(first.shared, ALICE);
    await first.shared.close();
    const file = path.join(storageDir, 'shared-library.json');
    const { origin, project: host, bannerDismissed, consent, session } = readJson(file);
    // A version 1 build writes back only the fields it knows.
    fs.writeFileSync(
      file,
      `${JSON.stringify({ version: 1, origin, project: host, bannerDismissed, consent, session }, null, 2)}\n`,
    );
    const { shared } = libraryAlone(t, { project, storageDir });
    await shared.start();
    const status = shared.status();
    assert.equal(status.state, 'signed_in');
    assert.equal(status.active, true, 'a restart keeps the sign-in and the consent');
    assert.equal(status.restricted, true);
    assert.equal(status.unshared, 0);
    await assertRestricted(shared, 'a downgrade');
  });

  it('Scenario: Given an older build signed Bob in on a store Alice had used and he shared only new reports, when the upgraded build starts, then nothing changes until he answers again, and then he cannot share hers', async t => {
    const storageDir = temporary(t);
    const project = fakeSupabase();
    const first = libraryAlone(t, { project, storageDir });
    await first.shared.start();
    await emailSignIn(first.shared, ALICE);
    await first.shared.signOut();
    const alicesOnly = fs.readFileSync(peopleFile(storageDir), 'utf8');
    await emailSignIn(first.shared, BOB);
    await first.shared.consent(false);
    await first.shared.close();
    // As the older build would have left it: Bob signed in, the people file untouched.
    fs.writeFileSync(peopleFile(storageDir), alicesOnly);
    const { shared } = libraryAlone(t, { project, storageDir });
    await shared.start();
    const status = shared.status();
    assert.equal(status.active, true);
    assert.equal(status.restricted, false, 'the upgrade itself changes nothing');
    assert.equal(status.unshared, EARLIER);
    assert.equal(fs.readFileSync(peopleFile(storageDir), 'utf8'), alicesOnly);
    await assertRestricted(shared, 'found at the consent answer');
    assert.equal(readJson(peopleFile(storageDir)).restricted, true);
  });
});

// ── The GitHub sign-in ──────────────────────────────────────────────────────────────────────────

/**
 * A GitHub-mode session against a 0001 project (sync_me missing; Alice is a member) and a publisher
 * over it, with a stand-in repository that holds every listed report already (a pass publishes
 * nothing; held, when given, names the ids it holds instead) and a stand-in local library whose
 * manifests are recorded. reports: [{ id, createdAt }].
 */
async function githubLibrary(t, { adoptedFrom = null, reports = [], held = null } = {}) {
  const stub = await startSupabaseAuthStub(t, { syncMe: 'missing' });
  let time = START;
  const clock = () => time;
  stub.now = clock;
  const storageDir = temporary(t);
  const session = createSharedSession({
    config: stub.config,
    storageDir,
    client: createSupabaseClient({ url: stub.url, key: stub.key, fetchImpl: stub.fetchImpl }),
    now: clock,
    log: () => {},
    membershipRetryMs: 5,
    adoptedFrom,
  });
  const manifests = [];
  const localLibrary = {
    manifest({ since = null } = {}) {
      const listed = reports
        .filter(report => since === null || report.createdAt >= since)
        .map(report => ({ id: report.id, version: 'v1', title: report.id }));
      manifests.push({ since, ids: listed.map(report => report.id) });
      return { reports: listed };
    },
    countBefore: (since, { except = null } = {}) =>
      reports.filter(report => report.createdAt < since && !except?.has(report.id)).length,
  };
  const repository = {
    versions: async () => new Map((held ?? reports.map(report => report.id)).map(id => [id, 'v1'])),
    upsert: async () => assert.fail('nothing is published: every report is held'),
    sweep: async () => 0,
  };
  const publisher = createSharedPublisher({
    session,
    repository,
    localLibrary,
    now: clock,
    log: () => {},
    timings: { debounceMs: 3_600_000, intervalMs: 3_600_000 },
  });
  t.after(async () => {
    await publisher.close();
    await session.settle();
    session.close();
  });
  return {
    stub,
    session,
    publisher,
    manifests,
    storageDir,
    clock,
    advance: ms => {
      time += ms;
    },
  };
}

/** Starts, browses as user and confirms: a new GitHub sign-in. */
async function githubSignIn({ session, stub }, user) {
  const started = await session.startGitHubSignIn({ port: PORT });
  const url = session.takeStart(new URL(started.signIn.link).pathname.split('/').pop());
  const authorized = await stub.authorize(url, { user });
  const location = new URL(authorized.location);
  const handed = session.takeAttempt(location.pathname.split('/').pop());
  const done = await session.completeGitHubSignIn(handed, callbackQuery(location.search));
  assert.equal(done.ok, true, JSON.stringify(done));
  return session.confirmGitHubSignIn(true);
}

describe('Feature: the GitHub sign-in follows the same rule', () => {
  it('Scenario: Given Alice shared everything and signed out, and octocat signed in, saved a report and signed out, when Alice signs in again, then the manifest starts at her sign-in, leaves octocat’s report out, and she cannot share it', async t => {
    const reports = [];
    const context = await githubLibrary(t, { reports });
    const { session, publisher, manifests, clock, advance } = context;
    await githubSignIn(context, ALICE_GITHUB);
    assert.equal(session.consent(true).active, true);
    await session.signOut();
    advance(60_000);
    assert.equal((await githubSignIn(context, OCTOCAT)).state, 'not_member');
    reports.push({ id: 'saved-by-octocat', createdAt: clock() });
    await session.signOut();
    advance(60_000);
    const status = await githubSignIn(context, ALICE_GITHUB);
    const signedInAt = clock();
    assert.equal(status.active, true);
    assert.equal(status.restricted, true);
    assert.equal(session.shareFrom(), signedInAt, 'her consent moved up to this sign-in');
    advance(1000);
    reports.push({ id: 'saved-by-alice', createdAt: clock() });
    await publisher.start();
    await publisher.syncNow();
    assert.deepEqual(manifests.at(-1), { since: signedInAt, ids: ['saved-by-alice'] });
    assert.equal(publisher.unshared(), 0);
    const error = await rejection(Promise.resolve().then(() => session.consent(true)));
    assert.deepEqual(
      { status: error.status, code: error.code },
      {
        status: REFUSED.status,
        code: REFUSED.code,
      },
    );
    assert.deepEqual(readJson(peopleFile(context.storageDir)), {
      version: 1,
      people: [
        `github:${ALICE_GITHUB.githubId}`,
        `user:${ALICE_GITHUB.userId}`,
        `github:${OCTOCAT.githubId}`,
        `user:${OCTOCAT.userId}`,
      ],
      restricted: true,
    });
  });

  it('Scenario: Given another GitHub account in the people file, when Alice signs in, then sharing earlier reports is refused and none is counted as waiting', async t => {
    const context = await githubLibrary(t, { reports: [{ id: 'earlier', createdAt: START - 1 }] });
    const { session, publisher } = context;
    writePeople(context.storageDir, { people: [`github:${OCTOCAT.githubId}`], restricted: false });
    const status = await githubSignIn(context, ALICE_GITHUB);
    assert.equal(status.restricted, true);
    const error = await rejection(Promise.resolve().then(() => session.consent(true)));
    assert.equal(error.code, REFUSED.code);
    assert.equal(error.status, REFUSED.status);
    const answered = session.consent(false);
    assert.equal(answered.active, true);
    assert.equal(publisher.unshared(), 0);
  });

  it('Scenario: Given a store adopted from another GitHub account’s 18 December folder, when Alice signs in, then it is restricted; given her own folder, then she may share everything', async t => {
    const other = await githubLibrary(t, {
      adoptedFrom: legacyProfileId(OCTOCAT.githubId),
      reports: [{ id: 'earlier', createdAt: START - 1 }],
    });
    assert.equal((await githubSignIn(other, ALICE_GITHUB)).restricted, true);
    const error = await rejection(Promise.resolve().then(() => other.session.consent(true)));
    assert.equal(error.code, REFUSED.code);
    other.session.consent(false);
    assert.equal(other.publisher.unshared(), 0);

    const own = await githubLibrary(t, {
      adoptedFrom: legacyProfileId(ALICE_GITHUB.githubId),
      reports: [{ id: 'earlier', createdAt: START - 1 }],
    });
    assert.equal((await githubSignIn(own, ALICE_GITHUB)).restricted, false);
    own.session.consent(false);
    assert.equal(own.publisher.unshared(), 1);
    const widened = own.session.consent(true);
    assert.equal(widened.restricted, false);
    assert.equal(own.session.shareFrom(), 0);
  });
});

describe('Feature: what counts as waiting to be shared leaves out what the team library holds', () => {
  it('Scenario: Given two reports saved before Alice signed in, one of them already in the team library, when she shares only new reports, then both count until a pass has read what the library holds, then only the other, also after she signs out and in again', async t => {
    const reports = [
      { id: 'shared-before', createdAt: START - 2 },
      { id: 'never-shared', createdAt: START - 1 },
    ];
    const context = await githubLibrary(t, { reports, held: ['shared-before'] });
    const { session, publisher } = context;
    await githubSignIn(context, ALICE_GITHUB);
    session.consent(false);
    await publisher.start();
    assert.equal(publisher.unshared(), 2, 'not known yet: as before');
    await publisher.syncNow();
    assert.equal(publisher.unshared(), 1);
    await session.signOut();
    context.advance(60_000);
    await githubSignIn(context, ALICE_GITHUB);
    assert.equal(publisher.unshared(), 1, 'what the library held is remembered');
  });
});

// ── A switch of sign-in method ──────────────────────────────────────────────────────────────────

/**
 * One store that a project runs in GitHub mode (the auth stub; Alice is a member) and in email mode
 * (the fake project; Alice and Bob are members), each session made as that mode's launch makes it.
 * Email mode's sign-outs reach the stub, which records the access tokens it ends. reports are the
 * stand-in local library's ({ id, createdAt }); the stand-in repository holds none of them.
 */
async function switchingStore(t) {
  const stub = await startSupabaseAuthStub(t, { syncMe: 'missing' });
  let time = START;
  const clock = () => time;
  stub.now = clock;
  const project = fakeSupabase();
  const storageDir = temporary(t);
  const reports = [];
  const manifests = [];
  const made = [];
  const keep = thing => {
    made.push(thing);
    return thing;
  };
  t.after(async () => {
    for (const thing of made.reverse()) {
      if (thing.publisher) await thing.publisher.close();
      await thing.session.settle();
      thing.session.close();
    }
  });
  /** A publisher for session over a stand-in team library and the store's reports. */
  const publisherOf = session =>
    createSharedPublisher({
      session,
      repository: { versions: async () => new Map(), upsert: async () => {}, sweep: async () => 0 },
      localLibrary: {
        manifest({ since = null } = {}) {
          const listed = reports
            .filter(report => since === null || report.createdAt >= since)
            .map(report => ({ id: report.id, version: 'v1', title: report.id }));
          manifests.push({ since, ids: listed.map(report => report.id) });
          return { reports: listed };
        },
        published: () => {
          throw Object.assign(new Error('gone'), { status: 404 });
        },
        countBefore: since => reports.filter(report => report.createdAt < since).length,
      },
      now: clock,
      log: () => {},
      timings: { debounceMs: 3_600_000, intervalMs: 3_600_000 },
    });
  /** A GitHub-mode launch: its session (with secretBox, Electron's keychain, when given). */
  const github = ({ secretBox = null } = {}) => {
    const session = createSharedSession({
      config: stub.config,
      storageDir,
      client: createSupabaseClient({ url: stub.url, key: stub.key, fetchImpl: stub.fetchImpl }),
      secretBox,
      now: clock,
      log: () => {},
      membershipRetryMs: 5,
    });
    return keep({ session, publisher: publisherOf(session) });
  };
  /** An email-mode session; with publish, a launch ({ session, publisher }) like github's. */
  const email = ({ secretBox = null, publish = false } = {}) => {
    const fetchImpl = (url, init) =>
      new URL(String(url)).pathname === '/auth/v1/logout'
        ? stub.fetchImpl(url, init)
        : project.fetchImpl(url, init);
    const session = createSharedSession({
      config: { ...stub.config, signIn: 'email' },
      storageDir,
      client: createSupabaseClient({ url: stub.url, key: stub.key, fetchImpl }),
      secretBox,
      now: clock,
      log: () => {},
      membershipRetryMs: 5,
    });
    if (publish) return keep({ session, publisher: publisherOf(session) });
    return keep({ session }).session;
  };
  const close = async ({ session, publisher }) => {
    if (publisher) await publisher.close();
    await session.settle();
    session.close();
  };
  return {
    stub,
    storageDir,
    reports,
    manifests,
    clock,
    github,
    email,
    close,
    advance: ms => {
      time += ms;
    },
    /** A report saved now. */
    save: id => reports.push({ id, createdAt: clock() }),
  };
}

/** The access token of the GitHub sign-in stored in storageDir (sealed under its secrets.key). */
function githubAccessToken(storageDir) {
  return storedAccessToken(storageDir, 'githubSession');
}

/** The access token of the sign-in stored in storageDir's field (sealed under its secrets.key). */
function storedAccessToken(storageDir, field) {
  const { createSecretBox, readSecret } = require('../lib/secret-box.cjs');
  const record = readJson(path.join(storageDir, 'shared-library.json'))[field];
  return readSecret(record, 'accessToken', {
    box: createSecretBox(storageDir, { hasSealedData: () => true }),
    store: 'shared-library',
    recordKey: record.userId,
    context: [['project', HOST]],
  });
}

describe('Feature: a switch of sign-in method never takes up another person’s earlier answer', () => {
  it('Scenario: Given Alice shared everything with GitHub, when the project switches to email codes and Bob signs in, then her GitHub sign-in is ended and recorded; after the switch back she must sign in again, and Bob’s report is never published as hers', async t => {
    const store = await switchingStore(t);
    const first = store.github();
    await githubSignIn({ session: first.session, stub: store.stub }, ALICE_GITHUB);
    first.session.consent(true);
    const token = githubAccessToken(store.storageDir);
    await store.close(first);

    store.advance(60_000);
    const email = store.email();
    assert.equal(email.status().state, 'signed_out', 'email mode does not use the GitHub sign-in');
    await email.requestCode(BOB.email);
    const bob = await email.verifyCode(BOB.email, CODE);
    assert.equal(bob.restricted, true);
    await email.settle();
    assert.ok(store.stub.logouts.includes(token), 'her GitHub sign-in was ended at the project');
    const file = readJson(path.join(store.storageDir, 'shared-library.json'));
    assert.equal(file.githubSession, null);
    assert.equal(file.githubSessionPaused, undefined);
    assert.deepEqual(readJson(peopleFile(store.storageDir)), {
      version: 1,
      people: [`github:${ALICE_GITHUB.githubId}`, `user:${ALICE_GITHUB.userId}`, `user:${BOB.id}`],
      restricted: true,
    });
    email.consent(false);
    store.save('saved-by-bob');
    await email.signOut();

    store.advance(60_000);
    const back = store.github();
    assert.equal(back.session.status().state, 'signed_out', 'nobody is taken up again');
    store.advance(60_000);
    const alice = await githubSignIn({ session: back.session, stub: store.stub }, ALICE_GITHUB);
    const signedInAt = store.clock();
    assert.equal(alice.active, true);
    assert.equal(alice.restricted, true);
    assert.equal(back.session.shareFrom(), signedInAt);
    await back.publisher.start();
    await back.publisher.syncNow();
    assert.ok(store.manifests.length > 0);
    for (const manifest of store.manifests)
      assert.deepEqual(manifest, { since: signedInAt, ids: [] }, 'Bob’s report is never listed');
    const error = await rejection(Promise.resolve().then(() => back.session.consent(true)));
    assert.equal(error.code, REFUSED.code);
  });

  it('Scenario: Given Alice shared everything with GitHub, when email mode runs, she signs in and out with a code and a report is saved with nobody signed in, then after the switch back her GitHub sign-in is taken up, but only what she saves from then on is shared until she says otherwise', async t => {
    const store = await switchingStore(t);
    const first = store.github();
    await githubSignIn({ session: first.session, stub: store.stub }, ALICE_GITHUB);
    first.session.consent(true);
    const token = githubAccessToken(store.storageDir);
    await store.close(first);

    store.advance(60_000);
    const email = store.email();
    assert.equal(
      readJson(path.join(store.storageDir, 'shared-library.json')).githubSessionPaused,
      true,
      'email mode says at once that it holds a GitHub sign-in it does not use',
    );
    await email.requestCode(ALICE.email);
    assert.equal((await email.verifyCode(ALICE.email, CODE)).restricted, false);
    await email.signOut();
    await email.settle();
    assert.equal(store.stub.logouts.includes(token), false, 'a linked member’s own is kept');
    store.advance(1000);
    store.save('saved-by-nobody');

    store.advance(60_000);
    const back = store.github();
    const resumedAt = store.clock();
    const status = back.session.status();
    assert.equal(status.state, 'signed_in');
    assert.equal(status.restricted, false);
    assert.equal(back.session.shareFrom(), resumedAt, 'narrowed to the moment it was taken up');
    assert.equal(
      readJson(path.join(store.storageDir, 'shared-library.json')).githubSessionPaused,
      undefined,
    );
    await back.publisher.start();
    await back.publisher.syncNow();
    assert.deepEqual(store.manifests.at(-1), { since: resumedAt, ids: [] });
    assert.equal(back.publisher.unshared(), 1, 'the report saved meanwhile waits for her answer');
    assert.equal(back.session.consent(true).restricted, false, 'nobody else used the store');
    await back.publisher.syncNow();
    assert.deepEqual(store.manifests.at(-1), { since: 0, ids: ['saved-by-nobody'] });
  });

  for (const [what, env] of [
    ['carries no team library', {}],
    [
      'names a sign-in method that is not valid',
      { ...PROJECT_ENV, THREATLINT_SUPABASE_SIGN_IN: 'carrier-pigeon' },
    ],
  ])
    it(`Scenario: Given Alice shared everything with GitHub, when a release that ${what} runs on this store and a report is saved, then once that Workbench listens her sign-in is kept but marked paused, and when GitHub mode takes it up again, only what she saves from then on is shared until she says otherwise`, async t => {
      const store = await switchingStore(t);
      const first = store.github();
      await githubSignIn({ session: first.session, stub: store.stub }, ALICE_GITHUB);
      first.session.consent(true);
      await store.close(first);
      const file = path.join(store.storageDir, 'shared-library.json');
      const before = readJson(file);

      // The rollback (plan 5.4): a Workbench on this store makes no session at all. A harness owns
      // the environment, with no project unless env names one.
      store.advance(60_000);
      await startWorkbench(t, { env });
      const { createWorkbench } = require('../server.js');
      const rollback = createWorkbench({
        storageDir: store.storageDir,
        runProvider: async () => '',
        integrations: offlineIntegrations(),
      });
      let closing = null;
      const close = () => (closing ||= rollback.close());
      t.after(close);
      assert.deepEqual(readJson(file), before, 'a Workbench that never listens touches nothing');
      await new Promise(resolve => rollback.server.listen(0, '127.0.0.1', resolve));
      assert.deepEqual(readJson(file), { ...before, githubSessionPaused: true });
      if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      store.save('saved-during-the-rollback');
      await close();

      store.advance(60_000);
      const back = store.github();
      const resumedAt = store.clock();
      const status = back.session.status();
      assert.equal(status.state, 'signed_in');
      assert.equal(status.restricted, false);
      assert.equal(back.session.shareFrom(), resumedAt, 'narrowed to the moment it was taken up');
      assert.equal(readJson(file).githubSessionPaused, undefined);
      await back.publisher.start();
      await back.publisher.syncNow();
      assert.ok(store.manifests.length > 0);
      for (const manifest of store.manifests)
        assert.deepEqual(manifest, { since: resumedAt, ids: [] }, 'never listed on her old answer');
      assert.equal(back.publisher.unshared(), 1, 'the report saved meanwhile waits for her answer');
    });

  for (const [what, meanwhile] of [
    [
      'Alice signs in with GitHub and saves a report',
      async (store, github) => {
        const alice = await githubSignIn(
          { session: github.session, stub: store.stub },
          ALICE_GITHUB,
        );
        assert.equal(alice.restricted, true, 'Bob has used this store');
        github.session.consent(false);
        store.advance(1000);
        store.save('saved-by-alice');
      },
    ],
    [
      'a report is saved with nobody signed in',
      async store => {
        store.advance(1000);
        store.save('saved-by-nobody');
      },
    ],
  ])
    it(`Scenario: Given Bob shared everything with an email code, when GitHub mode starts and the project is slow to end his sign-in, ${what}, and the app quits before the project answers, then his sign-in was cleared from the file at once, the next email-mode launch is signed out, and his sign-in is still ended at the project`, async t => {
      const store = await switchingStore(t);
      const email = store.email();
      await email.requestCode(BOB.email);
      await email.verifyCode(BOB.email, CODE);
      email.consent(true);
      await store.close({ session: email });
      const file = path.join(store.storageDir, 'shared-library.json');
      const { consent } = readJson(file);
      const token = storedAccessToken(store.storageDir, 'session');

      store.advance(60_000);
      const ending = store.stub.hold('logout');
      const github = store.github();
      await github.session.load();
      const during = readJson(file);
      assert.equal(during.session, null, 'cleared before the project answers');
      assert.deepEqual(during.consent, consent, 'consent stays');
      assert.deepEqual(readJson(peopleFile(store.storageDir)).people, [`user:${BOB.id}`]);
      await meanwhile(store, github);
      assert.equal(readJson(file).session, null);
      // The app quits while the logout still waits.
      github.session.close();

      store.advance(60_000);
      const again = store.email();
      const status = again.status();
      assert.equal(status.state, 'signed_out', 'Bob is not taken up with his earlier answer');
      assert.equal(status.active, false);
      assert.equal(again.shareFrom(), null);
      ending.release();
      await github.session.settle();
      const logouts = store.stub.calls.filter(call => call.name === 'logout');
      assert.deepEqual(
        logouts.map(call => call.headers.authorization),
        [`Bearer ${token}`],
        'ended with the access token as saved',
      );
    });
});

// ── The 18 December folder of an adopted store ──────────────────────────────────────────────────

/** Electron's keychain stand-in: it reads what it sealed only while it works. */
function keychain() {
  const box = {
    works: true,
    async encrypt(text) {
      return Buffer.from(`sealed:${text}`).toString('base64');
    },
    async decrypt(base64) {
      if (!box.works) throw new Error('the keychain refused');
      return Buffer.from(base64, 'base64').toString().slice('sealed:'.length);
    },
  };
  return box;
}

describe('Feature: a launch that cannot read the saved sign-in never lets the earlier answer share what it saves', () => {
  const METHODS = [
    [
      'GitHub',
      ALICE_GITHUB.userId,
      (store, secretBox) => store.github({ secretBox }),
      async (store, launch) =>
        githubSignIn({ session: launch.session, stub: store.stub }, ALICE_GITHUB),
    ],
    [
      'an email code',
      ALICE.id,
      (store, secretBox) => store.email({ secretBox, publish: true }),
      async (_store, launch) => {
        await launch.session.requestCode(ALICE.email);
        return launch.session.verifyCode(ALICE.email, CODE);
      },
    ],
  ];
  const BLIND = [
    ['has no keychain', box => null],
    [
      'has a keychain that refuses to read it',
      box => {
        box.works = false;
        return box;
      },
    ],
  ];
  for (const [method, userId, launchWith, signIn] of METHODS)
    for (const [what, blindBox] of BLIND)
      it(`Scenario: Given Alice shared everything with ${method}, when a launch that ${what} shows nobody signed in and a report is saved, then her answer is paused in the file at once, and the next launch that reads her sign-in again shares only what she saves from then on until she says otherwise`, async t => {
        const store = await switchingStore(t);
        const file = path.join(store.storageDir, 'shared-library.json');
        const key = `${HOST}|${userId}`;
        const box = keychain();
        const first = launchWith(store, box);
        await signIn(store, first);
        assert.equal(first.session.consent(true).active, true);
        assert.equal(
          readJson(file)[method === 'GitHub' ? 'githubSession' : 'session'].protection,
          'safeStorage',
        );
        await store.close(first);

        store.advance(60_000);
        const blind = launchWith(store, blindBox(box));
        await blind.session.load();
        const shown = blind.session.status();
        assert.equal(shown.state, 'signed_out');
        assert.equal(shown.notice, NOTICES.unreadable);
        assert.equal(readJson(file).consent[key], PAUSED_CONSENT, 'paused in the file at once');
        store.advance(1000);
        store.save('saved-while-nobody-showed');
        await store.close(blind);

        store.advance(60_000);
        box.works = true;
        const again = launchWith(store, box);
        const resumedAt = store.clock();
        await again.session.load();
        const status = again.session.status();
        assert.equal(status.state, 'signed_in');
        assert.equal(status.active, true, 'her answer still stands for what she saves from now on');
        assert.equal(
          again.session.shareFrom(),
          resumedAt,
          'narrowed to the moment it was read again',
        );
        assert.equal(readJson(file).consent[key], resumedAt);
        await again.publisher.start();
        await again.publisher.syncNow();
        assert.ok(store.manifests.length > 0);
        for (const manifest of store.manifests)
          assert.deepEqual(
            manifest,
            { since: resumedAt, ids: [] },
            'never listed on her old answer',
          );
        assert.equal(
          again.publisher.unshared(),
          1,
          'the report saved meanwhile waits for her answer',
        );
        assert.equal(again.session.consent(true).restricted, false, 'nobody else used the store');
        await again.publisher.syncNow();
        assert.deepEqual(store.manifests.at(-1), { since: 0, ids: ['saved-while-nobody-showed'] });
      });

  it('Scenario: Given a launch paused Alice’s answer, when she signs in again with a code instead, then her answer starts at that sign-in', async t => {
    const store = await switchingStore(t);
    const key = `${HOST}|${ALICE.id}`;
    const box = keychain();
    const first = store.email({ secretBox: box, publish: true });
    await first.session.requestCode(ALICE.email);
    await first.session.verifyCode(ALICE.email, CODE);
    first.session.consent(true);
    await store.close(first);
    store.advance(60_000);
    const blind = store.email({ secretBox: null, publish: true });
    await blind.session.load();
    assert.equal(blind.session.status().state, 'signed_out');
    store.advance(1000);
    await blind.session.requestCode(ALICE.email);
    await blind.session.verifyCode(ALICE.email, CODE);
    assert.equal(blind.session.shareFrom(), store.clock());
    assert.equal(
      readJson(path.join(store.storageDir, 'shared-library.json')).consent[key],
      store.clock(),
    );
  });
});

describe('Feature: a store adopted from an 18 December folder stays that account’s when a launch cannot tell', () => {
  const A_ID = 'a'.repeat(32);
  const NOW = Date.parse('2026-12-20T22:49:00.123Z');

  /** userData with one account store and an empty workbench, as the 18 December build left it. */
  function oneAccountStore(t) {
    const userData = temporary(t);
    const store = path.join(userData, 'accounts', A_ID, 'workbench');
    fs.mkdirSync(path.join(store, 'reports', 's1'), { recursive: true });
    fs.writeFileSync(path.join(store, 'sessions.json'), JSON.stringify([{ id: 's1' }]));
    fs.writeFileSync(path.join(store, 'reports', 's1', 'appsec-code-reviewer-1.md'), '# A\n');
    fs.mkdirSync(path.join(userData, 'workbench'));
    return userData;
  }

  /** node:fs/promises with the last rename of an adoption refused on every try. */
  function lastRenameRefused(userData) {
    const from = path.join(userData, 'workbench.adopting');
    const to = path.join(userData, 'workbench');
    const wrapped = {};
    for (const name of ['lstat', 'readdir', 'readFile', 'writeFile', 'rename', 'rm', 'open'])
      wrapped[name] = async (...args) => {
        if (name === 'rename' && args[0] === from && args[1] === to)
          throw Object.assign(new Error('refused'), { code: 'EPERM' });
        return fs.promises[name](...args);
      };
    return wrapped;
  }

  const launch = (userData, more = {}) =>
    migrateDesktopStores(userData, {
      log: () => {},
      now: () => NOW,
      wait: async () => {},
      platform: 'win32',
      ...more,
    });

  it('Scenario: Given the launch whose fold-back could not finish runs on the account store, when Bob signs in with a code, then he cannot share its reports, then or at the next launch', async t => {
    const userData = oneAccountStore(t);
    const failed = await launch(userData, { fs: lastRenameRefused(userData) });
    assert.equal(failed.result, 'error');
    assert.equal(failed.store, path.join(userData, 'workbench.adopting'));
    assert.equal(failed.adoptedFrom, A_ID, 'the error answer names the account');
    const project = fakeSupabase();
    const first = libraryAlone(t, {
      project,
      storageDir: failed.store,
      adoptedFrom: failed.adoptedFrom,
    });
    await first.shared.start();
    assert.equal((await emailSignIn(first.shared, BOB)).restricted, true);
    await assertRestricted(first.shared, 'the error launch');
    await first.shared.close();

    const next = await launch(userData);
    assert.equal(next.result, 'adopted');
    const { shared } = libraryAlone(t, {
      project,
      storageDir: next.store,
      adoptedFrom: next.adoptedFrom,
    });
    await shared.start();
    const status = shared.status();
    assert.equal(status.active, true);
    assert.equal(status.restricted, true);
    assert.equal(status.unshared, 0);
  });

  it('Scenario: Given a launch was told the store was adopted, when a later launch’s fold-back fails and says nothing, then the people file still knows, and an email sign-in cannot share the folder’s reports', async t => {
    const storageDir = temporary(t);
    const folder = legacyProfileId(OCTOCAT.githubId);
    const project = fakeSupabase();
    const told = libraryAlone(t, { project, storageDir, adoptedFrom: folder });
    await told.shared.start();
    assert.equal(told.shared.status().restricted, false, 'a start decides nothing');
    await told.shared.close();
    assert.deepEqual(readJson(peopleFile(storageDir)), {
      version: 1,
      people: [],
      restricted: false,
      adoptedFrom: folder,
    });

    const { shared, logs } = libraryAlone(t, { project, storageDir, adoptedFrom: null });
    await shared.start();
    assert.equal((await emailSignIn(shared, ALICE)).restricted, true);
    assert.ok(logs.some(line => line.includes(`(${REASONS.adopted})`)));
    await assertRestricted(shared, 'adoptedFrom kept from an earlier launch');
    assert.equal(readJson(peopleFile(storageDir)).adoptedFrom, folder, 'never removed');
  });

  it('Scenario: Given a store adopted from a folder whose id is not known, or two launches naming two folders, when even a GitHub account signs in, then the store is restricted and "unknown" is never written', async t => {
    const unknown = await githubLibrary(t, {
      adoptedFrom: UNKNOWN_PROFILE,
      reports: [{ id: 'earlier', createdAt: START - 1 }],
    });
    assert.equal((await githubSignIn(unknown, ALICE_GITHUB)).restricted, true);
    const error = await rejection(Promise.resolve().then(() => unknown.session.consent(true)));
    assert.equal(error.code, REFUSED.code);
    assert.equal(readJson(peopleFile(unknown.storageDir)).adoptedFrom, undefined);

    const twice = await githubLibrary(t, {
      adoptedFrom: legacyProfileId(ALICE_GITHUB.githubId),
      reports: [{ id: 'earlier', createdAt: START - 1 }],
    });
    // An earlier launch kept another folder's id: the first one kept stays, and neither decides.
    writePeople(twice.storageDir, {
      people: [],
      restricted: false,
      adoptedFrom: legacyProfileId(OCTOCAT.githubId),
    });
    assert.equal((await githubSignIn(twice, ALICE_GITHUB)).restricted, true);
    assert.equal(
      readJson(peopleFile(twice.storageDir)).adoptedFrom,
      legacyProfileId(OCTOCAT.githubId),
    );
    assert.equal(adoptedProfile('A'.repeat(32)), null);
    assert.equal(adoptedProfile(UNKNOWN_PROFILE), UNKNOWN_PROFILE);
  });
});

// ── A people file that cannot be read for a moment ──────────────────────────────────────────────

describe('Feature: a people file that cannot be read for a moment decides nothing for good', () => {
  /** Puts a folder where the people file is (reading it fails), keeping the file aside; answers the undo. */
  function unreadableFor(storageDir) {
    const aside = `${peopleFile(storageDir)}.aside`;
    fs.renameSync(peopleFile(storageDir), aside);
    fs.mkdirSync(peopleFile(storageDir));
    return () => {
      fs.rmdirSync(peopleFile(storageDir));
      fs.renameSync(aside, peopleFile(storageDir));
    };
  }

  it('Scenario: Given only Alice in the people file and it cannot be read when the session starts, when she signs in once it can, then the store counts as restricted only meanwhile, the file is not written over, and she may share everything', async t => {
    const storageDir = temporary(t);
    writePeople(storageDir, { people: [`user:${ALICE.id}`], restricted: false });
    const before = fs.readFileSync(peopleFile(storageDir), 'utf8');
    const readable = unreadableFor(storageDir);
    const { shared, logs } = libraryAlone(t, { project: fakeSupabase(), storageDir });
    await shared.start();
    assert.equal(shared.status().restricted, true, 'while it cannot be read');
    readable();
    const status = await emailSignIn(shared, ALICE);
    assert.equal(status.restricted, false);
    assert.equal(fs.readFileSync(peopleFile(storageDir), 'utf8'), before);
    const widened = await shared.consent(true);
    assert.equal(widened.restricted, false);
    assert.equal(widened.active, true);
    assert.equal(
      logs.some(line => line.includes('stay on it')),
      false,
    );
  });

  it('Scenario: Given the people file cannot be read when Alice answers, then sharing earlier reports is refused that once and nothing is saved; once it can be read, she may', async t => {
    const storageDir = temporary(t);
    const { shared } = libraryAlone(t, { project: fakeSupabase(), storageDir });
    await shared.start();
    await emailSignIn(shared, ALICE);
    const before = fs.readFileSync(peopleFile(storageDir), 'utf8');
    const readable = unreadableFor(storageDir);
    const error = await rejection(shared.consent(true));
    assert.equal(error.code, REFUSED.code);
    readable();
    assert.equal(fs.readFileSync(peopleFile(storageDir), 'utf8'), before);
    const widened = await shared.consent(true);
    assert.equal(widened.restricted, false);
    assert.equal(widened.unshared, 0);
    assert.equal(readJson(peopleFile(storageDir)).restricted, false);
  });
});
