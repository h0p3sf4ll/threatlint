'use strict';

/**
 * Feature: the desktop Workbench's team library routes (/api/shared-library, lib/routes/
 * shared-library.cjs over lib/shared-library/index.cjs): signing in with an email code, the consent
 * question, signing out and the banner, all as the status JSON the page (public/shared-library.js)
 * reads. The project is the fake behind integrations.sharedLibrary.fetchImpl
 * (helpers/supabase-fake.cjs); no scenario reaches the network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { fakeSupabase, ALICE, CODE, PROJECT_ENV } = require('./helpers/supabase-fake.cjs');

const HOST = 'abcdefghijklmnopqrst.supabase.co';
const OUTSIDER = Object.freeze({
  id: '33333333-3333-4333-8333-333333333333',
  name: 'Carol',
  email: 'carol@example.com',
});

/** A Workbench configured for the fake project, with one saved report in a workspace. */
async function teamWorkbench(t, { project = fakeSupabase(), env = PROJECT_ENV } = {}) {
  const harness = await startWorkbench(t, {
    env: { ...env, THREATLINT_PROFILE_WORKER: undefined },
    integrations: { sharedLibrary: { fetchImpl: project.fetchImpl } },
  });
  const workspace = harness.workbench.store.create(path.join(harness.root, 'payments-api'));
  await harness.workbench.generateReport(
    'appsec-threat-modeler',
    '# Threat model\n\n### [TM-001] SQL injection\n- Severity: HIGH\nEvidence: app/orders.py:42\n',
    workspace,
    { title: 'Payments threat model', source: { kind: 'agent-review' } },
  );
  return { harness, project };
}

async function signIn(harness, email = ALICE.email) {
  const sent = await harness.api('/api/shared-library/code', { email });
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  return harness.api('/api/shared-library/verify', { email, code: CODE });
}

/** Every token the fake project issued, none of which may reach the page. */
function assertNoToken(project, answer) {
  const text = JSON.stringify(answer);
  for (const token of [...project.tokens.keys(), ...project.refreshTokens.keys()])
    assert.equal(text.includes(token), false, 'a token reached the page');
  assert.equal(text.includes('sb_publishable_example'), false, 'the key reached the page');
}

describe('Feature: without a team library the Workbench says it is off', () => {
  it('Scenario: Given no project is configured, when the status is read and a code is requested, then it is off, the request is refused and the local library still answers', async t => {
    const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
    const status = await harness.api('/api/shared-library');
    assert.equal(status.status, 200);
    assert.equal(status.headers.get('cache-control'), 'no-store');
    assert.deepEqual(status.body, { configured: false, state: 'off' });
    const refused = await harness.api('/api/shared-library/code', { email: ALICE.email });
    assert.equal(refused.status, 409);
    assert.equal(refused.body.code, 'shared_library_off');
    const listed = await harness.api('/api/library/reports');
    assert.equal(listed.status, 200);
    assert.deepEqual(listed.body.unpublished, []);
  });

  it('Scenario: Given a secret key instead of the publishable one, when the status is read, then it names the setting and never the key', async t => {
    const secret = 'sb_secret_abcdefghijklmnopqrstuvwxyz0123';
    const harness = await startWorkbench(t, {
      env: { ...PROJECT_ENV, THREATLINT_SUPABASE_PUBLISHABLE_KEY: secret },
    });
    const { body } = await harness.api('/api/shared-library');
    assert.equal(body.configured, false);
    assert.equal(body.state, 'off');
    assert.match(body.configError, /THREATLINT_SUPABASE_PUBLISHABLE_KEY/);
    assert.equal(JSON.stringify(body).includes(secret), false);
  });

  it('Scenario: Given a profile worker with a project configured, when the status is read, then the team library stays off', async t => {
    const token = 'f'.repeat(32);
    const harness = await startWorkbench(t, {
      env: { ...PROJECT_ENV, THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
    });
    const { body } = await harness.request('GET', '/api/shared-library', undefined, {
      'x-threatlint-worker': token,
    });
    assert.deepEqual(body, { configured: false, state: 'off' });
  });
});

describe('Feature: a member signs in with an email code', () => {
  it('Scenario: Given a configured project, when the status is read before signing in, then it is signed out and the project was not called', async t => {
    const { harness, project } = await teamWorkbench(t);
    const { body } = await harness.api('/api/shared-library');
    assert.deepEqual(body, {
      configured: true,
      project: HOST,
      state: 'signed_out',
      email: '',
      user: null,
      active: false,
      bannerDismissed: false,
      protection: 'sealed',
    });
    assert.deepEqual(project.calls, []);
  });

  it('Scenario: Given a member, when they request a code, sign in and share only new reports, then the status walks code_sent, consent and active without a token', async t => {
    const { harness, project } = await teamWorkbench(t);
    const sent = await harness.api('/api/shared-library/code', { email: ALICE.email });
    assert.equal(sent.body.state, 'code_sent');
    assert.equal(sent.body.email, ALICE.email);
    const verified = await harness.api('/api/shared-library/verify', {
      email: ALICE.email,
      code: CODE,
    });
    assert.equal(verified.status, 200);
    assert.equal(verified.body.state, 'signed_in');
    assert.deepEqual(verified.body.user, ALICE);
    assert.deepEqual(verified.body.consent, { needed: true, existing: 1 });
    assert.equal(verified.body.active, false);
    assert.equal(verified.body.unshared, undefined, 'counted only while active');
    const consented = await harness.api('/api/shared-library/consent', { shareExisting: false });
    assert.equal(consented.status, 200);
    assert.equal(consented.body.active, true);
    assert.equal(consented.body.consent, undefined);
    // The report saved before signing in is never shared: the status counts it for Settings.
    assert.equal(consented.body.unshared, 1);
    const status = await harness.api('/api/shared-library');
    assert.equal(status.body.active, true);
    assert.equal(status.body.unshared, 1);
    for (const answer of [sent.body, verified.body, consented.body, status.body])
      assertNoToken(project, answer);
    const file = path.join(harness.storage, 'shared-library.json');
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  });

  it('Scenario: Given a wrong code and an unknown email, when each is tried, then each answers its code and text', async t => {
    const { harness } = await teamWorkbench(t);
    await harness.api('/api/shared-library/code', { email: ALICE.email });
    const wrong = await harness.api('/api/shared-library/verify', {
      email: ALICE.email,
      code: '00000000',
    });
    assert.equal(wrong.status, 400);
    assert.equal(wrong.body.code, 'otp_expired');
    assert.match(wrong.body.error, /wrong or has expired/);
    const malformed = await harness.api('/api/shared-library/verify', {
      email: ALICE.email,
      code: '12',
    });
    assert.equal(malformed.status, 400);
    assert.equal(malformed.body.code, 'invalid_code');
    const unknown = await harness.api('/api/shared-library/code', { email: 'dave@example.com' });
    assert.equal(unknown.status, 403);
    assert.equal(unknown.body.code, 'otp_disabled');
    assert.match(unknown.body.error, /^dave@example\.com has no account in this library/);
  });

  it('Scenario: Given a user who is not a member, when they sign in, then it answers not_member and the status says so', async t => {
    const { harness } = await teamWorkbench(t, {
      project: fakeSupabase({ users: [OUTSIDER] }),
    });
    const verified = await signIn(harness, OUTSIDER.email);
    assert.equal(verified.status, 403);
    assert.equal(verified.body.code, 'not_member');
    const { body } = await harness.api('/api/shared-library');
    assert.equal(body.state, 'not_member');
    assert.equal(body.active, false);
    assert.equal(body.user, null);
  });

  it('Scenario: Given a signed-in member, when they sign out, then the status is signed out and the session file holds no session', async t => {
    const { harness, project } = await teamWorkbench(t);
    await signIn(harness);
    await harness.api('/api/shared-library/consent', { shareExisting: false });
    const signedOut = await harness.api('/api/shared-library/sign-out', {});
    assert.equal(signedOut.status, 200);
    assert.equal(signedOut.body.state, 'signed_out');
    assert.equal(signedOut.body.active, false);
    assert.ok(project.calls.includes('POST /auth/v1/logout'));
    const saved = JSON.parse(
      fs.readFileSync(path.join(harness.storage, 'shared-library.json'), 'utf8'),
    );
    assert.equal(saved.session, null);
  });

  it('Scenario: Given a signed-out Workbench, when the banner is dismissed, then the status remembers it', async t => {
    const { harness } = await teamWorkbench(t);
    const dismissed = await harness.api('/api/shared-library/dismiss', {});
    assert.equal(dismissed.body.bannerDismissed, true);
    assert.equal((await harness.api('/api/shared-library')).body.bannerDismissed, true);
  });

  it('Scenario: Given consent before signing in and a consent that is not a yes or no, when each is posted, then each is refused with its code', async t => {
    const { harness } = await teamWorkbench(t);
    const early = await harness.api('/api/shared-library/consent', { shareExisting: true });
    assert.equal(early.status, 409);
    assert.equal(early.body.code, 'not_signed_in');
    await signIn(harness);
    const vague = await harness.api('/api/shared-library/consent', { shareExisting: 'yes' });
    assert.equal(vague.status, 400);
    assert.equal(vague.body.code, 'invalid_consent');
  });

  it('Scenario: Given an unreachable project, when a code is requested, then it answers 503 library_unavailable and GET still answers from memory', async t => {
    const { harness, project } = await teamWorkbench(t);
    project.offline = true;
    const failed = await harness.api('/api/shared-library/code', { email: ALICE.email });
    assert.equal(failed.status, 503);
    assert.equal(failed.body.code, 'library_unavailable');
    const status = await harness.api('/api/shared-library');
    assert.equal(status.status, 200);
    assert.equal(status.body.state, 'signed_out');
  });
});
