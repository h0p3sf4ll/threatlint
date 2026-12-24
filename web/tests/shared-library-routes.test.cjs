'use strict';

/**
 * Feature: the desktop Workbench's team library routes (/api/shared-library, lib/routes/
 * shared-library.cjs over lib/shared-library/index.cjs): signing in with an email code or with
 * GitHub (whichever the project's sign-in method says, and never the other), the welcome question,
 * the consent question, signing out and the banner, all as the status JSON the page
 * (public/shared-library.js) reads. The email-code project is the fake of helpers/supabase-fake.cjs,
 * the GitHub one the local stub of helpers/supabase-auth-stub.cjs (whose browse() plays the browser
 * through the Workbench's start link and callback, tests/github-sign-in-routes.test.cjs); both are
 * reached through integrations.sharedLibrary.fetchImpl, and no scenario reaches the network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { fakeSupabase, ALICE, CODE, PROJECT_ENV } = require('./helpers/supabase-fake.cjs');
const {
  startSupabaseAuthStub,
  OCTOCAT,
  ALICE_GITHUB,
  PROVIDER_TOKEN,
  PROVIDER_REFRESH_TOKEN,
} = require('./helpers/supabase-auth-stub.cjs');
const { TEXTS: GITHUB_TEXTS } = require('../lib/shared-library/github-sign-in.cjs');
const { legacyProfileId } = require('../lib/shared-library/legacy-profile.cjs');
const { FILE: PEOPLE_FILE, writePeople } = require('../lib/shared-library/sharing-rule.cjs');

const HOST = 'abcdefghijklmnopqrst.supabase.co';
const OUTSIDER = Object.freeze({
  id: '33333333-3333-4333-8333-333333333333',
  name: 'Carol',
  email: 'carol@example.com',
});

/** A Workbench configured for the fake project, with one saved report in a workspace. */
async function teamWorkbench(
  t,
  { project = fakeSupabase(), env = PROJECT_ENV, requireSignIn = false } = {},
) {
  const harness = await startWorkbench(t, {
    env: { ...env, THREATLINT_PROFILE_WORKER: undefined },
    integrations: { sharedLibrary: { fetchImpl: project.fetchImpl } },
    requireSignIn,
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

/**
 * Every token the project issued, none of which may reach the page, nor its key. A GitHub status
 * (method 'github') also never carries a value of a sign-in in progress (a code, the PKCE verifier
 * or challenge, the nonce), GitHub's own tokens or the project's authorize URL, and always says
 * whether the store is restricted.
 */
function assertNoToken(project, answer) {
  const text = JSON.stringify(answer);
  const secrets = [...project.tokens.keys(), ...project.refreshTokens.keys()];
  if (answer?.method === 'github') {
    secrets.push(...project.codes.keys(), PROVIDER_TOKEN, PROVIDER_REFRESH_TOKEN);
    for (const call of project.calls)
      if (call.name === 'token:pkce') secrets.push(call.body.auth_code, call.body.code_verifier);
    for (const { challenge, redirectTo } of project.authorizations)
      secrets.push(challenge, new URL(redirectTo).pathname.split('/').at(-1));
    assert.equal(text.includes('/auth/v1/authorize'), false, 'the authorize URL reached the page');
    assert.equal(typeof answer.restricted, 'boolean', 'restricted is always said');
  }
  for (const secret of secrets)
    assert.equal(text.includes(secret), false, 'a sign-in secret reached the page');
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
      restricted: false,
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

describe('Feature: the desktop, which requires a sign-in, takes a member of the library', () => {
  /** Whether a workspace is opened: the first thing that work needs. */
  const works = async harness => {
    const answer = await harness.api('/api/session/local', { repoPath: harness.root });
    if (answer.status !== 200) assert.equal(answer.body.code, 'sign_in_required');
    return answer.status === 200;
  };

  it('Scenario: Given an email code on its way, when the member types it, then work starts, before the consent question is answered and while the project cannot be reached, until they sign out', async t => {
    const { harness, project } = await teamWorkbench(t, { requireSignIn: true });
    assert.equal(await works(harness), false);
    await harness.api('/api/shared-library/code', { email: ALICE.email });
    assert.equal(await works(harness), false, 'a code was sent');
    await harness.api('/api/shared-library/verify', { email: ALICE.email, code: CODE });
    assert.equal(await works(harness), true);
    project.offline = true;
    await harness.api('/api/shared-library/sync', {});
    assert.equal(await works(harness), true, 'offline');
    await harness.api('/api/shared-library/sign-out', {});
    assert.equal(await works(harness), false);
  });

  it('Scenario: Given a user who is not a member, or a copy without a project, when work is started, then it is refused', async t => {
    const project = fakeSupabase({ users: [OUTSIDER] });
    const { harness } = await teamWorkbench(t, { project, requireSignIn: true });
    await signIn(harness, OUTSIDER.email);
    assert.equal(await works(harness), false);
    await harness.close();
    const off = await startWorkbench(t, {
      env: { THREATLINT_PROFILE_WORKER: undefined },
      requireSignIn: true,
    });
    assert.equal(await works(off), false);
  });
});

// ── GitHub ──────────────────────────────────────────────────────────────────────────────────────

/** Publish passes wait an hour: these scenarios are about the routes, not about publishing. */
const QUIET = Object.freeze({ debounceMs: 3_600_000, intervalMs: 3_600_000 });

/**
 * A Workbench whose team library signs in with GitHub through the stub, with one saved report.
 * stub: the stub's options; more: further integrations.sharedLibrary options (adoptedFrom).
 */
async function githubWorkbench(t, { stub: stubOptions = {}, more = {}, before } = {}) {
  const stub = await startSupabaseAuthStub(t, stubOptions);
  const harness = await startWorkbench(t, {
    env: { ...stub.env, THREATLINT_PROFILE_WORKER: undefined },
    integrations: { sharedLibrary: { fetchImpl: stub.fetchImpl, timings: QUIET, ...more } },
  });
  await before?.(harness);
  const workspace = harness.workbench.store.create(path.join(harness.root, 'payments-api'));
  await harness.workbench.generateReport(
    'appsec-threat-modeler',
    '# Threat model\n\n### [TM-001] SQL injection\n- Severity: HIGH\nEvidence: app/orders.py:42\n',
    workspace,
    { title: 'Payments threat model', source: { kind: 'agent-review' } },
  );
  return { harness, stub };
}

/** Starts a GitHub sign-in as user and plays the browser; answers the statuses on the way. */
async function githubSignIn({ harness, stub }, user) {
  const started = await harness.api('/api/shared-library/sign-in', {});
  assert.equal(started.status, 200, JSON.stringify(started.body));
  const { callback } = await stub.browse(started.body.signIn.link, { user });
  assert.equal(callback.status, 200, callback.body);
  const asking = (await harness.api('/api/shared-library')).body;
  const confirmed = await harness.api('/api/shared-library/sign-in/confirm', { accept: true });
  assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body));
  return { started: started.body, asking, confirmed: confirmed.body };
}

const GITHUB_STEPS = Object.freeze([
  ['/api/shared-library/sign-in', {}],
  ['/api/shared-library/sign-in/open', {}],
  ['/api/shared-library/sign-in/cancel', {}],
  ['/api/shared-library/sign-in/confirm', { accept: true }],
  ['/api/shared-library/welcome', {}],
]);
const REFUSED = Object.freeze({
  error:
    'Reports saved on this computer before you signed in stay on this computer, because someone else has used Threatlint here.',
  code: 'earlier_reports_not_yours',
});

describe('Feature: a member signs in with GitHub through the Workbench', () => {
  it('Scenario: Given a project that signs in with GitHub, when the status is read before signing in, then it is signed out with the welcome question, says its method, and the project was not called', async t => {
    const { harness, stub } = await githubWorkbench(t);
    const { body } = await harness.api('/api/shared-library');
    assert.deepEqual(body, {
      configured: true,
      project: HOST,
      method: 'github',
      state: 'signed_out',
      schema: null,
      person: null,
      welcome: true,
      user: null,
      restricted: false,
      active: false,
      bannerDismissed: false,
      protection: 'sealed',
    });
    assertNoToken(stub, body);
    assert.deepEqual(stub.calls, []);
  });

  it('Scenario: Given a member of a 0001 library, when they start, return from the browser, choose Continue and share only new reports, then the status walks signing_in, confirming, signed_in and active without a secret', async t => {
    const { harness, stub } = await githubWorkbench(t, { stub: { syncMe: 'missing' } });
    const { started, asking, confirmed } = await githubSignIn({ harness, stub }, ALICE_GITHUB);
    assert.equal(started.state, 'signing_in');
    assert.equal(started.signIn.opened, false);
    assert.equal(started.signIn.link.startsWith(`${harness.base}/auth/github/start/`), true);
    assert.equal(started.welcome, false, 'no welcome while signing in');
    assert.equal(asking.state, 'confirming');
    assert.deepEqual(
      { githubId: asking.confirm.githubId, login: asking.confirm.login, name: asking.confirm.name },
      { githubId: ALICE_GITHUB.githubId, login: ALICE_GITHUB.login, name: ALICE_GITHUB.name },
    );
    assert.equal(confirmed.state, 'signed_in');
    assert.equal(confirmed.schema, '0001');
    assert.deepEqual(confirmed.user, {
      id: ALICE_GITHUB.userId,
      name: ALICE_GITHUB.name,
      email: ALICE_GITHUB.email,
    });
    assert.deepEqual(confirmed.consent, { needed: true, existing: 1 });
    assert.equal(confirmed.active, false);
    assert.equal(confirmed.welcome, false);
    const consented = await harness.api('/api/shared-library/consent', { shareExisting: false });
    assert.equal(consented.status, 200);
    assert.equal(consented.body.active, true);
    assert.equal(consented.body.unshared, 1);
    const status = (await harness.api('/api/shared-library')).body;
    for (const answer of [started, asking, confirmed, consented.body, status])
      assertNoToken(stub, answer);
    const file = path.join(harness.storage, 'shared-library.json');
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).welcomedProject, HOST);
  });

  it('Scenario: Given a project that runs the organizations schema, when octocat confirms, then they are signed in with no notice of a later update, no membership is waited for, and nothing is published', async t => {
    const { harness, stub } = await githubWorkbench(t);
    const { confirmed } = await githubSignIn({ harness, stub }, OCTOCAT);
    assert.equal(confirmed.state, 'signed_in');
    assert.equal(confirmed.schema, '0004');
    assert.equal(confirmed.membership, 'none');
    assert.equal(confirmed.notice, undefined);
    assert.equal(confirmed.active, false);
    assert.equal(confirmed.consent, undefined);
    assertNoToken(stub, confirmed);
  });

  it('Scenario: Given a confirmation that is not a yes or no, or nothing waiting, when it is posted, then each is refused with its code', async t => {
    const { harness, stub } = await githubWorkbench(t);
    const early = await harness.api('/api/shared-library/sign-in/confirm', { accept: true });
    assert.equal(early.status, 409);
    assert.equal(early.body.code, 'nothing_to_confirm');
    for (const body of [{ accept: 'yes' }, {}, { accept: 1 }]) {
      const vague = await harness.api('/api/shared-library/sign-in/confirm', body);
      assert.equal(vague.status, 400, JSON.stringify(body));
      assert.equal(vague.body.code, 'invalid_confirmation');
    }
    const status = (await harness.api('/api/shared-library')).body;
    assert.equal(status.state, 'signed_out');
    assertNoToken(stub, status);
  });

  it('Scenario: Given a sign-in in progress whose link the browser has not used, when the page asks to open it again, then the desktop opener gets the same start link and the status answers; once used, it is not opened again', async t => {
    const opened = [];
    const { harness, stub } = await githubWorkbench(t, {
      more: { openExternal: async link => opened.push(link) },
    });
    const started = (await harness.api('/api/shared-library/sign-in', {})).body;
    const again = await harness.api('/api/shared-library/sign-in/open', {});
    assert.equal(again.status, 200);
    assert.equal(again.body.state, 'signing_in');
    assert.equal(again.body.signIn.opened, true);
    assert.equal(again.body.signIn.link, started.signIn.link);
    assert.deepEqual(opened, [started.signIn.link, started.signIn.link]);
    assertNoToken(stub, again.body);
    const start = await stub.get(started.signIn.link);
    assert.equal(start.status, 302);
    const used = await harness.api('/api/shared-library/sign-in/open', {});
    assert.equal(used.status, 200);
    assert.equal(used.body.signIn.link, null);
    assert.equal(opened.length, 2);
  });

  it('Scenario: Given a sign-in in progress, when it is cancelled, then the status is signed out with no sign-in, and its start link no longer works', async t => {
    const { harness, stub } = await githubWorkbench(t);
    const started = (await harness.api('/api/shared-library/sign-in', {})).body;
    const cancelled = await harness.api('/api/shared-library/sign-in/cancel', {});
    assert.equal(cancelled.status, 200);
    assert.equal(cancelled.body.state, 'signed_out');
    assert.equal(cancelled.body.signIn, undefined);
    assert.equal(cancelled.body.error, undefined);
    assertNoToken(stub, cancelled.body);
    const start = await stub.get(started.signIn.link);
    assert.equal(start.status, 404);
  });

  it('Scenario: Given the welcome question, when the person continues without signing in, then it is not asked again for this project, and the choice is saved', async t => {
    const { harness, stub } = await githubWorkbench(t);
    const answered = await harness.api('/api/shared-library/welcome', {});
    assert.equal(answered.status, 200);
    assert.equal(answered.body.welcome, false);
    assert.equal(answered.body.state, 'signed_out');
    assertNoToken(stub, answered.body);
    assert.equal((await harness.api('/api/shared-library')).body.welcome, false);
    const saved = JSON.parse(
      fs.readFileSync(path.join(harness.storage, 'shared-library.json'), 'utf8'),
    );
    assert.equal(saved.welcomedProject, HOST);
    assert.deepEqual(stub.calls, []);
  });

  it('Scenario: Given a project without GitHub sign-in, when a sign-in is started, then it answers 409 github_off with its text, and the status says so', async t => {
    const { harness, stub } = await githubWorkbench(t, { stub: { github: false } });
    const refused = await harness.api('/api/shared-library/sign-in', {});
    assert.equal(refused.status, 409);
    assert.deepEqual(refused.body, { error: GITHUB_TEXTS.github_off, code: 'github_off' });
    const status = (await harness.api('/api/shared-library')).body;
    assert.deepEqual(status.error, { code: 'github_off', message: GITHUB_TEXTS.github_off });
    assert.equal(status.state, 'signed_out');
    assertNoToken(stub, status);
  });

  it('Scenario: Given a GitHub sign-in, when the member signs out, then the status is signed out, the sign-in is ended at the project and the file holds none', async t => {
    const { harness, stub } = await githubWorkbench(t);
    await githubSignIn({ harness, stub }, OCTOCAT);
    const signedOut = await harness.api('/api/shared-library/sign-out', {});
    assert.equal(signedOut.status, 200);
    assert.equal(signedOut.body.state, 'signed_out');
    assert.equal(signedOut.body.person, null);
    assert.equal(signedOut.body.welcome, false, 'a sign-in answered the welcome question');
    assertNoToken(stub, signedOut.body);
    assert.equal(stub.logouts.length, 1);
    const saved = JSON.parse(
      fs.readFileSync(path.join(harness.storage, 'shared-library.json'), 'utf8'),
    );
    assert.equal(saved.githubSession, null);
  });
});

describe('Feature: each sign-in method answers only its own steps', () => {
  it('Scenario: Given a project that signs in with GitHub, when an email code is requested or verified, then each answers 409 wrong_method and the project is never asked', async t => {
    const { harness, stub } = await githubWorkbench(t);
    for (const [route, payload] of [
      ['/api/shared-library/code', { email: ALICE.email }],
      ['/api/shared-library/verify', { email: ALICE.email, code: CODE }],
    ]) {
      const refused = await harness.api(route, payload);
      assert.equal(refused.status, 409, route);
      assert.deepEqual(refused.body, {
        error: 'This team library signs in with GitHub.',
        code: 'wrong_method',
      });
    }
    assert.deepEqual(stub.calls, []);
  });

  it('Scenario: Given a project that signs in with an email code, when any GitHub step is posted, then each answers 409 wrong_method, nothing changes, and the project is never asked', async t => {
    const { harness, project } = await teamWorkbench(t);
    const before = (await harness.api('/api/shared-library')).body;
    for (const [route, payload] of GITHUB_STEPS) {
      const refused = await harness.api(route, payload);
      assert.equal(refused.status, 409, route);
      assert.deepEqual(refused.body, {
        error: 'This team library signs in with an email code.',
        code: 'wrong_method',
      });
    }
    assert.deepEqual((await harness.api('/api/shared-library')).body, before);
    assert.equal(before.method, undefined, 'the email status is as it always was');
    assert.equal(before.welcome, undefined);
    assert.deepEqual(project.calls, []);
    assert.equal(fs.existsSync(path.join(harness.storage, 'shared-library.json')), false);
  });

  it('Scenario: Given no project, when any GitHub step is posted, then each answers 409 shared_library_off', async t => {
    const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
    for (const [route, payload] of GITHUB_STEPS) {
      const refused = await harness.api(route, payload);
      assert.equal(refused.status, 409, route);
      assert.equal(refused.body.code, 'shared_library_off');
    }
    assert.deepEqual((await harness.api('/api/shared-library')).body, {
      configured: false,
      state: 'off',
    });
  });
});

describe('Feature: the GitHub routes refuse to share earlier reports from a restricted store', () => {
  /** Each way a store is restricted before Alice's GitHub sign-in: options for githubWorkbench. */
  const CASES = [
    [
      'another GitHub account in the people file',
      {
        before: harness =>
          writePeople(harness.storage, {
            people: [`github:${OCTOCAT.githubId}`],
            restricted: false,
          }),
      },
    ],
    [
      'a store adopted from another GitHub account’s 18 December folder',
      { more: { adoptedFrom: legacyProfileId(OCTOCAT.githubId) } },
    ],
    [
      'a store adopted from a folder whose account is not known',
      { more: { adoptedFrom: 'unknown' } },
    ],
  ];

  for (const [what, options] of CASES)
    it(`Scenario: Given ${what}, when Alice signs in with GitHub and asks to share earlier reports, then the route answers 409 with the error and its code, the status says restricted with nothing to share, and "only new" still works`, async t => {
      const { harness, stub } = await githubWorkbench(t, {
        stub: { syncMe: 'missing' },
        ...options,
      });
      const { confirmed } = await githubSignIn({ harness, stub }, ALICE_GITHUB);
      assert.equal(confirmed.restricted, true, what);
      assert.deepEqual(confirmed.consent, { needed: true, existing: 0 }, `${what}: no "share all"`);
      const refused = await harness.api('/api/shared-library/consent', { shareExisting: true });
      assert.equal(refused.status, 409, what);
      assert.deepEqual(refused.body, REFUSED, what);
      const status = (await harness.api('/api/shared-library')).body;
      assert.equal(status.restricted, true, what);
      assert.equal(status.active, false, `${what}: the question is still open`);
      assert.deepEqual(status.consent, { needed: true, existing: 0 }, what);
      const answered = await harness.api('/api/shared-library/consent', { shareExisting: false });
      assert.equal(answered.status, 200, what);
      assert.equal(answered.body.active, true, what);
      assert.equal(answered.body.restricted, true, what);
      assert.equal(answered.body.unshared, 0, what);
      for (const answer of [confirmed, status, answered.body]) assertNoToken(stub, answer);
      const people = JSON.parse(fs.readFileSync(path.join(harness.storage, PEOPLE_FILE), 'utf8'));
      assert.equal(people.restricted, true, what);
    });

  it('Scenario: Given a store adopted from Alice’s own 18 December folder, when she signs in with GitHub, then it is not restricted and she may share her earlier reports', async t => {
    const { harness, stub } = await githubWorkbench(t, {
      stub: { syncMe: 'missing' },
      more: { adoptedFrom: legacyProfileId(ALICE_GITHUB.githubId) },
    });
    const { confirmed } = await githubSignIn({ harness, stub }, ALICE_GITHUB);
    assert.equal(confirmed.restricted, false);
    assert.deepEqual(confirmed.consent, { needed: true, existing: 1 });
    const shared = await harness.api('/api/shared-library/consent', { shareExisting: true });
    assert.equal(shared.status, 200);
    assert.equal(shared.body.active, true);
    assert.equal(shared.body.restricted, false);
    assertNoToken(stub, shared.body);
  });
});
