'use strict';

/**
 * Feature: the organization routes of the desktop Workbench (/api/shared-library/organizations/*,
 * lib/routes/shared-organizations.cjs over lib/shared-library/organizations.cjs): what each answers
 * over HTTP, when it is refused, and that no answer or log line holds a token, the project's key, the
 * authorize URL or a request id. What the steps do is shared-library-organizations.test.cjs.
 *
 * The project is the 0004 project in memory of helpers/supabase-orgs-fake.cjs, reached through
 * integrations.sharedLibrary.fetchImpl; no scenario reaches the network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { fakeSupabase, ALICE, CODE, PROJECT_ENV } = require('./helpers/supabase-fake.cjs');
const {
  startSupabaseAuthStub,
  OCTOCAT,
  ALICE_GITHUB,
  PROVIDER_TOKEN,
  PROVIDER_REFRESH_TOKEN,
} = require('./helpers/supabase-auth-stub.cjs');
const { startOrganizationsProject, callName } = require('./helpers/supabase-orgs-fake.cjs');

const BASE = '/api/shared-library/organizations';
/** Publish passes wait an hour: these scenarios are about the routes. */
const QUIET = Object.freeze({ debounceMs: 3_600_000, intervalMs: 3_600_000 });
const SECRET = 'a'.repeat(43);
const uuid = () => crypto.randomUUID();

/** Each route with a body it accepts. */
const ROUTES = Object.freeze([
  ['refresh', {}],
  ['create', { name: 'Acme', request: '11111111-1111-4111-8111-111111111111' }],
  ['accept', { organization: 'org_acme' }],
  ['decline', { organization: 'org_acme' }],
  ['open', { organization: 'org_acme' }],
  ['leave', { organization: 'org_acme' }],
  ['not-now', {}],
]);

/** A Workbench over the stub; answers of its routes and its log lines are kept to be searched. */
async function workbench(t, stub, more = {}) {
  const logged = [];
  t.mock.method(console, 'error', (...parts) => logged.push(parts.join(' ')));
  const harness = await startWorkbench(t, {
    env: { ...stub.env, THREATLINT_PROFILE_WORKER: undefined },
    integrations: { sharedLibrary: { fetchImpl: stub.fetchImpl, timings: QUIET } },
    ...more,
  });
  const answers = [];
  const post = async (route, body = {}) => {
    const answer = await harness.api(`${BASE}/${route}`, body);
    answers.push(answer.body);
    assertNoSecret(stub, [answers, logged]);
    return answer;
  };
  return { harness, stub, post, logged, answers };
}

/** octocat signed in to a 0004 project where Acme waits for an answer. */
async function signedIn(t) {
  const project = await startOrganizationsProject(t);
  const acme = project.organization({ name: 'Acme' });
  project.member(acme, OCTOCAT, 'analyst', { accepted: false });
  const context = await workbench(t, project.stub);
  const status = await signIn(context);
  return { ...context, project, acme, status };
}

async function signIn({ harness, stub }, user = OCTOCAT) {
  const started = await harness.api('/api/shared-library/sign-in', {});
  assert.equal(started.status, 200, JSON.stringify(started.body));
  const { callback } = await stub.browse(started.body.signIn.link, { user });
  assert.equal(callback.status, 200, callback.body);
  const confirmed = await harness.api('/api/shared-library/sign-in/confirm', { accept: true });
  assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body));
  return confirmed.body;
}

/** No sign-in secret, key, authorize URL, or request id of a creation in what was answered or logged. */
function assertNoSecret(stub, said) {
  const text = JSON.stringify(said);
  const secrets = [
    ...stub.tokens.keys(),
    ...stub.refreshTokens.keys(),
    ...stub.codes.keys(),
    PROVIDER_TOKEN,
    PROVIDER_REFRESH_TOKEN,
    stub.key,
    '/auth/v1/authorize',
  ];
  for (const { body } of stub.calls)
    for (const value of [body?.p_request, body?.auth_code, body?.code_verifier])
      if (value) secrets.push(value);
  for (const secret of secrets)
    assert.equal(text.includes(secret), false, 'a secret was answered or logged');
}

/** One request with exactly these headers (fetch would set its own Host). */
function raw(base, path, headers, body) {
  return new Promise((resolve, reject) => {
    const request = http.request(
      new URL(path, base),
      { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers } },
      response => {
        let text = '';
        response.on('data', chunk => (text += chunk));
        response.on('end', () => resolve({ status: response.statusCode, text }));
      },
    );
    request.once('error', reject);
    request.end(JSON.stringify(body));
  });
}

describe('Feature: the organization steps answer the full status', () => {
  it('Scenario: Given an invitation, when each step is taken over HTTP, then each answers 200 with the status the page reads, organization included', async t => {
    const { harness, post, project, acme, status } = await signedIn(t);
    assert.equal(status.organization.screen, 'invitation');
    const check = async (answer, active, names) => {
      assert.equal(answer.status, 200, JSON.stringify(answer.body));
      assert.equal(answer.body.configured, true);
      assert.equal(answer.body.state, 'signed_in');
      const { organization } = answer.body;
      assert.equal(organization.active?.name ?? null, active);
      assert.deepEqual(
        organization.list.map(entry => entry.name),
        names,
      );
      assert.deepEqual((await harness.api('/api/shared-library')).body, answer.body);
    };
    await check(await post('accept', { organization: acme.id }), 'Acme', ['Acme']);
    await check(await post('create', { name: 'Beta', request: uuid() }), 'Beta', ['Acme', 'Beta']);
    await check(await post('open', { organization: acme.id }), 'Acme', ['Acme', 'Beta']);
    await check(await post('not-now'), null, ['Acme', 'Beta']);
    await check(await post('leave', { organization: acme.id }), null, ['Beta']);
    const gamma = project.organization({ name: 'Gamma' });
    project.member(gamma, OCTOCAT, 'viewer', { accepted: false });
    await check(await post('decline', { organization: gamma.id }), null, ['Beta']);
    await check(await post('refresh'), null, ['Beta']);
    await check(await post('refresh', { check: true }), null, ['Beta']);
  });

  it('Scenario: Given an open organization and a project that stops answering, when the page confirms it, then 200 with the state offline; a step then answers 503 in plain words', async t => {
    const { post, stub, acme } = await signedIn(t);
    await post('accept', { organization: acme.id });
    const down = () => ({ status: 503, body: { message: 'down' } });
    for (const name of ['id_taken', 'open_organization', 'sync_me'])
      stub.failures[callName(`threatlint_${name}`)] = down;
    const checked = await post('refresh', { check: true });
    assert.equal(checked.status, 200);
    assert.equal(checked.body.organization.state, 'offline');
    assert.equal(checked.body.organization.active.name, 'Acme');
    const opened = await post('open', { organization: acme.id });
    assert.equal(opened.status, 503);
    assert.equal(opened.body.code, 'library_unavailable');
    assert.match(opened.body.error, /could not be reached/);
  });

  it('Scenario: Given a page that is focused while the project is down, when it asks to read again, then the project is asked, and 200 says offline; the first focus after that syncs again', async t => {
    const { post, stub, acme } = await signedIn(t);
    await post('accept', { organization: acme.id });
    const syncs = () => stub.calls.filter(call => call.name === 'sync_me').length;
    const down = () => ({ status: 503, body: { message: 'down' } });
    const names = ['id_taken', 'sync_me'].map(name => callName(`threatlint_${name}`));
    for (const name of names) stub.failures[name] = down;
    await post('refresh', { check: true });
    let before = syncs();
    const failed = await post('refresh');
    assert.equal(syncs(), before + 1);
    assert.equal(failed.status, 200, JSON.stringify(failed.body));
    assert.equal(failed.body.organization.state, 'offline');
    assert.equal(failed.body.organization.active.name, 'Acme');
    for (const name of names) delete stub.failures[name];
    before = syncs();
    const back = await post('refresh');
    assert.equal(syncs(), before + 1);
    assert.deepEqual([back.status, back.body.organization.state], [200, 'ready']);
  });

  it('Scenario: Given the creation’s answer is lost twice, when the page sends the same request again, then 503 is followed by 200, and one organization exists', async t => {
    const { post, project } = await signedIn(t);
    const before = project.organizations.size;
    project.loseAnswer('threatlint_create_organization', { times: 2 });
    const body = { name: 'Beta', request: uuid() };
    assert.equal((await post('create', body)).status, 503);
    assert.equal((await post('create', body)).status, 200);
    assert.equal(project.organizations.size, before + 1);
  });
});

describe('Feature: a step that cannot be taken says why', () => {
  it('Scenario: Given bodies that name nothing valid, when they are posted, then each is a 400 with its code and the project is not asked', async t => {
    const { post, stub } = await signedIn(t);
    const calls = stub.calls.length;
    for (const route of ['accept', 'decline', 'open', 'leave'])
      for (const body of [
        {},
        { organization: 7 },
        { organization: 'acme' },
        { organization: {} },
      ]) {
        const answer = await post(route, body);
        assert.deepEqual([answer.status, answer.body.code], [400, 'invalid_organization'], route);
      }
    for (const [body, code] of [
      [{}, 'invalid_name'],
      [{ name: ['Acme'], request: uuid() }, 'invalid_name'],
      [{ name: 'a'.repeat(81), request: uuid() }, 'invalid_name'],
      [{ name: 'Acme' }, 'invalid_request'],
      [{ name: 'Acme', request: 'again' }, 'invalid_request'],
    ]) {
      const answer = await post('create', body);
      assert.deepEqual([answer.status, answer.body.code], [400, code]);
    }
    assert.equal(stub.calls.length, calls);
  });

  it('Scenario: Given refusals of the project, when a step meets them, then the status code, code and text are the Workbench’s', async t => {
    const { post, project, acme } = await signedIn(t);
    const early = await post('open', { organization: acme.id });
    assert.deepEqual(
      [early.status, early.body],
      [409, { error: 'Accept the invitation to Acme first.', code: 'not_accepted' }],
    );
    const unknown = await post('leave', { organization: 'org_unknown' });
    assert.deepEqual([unknown.status, unknown.body.code], [403, 'not_member']);
    project.settings.orgs_per_creator_per_day = 0;
    const limited = await post('create', { name: 'Beta', request: uuid() });
    assert.deepEqual([limited.status, limited.body.code], [409, 'limit']);
  });

  const everyRoute = async (post, status, code) => {
    for (const [route, body] of ROUTES) {
      const answer = await post(route, body);
      assert.deepEqual([answer.status, answer.body.code], [status, code], route);
      assert.equal(typeof answer.body.error, 'string');
    }
  };

  it('Scenario: Given nobody is signed in, when any step is posted, then 409 not_signed_in', async t => {
    const project = await startOrganizationsProject(t);
    const { post } = await workbench(t, project.stub);
    await everyRoute(post, 409, 'not_signed_in');
  });

  it('Scenario: Given a 0001 project, when a member signs in and posts any step, then 409 no_organizations, and the status has no organization', async t => {
    const stub = await startSupabaseAuthStub(t, { syncMe: 'missing' });
    const context = await workbench(t, stub);
    const status = await signIn(context, ALICE_GITHUB);
    assert.equal('organization' in status, false);
    await everyRoute(context.post, 409, 'no_organizations');
  });

  it('Scenario: Given a project that signs in with an email code, when any step is posted, then 409 wrong_method, and the status has no organization', async t => {
    const project = fakeSupabase();
    const harness = await startWorkbench(t, {
      env: { ...PROJECT_ENV, THREATLINT_PROFILE_WORKER: undefined },
      integrations: { sharedLibrary: { fetchImpl: project.fetchImpl, timings: QUIET } },
    });
    await harness.api('/api/shared-library/code', { email: ALICE.email });
    const { body } = await harness.api('/api/shared-library/verify', {
      email: ALICE.email,
      code: CODE,
    });
    assert.equal(body.state, 'signed_in');
    assert.equal('organization' in body, false);
    await everyRoute((route, given) => harness.api(`${BASE}/${route}`, given), 409, 'wrong_method');
  });

  it('Scenario: Given no project is configured, when any step is posted, then 409 shared_library_off', async t => {
    const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
    await everyRoute(
      (route, given) => harness.api(`${BASE}/${route}`, given),
      409,
      'shared_library_off',
    );
  });
});

describe('Feature: only the Workbench’s own page reaches the organization routes', () => {
  it('Scenario: Given a desktop Workbench, when each route is posted without its launch secret, or with another Host, then it is refused 403 and the project is not asked', async t => {
    const project = await startOrganizationsProject(t);
    const { harness } = await workbench(t, project.stub, { launchSecret: SECRET });
    const calls = project.stub.calls.length;
    for (const [route, body] of ROUTES) {
      const bare = await raw(harness.base, `${BASE}/${route}`, {}, body);
      assert.equal(bare.status, 403, route);
      assert.match(bare.text, /launch_secret_required/);
      const foreign = await raw(harness.base, `${BASE}/${route}`, { Host: 'acme.example' }, body);
      assert.equal(foreign.status, 403, route);
    }
    assert.equal(project.stub.calls.length, calls);
  });

  it('Scenario: Given a Workbench without a launch secret, when a page of another site posts to a route, by its Host or its Origin, then it is refused 403', async t => {
    const { harness, stub } = await signedIn(t);
    const calls = stub.calls.length;
    for (const [route, body] of ROUTES)
      for (const headers of [{ Host: 'acme.example' }, { Origin: 'https://acme.example' }]) {
        const answer = await raw(harness.base, `${BASE}/${route}`, headers, body);
        assert.equal(answer.status, 403, `${route} ${JSON.stringify(headers)}`);
      }
    assert.equal(stub.calls.length, calls);
  });
});
