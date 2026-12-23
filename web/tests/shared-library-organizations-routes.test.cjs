'use strict';

/**
 * Feature: the organization routes of the desktop Workbench (/api/shared-library/organizations/*,
 * lib/routes/shared-organizations.cjs over lib/shared-library/organizations.cjs): what each answers
 * over HTTP, when it is refused, and that no answer or log line holds a token, the project's key, the
 * authorize URL or a request id. What the steps do is shared-library-organizations.test.cjs. The
 * members routes are here once through the whole Workbench; the rest is shared-library-members.test.cjs.
 *
 * The project is the 0004 project in memory of helpers/supabase-orgs-fake.cjs, reached through
 * integrations.sharedLibrary.fetchImpl; no scenario reaches the network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');
const { fakeSupabase, ALICE, CODE, PROJECT_ENV } = require('./helpers/supabase-fake.cjs');
const {
  startSupabaseAuthStub,
  OCTOCAT,
  ALICE_GITHUB,
  PROVIDER_TOKEN,
  PROVIDER_REFRESH_TOKEN,
} = require('./helpers/supabase-auth-stub.cjs');
const { startOrganizationsLibrary } = require('./helpers/supabase-orgs-library-fake.cjs');
const {
  startOrganizationsProject,
  callName,
  BOB_GITHUB,
} = require('./helpers/supabase-orgs-fake.cjs');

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
  ['delete', { organization: 'org_acme', name: 'Acme' }],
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
    for (const name of ['organization_state', 'open_organization', 'sync_me'])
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
    const names = ['organization_state', 'sync_me'].map(name => callName(`threatlint_${name}`));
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

  it('Scenario: Given an answer of a moment ago and a new invitation, when the page is focused and then the person asks now, then only the click asks the project, a second click within 15 seconds does not, and only true counts as now', async t => {
    const { post, stub, project } = await signedIn(t);
    const syncs = () => stub.calls.filter(call => call.name === 'sync_me').length;
    const beta = project.organization({ name: 'Beta' });
    project.member(beta, OCTOCAT, 'viewer', { accepted: false });
    const before = syncs();
    for (const body of [{}, { now: 'yes' }, { now: 1 }]) await post('refresh', body);
    assert.equal(syncs(), before);
    const clicked = Date.now();
    const asked = await post('refresh', { now: true });
    assert.equal(syncs(), before + 1);
    assert.ok(asked.body.organization.list.some(entry => entry.name === 'Beta'));
    assert.ok(asked.body.organization.syncedAt >= clicked);
    const again = await post('refresh', { now: true });
    assert.equal(syncs(), before + 1);
    assert.deepEqual([again.status, again.body], [200, asked.body], 'and says when it was read');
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

describe('Feature: the members routes and the delete of the Workbench itself', () => {
  it('Scenario: Given an administrator, when they find, add, invite, revoke, change and remove people and then delete the organization, then the project has it, GitHub is asked through its own seam, and the status shows no loss', async t => {
    const asked = [];
    const project = await startOrganizationsProject(t);
    const acme = project.organization({ name: 'Acme' });
    project.member(acme, OCTOCAT, 'administrator');
    project.member(acme, BOB_GITHUB, 'analyst');
    const context = await workbench(t, project.stub, {
      integrations: {
        sharedLibrary: { fetchImpl: project.stub.fetchImpl, timings: QUIET },
        githubLookup: {
          fetchImpl: async url => {
            asked.push(url);
            return Response.json({ login: 'hubot', id: 480938, name: 'Hubot', type: 'User' });
          },
        },
      },
    });
    const { harness, post } = context;
    await signIn(context);
    await post('open', { organization: acme.id });
    const members = '/api/shared-library/members';
    /** A members route's answer, for Acme. */
    const change = async (route, body) => {
      const answer = await harness.api(`${members}/${route}`, { organization: acme.id, ...body });
      assert.equal(answer.status, 200, JSON.stringify(answer.body));
      assertNoSecret(project.stub, [answer.body]);
      return answer.body;
    };
    const rolesIn = ({ members: rows }) =>
      Object.fromEntries(rows.map(({ login, role }) => [login, role]));
    const people = { 'alice-acme': 'administrator', octocat: 'administrator' };

    const list = await harness.api(`${members}?organization=${acme.id}`);
    assert.equal(list.status, 200);
    assert.deepEqual(rolesIn(list.body), { ...people, 'bob-acme': 'analyst' });
    assert.deepEqual(asked, []);
    const { account } = await change('find', { login: 'hubot' });
    assert.equal(account.githubId, '480938');
    assert.deepEqual(asked, ['https://api.github.com/users/hubot']);
    const { githubId, login } = account;
    const added = await change('add', { login, githubId, role: 'viewer' });
    assert.deepEqual(rolesIn(added), { ...people, 'bob-acme': 'analyst', hubot: 'viewer' });
    const invited = await change('invite', { login: 'mona-cat_octo', role: 'analyst' });
    assert.deepEqual(
      invited.invitations.map(item => [item.login, item.role]),
      [['mona-cat_octo', 'analyst']],
    );
    const revoked = await change('revoke', { invitation: invited.invitations[0].id });
    assert.deepEqual(revoked.invitations, []);
    const bob = { member: { githubId: BOB_GITHUB.githubId } };
    assert.equal(rolesIn(await change('role', { ...bob, role: 'viewer' }))['bob-acme'], 'viewer');
    assert.deepEqual(rolesIn(await change('remove', bob)), { ...people, hubot: 'viewer' });

    const wrong = await post('delete', { organization: acme.id, name: 'Acne' });
    assert.deepEqual([wrong.status, wrong.body.code], [400, 'name_differs']);
    const { status, body } = await post('delete', { organization: acme.id, name: 'Acme' });
    assert.equal(status, 200, JSON.stringify(body));
    const { active, lost, list: left } = body.organization;
    assert.deepEqual([active, lost, left], [null, null, []]);
    const gone = await harness.api(`${members}?organization=${acme.id}`);
    assert.deepEqual([gone.status, gone.body.code], [409, 'organization_changed']);
  });

  it('Scenario: Given an analyst, when they read the members, change one or delete the organization, then only the reading is allowed', async t => {
    const { harness, post, project, acme } = await signedIn(t);
    await post('accept', { organization: acme.id });
    const members = '/api/shared-library/members';
    const list = await harness.api(`${members}?organization=${acme.id}`);
    assert.deepEqual(
      [list.status, list.body.role, list.body.invitations],
      [200, 'analyst', undefined],
    );
    const alice = { organization: acme.id, member: { githubId: ALICE_GITHUB.githubId } };
    for (const answer of [
      await harness.api(`${members}/remove`, alice),
      await harness.api(`${members}/role`, { ...alice, role: 'viewer' }),
      await harness.api(`${members}/invite`, { ...alice, login: 'hubot', role: 'viewer' }),
      await post('delete', { organization: acme.id, name: 'Acme' }),
    ])
      assert.deepEqual([answer.status, answer.body.code], [403, 'role_forbidden']);
    assert.equal(project.organizations.get(acme.id).deleted_at, null);
  });
});

describe('Feature: the status with an organization open', () => {
  it('Scenario: Given an accepted invitation, when the status is read, then it is active with the person as its user, and nothing waits; "Not now" ends that', async t => {
    const { post, acme, status } = await signedIn(t);
    assert.equal(status.active, false);
    const { body } = await post('accept', { organization: acme.id });
    assert.equal(body.active, true);
    assert.deepEqual(body.user, { id: OCTOCAT.githubId, name: OCTOCAT.name, email: '' });
    assert.deepEqual(body.organization.waiting, []);
    assert.equal((await post('not-now')).body.active, false);
  });
});

describe('Feature: the library routes with an organization open', () => {
  it('Scenario: Given Acme is open, when an MCP client saves a report, then it is made for Acme, and the library routes answer for Acme; as a viewer the client is refused', async t => {
    const project = await startOrganizationsLibrary(t);
    const acme = project.organization({ name: 'Acme' });
    project.member(acme, OCTOCAT, 'analyst');
    const context = await workbench(t, project.stub, {
      integrations: {
        convertToPdf,
        sharedLibrary: {
          fetchImpl: project.stub.fetchImpl,
          timings: { debounceMs: 1, intervalMs: 3_600_000 },
        },
      },
    });
    const { harness, post } = context;
    await signIn(context);
    await post('open', { organization: acme.id });
    const { sessionId } = await harness.createWorkspace('api');
    const server = harness.workbench.createMcpServer();
    const [near, far] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test', version: '1.0.0' });
    await Promise.all([server.connect(far), client.connect(near)]);
    t.after(() => client.close());
    const save = title =>
      client.callTool({
        name: 'save_report',
        arguments: {
          sessionId,
          confirm: true,
          agentId: 'appsec-threat-modeler',
          title,
          markdown: '# Threat model\n\n### [TM-001] SQL injection\n- Severity: HIGH\n',
        },
      });
    const saved = await save('Made for Acme');
    assert.notEqual(saved.isError, true, JSON.stringify(saved.content));
    const deadline = Date.now() + 8000;
    while (!project.reports.size && Date.now() < deadline)
      await new Promise(resolve => setTimeout(resolve, 10));
    const [row] = project.reports.values();
    assert.equal(row?.org_id, acme.id);
    assert.equal(row.owner_github_id, OCTOCAT.githubId);
    const organization = { id: acme.id, name: 'Acme' };
    const reader = `/api/library/reports/${row.id}`;
    for (const path of [
      '/api/library/reports',
      '/api/library/findings',
      '/api/library/facets',
      reader,
    ]) {
      const theirs = await harness.api(path);
      assert.deepEqual([theirs.status, theirs.body.organization], [200, organization], path);
    }
    const unnamed = await harness.request('DELETE', reader);
    assert.deepEqual([unnamed.status, unnamed.body.code], [409, 'organization_changed']);
    assert.equal(project.report(acme, row.id).deleted_at, null);
    const named = await harness.request('DELETE', `${reader}?organization=${acme.id}`);
    assert.deepEqual(named.body, { ok: true, organization });
    assert.notEqual(project.report(acme, row.id).deleted_at, null);
    project.member(acme, OCTOCAT, 'viewer');
    await post('refresh', { now: true });
    const refused = await save('As a viewer');
    assert.equal(refused.isError, true);
    assert.match(JSON.stringify(refused.content), /You are a viewer in Acme/);
    assert.equal(project.reports.size, 1);
  });
});

describe('Feature: a page starts work only for the organization it shows', () => {
  const REVIEW = '# Code review\n\nNo material findings in the synthetic fixture.\n';
  const MODEL = { provider: 'lmstudio', model: 'fixture' };
  const INVICTI = fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'));

  it('Scenario: Given a window that still shows Acme after another one opened Beta, when it starts a run, a scanner set, an import, a ticket triage or a fleet scan, then each is refused and nothing runs; the same starts with Beta named go ahead', async t => {
    const project = await startOrganizationsLibrary(t);
    const acme = project.organization({ name: 'Acme' });
    const beta = project.organization({ name: 'Beta' });
    for (const org of [acme, beta]) project.member(org, OCTOCAT, 'analyst');
    let reviews = 0;
    const context = await workbench(t, project.stub, {
      env: {
        ...project.stub.env,
        THREATLINT_PROFILE_WORKER: undefined,
        THREATLINT_DOJO_URL: 'https://dojo.example.test',
        THREATLINT_DOJO_TOKEN: 'synthetic-token',
      },
      runProvider: async () => {
        reviews += 1;
        return REVIEW;
      },
      integrations: {
        convertToPdf,
        threatlintCli: async () => ({ code: 1, stdout: '', stderr: 'synthetic: no such finding' }),
        sharedLibrary: { fetchImpl: project.stub.fetchImpl, timings: QUIET },
      },
    });
    const { harness, post } = context;
    await signIn(context);
    await post('open', { organization: beta.id });
    const { sessionId } = await harness.createWorkspace('api');
    const socket = await harness.connect();
    const viaSocket = message => async named => {
      const events = await harness.run(socket, { ...message, ...named });
      return { code: events.at(-1).code, message: events.at(-1).message, events };
    };
    const viaRoute = (url, body) => async named => {
      const answer = await harness.api(url, { ...body, ...named });
      return { code: answer.body.code, message: answer.body.error, answer };
    };
    const starts = {
      run: viaSocket({
        action: 'run_pipeline',
        sessionId,
        agentIds: ['appsec-code-reviewer'],
        ...MODEL,
      }),
      set: viaSocket({ action: 'run_scanner_batch', tool: 'dojo', references: 'DOJO-1', ...MODEL }),
      import: viaRoute('/api/scan-import', {
        filename: 'invicti.json',
        content: INVICTI.toString('base64'),
      }),
      tickets: viaRoute('/api/issue-trackers/jira/triage', { references: 'SEC-7' }),
      fleet: viaRoute('/api/detect-xshell/scans', {
        ...MODEL,
        connections: [{ connectionId: 'source-1' }],
      }),
    };
    const kept = () =>
      [...harness.workbench.store.sessions.values()].flatMap(session => session.reports);
    for (const [name, start] of Object.entries(starts))
      for (const named of [{ organization: acme.id }, { organization: 'none' }, {}]) {
        const refused = await start(named);
        assert.equal(refused.code, 'organization_changed', name);
        assert.match(
          refused.message,
          named.organization
            ? /^The open organization has changed\. Nothing was/
            : /^This request does not say which organization its results are for\. Nothing was/,
          name,
        );
      }
    assert.equal(reviews, 0);
    assert.deepEqual(kept(), []);
    assert.deepEqual(harness.workbench.reviewSets.list(), [], 'no set was made');
    for (const [name, start] of Object.entries(starts)) {
      const { message = '' } = await start({ organization: beta.id });
      assert.doesNotMatch(message, /organization/, name);
    }
    const deadline = Date.now() + 8000;
    while (kept().length < 2 && Date.now() < deadline)
      await new Promise(resolve => setTimeout(resolve, 10));
    assert.deepEqual(
      kept().map(report => report.organization?.org),
      [beta.id, beta.id],
      'the run and the import',
    );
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
