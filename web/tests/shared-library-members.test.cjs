'use strict';

/**
 * Feature: the people of the open organization (web/lib/shared-library/organization-members.cjs and
 * web/lib/routes/shared-members.cjs), over HTTP: who sees them, how an administrator finds, adds,
 * invites, changes and removes someone, and how nobody else is ever changed by mistake.
 *
 * A small express app holds the routes over the real session, client and organizations. The project
 * is the 0004 project in memory of helpers/supabase-orgs-fake.cjs on 127.0.0.1, and GitHub a fake
 * fetch; no scenario reaches the network. The lookup alone is github-lookup.test.cjs.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const express = require('express');
const { createGitHubLookup } = require('../lib/github-lookup.cjs');
const { securityHeaders } = require('../lib/http.cjs');
const { createLaunchGuard, LAUNCH_HEADER } = require('../lib/launch-secret.cjs');
const { registerSharedMemberRoutes } = require('../lib/routes/shared-members.cjs');
const { createSupabaseClient } = require('../lib/shared-library/client.cjs');
const { callbackQuery } = require('../lib/shared-library/github-sign-in.cjs');
const { createOrganizationMembers } = require('../lib/shared-library/organization-members.cjs');
const { createOrganizations } = require('../lib/shared-library/organizations.cjs');
const { createSharedSession } = require('../lib/shared-library/session.cjs');
const {
  OCTOCAT,
  ALICE_GITHUB,
  PROVIDER_TOKEN,
  PROVIDER_REFRESH_TOKEN,
} = require('./helpers/supabase-auth-stub.cjs');
const {
  startOrganizationsProject,
  callName,
  BOB_GITHUB,
  CAROL_GITHUB,
} = require('./helpers/supabase-orgs-fake.cjs');

const BASE = '/api/shared-library/members';
const SECRET = 'a'.repeat(43);
const MINUTE = 60_000;
const ADD = 'threatlint_add_member';
const MEMBERS = 'threatlint_members';
const REMOVE = 'threatlint_remove_member';
const SET_ROLE = 'threatlint_set_role';
const SYNC = 'threatlint_sync_me';
const ACCEPT = 'threatlint_accept_organization';
const INVITE = 'threatlint_invite';
const REVOKE = 'threatlint_revoke_invitation';
const INVITATION = '11111111-1111-4111-8111-111111111111';
const NOT_CONFIRMED = login =>
  `Threatlint could not confirm which account @${login} is now. Try again later, or ask them to decline.`;
/** Each POST route with a body it accepts. */
const bodies = organization => [
  ['find', { organization, login: 'hubot' }],
  ['add', { organization, login: 'hubot', githubId: '480938', role: 'analyst' }],
  ['invite', { organization, login: 'hubot', role: 'analyst' }],
  ['revoke', { organization, invitation: INVITATION }],
  ['role', { organization, member: { githubId: BOB_GITHUB.githubId }, role: 'viewer' }],
  ['remove', { organization, member: { githubId: BOB_GITHUB.githubId } }],
];

/** GitHub: accounts by login, or { status }; calls are the logins asked for. */
function fakeGitHub() {
  const github = { accounts: new Map(), calls: [], gate: null };
  github.has = ({ login, githubId, name }, type = 'User') =>
    github.accounts.set(login, { login, id: Number(githubId), name, type });
  github.fetchImpl = async (url, init) => {
    assert.ok(url.startsWith('https://api.github.com/users/'), url);
    assert.equal(init.headers.Authorization, undefined);
    const login = decodeURIComponent(url.split('/').pop());
    github.calls.push(login);
    await github.gate;
    const account = github.accounts.get(login);
    if (!account || account.status) return new Response('{}', { status: account?.status || 404 });
    return Response.json(account);
  };
  for (const person of [OCTOCAT, ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB]) github.has(person);
  return github;
}

/** The routes over a project; shared false: no project is configured. */
async function setup(t, { signIn = 'github', launch, shared = true, ...options } = {}) {
  const project = await startOrganizationsProject(t, options);
  const { stub } = project;
  let time = Date.now();
  const now = () => time;
  stub.now = now;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-members-'));
  const logs = [];
  const typed = new Set();
  const log = message => logs.push(message);
  const github = fakeGitHub();
  const client = createSupabaseClient({
    url: stub.url,
    key: stub.key,
    fetchImpl: stub.fetchImpl,
  });
  const session = createSharedSession({
    config: { ...stub.config, signIn },
    storageDir: directory,
    client,
    now,
    log,
    membershipRetryMs: 5,
  });
  const organizations = createOrganizations({ session, client, now, log });
  const members = createOrganizationMembers({
    session,
    client,
    organizations,
    lookup: createGitHubLookup({ fetchImpl: github.fetchImpl }),
    now,
    log,
  });
  const app = express();
  const server = http.createServer(app);
  app.use(securityHeaders(server, { launch: launch && createLaunchGuard({ secret: launch }) }));
  app.use(express.json());
  registerSharedMemberRoutes(app, { shared: shared ? { members } : null, log });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    members.close();
    organizations.close();
    await Promise.all([members.settle(), organizations.settle(), session.settle()]);
    session.close();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const answers = [];
  const context = {
    project,
    stub,
    session,
    organizations,
    members,
    github,
    logs,
    answers,
    typed,
    base,
    advance: ms => {
      time += ms;
    },
  };
  const request = async (url, init) => {
    const response = await fetch(url, init);
    const body = await response.json();
    answers.push(body);
    assertNoSecret(context);
    return { status: response.status, body };
  };
  context.get = organization =>
    request(`${base}${BASE}?organization=${encodeURIComponent(organization)}`);
  context.post = (route, body) => {
    for (const login of [body.login, body.member?.login])
      if (typeof login === 'string' && /^[a-z0-9][\w-]{3,}$/i.test(login))
        typed.add(login.toLowerCase());
    return request(`${base}${BASE}/${route}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
  };
  return context;
}

/** No token or key in what was answered or logged, and no username or number in the log. */
function assertNoSecret({ stub, answers, logs, typed }) {
  const said = JSON.stringify([answers, logs]);
  for (const secret of [
    ...stub.tokens.keys(),
    ...stub.refreshTokens.keys(),
    PROVIDER_TOKEN,
    PROVIDER_REFRESH_TOKEN,
    stub.key,
  ])
    assert.equal(said.includes(secret), false, 'a secret was answered or logged');
  const logged = logs.join('\n');
  for (const { login, githubId } of [OCTOCAT, ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB])
    for (const personal of [login, githubId]) assert.equal(logged.includes(personal), false);
  for (const login of typed) assert.equal(logged.toLowerCase().includes(login), false, login);
}

async function signIn({ session, stub }, user = OCTOCAT) {
  const status = await session.startGitHubSignIn({ port: 41234 });
  const url = session.takeStart(new URL(status.signIn.link).pathname.split('/').pop());
  const { location } = await stub.authorize(url, { user });
  const back = new URL(location);
  const handed = session.takeAttempt(back.pathname.split('/').pop());
  assert.equal((await session.completeGitHubSignIn(handed, callbackQuery(back.search))).ok, true);
  assert.equal((await session.confirmGitHubSignIn(true)).state, 'signed_in');
}

/** octocat in Acme with this role, open here; alice is its other administrator. */
async function inAcme(t, role = 'administrator', options) {
  const context = await setup(t, options);
  const acme = context.project.organization({ name: 'Acme' });
  context.project.member(acme, OCTOCAT, role);
  await signIn(context);
  await context.organizations.open(acme.id);
  context.stub.calls.length = 0;
  return Object.assign(context, { acme, org: acme.id });
}

const callsOf = ({ stub }, name) => stub.calls.filter(call => call.name === callName(name));
const changes = ({ project }) =>
  project.events.filter(event => /member|role|invitation_(created|revoked)/.test(event.kind))
    .length;
/** The current membership rows of a person at the project. */
const rowsOf = ({ project }, person) =>
  [...project.memberships.values()].filter(
    row => row.github_id === person.githubId && row.ended_at === null,
  );
const find = (list, login) => list.members.filter(row => row.login === login);
function refused(answer, status, code, text) {
  assert.deepEqual([answer.status, answer.body.code], [status, code], JSON.stringify(answer.body));
  assert.deepEqual(Object.keys(answer.body).sort(), ['code', 'error']);
  if (text) assert.equal(answer.body.error, text);
}
function done(answer) {
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
  return answer.body;
}
/** Finds and adds a person through the page. */
async function addPerson(context, person, role = 'analyst') {
  const { org, post } = context;
  const { account } = done(await post('find', { organization: org, login: person.login }));
  assert.ok(account, 'found');
  const { githubId, login } = account;
  return done(await post('add', { organization: org, login, githubId, role }));
}
/** Holds GitHub's answers: asked() resolves once it was asked, release() lets it answer. */
function holdGitHub({ github }) {
  let release;
  github.gate = new Promise(resolve => {
    release = resolve;
  });
  const asked = async () => {
    while (!github.calls.length) await new Promise(resolve => setTimeout(resolve, 5));
  };
  return { asked, release };
}
/** A person accepts on another device. */
const accept = ({ project, org }, person) =>
  assert.equal(project.call(person, ACCEPT, { p_org: org }).status, 200);
/** The next call of a function: first meanwhile(), then answer (null: the project's own). */
function during({ stub }, name, meanwhile, answer = null) {
  const key = callName(name);
  stub.failures[key] = () => {
    delete stub.failures[key];
    meanwhile();
    return answer;
  };
}
/** Fails the next times calls of a function, without their effect, with this answer. */
function failNext({ stub }, name, answer, { times = 1, after = 0 } = {}) {
  const key = callName(name);
  stub.failures[key] = () => {
    if (after-- > 0) return null;
    if (!--times) delete stub.failures[key];
    return answer;
  };
}
const DOWN = Object.freeze({ status: 503, body: { message: 'down' } });
/** The project refuses the call as a stranger's. */
const gone = code => ({ status: 403, body: { code: '42501', message: `${code}: you are not` } });
/** Another change holds the organization: PostgreSQL undid the call. */
const BUSY = Object.freeze({ status: 500, body: { code: '55P03', message: 'lock timeout' } });

describe('Feature: who is in the organization', () => {
  it('Scenario: Given an administrator, when the list is read, then it holds everyone, the open invitations, numbers as text, and nothing of whose account a waiting person is', async t => {
    const context = await inAcme(t);
    const { project, acme, org } = context;
    project.member(acme, BOB_GITHUB, 'viewer', { accepted: false });
    const id = project.invitation(acme, 'carol-beta', 'viewer');
    const body = done(await context.get(org));
    assert.deepEqual(Object.keys(body), ['organization', 'role', 'members', 'invitations']);
    assert.deepEqual(body.organization, { id: org, name: 'Acme' });
    assert.equal(body.role, 'administrator');
    const alice = { githubId: ALICE_GITHUB.githubId, login: ALICE_GITHUB.login };
    assert.deepEqual(
      body.members.map(({ addedAt, ...row }) => {
        assert.ok(Date.parse(addedAt));
        return row;
      }),
      [
        {
          ...alice,
          name: ALICE_GITHUB.name,
          role: 'administrator',
          via: 'creator',
          invitation: null,
          addedBy: null,
          accepted: true,
          paused: false,
          you: false,
        },
        {
          githubId: OCTOCAT.githubId,
          login: OCTOCAT.login,
          name: OCTOCAT.name,
          role: 'administrator',
          via: 'github_account',
          invitation: null,
          addedBy: alice,
          accepted: true,
          paused: false,
          you: true,
        },
        {
          githubId: null,
          login: BOB_GITHUB.login,
          name: null,
          role: 'viewer',
          via: 'github_account',
          invitation: null,
          addedBy: alice,
          accepted: false,
          paused: false,
          you: false,
        },
      ],
    );
    const [{ createdAt, expiresAt, ...invitation }] = body.invitations;
    assert.deepEqual(invitation, { id, login: 'carol-beta', role: 'viewer', invitedBy: alice });
    assert.equal(Date.parse(expiresAt) - Date.parse(createdAt), 7 * 24 * 60 * MINUTE);
    assert.equal(JSON.stringify(body).includes(BOB_GITHUB.githubId), false);
    assert.equal(context.github.calls.length, 0);
    assert.equal(callsOf(context, SYNC).length, 0, 'reading writes no event');
  });

  it('Scenario: Given a viewer or an analyst, when they read the list, then they see the people and not the invitations', async t => {
    for (const role of ['viewer', 'analyst']) {
      const context = await inAcme(t, role);
      context.project.invitation(context.acme, 'carol-beta');
      const body = done(await context.get(context.org));
      assert.equal(body.role, role);
      assert.equal('invitations' in body, false);
      assert.equal(body.members.length, 2);
    }
  });

  it('Scenario: Given rows of the project that are not valid, when the list is read, then text is cleaned, a number past the safe integers or of a waiting person is not told, and a row that is not usable is left out', async t => {
    const context = await inAcme(t);
    const rtl = String.fromCodePoint(0x202e);
    const row = {
      githubId: 583231,
      login: 'octocat',
      name: `The${rtl}\nOctocat`,
      role: 'viewer',
      via: 'creator',
      invitation: 'x',
      addedBy: { githubId: 'x', login: 'y' },
      addedAt: 'yesterday',
      accepted: true,
      paused: 'yes',
    };
    const open = { id: INVITATION, login: 'hubot', role: 'viewer' };
    failNext(context, MEMBERS, {
      status: 200,
      body: {
        members: [
          row,
          { ...row, githubId: 2 ** 53, login: '<b>', via: 'magic' },
          { ...row, role: 'owner' },
          { ...row, accepted: 'yes' },
          null,
          { ...row, githubId: 1000002, login: 'bob-acme', accepted: false },
        ],
        invitations: [
          { ...open, id: 'x' },
          { ...open, login: 'alice@example.com' },
          { ...open, role: 'owner' },
          null,
          { ...open, invitedBy: 'alice', createdAt: 7, expiresAt: 'soon' },
        ],
      },
    });
    const { members, invitations } = done(await context.get(context.org));
    assert.equal(members.length, 3);
    assert.deepEqual([members[2].githubId, members[2].accepted], [null, false]);
    assert.deepEqual(invitations, [{ ...open, invitedBy: null, createdAt: null, expiresAt: null }]);
    assert.deepEqual(members[0], {
      githubId: '583231',
      login: 'octocat',
      name: 'The Octocat',
      role: 'viewer',
      via: 'creator',
      invitation: null,
      addedBy: null,
      addedAt: null,
      accepted: true,
      paused: null,
      you: true,
    });
    assert.deepEqual([members[1].githubId, members[1].login, members[1].via], [null, null, null]);
    failNext(context, MEMBERS, { status: 200, body: { members: 'none' } });
    refused(await context.get(context.org), 503, 'library_unavailable');
  });
});

describe('Feature: finding a GitHub account', () => {
  it('Scenario: Given an administrator, when they press Find, then each result is a 200, and GitHub was asked only then', async t => {
    const context = await inAcme(t);
    const { github, org, post } = context;
    const ask = async login => done(await post('find', { organization: org, login }));
    assert.deepEqual(await ask(' @Bob-Acme '), {
      result: 'found',
      account: { githubId: BOB_GITHUB.githubId, login: BOB_GITHUB.login, name: BOB_GITHUB.name },
    });
    github.has({ login: 'acme', githubId: '7', name: 'Acme' }, 'Organization');
    github.accounts.set('slow', { status: 429 });
    github.accounts.set('broken', { status: 500 });
    assert.deepEqual(await ask('mona-cat_octo'), { result: 'unknown' });
    assert.deepEqual(await ask('acme'), { result: 'not_a_person' });
    assert.deepEqual(await ask('slow'), { result: 'limited' });
    assert.deepEqual(await ask('broken'), { result: 'unreachable' });
    assert.deepEqual(github.calls, ['bob-acme', 'mona-cat_octo', 'acme', 'slow', 'broken']);
    assert.equal(changes(context), 0);
  });

  it('Scenario: Given an email address or text that is no username, when it is sent, then 400 says what to enter, and neither GitHub nor the project is asked', async t => {
    const { github, org, post, stub } = await inAcme(t);
    for (const route of ['find', 'add', 'invite']) {
      const send = login => post(route, { organization: org, login, role: 'viewer' });
      refused(
        await send('alice@example.com'),
        400,
        'invalid_login',
        'Use a GitHub username here. Invitations by email are sent from the Threatlint web app.',
      );
      for (const login of ['', 'a b', '-a', '../x', 'a'.repeat(40), null, 7, ['bob-acme']])
        refused(
          await send(login),
          400,
          'invalid_login',
          'Enter a GitHub username, such as octocat.',
        );
    }
    assert.equal(github.calls.length, 0);
    assert.equal(stub.calls.length, 0);
  });

  it('Scenario: Given a viewer or an analyst, when they use an administrator’s route, then 403 forbidden, and no username reaches GitHub', async t => {
    for (const role of ['viewer', 'analyst']) {
      const context = await inAcme(t, role);
      context.project.member(context.acme, BOB_GITHUB, 'viewer');
      context.project.member(context.acme, CAROL_GITHUB, 'viewer', { accepted: false });
      const member = { login: CAROL_GITHUB.login };
      for (const [route, body] of [
        ...bodies(context.org),
        ['role', { organization: context.org, member, role: 'analyst' }],
        ['remove', { organization: context.org, member }],
      ])
        refused(
          await context.post(route, body),
          403,
          'forbidden',
          'Your role in Acme does not allow this.',
        );
      assert.equal(context.github.calls.length, 0);
      assert.equal(changes(context), 0);
      assert.equal(callsOf(context, SYNC).length, 0, 'the role here was right');
    }
  });

  it('Scenario: Given an administrator who was demoted, when this computer still says administrator, then Find is refused before GitHub is asked, and the status is put right', async t => {
    const context = await inAcme(t);
    context.project.member(context.acme, OCTOCAT, 'viewer');
    assert.equal(context.organizations.active().role, 'administrator');
    refused(
      await context.post('find', { organization: context.org, login: 'bob-acme' }),
      403,
      'forbidden',
    );
    assert.equal(context.github.calls.length, 0);
    assert.equal(context.organizations.active().role, 'viewer');
  });
});

describe('Feature: adding the account that was shown', () => {
  it('Scenario: Given an account that was found, when it is added, then that number is pinned, and one the page did not get from GitHub is refused', async t => {
    const context = await inAcme(t);
    const { org, post } = context;
    const add = githubId =>
      post('add', { organization: org, login: 'bob-acme', githubId, role: 'analyst' });
    done(await post('find', { organization: org, login: 'bob-acme' }));
    for (const other of [CAROL_GITHUB.githubId, Number(BOB_GITHUB.githubId), undefined, null])
      refused(await add(other), 409, 'find_first');
    assert.equal(callsOf(context, ADD).length, 0);
    const body = done(await add(BOB_GITHUB.githubId));
    const [row] = find(body, 'bob-acme');
    assert.deepEqual([row.accepted, row.githubId, row.role], [false, null, 'analyst']);
    assert.equal(rowsOf(context, BOB_GITHUB).length, 1);
    assert.equal(rowsOf(context, CAROL_GITHUB).length, 0);
    assert.deepEqual(callsOf(context, ADD)[0].body, {
      p_org: org,
      p_github_id: 1000002,
      p_login: 'bob-acme',
      p_name: 'Bob',
      p_role: 'analyst',
    });
    refused(
      await add(BOB_GITHUB.githubId),
      409,
      'find_first',
      'Find @bob-acme on GitHub first, then add them.',
    );
  });

  it('Scenario: Given two pages that found one username while it moved to another account, when the first adds the account it shows, then it has to look again, and nobody is added', async t => {
    const context = await inAcme(t);
    const { org, post, github } = context;
    const lookUp = async () => done(await post('find', { organization: org, login: 'bob-acme' }));
    const first = await lookUp();
    github.has({ ...CAROL_GITHUB, login: 'bob-acme' });
    const second = await lookUp();
    const add = ({ account }) =>
      post('add', {
        organization: org,
        login: account.login,
        githubId: account.githubId,
        role: 'administrator',
      });
    refused(await add(first), 409, 'find_first');
    assert.equal(rowsOf(context, BOB_GITHUB).length + rowsOf(context, CAROL_GITHUB).length, 0);
    done(await add(second));
    assert.equal(rowsOf(context, CAROL_GITHUB).length, 1);
  });

  it('Scenario: Given no lookup, an old one, one for another organization or of another sign-in, when someone is added, then 409 find_first and nobody is added', async t => {
    const context = await inAcme(t);
    const { org, post, project, organizations } = context;
    const beta = project.organization({ name: 'Beta' });
    project.member(beta, OCTOCAT, 'administrator');
    const { githubId } = BOB_GITHUB;
    const body = { organization: org, login: 'bob-acme', githubId, role: 'viewer' };
    const lookUp = async () => done(await post('find', body));
    refused(await post('add', body), 409, 'find_first');
    await lookUp();
    context.advance(10 * MINUTE);
    refused(await post('add', body), 409, 'find_first');
    await lookUp();
    context.advance(-MINUTE);
    refused(await post('add', body), 409, 'find_first');
    await lookUp();
    await organizations.open(beta.id);
    refused(await post('add', { ...body, organization: beta.id }), 409, 'find_first');
    await organizations.open(org);
    refused(await post('add', body), 409, 'find_first');
    await lookUp();
    await context.session.signOut();
    await signIn(context);
    refused(await post('add', body), 409, 'find_first');
    await lookUp();
    context.github.accounts.delete('bob-acme');
    assert.equal((await lookUp()).result, 'unknown');
    refused(await post('add', body), 409, 'find_first');
    assert.equal(rowsOf(context, BOB_GITHUB).length, 0);
  });

  it('Scenario: Given 21 accounts that were found, when the first is added, then it has to be found again; the second does not', async t => {
    const { github, org, post } = await inAcme(t);
    for (let n = 1; n <= 21; n++) {
      github.has({ login: `person-${n}`, githubId: String(2000 + n), name: null });
      done(await post('find', { organization: org, login: `person-${n}` }));
    }
    const add = (login, githubId) =>
      post('add', { organization: org, login, githubId, role: 'viewer' });
    refused(await add('person-1', '2001'), 409, 'find_first');
    done(await add('person-2', '2002'));
  });

  it('Scenario: Given someone who is in already, a limit, or a role that is none, when they are added, then the refusal says so', async t => {
    const context = await inAcme(t);
    const { org, post, project } = context;
    const add = ({ login, githubId }, role = 'viewer') =>
      post('add', { organization: org, login, githubId, role });
    done(await post('find', { organization: org, login: ALICE_GITHUB.login }));
    refused(
      await add(ALICE_GITHUB),
      409,
      'already_member',
      `@${ALICE_GITHUB.login} is already in Acme, or already added.`,
    );
    done(await post('find', { organization: org, login: 'bob-acme' }));
    for (const role of ['owner', '', null, 'Viewer', ['viewer']])
      refused(await add(BOB_GITHUB, role), 400, 'invalid_role');
    project.settings.adds_per_org_per_hour = 0;
    const limited = await add(BOB_GITHUB);
    refused(limited, 409, 'limit');
    assert.match(limited.body.error, /^this organization added 0 people/);
    project.settings.adds_per_org_per_hour = 100;
    done(await add(BOB_GITHUB));
  });
});

describe('Feature: inviting a username', () => {
  it('Scenario: Given an account that GitHub does not show, when it is invited, then the invitation is listed; revoked, it is gone, and a second time 404', async t => {
    const context = await inAcme(t);
    const { org, post } = context;
    const invited = done(
      await post('invite', { organization: org, login: '@Mona-Cat_Octo', role: 'analyst' }),
    );
    const [invitation] = invited.invitations;
    assert.deepEqual([invitation.login, invitation.role], ['mona-cat_octo', 'analyst']);
    assert.equal(invitation.invitedBy.githubId, OCTOCAT.githubId);
    assert.equal(context.github.calls.length, 0);
    const revoke = id => post('revoke', { organization: org, invitation: id });
    assert.deepEqual(done(await revoke(invitation.id.toUpperCase())).invitations, []);
    refused(
      await revoke(invitation.id),
      404,
      'not_found',
      'That is no longer there. The list has been updated.',
    );
    for (const id of [undefined, 'x', 7, [invitation.id]])
      refused(await revoke(id), 400, 'invalid_invitation');
  });

  it('Scenario: Given an invited person who signed in and has not accepted, when the administrator acts, then the entry is revoked by its invitation and never changed by its username', async t => {
    const context = await inAcme(t);
    const { org, post, project } = context;
    done(await post('invite', { organization: org, login: CAROL_GITHUB.login, role: 'viewer' }));
    project.signIn(CAROL_GITHUB);
    assert.equal(project.call(CAROL_GITHUB, SYNC).status, 200);
    const body = done(await context.get(org));
    const [row] = find(body, CAROL_GITHUB.login);
    assert.deepEqual(
      [row.accepted, row.via, row.githubId, body.invitations],
      [false, 'github_login', null, []],
    );
    assert.ok(row.invitation);
    const member = { login: CAROL_GITHUB.login };
    refused(await post('remove', { organization: org, member }), 409, 'account_not_confirmed');
    refused(
      await post('role', { organization: org, member, role: 'analyst' }),
      409,
      'account_not_confirmed',
    );
    assert.equal(context.github.calls.length, 0);
    const after = done(await post('revoke', { organization: org, invitation: row.invitation }));
    assert.equal(find(after, CAROL_GITHUB.login).length, 0);
  });
});

describe('Feature: changing and removing a member', () => {
  it('Scenario: Given a member who accepted, when their role is set and they are removed, then the list shows it, and GitHub is not asked', async t => {
    const context = await inAcme(t);
    const { org, post } = context;
    context.project.member(context.acme, BOB_GITHUB, 'viewer');
    const member = { githubId: BOB_GITHUB.githubId };
    const changed = done(await post('role', { organization: org, member, role: 'analyst' }));
    assert.equal(find(changed, 'bob-acme')[0].role, 'analyst');
    assert.equal('notice' in changed, false);
    const removed = done(await post('remove', { organization: org, member }));
    assert.equal(find(removed, 'bob-acme').length, 0);
    refused(await post('remove', { organization: org, member }), 404, 'not_found');
    assert.equal(context.github.calls.length, 0);
    assert.equal(callsOf(context, SYNC).length, 0);
  });

  it('Scenario: Given the number of someone who has not accepted, or a member that names nobody, when it is sent, then it is refused and nobody changes', async t => {
    const context = await inAcme(t);
    const { org, post } = context;
    context.project.member(context.acme, BOB_GITHUB, 'viewer', { accepted: false });
    for (const [route, more] of [
      ['remove', {}],
      ['role', { role: 'administrator' }],
    ]) {
      const send = member => post(route, { organization: org, member, ...more });
      refused(await send({ githubId: BOB_GITHUB.githubId }), 404, 'not_found');
      for (const member of [
        undefined,
        null,
        {},
        [],
        'bob-acme',
        { githubId: 1000002 },
        { githubId: '0' },
        { githubId: '1', login: 'bob-acme' },
        { login: 'bob@example.com' },
        { login: null },
      ])
        refused(await send(member), 400, 'invalid_member');
    }
    refused(
      await post('role', { organization: org, member: { login: 'bob-acme' }, role: 'owner' }),
      400,
      'invalid_role',
    );
    assert.equal(changes(context), 0);
  });

  it('Scenario: Given two administrators, when one gives up the role, then the status says so before the answer; removing oneself is told to use Leave', async t => {
    const context = await inAcme(t);
    const { org, post, organizations } = context;
    const member = { githubId: OCTOCAT.githubId };
    refused(
      await post('remove', { organization: org, member }),
      409,
      'use_leave',
      'Use Leave Acme instead.',
    );
    const body = done(await post('role', { organization: org, member, role: 'viewer' }));
    assert.equal(body.role, 'viewer');
    assert.equal('invitations' in body, false);
    assert.equal(organizations.active().role, 'viewer');
    assert.equal(callsOf(context, SYNC).length, 1);
  });

  it('Scenario: Given the only administrator, when they give up the role, then 409 last_admin and nothing changes', async t => {
    const context = await inAcme(t);
    context.project.end(context.acme, ALICE_GITHUB);
    refused(
      await context.post('role', {
        organization: context.org,
        member: { githubId: OCTOCAT.githubId },
        role: 'analyst',
      }),
      409,
      'last_admin',
      "You are Acme's only administrator. Make someone else an administrator first.",
    );
    assert.equal(context.organizations.active().role, 'administrator');
  });
});

describe('Feature: changing someone who has not accepted, by their username', () => {
  const bob = { login: BOB_GITHUB.login };

  it('Scenario: Given a person this administrator added in this launch, when the username has moved to another account, then the number that was pinned is used, again after a new role, and GitHub is not asked', async t => {
    const context = await inAcme(t);
    const { org, post, github } = context;
    await addPerson(context, BOB_GITHUB);
    github.has({ ...CAROL_GITHUB, login: BOB_GITHUB.login });
    const asked = github.calls.length;
    for (const role of ['viewer', 'administrator']) {
      const body = done(await post('role', { organization: org, member: bob, role }));
      assert.equal(find(body, bob.login)[0].role, role);
      assert.equal('notice' in body, false, body.notice);
    }
    const body = done(await post('remove', { organization: org, member: bob }));
    assert.equal(find(body, bob.login).length, 0);
    assert.equal('notice' in body, false, body.notice);
    assert.equal(rowsOf(context, BOB_GITHUB).length, 0);
    assert.equal(github.calls.length, asked);
  });

  for (const [who, actor] of [
    ['another administrator', ALICE_GITHUB],
    ['the same administrator, on another device,', OCTOCAT],
  ])
    it(`Scenario: Given an entry that ${who} replaced, when it is changed, then GitHub says whose number it is; what was pinned here before for that username is not used`, async t => {
      const context = await inAcme(t);
      const { org, post, project, github } = context;
      await addPerson(context, BOB_GITHUB);
      // Meanwhile that entry was removed, and the account that has the username now was added.
      project.call(actor, REMOVE, { p_org: org, p_github_id: 1000002 });
      const moved = { ...CAROL_GITHUB, login: BOB_GITHUB.login };
      project.call(actor, ADD, {
        p_org: org,
        p_github_id: 1000003,
        p_login: moved.login,
        p_name: null,
        p_role: 'viewer',
      });
      github.has(moved);
      github.calls.length = 0;
      const body = done(await post('role', { organization: org, member: bob, role: 'analyst' }));
      assert.deepEqual(github.calls, [bob.login]);
      assert.equal(find(body, bob.login)[0].role, 'analyst');
      assert.equal(rowsOf(context, CAROL_GITHUB)[0].role, 'analyst');
      // The entry is this administrator's grant now, and the number is known.
      done(await post('remove', { organization: org, member: bob }));
      assert.equal(github.calls.length, 1);
      assert.equal(rowsOf(context, CAROL_GITHUB).length, 0);
    });

  it('Scenario: Given a renamed account whose old username now belongs to a member who accepted, when the waiting entry is changed or removed, then it is refused, and that member is untouched', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme, github } = context;
    project.member(acme, BOB_GITHUB, 'viewer', { accepted: false });
    project.member(acme, CAROL_GITHUB, 'analyst');
    github.has({ ...CAROL_GITHUB, login: BOB_GITHUB.login });
    refused(
      await post('role', { organization: org, member: bob, role: 'administrator' }),
      409,
      'account_not_confirmed',
      NOT_CONFIRMED(bob.login),
    );
    refused(
      await post('remove', { organization: org, member: bob }),
      409,
      'account_not_confirmed',
      NOT_CONFIRMED(bob.login),
    );
    assert.equal(rowsOf(context, CAROL_GITHUB)[0].role, 'analyst');
    assert.equal(rowsOf(context, BOB_GITHUB)[0].role, 'viewer');
    assert.equal(callsOf(context, REMOVE).length + callsOf(context, SET_ROLE).length, 0);
  });

  it('Scenario: Given two waiting entries with one username, or none, when it is changed, then it is refused before GitHub is asked', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme, github } = context;
    refused(
      await post('remove', { organization: org, member: bob }),
      409,
      'account_not_confirmed',
      NOT_CONFIRMED(bob.login),
    );
    project.member(acme, BOB_GITHUB, 'viewer', { accepted: false });
    project.member(acme, { ...CAROL_GITHUB, login: bob.login }, 'viewer', { accepted: false });
    refused(await post('remove', { organization: org, member: bob }), 409, 'account_not_confirmed');
    assert.equal(github.calls.length, 0);
    assert.equal(changes(context), 0);
  });

  it('Scenario: Given GitHub names no account, or one the organization does not have, when the entry is changed, then the same refusal, and nobody changes', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme, github } = context;
    project.member(acme, BOB_GITHUB, 'viewer', { accepted: false });
    for (const answer of [
      { status: 404 },
      { status: 403 },
      { status: 500 },
      { login: bob.login, id: 1000002, type: 'Organization' },
      { login: bob.login, id: 9999, type: 'User' },
    ]) {
      github.accounts.set(bob.login, answer);
      for (const [route, more] of [
        ['remove', {}],
        ['role', { role: 'analyst' }],
      ])
        refused(
          await post(route, { organization: org, member: bob, ...more }),
          409,
          'account_not_confirmed',
          NOT_CONFIRMED(bob.login),
        );
    }
    assert.equal(changes(context), 0);
  });

  it('Scenario: Given the username now belongs to another person who has not accepted, when the entry is changed or removed, then the list comes with a notice that names whose entry changed instead', async t => {
    for (const [route, more, said] of [
      ['role', { role: 'administrator' }, 'changed'],
      ['remove', {}, 'removed'],
    ]) {
      const context = await inAcme(t);
      const { org, post, project, acme, github } = context;
      project.member(acme, BOB_GITHUB, 'viewer', { accepted: false });
      project.member(acme, CAROL_GITHUB, 'viewer', { accepted: false });
      github.has({ ...CAROL_GITHUB, login: bob.login });
      const body = done(await post(route, { organization: org, member: bob, ...more }));
      assert.equal(
        body.notice,
        `@bob-acme was not ${said}. That username may belong to another GitHub account now, and another entry changed instead: @carol-beta. Check the list.`,
      );
      assert.equal(find(body, bob.login)[0].role, 'viewer');
      assert.equal(rowsOf(context, BOB_GITHUB)[0].role, 'viewer');
    }
  });

  it('Scenario: Given another entry that changes at the same time, when the person is removed, then the notice says both', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme, stub } = context;
    project.member(acme, CAROL_GITHUB, 'viewer', { accepted: false });
    await addPerson(context, BOB_GITHUB);
    stub.failures[callName(REMOVE)] = () => {
      project.call(CAROL_GITHUB, 'threatlint_accept_organization', { p_org: org });
      return null;
    };
    const body = done(await post('remove', { organization: org, member: bob }));
    assert.equal(find(body, bob.login).length, 0);
    assert.equal(
      body.notice,
      '@bob-acme was removed, but another entry changed as well: @carol-beta. Check the list.',
    );
  });
});

describe('Feature: someone accepts while an administrator changes them', () => {
  const bob = { login: BOB_GITHUB.login };
  const CHANGES = [
    ['remove', {}],
    ['role', { role: 'administrator' }],
  ];
  /** bob-acme and carol-beta wait, and carol's account has the username bob-acme now. */
  async function moved(t) {
    const context = await inAcme(t);
    const { project, acme, github } = context;
    project.member(acme, BOB_GITHUB, 'viewer', { accepted: false });
    project.member(acme, CAROL_GITHUB, 'viewer', { accepted: false });
    github.has({ ...CAROL_GITHUB, login: bob.login });
    return context;
  }

  it('Scenario: Given the username moved to another waiting person, when that person, or the one who is meant, accepts while GitHub is asked, then it is refused and nobody changes', async t => {
    for (const [route, more] of CHANGES)
      for (const person of [CAROL_GITHUB, BOB_GITHUB]) {
        const context = await moved(t);
        const { asked, release } = holdGitHub(context);
        const changing = context.post(route, { organization: context.org, member: bob, ...more });
        await asked();
        accept(context, person);
        release();
        refused(await changing, 409, 'account_not_confirmed', NOT_CONFIRMED(bob.login));
        assert.equal(changes(context), 1, 'only that they accepted');
        for (const waiting of [BOB_GITHUB, CAROL_GITHUB])
          assert.equal(rowsOf(context, waiting)[0].role, 'viewer');
      }
  });

  it('Scenario: Given the entry was replaced while GitHub is asked, when it is changed, then it is refused', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme } = context;
    project.member(acme, BOB_GITHUB, 'viewer', { accepted: false });
    const { asked, release } = holdGitHub(context);
    const removing = post('remove', { organization: org, member: bob });
    await asked();
    project.call(ALICE_GITHUB, SET_ROLE, { p_org: org, p_github_id: 1000002, p_role: 'analyst' });
    release();
    refused(await removing, 409, 'account_not_confirmed');
    assert.equal(rowsOf(context, BOB_GITHUB)[0].role, 'analyst');
  });

  it('Scenario: Given the person accepts just before their role is set, or just after, when it is answered, then it is done, without a notice', async t => {
    const first = await inAcme(t);
    const change = ({ org, post }) =>
      post('role', { organization: org, member: bob, role: 'administrator' });
    await addPerson(first, BOB_GITHUB, 'viewer');
    during(first, SET_ROLE, () => accept(first, BOB_GITHUB));
    const after = await inAcme(t);
    await addPerson(after, BOB_GITHUB, 'viewer');
    let reads = 0;
    after.stub.failures[callName(MEMBERS)] = () => {
      if (++reads === 2) accept(after, BOB_GITHUB);
      return null;
    };
    for (const context of [first, after]) {
      const body = done(await change(context));
      const [row] = body.members.filter(item => item.githubId === BOB_GITHUB.githubId);
      assert.deepEqual([row.accepted, row.role], [true, 'administrator']);
      assert.equal('notice' in body, false, body.notice);
    }
  });

  it('Scenario: Given the person accepts and the removal or the revoke does not happen, when the answer is missing, then 503, never a success', async t => {
    for (const answer of [DOWN, BUSY]) {
      const added = await inAcme(t);
      await addPerson(added, BOB_GITHUB, 'administrator');
      during(added, REMOVE, () => accept(added, BOB_GITHUB), answer);
      refused(
        await added.post('remove', { organization: added.org, member: bob }),
        503,
        'library_unavailable',
      );
      assert.equal(rowsOf(added, BOB_GITHUB).length, 1);

      for (const bound of [true, false]) {
        const invited = await inAcme(t);
        const { project, org, acme } = invited;
        const invitation = project.invitation(acme, bob.login, 'administrator');
        const join = () => {
          project.signIn(BOB_GITHUB);
          assert.equal(project.call(BOB_GITHUB, SYNC).status, 200);
        };
        if (bound) join();
        during(
          invited,
          REVOKE,
          () => {
            if (!bound) join();
            accept(invited, BOB_GITHUB);
          },
          answer,
        );
        const revoke = () => invited.post('revoke', { organization: org, invitation });
        refused(await revoke(), 503, 'library_unavailable');
        refused(await revoke(), 404, 'not_found');
        assert.equal(rowsOf(invited, BOB_GITHUB).length, 1);
      }
    }
  });

  it('Scenario: Given another administrator gave the person a new role and they accepted, when the removal does not happen, then 503', async t => {
    const context = await inAcme(t);
    const { org, post, project } = context;
    await addPerson(context, BOB_GITHUB);
    during(
      context,
      REMOVE,
      () => {
        const role = { p_org: org, p_github_id: 1000002, p_role: 'viewer' };
        assert.equal(project.call(ALICE_GITHUB, SET_ROLE, role).status, 204);
        accept(context, BOB_GITHUB);
      },
      DOWN,
    );
    refused(await post('remove', { organization: org, member: bob }), 503, 'library_unavailable');
  });

  it('Scenario: Given the number from GitHub reached another waiting person, when the answer is lost, then the notice still names them', async t => {
    for (const [route, more] of CHANGES) {
      const context = await moved(t);
      context.project.loseAnswer(route === 'role' ? SET_ROLE : REMOVE);
      const body = done(
        await context.post(route, { organization: context.org, member: bob, ...more }),
      );
      assert.match(body.notice, /^@bob-acme was not (removed|changed)\..* instead: @carol-beta\./);
      assert.equal(find(body, bob.login)[0].role, 'viewer');
    }
  });

  it('Scenario: Given the number from GitHub reached another waiting person, when the one who is meant accepts just then, then the notice does not say that they were changed', async t => {
    for (const [route, more] of [
      ['remove', {}],
      ['role', { role: 'viewer' }],
    ]) {
      const context = await moved(t);
      during(context, route === 'role' ? SET_ROLE : REMOVE, () => accept(context, BOB_GITHUB));
      const body = done(
        await context.post(route, { organization: context.org, member: bob, ...more }),
      );
      assert.match(body.notice, /^@bob-acme was not (removed|changed)\..* instead: @carol-beta\./);
      assert.equal(rowsOf(context, BOB_GITHUB).length, 1);
    }
  });

  it('Scenario: Given a number that was pinned here, when the change does not happen while someone else accepts, then 503, as it did not reach them', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme } = context;
    project.member(acme, CAROL_GITHUB, 'viewer', { accepted: false });
    await addPerson(context, BOB_GITHUB);
    during(context, REMOVE, () => accept(context, CAROL_GITHUB), DOWN);
    refused(await post('remove', { organization: org, member: bob }), 503, 'library_unavailable');
  });
});

describe('Feature: what ends together with an administrator', () => {
  it('Scenario: Given an administrator who added and invited people, when they are demoted or removed, then the notice names who lost their place, and nobody who stays', async t => {
    for (const [route, more] of [
      ['role', { role: 'viewer' }],
      ['remove', {}],
    ]) {
      const context = await inAcme(t);
      const { org, post, project, acme } = context;
      project.member(acme, BOB_GITHUB, 'administrator');
      project.member(acme, CAROL_GITHUB, 'viewer', { accepted: false, addedBy: BOB_GITHUB });
      project.invitation(acme, 'mona-cat_octo', 'viewer', { by: BOB_GITHUB });
      project.invitation(acme, 'hubot', 'viewer');
      const member = { githubId: BOB_GITHUB.githubId };
      const body = done(await post(route, { organization: org, member, ...more }));
      assert.equal(
        body.notice,
        'What an administrator added or invited, and nobody has accepted, ends with their role. These ended as well: @carol-beta, @mona-cat_octo.',
      );
      assert.deepEqual(
        body.invitations.map(row => row.login),
        ['hubot'],
      );
    }
  });

  it('Scenario: Given one of them accepts and another is invited by someone else just before, when the administrator is demoted, then nobody lost their place, and there is no notice', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme } = context;
    project.member(acme, BOB_GITHUB, 'administrator');
    project.member(acme, CAROL_GITHUB, 'viewer', { accepted: false, addedBy: BOB_GITHUB });
    project.invitation(acme, 'mona-cat_octo', 'viewer', { by: BOB_GITHUB });
    during(context, SET_ROLE, () => {
      accept(context, CAROL_GITHUB);
      const again = { p_org: org, p_login: 'mona-cat_octo', p_role: 'viewer' };
      assert.equal(project.call(ALICE_GITHUB, INVITE, again).status, 200);
    });
    const member = { githubId: BOB_GITHUB.githubId };
    const body = done(await post('role', { organization: org, member, role: 'viewer' }));
    assert.equal('notice' in body, false, body.notice);
    assert.equal(body.invitations.length, 1);
  });
});

describe('Feature: a call that does not go as asked', () => {
  it('Scenario: Given another organization is open here, when a page that shows Acme sends anything, then 409 organization_changed and the project is not asked', async t => {
    const context = await inAcme(t);
    const { org, project, organizations, stub } = context;
    const beta = project.organization({ name: 'Beta' });
    project.member(beta, OCTOCAT, 'administrator');
    await organizations.open(beta.id);
    stub.calls.length = 0;
    refused(await context.get(org), 409, 'organization_changed');
    for (const [route, body] of bodies(org))
      refused(await context.post(route, body), 409, 'organization_changed');
    await organizations.notNow();
    refused(await context.get(beta.id), 409, 'organization_changed');
    for (const organization of ['', 'acme', 'org_', 'org_a b'])
      refused(await context.get(organization), 400, 'invalid_organization');
    const twice = await fetch(`${context.base}${BASE}?organization=${org}&organization=${org}`);
    assert.equal(twice.status, 400);
    for (const [route, body] of bodies({ id: org }))
      refused(await context.post(route, body), 400, 'invalid_organization');
    assert.equal(stub.calls.length, 0);
    assert.equal(context.github.calls.length, 0);
  });

  it('Scenario: Given a person who was removed, when they read the list, then one sync confirms it, 403 not_member, and the status names the loss', async t => {
    const context = await inAcme(t);
    context.project.end(context.acme, OCTOCAT);
    refused(
      await context.get(context.org),
      403,
      'not_member',
      'You no longer have access to Acme. What you made for it stays there.',
    );
    assert.equal(callsOf(context, SYNC).length, 1);
    assert.deepEqual(context.organizations.block().lost, { id: context.org, name: 'Acme' });
  });

  it('Scenario: Given a refusal as no member that the project does not confirm, when the list is read, then 503, and the organization stays open', async t => {
    const context = await inAcme(t);
    for (const code of ['not_member', 'not_accepted']) {
      failNext(context, MEMBERS, gone(code));
      refused(
        await context.get(context.org),
        ...[503, 'library_unavailable', 'Your access was confirmed again just now. Try again.'],
      );
    }
    failNext(context, MEMBERS, gone('not_member'));
    failNext(context, SYNC, DOWN);
    refused(await context.get(context.org), 503, 'library_unavailable');
    assert.equal(context.organizations.active().id, context.org);
  });

  it('Scenario: Given the project is down, when anything is asked, then 503 in plain words, and no username reaches GitHub', async t => {
    const context = await inAcme(t);
    const { stub, org } = context;
    for (const name of ['members', 'add_member', 'invite', 'revoke_invitation'])
      stub.failures[callName(`threatlint_${name}`)] = () => DOWN;
    const answers = [await context.get(org)];
    for (const [route, body] of bodies(org)) answers.push(await context.post(route, body));
    for (const answer of answers) {
      refused(answer, 503, 'library_unavailable');
      assert.match(answer.body.error, /could not be reached/);
    }
    assert.equal(context.github.calls.length, 0);
  });

  it('Scenario: Given a change whose answer is lost, when the list shows that it was made, then it is a success', async t => {
    const context = await inAcme(t);
    const { org, post, project } = context;
    const lose = name => project.loseAnswer(`threatlint_${name}`);
    done(await post('find', { organization: org, login: 'bob-acme' }));
    lose('add_member');
    const { githubId } = BOB_GITHUB;
    done(await post('add', { organization: org, login: 'bob-acme', githubId, role: 'viewer' }));
    lose('set_role');
    const member = { login: 'bob-acme' };
    const changed = done(await post('role', { organization: org, member, role: 'analyst' }));
    assert.equal(find(changed, 'bob-acme')[0].role, 'analyst');
    lose('remove_member');
    done(await post('remove', { organization: org, member }));
    lose('invite');
    const invited = done(
      await post('invite', { organization: org, login: 'mona-cat_octo', role: 'viewer' }),
    );
    lose('revoke_invitation');
    const [{ id }] = invited.invitations;
    assert.deepEqual(
      done(await post('revoke', { organization: org, invitation: id })).invitations,
      [],
    );
    lose('set_role');
    const own = { githubId: OCTOCAT.githubId };
    done(await post('role', { organization: org, member: own, role: 'viewer' }));
    assert.equal(context.organizations.active().role, 'viewer');
  });

  it('Scenario: Given a change that did not happen, when no answer says so and the list can be read, then 503, also when an older entry looks like the one that was asked for', async t => {
    for (const answer of [DOWN, BUSY]) {
      const context = await inAcme(t);
      const { org, post, project, acme, github } = context;
      project.member(acme, ALICE_GITHUB, 'administrator');
      project.member(acme, CAROL_GITHUB, 'viewer');
      await addPerson(context, BOB_GITHUB, 'analyst');
      const invite = login => ['invite', { login, role: 'viewer' }];
      const { invitations } = done(
        await post('invite', { organization: org, ...invite('hubot')[1] }),
      );
      // The username of the older entry belongs to another account now.
      github.has({ login: 'bob-acme', githubId: '1000009', name: null });
      done(await post('find', { organization: org, login: 'bob-acme' }));
      const before = changes(context);
      const bob = { login: 'bob-acme' };
      const carol = { githubId: CAROL_GITHUB.githubId };
      for (const [name, [route, body]] of [
        [ADD, ['add', { login: 'bob-acme', githubId: '1000009', role: 'analyst' }]],
        [INVITE, invite('hubot')],
        [INVITE, invite('mona-cat_octo')],
        [REVOKE, ['revoke', { invitation: invitations[0].id }]],
        [SET_ROLE, ['role', { member: bob, role: 'analyst' }]],
        [SET_ROLE, ['role', { member: bob, role: 'viewer' }]],
        [SET_ROLE, ['role', { member: carol, role: 'analyst' }]],
        [REMOVE, ['remove', { member: bob }]],
        [REMOVE, ['remove', { member: carol }]],
      ]) {
        failNext(context, name, answer);
        const said = await post(route, { organization: org, ...body });
        refused(said, 503, 'library_unavailable');
      }
      assert.equal(changes(context), before);
    }
  });

  it('Scenario: Given another administrator who replaced the invitation, when the revoke does not happen, then 503, as the username is still invited', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme } = context;
    const invitation = project.invitation(acme, 'hubot', 'viewer');
    const again = { p_org: org, p_login: 'hubot', p_role: 'administrator' };
    during(context, REVOKE, () => project.call(ALICE_GITHUB, INVITE, again), DOWN);
    refused(await post('revoke', { organization: org, invitation }), 503, 'library_unavailable');
  });

  it('Scenario: Given the project gave a call up, when it is refused, then the list is not read for it', async t => {
    const context = await inAcme(t);
    failNext(context, INVITE, BUSY);
    refused(
      await context.post('invite', { organization: context.org, login: 'hubot', role: 'viewer' }),
      503,
      'library_unavailable',
    );
    assert.equal(callsOf(context, MEMBERS).length, 1);
  });

  it('Scenario: Given an administrator who is removed while they invite someone, when the list is read again, then 403 not_member, not that only the list is missing', async t => {
    const context = await inAcme(t);
    let reads = 0;
    context.stub.failures[callName(MEMBERS)] = () => {
      if (++reads === 2) context.project.end(context.acme, OCTOCAT);
      return null;
    };
    refused(
      await context.post('invite', { organization: context.org, login: 'hubot', role: 'viewer' }),
      403,
      'not_member',
    );
  });

  for (const [what, answer, sync] of [
    ['the project is down', DOWN],
    ['the read is refused and the access is confirmed again', gone('not_member')],
    ['the read is refused and the project is down then', gone('not_member'), DOWN],
  ])
    it(`Scenario: Given a change that was made while the list cannot be read again, because ${what}, when it is answered, then 503 list_not_read says that it was made`, async t => {
      const context = await inAcme(t);
      failNext(context, MEMBERS, answer, { after: 1 });
      if (sync) failNext(context, SYNC, sync);
      refused(
        await context.post('invite', { organization: context.org, login: 'hubot', role: 'viewer' }),
        503,
        'list_not_read',
        'The change was made, but the list could not be read again. Load the list again shortly.',
      );
      assert.equal(context.project.invitations.size, 1);
    });

  it('Scenario: Given a lookup under way, when someone else signs in, then its answer is dropped, and nothing of it can be added', async t => {
    const context = await inAcme(t);
    const { org, post, project, acme } = context;
    const { asked, release } = holdGitHub(context);
    const finding = post('find', { organization: org, login: 'bob-acme' });
    await asked();
    await context.session.signOut();
    project.member(acme, CAROL_GITHUB, 'administrator', { opened: true });
    await signIn(context, CAROL_GITHUB);
    release();
    refused(await finding, 409, 'not_signed_in');
    refused(
      await post('add', {
        organization: org,
        login: 'bob-acme',
        githubId: BOB_GITHUB.githubId,
        role: 'viewer',
      }),
      409,
      'find_first',
    );
  });

  it('Scenario: Given a lookup under way, when the Workbench settles, then it waits for the answer', async t => {
    const context = await inAcme(t);
    const { asked, release } = holdGitHub(context);
    let ended = false;
    const finding = context.post('find', { organization: context.org, login: 'bob-acme' });
    await asked();
    const settled = context.members.settle().then(() => {
      ended = true;
    });
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(ended, false);
    release();
    await settled;
    done(await finding);
  });

  it('Scenario: Given a step that runs, when a call comes, then it waits its turn, and is judged by what is open then', async t => {
    const context = await inAcme(t);
    const beta = context.project.organization({ name: 'Beta' });
    context.project.member(beta, OCTOCAT, 'administrator');
    const held = context.stub.hold(callName('threatlint_open_organization'));
    const opening = context.organizations.open(beta.id);
    const reading = context.get(context.org);
    held.release();
    await opening;
    refused(await reading, 409, 'organization_changed');
  });

  it('Scenario: Given the Workbench closes, when a call comes, then 503', async t => {
    const context = await inAcme(t);
    context.members.close();
    refused(await context.get(context.org), 503, 'library_unavailable');
  });
});

describe('Feature: where there are no members to ask for', () => {
  const everyCall = async (context, status, code) => {
    refused(await context.get('org_acme'), status, code);
    for (const [route, body] of bodies('org_acme'))
      refused(await context.post(route, body), status, code);
    assert.equal(context.github.calls.length, 0);
  };

  it('Scenario: Given nobody is signed in, a 0001 project, the email code, or no project, when any route is called, then 409 says which', async t => {
    await everyCall(await setup(t), 409, 'not_signed_in');
    await everyCall(await setup(t, { signIn: 'email' }), 409, 'wrong_method');
    await everyCall(await setup(t, { shared: false }), 409, 'shared_library_off');
    const old = await setup(t, { syncMe: 'missing', members: [ALICE_GITHUB] });
    await signIn(old, ALICE_GITHUB);
    await everyCall(old, 409, 'no_organizations');
  });

  it('Scenario: Given a launch secret, when a route is called without it, or from another site, then 403 and the project is not asked', async t => {
    const context = await inAcme(t, 'administrator', { launch: SECRET });
    const send = (route, body, headers) =>
      fetch(`${context.base}${BASE}${route}`, {
        method: body ? 'POST' : 'GET',
        headers: { 'content-type': 'application/json', ...headers },
        body: body && JSON.stringify(body),
      });
    const secret = { [LAUNCH_HEADER]: SECRET };
    for (const [route, body] of [
      [`?organization=${context.org}`],
      ...bodies(context.org).map(([name, given]) => [`/${name}`, given]),
    ])
      for (const headers of [{}, { ...secret, origin: 'https://acme.example' }])
        assert.equal((await send(route, body, headers)).status, 403, route);
    assert.equal(context.stub.calls.length, 0);
    assert.equal((await send(`?organization=${context.org}`, null, secret)).status, 200);
  });
});
