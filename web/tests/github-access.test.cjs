'use strict';

/**
 * Feature: access through a GitHub organization on this computer (web/lib/shared-library/
 * github-access.cjs, with what session.cjs, organizations.cjs and organization-members.cjs make of
 * it, and web/lib/routes/shared-github-access.cjs over HTTP): GitHub is looked at before a sync and never
 * holds it up, a membership that GitHub does not confirm is paused and not lost, and the link is
 * shown and changed by who may.
 *
 * The project is the one in memory of helpers/supabase-orgs-fake.cjs on 127.0.0.1, with the real Edge
 * Function threatlint-github and a GitHub in memory in front of it (helpers/supabase-orgs-github-fake.cjs).
 * The function's own rules are github-access-service.test.cjs, the database's
 * shared-library-org-github-rls.test.cjs, the record's shared-library-organization-state.test.cjs.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const express = require('express');
const { createGitHubLookup } = require('../lib/github-lookup.cjs');
const { registerSharedGithubAccessRoutes } = require('../lib/routes/shared-github-access.cjs');
const { registerSharedMemberRoutes } = require('../lib/routes/shared-members.cjs');
const { createSupabaseClient } = require('../lib/shared-library/client.cjs');
const {
  createGithubAccess,
  createGithubAccessCheck,
  GITHUB_ACCESS_TIMINGS,
} = require('../lib/shared-library/github-access.cjs');
const { callbackQuery } = require('../lib/shared-library/github-sign-in.cjs');
const { createOrganizationMembers } = require('../lib/shared-library/organization-members.cjs');
const { createOrganizations } = require('../lib/shared-library/organizations.cjs');
const { createSharedSession } = require('../lib/shared-library/session.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const {
  startOrganizationsProject,
  callName,
  BOB_GITHUB,
} = require('./helpers/supabase-orgs-fake.cjs');
const { startGithubAccess } = require('./helpers/supabase-orgs-github-fake.cjs');
const { startOrganizationLibrary, until } = require('./helpers/organization-library.cjs');

const SERVICE = 'threatlint-github';
const SYNC = 'threatlint_sync_me';
const LINK = 'threatlint_github_link';
const LEAVE = 'threatlint_leave_organization';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const BASE = '/api/shared-library/github-access';
const MEMBERS = '/api/shared-library/members';
const LOOKED = { joined: 0, ended: 0, refused: [], complete: true, more: false, throttled: false };
const DOWN = () => Response.json({ message: 'down' }, { status: 503 });
const GONE = () => Response.json({ code: 'NOT_FOUND', message: 'no function' }, { status: 404 });
/** A refusal of the function, as it answers one. */
const refusing = (status, code, message) => () => Response.json({ code, message }, { status });
/** The computer has no network. */
const OFFLINE = () => Promise.reject(new TypeError('fetch failed'));
const AGAIN = 'Your access was confirmed again just now. Try again.';
const PAUSED =
  'GitHub could not confirm that you are still a member of Acme. Until it does, you cannot start anything new there, and your reports for it wait on this computer. Try again shortly.';

/**
 * octocat's computer. steps lists what the project was asked, in order: 'all' or 'mine' for a look at
 * GitHub, 'status' and 'connect' for the function's other actions, 'sync' for a sync. service answers for the
 * function when it is set, and network for the project and the function; checkMs is the longest look at GitHub.
 */
async function setup(t, { checkMs = 5000, ...options } = {}) {
  const project = await startOrganizationsProject(t, options);
  const { stub } = project;
  let time = Date.now();
  const now = () => time;
  stub.now = now;
  const access = await startGithubAccess(project);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-github-access-'));
  const context = { project, stub, access, steps: [], logs: [], directory };
  Object.assign(context, { service: null, network: null });
  const log = message => context.logs.push(message);
  const answers = [];
  const made = [];
  const fetchImpl = async (url, init) => {
    if (context.network) return context.network();
    const name = new URL(url).pathname.split('/').pop();
    if (name === SYNC) context.steps.push('sync');
    if (name !== SERVICE) return access.fetchImpl(url, init);
    const { action, scope } = JSON.parse(init.body);
    context.steps.push(scope ?? action);
    return (context.service ?? access.fetchImpl)(url, init);
  };
  context.advance = ms => {
    time += ms;
  };
  /** Another start of the Workbench on the same folder. */
  context.start = () => {
    const client = createSupabaseClient({ url: stub.url, key: stub.key, fetchImpl });
    const common = { client, now, log };
    const session = createSharedSession({
      ...{ ...common, config: stub.config, storageDir: directory, membershipRetryMs: 5 },
    });
    const check = createGithubAccessCheck({ ...common, session, timings: { checkMs } });
    const organizations = createOrganizations({ ...common, session, access: check });
    const lookup = createGitHubLookup({
      fetchImpl: async url => {
        const login = url.split('/').pop();
        const id = Number(BOB_GITHUB.githubId);
        return Response.json({ login, id, name: 'Bob', type: 'User' });
      },
    });
    const parts = { session, organizations };
    parts.members = createOrganizationMembers({ ...common, session, organizations, lookup });
    parts.githubAccess = createGithubAccess({ ...common, session, organizations, check });
    made.push(parts);
    return Object.assign(context, parts, { client });
  };
  context.start();
  const app = express();
  app.use(express.json());
  // The parts of the last start.
  registerSharedGithubAccessRoutes(app, { shared: context, log });
  registerSharedMemberRoutes(app, { shared: context, log });
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    for (const { session, organizations, members, githubAccess } of made) {
      for (const part of [organizations, members, githubAccess]) part.close();
      await Promise.all([organizations, members, githubAccess, session].map(part => part.settle()));
      session.close();
    }
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
    // Whatever a scenario did: no token of the person or of GitHub, and no key, was told.
    const said = JSON.stringify([answers, context.logs]);
    const secrets = [...stub.tokens.keys(), ...stub.refreshTokens.keys(), stub.key];
    for (const { token } of access.github.calls) if (token) secrets.push(token);
    for (const secret of secrets) assert.equal(said.includes(secret), false, 'a secret was told');
    for (const { login, githubId } of [OCTOCAT, ALICE_GITHUB, BOB_GITHUB])
      for (const personal of [login, githubId])
        assert.equal(context.logs.join().includes(personal), false, 'a person was logged');
  });
  const request = async (method, url, body) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${url}`, {
      method,
      headers: { 'content-type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    const answered = await response.json();
    answers.push(answered);
    return { status: response.status, body: answered };
  };
  context.read = org => request('GET', `${BASE}?organization=${org.id}`);
  context.people = org => request('GET', `${MEMBERS}?organization=${org.id}`);
  context.post = (route, org, body) => request('POST', route, { organization: org.id, ...body });
  /** What was asked since the last call of this. */
  context.asked = () => context.steps.splice(0);
  return context;
}

async function signIn({ session, stub, organizations }, user = OCTOCAT) {
  const status = await session.startGitHubSignIn({ port: 41234 });
  const url = session.takeStart(new URL(status.signIn.link).pathname.split('/').pop());
  const { location } = await stub.authorize(url, { user });
  const back = new URL(location);
  const handed = session.takeAttempt(back.pathname.split('/').pop());
  assert.equal((await session.completeGitHubSignIn(handed, callbackQuery(back.search))).ok, true);
  assert.equal((await session.confirmGitHubSignIn(true)).state, 'signed_in');
  return organizations.block();
}

/**
 * Acme, administered by Alice, who linked it to acme-corp. The octocat is a member of that, in Acme
 * through it already, with this role, and has it open here.
 */
async function inAcme(t, { role = 'analyst', ...options } = {}) {
  const context = await setup(t, options);
  const acme = context.project.organization({ name: 'Acme' });
  const corp = context.access.link(acme, { role, joined: [OCTOCAT] });
  await signIn(context);
  await context.organizations.open(acme.id);
  context.asked();
  return Object.assign(context, { acme, corp });
}

/** The octocat, added directly with this role, has Acme open, which has no link yet. */
async function unlinked(t, role = 'administrator', options = {}) {
  const context = await setup(t, options);
  const acme = context.project.organization({ name: 'Acme' });
  context.project.member(acme, OCTOCAT, role);
  await signIn(context);
  await context.organizations.open(acme.id);
  context.asked();
  return Object.assign(context, { acme });
}

/** The function gives no answer, and an hour has passed since GitHub confirmed anybody. */
function outage(context) {
  context.service = DOWN;
  context.project.github.age(HOUR);
}

/** The next call of a function takes effect, and its answer is lost. */
const loseAnswer = ({ project }, name) => project.loseAnswer(name, { times: 1 });
const syncs = ({ stub }) => stub.calls.filter(({ name }) => name === callName(SYNC)).length;

/** The links an organization has at the project now. */
const linksOf = ({ project }, org) =>
  [...project.github.links.values()].filter(
    row => row.org_id === org.id && (row.ended_at ?? null) === null,
  );

/** A sentinel for work that must not wait for something: fails instead of hanging. */
function within(work, ms, what) {
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} did not finish`)), ms);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}

function refused(answer, status, code, text) {
  assert.deepEqual([answer.status, answer.body.code], [status, code], JSON.stringify(answer.body));
  assert.deepEqual(Object.keys(answer.body).sort(), ['code', 'error']);
  if (text) assert.equal(answer.body.error, text);
}
async function refusal(work, status, code) {
  await assert.rejects(work, error => {
    assert.deepEqual([error.status, error.code], [status, code], error.message);
    return true;
  });
}

describe('Feature: GitHub is looked at before every sync', () => {
  it('Scenario: Given a member of the linked GitHub organization, when they sign in for the first time, then they are in the organization with that very sync', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    context.access.link(acme, { members: [OCTOCAT] });
    const block = await signIn(context);
    assert.deepEqual(context.asked(), ['all', 'sync']);
    assert.deepEqual([block.state, block.githubAccess, block.paused], ['ready', 'ok', []]);
    const [{ id, role, accepted, lasting, paused }] = block.list;
    assert.deepEqual(
      [id, role, accepted, lasting, paused],
      [...[acme.id, 'administrator', true, false, false]],
    );
  });

  for (const [what, work, steps] of [
    ['a background sync', ({ session }) => session.checkMembership(), ['mine', 'sync']],
    [
      'the first sync of a launch',
      context => context.start().session.checkMembership(),
      ['all', 'sync'],
    ],
    [
      'the person’s own refresh',
      ({ organizations }) => organizations.refresh({ now: true }),
      ['all', 'sync'],
    ],
    [
      'the page’s focus after 5 minutes',
      ({ advance, organizations }) => {
        advance(6 * MINUTE);
        return organizations.refresh();
      },
      ['mine', 'sync'],
    ],
    [
      'the first sync an hour later',
      ({ advance, session }) => {
        advance(HOUR + MINUTE);
        return session.syncMe();
      },
      ['all', 'sync'],
    ],
    [
      'a refused call',
      ({ organizations, acme }) => organizations.lostAccess(acme.id),
      ['mine', 'sync'],
    ],
    ['a step', ({ organizations, acme }) => organizations.open(acme.id), ['sync']],
  ])
    it(`Scenario: Given an open organization, when there is ${what}, then the project is asked for: ${steps.join(', ')}`, async t => {
      const context = await inAcme(t);
      await work(context);
      assert.deepEqual(context.asked(), steps);
      assert.equal(context.organizations.active().name, 'Acme');
    });

  it('Scenario: Given a computer that slept for a day, when a call is refused because nobody confirmed the membership meanwhile, then GitHub is asked before the sync, and the organization is kept', async t => {
    const context = await inAcme(t);
    context.advance(24 * HOUR);
    await context.organizations.confirmAccess();
    assert.deepEqual(context.asked(), ['all', 'sync']);
    const { active, lost } = context.organizations.block();
    assert.deepEqual([active.name, active.paused, lost], ['Acme', false, null]);
  });

  it('Scenario: Given an answer that there is more to look at, or that it was too early, when the next sync runs, then it looks at all again, until that is done', async t => {
    const context = await inAcme(t);
    const say = change => {
      context.service = () => Response.json({ ...LOOKED, ...change });
    };
    say({ more: true });
    await context.organizations.refresh({ now: true });
    say({ throttled: true });
    await context.session.syncMe();
    say({});
    await context.session.syncMe();
    await context.session.syncMe();
    assert.deepEqual(
      context.asked().filter(step => step !== 'sync'),
      ['all', 'all', 'all', 'mine'],
    );
  });
});

describe('Feature: the status says why GitHub’s yes let the person in nowhere', () => {
  const said = ({ organizations }) => organizations.block().githubRefused;

  it('Scenario: Given an organization without a free place, when a member of its GitHub organization signs in, then the status has the reason and not which organization, also after the syncs that do not look at all links, until a whole look finds otherwise', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    context.access.link(acme, { members: [OCTOCAT] });
    const { members_per_org: most } = context.project.settings;
    context.project.settings.members_per_org = 1;
    const block = await signIn(context);
    assert.deepEqual([block.githubRefused, block.githubAccess, block.list], [['full'], 'ok', []]);
    assert.equal(JSON.stringify(block).includes('Acme'), false);
    await context.session.syncMe();
    assert.deepEqual(said(context), ['full']);
    context.project.settings.members_per_org = most;
    context.advance(HOUR + MINUTE);
    await context.session.syncMe();
    assert.deepEqual(said(context), []);
    assert.equal(context.organizations.block().list.length, 1);
  });

  it('Scenario: Given a reason, when a later sync lists an organization the person was not in before, then the reason is over, but not when the look before that very sync found it', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    const beta = context.project.organization({ name: 'Beta' });
    context.service = () => Response.json({ ...LOOKED, refused: ['full'] });
    await signIn(context);
    context.project.member(beta, OCTOCAT, 'analyst');
    context.advance(MINUTE);
    await context.organizations.refresh({ now: true });
    assert.deepEqual([said(context), context.organizations.block().list.length], [['full'], 1]);
    context.service = null;
    await context.session.syncMe();
    assert.deepEqual(said(context), ['full'], 'nothing new is listed');
    context.project.member(acme, OCTOCAT, 'analyst');
    await context.session.syncMe();
    assert.deepEqual([said(context), context.organizations.block().list.length], [[], 2]);
  });

  it('Scenario: Given an invitation by username, when it came after the sign-in, then the status says that one is there, and no more once a new sign-in lists it', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    context.access.link(acme, { members: [OCTOCAT] });
    context.service = DOWN;
    await signIn(context);
    context.service = null;
    context.advance(MINUTE);
    context.project.call(ALICE_GITHUB, 'threatlint_invite', {
      ...{ p_org: acme.id, p_login: OCTOCAT.login, p_role: 'viewer' },
    });
    await context.organizations.refresh({ now: true });
    assert.deepEqual([said(context), context.organizations.block().list], [['invited'], []]);
    await context.session.signOut();
    context.advance(6 * MINUTE);
    const { githubRefused, list } = await signIn(context);
    assert.deepEqual([githubRefused, list.map(({ accepted }) => accepted)], [[], [false]]);
  });

  it('Scenario: Given a look at all links that takes several calls, when each finds a reason, then the status has all of them, and the next whole look starts anew', async t => {
    const context = await inAcme(t);
    const found = [];
    for (const change of [
      { refused: ['full'], more: true },
      { refused: [], throttled: true },
      { refused: ['limit'], complete: false },
      { refused: ['full'] },
      { refused: [] },
    ]) {
      context.service = () => Response.json({ ...LOOKED, ...change });
      await context.organizations.refresh({ now: true });
      context.advance(MINUTE);
      found.push(said(context));
    }
    const both = ['full', 'limit'];
    assert.deepEqual(found, [['full'], ['full'], both, both, []]);
  });
});

describe('Feature: a look at GitHub never fails or holds up a sync', () => {
  const failures = {
    'an error': DOWN,
    'no network': () => Promise.reject(new TypeError('fetch failed')),
    'a refused token': refusing(401, 'PGRST301', 'a sign-in is required'),
    'a refusal that repeats the token': (_url, { headers }) =>
      Response.json({ code: 'P0001', message: `odd: ${headers.Authorization}` }, { status: 400 }),
    'no JSON': () => new Response('<html>'),
    'an answer that is no object': () => Response.json([LOOKED]),
    'a number that is none': () => Response.json({ ...LOOKED, joined: '1' }),
    'a reason nobody knows': () => Response.json({ ...LOOKED, refused: ['<b>'] }),
    'an answer without complete': () => Response.json({ ...LOOKED, complete: undefined }),
    'something GitHub did not answer': () => Response.json({ ...LOOKED, complete: false }),
  };
  for (const [what, service] of Object.entries(failures))
    it(`Scenario: Given ${what}, when a person signs in, then the sync lists their organizations all the same, and the status says that GitHub was not asked`, async t => {
      const context = await setup(t);
      context.project.member(context.project.organization({ name: 'Acme' }), OCTOCAT, 'analyst');
      context.service = service;
      const { state, screen, githubAccess, list } = await signIn(context);
      assert.deepEqual([state, screen, githubAccess], ['ready', 'choose', 'unavailable']);
      assert.equal(list.length, 1);
      assert.equal(context.steps.at(-1), 'sync');
    });

  it('Scenario: Given a function that hangs, when the limit has passed, then the sync goes on, and an answer that comes later is ignored', async t => {
    const context = await inAcme(t, { checkMs: 40 });
    let release;
    let answered = false;
    context.service = () =>
      new Promise(resolve => {
        release = () => {
          answered = true;
          resolve(Response.json(LOOKED));
        };
      });
    await within(context.organizations.refresh({ now: true }), 3000, 'the sync');
    assert.deepEqual(context.asked(), ['all', 'sync']);
    assert.equal(context.organizations.block().githubAccess, 'unavailable');
    release();
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(answered, true);
    assert.equal(context.organizations.block().githubAccess, 'unavailable');
  });

  it('Scenario: Given the limit of a look, when it is compared with the function’s own, then it leaves the function its 12 seconds', () => {
    assert.equal(GITHUB_ACCESS_TIMINGS.checkMs, 13_000);
  });

  it('Scenario: Given an expired access token, when a look needs a new one, then the refresh, the look and the sync run one after the other without waiting for themselves', async t => {
    const context = await inAcme(t);
    context.advance(2 * HOUR);
    await within(context.session.syncMe(), 3000, 'the sync');
    assert.deepEqual(context.asked(), ['all', 'sync']);
    assert.equal(context.organizations.block().githubAccess, 'ok');
  });

  it('Scenario: Given a slow function, when a refresh, refused calls, a step and the link are asked for at once, then all of them end', async t => {
    const context = await inAcme(t);
    const { organizations, session, githubAccess, acme } = context;
    context.service = async (url, init) => {
      await new Promise(resolve => setTimeout(resolve, 20));
      return context.access.fetchImpl(url, init);
    };
    const all = Promise.all([
      organizations.refresh({ now: true }),
      organizations.lostAccess(acme.id),
      organizations.confirmAccess(),
      organizations.open(acme.id),
      githubAccess.read(acme.id),
      session.syncMe(),
      session.checkMembership(),
    ]);
    await within(all, 5000, 'one of them');
    assert.equal(organizations.active().name, 'Acme');
  });

  it('Scenario: Given a look that failed, when syncs follow within a minute, then GitHub is left alone, but not when the person asks themselves', async t => {
    const context = await inAcme(t);
    context.service = DOWN;
    await context.session.syncMe();
    await context.session.syncMe();
    context.advance(20_000);
    await context.organizations.refresh({ now: true });
    context.advance(MINUTE + 1);
    context.service = null;
    await context.session.syncMe();
    assert.deepEqual(context.asked(), ['mine', 'sync', 'sync', 'all', 'sync', 'mine', 'sync']);
    assert.equal(context.organizations.block().githubAccess, 'ok');
  });

  it('Scenario: Given a sign-out during a look, when it answers, then nothing of it is kept, and the next person starts anew', async t => {
    const context = await inAcme(t);
    let release;
    context.service = () =>
      new Promise(resolve => {
        release = () => resolve(DOWN());
      });
    const syncing = context.session.syncMe();
    await until(() => release, 'the look');
    await context.session.signOut();
    release();
    assert.equal(await syncing, null);
    context.service = null;
    context.asked();
    const block = await signIn(context, BOB_GITHUB);
    assert.deepEqual(context.asked(), ['all', 'sync']);
    assert.deepEqual([block.githubAccess, block.list], ['ok', []]);
    assert.equal(/look|GitHub/.test(context.logs.join()), false, 'nothing of it is logged');
  });
});

describe('Feature: a project without access through GitHub works as before', () => {
  for (const [what, options, service] of [
    ['no such function', {}, GONE],
    ['a function without its GitHub App', {}, refusing(503, 'P0001', 'not_configured: no App')],
    ['no migration 0007 and no function', { githubAccess: false }, GONE],
    ['the function, but no migration 0007', { githubAccess: false }, null],
    ['a function that fails, and no migration 0007', { githubAccess: false }, DOWN],
  ])
    it(`Scenario: Given ${what}, when a person signs in and works, then nothing is said of GitHub, and it is not asked again for 10 minutes`, async t => {
      const context = await setup(t, options);
      context.service = service;
      const acme = context.project.organization({ name: 'Acme' });
      context.project.member(acme, OCTOCAT, 'administrator');
      const block = await signIn(context);
      assert.deepEqual([block.state, block.githubAccess, block.paused], ['ready', 'absent', []]);
      await context.organizations.open(acme.id);
      const { lasting, paused } = context.organizations.active();
      assert.deepEqual([lasting, paused], [true, false]);
      context.asked();
      context.advance(9 * MINUTE);
      await context.session.syncMe();
      assert.deepEqual(context.asked(), ['sync']);
      context.advance(11 * MINUTE);
      await context.session.syncMe();
      assert.deepEqual(context.asked(), ['all', 'sync'], 'long before a confirmation is too old');
      const { status, body } = await context.read(acme);
      assert.equal(status, 200);
      assert.deepEqual(body, {
        organization: { id: acme.id, name: 'Acme' },
        ...{ available: false, link: null, mayChange: false, app: null },
      });
      const form = { githubOrganization: 'acme-corp', role: 'viewer' };
      refused(await context.post(`${BASE}/connect`, acme, form), 409, 'github_access_off');
      if (service === GONE) assert.deepEqual(context.logs, [], 'it is no failure');
    });
});

describe('Feature: a membership that GitHub does not confirm is paused, not lost', () => {
  it('Scenario: Given an outage of an hour, when the project refuses the person, then the organization stays open, nothing starts or is published there, running work goes on, and it all comes back with the next confirmation', async t => {
    const context = await inAcme(t);
    const { organizations, acme } = context;
    const work = organizations.workContext();
    outage(context);
    assert.equal(await organizations.lostAccess(acme.id), 'unknown');
    const check = ({ organizations: here }) => {
      const block = here.block();
      assert.deepEqual([block.active.id, block.active.paused, block.lost], [acme.id, true, null]);
      assert.deepEqual(block.paused, [{ id: acme.id, name: 'Acme' }]);
      assert.deepEqual([block.startRefused, block.screen], [PAUSED, null]);
      assert.throws(() => here.workContext(), { status: 409, code: 'paused', message: PAUSED });
      assert.equal(here.mayDeliver(acme.id), false);
      assert.equal(here.endsWork(work), false);
      assert.deepEqual(here.scope(), work, 'it still shows what is its');
      assert.deepEqual(here.record().left, []);
    };
    check(context);
    assert.equal(organizations.block().githubAccess, 'unavailable');
    check(context.start());
    await context.session.syncMe();
    check(context);

    context.service = null;
    context.advance(MINUTE);
    await context.organizations.refresh({ now: true });
    const block = context.organizations.block();
    assert.deepEqual(
      [block.active.id, block.active.paused, block.paused, block.startRefused, block.githubAccess],
      [acme.id, false, [], null, 'ok'],
    );
    assert.deepEqual(context.organizations.workContext(), work);
    assert.equal(context.organizations.mayDeliver(acme.id), true);
  });

  it('Scenario: Given a paused organization, when the page and refused calls keep asking, then no sync follows for 5 minutes, and the confirmation that somebody else’s computer brought is noticed at once', async t => {
    const context = await inAcme(t);
    const { organizations, project, acme } = context;
    outage(context);
    await organizations.lostAccess(acme.id);
    const before = syncs(context);
    for (let minute = 0; minute < 4; minute++) {
      context.advance(MINUTE);
      await organizations.confirmAccess();
      assert.equal(await organizations.lostAccess(acme.id), 'unknown');
    }
    assert.equal(syncs(context) - before, 0);
    project.github.answered(acme.id, OCTOCAT);
    context.advance(MINUTE);
    await organizations.confirmAccess();
    assert.equal(syncs(context) - before, 1);
    assert.equal(organizations.active().paused, false);
  });

  for (const [what, service, isPaused] of [
    ['GitHub answers', null, false],
    ['GitHub is still out', DOWN, true],
  ])
    it(`Scenario: Given a computer that woke up before its network did, when the syncs are back within the minute in which GitHub is left alone, and ${what}, then the page’s next check has GitHub asked, once`, async t => {
      const context = await inAcme(t);
      const { organizations, session } = context;
      context.advance(8 * HOUR);
      context.network = OFFLINE;
      await assert.rejects(session.syncMe());
      context.network = null;
      context.service = service;
      context.advance(10_000);
      await organizations.refresh();
      context.advance(45_000);
      await organizations.confirmAccess();
      assert.deepEqual(context.asked(), ['sync'], 'nobody asked GitHub');
      assert.equal(organizations.active().paused, true);
      for (let minute = 0; minute < 4; minute++) {
        context.advance(MINUTE);
        await organizations.confirmAccess();
        assert.equal(organizations.active().paused, isPaused);
      }
      assert.deepEqual(context.asked(), ['all', 'sync']);
    });

  for (const [step, name, left] of [
    ['open', 'Acme', 0],
    ['leave', undefined, 1],
  ])
    it(`Scenario: Given nobody confirmed the membership for two hours, when the first call is the step ${step}, then GitHub is asked, and the step is done after all`, async t => {
      const context = await inAcme(t);
      const { organizations, acme } = context;
      context.advance(2 * HOUR);
      await organizations[step](acme.id);
      assert.deepEqual(context.asked(), ['sync', 'all', 'sync', 'sync']);
      const { active, paused, lost } = organizations.block();
      assert.deepEqual([active?.name, paused, lost], [name, [], null]);
      assert.equal(organizations.record().left.length, left);
    });

  for (const [step, other] of [
    ['open', 'Beta'],
    ['accept', 'Beta'],
    ['open', 'Acme'],
  ])
    it(`Scenario: Given the step ${step} for Acme that waits for GitHub, when another window opens ${other} meanwhile, then ${other} is open, and the step is refused only for another organization`, async t => {
      const context = await inAcme(t);
      const { access, organizations, project, acme } = context;
      const beta = project.organization({ name: 'Beta' });
      project.member(beta, OCTOCAT, 'analyst');
      await organizations.refresh({ now: true });
      context.advance(2 * HOUR);
      context.asked();
      let answer;
      const held = new Promise(resolve => {
        answer = resolve;
      });
      context.service = (url, init) => held.then(() => access.fetchImpl(url, init));
      const steps = [organizations[step](acme.id)];
      if (other === 'Beta') steps[0] = refusal(steps[0], 409, 'organization_changed');
      await until(() => context.steps.includes('all'));
      steps.push(organizations.open(other === 'Beta' ? beta.id : acme.id));
      answer();
      await Promise.all(steps);
      assert.equal(organizations.active().name, other);
    });

  it('Scenario: Given somebody who left the GitHub organization two hours ago, when the first call is a step, then it is refused as over, not as paused', async t => {
    const context = await inAcme(t);
    const { organizations, acme, corp } = context;
    corp.members.delete(Number(OCTOCAT.githubId));
    context.advance(2 * HOUR);
    await refusal(organizations.open(acme.id), 403, 'not_member');
    assert.equal(organizations.block().lost.name, 'Acme');
  });

  it('Scenario: Given nobody confirmed the membership for two hours, when the first call is a read, then its refusal says that the access is confirmed again, and the next one is answered', async t => {
    const context = await inAcme(t);
    context.advance(2 * HOUR);
    refused(await context.read(context.acme), 503, 'library_unavailable', AGAIN);
    assert.equal((await context.read(context.acme)).status, 200);
  });

  it('Scenario: Given a paused organization, when the request to leave it is lost, then it is not told as left, and the wish is kept', async t => {
    const context = await inAcme(t);
    const { organizations, acme, stub } = context;
    outage(context);
    await organizations.lostAccess(acme.id);
    stub.failures[callName(LEAVE)] = () => ({ status: 503, body: { message: 'down' } });
    await refusal(organizations.leave(acme.id), 503, 'library_unavailable');
    const { active, left, leaving } = organizations.record();
    assert.deepEqual([active, left, leaving.map(({ id }) => id)], [acme.id, [], [acme.id]]);
  });

  it('Scenario: Given an outage that this computer has not noticed, when the person takes a step or reads the link, then they are told why it is refused, and leave nothing by it', async t => {
    for (const [step, lost] of [['open'], ['leave'], ['leave', true]]) {
      const context = await inAcme(t);
      const { organizations, acme } = context;
      if (lost) {
        // An earlier try that never reached the project: whether it worked is not known.
        const name = callName(LEAVE);
        context.stub.failures[name] = () => ({ status: 503, body: { message: 'down' } });
        await refusal(organizations.leave(acme.id), 503, 'library_unavailable');
        delete context.stub.failures[name];
      }
      outage(context);
      await refusal(organizations[step](acme.id), 409, 'paused');
      const { active, paused } = organizations.block();
      assert.deepEqual([active.id, paused.length], [acme.id, 1], step);
      assert.deepEqual(organizations.record().leaving, []);
      refused(await context.read(acme), 409, 'paused', PAUSED);
    }
  });

  it('Scenario: Given a person whose only organization is paused, when they sign in on a new computer, then they are not asked to create one, and the status names it', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    context.access.link(acme, { joined: [OCTOCAT] });
    outage(context);
    const { list, paused, screen, githubAccess } = await signIn(context);
    assert.deepEqual([list, paused], [[], [{ id: acme.id, name: 'Acme' }]]);
    assert.deepEqual([screen, githubAccess], ['choose', 'unavailable']);
  });

  it('Scenario: Given somebody who left the GitHub organization, when GitHub says so, then the organization is told as lost and its work ends, whether it was paused or not', async t => {
    for (const isPaused of [false, true]) {
      const context = await inAcme(t);
      const { organizations, acme, corp } = context;
      const work = organizations.workContext();
      if (isPaused) {
        outage(context);
        await organizations.lostAccess(acme.id);
        context.service = null;
      }
      corp.members.delete(Number(OCTOCAT.githubId));
      context.advance(10 * MINUTE);
      await organizations.refresh({ now: true });
      const { active, lost, paused } = organizations.block();
      assert.deepEqual([active, lost, paused], [null, { id: acme.id, name: 'Acme' }, []]);
      assert.equal(organizations.endsWork(work), true);
    }
  });

  it('Scenario: Given a finished report, when its organization is paused, then the report waits here and says why, and goes there after the next confirmation', async t => {
    const here = await startOrganizationLibrary(t);
    const { project, acme } = here;
    const access = await startGithubAccess(project);
    let isDown = false;
    const fetchImpl = (url, init) =>
      isDown && url.endsWith(SERVICE) ? DOWN() : access.fetchImpl(url, init);
    project.end(acme, OCTOCAT, 'removed');
    access.link(acme, { role: 'analyst', joined: [OCTOCAT] });
    await here.restart({ fetchImpl });
    await here.signIn(OCTOCAT);
    await here.open(acme);
    const context = here.work();
    isDown = true;
    project.github.age(HOUR);
    await here.shared.organizations.refresh({ now: true });
    const report = await here.save('Orders', { context });
    const waiting = () => here.shared.status().organization.waiting;
    await until(() => waiting().length, 'the report that waits');
    assert.deepEqual(waiting(), [{ id: acme.id, name: 'Acme', count: 1, reason: 'paused' }]);
    await assert.rejects(here.library.list({}), { status: 409, code: 'paused', message: PAUSED });
    isDown = false;
    here.advance(MINUTE);
    await here.shared.organizations.refresh({ now: true });
    await until(() => !waiting().length, 'the delivery');
    const { reports } = await here.library.list({});
    assert.deepEqual(
      reports.map(({ id }) => id),
      [report.id],
    );
  });
});

describe('Feature: who joined through GitHub', () => {
  it('Scenario: Given an administrator, when the members are listed, then those who came through GitHub are marked, and the paused ones too; nobody else is told who is paused', async t => {
    const context = await unlinked(t);
    const { project, access, acme } = context;
    access.link(acme, { by: OCTOCAT, role: 'viewer', joined: [BOB_GITHUB] });
    const bob = async () =>
      (await context.people(acme)).body.members.find(row => row.login === BOB_GITHUB.login);
    const shown = ({ via, accepted, paused }) => [via, accepted, paused];
    assert.deepEqual(shown(await bob()), ['github_organization', true, false]);
    project.github.age(HOUR);
    assert.deepEqual(shown(await bob()), ['github_organization', true, true]);
    project.member(acme, OCTOCAT, 'analyst');
    assert.deepEqual(shown(await bob()), ['github_organization', true, null]);
  });

  it('Scenario: Given a member through GitHub, when a lasting administrator adds them, then they are a lasting member at once, also when the answer is lost', async t => {
    for (const isLost of [false, true]) {
      const context = await unlinked(t);
      const { access, acme } = context;
      access.link(acme, { by: OCTOCAT, role: 'viewer', joined: [BOB_GITHUB] });
      const { login, githubId } = BOB_GITHUB;
      assert.equal((await context.post(`${MEMBERS}/find`, acme, { login })).status, 200);
      if (isLost) loseAnswer(context, 'threatlint_add_member');
      const form = { login, githubId, role: 'administrator' };
      const { status, body } = await context.post(`${MEMBERS}/add`, acme, form);
      assert.equal(status, 200, JSON.stringify(body));
      const rows = body.members.filter(row => row.login === login);
      assert.deepEqual(
        rows.map(({ via, role, accepted }) => [via, role, accepted]),
        [['github_account', 'administrator', true]],
      );
    }
  });

  it('Scenario: Given an administrator through GitHub, when they make somebody an administrator, change the link or delete the organization, then only an administrator who was added directly may', async t => {
    const context = await inAcme(t, { role: 'administrator' });
    const { acme, organizations } = context;
    assert.equal(organizations.active().lasting, false);
    const { login } = BOB_GITHUB;
    const text =
      'You are an administrator of Acme through GitHub. Only an administrator who was added to Acme directly can do this.';
    for (const [route, body] of [
      [`${MEMBERS}/invite`, { login, role: 'administrator' }],
      [`${BASE}/role`, { role: 'viewer' }],
      [`${BASE}/disconnect`, {}],
    ])
      refused(await context.post(route, acme, body), 403, 'not_lasting', text);
    refused(
      await context.post(`${BASE}/connect`, acme, { githubOrganization: 'x', role: 'viewer' }),
      ...[403, 'not_lasting'],
    );
    await refusal(
      organizations.deleteOrganization({ organization: acme.id, name: 'Acme' }),
      ...[403, 'not_lasting'],
    );
    assert.equal(organizations.active().name, 'Acme');
    const invited = await context.post(`${MEMBERS}/invite`, acme, { login, role: 'analyst' });
    assert.equal(invited.status, 200, JSON.stringify(invited.body));
  });
});

describe('Feature: the link to a GitHub organization', () => {
  const form = { githubOrganization: ' Acme-Corp ', role: 'analyst' };
  /** The octocat owns acme-corp on GitHub, where the app is installed. */
  function owning(context, change = {}, role = 'admin') {
    const corp = context.access.github.organization({ login: 'acme-corp', ...change });
    context.access.github.member(corp, OCTOCAT, { role });
    return corp;
  }

  it('Scenario: Given a lasting administrator who owns the GitHub organization, when they connect it, change its role and disconnect it, then each answers the link as it is then', async t => {
    const context = await unlinked(t);
    const { acme } = context;
    const corp = owning(context);
    const app = {
      name: 'Threatlint Acme',
      installUrl: 'https://github.com/apps/threatlint-acme/installations/new',
    };
    const organization = { id: acme.id, name: 'Acme' };
    const nothing = { organization, available: true, link: null, mayChange: true, app };
    assert.deepEqual((await context.read(acme)).body, nothing);
    const { status, body } = await context.post(`${BASE}/connect`, acme, form);
    assert.equal(status, 200, JSON.stringify(body));
    const { linkedAt, ...link } = body.link;
    assert.ok(Date.parse(linkedAt));
    assert.deepEqual(
      { ...body, link },
      {
        ...{ organization, available: true, mayChange: true, app: null },
        link: {
          githubOrganization: { id: String(corp.id), login: 'acme-corp' },
          defaultRole: 'analyst',
          linkedBy: { githubId: OCTOCAT.githubId, login: OCTOCAT.login },
          ...{ suspended: false, refusedSince: null },
        },
      },
    );
    const changed = await context.post(`${BASE}/role`, acme, { role: 'viewer' });
    assert.equal(changed.body.link.defaultRole, 'viewer');
    assert.equal(linksOf(context, acme).length, 1);
    refused(await context.post(`${BASE}/connect`, acme, form), 409, 'already_connected');
    assert.deepEqual((await context.post(`${BASE}/disconnect`, acme)).body, nothing);
    refused(await context.post(`${BASE}/disconnect`, acme), 404, 'not_found');
  });

  it('Scenario: Given a lasting administrator who became an analyst on another computer, when they connect, then the refusal is about their role, and this computer knows it', async t => {
    const context = await unlinked(t);
    const { acme, organizations } = context;
    context.project.member(acme, OCTOCAT, 'analyst');
    const text = 'Your role in Acme does not allow this.';
    refused(await context.post(`${BASE}/connect`, acme, form), 403, 'forbidden', text);
    assert.equal(organizations.active().role, 'analyst');
  });

  it('Scenario: Given a member who is no administrator, when they read the link, then they see it and may not change it, and the app is not asked for', async t => {
    const context = await inAcme(t);
    const { body } = await context.read(context.acme);
    assert.deepEqual([body.available, body.mayChange, body.app], [true, false, null]);
    assert.equal(body.link.githubOrganization.login, 'acme-corp');
    assert.equal(context.asked().includes('status'), false);
    refused(await context.post(`${BASE}/role`, context.acme, { role: 'viewer' }), 403, 'forbidden');
  });

  it('Scenario: Given answers that were lost, when the link is made, changed or ended, then the project is read, and the change counts', async t => {
    const context = await unlinked(t);
    const { acme } = context;
    owning(context);
    context.service = async (url, init) => {
      const answer = await context.access.fetchImpl(url, init);
      return JSON.parse(init.body).action === 'connect'
        ? refusing(503, 'P0001', 'unavailable: the database did not answer')()
        : answer;
    };
    const connected = await context.post(`${BASE}/connect`, acme, form);
    assert.equal(connected.body.link?.githubOrganization.login, 'acme-corp');
    loseAnswer(context, 'threatlint_set_github_role');
    const changed = await context.post(`${BASE}/role`, acme, { role: 'viewer' });
    assert.equal(changed.body.link?.defaultRole, 'viewer');
    loseAnswer(context, 'threatlint_unlink_github');
    const ended = await context.post(`${BASE}/disconnect`, acme);
    assert.deepEqual([ended.status, ended.body.link], [200, null]);
  });

  const conflict = text => refusing(400, 'P0001', `conflict: ${text}`);
  const TAKEN = 'this GitHub organization is connected to another Threatlint organization';
  for (const [what, prepare, status, code, text] of [
    ['is not theirs', context => owning(context, {}, 'member'), 403, 'not_an_owner', /owner/],
    ['is not on GitHub', () => {}, 403, 'not_an_owner', /name is right.* try again later\.$/],
    [
      'cannot be asked about',
      context =>
        void (context.service = refusing(503, 'P0001', 'unavailable: GitHub did not answer')),
      ...[503, 'github_unavailable', /Try again/],
    ],
    [
      'is connected elsewhere',
      context => {
        const beta = context.project.organization({ name: 'Beta' });
        context.access.link(beta, { members: [OCTOCAT] });
        const [corp] = context.access.github.organizations;
        context.access.github.member(corp, OCTOCAT, { role: 'admin' });
      },
      ...[409, 'connected_elsewhere', /uninstalling/],
    ],
    [
      'is connected elsewhere by another app',
      context => void (context.service = conflict(TAKEN)),
      ...[409, 'connected_elsewhere', /another Threatlint organization\.$/],
    ],
    [
      'comes second, after another administrator’s',
      context =>
        void (context.service = conflict(
          'this organization is connected to a GitHub organization already; disconnect that one first',
        )),
      ...[409, 'already_connected', /^Acme is connected/],
    ],
  ])
    it(`Scenario: Given a GitHub organization that ${what}, when it is to be connected, then it is refused as ${code}, and nothing is linked`, async t => {
      const context = await unlinked(t);
      prepare(context);
      const answer = await context.post(`${BASE}/connect`, context.acme, form);
      refused(answer, status, code);
      assert.match(answer.body.error, text);
      assert.deepEqual(linksOf(context, context.acme), []);
    });

  it('Scenario: Given a request without a usable name, role or organization, when it is sent, then it is refused before anybody is asked', async t => {
    const context = await unlinked(t);
    const { acme } = context;
    context.stub.calls.length = 0;
    for (const githubOrganization of [
      undefined,
      '',
      'acme/corp',
      '-acme',
      'a'.repeat(40),
      7,
      ['x'],
    ])
      refused(
        await context.post(`${BASE}/connect`, acme, { ...form, githubOrganization }),
        ...[400, 'invalid_github_organization'],
      );
    for (const role of [undefined, 'owner', ['viewer']])
      for (const route of ['connect', 'role'])
        refused(
          await context.post(`${BASE}/${route}`, acme, { ...form, role }),
          ...[400, 'invalid_role'],
        );
    refused(await context.read({ id: 'acme' }), 400, 'invalid_organization');
    refused(
      await context.read(context.project.organization({ name: 'Beta' })),
      ...[409, 'organization_changed'],
    );
    assert.deepEqual([context.asked(), context.stub.calls.length], [[], 0]);
  });

  it('Scenario: Given answers of another form, when the link or the app is read, then a link is not told, and an address that is not the app’s is left out', async t => {
    const context = await unlinked(t);
    const { acme, stub } = context;
    const link = {
      ...{ githubOrganization: { id: 9001, login: 'acme-corp' }, defaultRole: 'analyst' },
      ...{ linkedBy: { githubId: 1, login: 'x' }, linkedAt: '2026-12-26T09:00:00+00:00' },
      ...{ suspended: true, refusedSince: 'soon' },
    };
    const answering = body => {
      stub.failures[callName(LINK)] = () => ({ status: 200, body });
      return context.read(acme);
    };
    for (const body of [
      ...[null, [], {}, { mayChange: true }, { link: null, mayChange: 'yes' }],
      ...[
        { githubOrganization: { id: '9001', login: 'acme-corp' } },
        { githubOrganization: { id: 9001, login: '<b>' } },
        { defaultRole: 'owner' },
        { linkedAt: 'yesterday' },
        { suspended: 'no' },
      ].map(change => ({ link: { ...link, ...change }, mayChange: true })),
    ])
      refused(await answering(body), 503, 'library_unavailable');
    const { body } = await answering({ link, mayChange: false });
    assert.deepEqual([body.link.suspended, body.link.refusedSince], [true, null]);
    assert.deepEqual(body.link.linkedBy, { githubId: '1', login: 'x' });
    delete stub.failures[callName(LINK)];
    for (const app of [
      null,
      {
        name: 'Threatlint',
        installUrl: 'https://github.com.evil.example/apps/x/installations/new',
      },
      { name: 'Threatlint', installUrl: 'javascript:alert(1)' },
      { name: 'Threat\nlint', installUrl: 'https://github.com/apps/x/installations/new' },
    ]) {
      context.service = () => Response.json({ ready: true, app });
      const answer = await context.read(acme);
      assert.deepEqual([answer.body.available, answer.body.app], [true, null]);
    }
  });

  it('Scenario: Given a Workbench without a team library, when any of the routes is asked, then it says so', async t => {
    const app = express();
    app.use(express.json());
    registerSharedGithubAccessRoutes(app, {});
    const server = http.createServer(app);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    for (const [method, route] of [
      ['GET', ''],
      ['POST', '/connect'],
      ['POST', '/role'],
      ['POST', '/disconnect'],
    ]) {
      const url = `http://127.0.0.1:${server.address().port}${BASE}${route}`;
      const response = await fetch(url, { method, headers: { connection: 'close' } });
      assert.deepEqual(
        [response.status, (await response.json()).code],
        [409, 'shared_library_off'],
      );
    }
  });
});
