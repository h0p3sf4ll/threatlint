'use strict';

/**
 * The fake 0004 project (helpers/supabase-orgs-fake.cjs) checked against what
 * deploy/supabase/migrations/0004_threatlint_organizations.sql says, for the behaviour a wrong fake
 * would hide from the Workbench's organization tests, and its helpers for access through a GitHub
 * organization (0007), whose rules are in helpers/organizations-conformance.cjs. Calls go over HTTP, as the Workbench's do,
 * unless a scenario is about another device.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const {
  startOrganizationsProject,
  callName,
  BOB_GITHUB: BOB,
  CAROL_GITHUB: CAROL,
} = require('./helpers/supabase-orgs-fake.cjs');
const {
  startSupabaseAuthStub,
  githubIdentity,
  emailIdentity,
  ALICE_GITHUB: ALICE,
  OCTOCAT,
} = require('./helpers/supabase-auth-stub.cjs');
const { startGithubAccess } = require('./helpers/supabase-orgs-github-fake.cjs');
const { createSupabaseClient } = require('../lib/shared-library/client.cjs');

const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?\+00:00$/;
const UNKNOWN_ORG = `org_${'0'.repeat(32)}`;
const NOT_MEMBER = {
  status: 403,
  body: {
    code: '42501',
    message: 'not_member: you are not a member of this organization',
    details: null,
    hint: null,
  },
};

/** One function call over HTTP: { status, body } (body undefined when the answer has none). */
async function rpc(project, token, name, args = {}) {
  const { stub } = project;
  const response = await stub.fetchImpl(`${stub.url}/rest/v1/rpc/${name}`, {
    method: 'POST',
    headers: { apikey: stub.key, Authorization: `Bearer ${token}` },
    body: JSON.stringify(args),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : undefined };
}

/** A person's own caller: the short function name and its arguments. */
function callerOf(project, person) {
  const token = project.signIn(person);
  return (name, args) => rpc(project, token, `threatlint_${name}`, args);
}

function assertRefused(answer, status, sqlstate, code) {
  assert.equal(answer.status, status, JSON.stringify(answer.body));
  assert.equal(answer.body.code, sqlstate);
  assert.ok(answer.body.message.startsWith(`${code}: `), answer.body.message);
}

const kinds = project => project.events.map(event => event.kind);

describe('Feature: The fake 0004 project answers as the migration does', () => {
  it('Scenario: Given a removed organization, one the person was removed from and one that never was, when each function names it, then all answer the same not_member', async t => {
    const project = await startOrganizationsProject(t);
    const removed = project.organization({ name: 'Acme' });
    project.member(removed, OCTOCAT, 'administrator');
    project.remove(removed);
    const ended = project.organization({ name: 'Beta' });
    project.member(ended, OCTOCAT, 'analyst');
    project.end(ended, OCTOCAT);
    // A stranger is refused at once, also while the organization is busy.
    const busy = project.organization({ name: 'Busy' });
    project.busy(busy);
    const octocat = callerOf(project, OCTOCAT);
    const calls = {
      accept_organization: {},
      decline_organization: {},
      open_organization: {},
      leave_organization: {},
      delete_organization: {},
      members: {},
      add_member: { p_github_id: 1000002, p_login: 'bob-acme', p_name: 'Bob', p_role: 'viewer' },
      invite: { p_login: 'bob-acme', p_role: 'viewer' },
      revoke_invitation: { p_invitation: randomUUID() },
      set_role: { p_github_id: 1000002, p_role: 'viewer' },
      remove_member: { p_github_id: 1000002 },
      id_taken: { p_id: 'nobodys' },
      organization_state: {},
    };
    for (const [name, args] of Object.entries(calls))
      for (const org of [removed.id, ended.id, busy.id, UNKNOWN_ORG])
        assert.deepEqual(
          await octocat(name, { p_org: org, ...args }),
          NOT_MEMBER,
          `${name} ${org}`,
        );
    assert.deepEqual(project.events, []);
    assert.deepEqual((await octocat('sync_me')).body.organizations, []);
  });

  it('Scenario: Given the only administrator, when they leave, are demoted or removed, then each is last_admin, and once a second one has accepted they can leave', async t => {
    const project = await startOrganizationsProject(t);
    const acme = project.organization({ by: ALICE });
    project.member(acme, BOB, 'administrator', { accepted: false });
    const alice = callerOf(project, ALICE);
    const p_org = acme.id;
    const p_github_id = Number(ALICE.githubId);
    assertRefused(await alice('leave_organization', { p_org }), 400, 'P0001', 'last_admin');
    assertRefused(
      await alice('set_role', { p_org, p_github_id, p_role: 'viewer' }),
      400,
      'P0001',
      'last_admin',
    );
    assertRefused(await alice('remove_member', { p_org, p_github_id }), 400, 'P0001', 'last_admin');
    assert.throws(() => project.end(acme, ALICE), /without an administrator/);

    project.member(acme, BOB, 'administrator');
    assert.deepEqual(await alice('leave_organization', { p_org }), {
      status: 204,
      body: undefined,
    });
    assert.deepEqual(await alice('leave_organization', { p_org }), NOT_MEMBER);
  });

  it('Scenario: Given an accepted membership and an invitation, when each is declined, then the first is a conflict and stays, and the second ends', async t => {
    const project = await startOrganizationsProject(t);
    const acme = project.organization({ name: 'Acme' });
    const beta = project.organization({ name: 'Beta' });
    project.member(acme, OCTOCAT);
    project.member(beta, OCTOCAT, 'viewer', { accepted: false });
    const octocat = callerOf(project, OCTOCAT);
    assertRefused(
      await octocat('decline_organization', { p_org: acme.id }),
      400,
      'P0001',
      'conflict',
    );
    assertRefused(
      await octocat('open_organization', { p_org: beta.id }),
      403,
      '42501',
      'not_accepted',
    );
    assert.equal((await octocat('decline_organization', { p_org: beta.id })).status, 204);
    const answer = await octocat('sync_me');
    assert.deepEqual(
      answer.body.organizations.map(entry => entry.id),
      [acme.id],
    );
  });

  it('Scenario: Given one p_request, when it is sent twice, also after a lost answer or under another name, then one organization is made, and a new request makes another with its own slug', async t => {
    const project = await startOrganizationsProject(t);
    const octocat = callerOf(project, OCTOCAT);
    const p_request = randomUUID();
    project.loseAnswer('threatlint_create_organization');
    const lost = await octocat('create_organization', { p_name: 'Acme', p_request });
    assert.equal(lost.status, 504);
    const first = await octocat('create_organization', { p_name: ' Acme ', p_request });
    const again = await octocat('create_organization', {
      p_name: 'Other',
      p_request: p_request.toUpperCase(),
    });
    assert.equal(first.status, 200);
    assert.deepEqual(again, first);
    assert.equal(project.organizations.size, 1);
    assert.deepEqual(kinds(project), ['organization_created']);
    const { id, addedAt, createdAt, ...rest } = first.body;
    assert.match(id, /^org_[0-9a-f]{32}$/);
    assert.match(addedAt, TIME);
    assert.match(createdAt, TIME);
    assert.deepEqual(rest, {
      slug: 'acme',
      name: 'Acme',
      role: 'administrator',
      accepted: true,
      opened: false,
      suspended: false,
      addedBy: null,
      via: 'creator',
      lasting: true,
    });

    const other = await octocat('create_organization', {
      p_name: 'Acme',
      p_request: randomUUID(),
    });
    assert.notEqual(other.body.id, id);
    assert.equal(other.body.slug, 'acme-2');
  });

  it('Scenario: Given a bad name, a spent limit or organizations turned off, when an organization is created, then it is invalid or limit, and canCreate says the same', async t => {
    const project = await startOrganizationsProject(t, { settings: { orgs_per_creator: 1 } });
    const octocat = callerOf(project, OCTOCAT);
    const create = p_name => octocat('create_organization', { p_name, p_request: randomUUID() });
    for (const name of ['', '   ', null, 'a'.repeat(81), 'Ac\nme', 'Ac\u202eme'])
      assertRefused(await create(name), 400, 'P0001', 'invalid');
    assert.equal((await octocat('sync_me')).body.canCreate, true);
    assert.equal((await create('Acme')).status, 200);
    assertRefused(await create('Beta'), 400, 'P0001', 'limit');
    assert.equal((await octocat('sync_me')).body.canCreate, false);

    project.settings.orgs_per_creator = 10;
    assert.equal((await octocat('sync_me')).body.canCreate, true);
    project.settings.organizations_enabled = false;
    assertRefused(await create('Beta'), 400, 'P0001', 'limit');
    assert.equal((await octocat('sync_me')).body.canCreate, false);
  });

  it('Scenario: Given organizations opened on this and another device, when one is left, the person is removed from it or it is deleted, then lastOrgId is null and never another organization', async t => {
    const project = await startOrganizationsProject(t);
    const octocat = callerOf(project, OCTOCAT);
    const lastOrgId = async () => (await octocat('sync_me')).body.lastOrgId;
    const acme = project.organization({ name: 'Acme' });
    const beta = project.organization({ name: 'Beta' });
    project.member(beta, OCTOCAT, 'analyst');
    const open = org => octocat('open_organization', { p_org: org.id });
    const join = () => project.member(acme, OCTOCAT, 'administrator');

    join();
    assert.equal(await lastOrgId(), null, 'accepting does not open');
    await open(beta);
    assert.equal((await open(acme)).body.opened, true);
    assert.equal(await lastOrgId(), acme.id);
    // Leaving another organization changes nothing.
    await octocat('leave_organization', { p_org: beta.id });
    assert.equal(await lastOrgId(), acme.id);
    project.member(beta, OCTOCAT, 'analyst');

    await octocat('leave_organization', { p_org: acme.id });
    assert.equal(await lastOrgId(), null, 'left');
    join();
    assert.equal(await lastOrgId(), null, 'joined again');
    await open(acme);
    const removal = project.call(ALICE, 'threatlint_remove_member', {
      p_org: acme.id,
      p_github_id: Number(OCTOCAT.githubId),
    });
    assert.equal(removal.status, 204);
    assert.equal(await lastOrgId(), null, 'removed');

    join();
    await open(acme);
    assert.equal((await octocat('delete_organization', { p_org: acme.id })).status, 204);
    assert.equal(await lastOrgId(), null, 'deleted');
    assert.equal(
      project.call(OCTOCAT, 'threatlint_open_organization', { p_org: beta.id }).status,
      200,
    );
    assert.equal(await lastOrgId(), beta.id, 'opened on another device');
  });

  it('Scenario: Given an invitation in an organization another transaction holds, when the person syncs, then retrySoon is true and nothing binds, and once it is free the invitation binds unaccepted', async t => {
    const project = await startOrganizationsProject(t);
    const acme = project.organization({ name: 'Acme' });
    const id = project.invitation(acme, 'octocat', 'analyst');
    project.busy(acme);
    const octocat = callerOf(project, OCTOCAT);
    const early = await octocat('sync_me');
    assert.deepEqual(early, {
      status: 200,
      body: {
        person: { githubId: 583231, login: 'octocat', name: 'The Octocat' },
        organizations: [],
        paused: [],
        canCreate: true,
        lastOrgId: null,
        minimumClient: null,
        retrySoon: true,
      },
    });
    assert.deepEqual(kinds(project), ['invitation_deferred', 'person_synced']);
    assert.equal(project.events[0].reason, 'organization_busy');
    assert.equal(project.events[1].count, 1);
    project.busy(acme, false);
    const later = (await octocat('sync_me')).body;
    assert.equal(later.retrySoon, false);
    const [{ addedAt, createdAt, ...entry }] = later.organizations;
    assert.match(addedAt, TIME);
    assert.match(createdAt, TIME);
    assert.deepEqual(entry, {
      id: acme.id,
      slug: 'acme',
      name: 'Acme',
      role: 'analyst',
      accepted: false,
      opened: false,
      suspended: false,
      addedBy: { githubId: 1000001, login: 'alice-acme' },
      via: 'github_login',
      lasting: true,
    });
    assert.equal(project.invitations.get(id).status, 'used');

    project.busy(acme);
    const held = await octocat('accept_organization', { p_org: acme.id });
    assert.equal(held.status, 500);
    assert.equal(held.body.code, '55P03');
  });

  it('Scenario: Given an invitation made after the last GitHub sign-in, when the person syncs, then it binds only after a new sign-in, and one made before they declined never binds', async t => {
    const project = await startOrganizationsProject(t);
    const acme = project.organization();
    const before = callerOf(project, OCTOCAT);
    project.invitation(acme, 'octocat', 'viewer');
    assert.deepEqual((await before('sync_me')).body.organizations, []);
    const after = callerOf(project, OCTOCAT);
    assert.equal((await after('sync_me')).body.organizations.length, 1);
    assert.equal((await after('decline_organization', { p_org: acme.id })).status, 204);
    const { created_at: declined } = [...project.invitations.values()][0];
    project.invitation(acme, 'octocat', 'viewer', { createdAt: Math.floor(declined / 1000) });
    assert.deepEqual((await callerOf(project, OCTOCAT)('sync_me')).body.organizations, []);
    assert.equal(
      project.events.find(event => event.kind === 'invitation_skipped').reason,
      'ended_after_invitation',
    );
  });

  it('Scenario: Given a member, when they sync, open and ask for its state, an id and its members, then sync and open each write an event and the others none', async t => {
    const project = await startOrganizationsProject(t);
    const acme = project.organization();
    project.member(acme, OCTOCAT);
    const octocat = callerOf(project, OCTOCAT);
    assert.deepEqual(kinds(project), [], 'the helpers write none');
    await octocat('sync_me');
    await octocat('open_organization', { p_org: acme.id });
    await octocat('open_organization', { p_org: acme.id });
    const written = ['person_synced', 'organization_opened', 'organization_opened'];
    assert.deepEqual(kinds(project), written);
    assert.equal(project.events[0].actor, 583231);
    assert.equal(project.events[0].org_id, null);
    assert.equal(project.events[1].org_id, acme.id);
    const p_org = acme.id;
    const state = await octocat('organization_state', { p_org });
    assert.deepEqual(
      [state.status, state.body.role, state.body.suspended],
      [200, 'analyst', false],
    );
    const taken = await octocat('id_taken', { p_org, p_id: 'nobodys' });
    assert.deepEqual(taken, { status: 200, body: false });
    assert.equal((await octocat('members', { p_org: acme.id })).status, 200);
    assert.deepEqual(kinds(project), written);
  });

  it('Scenario: Given an administrator who added someone, when they are demoted, then the pin ends, and accepting a grant whose administrator went another way is forbidden', async t => {
    const project = await startOrganizationsProject(t);
    const acme = project.organization({ by: ALICE });
    project.member(acme, BOB, 'administrator');
    project.member(acme, OCTOCAT, 'viewer', { accepted: false, addedBy: BOB });
    const alice = callerOf(project, ALICE);
    const demote = { p_org: acme.id, p_github_id: Number(BOB.githubId), p_role: 'viewer' };
    assert.equal((await alice('set_role', demote)).status, 204);
    const octocat = callerOf(project, OCTOCAT);
    assert.deepEqual(await octocat('accept_organization', { p_org: acme.id }), NOT_MEMBER);
    project.member(acme, OCTOCAT, 'viewer', { accepted: false, addedBy: BOB });
    assertRefused(
      await octocat('accept_organization', { p_org: acme.id }),
      403,
      '42501',
      'forbidden',
    );
  });

  it('Scenario: Given members, a pin, a binding and an open invitation, when an administrator and a viewer list them, then unaccepted accounts are hidden and only the administrator sees invitations', async t => {
    const project = await startOrganizationsProject(t);
    const acme = project.organization({ by: ALICE });
    project.member(acme, BOB, 'viewer');
    const alice = callerOf(project, ALICE);
    const p_org = acme.id;
    const added = await alice('add_member', {
      p_org,
      p_github_id: 1000003,
      p_login: 'Carol-Beta',
      p_name: 'Carol',
      p_role: 'analyst',
    });
    const { addedAt, ...pin } = added.body;
    assert.match(addedAt, TIME);
    const hidden = {
      login: 'carol-beta',
      role: 'analyst',
      via: 'github_account',
      invitedAs: 'carol-beta',
      invitation: null,
      addedBy: { githubId: 1000001, login: 'alice-acme' },
      accepted: false,
      paused: false,
    };
    assert.deepEqual(pin, { githubId: 1000003, name: 'Carol', ...hidden });
    const again = { p_org, p_github_id: 1000003, p_login: 'x', p_name: null, p_role: 'viewer' };
    assertRefused(await alice('add_member', again), 400, 'P0001', 'conflict');

    const invite = p_login => alice('invite', { p_org, p_login, p_role: 'viewer' });
    const bound = (await invite('octocat')).body;
    await callerOf(project, OCTOCAT)('sync_me');
    const open = (await invite('someone_acme')).body;
    assert.deepEqual(Object.keys(open).sort(), [
      'createdAt',
      'expiresAt',
      'id',
      'invitedBy',
      'login',
      'role',
    ]);
    assertRefused(await invite('someone@example.com'), 400, 'P0001', 'invalid');

    const listing = (await alice('members', { p_org })).body;
    assert.deepEqual(
      listing.members.map(({ githubId, login, name, invitation }) => [
        githubId,
        login,
        name,
        invitation,
      ]),
      [
        [1000001, 'alice-acme', 'Alice', null],
        [1000002, 'bob-acme', 'Bob', null],
        [null, 'carol-beta', null, null],
        [null, 'octocat', null, bound.id],
      ],
    );
    const { addedAt: at, ...carol } = listing.members[2];
    assert.equal(at, addedAt);
    assert.deepEqual(carol, { githubId: null, name: null, ...hidden });
    assert.deepEqual(listing.invitations, [open]);

    const bob = callerOf(project, BOB);
    const seen = (await bob('members', { p_org })).body;
    assert.deepEqual(Object.keys(seen), ['members']);
    assert.equal(seen.members[3].invitation, null);
    assertRefused(
      await bob('invite', { p_org, p_login: 'x', p_role: 'viewer' }),
      403,
      '42501',
      'forbidden',
    );

    // A binding is reached by its invitation's id, never by the account's number.
    const byNumber = { p_org, p_github_id: Number(OCTOCAT.githubId) };
    assertRefused(await alice('remove_member', byNumber), 400, 'P0001', 'not_found');
    const byId = { p_org, p_invitation: bound.id };
    assert.equal((await alice('revoke_invitation', byId)).status, 204);
    assertRefused(await alice('revoke_invitation', byId), 400, 'P0001', 'not_found');
  });

  it('Scenario: Given an unknown, missing or misspelled argument or a value of the wrong type, when a function is called, then PostgREST refuses it before the function runs', async t => {
    const project = await startOrganizationsProject(t);
    const acme = project.organization();
    project.member(acme, OCTOCAT);
    const octocat = callerOf(project, OCTOCAT);
    const missing = await octocat('open_organization', {});
    assert.equal(missing.status, 404);
    assert.equal(missing.body.code, 'PGRST202');
    assert.equal(
      missing.body.message,
      'Could not find the function public.threatlint_open_organization without parameters in the schema cache',
    );
    for (const [name, args] of [
      ['open_organization', { org: acme.id }],
      ['open_organization', { p_org: acme.id, p_id: 'x' }],
      ['create_organization', { p_name: 'Acme' }],
      ['sync_me', { p_org: acme.id }],
      ['no_such_function', { p_org: acme.id }],
      // 0001's own library calls, which name no organization.
      ['list_reports', { p: {} }],
      ['my_versions', {}],
    ]) {
      const answer = await octocat(name, args);
      assert.equal(answer.status, 404, name);
      assert.equal(answer.body.code, 'PGRST202', name);
    }
    const uuid = await octocat('create_organization', { p_name: 'Acme', p_request: 'again' });
    assert.equal(uuid.status, 400);
    assert.equal(uuid.body.code, '22P02');
    assert.equal(uuid.body.message, 'invalid input syntax for type uuid: "again"');
    assert.equal(project.organizations.size, 1);
    assert.deepEqual(project.events, []);
  });

  it('Scenario: Given an account with a second identity or no known token, when it calls, then it is not_signed_in or 401', async t => {
    const project = await startOrganizationsProject(t);
    const linked = { ...OCTOCAT, identities: [githubIdentity(OCTOCAT), emailIdentity(OCTOCAT)] };
    const answer = await callerOf(project, linked)('sync_me');
    assertRefused(answer, 403, '42501', 'not_signed_in');
    const unknown = await rpc(project, 'unknown', 'threatlint_members', { p_org: UNKNOWN_ORG });
    assert.equal(unknown.status, 401);
    assert.equal(unknown.body.code, 'PGRST301');
  });

  it('Scenario: Given the Workbench’s own client, when it meets a refusal, a void answer and the archived 0001 table, then it reads the contract’s codes', async t => {
    const project = await startOrganizationsProject(t);
    const { stub } = project;
    const client = createSupabaseClient({ ...stub.config, fetchImpl: stub.fetchImpl });
    const acme = project.organization();
    project.member(acme, OCTOCAT);
    const token = project.signIn(OCTOCAT);
    const call = (name, args) => client.rpc(`threatlint_${name}`, args, { token });
    await assert.rejects(call('open_organization', { p_org: UNKNOWN_ORG }), {
      kind: 'forbidden',
      code: 'not_member',
    });
    await assert.rejects(call('decline_organization', { p_org: acme.id }), {
      kind: 'refused',
      code: 'conflict',
    });
    assert.equal(await call('leave_organization', { p_org: acme.id }), null);
    const members = () =>
      client.rest('/threatlint_members', { token, query: { user_id: `eq.${OCTOCAT.userId}` } });
    await assert.rejects(members(), { kind: 'not_found', code: 'PGRST205' });

    // Before the migration the project is 0001: the stub answers for it.
    stub.syncMe = 'missing';
    await assert.rejects(call('sync_me', {}), { kind: 'not_found', code: 'PGRST202' });
    await assert.rejects(call('open_organization', { p_org: acme.id }), { code: 'PGRST202' });
    assert.deepEqual((await members()).json, []);
    client.close();
  });

  it('Scenario: Given stub.failures and stub.hold on a function’s call name, when it is called, then they apply before the project sees the call', async t => {
    const project = await startOrganizationsProject(t);
    const { stub } = project;
    const acme = project.organization();
    project.member(acme, OCTOCAT);
    const octocat = callerOf(project, OCTOCAT);
    const name = callName('threatlint_open_organization');
    stub.failures[name] = () => ({ status: 503, body: { message: 'down' } });
    assert.equal((await octocat('open_organization', { p_org: acme.id })).status, 503);
    assert.deepEqual(project.events, []);
    delete stub.failures[name];
    const gate = stub.hold(name);
    const waiting = octocat('open_organization', { p_org: acme.id });
    project.end(acme, OCTOCAT);
    gate.release();
    assert.deepEqual(await waiting, NOT_MEMBER);
    assert.equal(stub.calls.filter(call => call.name === name).length, 2);
  });

  it('Scenario: Given a person with no record and the day’s new people spent, when they sync or accept, then it is limit and nothing is written', async t => {
    const project = await startOrganizationsProject(t, { settings: { daily_new_people: 0 } });
    const acme = project.organization();
    project.member(acme, CAROL, 'viewer', { accepted: false });
    const carol = callerOf(project, CAROL);
    assertRefused(await carol('sync_me'), 400, 'P0001', 'limit');
    assertRefused(await carol('accept_organization', { p_org: acme.id }), 400, 'P0001', 'limit');
    assert.deepEqual(project.events, []);
    assert.equal(project.people.has(CAROL.githubId), false);
  });
});

describe('Feature: The fake project is linked to a GitHub organization', () => {
  it('Scenario: Given a project without 0007, when it is asked about a link, then the functions are not there, for the desktop and the Edge Function, and no answer has the new keys', async t => {
    const project = await startOrganizationsProject(t, { githubAccess: false });
    const acme = project.organization();
    project.member(acme, OCTOCAT, 'administrator');
    const octocat = callerOf(project, OCTOCAT);
    const { body } = await octocat('sync_me');
    const { body: listing } = await octocat('members', { p_org: acme.id });
    for (const [answer, key] of [
      ...[
        [body, 'paused'],
        [body.organizations[0], 'via'],
        [body.organizations[0], 'lasting'],
      ],
      [listing.members[0], 'paused'],
    ])
      assert.equal(Object.hasOwn(answer, key), false, key);
    const absent = await octocat('github_link', { p_org: acme.id });
    assert.deepEqual([absent.status, absent.body.code], [404, 'PGRST202']);
    const { ask } = await startGithubAccess(project);
    const status = await ask(OCTOCAT, { action: 'status' });
    assert.deepEqual([status.status, status.body.code], [404, 'PGRST202']);

    project.githubAccess = true;
    assert.equal((await ask(OCTOCAT, { action: 'status' })).body.ready, true);
    assert.deepEqual((await octocat('sync_me')).body.paused, []);
  });

  it('Scenario: Given a project with the Edge Function, when the Workbench’s fetch reaches for it, then it answers over the project, and everything else goes there as before', async t => {
    const project = await startOrganizationsProject(t);
    const { github, link, served, fetchImpl } = await startGithubAccess(project);
    const acme = project.organization();
    const corp = link(acme, { role: 'viewer', members: [OCTOCAT], joined: [BOB] });
    assert.deepEqual([...github.people.values()], ['alice-acme', 'octocat', 'bob-acme']);
    assert.deepEqual(kinds(project), []);
    const { stub } = project;
    const token = project.signIn(OCTOCAT);
    const post = async (path, body) =>
      (
        await fetchImpl(`${stub.url}${path}`, {
          method: 'POST',
          headers: { apikey: stub.key, Authorization: `Bearer ${token}` },
          body: JSON.stringify(body),
        })
      ).json();
    const check = { action: 'check', scope: 'all' };
    assert.equal((await post('/functions/v1/threatlint-github', check)).joined, 1);
    assert.deepEqual(served, [check]);
    const read = await post('/rest/v1/rpc/threatlint_github_link', { p_org: acme.id });
    assert.equal(read.link.githubOrganization.id, corp.id);
  });

  it('Scenario: Given a member through the link in an organization another transaction holds, when the App is suspended or gone, then access ends at once, and the next call ends the membership and writes the event', async t => {
    const project = await startOrganizationsProject(t);
    const { link } = await startGithubAccess(project);
    const octocat = callerOf(project, OCTOCAT);
    for (const [state, written] of [
      ['suspended', ['github_link_suspended', 'member_left_github']],
      ['gone', ['github_unlinked', 'member_left_github']],
    ]) {
      const acme = project.organization();
      link(acme, { login: `acme-${state}`, joined: [OCTOCAT] });
      const { id, app_id: app } = [...project.github.links.values()].at(-1);
      const listed = async () => {
        const { organizations, paused } = (await octocat('sync_me')).body;
        return [organizations.length, paused.length];
      };
      const record = () =>
        project.callAsService('threatlint_svc_github_record', {
          ...{ p_link: id, p_app: app, p_as_of: project.time(), p_checks: [] },
          p_installation: { state, login: null },
        }).body;
      assert.deepEqual(await listed(), [1, 0]);
      project.busy(acme);
      assert.deepEqual(record(), { joined: [], ended: [], refused: [], busy: true });
      assert.deepEqual(await listed(), [0, 1]);
      project.busy(acme, false);
      project.events.length = 0;
      assert.deepEqual(record().ended, [Number(OCTOCAT.githubId)]);
      assert.deepEqual(kinds(project), written);
      assert.deepEqual(await listed(), [0, 0]);
    }
  });
});

describe('Feature: stub.extend leaves the stub’s own answers alone', () => {
  it('Scenario: Given handlers that decline or answer, when requests arrive, then the first answer is sent, and the stub answers what no handler takes', async t => {
    const stub = await startSupabaseAuthStub(t);
    const project = { stub };
    stub.tokens.set('token', OCTOCAT);
    const plain = await rpc(project, 'token', 'threatlint_sync_me');
    assert.equal(plain.status, 200);
    const unknown = { status: 404, body: { message: 'unknown' } };
    assert.deepEqual(await rpc(project, 'token', 'threatlint_other'), unknown);

    const asked = [];
    stub.extend((call, account) => {
      asked.push([call.name, account?.login ?? null]);
      return null;
    });
    stub.extend(async call =>
      call.path.endsWith('_other') ? { status: 200, body: { from: 'handler' } } : null,
    );
    assert.deepEqual(await rpc(project, 'token', 'threatlint_sync_me'), plain);
    assert.deepEqual(await rpc(project, 'token', 'threatlint_other'), {
      status: 200,
      body: { from: 'handler' },
    });
    assert.deepEqual(await rpc(project, 'nobody', 'threatlint_none'), unknown);
    assert.deepEqual(asked, [
      ['sync_me', 'octocat'],
      ['POST /rest/v1/rpc/threatlint_other', 'octocat'],
      ['POST /rest/v1/rpc/threatlint_none', null],
    ]);
    assert.throws(() => stub.extend(null), TypeError);
  });
});
