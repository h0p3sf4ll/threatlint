'use strict';

/**
 * Feature: the organizations of the person signed in with GitHub (web/lib/shared-library/
 * organizations.cjs over session.cjs): the steps they take, what a sync changes, the queue that
 * keeps an older answer from undoing a newer step, and what is kept in shared-library.json. The
 * rules of the record alone are shared-library-organization-state.test.cjs, the HTTP routes
 * shared-library-organizations-routes.test.cjs.
 *
 * The project is the 0004 project in memory of helpers/supabase-orgs-fake.cjs, over real HTTP on
 * 127.0.0.1. The browser's part of a sign-in is played as in shared-library-github-session.test.cjs.
 * The clock and the timers are fakes the scenarios move.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { createSupabaseClient, SupabaseError } = require('../lib/shared-library/client.cjs');
const { createSharedSession, TEXTS, UNAVAILABLE } = require('../lib/shared-library/session.cjs');
const { callbackQuery } = require('../lib/shared-library/github-sign-in.cjs');
const { createSharedPublisher } = require('../lib/shared-library/publisher.cjs');
const { viewerText } = require('../lib/permissions.cjs');
const {
  createOrganizations,
  organizationFailure,
  ORGANIZATION_TIMINGS,
} = require('../lib/shared-library/organizations.cjs');
const { OCTOCAT, ALICE_GITHUB, HOST } = require('./helpers/supabase-auth-stub.cjs');
const {
  startOrganizationsProject,
  callName,
  BOB_GITHUB,
} = require('./helpers/supabase-orgs-fake.cjs');

const PORT = 41234;
const MINUTE = 60_000;
const KEY = `${HOST}|${OCTOCAT.githubId}`;
const CREATE = 'threatlint_create_organization';
const ACCEPT = 'threatlint_accept_organization';
const DECLINE = 'threatlint_decline_organization';
const OPEN = 'threatlint_open_organization';
const LEAVE = 'threatlint_leave_organization';
const DELETE = 'threatlint_delete_organization';
const CHECK = 'threatlint_organization_state';
const SYNC = 'threatlint_sync_me';

/** Timers the test fires: fire(ms) runs every armed timer of at most ms, in the order armed. */
function fakeTimers() {
  const armed = new Set();
  return {
    armed,
    unrefs: 0,
    setTimeout(fire, ms) {
      const timer = { fire, ms, unref: () => this.unrefs++ };
      armed.add(timer);
      return timer;
    },
    clearTimeout(timer) {
      armed.delete(timer);
    },
    fire(ms) {
      for (const timer of [...armed])
        if (timer.ms <= ms) {
          armed.delete(timer);
          timer.fire();
        }
    },
  };
}

async function until(check, what, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (!check()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

/** A sentinel for work that must not wait for something: fails instead of hanging. */
function within(work, what, ms = 5000) {
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} did not finish`)), ms);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}

/**
 * A project and a Workbench's session with its organizations. offline cuts the network; late(name)
 * keeps the next answer of a function, already given by the project, on its way until release().
 */
async function setup(t, options) {
  const project = await startOrganizationsProject(t, options);
  const { stub } = project;
  let time = Date.now();
  const clock = () => time;
  stub.now = clock;
  const timers = fakeTimers();
  const logs = [];
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-organizations-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const context = {
    project,
    stub,
    timers,
    logs,
    clock,
    directory,
    offline: false,
    file: path.join(directory, 'shared-library.json'),
    advance: ms => {
      time += ms;
    },
  };
  const delayed = new Map();
  context.late = name => {
    let release;
    const gate = new Promise(resolve => {
      release = resolve;
    });
    const held = { answered: false, release, gate };
    delayed.set(name, held);
    return held;
  };
  const fetchImpl = async (url, init) => {
    if (context.offline) throw new TypeError('fetch failed');
    const response = await stub.fetchImpl(url, init);
    const name = new URL(url).pathname.split('/').pop();
    const held = delayed.get(name);
    if (held) {
      delayed.delete(name);
      held.answered = true;
      await held.gate;
    }
    return response;
  };
  const made = [];
  /** Another start of the Workbench on the same folder. */
  context.start = () => {
    const client = createSupabaseClient({ url: stub.url, key: stub.key, fetchImpl });
    const log = message => logs.push(message);
    const session = createSharedSession({
      config: stub.config,
      storageDir: directory,
      client,
      now: clock,
      log,
      timers,
      membershipRetryMs: 5,
    });
    const organizations = createOrganizations({ session, client, now: clock, timers, log });
    made.push({ session, organizations });
    Object.assign(context, { session, organizations, client });
    return context;
  };
  t.after(async () => {
    for (const { session, organizations } of made) {
      organizations.close();
      await organizations.settle();
      await session.settle();
      session.close();
    }
  });
  return context.start();
}

/** The browser's part of a sign-in, up to the question "Continue as ...?". */
async function browse({ session, stub }, user) {
  const status = await session.startGitHubSignIn({ port: PORT });
  const url = session.takeStart(new URL(status.signIn.link).pathname.split('/').pop());
  const { location } = await stub.authorize(url, { user });
  const back = new URL(location);
  const handed = session.takeAttempt(back.pathname.split('/').pop());
  const done = await session.completeGitHubSignIn(handed, callbackQuery(back.search));
  assert.equal(done.ok, true, JSON.stringify(done));
}

async function signIn(context, user = OCTOCAT) {
  await browse(context, user);
  const status = await context.session.confirmGitHubSignIn(true);
  assert.equal(status.state, 'signed_in', JSON.stringify(status));
  return context.organizations.block();
}

const saved = context => JSON.parse(fs.readFileSync(context.file, 'utf8'));
const recordOf = (context, key = KEY) => saved(context).organizations?.[key] ?? null;
const callsOf = ({ stub }, name) => stub.calls.filter(call => call.name === callName(name));
const kinds = ({ project }) => project.events.map(event => event.kind);
const listed = block => block.list.map(entry => entry.name);
const uuid = () => crypto.randomUUID();

async function refused(work, status, code) {
  let failure = null;
  try {
    await work;
  } catch (error) {
    failure = error;
  }
  assert.ok(failure, `expected ${code}`);
  assert.deepEqual({ status: failure.status, code: failure.code }, { status, code });
  return failure.message;
}

/** Fails the next times calls of a function with this answer, without their effect. */
function failNext({ stub }, name, answer, times = 1) {
  const key = callName(name);
  stub.failures[key] = () => {
    if (!--times) delete stub.failures[key];
    return answer;
  };
}
const DOWN = Object.freeze({ status: 503, body: { message: 'down' } });
/** A refusal the project raises, as PostgREST answers it. */
const raisedBy = (status, code, message) => Object.freeze({ status, body: { code, message } });

/** The sign-in file cannot be saved, after the next writes that still work, until the answer runs. */
function fullDisk(t, { file }, writes = 0) {
  const realRename = fs.renameSync;
  const mock = t.mock.method(fs, 'renameSync', (from, to) => {
    if (String(to) === file && writes-- <= 0)
      throw Object.assign(new Error('full'), { code: 'ENOSPC' });
    return realRename(from, to);
  });
  return () => mock.mock.restore();
}

/** octocat in Acme (analyst) and Beta (viewer), Acme open here. */
async function inAcme(t, { open = true } = {}) {
  const context = await setup(t);
  const acme = context.project.organization({ name: 'Acme' });
  const beta = context.project.organization({ name: 'Beta' });
  context.project.member(acme, OCTOCAT, 'analyst');
  context.project.member(beta, OCTOCAT, 'viewer');
  await signIn(context);
  if (open) await context.organizations.open(acme.id);
  return Object.assign(context, { acme, beta });
}

describe('Feature: what the Workbench says about the person’s organizations', () => {
  it('Scenario: Given nobody is signed in, or a 0001 project, when the block is read, then there is none, and nothing is open', async t => {
    const context = await setup(t, { syncMe: 'missing', members: [ALICE_GITHUB] });
    assert.equal(context.organizations.block(), null);
    await browse(context, ALICE_GITHUB);
    await context.session.confirmGitHubSignIn(true);
    assert.equal(context.session.schema(), '0001');
    assert.equal(context.organizations.block(), null);
    assert.equal(context.organizations.active(), null);
    assert.equal(context.organizations.record(), null);
    assert.equal(
      await refused(context.organizations.open('org_a'), 409, 'no_organizations'),
      'This team library has no organizations.',
    );
    assert.equal(saved(context).organizations, undefined, 'the file gains nothing');
  });

  it('Scenario: Given a new person in no organization, when they sign in, then the page is to offer creating one', async t => {
    const context = await setup(t);
    assert.deepEqual(await signIn(context), {
      state: 'ready',
      screen: 'create',
      active: null,
      startRefused: null,
      list: [],
      canCreate: true,
      notNow: false,
      lost: null,
      githubAccess: null,
      githubRefused: [],
      paused: [],
      syncedAt: context.clock(),
    });
  });

  it('Scenario: Given an accepted organization and an invitation, when they sign in, then the list says who added them, the invitation is shown first, and the saved cache holds no addedBy', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    const beta = context.project.organization({ name: 'Beta' });
    context.project.member(acme, OCTOCAT, 'analyst');
    context.project.member(beta, OCTOCAT, 'viewer', { accepted: false });
    const block = await signIn(context);
    assert.equal(block.screen, 'invitation');
    assert.deepEqual(
      block.list.map(entry => [entry.id, entry.slug, entry.name, entry.role, entry.accepted]),
      [
        [acme.id, 'acme', 'Acme', 'analyst', true],
        [beta.id, 'beta', 'Beta', 'viewer', false],
      ],
    );
    assert.deepEqual(block.list[1].addedBy, {
      githubId: ALICE_GITHUB.githubId,
      login: ALICE_GITHUB.login,
    });
    assert.equal(JSON.stringify(recordOf(context)).includes('addedBy'), false);
  });

  it('Scenario: Given an organization opened on another device, when this computer has no record of the person, then it is open here at once, and is never read again afterwards', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    const beta = context.project.organization({ name: 'Beta' });
    context.project.member(acme, OCTOCAT, 'analyst', { opened: true });
    context.project.member(beta, OCTOCAT, 'viewer');
    const block = await signIn(context);
    assert.deepEqual(block.active, {
      id: acme.id,
      slug: 'acme',
      name: 'Acme',
      role: 'analyst',
      lasting: true,
      paused: false,
    });
    assert.deepEqual(context.organizations.workContext(), {
      project: context.organizations.project,
      githubId: OCTOCAT.githubId,
      org: acme.id,
    });
    assert.equal(block.screen, null);
    assert.equal(callsOf(context, OPEN).length, 0, 'the project recorded that open already');
    context.project.call(OCTOCAT, OPEN, { p_org: beta.id });
    await context.session.syncMe();
    assert.equal(context.organizations.active().id, acme.id);
  });
});

describe('Feature: each step the person takes', () => {
  it('Scenario: Given a name, when an organization is created, then it is made, opened at the project too, and open here after a restart', async t => {
    const context = await setup(t);
    await signIn(context);
    await context.organizations.create({ name: '  Acme  ', request: uuid().toUpperCase() });
    const { active, screen, list } = context.organizations.block();
    assert.equal(active.name, 'Acme');
    assert.equal(active.role, 'administrator');
    assert.equal(screen, null);
    assert.equal(list.length, 1);
    assert.deepEqual(kinds(context), [
      'person_synced',
      'organization_created',
      'organization_opened',
      'person_synced',
    ]);
    assert.equal(context.project.people.get(OCTOCAT.githubId).last_org_id, active.id);
    context.start();
    assert.equal(context.organizations.active().id, active.id);
  });

  it('Scenario: Given an invitation, when it is accepted, then the organization is joined and open', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    context.project.member(acme, OCTOCAT, 'viewer', { accepted: false });
    await signIn(context);
    await context.organizations.accept(acme.id);
    assert.deepEqual(context.organizations.active(), {
      id: acme.id,
      slug: 'acme',
      name: 'Acme',
      role: 'viewer',
      lasting: true,
      paused: false,
    });
    assert.equal(kinds(context).includes('organization_opened'), true);
  });

  it('Scenario: Given an invitation, when it is declined, then it is gone and not kept as an organization to clean up', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    context.project.member(acme, OCTOCAT, 'viewer', { accepted: false });
    await signIn(context);
    await context.organizations.decline(acme.id);
    const block = context.organizations.block();
    assert.deepEqual(block.list, []);
    assert.equal(block.lost, null);
    assert.equal(block.screen, 'create');
    assert.deepEqual(recordOf(context).left, []);
  });

  it('Scenario: Given two organizations, when the other one is opened, then the project is asked first and the choice is saved', async t => {
    const context = await inAcme(t);
    await context.organizations.open(context.beta.id);
    assert.equal(context.organizations.active().name, 'Beta');
    assert.equal(context.project.people.get(OCTOCAT.githubId).last_org_id, context.beta.id);
    assert.equal(recordOf(context).active, context.beta.id);
  });

  it('Scenario: Given Acme is open and Beta was the last one opened elsewhere, when the person leaves Acme, then nothing is opened and no loss is shown, also after the step’s own sync and a restart', async t => {
    const context = await inAcme(t);
    context.project.call(OCTOCAT, OPEN, { p_org: context.beta.id });
    await context.organizations.leave(context.acme.id);
    const check = () => {
      const block = context.organizations.block();
      assert.equal(block.active, null);
      assert.equal(block.lost, null);
      assert.deepEqual(listed(block), ['Beta']);
    };
    check();
    assert.equal(context.organizations.block().screen, 'choose');
    assert.deepEqual(
      recordOf(context).left.map(item => item.id),
      [context.acme.id],
    );
    await context.session.syncMe();
    check();
    context.start();
    await context.session.syncMe();
    check();
  });

  it('Scenario: Given the chooser, when Not now is chosen, then nothing is asked of the project, it survives a restart and beats lastOrgId, and only an invitation made later is shown', async t => {
    const context = await inAcme(t);
    const gamma = context.project.organization({ name: 'Gamma' });
    context.project.member(gamma, OCTOCAT, 'viewer', { accepted: false });
    await context.session.syncMe();
    const calls = context.stub.calls.length;
    await context.organizations.notNow();
    assert.equal(context.stub.calls.length, calls);
    assert.equal(context.organizations.block().notNow, true);
    assert.equal(context.organizations.active(), null);
    context.start();
    await context.session.syncMe();
    let block = context.organizations.block();
    assert.deepEqual([block.notNow, block.active, block.screen], [true, null, null]);
    const delta = context.project.organization({ name: 'Delta' });
    context.project.member(delta, OCTOCAT, 'viewer', { accepted: false });
    await context.session.syncMe();
    block = context.organizations.block();
    assert.equal(block.screen, 'invitation');
    assert.equal(block.notNow, true);
  });
});

describe('Feature: an organization the person left themselves is never told as lost', () => {
  /** Acme is not open, not listed and not lost: the person sees the chooser. */
  function assertLeft({ organizations, ...context }, when) {
    const block = organizations.block();
    assert.deepEqual([block.state, block.active, block.lost], ['ready', null, null], when);
    assert.deepEqual([block.screen, listed(block)], ['choose', ['Beta']], when);
    const { left, leaving } = recordOf(context);
    assert.deepEqual(
      left.map(item => item.id),
      [context.acme.id],
      when,
    );
    assert.deepEqual(leaving, [], when);
  }

  /** octocat asked to leave Acme, the project did it, and neither its answer nor a sync came. */
  async function unlearned(t) {
    const context = await inAcme(t);
    context.project.loseAnswer(LEAVE);
    context.stub.failures.sync_me = () => DOWN;
    await refused(context.organizations.leave(context.acme.id), 503, 'library_unavailable');
    assert.equal(context.organizations.active().name, 'Acme', 'not known yet');
    delete context.stub.failures.sync_me;
    return context;
  }

  it('Scenario: Given the project ended the membership and nothing said so, when the page is focused later, the Workbench starts again, or the membership is checked, then the organization is gone without a loss', async t => {
    const focused = await unlearned(t);
    focused.advance(10 * MINUTE);
    await focused.organizations.refresh();
    assertLeft(focused, 'a focus');

    const restarted = await unlearned(t);
    restarted.start();
    await restarted.session.syncMe();
    assertLeft(restarted, 'a restart');

    const checked = await unlearned(t);
    await checked.organizations.confirmAccess();
    assertLeft(checked, 'a membership check');
  });

  it('Scenario: Given the same, when the person leaves again, then that succeeds, also after a try that was refused for another reason', async t => {
    const context = await unlearned(t);
    failNext(context, LEAVE, { status: 429, body: { message: 'slow down' } });
    await refused(context.organizations.leave(context.acme.id), 429, 'rate_limited');
    await context.organizations.leave(context.acme.id);
    assertLeft(context);
  });

  it('Scenario: Given the answer is on its way, when the person signs out and in again, then no loss is shown', async t => {
    const context = await inAcme(t);
    const held = context.late(LEAVE);
    const outcome = refused(context.organizations.leave(context.acme.id), 409, 'not_signed_in');
    await until(() => held.answered, 'the answer');
    await context.session.signOut();
    held.release();
    await outcome;
    await signIn(context);
    assertLeft(context);
  });

  it('Scenario: Given the project carries it out after the sync that was to show it, when it is read again, then no loss is shown', async t => {
    const context = await inAcme(t);
    failNext(context, LEAVE, DOWN);
    await refused(context.organizations.leave(context.acme.id), 503, 'library_unavailable');
    assert.equal(context.organizations.block().state, 'ready', 'the sync answered');
    context.project.call(OCTOCAT, LEAVE, { p_org: context.acme.id });
    context.advance(6 * MINUTE);
    await context.organizations.refresh();
    assertLeft(context);
  });

  it('Scenario: Given the same, and a clock set back before that sync, when it is read again, then no loss is shown', async t => {
    const context = await inAcme(t);
    context.stub.failures[callName(LEAVE)] = () => {
      delete context.stub.failures[callName(LEAVE)];
      context.advance(-5000);
      return DOWN;
    };
    await refused(context.organizations.leave(context.acme.id), 503, 'library_unavailable');
    context.project.call(OCTOCAT, LEAVE, { p_org: context.acme.id });
    await context.session.syncMe();
    assertLeft(context);
  });

  it('Scenario: Given the file cannot be saved, when the person leaves, then the project is not asked; when only the outcome cannot be saved, then the next try succeeds without a loss', async t => {
    const context = await inAcme(t);
    const { organizations, acme } = context;
    let repair = fullDisk(t, context);
    await refused(organizations.leave(acme.id), 500, 'not_saved');
    assert.equal(callsOf(context, LEAVE).length, 0);
    repair();
    repair = fullDisk(t, context, 1);
    await refused(organizations.leave(acme.id), 500, 'not_saved');
    assert.equal(callsOf(context, LEAVE).length, 1);
    assert.equal(recordOf(context).active, acme.id);
    repair();
    await organizations.leave(acme.id);
    assertLeft(context);
  });

  it('Scenario: Given a leave that did not happen, or one that is long over, when an administrator removes the person later, then the loss is shown', async t => {
    const lost = async (context, when) => {
      await context.session.syncMe();
      assert.equal(context.organizations.block().lost?.name, 'Acme', when);
    };
    const refusedOnce = await inAcme(t);
    failNext(refusedOnce, LEAVE, raisedBy(400, 'P0001', 'last_admin: you are the only one'));
    await refused(refusedOnce.organizations.leave(refusedOnce.acme.id), 409, 'last_admin');
    refusedOnce.project.end(refusedOnce.acme, OCTOCAT);
    await lost(refusedOnce, 'the project refused it');

    const failed = await inAcme(t);
    failNext(failed, LEAVE, DOWN);
    await refused(failed.organizations.leave(failed.acme.id), 503, 'library_unavailable');
    failed.advance(3 * MINUTE);
    await failed.session.syncMe();
    failed.project.end(failed.acme, OCTOCAT);
    await lost(failed, 'a later sync still listed it');

    const back = await inAcme(t);
    back.project.loseAnswer(LEAVE);
    await back.organizations.leave(back.acme.id);
    back.project.member(back.acme, OCTOCAT, 'viewer');
    await back.organizations.open(back.acme.id);
    back.project.end(back.acme, OCTOCAT);
    await lost(back, 'they came back');

    const removed = await inAcme(t);
    removed.project.end(removed.acme, OCTOCAT);
    await refused(removed.organizations.leave(removed.acme.id), 403, 'not_member');
    assert.equal(removed.organizations.block().lost.name, 'Acme', 'removed before they left');
  });
});

describe('Feature: an administrator deletes the open organization', () => {
  /** octocat, administrator of Acme, which is open here; Beta was opened last on another device. */
  async function administered(t) {
    const context = await inAcme(t);
    context.project.member(context.acme, OCTOCAT, 'administrator');
    await context.session.syncMe();
    context.project.call(OCTOCAT, OPEN, { p_org: context.beta.id });
    const { acme, organizations } = context;
    context.remove = (name = 'Acme', organization = acme.id) =>
      organizations.deleteOrganization({ organization, name });
    return context;
  }
  function assertDeleted({ organizations, ...context }, when) {
    const block = organizations.block();
    assert.deepEqual([block.active, block.lost, listed(block)], [null, null, ['Beta']], when);
    const { left, leaving } = recordOf(context);
    assert.deepEqual([left.map(item => item.id), leaving], [[context.acme.id], []], when);
  }

  it('Scenario: Given its name is typed, when it is deleted, then it is gone without a loss, nothing else is opened, and neither a later sync nor a restart changes that', async t => {
    const context = await administered(t);
    await context.remove(' Acme ');
    assertDeleted(context, 'at once');
    assert.equal(context.project.organizations.get(context.acme.id).deleted_by, OCTOCAT.githubId);
    await context.session.syncMe();
    assertDeleted(context, 'a later sync');
    context.start();
    await context.session.syncMe();
    assertDeleted(context, 'a restart');
  });

  it('Scenario: Given another name, or an organization that is not open, when it is to be deleted, then it is refused and the project is not asked', async t => {
    const context = await administered(t);
    for (const name of ['acme', 'Acme 2', '', null, ['Acme']])
      assert.equal(
        await refused(context.remove(name), 400, 'name_differs'),
        'Enter Acme to delete it.',
      );
    await refused(context.remove('Beta', context.beta.id), 409, 'organization_changed');
    await refused(context.remove('Acme', 'acme'), 400, 'invalid_organization');
    assert.equal(callsOf(context, DELETE).length, 0);
    assert.deepEqual(recordOf(context).leaving, []);
  });

  it('Scenario: Given someone who is no administrator, when they delete it, then 403 forbidden, and a removal after that is a loss', async t => {
    const context = await administered(t);
    context.project.member(context.acme, OCTOCAT, 'analyst');
    await refused(context.remove(), 403, 'forbidden');
    assert.equal(context.organizations.active().role, 'analyst');
    context.project.end(context.acme, OCTOCAT);
    await context.session.syncMe();
    assert.equal(context.organizations.block().lost.name, 'Acme');
  });

  it('Scenario: Given the answer was lost, when a sync shows it is gone, or nothing can be asked and it is learned later or tried again, then it is no loss', async t => {
    const shown = await administered(t);
    shown.project.loseAnswer(DELETE);
    await shown.remove();
    assertDeleted(shown, 'one sync');
    for (const [how, next] of [
      ['later', context => context.session.syncMe()],
      ['again', context => context.remove()],
    ]) {
      const context = await administered(t);
      context.project.loseAnswer(DELETE);
      context.stub.failures.sync_me = () => DOWN;
      await refused(context.remove(), 503, 'library_unavailable');
      delete context.stub.failures.sync_me;
      await next(context);
      assertDeleted(context, how);
    }
  });

  it('Scenario: Given the file cannot be saved, when it is deleted, then 500 not_saved and the project is not asked', async t => {
    const context = await administered(t);
    const repair = fullDisk(t, context);
    await refused(context.remove(), 500, 'not_saved');
    repair();
    assert.equal(callsOf(context, DELETE).length, 0);
  });
});

describe('Feature: a refusal of the project is said in the Workbench’s own words', () => {
  it('Scenario: Given a call from the page that names nothing valid, when it arrives, then it is refused before the project is asked', async t => {
    const context = await setup(t);
    assert.equal(
      await refused(context.organizations.open('org_a'), 409, 'not_signed_in'),
      'Sign in to the shared library first.',
    );
    await signIn(context);
    const calls = context.stub.calls.length;
    for (const org of [undefined, 7, '', 'acme', 'org_', '__proto__', `org_${'a'.repeat(129)}`])
      for (const step of ['open', 'accept', 'decline', 'leave'])
        assert.equal(
          await refused(context.organizations[step](org), 400, 'invalid_organization'),
          'Choose an organization from the list.',
        );
    const request = uuid();
    for (const name of [undefined, '', '   ', 'a'.repeat(81), 'Ac\u202eme', 'Ac\nme', '\ud800'])
      assert.equal(
        await refused(context.organizations.create({ name, request }), 400, 'invalid_name'),
        'Enter a name of 1 to 80 characters.',
      );
    for (const wrong of [undefined, 'x', 7])
      assert.equal(
        await refused(
          context.organizations.create({ name: 'Acme', request: wrong }),
          400,
          'invalid_request',
        ),
        'Try to create the organization again.',
      );
    assert.equal(context.stub.calls.length, calls);
  });

  it('Scenario: Given each refusal a step can meet, when it is met, then its status, code and text are the ones of the table', async t => {
    const context = await inAcme(t);
    const { organizations, project, acme } = context;
    const gamma = project.organization({ name: 'Gamma' });
    project.member(gamma, OCTOCAT, 'viewer', { accepted: false });
    await context.session.syncMe();
    assert.equal(
      await refused(organizations.open(gamma.id), 409, 'not_accepted'),
      'Accept the invitation to Gamma first.',
    );
    assert.equal(
      await refused(organizations.decline(acme.id), 409, 'already_accepted'),
      'You are already a member of Acme. Use Leave instead.',
    );
    await organizations.create({ name: 'Mine', request: uuid() });
    const mine = organizations.active().id;
    assert.equal(
      await refused(organizations.leave(mine), 409, 'last_admin'),
      "You are Mine's only administrator. Make someone else an administrator first.",
    );
    project.settings.orgs_per_creator_per_day = 1;
    const creations = callsOf(context, CREATE).length;
    assert.equal(
      await refused(organizations.create({ name: 'More', request: uuid() }), 409, 'limit'),
      'you created 1 organizations in the last day; try again tomorrow',
    );
    assert.equal(callsOf(context, CREATE).length, creations + 1, 'a refusal is not asked again');
    assert.equal(context.session.status().state, 'signed_in', 'a limit here signs nobody out');
    // The role check of an administrator who left ends the invitation, so this refusal is rare.
    failNext(context, ACCEPT, {
      status: 403,
      body: { code: '42501', message: 'forbidden: no longer an administrator' },
    });
    assert.equal(
      await refused(organizations.accept(gamma.id), 409, 'invitation_ended'),
      'This invitation is no longer valid: the person who added you is no longer an administrator of Gamma. Ask Gamma to add you again.',
    );
    project.end(gamma, OCTOCAT, 'revoked');
    assert.equal(
      await refused(organizations.accept(gamma.id), 403, 'not_member'),
      'You no longer have access to Gamma. What you made for it stays there.',
    );
    assert.deepEqual(
      listed(organizations.block()).includes('Gamma'),
      false,
      'the list was read again before the refusal was answered',
    );
    assert.match(
      await refused(organizations.leave('org_unknown'), 403, 'not_member'),
      /access to this organization\./,
    );
    failNext(context, OPEN, { status: 429, body: { message: 'slow down' } });
    assert.equal(
      await refused(organizations.open(acme.id), 429, 'rate_limited'),
      'Too many requests; wait a minute and try again.',
    );
  });

  it('Scenario: Given the codes that only later steps meet, when each is mapped, then it follows the same table', () => {
    const raised = (kind, code, message = 'text') => new SupabaseError(kind, code, message);
    const of = (error, about) => {
      const { status, code, message } = organizationFailure(error, about);
      return [status, code, message];
    };
    const acme = { name: 'Acme', login: 'octocat', step: 'add' };
    assert.deepEqual(of(raised('refused', 'not_found'), acme), [
      404,
      'not_found',
      'That is no longer there. The list has been updated.',
    ]);
    assert.deepEqual(of(raised('refused', 'conflict'), acme), [
      409,
      'already_member',
      '@octocat is already in Acme, or already added.',
    ]);
    assert.deepEqual(of(raised('refused', 'invalid'), acme), [
      400,
      'invalid_login',
      'Enter a GitHub username, such as octocat.',
    ]);
    assert.deepEqual(of(raised('refused', 'invalid'), { step: 'create' }), [
      400,
      'invalid_name',
      'Enter a name of 1 to 80 characters.',
    ]);
    assert.deepEqual(of(raised('forbidden', 'forbidden'), acme), [
      403,
      'forbidden',
      'Your role in Acme does not allow this.',
    ]);
    assert.deepEqual(of(raised('refused', 'suspended'), acme), [
      409,
      'suspended',
      'Acme is suspended by the library owner. You can read its reports, but you cannot start anything new there until that ends.',
    ]);
    assert.deepEqual(of(raised('forbidden', 'not_signed_in'), acme), [
      409,
      'not_signed_in',
      'Signed out: sign in again.',
    ]);
    // A function the project does not know is no "not found" of the contract, and the sign-in
    // service's own codes are none of the contract's.
    for (const error of [
      raised('auth', 'conflict'),
      raised('not_found', 'PGRST202'),
      raised('refused', '22P02'),
      raised('forbidden', '42501'),
      raised('unavailable', '55P03'),
      new TypeError('x'),
    ])
      assert.deepEqual(of(error, acme), [503, 'library_unavailable', UNAVAILABLE]);
    const limit = text => of(raised('refused', 'limit', text), { name: 'Acme' })[2];
    assert.equal(limit(`a\u202eb\n${'c'.repeat(400)}`), `ab ${'c'.repeat(197)}`);
    const own = 'Acme has reached a limit. Try again later, or ask the library owner.';
    assert.equal(limit(''), own);
    assert.equal(limit('The shared library database answered 400 (limit)'), own);
    assert.match(of(raised('refused', 'limit', ''), {})[2], /^This organization has reached/);
  });

  it('Scenario: Given the token refresh of a step is refused with a code the contract uses too, when the step fails, then it says that the library is out of reach, and no sync is made for it', async t => {
    const context = await inAcme(t);
    context.advance(2 * 60 * MINUTE);
    context.stub.failures['token:refresh_token'] = () => ({
      status: 409,
      body: { code: 'conflict', message: 'too many refreshes at once' },
    });
    await refused(context.organizations.decline(context.beta.id), 503, 'library_unavailable');
    const refreshes = context.stub.calls.filter(call => call.name === 'token:refresh_token');
    assert.equal(refreshes.length, 1);
    assert.equal(context.session.status().state, 'signed_in');
  });

  it('Scenario: Given an invitation that has ended already, when it is declined, then that succeeds and it is gone', async t => {
    const context = await inAcme(t);
    const gamma = context.project.organization({ name: 'Gamma' });
    context.project.member(gamma, OCTOCAT, 'viewer', { accepted: false });
    await context.session.syncMe();
    context.project.end(gamma, OCTOCAT, 'revoked');
    await context.organizations.decline(gamma.id);
    assert.deepEqual(listed(context.organizations.block()), ['Acme', 'Beta']);
    assert.equal(context.organizations.active().name, 'Acme');
  });

  it('Scenario: Given a list that is old, when a step is refused because of it, then the list is read again before the refusal is answered', async t => {
    const context = await inAcme(t);
    const { organizations, project, acme, beta } = context;
    const gamma = project.organization({ name: 'Gamma' });
    project.member(gamma, OCTOCAT, 'viewer', { accepted: false });
    await context.session.syncMe();
    const acceptedNow = org =>
      organizations.block().list.find(entry => entry.id === org.id)?.accepted;
    project.call(OCTOCAT, ACCEPT, { p_org: gamma.id });
    assert.equal(acceptedNow(gamma), false);
    await refused(organizations.decline(gamma.id), 409, 'already_accepted');
    assert.equal(acceptedNow(gamma), true, 'accepted on another device');
    project.end(beta, OCTOCAT);
    project.member(beta, OCTOCAT, 'viewer', { accepted: false });
    await refused(organizations.open(beta.id), 409, 'not_accepted');
    assert.equal(acceptedNow(beta), false, 'removed and added again');
    const syncs = callsOf(context, SYNC).length;
    failNext(context, ACCEPT, raisedBy(403, '42501', 'forbidden: no longer an administrator'));
    await refused(organizations.accept(beta.id), 409, 'invitation_ended');
    assert.equal(callsOf(context, SYNC).length, syncs + 1);
    for (const name of [OPEN, SYNC])
      failNext(context, name, raisedBy(403, '42501', 'not_signed_in: sign in with GitHub'));
    await refused(organizations.open(acme.id), 409, 'not_signed_in');
    assert.equal(context.session.status().state, 'signed_out');
  });

  it('Scenario: Given a person the project knows, when a sync is refused with a limit, then they stay signed in; when the project has not answered for them yet, then they are signed out', async t => {
    const limit = raisedBy(400, 'P0001', 'limit: no new people today');
    const known = await inAcme(t);
    for (const check of ['syncMe', 'checkMembership']) {
      failNext(known, SYNC, limit);
      await assert.rejects(known.session[check](), error => error.code === 'limit');
      assert.equal(known.session.status().state, 'signed_in', check);
      assert.ok(saved(known).githubSession, check);
    }
    const unknown = await setup(t);
    failNext(unknown, SYNC, DOWN);
    await signIn(unknown);
    assert.equal(unknown.session.schema(), null);
    failNext(unknown, SYNC, limit);
    await unknown.session.checkMembership();
    assert.equal(unknown.session.status().state, 'signed_out');
    assert.equal(saved(unknown).githubSession, null);
  });

  it('Scenario: Given a file changed to say administrator, when a step needs that role’s right, then the project still decides and the next sync corrects the file', async t => {
    const context = await inAcme(t);
    const content = saved(context);
    content.organizations[KEY].entries.find(entry => entry.name === 'Beta').role = 'administrator';
    content.organizations[KEY].entries.push({
      ...content.organizations[KEY].entries[0],
      id: 'org_forged',
      name: 'Forged',
    });
    content.organizations[KEY].active = 'org_forged';
    fs.writeFileSync(context.file, JSON.stringify(content));
    context.start();
    assert.equal(context.organizations.active().name, 'Forged');
    await refused(context.organizations.open('org_forged'), 403, 'not_member');
    const block = context.organizations.block();
    assert.deepEqual(block.lost, { id: 'org_forged', name: 'Forged' });
    assert.equal(block.list.find(entry => entry.name === 'Beta').role, 'viewer');
  });
});

describe('Feature: an answer that never came', () => {
  it('Scenario: Given the project made the organization but its answer was lost, when it is created, then the same request is sent once more, one organization exists, and the step succeeds', async t => {
    const context = await setup(t);
    await signIn(context);
    context.project.loseAnswer(CREATE);
    const request = uuid();
    await context.organizations.create({ name: 'Acme', request });
    assert.deepEqual(
      callsOf(context, CREATE).map(call => call.body.p_request),
      [request, request],
    );
    assert.equal(context.project.organizations.size, 1);
    assert.equal(context.organizations.active().name, 'Acme');
  });

  it('Scenario: Given both answers are lost, when the person tries again with the same request, then 503 is followed by a success and still one organization', async t => {
    const context = await setup(t);
    await signIn(context);
    context.project.loseAnswer(CREATE, { times: 2 });
    const request = uuid();
    const attempt = () => context.organizations.create({ name: 'Acme', request });
    assert.equal(await refused(attempt(), 503, 'library_unavailable'), UNAVAILABLE);
    assert.equal(context.organizations.active(), null);
    await attempt();
    assert.equal(context.project.organizations.size, 1);
    assert.equal(context.organizations.active().name, 'Acme');
    assert.equal(context.logs.join('\n').includes(request), false, 'the request id is not logged');
  });

  it('Scenario: Given only the open call fails, when an organization is created or accepted, then the step succeeds: the created one is open, the accepted one waits in the chooser', async t => {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    context.project.member(acme, OCTOCAT, 'viewer', { accepted: false });
    await signIn(context);
    failNext(context, OPEN, DOWN);
    await context.organizations.accept(acme.id);
    let block = context.organizations.block();
    assert.equal(block.active, null);
    assert.equal(block.list[0].accepted, true);
    assert.equal(block.screen, 'choose');
    failNext(context, OPEN, DOWN);
    await context.organizations.create({ name: 'Mine', request: uuid() });
    block = context.organizations.block();
    assert.equal(block.active.name, 'Mine');
    assert.equal(block.state, 'ready');
  });

  it('Scenario: Given the invitation is accepted and neither the open call nor a sync answers, when the step ends, then the organization stays accepted; and a declined one stays gone', async t => {
    const context = await setup(t);
    const invited = ['Acme', 'Beta'].map(name => {
      const org = context.project.organization({ name });
      context.project.member(org, OCTOCAT, 'viewer', { accepted: false });
      return org;
    });
    await signIn(context);
    context.stub.failures.sync_me = () => DOWN;
    failNext(context, OPEN, DOWN);
    await context.organizations.accept(invited[0].id);
    await context.organizations.decline(invited[1].id);
    const { state, list } = context.organizations.block();
    assert.equal(state, 'offline');
    assert.deepEqual(
      list.map(entry => [entry.name, entry.accepted]),
      [['Acme', true]],
    );
  });

  it('Scenario: Given Not now, or a loss, when a later invitation is accepted and only the open call fails, then the chooser opens; and it is not shown while the open call is on its way', async t => {
    for (const how of ['not now', 'a loss']) {
      const context = await inAcme(t);
      const { organizations, project, session } = context;
      if (how === 'a loss') project.end(context.acme, OCTOCAT);
      else await organizations.notNow();
      const [gamma, delta] = ['Gamma', 'Delta'].map(name => project.organization({ name }));
      project.member(gamma, OCTOCAT, 'viewer', { accepted: false });
      await session.syncMe();
      failNext(context, OPEN, DOWN);
      await organizations.accept(gamma.id);
      const check = when => {
        const { active, notNow, lost, screen } = organizations.block();
        assert.deepEqual([active, notNow, lost, screen], [null, false, null, 'choose'], when);
      };
      check(how);
      await session.syncMe();
      check(`${how}, after another sync`);

      project.member(delta, OCTOCAT, 'viewer', { accepted: false });
      await session.syncMe();
      const held = context.late(OPEN);
      const accepting = organizations.accept(delta.id);
      await until(() => held.answered, 'the answer of the open call');
      assert.equal(organizations.block().screen, 'invitation', how);
      held.release();
      await accepting;
      assert.equal(organizations.active().name, 'Delta');
    }
  });

  for (const [step, name] of [
    ['open', OPEN],
    ['accept', ACCEPT],
    ['decline', DECLINE],
    ['leave', LEAVE],
  ])
    it(`Scenario: Given ${step} took effect and its answer was lost, when the project is asked once, then the step succeeds with one sync; when the project cannot be asked, or shows it did not happen, then 503`, async t => {
      const context = await inAcme(t);
      const { project, organizations, acme, beta } = context;
      const gamma = project.organization({ name: 'Gamma' });
      project.member(gamma, OCTOCAT, 'viewer', { accepted: false });
      await context.session.syncMe();
      const org = { open: beta, accept: gamma, decline: gamma, leave: acme }[step];
      failNext(context, name, DOWN);
      await refused(organizations[step](org.id), 503, 'library_unavailable');
      assert.equal(organizations.active().name, 'Acme', 'nothing changed');
      const before = callsOf(context, SYNC).length;
      project.loseAnswer(name);
      await organizations[step](org.id);
      const block = organizations.block();
      assert.equal(block.lost, null, 'the person’s own step is no loss');
      assert.equal(block.state, 'ready');
      assert.equal(
        block.active?.name,
        { open: 'Beta', accept: 'Gamma', decline: 'Acme', leave: undefined }[step],
      );
      // accept goes on to open the organization, so it syncs once more at its end.
      assert.equal(callsOf(context, SYNC).length - before, step === 'accept' ? 2 : 1);
      if (step === 'leave')
        assert.equal(
          recordOf(context).left.some(item => item.id === acme.id),
          true,
        );
    });

  it('Scenario: Given no clear answer, when the sign-in ends during the sync that compares, by the person or by the project, then the step answers not_signed_in', async t => {
    const left = await inAcme(t);
    failNext(left, OPEN, DOWN);
    const held = left.late(SYNC);
    const outcome = refused(left.organizations.open(left.beta.id), 409, 'not_signed_in');
    await until(() => held.answered, 'the comparing sync');
    await left.session.signOut();
    held.release();
    await outcome;

    const ended = await inAcme(t);
    failNext(ended, OPEN, DOWN);
    failNext(ended, SYNC, raisedBy(403, '42501', 'not_signed_in: sign in with GitHub'));
    await refused(ended.organizations.open(ended.beta.id), 409, 'not_signed_in');
    assert.equal(ended.session.status().state, 'signed_out');
  });

  it('Scenario: Given the step worked and only its last sync fails, when it answers, then it succeeded and the state is offline', async t => {
    const context = await inAcme(t);
    context.stub.failures.sync_me = () => DOWN;
    await context.organizations.open(context.beta.id);
    const block = context.organizations.block();
    assert.equal(block.active.name, 'Beta');
    assert.equal(block.state, 'offline');
    assert.equal(recordOf(context).active, context.beta.id);
  });

  it('Scenario: Given the file cannot be saved, when any step is taken, then it says so, not that the project is out of reach, and shows what the file holds; tried again once it can be, it succeeds', async t => {
    for (const step of ['open', 'create', 'accept', 'decline', 'leave', 'notNow']) {
      const context = await inAcme(t);
      const { organizations, project, acme, beta } = context;
      const gamma = project.organization({ name: 'Gamma' });
      project.member(gamma, OCTOCAT, 'viewer', { accepted: false });
      await context.session.syncMe();
      const about = {
        open: beta.id,
        create: { name: 'Mine', request: uuid() },
        accept: gamma.id,
        decline: gamma.id,
        leave: acme.id,
      }[step];
      const repair = fullDisk(t, context);
      const message = await refused(organizations[step](about), 500, 'not_saved');
      assert.equal(message, TEXTS.not_saved(), step);
      assert.equal(organizations.active().name, 'Acme', step);
      repair();
      assert.equal(recordOf(context).active, acme.id, step);
      await organizations[step](about);
      const { active, list, lost } = organizations.block();
      const now = { open: 'Beta', create: 'Mine', accept: 'Gamma', decline: 'Acme' }[step];
      assert.deepEqual([active?.name, lost], [now, null], step);
      if (step === 'decline') assert.equal(list.length, 2, 'the invitation is gone');
      assert.equal(project.organizations.size, step === 'create' ? 4 : 3, step);
    }
  });
});

describe('Feature: one queue for each sign-in, and nothing of one person for another', () => {
  it('Scenario: Given a sync whose older answer is still on its way, when another organization is opened, then the step waits for it and the older answer undoes nothing', async t => {
    const context = await inAcme(t);
    const held = context.late(SYNC);
    const syncing = context.session.syncMe();
    await until(() => held.answered, 'the older answer');
    const opening = context.organizations.open(context.beta.id);
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(callsOf(context, OPEN).length, 1, 'only the earlier open: this one waits');
    held.release();
    await Promise.all([syncing, opening]);
    assert.equal(context.organizations.active().name, 'Beta');
  });

  it('Scenario: Given steps asked for at once, when one of them is refused or throws, then the ones after it still run, in order', async t => {
    const context = await inAcme(t);
    const { organizations, session, acme, beta } = context;
    const who = session.pin();
    const calls = context.stub.calls.length;
    let before = null;
    const work = [
      () => organizations.open('org_unknown'),
      () =>
        session.exclusive(who, () => {
          before = context.stub.calls.length - calls;
          throw new Error('a mistake');
        }),
      () => organizations.open(beta.id),
      () => session.syncMe(),
      () => organizations.open(acme.id),
    ];
    const started = [];
    for (const start of work) {
      started.push(start());
      started.at(-1).catch(() => {});
      // As requests arrive: each is queued before the next one comes.
      await new Promise(resolve => setImmediate(resolve));
    }
    const results = await within(Promise.allSettled(started), 'the queue');
    assert.deepEqual(
      results.map(result => result.status),
      ['rejected', 'rejected', 'fulfilled', 'fulfilled', 'fulfilled'],
    );
    assert.deepEqual(
      context.stub.calls
        .slice(calls)
        .map(({ name, body }) => (name === callName(OPEN) ? body.p_org : name)),
      ['org_unknown', 'sync_me', beta.id, 'sync_me', 'sync_me', acme.id, 'sync_me'],
    );
    assert.equal(before, 2, 'the mistake ran after the refused step and its sync');
    assert.equal(organizations.active().name, 'Acme');
  });

  it('Scenario: Given an expired access token, when a step, a sync, a membership check and a refresh run at once, then one token refresh serves them and none waits for another for ever', async t => {
    const context = await inAcme(t);
    context.advance(2 * 60 * MINUTE);
    await within(
      Promise.all([
        context.organizations.open(context.beta.id),
        context.session.checkMembership(),
        context.organizations.confirmAccess(),
        context.organizations.refresh(),
        context.session.syncMe(),
      ]),
      'the work',
    );
    assert.equal(context.stub.calls.filter(call => call.name === 'token:refresh_token').length, 1);
    assert.equal(context.organizations.active().name, 'Beta');
  });

  it('Scenario: Given a token the project refuses in the middle of a step, when it is refreshed, then the step goes on with the new one', async t => {
    const context = await inAcme(t);
    context.stub.tokens.clear();
    await within(context.organizations.open(context.beta.id), 'the step');
    assert.equal(context.organizations.active().name, 'Beta');
  });

  it('Scenario: Given the publisher checks the membership while a step runs, when both sync, then both finish, and close() waits for neither longer', async t => {
    const context = await inAcme(t);
    const publisher = createSharedPublisher({
      session: context.session,
      repository: { upsert: async () => {}, versions: async () => new Map() },
      localLibrary: { manifest: () => ({ reports: [] }) },
      now: context.clock,
      log: message => context.logs.push(message),
    });
    await within(
      Promise.all([publisher.start(), context.organizations.open(context.beta.id)]),
      'the check and the step',
    );
    await within(publisher.close(), 'close');
    assert.equal(context.organizations.active().name, 'Beta');
  });

  it('Scenario: Given octocat’s slow answer to a step, when Bob signs in meanwhile, then Bob’s first sync does not wait for it, the answer changes nothing for either, and it is not written to the file', async t => {
    const context = await inAcme(t);
    const { organizations, project, beta, acme } = context;
    project.member(acme, BOB_GITHUB, 'viewer', { opened: true });
    const held = context.late(OPEN);
    const opening = organizations.open(beta.id);
    // Watched now: it fails while Bob's sign-in is awaited.
    const outcome = refused(opening, 409, 'not_signed_in');
    await until(() => held.answered, 'the answer of octocat’s open');
    const before = recordOf(context);
    const block = await within(signIn(context, BOB_GITHUB), 'Bob’s sign-in');
    assert.equal(block.active.name, 'Acme');
    assert.equal(block.active.role, 'viewer');
    held.release();
    assert.equal(await outcome, 'Signed out: sign in again.');
    assert.equal(organizations.active().role, 'viewer', 'Bob’s, unchanged');
    assert.deepEqual(recordOf(context), before);
    assert.equal(recordOf(context, `${HOST}|${BOB_GITHUB.githubId}`).active, acme.id);
  });

  it('Scenario: Given octocat’s step is answered 401 after Bob signed in, when the step would be tried again, then it is not: nothing is opened as Bob', async t => {
    const context = await inAcme(t);
    const { project, organizations, beta } = context;
    project.member(beta, BOB_GITHUB, 'viewer');
    failNext(context, OPEN, { status: 401, body: { code: 'PGRST301', message: 'JWT expired' } });
    const held = context.late(OPEN);
    const outcome = refused(organizations.open(beta.id), 409, 'not_signed_in');
    await until(() => held.answered, 'the refusal of octocat’s token');
    await signIn(context, BOB_GITHUB);
    const events = project.events.length;
    const calls = callsOf(context, OPEN).length;
    held.release();
    await outcome;
    assert.equal(callsOf(context, OPEN).length, calls);
    assert.equal(project.people.get(BOB_GITHUB.githubId).last_org_id, null);
    assert.equal(project.events.length, events);
  });

  it('Scenario: Given octocat’s slow sync, when he signs out and in again, or Bob does, then the old answer is dropped: no event, no file, no sign-out', async t => {
    for (const next of [OCTOCAT, BOB_GITHUB]) {
      const context = await inAcme(t);
      const held = context.late(SYNC);
      const syncing = context.session.syncMe();
      await until(() => held.answered, 'the old answer');
      await context.session.signOut();
      await within(signIn(context, next), 'the new sign-in');
      const text = fs.readFileSync(context.file, 'utf8');
      const events = [];
      context.session.onChange(status => events.push(status.state));
      held.release();
      assert.equal(await syncing, null);
      assert.equal(fs.readFileSync(context.file, 'utf8'), text);
      assert.deepEqual(events, []);
      assert.equal(context.session.status().person.githubId, next.githubId);
    }
  });

  it('Scenario: Given octocat’s token refresh hangs, when Bob signs in, then his first sync neither waits for it nor takes its failure', async t => {
    const context = await inAcme(t);
    context.advance(2 * 60 * MINUTE);
    const held = context.stub.hold('token:refresh_token');
    const syncing = context.session.syncMe();
    await until(
      () => context.stub.calls.some(call => call.name === 'token:refresh_token'),
      'the refresh',
    );
    const block = await within(signIn(context, BOB_GITHUB), 'Bob’s sign-in');
    assert.equal(block.state, 'ready');
    held.release();
    assert.equal(await syncing, null);
    assert.equal(context.session.status().person.login, BOB_GITHUB.login);
  });

  it('Scenario: Given a pin of an earlier sign-in, when it is used, then every way in refuses it', async t => {
    const context = await inAcme(t);
    const { session } = context;
    const old = session.pin();
    assert.equal(session.isCurrent(old), true);
    await session.signOut();
    await signIn(context);
    assert.equal(session.isCurrent(old), false, 'the same person, another sign-in');
    const signedOut = error => error.code === 'signed_out';
    await assert.rejects(session.withTokenFor(old, assert.fail), signedOut);
    await assert.rejects(session.exclusive(old, assert.fail), signedOut);
    assert.throws(() => session.updateOrganizationRecord(old, assert.fail), signedOut);
    assert.equal(session.organizationRecord(old), null);
    assert.equal(context.organizations.mayDeliver(context.acme.id, old), false);
    assert.equal(context.organizations.mayDeliver(context.acme.id), true);
    assert.equal(await context.organizations.lostAccess(context.acme.id, old), 'unknown');
  });
});

describe('Feature: where the person may write', () => {
  it('Scenario: Given each role, an invitation, a suspension and nothing, when work and deliveries are asked about, then only an administrator or analyst of an organization that is not suspended may, open or not', async t => {
    const context = await inAcme(t);
    const { organizations, project, session, acme, beta } = context;
    const invited = project.organization({ name: 'Gamma' });
    project.member(invited, OCTOCAT, 'administrator', { accepted: false });
    for (const [role, writes] of [
      ['administrator', true],
      ['analyst', true],
      ['viewer', false],
    ]) {
      for (const org of [acme, beta]) project.member(org, OCTOCAT, role);
      await session.syncMe();
      for (const org of [acme, beta]) assert.equal(organizations.mayDeliver(org.id), writes, role);
      assert.equal(organizations.block().startRefused, writes ? null : viewerText('Acme'), role);
      if (writes) assert.equal(organizations.workContext().org, acme.id);
      else
        assert.throws(() => organizations.workContext(), {
          status: 403,
          code: 'viewer',
          message: viewerText('Acme'),
        });
    }
    for (const id of [invited.id, 'org_unknown', undefined])
      assert.equal(organizations.mayDeliver(id), false);
    project.member(acme, OCTOCAT, 'analyst');
    await session.syncMe();
    const { list } = organizations.block();
    session.updateOrganizationRecord(session.pin(), record => ({
      ...record,
      entries: list.map(({ addedBy: _by, ...entry }) => ({ ...entry, suspended: true })),
    }));
    assert.equal(organizations.mayDeliver(acme.id), false);
    assert.throws(() => organizations.workContext(), {
      status: 409,
      code: 'suspended',
      message:
        'Acme is suspended by the library owner. You can read its reports, but you cannot start anything new there until that ends.',
    });
    assert.match(organizations.block().startRefused, /^Acme is suspended by the library owner\./);
    assert.equal(organizations.scope().org, acme.id, 'what is there can still be read');
    await organizations.notNow();
    assert.equal(organizations.block().startRefused, null);
    assert.equal(organizations.workContext(), null);
    await session.signOut();
    assert.equal(organizations.workContext(), null);
    assert.equal(organizations.mayDeliver(acme.id), false);
  });
});

describe('Feature: a page starts work only for the organization it shows', () => {
  it('Scenario: Given what a page names when it starts work, when that is not what is open now, then the start is refused; MCP and the server itself, which name nothing, get what is open', async t => {
    const context = await inAcme(t);
    const { organizations, session, acme, beta } = context;
    context.project.member(beta, OCTOCAT, 'analyst');
    const CHANGED = {
      status: 409,
      code: 'organization_changed',
      message: 'The open organization has changed. Nothing was started. Load the page again.',
    };
    const check = (open, right, wrong) => {
      for (const named of [undefined, right])
        assert.equal(organizations.workContext(named)?.org ?? null, open);
      for (const named of [...wrong, '', 'org_unknown', {}, [right]])
        assert.throws(() => organizations.workContext(named), CHANGED, JSON.stringify(named));
      // A script, or a page, that did not say: nothing has changed for it.
      assert.throws(() => organizations.workContext(null), {
        ...CHANGED,
        message: /^This request does not say which organization its results are for\. Nothing was/,
      });
    };
    check(acme.id, acme.id, [beta.id, 'none']);
    await organizations.open(beta.id);
    check(beta.id, beta.id, [acme.id, 'none']);
    await organizations.notNow();
    check(null, 'none', [acme.id, beta.id]);
    // Signed out there is nothing to mistake: the page of a signed-out person names none.
    await session.signOut();
    for (const named of [undefined, null, 'none'])
      assert.equal(organizations.workContext(named), null);
    assert.throws(() => organizations.workContext(acme.id), CHANGED);
  });
});

describe('Feature: an organization that is gone', () => {
  it('Scenario: Given Acme is open and Beta was opened last elsewhere, when octocat is removed from Acme, then the loss is shown and Beta is never opened for it: after one sync, a second one, a focus refresh and a restart', async t => {
    const context = await inAcme(t);
    context.project.call(OCTOCAT, OPEN, { p_org: context.beta.id });
    context.project.end(context.acme, OCTOCAT);
    const check = when => {
      const block = context.organizations.block();
      assert.equal(block.active, null, when);
      assert.deepEqual(block.lost, { id: context.acme.id, name: 'Acme' }, when);
      assert.equal(block.screen, null, when);
      assert.equal(context.organizations.workContext(), null, when);
    };
    await context.session.syncMe();
    check('one sync');
    await context.session.syncMe();
    check('a second sync');
    context.advance(6 * MINUTE);
    await context.organizations.refresh();
    check('a focus refresh');
    context.start();
    check('a restart, before the project answers');
    await context.session.syncMe();
    check('a restart');
    await context.session.signOut();
    const block = await signIn(context);
    assert.deepEqual([block.lost, block.active, block.screen], [null, null, 'choose']);
  });

  it('Scenario: Given a computer at the chooser, when Beta is opened on another device, then this computer stays at the chooser', async t => {
    const context = await inAcme(t, { open: false });
    context.project.call(OCTOCAT, OPEN, { p_org: context.beta.id });
    await context.session.syncMe();
    const block = context.organizations.block();
    assert.equal(block.active, null);
    assert.equal(block.screen, 'choose');
  });

  it('Scenario: Given calls refused as not a member, when lostAccess is asked by each, then one sync decides: lost, kept, or unknown while the project is down', async t => {
    const context = await inAcme(t);
    const { organizations, project, acme } = context;
    const syncs = () => callsOf(context, SYNC).length;
    let before = syncs();
    assert.equal(await organizations.lostAccess(acme.id), 'kept');
    assert.equal(organizations.active().name, 'Acme');
    assert.equal(syncs() - before, 1);
    project.end(acme, OCTOCAT);
    context.stub.failures.sync_me = () => DOWN;
    assert.equal(await organizations.lostAccess(acme.id), 'unknown');
    assert.equal(organizations.active().name, 'Acme', 'nothing is taken away without proof');
    assert.equal(organizations.block().state, 'offline');
    delete context.stub.failures.sync_me;
    before = syncs();
    const who = context.session.pin();
    assert.deepEqual(
      await Promise.all([1, 2, 3].map(() => organizations.lostAccess(acme.id, who))),
      ['lost', 'lost', 'lost'],
    );
    assert.equal(await organizations.lostAccess(acme.id, who), 'lost');
    assert.equal(syncs() - before, 1);
    assert.equal(organizations.block().lost.name, 'Acme');
  });
});

describe('Feature: reading again without filling the project’s event log', () => {
  it('Scenario: Given an answer under 5 minutes old, when the page is focused, then nothing is asked; over it, one sync serves every tab', async t => {
    const context = await inAcme(t);
    const syncs = () => callsOf(context, SYNC).length;
    const before = syncs();
    context.advance(5 * MINUTE);
    await context.organizations.refresh();
    assert.equal(syncs(), before);
    context.advance(1);
    await Promise.all([1, 2, 3].map(() => context.organizations.refresh()));
    assert.equal(syncs(), before + 1);
    context.advance(-60 * MINUTE);
    await context.organizations.refresh();
    assert.equal(syncs(), before + 2, 'an answer from the future is an old one');
  });

  it('Scenario: Given an answer of a moment ago, when the person asks now in three tabs, then one sync serves them; within 15 seconds no other is made and syncedAt says when the last was; after that, and for a new sign-in, one is', async t => {
    const context = await inAcme(t);
    const { organizations } = context;
    const syncs = () => callsOf(context, SYNC).length;
    const now = () => organizations.refresh({ now: true });
    let before = syncs();
    context.advance(MINUTE);
    const asked = context.clock();
    await Promise.all([now(), now(), organizations.refresh(), now()]);
    assert.equal(syncs(), before + 1);
    assert.equal(organizations.block().syncedAt, asked);
    context.advance(ORGANIZATION_TIMINGS.forceMs);
    await now();
    assert.equal(syncs(), before + 1);
    assert.equal(organizations.block().syncedAt, asked);
    context.advance(1);
    await now();
    assert.equal(syncs(), before + 2);
    // The page's own checks are as rare as before.
    context.advance(MINUTE);
    await organizations.refresh();
    assert.equal(syncs(), before + 2);
    await now();
    await context.session.signOut();
    await signIn(context);
    before = syncs();
    await now();
    assert.equal(syncs(), before + 1, 'the limit belongs to one sign-in');
  });

  it('Scenario: Given the project is down, when the person asks now, then it does not fail and the state is offline; the next click asks again', async t => {
    const context = await inAcme(t);
    context.stub.failures.sync_me = () => DOWN;
    await context.organizations.refresh({ now: true });
    assert.equal(context.organizations.block().state, 'offline');
    delete context.stub.failures.sync_me;
    await context.organizations.refresh({ now: true });
    assert.equal(context.organizations.block().state, 'ready');
  });

  it('Scenario: Given Acme is open, when three tabs confirm it within 50 seconds, then one read is made and no event is written; after a removal the next one shows the loss', async t => {
    const context = await inAcme(t);
    const { organizations } = context;
    const events = context.project.events.length;
    await Promise.all([organizations.confirmAccess(), organizations.refresh({ check: true })]);
    context.advance(ORGANIZATION_TIMINGS.checkMs - 1);
    await organizations.confirmAccess();
    assert.equal(callsOf(context, CHECK).length, 1);
    assert.equal(context.project.events.length, events);
    context.project.end(context.acme, OCTOCAT);
    context.advance(1);
    await organizations.refresh({ check: true });
    assert.equal(callsOf(context, CHECK).length, 2);
    assert.equal(organizations.block().lost.name, 'Acme');
    await organizations.confirmAccess();
    assert.equal(callsOf(context, CHECK).length, 2, 'nothing is open: nothing to confirm');
  });

  it('Scenario: Given the role changes, or Acme is suspended or released, when the open page confirms the membership, then one sync shows it, and the next check makes none', async t => {
    const context = await inAcme(t);
    const { organizations, project, acme } = context;
    const shown = () => {
      const { active, list } = organizations.block();
      return [active.role, list.find(({ id }) => id === acme.id).suspended];
    };
    const syncs = () => callsOf(context, SYNC).length;
    const confirm = () => {
      context.advance(MINUTE);
      return organizations.refresh({ check: true });
    };
    for (const [change, expected] of [
      [() => project.member(acme, OCTOCAT, 'viewer'), ['viewer', false]],
      [() => project.suspend(acme), ['viewer', true]],
      [() => project.suspend(acme, false), ['viewer', false]],
    ]) {
      change();
      const before = syncs();
      await confirm();
      assert.deepEqual(shown(), expected);
      await confirm();
      assert.equal(syncs(), before + 1);
    }
  });

  it('Scenario: Given octocat was removed from Acme and invited again, when the open page confirms the membership, then the loss is shown', async t => {
    const context = await inAcme(t);
    context.project.end(context.acme, OCTOCAT);
    context.project.member(context.acme, OCTOCAT, 'viewer', { accepted: false });
    await context.organizations.confirmAccess();
    const block = context.organizations.block();
    assert.deepEqual([block.state, block.active, block.lost?.name], ['ready', null, 'Acme']);
  });

  it('Scenario: Given the project is down, when the page is focused, then the focus does not fail and the state is offline; after a failed check the next focus syncs at once', async t => {
    const context = await inAcme(t);
    const { organizations } = context;
    context.offline = true;
    context.advance(6 * MINUTE);
    await organizations.refresh();
    assert.equal(organizations.block().state, 'offline');
    context.offline = false;
    await organizations.refresh();
    assert.equal(organizations.block().state, 'ready');
    context.offline = true;
    await organizations.confirmAccess();
    assert.equal(organizations.block().state, 'offline');
    context.offline = false;
    const before = callsOf(context, SYNC).length;
    await organizations.refresh();
    assert.equal(callsOf(context, SYNC).length, before + 1);
    assert.equal(organizations.block().state, 'ready');
  });

  it('Scenario: Given the sign-in file cannot be saved, when the page confirms the membership every minute and is focused, also after a removal, then the project is synced every 5 minutes at most, and at once ready when it can be saved', async t => {
    const context = await inAcme(t);
    const { organizations, session, project, acme } = context;
    const synced = () => kinds(context).filter(kind => kind === 'person_synced').length;
    const repair = fullDisk(t, context);
    await session.syncMe();
    assert.equal(organizations.block().state, 'offline');
    const minutes = async count => {
      const before = synced();
      for (let minute = 0; minute < count; minute++) {
        context.advance(MINUTE + 1000);
        await organizations.refresh({ check: true });
        await organizations.refresh();
      }
      return synced() - before;
    };
    assert.equal(await minutes(10), 2);
    project.end(acme, OCTOCAT);
    assert.equal(await minutes(10), 2);
    assert.equal(organizations.active().name, 'Acme', 'what the file holds');
    repair();
    assert.equal(await minutes(5), 1);
    assert.deepEqual(
      [organizations.block().state, organizations.block().lost?.name],
      ['ready', 'Acme'],
    );
  });

  it('Scenario: Given the check cannot reach the project, when it ends, then the state is offline, and the first answer after that syncs once and is ready', async t => {
    const context = await inAcme(t);
    const told = [];
    context.organizations.onChange(block => told.push(block.state));
    context.offline = true;
    await context.organizations.confirmAccess();
    assert.equal(context.organizations.block().state, 'offline');
    context.offline = false;
    context.advance(MINUTE);
    const before = callsOf(context, SYNC).length;
    await context.organizations.confirmAccess();
    assert.equal(callsOf(context, SYNC).length, before + 1);
    assert.deepEqual(told, ['offline', 'ready']);
  });

  it('Scenario: Given a check that failed slowly, when a sync has answered since, then the state stays ready', async t => {
    const context = await inAcme(t);
    context.stub.failures[callName(CHECK)] = () => DOWN;
    const held = context.stub.hold(callName(CHECK));
    const checking = context.organizations.confirmAccess();
    await until(() => callsOf(context, CHECK).length === 1, 'the check');
    await context.session.syncMe();
    held.release();
    await checking;
    assert.equal(context.organizations.block().state, 'ready');
  });

  it('Scenario: Given the project cannot be reached, when the Workbench starts with or without a cache, or its 10-minute check fails, then the state is offline with one status event each, and ready at the next answer', async t => {
    const context = await inAcme(t);
    const counted = () => {
      const events = [];
      context.session.onChange(() => events.push(context.organizations.block().state));
      return events;
    };
    let events = counted();
    context.offline = true;
    await assert.rejects(context.session.checkMembership());
    assert.deepEqual(events, ['offline']);
    // A start with a cache.
    context.start();
    assert.equal(context.organizations.block().state, 'ready', 'what the last start knew');
    assert.equal(context.organizations.block().screen, null);
    events = counted();
    await assert.rejects(context.session.checkMembership());
    assert.deepEqual(events, ['offline']);
    assert.equal(context.organizations.active().name, 'Acme');
    assert.deepEqual(listed(context.organizations.block()), ['Acme', 'Beta']);
    // A start without one: an older build dropped the field.
    const content = saved(context);
    delete content.organizations;
    fs.writeFileSync(context.file, JSON.stringify(content));
    context.start();
    assert.equal(context.organizations.block().state, 'checking');
    events = counted();
    await assert.rejects(context.session.checkMembership());
    assert.deepEqual(events, ['offline']);
    const block = context.organizations.block();
    assert.deepEqual([block.active, block.list, block.syncedAt], [null, [], null]);
    context.offline = false;
    await context.session.checkMembership();
    assert.deepEqual(events, ['offline', 'ready']);
    assert.equal(context.organizations.active().name, 'Acme', 'lastOrgId, once');
  });

  it('Scenario: Given an answer without a list of organizations, when it arrives, then it takes nothing away and counts as no answer', async t => {
    const context = await inAcme(t);
    context.stub.failures.sync_me = () => ({
      status: 200,
      body: { person: { githubId: Number(OCTOCAT.githubId), login: 'octocat' } },
    });
    await context.session.syncMe();
    assert.equal(context.organizations.block().state, 'offline');
    assert.equal(context.organizations.active().name, 'Acme');
  });
});

describe('Feature: an invitation the project could not bind yet', () => {
  async function busy(t) {
    const context = await setup(t);
    const acme = context.project.organization({ name: 'Acme' });
    context.project.invitation(acme, OCTOCAT.login);
    context.project.busy(acme);
    await signIn(context);
    const syncs = () => callsOf(context, SYNC).length;
    /** Fires the armed timer; the sync it starts has answered when this resolves. */
    const fire = async () => {
      const before = syncs();
      context.timers.fire(MINUTE);
      await until(() => syncs() === before + 1, 'the repeated sync');
      await context.organizations.settle();
    };
    return Object.assign(context, { acme, syncs, fire });
  }
  const waits = ({ timers }) => [...timers.armed].map(timer => timer.ms);

  it('Scenario: Given retrySoon at every answer, when the timers fire, then the project is asked after 3, 8, 20 and 60 seconds, never a fifth time, also when a later sync says it again', async t => {
    const context = await busy(t);
    assert.equal(context.syncs(), 1);
    assert.ok(context.timers.unrefs > 0, 'the timers do not keep the process alive');
    for (const ms of [3000, 8000, 20_000, 60_000]) {
      assert.deepEqual(waits(context), [ms]);
      await context.fire();
    }
    assert.equal(context.syncs(), 5);
    assert.deepEqual(waits(context), []);
    await context.session.syncMe();
    assert.deepEqual(waits(context), []);
  });

  it('Scenario: Given a repeated sync that fails, then one that binds, when they end, then the first goes on to the next wait and the second stops', async t => {
    const context = await busy(t);
    failNext(context, SYNC, DOWN);
    await context.fire();
    assert.deepEqual(waits(context), [8000]);
    context.project.busy(context.acme, false);
    await context.fire();
    assert.deepEqual(waits(context), []);
    assert.equal(context.organizations.block().screen, 'invitation');
  });

  it('Scenario: Given an answer that needed no repeat, when a later one does, then the waits start again at 3 seconds', async t => {
    const context = await busy(t);
    await context.fire();
    assert.deepEqual(waits(context), [8000]);
    context.project.busy(context.acme, false);
    await context.fire();
    assert.deepEqual(waits(context), []);
    const beta = context.project.organization({ name: 'Beta' });
    // A sign-in binds only the invitations made before it.
    const createdAt = context.clock() - 60 * MINUTE;
    context.project.invitation(beta, OCTOCAT.login, 'viewer', { createdAt });
    context.project.busy(beta);
    await context.session.syncMe();
    assert.deepEqual(waits(context), [3000]);
  });

  it('Scenario: Given a wait, when the person signs out, someone else signs in, or the Workbench closes, then its timer is cleared', async t => {
    const out = await busy(t);
    await out.session.signOut();
    assert.deepEqual(waits(out), []);

    const next = await busy(t);
    await browse(next, BOB_GITHUB);
    const held = next.stub.hold('sync_me');
    const confirming = next.session.confirmGitHubSignIn(true);
    await until(() => next.syncs() === 2, 'Bob’s sync');
    assert.deepEqual(waits(next), [], 'cleared before Bob’s sync has answered');
    held.release();
    await confirming;

    const closing = await busy(t);
    closing.organizations.close();
    assert.deepEqual(waits(closing), []);
    await closing.session.syncMe();
    assert.deepEqual(waits(closing), [], 'and none is armed after it');
    await refused(closing.organizations.open(closing.acme.id), 503, 'library_unavailable');
  });
});
