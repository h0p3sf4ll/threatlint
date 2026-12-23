'use strict';

/**
 * Specification of gateway session liveness (web/lib/gateway/live-sessions.cjs) over fakes: the current
 * company of a session, the cached organization membership check, and the sweep that closes WebSocket
 * tunnels whose session or role no longer allows them.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createLiveSessions } = require('../lib/gateway/live-sessions.cjs');

const ISSUER = 'https://tenant.auth0.test/';
const ACME = { slug: 'acme', organizationId: 'org_Acme' };

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

/** Fakes for auth, companies, organizations and access, with a request per profile id. */
function fakes({ member = async () => true, available = true } = {}) {
  const state = { closing: false, revoked: [], memberCalls: [], roles: new Map() };
  const sessions = new Map();
  const auth = {
    authenticate: req => sessions.get(req.profile) || null,
    identity: id => ({ issuer: ISSUER, subject: `github|${id}` }),
    revoke: identity => state.revoked.push(identity),
  };
  const companies = { forOrganization: id => (id === ACME.organizationId ? ACME : null) };
  const organizations = {
    available,
    member: (identity, organizationId) => {
      state.memberCalls.push([identity.subject, organizationId]);
      return member(identity, organizationId);
    },
  };
  const access = {
    permissionsFor: user => {
      const role = state.roles.get(user.id) || 'analyst';
      if (role === 'broken') throw new Error('broken role store');
      return { role, permissions: { review: role !== 'viewer' } };
    },
  };
  /** Signs a profile in; company members carry a stale copy of the company that activeSession refreshes. */
  function signIn(id, { company = true } = {}) {
    sessions.set(id, {
      user: { id, ...(company ? { company: { organizationId: ACME.organizationId } } : {}) },
    });
    return { profile: id };
  }
  const signOut = id => sessions.delete(id);
  return {
    state,
    signIn,
    signOut,
    deps: { auth, companies, organizations, access, isClosing: () => state.closing },
  };
}

function live(t, deps) {
  const sessions = createLiveSessions(deps);
  t.after(() => sessions.stopSweep());
  return sessions;
}

function tunnel(req) {
  const value = {
    req,
    socket: {
      destroyed: false,
      destroy() {
        this.destroyed = true;
      },
    },
    upstream: {
      destroyed: false,
      destroy() {
        this.destroyed = true;
      },
    },
  };
  return value;
}

describe('Feature: active sessions carry the current company', () => {
  it('Scenario: Given a personal session when it is read then it is returned unchanged', t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const req = world.signIn('alice', { company: false });
    assert.deepEqual(sessions.activeSession(req), { user: { id: 'alice' } });
  });

  it('Scenario: Given a company session when it is read then the company comes from the company store, and an unknown company gives null', t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    assert.deepEqual(sessions.activeSession(req).user.company, ACME);
    world.deps.companies.forOrganization = () => null;
    assert.equal(sessions.activeSession(req), null);
  });

  it('Scenario: Given no session when it is read then null is returned', t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    assert.equal(sessions.activeSession({ profile: 'nobody' }), null);
  });
});

describe('Feature: verified sessions check organization membership', () => {
  it('Scenario: Given a company member when verified twice then Management is asked once, and fresh asks again', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    assert.equal((await sessions.verifiedSession(req)).user.id, 'bob');
    assert.equal((await sessions.verifiedSession(req)).user.id, 'bob');
    assert.equal(world.state.memberCalls.length, 1);
    await sessions.verifiedSession(req, { fresh: true });
    assert.equal(world.state.memberCalls.length, 2);
  });

  it('Scenario: Given an injected clock at T when a member is verified before T+5000 and at T+5000 then Management is asked once and then again', async t => {
    let time = 1_000_000;
    const world = fakes();
    const sessions = live(t, { ...world.deps, now: () => time });
    const req = world.signIn('bob');
    await sessions.verifiedSession(req);
    time += 4999;
    await sessions.verifiedSession(req);
    assert.equal(world.state.memberCalls.length, 1);
    time += 1;
    await sessions.verifiedSession(req);
    assert.equal(world.state.memberCalls.length, 2);
  });

  it('Scenario: Given an injected clock when a cached check has expired and another identity is verified then the expired check is pruned and asked again later', async t => {
    let time = 0;
    const world = fakes();
    const sessions = live(t, { ...world.deps, now: () => time });
    await sessions.verifiedSession(world.signIn('bob'));
    time += 5000;
    await sessions.verifiedSession(world.signIn('carol'));
    await sessions.verifiedSession(world.signIn('bob'));
    assert.deepEqual(
      world.state.memberCalls.map(([subject]) => subject),
      ['github|bob', 'github|carol', 'github|bob'],
    );
  });

  it('Scenario: Given a cached membership when forgetMemberships() runs then the next verification asks Management again', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    await sessions.verifiedSession(req);
    sessions.forgetMemberships();
    await sessions.verifiedSession(req);
    assert.equal(world.state.memberCalls.length, 2);
    assert.equal('membershipChecks' in sessions, false, 'the cache itself is not exposed');
  });

  it('Scenario: Given concurrent verifications of one member when the check is pending then they share one Management call', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    const both = Promise.all([sessions.verifiedSession(req), sessions.verifiedSession(req)]);
    gate.resolve(true);
    const [first, second] = await both;
    assert.equal(first.user.id, 'bob');
    assert.equal(second.user.id, 'bob');
    assert.equal(world.state.memberCalls.length, 1);
  });

  it('Scenario: Given a personal session or no Management when verified then no membership call is made', async t => {
    const world = fakes({ available: false });
    const sessions = live(t, world.deps);
    assert.equal((await sessions.verifiedSession(world.signIn('bob'))).user.id, 'bob');
    assert.equal(
      (await sessions.verifiedSession(world.signIn('alice', { company: false }))).user.id,
      'alice',
    );
    assert.deepEqual(world.state.memberCalls, []);
  });

  it('Scenario: Given a member that Management no longer lists when verified then the identity is revoked for that organization and the result is null', async t => {
    const world = fakes({ member: async () => false });
    const sessions = live(t, world.deps);
    assert.equal(await sessions.verifiedSession(world.signIn('bob')), null);
    assert.deepEqual(world.state.revoked, [
      { issuer: ISSUER, subject: 'github|bob', organizationId: ACME.organizationId },
    ]);
  });

  it('Scenario: Given the gateway closing before or during verification then the result is null', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    const pending = sessions.verifiedSession(req);
    world.state.closing = true;
    gate.resolve(true);
    assert.equal(await pending, null);
    assert.equal(await sessions.verifiedSession(req), null);
    assert.deepEqual(world.state.revoked, []);
  });

  it('Scenario: Given a session revoked while Management answers when verified then the re-read session is null', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    const pending = sessions.verifiedSession(req);
    world.signOut('bob');
    gate.resolve(true);
    assert.equal(await pending, null);
  });

  it('Scenario: Given 10000 live membership checks when a new identity is verified then it throws the organization-unavailable error, and a cached identity still verifies', async t => {
    // Pending checks are never pruned, so the cap is reached without waiting on the 5 s expiry.
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const pending = [];
    for (let index = 0; index < 10000; index++)
      pending.push(sessions.verifiedSession(world.signIn(`member${index}`)));
    await assert.rejects(sessions.verifiedSession(world.signIn('late')), error => {
      assert.equal(error.status, 503);
      assert.equal(error.code, 'organization_management_unavailable');
      return true;
    });
    const cached = sessions.verifiedSession(world.signIn('member0'));
    gate.resolve(true);
    assert.equal((await cached).user.id, 'member0');
    await Promise.all(pending);
    assert.equal(world.state.memberCalls.length, 10000);
  });

  it('Scenario: Given an injected membership cap of 3 when a fourth identity is verified then it throws the organization-unavailable error, and a cached identity still verifies', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, { ...world.deps, membershipCap: 3 });
    const pending = [0, 1, 2].map(index =>
      sessions.verifiedSession(world.signIn(`member${index}`)),
    );
    // The refusal comes before any await, so it has settled by the next macrotask; a check that is not
    // refused waits on the gate, and the race reports it instead of hanging.
    const late = await Promise.race([
      sessions.verifiedSession(world.signIn('late')).then(
        () => 'verified',
        error => error,
      ),
      new Promise(resolve => setImmediate(() => resolve('still pending'))),
    ]);
    assert.equal(late.status, 503, String(late));
    assert.equal(late.code, 'organization_management_unavailable');
    const cached = sessions.verifiedSession(world.signIn('member0'));
    gate.resolve(true);
    assert.equal((await cached).user.id, 'member0');
    await Promise.all(pending);
    assert.equal(world.state.memberCalls.length, 3);
  });
});

describe('Feature: a background library sync publishes only for a current company member', () => {
  // The profile a worker was last acquired for: no request and no session cookie come with it.
  const bob = Object.freeze({
    id: 'bob',
    displayName: 'Bob',
    company: Object.freeze({ organizationId: ACME.organizationId }),
  });

  it('Scenario: Given a personal profile when a background sync asks then it may publish without a membership call', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    assert.equal(await sessions.mayPublish({ id: 'alice' }), true);
    assert.deepEqual(world.state.memberCalls, []);
  });

  it('Scenario: Given a company member when a background sync asks twice and a request is verified then each may proceed on one shared, cached Management call', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    assert.equal(await sessions.mayPublish(bob), true);
    assert.equal(await sessions.mayPublish(bob), true);
    assert.equal((await sessions.verifiedSession(world.signIn('bob'))).user.id, 'bob');
    assert.deepEqual(world.state.memberCalls, [['github|bob', ACME.organizationId]]);
  });

  it('Scenario: Given a member that Management no longer lists when a background sync asks then it may not publish and the identity is revoked for that organization', async t => {
    const world = fakes({ member: async () => false });
    const sessions = live(t, world.deps);
    assert.equal(await sessions.mayPublish(bob), false);
    assert.deepEqual(world.state.revoked, [
      { issuer: ISSUER, subject: 'github|bob', organizationId: ACME.organizationId },
    ]);
  });

  it('Scenario: Given no Management when a background sync asks for a member of a registered company then it may publish without a call, and a company that is no longer registered may not', async t => {
    const world = fakes({ available: false });
    const sessions = live(t, world.deps);
    assert.equal(await sessions.mayPublish(bob), true);
    assert.equal(
      await sessions.mayPublish({ ...bob, company: { organizationId: 'org_Gone' } }),
      false,
    );
    assert.deepEqual(world.state.memberCalls, []);
  });

  it('Scenario: Given Management failing, an unknown identity, no profile id, or the gateway closing before or during the check when a background sync asks then it may not publish and nothing is revoked', async t => {
    const failing = fakes({
      member: async () => {
        throw new Error('Management unavailable');
      },
    });
    const sessions = live(t, failing.deps);
    assert.equal(await sessions.mayPublish(bob), false, 'Management failed');
    assert.equal(await sessions.mayPublish({}), false, 'no profile id');
    failing.deps.auth.identity = () => null;
    assert.equal(await sessions.mayPublish(bob), false, 'unknown identity');
    failing.state.closing = true;
    assert.equal(await sessions.mayPublish({ id: 'alice' }), false, 'closing');
    assert.deepEqual(failing.state.revoked, []);

    const gate = deferred();
    const answering = fakes({ member: () => gate.promise });
    const during = live(t, answering.deps);
    const pending = during.mayPublish(bob);
    answering.state.closing = true;
    gate.resolve(false);
    assert.equal(await pending, false, 'closed while Management answered');
    assert.deepEqual(answering.state.revoked, []);
  });
});

describe('Feature: the tunnel sweep closes sockets that lost their session or role', () => {
  it('Scenario: Given a tracked tunnel whose session was revoked locally when the sweep runs then its socket and upstream are destroyed before any verification resolves', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const kept = tunnel(world.signIn('alice', { company: false })),
      revoked = tunnel(world.signIn('bob'));
    sessions.trackTunnel(kept);
    sessions.trackTunnel(revoked);
    world.signOut('bob');
    const sweeping = sessions.expireTunnels();
    assert.equal(revoked.socket.destroyed, true);
    assert.equal(revoked.upstream.destroyed, true);
    assert.equal(kept.socket.destroyed, false);
    gate.resolve(true);
    await sweeping;
  });

  it('Scenario: Given a tunnel whose role store throws or whose member was demoted to viewer when the sweep runs then the tunnel is closed', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const broken = tunnel(world.signIn('carol')),
      demoted = tunnel(world.signIn('dave'));
    sessions.trackTunnel(broken);
    sessions.trackTunnel(demoted);
    world.state.roles.set('carol', 'broken');
    world.state.roles.set('dave', 'viewer');
    await sessions.expireTunnels();
    assert.equal(broken.socket.destroyed, true);
    assert.equal(demoted.socket.destroyed, true);
  });

  it('Scenario: Given a sweep whose verification is still running when a second sweep starts then the second does only the synchronous pass', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    sessions.trackTunnel(tunnel(world.signIn('bob')));
    const first = sessions.expireTunnels();
    await sessions.expireTunnels();
    assert.equal(world.state.memberCalls.length, 1);
    gate.resolve(true);
    await first;
  });

  it('Scenario: Given a member that Management no longer lists when the sweep verifies then the tunnel is closed', async t => {
    const world = fakes({ member: async () => false });
    const sessions = live(t, world.deps);
    const removed = tunnel(world.signIn('bob'));
    sessions.trackTunnel(removed);
    await sessions.expireTunnels();
    assert.equal(removed.socket.destroyed, true);
  });

  it('Scenario: Given a tunnel tracked with trackTunnel when its session is revoked then the sweep closes it, and once untracked a sweep leaves it alone', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const swept = tunnel(world.signIn('bob')),
      left = tunnel(world.signIn('carol'));
    const untrackSwept = sessions.trackTunnel(swept);
    const untrackLeft = sessions.trackTunnel(left);
    untrackLeft();
    world.signOut('bob');
    world.signOut('carol');
    await sessions.expireTunnels();
    assert.equal(swept.socket.destroyed, true);
    assert.equal(left.socket.destroyed, false, 'an untracked tunnel is not swept');
    untrackSwept();
    sessions.closeTunnels();
    assert.equal(left.socket.destroyed, false, 'closeTunnels skips an untracked tunnel');
  });

  it('Scenario: Given an injected 20 ms sweep when a tracked session is revoked then the interval closes its tunnel without an explicit sweep', async t => {
    const world = fakes();
    const sessions = live(t, { ...world.deps, sweepMs: 20 });
    const revoked = tunnel(world.signIn('bob'));
    sessions.trackTunnel(revoked);
    world.signOut('bob');
    const started = Date.now();
    while (!revoked.socket.destroyed && Date.now() - started < 500)
      await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(revoked.socket.destroyed, true, 'the 20 ms interval swept the tunnel');
  });

  it('Scenario: Given new live sessions when they are created then the sweep interval does not keep the process alive', t => {
    const timers = () => process.getActiveResourcesInfo().filter(kind => kind === 'Timeout').length;
    const before = timers();
    live(t, fakes().deps);
    assert.equal(timers(), before);
  });

  it('Scenario: Given tracked tunnels when closeTunnels() runs then every socket and upstream is destroyed synchronously, without verification', t => {
    const world = fakes({ member: () => new Promise(() => {}) });
    const sessions = live(t, world.deps);
    const first = tunnel(world.signIn('bob')),
      second = tunnel(world.signIn('alice', { company: false }));
    second.upstream = null;
    sessions.trackTunnel(first);
    sessions.trackTunnel(second);
    sessions.closeTunnels();
    assert.equal(first.socket.destroyed, true);
    assert.equal(first.upstream.destroyed, true);
    assert.equal(second.socket.destroyed, true);
    assert.deepEqual(world.state.memberCalls, []);
  });

  it('Scenario: Given an injected 20 ms sweep when stopSweep() runs then a revoked tunnel is no longer swept by the interval', async t => {
    const world = fakes();
    const sessions = live(t, { ...world.deps, sweepMs: 20 });
    sessions.stopSweep();
    const revoked = tunnel(world.signIn('bob'));
    sessions.trackTunnel(revoked);
    world.signOut('bob');
    await new Promise(resolve => setTimeout(resolve, 100));
    assert.equal(revoked.socket.destroyed, false);
    assert.equal('sweep' in sessions || 'tunnels' in sessions, false);
  });
});

describe('Feature: work stops when its member may not work in the company any more', () => {
  /** Workers that run for the given users, work in those `working` names, and the ids that were stopped. */
  function running(...users) {
    const entries = new Map(users.map(user => [user.id, user]));
    const stopped = [];
    const working = new Set();
    let leases = 0;
    return {
      stopped,
      working,
      openLeases: () => leases,
      workers: {
        runningIds: () => [...entries.keys()],
        leaseIfReady(id) {
          if (!entries.has(id)) return null;
          leases++;
          return { worker: {}, user: entries.get(id), release: () => leases-- };
        },
        isWorking: async id => working.has(id),
        async stopProfile(id) {
          stopped.push(id);
          return entries.delete(id);
        },
      },
    };
  }
  const member = (id, organizationId = ACME.organizationId) => ({
    id,
    company: { organizationId },
  });

  it('Scenario: Given running workers when the check runs then those of a removed member, a lost membership and a company that is gone stop, that of a viewer only while work runs in it, and nobody else’s', async t => {
    const world = fakes({ member: async identity => identity.subject !== 'github|left' });
    world.state.roles.set('viewer', 'viewer');
    world.state.roles.set('reader', 'viewer');
    const { permissionsFor } = world.deps.access;
    world.deps.access.permissionsFor = user => {
      if (user.id === 'removed') throw Object.assign(new Error('removed'), { status: 403 });
      return permissionsFor(user);
    };
    const work = running(
      member('analyst'),
      member('viewer'),
      member('reader'),
      member('removed'),
      member('left'),
      member('elsewhere', 'org_Gone'),
      { id: 'personal' },
    );
    for (const id of ['analyst', 'viewer', 'personal']) work.working.add(id);
    const sessions = live(t, { ...world.deps, workers: work.workers });
    await sessions.stopLostWork();
    assert.deepEqual(work.stopped, ['viewer', 'removed', 'left', 'elsewhere']);
    assert.equal(work.openLeases(), 0);
  });

  it('Scenario: Given a role store that cannot be read or a membership check that fails when the check runs then no work stops', async t => {
    const world = fakes({
      member: async () => {
        throw new Error('unavailable');
      },
    });
    world.state.roles.set('broken', 'broken');
    const work = running(member('broken'), member('analyst'));
    const sessions = live(t, { ...world.deps, workers: work.workers });
    await sessions.stopLostWork();
    assert.deepEqual(work.stopped, []);
    assert.equal(work.openLeases(), 0);
  });

  it('Scenario: Given a member who becomes a viewer elsewhere when the period passes then their worker stops by itself, and none after stopSweep()', async t => {
    const world = fakes();
    const work = running(member('bob'), member('carol'));
    work.working.add('bob').add('carol');
    const sessions = live(t, { ...world.deps, workers: work.workers, workCheckMs: 10 });
    await new Promise(resolve => setTimeout(resolve, 40));
    assert.deepEqual(work.stopped, []);
    world.state.roles.set('bob', 'viewer');
    const started = Date.now();
    while (!work.stopped.length && Date.now() - started < 1000)
      await new Promise(resolve => setTimeout(resolve, 5));
    assert.deepEqual(work.stopped, ['bob']);
    sessions.stopSweep();
    world.state.roles.set('carol', 'viewer');
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.deepEqual(work.stopped, ['bob']);
  });
});
