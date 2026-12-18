'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createInvitationService, TTL_MS } = require('../lib/invitation-service.cjs');
const { createAccessControl } = require('../lib/rbac.cjs');
const { createMailer } = require('../lib/mailer.cjs');
const { createMailFixture } = require('./helpers/mailer.cjs');

const ISSUER = 'https://tenant.auth0.test/';
const ORIGIN = 'https://app.threatlint.dev';
const ACME = { slug: 'acme', name: 'Acme Security', organizationId: 'org_Acme123' };
const DAY = 24 * 60 * 60 * 1000;
const INVALID = 'This invitation is no longer valid. Ask your administrator to send a new one.';

function fixture(t, { company = ACME } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-invitations-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const clock = { time: Date.UTC(2026, 11, 18, 9, 0) };
  const mail = createMailFixture();
  const access = createAccessControl({
    directory,
    issuer: ISSUER,
    adminSubjects: ['github|admin'],
  });
  const accessFile = () =>
    path.join(access.scopeDirectory({ id: crypto.randomUUID(), company }), 'access.json');
  const members = new Map(),
    calls = [];
  // Auth0 users, read for the inviter's email address and whether it is verified.
  const users = new Map([
    ['github|admin', { user_id: 'github|admin', email: 'alice@acme.test', email_verified: true }],
  ]);
  const management = {
    async getUser(subject) {
      return users.get(subject) || null;
    },
    async addMember(organizationId, subject) {
      // The role is saved before the membership exists.
      calls.push({
        organizationId,
        subject,
        roleSaved: JSON.parse(fs.readFileSync(accessFile(), 'utf8')).members.some(
          member => member.subject === subject,
        ),
      });
      if (!members.has(organizationId)) members.set(organizationId, new Set());
      members.get(organizationId).add(subject);
    },
  };
  const companies = { forOrganization: id => (id === company.organizationId ? company : null) };
  const admin = {
    id: crypto.randomUUID(),
    issuer: ISSUER,
    subject: 'github|admin',
    displayName: 'Alice Admin',
    email: 'alice@acme.test',
    company,
  };
  access.observe(admin, { issuer: ISSUER, subject: 'github|admin' });
  const start = (options = {}) =>
    createInvitationService({
      directory,
      issuer: ISSUER,
      origin: ORIGIN,
      companies,
      management,
      access,
      mailer: createMailer({
        ...mail.options,
        from: undefined,
        replyTo: undefined,
        transport: mail.fetch,
      }),
      now: () => clock.time,
      ...options,
    });
  return {
    directory,
    file: path.join(directory, 'management', 'invitations.json'),
    clock,
    mail,
    access,
    members,
    calls,
    users,
    admin,
    start,
    service: start(),
  };
}
const identity = subject => ({ issuer: ISSUER, subject });
/** The items of the archive of the UTC day of time (its part, 1 and up). */
const archivedOn = (directory, time, part = 1) => {
  const day = new Date(time).toISOString().slice(0, 10);
  return JSON.parse(
    fs.readFileSync(
      path.join(
        directory,
        'management',
        'invitations-archive',
        part === 1 ? day : `${day}-${part}`,
        'invitations.json',
      ),
      'utf8',
    ),
  ).items;
};
const verified = email => ({
  email,
  emailVerified: true,
  provider: 'github',
  displayName: 'Invitee',
});

describe('Feature: administrators invite members by email', () => {
  it('Scenario: Given an administrator, when they invite an address, then one email carries a link whose token is stored only as a hash', async t => {
    const { service, admin, mail, file } = fixture(t);
    const invitation = await service.create(admin, { email: 'Bob@Acme.test' });
    assert.equal(invitation.email, 'bob@acme.test');
    assert.equal(invitation.role, 'viewer');
    assert.equal(invitation.status, 'pending');
    assert.equal(invitation.expiresAt, new Date(Date.UTC(2026, 11, 25, 9, 0)).toISOString());
    assert.equal(mail.sent.length, 1);
    assert.equal(mail.sent[0].subject, 'Threatlint: Invitation to join Acme Security');
    assert.match(
      mail.link('bob@acme.test'),
      /^https:\/\/app\.threatlint\.dev\/invite#t=[A-Za-z0-9_-]{43}$/,
    );
    const token = mail.token('bob@acme.test');
    const saved = fs.readFileSync(file, 'utf8');
    assert.ok(!saved.includes(token));
    assert.equal(JSON.parse(saved).version, 1);
    assert.equal(
      JSON.parse(saved).items[0].tokenHash,
      crypto.createHash('sha256').update(token).digest('hex'),
    );
    assert.ok(!JSON.stringify(invitation).includes(token));
    assert.ok(!('tokenHash' in invitation));
    assert.deepEqual(
      service.list(admin).invitations.map(item => item.id),
      [invitation.id],
    );
  });

  it('Scenario: Given a non-administrator or bad input, when an invitation is created, then it is refused and nothing is sent', async t => {
    const { service, admin, access, mail } = fixture(t);
    const analyst = { ...admin, id: crypto.randomUUID(), subject: 'github|analyst' };
    access.observe(analyst, { issuer: ISSUER, subject: 'github|analyst' });
    await assert.rejects(service.create(analyst, { email: 'bob@acme.test' }), { status: 403 });
    assert.throws(() => service.list(analyst), { status: 403 });
    for (const input of [
      { email: 'not-an-email' },
      { email: 'bob@acme.test', role: 'owner' },
      { email: 'bob@acme.test', extra: true },
      null,
    ])
      await assert.rejects(service.create(admin, input), { status: 400 });
    await service.create(admin, { email: 'bob@acme.test', role: 'analyst' });
    await assert.rejects(service.create(admin, { email: 'BOB@acme.test' }), {
      status: 409,
      message: 'An invitation to this email address is already pending. Resend it instead.',
    });
    assert.equal(mail.sent.length, 1);
  });

  it('Scenario: Given an organization name that looks like an address, when an invitation is created, then it is refused with 409 and nothing is stored or sent', async t => {
    const company = { ...ACME, name: 'acme-login.com' };
    const { service, admin, mail, file } = fixture(t, { company });
    await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), { status: 409 });
    assert.equal(mail.sent.length, 0);
    assert.equal(fs.existsSync(file), false);
  });

  it('Scenario: Given the provider fails, when an invitation is created, then the 503 reaches the caller and the invitation moves to the archive as send_failed, not listed', async t => {
    const { service, admin, mail, file, clock, directory } = fixture(t);
    mail.fail();
    await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), {
      status: 503,
      code: 'invitation_email_unavailable',
    });
    assert.deepEqual(service.list(admin).invitations, []);
    // Failed sends never fill the store: they move to the archive at once.
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')).items, []);
    const [kept] = archivedOn(directory, clock.time);
    assert.equal(kept.email, 'bob@acme.test');
    assert.equal(kept.status, 'send_failed');
    assert.deepEqual(
      kept.history.map(entry => entry.event),
      ['created', 'send_failed'],
    );
  });

  it('Scenario: Given an inviter whose email Auth0 does not report as verified, when an invitation is sent, then the email names no address of theirs', async t => {
    const { service, admin, mail, users } = fixture(t);
    await service.create(admin, { email: 'bob@acme.test' });
    assert.match(mail.sent[0].text, /^Alice Admin \(alice@acme\.test\) invited you/m);
    for (const user of [
      { user_id: 'github|admin', email: 'ceo@bank.test', email_verified: false },
      { user_id: 'github|admin', email: 'ceo@bank.test' },
      null,
    ]) {
      users.set('github|admin', user);
      await service.create(admin, { email: `carol${mail.sent.length}@acme.test` });
      const sent = mail.sent.at(-1);
      for (const part of [sent.subject, sent.text, sent.html]) {
        assert.ok(!part.includes('ceo@bank.test'));
        assert.ok(!part.includes('alice@acme.test'));
      }
      assert.match(sent.text, /^An administrator of Acme Security invited you/m);
    }
  });

  it('Scenario: Given the database does not confirm a new or resent invitation, when it is sent, then no email goes out and the earlier state remains', async t => {
    const { start, admin, mail } = fixture(t);
    let confirm = true;
    const service = start({
      saved: async message => {
        if (!confirm)
          throw Object.assign(new Error(message), { status: 503, code: 'database_unavailable' });
      },
    });
    confirm = false;
    await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), {
      status: 503,
      code: 'database_unavailable',
      message:
        'The invitation was not sent: the database did not confirm it in time. Try again in a few seconds.',
    });
    assert.equal(mail.sent.length, 0);
    assert.deepEqual(service.list(admin).invitations, []);
    confirm = true;
    const created = await service.create(admin, { email: 'bob@acme.test' });
    const first = mail.token('bob@acme.test');
    confirm = false;
    await assert.rejects(service.resend(admin, created.id), { code: 'database_unavailable' });
    assert.equal(mail.sent.length, 1);
    confirm = true;
    assert.equal(
      (await service.accept(identity('github|bob'), first, verified('bob@acme.test'))).status,
      'accepted',
    );
  });

  it('Scenario: Given an invitation, when it is sent and resent, then each send carries its own idempotency key', async t => {
    const { service, admin, mail } = fixture(t);
    const created = await service.create(admin, { email: 'bob@acme.test' });
    await service.resend(admin, created.id);
    const keys = mail.requests.map(request =>
      new Headers(request.init.headers).get('idempotency-key'),
    );
    assert.equal(keys.length, 2);
    for (const key of keys)
      assert.match(key, new RegExp(`^invitation-${created.id}-[a-f0-9]{16}$`));
    assert.notEqual(keys[0], keys[1]);
  });

  it('Scenario: Given no mail provider, when an invitation is created, then it is refused with invitation_email_unavailable', async t => {
    const { start, admin } = fixture(t);
    const service = start({ mailer: null });
    await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), {
      status: 503,
      code: 'invitation_email_unavailable',
    });
  });

  it('Scenario: Given 20 invitation emails in the last 24 hours, when another is sent, then it is refused with 429 until the oldest is a day old', async t => {
    const { service, admin, clock } = fixture(t);
    for (let index = 0; index < 20; index++) {
      await service.create(admin, { email: `user${index}@acme.test` });
      clock.time += 60_000;
    }
    await assert.rejects(service.create(admin, { email: 'late@acme.test' }), error => {
      assert.equal(error.status, 429);
      assert.ok(error.retryAfter > 0 && error.retryAfter <= 3600);
      return true;
    });
    const [first] = service.list(admin).invitations.slice(-1);
    await assert.rejects(service.resend(admin, first.id), { status: 429 });
    clock.time += DAY - 20 * 60_000 + 1;
    await service.create(admin, { email: 'late@acme.test' });
  });

  it('Scenario: Given 200 open invitations, when another is created, then it is refused with 409', async t => {
    const { start, admin, file, clock } = fixture(t);
    const items = Array.from({ length: 200 }, (_, index) => ({
      id: crypto.randomUUID(),
      organizationId: ACME.organizationId,
      tokenHash: crypto.createHash('sha256').update(`token-${index}`).digest('hex'),
      email: `user${index}@acme.test`,
      role: 'viewer',
      invitedBy: { issuer: ISSUER, subject: 'github|admin', displayName: 'Alice Admin' },
      createdAt: clock.time - 2 * DAY,
      expiresAt: clock.time + 5 * DAY,
      status: 'pending',
      history: [{ event: 'created', at: clock.time - 2 * DAY, by: identity('github|admin') }],
    }));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify({ version: 1, items }));
    const service = start();
    assert.equal(service.list(admin).invitations.length, 200);
    await assert.rejects(service.create(admin, { email: 'more@acme.test' }), {
      status: 409,
      message: 'This organization has 200 pending invitations. Revoke some before sending more.',
    });
  });

  it('Scenario: Given a corrupt or unexpected store, when the service starts, then it refuses and preserves the file', async t => {
    const { start, file, service, admin } = fixture(t);
    await service.create(admin, { email: 'bob@acme.test' });
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const broken of [
      '{not json',
      JSON.stringify({ version: 2, items: [] }),
      JSON.stringify({ version: 1, items: [{ ...data.items[0], token: 'plain' }] }),
      JSON.stringify({ version: 1, items: [{ ...data.items[0], status: 'unknown' }] }),
      JSON.stringify({
        version: 1,
        items: [data.items[0], { ...data.items[0], id: crypto.randomUUID() }],
      }),
      JSON.stringify({
        version: 1,
        items: [
          {
            ...data.items[0],
            invitedBy: { ...data.items[0].invitedBy, issuer: 'https://other.test/' },
          },
        ],
      }),
    ]) {
      fs.writeFileSync(file, broken);
      assert.throws(
        () => start(),
        /The invitation store could not be read; original data was preserved/,
      );
      assert.equal(fs.readFileSync(file, 'utf8'), broken);
    }
  });
});

describe('Feature: an invitation link joins the organization after sign-in', () => {
  it('Scenario: Given a verified matching email, when the invitee accepts, then the role is saved before the membership, the invitation is used once and a retry is harmless', async t => {
    const { service, admin, mail, calls, members, access } = fixture(t);
    await service.create(admin, { email: 'bob@acme.test', role: 'analyst' });
    const token = mail.token('bob@acme.test');
    const result = await service.accept(identity('github|bob'), token, verified('Bob@acme.test'));
    assert.deepEqual(result, { status: 'accepted', company: ACME });
    assert.deepEqual(calls, [
      { organizationId: ACME.organizationId, subject: 'github|bob', roleSaved: true },
    ]);
    assert.ok(members.get(ACME.organizationId).has('github|bob'));
    const bob = {
      id: crypto.randomUUID(),
      displayName: 'Bob',
      email: 'bob@acme.test',
      company: ACME,
    };
    assert.equal(
      access.observe(bob, { issuer: ISSUER, subject: 'github|bob', roles: ['viewer'] }).role,
      'analyst',
    );
    assert.deepEqual(service.list(admin).invitations, []);
    assert.deepEqual(
      await service.accept(identity('github|bob'), token, verified('bob@acme.test')),
      {
        status: 'accepted',
        company: ACME,
      },
    );
    await assert.rejects(service.accept(identity('github|eve'), token, verified('bob@acme.test')), {
      status: 410,
      message: INVALID,
    });
  });

  it('Scenario: Given an unknown, malformed, revoked or expired token, when it is accepted, then every case gets the same generic error', async t => {
    const { service, admin, mail, clock } = fixture(t);
    const revoked = await service.create(admin, { email: 'r@acme.test' });
    const revokedToken = mail.token('r@acme.test');
    service.revoke(admin, revoked.id);
    await service.create(admin, { email: 'late@acme.test' });
    const lateToken = mail.token('late@acme.test');
    clock.time += TTL_MS;
    for (const token of [
      revokedToken,
      lateToken,
      crypto.randomBytes(32).toString('base64url'),
      'short',
      undefined,
    ])
      await assert.rejects(
        service.accept(identity('github|bob'), token, verified('late@acme.test')),
        {
          status: 410,
          message: INVALID,
        },
      );
    assert.deepEqual(service.list(admin).invitations, []);
    await assert.rejects(service.accept({ issuer: ISSUER, subject: 'auth0|pw' }, lateToken, {}), {
      status: 401,
    });
  });

  it('Scenario: Given an organization that is gone, when its invitation is accepted, then it gets the generic error', async t => {
    const { start, admin, mail } = fixture(t);
    const service = start();
    await service.create(admin, { email: 'bob@acme.test' });
    const orphan = start({ companies: { forOrganization: () => null } });
    await assert.rejects(
      orphan.accept(identity('github|bob'), mail.token('bob@acme.test'), verified('bob@acme.test')),
      {
        status: 410,
      },
    );
  });

  it('Scenario: Given a resent invitation, when either link is used, then only the newest works and its expiry restarts', async t => {
    const { service, admin, mail, clock } = fixture(t);
    const created = await service.create(admin, { email: 'bob@acme.test' });
    const first = mail.token('bob@acme.test');
    clock.time += DAY;
    const resent = await service.resend(admin, created.id);
    assert.equal(resent.expiresAt, new Date(clock.time + TTL_MS).toISOString());
    const second = mail.token('bob@acme.test');
    assert.notEqual(first, second);
    await assert.rejects(service.accept(identity('github|bob'), first, verified('bob@acme.test')), {
      status: 410,
    });
    assert.equal(
      (await service.accept(identity('github|bob'), second, verified('bob@acme.test'))).status,
      'accepted',
    );
  });

  it('Scenario: Given the provider fails on a resend, when the old link is used, then it still works', async t => {
    const { service, admin, mail } = fixture(t);
    const created = await service.create(admin, { email: 'bob@acme.test' });
    const first = mail.token('bob@acme.test');
    mail.fail();
    await assert.rejects(service.resend(admin, created.id), { status: 503 });
    assert.equal(
      (await service.accept(identity('github|bob'), first, verified('bob@acme.test'))).status,
      'accepted',
    );
  });

  it('Scenario: Given a removed identity, when it accepts with the verified invited email, then it waits for approval as previously removed and is not admitted', async t => {
    const { service, admin, mail, access, calls } = fixture(t);
    access.assignIdentity(admin, { issuer: ISSUER, subject: 'github|bob', role: 'analyst' });
    access.removeIdentity(admin, { issuer: ISSUER, subject: 'github|bob' });
    await service.create(admin, { email: 'bob@acme.test' });
    assert.deepEqual(
      await service.accept(
        identity('github|bob'),
        mail.token('bob@acme.test'),
        verified('bob@acme.test'),
      ),
      { status: 'awaiting_approval' },
    );
    const [held] = service.list(admin).invitations;
    assert.equal(held.status, 'awaiting_approval');
    assert.equal(held.claimedBy.previouslyRemoved, true);
    assert.deepEqual(calls, []);
    assert.equal(access.wasRemoved(identity('github|bob'), ACME), true);
  });
});

describe('Feature: an administrator approves accounts whose email does not match', () => {
  it('Scenario: Given a different, missing or unverified email, when the invitee accepts, then the invitation waits for approval and grants nothing', async t => {
    const { service, admin, mail, calls } = fixture(t);
    await service.create(admin, { email: 'bob@acme.test' });
    const token = mail.token('bob@acme.test');
    for (const details of [
      verified('bob@personal.test'),
      { provider: 'github', displayName: 'Bob' },
      { email: 'bob@acme.test', emailVerified: false, provider: 'github', displayName: 'Bob' },
    ])
      assert.deepEqual(await service.accept(identity('github|bob'), token, details), {
        status: 'awaiting_approval',
      });
    const [held] = service.list(admin).invitations;
    assert.equal(held.status, 'awaiting_approval');
    assert.deepEqual(held.claimedBy, {
      subject: 'github|bob',
      provider: 'github',
      displayName: 'Bob',
      email: 'bob@acme.test',
      emailVerified: false,
    });
    assert.deepEqual(calls, []);
  });

  it('Scenario: Given a held claim, when an administrator approves the account they were shown, then it joins with the invited role', async t => {
    const { service, admin, mail, calls, access } = fixture(t);
    const created = await service.create(admin, { email: 'bob@acme.test', role: 'analyst' });
    const token = mail.token('bob@acme.test');
    await service.accept(identity('github|bobgh'), token, verified('bob@personal.test'));
    const analyst = { ...admin, id: crypto.randomUUID(), subject: 'github|analyst' };
    access.observe(analyst, { issuer: ISSUER, subject: 'github|analyst' });
    await assert.rejects(service.approve(analyst, created.id, { subject: 'github|bobgh' }), {
      status: 403,
    });
    await assert.rejects(service.approve(admin, created.id, { subject: 'github|someone' }), {
      status: 409,
      message: 'The account waiting for approval changed. Reload and check it again.',
    });
    const approved = await service.approve(admin, created.id, { subject: 'github|bobgh' });
    assert.equal(approved.status, 'accepted');
    assert.deepEqual(
      calls.map(call => [call.subject, call.roleSaved]),
      [['github|bobgh', true]],
    );
    assert.deepEqual(await service.accept(identity('github|bobgh'), token, {}), {
      status: 'accepted',
      company: ACME,
    });
    await assert.rejects(service.approve(admin, created.id, { subject: 'github|bobgh' }), {
      status: 404,
    });
  });

  it('Scenario: Given a claim held for a forwarded link, when the invitee signs in with the verified invited email, then they join at once and the claim is superseded', async t => {
    const { service, admin, mail, calls } = fixture(t);
    const created = await service.create(admin, { email: 'bob@acme.test' });
    const token = mail.token('bob@acme.test');
    await service.accept(identity('github|eve'), token, verified('eve@evil.test'));
    assert.equal(
      (await service.accept(identity('github|bob'), token, verified('bob@acme.test'))).status,
      'accepted',
    );
    assert.deepEqual(
      calls.map(call => call.subject),
      ['github|bob'],
    );
    await assert.rejects(service.approve(admin, created.id, { subject: 'github|eve' }), {
      status: 404,
    });
    await assert.rejects(service.accept(identity('github|eve'), token, verified('eve@evil.test')), {
      status: 410,
    });
  });

  it('Scenario: Given an administrator invitation, when the invitee accepts with the verified invited email, then it still waits for approval', async t => {
    const { service, admin, mail, calls } = fixture(t);
    const created = await service.create(admin, {
      email: 'carol@acme.test',
      role: 'administrator',
    });
    assert.deepEqual(
      await service.accept(
        identity('github|carol'),
        mail.token('carol@acme.test'),
        verified('carol@acme.test'),
      ),
      { status: 'awaiting_approval' },
    );
    assert.deepEqual(calls, []);
    await service.approve(admin, created.id, { subject: 'github|carol' });
    assert.deepEqual(
      calls.map(call => call.subject),
      ['github|carol'],
    );
  });

  it('Scenario: Given a removed identity holding a claim, when an administrator approves it, then its access is restored with the invited role', async t => {
    const { service, admin, mail, access, calls } = fixture(t);
    access.assignIdentity(admin, { issuer: ISSUER, subject: 'github|bob', role: 'analyst' });
    access.removeIdentity(admin, { issuer: ISSUER, subject: 'github|bob' });
    const created = await service.create(admin, { email: 'bob@acme.test', role: 'analyst' });
    const token = mail.token('bob@acme.test');
    await service.accept(identity('github|bob'), token, verified('bob@acme.test'));
    // Without an approval, nothing restores the identity.
    assert.throws(() => access.acceptInvitation(identity('github|bob'), ACME, 'analyst'), {
      status: 403,
    });
    const approved = await service.approve(admin, created.id, { subject: 'github|bob' });
    assert.equal(approved.status, 'accepted');
    assert.equal(access.wasRemoved(identity('github|bob'), ACME), false);
    assert.deepEqual(
      calls.map(call => [call.subject, call.roleSaved]),
      [['github|bob', true]],
    );
    assert.deepEqual(await service.accept(identity('github|bob'), token, {}), {
      status: 'accepted',
      company: ACME,
    });
  });

  it('Scenario: Given a held claim by an account whose sign-in provider was retired, when an administrator approves it, then it is refused and nothing is granted', async t => {
    const { start, service, admin, mail, calls, file } = fixture(t);
    const created = await service.create(admin, { email: 'bob@acme.test' });
    await service.accept(
      identity('github|bob'),
      mail.token('bob@acme.test'),
      verified('bob@personal.test'),
    );
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    data.items[0].claimedBy.subject = 'google-oauth2|bob';
    fs.writeFileSync(file, JSON.stringify(data));
    await assert.rejects(start().approve(admin, created.id, { subject: 'google-oauth2|bob' }), {
      status: 409,
      message: 'This account can no longer sign in. Decline it instead.',
    });
    assert.deepEqual(calls, []);
  });

  it('Scenario: Given a held claim, when an administrator declines it, then the link stops working and nothing is granted', async t => {
    const { service, admin, mail, calls } = fixture(t);
    const created = await service.create(admin, { email: 'bob@acme.test' });
    const token = mail.token('bob@acme.test');
    await service.accept(identity('github|eve'), token, verified('eve@evil.test'));
    await assert.rejects(service.resend(admin, created.id), { status: 409 });
    assert.equal(service.decline(admin, created.id, { subject: 'github|eve' }).status, 'declined');
    await assert.rejects(service.accept(identity('github|bob'), token, verified('bob@acme.test')), {
      status: 410,
    });
    assert.deepEqual(calls, []);
    assert.deepEqual(service.list(admin).invitations, []);
  });

  it("Scenario: Given invitations past their expiry, when the store is next written, then open ones become expired and every closed one moves to that day's archive, none deleted", async t => {
    const { service, admin, mail, clock, file, directory } = fixture(t);
    const open = await service.create(admin, { email: 'late@acme.test' });
    const revoked = await service.create(admin, { email: 'r@acme.test' });
    service.revoke(admin, revoked.id);
    clock.time += TTL_MS;
    await service.create(admin, { email: 'new@acme.test' });
    assert.deepEqual(
      JSON.parse(fs.readFileSync(file, 'utf8')).items.map(item => item.email),
      ['new@acme.test'],
    );
    const archive = path.join(
      directory,
      'management',
      'invitations-archive',
      new Date(clock.time).toISOString().slice(0, 10),
      'invitations.json',
    );
    const archived = JSON.parse(fs.readFileSync(archive, 'utf8')).items;
    assert.deepEqual(
      archived.map(item => [item.id, item.status]),
      [
        [open.id, 'expired'],
        [revoked.id, 'revoked'],
      ],
    );
    assert.equal(archived[0].history.at(-1).event, 'expired');
    // The archived link stays as invalid as an expired one.
    await assert.rejects(
      service.accept(
        identity('github|bob'),
        mail.token('late@acme.test'),
        verified('late@acme.test'),
      ),
      { status: 410, message: INVALID },
    );
  });
});

/**
 * A fake Supabase directory: recordInvitation keeps each call with what the mail provider had sent
 * before it. fail(reason) makes every call fail with that reason until fail(null).
 */
function directoryFixture(mail) {
  let reason = null;
  const calls = [];
  return {
    calls,
    fail(value) {
      reason = value;
    },
    members: [],
    async recordMember(record) {
      this.members.push(record);
      return 'created';
    },
    async recordInvitation(record) {
      calls.push({
        ...record,
        emailsBefore: mail.sent.length,
        ...(reason ? { failed: true } : {}),
      });
      if (reason)
        throw Object.assign(new Error('not recorded'), {
          code: 'supabase_directory_failed',
          reason,
        });
      return 'recorded';
    },
  };
}
const until = async (check, what) => {
  for (let tries = 0; tries < 300; tries++) {
    if (check()) return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.fail(`Timed out waiting for ${what}`);
};

describe('Feature: invitations are recorded in the team library', () => {
  it('Scenario: Given the team library project, when an invitation is created, revoked and another accepted, then the directory records each status, a new one before its email, and the new member at once', async t => {
    const { start, admin, mail } = fixture(t);
    const supabaseDirectory = directoryFixture(mail);
    const logged = [];
    const service = start({ supabaseDirectory, log: message => logged.push(message) });
    const revoked = await service.create(admin, { email: 'r@acme.test', role: 'analyst' });
    assert.deepEqual(supabaseDirectory.calls[0], {
      id: revoked.id,
      organization: ACME,
      email: 'r@acme.test',
      role: 'analyst',
      invitedBy: { issuer: ISSUER, subject: 'github|admin', displayName: 'Alice Admin' },
      status: 'pending',
      expiresAt: Date.parse(revoked.expiresAt),
      actor: { issuer: ISSUER, subject: 'github|admin' },
      emailsBefore: 0,
    });
    service.revoke(admin, revoked.id);
    await service.create(admin, { email: 'bob@acme.test' });
    await service.accept(
      identity('github|bob'),
      mail.token('bob@acme.test'),
      verified('bob@acme.test'),
    );
    await until(() => supabaseDirectory.calls.length === 4, 'four records');
    assert.deepEqual(
      supabaseDirectory.calls.map(call => [call.email, call.status, call.actor.subject]),
      [
        ['r@acme.test', 'pending', 'github|admin'],
        ['r@acme.test', 'revoked', 'github|admin'],
        ['bob@acme.test', 'pending', 'github|admin'],
        ['bob@acme.test', 'accepted', 'github|bob'],
      ],
    );
    await until(() => supabaseDirectory.members.length === 1, 'the new member');
    assert.deepEqual(supabaseDirectory.members, [
      {
        organization: ACME,
        member: {
          issuer: ISSUER,
          subject: 'github|bob',
          email: 'bob@acme.test',
          displayName: 'Invitee',
        },
        role: 'viewer',
        by: { issuer: ISSUER, subject: 'github|bob' },
      },
    ]);
    assert.deepEqual(logged, []);
  });

  it('Scenario: Given the directory fails, when an invitation is created, then it answers 503 directory_unavailable, sends no email and keeps the invitation as send_failed', async t => {
    const { start, admin, mail, file, clock, directory } = fixture(t);
    const supabaseDirectory = directoryFixture(mail);
    const logged = [];
    const service = start({ supabaseDirectory, log: message => logged.push(message) });
    supabaseDirectory.fail('timeout');
    await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), {
      status: 503,
      code: 'directory_unavailable',
      message:
        'The invitation was not sent: the team library did not record it. Try again in a few seconds.',
    });
    supabaseDirectory.fail('not_migrated');
    await assert.rejects(service.create(admin, { email: 'eve@acme.test' }), {
      status: 503,
      code: 'directory_unavailable',
      message:
        'The invitation was not sent: the team library’s Supabase project needs migration 0002. Ask the gateway operator to apply it.',
    });
    assert.equal(mail.sent.length, 0);
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')).items, []);
    assert.deepEqual(
      archivedOn(directory, clock.time).map(item => [item.email, item.status]),
      [
        ['bob@acme.test', 'send_failed'],
        ['eve@acme.test', 'send_failed'],
      ],
    );
    await until(() => logged.length === 2, 'two logged failures');
    assert.ok(logged.every(message => !message.includes('@')));
  });

  it('Scenario: Given a change the directory missed, when an administrator lists invitations, then the missing records are sent again', async t => {
    const { start, admin, mail } = fixture(t);
    const supabaseDirectory = directoryFixture(mail);
    const logged = [];
    const service = start({ supabaseDirectory, log: message => logged.push(message) });
    const created = await service.create(admin, { email: 'r@acme.test' });
    supabaseDirectory.fail('network');
    service.revoke(admin, created.id);
    await until(() => logged.length === 1, 'the logged failure');
    supabaseDirectory.fail(null);
    service.list(admin);
    await until(
      () => supabaseDirectory.calls.filter(call => call.status === 'revoked').length === 2,
      'the revocation recorded again',
    );
    service.list(admin);
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(supabaseDirectory.calls.length, 3);
  });

  it('Scenario: Given an expiry the directory missed, when an administrator lists invitations after it was archived, then the expiry is recorded again', async t => {
    const { start, admin, mail, clock } = fixture(t);
    const supabaseDirectory = directoryFixture(mail);
    const logged = [];
    const service = start({ supabaseDirectory, log: message => logged.push(message) });
    const late = await service.create(admin, { email: 'late@acme.test' });
    clock.time += TTL_MS - 1;
    const other = await service.create(admin, { email: 'new@acme.test' });
    clock.time += 1;
    supabaseDirectory.fail('timeout');
    // This save expires and archives the first invitation; both records fail.
    service.revoke(admin, other.id);
    await until(() => logged.length >= 1, 'the logged failure');
    supabaseDirectory.fail(null);
    service.list(admin);
    await until(
      () =>
        supabaseDirectory.calls.some(
          call => call.id === late.id && call.status === 'expired' && !call.failed,
        ) &&
        supabaseDirectory.calls.filter(call => call.id === late.id && call.status === 'expired')
          .length === 2,
      'the expiry recorded again',
    );
    // Recorded once it succeeded: the next list sends nothing more for it.
    const before = supabaseDirectory.calls.length;
    service.list(admin);
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(supabaseDirectory.calls.length, before);
  });

  it('Scenario: Given an invitation accepted while its email send was failing, when the send fails, then it stays accepted and the store still loads', async t => {
    const { start, admin, mail } = fixture(t);
    const service = start();
    let answer;
    mail.fail(async body => {
      const token = body.text.match(/#t=([A-Za-z0-9_-]{43})/)[1];
      answer = await service.accept(identity('github|bob'), token, verified('bob@acme.test'));
      return Response.json({ name: 'application_error' }, { status: 503 });
    });
    await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), {
      code: 'invitation_email_unavailable',
    });
    assert.equal(answer.status, 'accepted');
    // A restart reads the same store.
    assert.doesNotThrow(() => start());
  });

  it('Scenario: Given an archive part that cannot be read, when invitations are archived, then they go to the next part and the store is still saved', async t => {
    const { service, admin, clock, directory, file } = fixture(t);
    const day = new Date(clock.time + TTL_MS).toISOString().slice(0, 10);
    const first = path.join(
      directory,
      'management',
      'invitations-archive',
      day,
      'invitations.json',
    );
    fs.mkdirSync(path.dirname(first), { recursive: true });
    fs.writeFileSync(first, 'not json');
    const late = await service.create(admin, { email: 'late@acme.test' });
    clock.time += TTL_MS;
    await service.create(admin, { email: 'new@acme.test' });
    assert.equal(fs.readFileSync(first, 'utf8'), 'not json');
    assert.deepEqual(
      archivedOn(directory, clock.time, 2).map(item => item.id),
      [late.id],
    );
    assert.deepEqual(
      JSON.parse(fs.readFileSync(file, 'utf8')).items.map(item => item.email),
      ['new@acme.test'],
    );
  });
});
