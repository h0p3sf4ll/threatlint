'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createInvitationService, TTL_MS, NOT_SENT } = require('../lib/invitation-service.cjs');
const { createAccessControl } = require('../lib/rbac.cjs');
const { createMailer } = require('../lib/mailer.cjs');
const { sameMailbox } = require('../lib/organization-records/shape.cjs');
const { createMailFixture } = require('./helpers/mailer.cjs');
const { STORES, documentStore } = require('./helpers/organization-records.cjs');

const ISSUER = 'https://tenant.auth0.test/';
const ORIGIN = 'https://app.threatlint.dev';
const ACME = { slug: 'acme', name: 'Acme Security', organizationId: 'org_Acme123' };
const DAY = 24 * 60 * 60 * 1000;
const INVALID = 'This invitation is no longer valid. Ask your administrator to send a new one.';
const COLLECTIONS = ['organizations', 'invitations', 'tokens', 'claims', 'events'];
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');

/**
 * A service over the store open (one of STORES) with Alice as Acme's administrator. state.confirm
 * false makes saved() (the gateway documents' confirmation) fail as the database would.
 */
async function fixture(t, open, { company = ACME } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-invitations-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const clock = { time: Date.UTC(2026, 11, 18, 9, 0) };
  const state = { confirm: true };
  const saved = async message => {
    if (!state.confirm)
      throw Object.assign(new Error(message), { status: 503, code: 'database_unavailable' });
  };
  const store = await open(t, {
    directory,
    issuer: ISSUER,
    saved,
    notSaved: NOT_SENT,
    now: () => clock.time,
  });
  const mail = createMailFixture();
  const access = createAccessControl({
    directory,
    issuer: ISSUER,
    adminSubjects: ['github|admin'],
  });
  const accessFile = () =>
    path.join(access.scopeDirectory({ id: crypto.randomUUID(), company }), 'access.json');
  // Auth0 organization members by organization id; Alice already belongs to hers.
  const members = new Map([[company.organizationId, new Set(['github|admin'])]]),
    calls = [];
  // Auth0 users, read for the inviter's email address and whether it is verified.
  const users = new Map([
    ['github|admin', { user_id: 'github|admin', email: 'alice@acme.test', email_verified: true }],
  ]);
  const management = {
    async getUser(subject) {
      return users.get(subject) || null;
    },
    async listUserOrganizations(subject) {
      return [...members].filter(([, set]) => set.has(subject)).map(([id]) => ({ id }));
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
      issuer: ISSUER,
      origin: ORIGIN,
      companies,
      management,
      access,
      records: store.records,
      saved,
      mailer: createMailer({
        ...mail.options,
        from: undefined,
        replyTo: undefined,
        transport: mail.fetch,
      }),
      now: () => clock.time,
      log: () => {},
      ...options,
    });
  return {
    directory,
    clock,
    state,
    store,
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
const verified = email => ({
  email,
  emailVerified: true,
  provider: 'github',
  displayName: 'Invitee',
});
/** Every row's id of every collection: nothing is ever removed, so each set only grows. */
async function rowIds(store) {
  const ids = {};
  for (const name of COLLECTIONS) ids[name] = (await store.rows(name)).map(row => row.id);
  return ids;
}

for (const [name, open, options] of STORES)
  describe(`Store: ${name}`, options, () => {
    describe('Feature: administrators invite members by email', () => {
      it('Scenario: Given an administrator, when they invite an address, then one email carries a link whose token is stored only as a hash and whose people are stored only encrypted', async t => {
        const { service, admin, mail, store } = await fixture(t, open);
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
        const [row] = await store.rows('tokens');
        assert.equal(row.tokenHash, sha256(token));
        const stored = JSON.stringify(
          await Promise.all(COLLECTIONS.map(collection => store.rows(collection))),
        );
        for (const secret of [token, 'bob@acme.test', 'Alice Admin', 'Acme Security'])
          assert.ok(!stored.includes(secret), secret);
        assert.match((await store.rows('invitations'))[0].emailCiphertext, /^v1:[0-9a-f]{8}:/);
        assert.ok(!JSON.stringify(invitation).includes(token));
        assert.ok(!('tokenHash' in invitation));
        assert.deepEqual(
          (await service.list(admin)).invitations.map(item => item.id),
          [invitation.id],
        );
      });

      it('Scenario: Given a non-administrator or bad input, when an invitation is created, then it is refused and nothing is sent', async t => {
        const { service, admin, access, mail } = await fixture(t, open);
        const analyst = { ...admin, id: crypto.randomUUID(), subject: 'github|analyst' };
        access.observe(analyst, { issuer: ISSUER, subject: 'github|analyst' });
        await assert.rejects(service.create(analyst, { email: 'bob@acme.test' }), {
          status: 403,
        });
        await assert.rejects(service.list(analyst), { status: 403 });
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
        const { service, admin, mail, store } = await fixture(t, open, { company });
        await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), { status: 409 });
        assert.equal(mail.sent.length, 0);
        assert.deepEqual(await store.rows('invitations'), []);
      });

      it('Scenario: Given the provider fails, when an invitation is created, then the 503 reaches the caller and the invitation is kept as withdrawn, counting against no limit', async t => {
        const { service, admin, mail, store } = await fixture(t, open);
        mail.fail();
        await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), {
          status: 503,
          code: 'invitation_email_unavailable',
        });
        assert.deepEqual((await service.list(admin)).invitations, []);
        const [withdrawn] = await store.rows('invitations');
        assert.equal(withdrawn.status, 'withdrawn');
        assert.equal(typeof withdrawn.deletedAt, 'number');
        assert.deepEqual(
          (await store.rows('tokens')).map(row => [row.status, typeof row.deletedAt]),
          [['withdrawn', 'number']],
        );
        assert.deepEqual(
          (await store.rows('events')).map(row => row.event),
          ['created', 'withdrawn'],
        );
        const again = await service.create(admin, { email: 'bob@acme.test' });
        assert.equal(again.status, 'pending');
        assert.equal((await store.rows('invitations')).length, 2);
      });

      it('Scenario: Given an inviter whose email Auth0 does not report as verified, when an invitation is sent, then the email names no address of theirs', async t => {
        const { service, admin, mail, users } = await fixture(t, open);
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

      it('Scenario: Given an invitation, when it is sent and resent, then each send carries its own idempotency key', async t => {
        const { service, admin, mail } = await fixture(t, open);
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
        const { start, admin } = await fixture(t, open);
        await assert.rejects(start({ mailer: null }).create(admin, { email: 'bob@acme.test' }), {
          status: 503,
          code: 'invitation_email_unavailable',
        });
      });

      it('Scenario: Given 20 invitation emails in the last 24 hours, when another is sent, then it is refused with 429 until the oldest is a day old', async t => {
        const { service, admin, clock } = await fixture(t, open);
        for (let index = 0; index < 20; index++) {
          await service.create(admin, { email: `user${index}@acme.test` });
          clock.time += 60_000;
        }
        await assert.rejects(service.create(admin, { email: 'late@acme.test' }), error => {
          assert.equal(error.status, 429);
          assert.ok(error.retryAfter > 0 && error.retryAfter <= 3600);
          return true;
        });
        const [first] = (await service.list(admin)).invitations.slice(-1);
        await assert.rejects(service.resend(admin, first.id), { status: 429 });
        clock.time += DAY - 20 * 60_000 + 1;
        await service.create(admin, { email: 'late@acme.test' });
      });
    });

    describe('Feature: an invitation link joins the organization after sign-in', () => {
      it('Scenario: Given a verified matching email, when the invitee accepts, then the role is saved before the membership, the invitation is used once and a retry is harmless', async t => {
        const { service, admin, mail, calls, members, access } = await fixture(t, open);
        await service.create(admin, { email: 'bob@acme.test', role: 'analyst' });
        const token = mail.token('bob@acme.test');
        const result = await service.accept(
          identity('github|bob'),
          token,
          verified('Bob@acme.test'),
        );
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
        assert.deepEqual((await service.list(admin)).invitations, []);
        assert.deepEqual(
          await service.accept(identity('github|bob'), token, verified('bob@acme.test')),
          { status: 'accepted', company: ACME },
        );
        await assert.rejects(
          service.accept(identity('github|eve'), token, verified('bob@acme.test')),
          { status: 410, message: INVALID },
        );
      });

      it('Scenario Outline: Given an invitation, when the invitee accepts with a verified email of the invited mailbox, then they join, and any other email waits for approval', async t => {
        const { service, admin, mail, calls } = await fixture(t, open);
        const unverified = email => ({ ...verified(email), emailVerified: false });
        // [invited, role, signed-in details, status]; each row invites its own address.
        const rows = [
          ['ben@acme.test', 'viewer', verified('ben+gh@acme.test'), 'accepted'],
          ['cy@acme.test', 'viewer', verified('cy+@acme.test'), 'accepted'],
          ['dee+work@acme.test', 'viewer', verified('dee@acme.test'), 'accepted'],
          ['eli@acme.test', 'viewer', verified('elias+gh@acme.test'), 'awaiting_approval'],
          ['fay@acme.test', 'viewer', verified('fay+gh@example.com'), 'awaiting_approval'],
          ['gus@acme.test', 'viewer', verified('gus+gh@mail.acme.test'), 'awaiting_approval'],
          ['hal@acme.test', 'viewer', unverified('hal+gh@acme.test'), 'awaiting_approval'],
          ['ida@acme.test', 'administrator', verified('ida+gh@acme.test'), 'awaiting_approval'],
        ];
        for (const [invited, role, details, status] of rows) {
          await service.create(admin, { email: invited, role });
          const subject = `github|${invited.split(/[+@]/)[0]}`;
          assert.equal(
            (await service.accept(identity(subject), mail.token(invited), details)).status,
            status,
            `${invited} signed in as ${details.email}`,
          );
        }
        // A later verified sub-address sign-in replaces a held claim and joins.
        assert.equal(
          (
            await service.accept(
              identity('github|hal2'),
              mail.token('hal@acme.test'),
              verified('hal+gh@acme.test'),
            )
          ).status,
          'accepted',
        );
        assert.deepEqual(
          calls.map(call => call.subject),
          ['github|ben', 'github|cy', 'github|dee', 'github|hal2'],
        );
      });

      it('Scenario: Given an unknown, malformed, revoked or expired token, when it is accepted, then every case gets the same generic error, and the next write records the expiry', async t => {
        const { service, admin, mail, clock, store } = await fixture(t, open);
        const revoked = await service.create(admin, { email: 'r@acme.test' });
        const revokedToken = mail.token('r@acme.test');
        await service.revoke(admin, revoked.id);
        const late = await service.create(admin, { email: 'late@acme.test' });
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
            { status: 410, message: INVALID },
          );
        assert.deepEqual((await service.list(admin)).invitations, []);
        await assert.rejects(
          service.accept({ issuer: ISSUER, subject: 'auth0|pw' }, lateToken, {}),
          { status: 401 },
        );
        // Reads compute the expiry; the organization's next write records it.
        await service.create(admin, { email: 'next@acme.test' });
        const rows = await store.rows('invitations');
        assert.equal(rows.find(row => row.id === late.id).status, 'expired');
        assert.equal(rows.find(row => row.id === revoked.id).status, 'revoked');
        assert.ok(
          (await store.rows('events')).some(
            row => row.invitationId === late.id && row.event === 'expired',
          ),
        );
      });

      it('Scenario: Given an organization that is gone, when its invitation is accepted, then it gets the generic error', async t => {
        const { start, service, admin, mail } = await fixture(t, open);
        await service.create(admin, { email: 'bob@acme.test' });
        const orphan = start({ companies: { forOrganization: () => null } });
        await assert.rejects(
          orphan.accept(
            identity('github|bob'),
            mail.token('bob@acme.test'),
            verified('bob@acme.test'),
          ),
          { status: 410 },
        );
      });

      it('Scenario: Given a resent invitation, when either link is used, then only the newest works and its expiry restarts', async t => {
        const { service, admin, mail, clock } = await fixture(t, open);
        const created = await service.create(admin, { email: 'bob@acme.test' });
        const first = mail.token('bob@acme.test');
        clock.time += DAY;
        const resent = await service.resend(admin, created.id);
        assert.equal(resent.expiresAt, new Date(clock.time + TTL_MS).toISOString());
        const second = mail.token('bob@acme.test');
        assert.notEqual(first, second);
        await assert.rejects(
          service.accept(identity('github|bob'), first, verified('bob@acme.test')),
          { status: 410 },
        );
        assert.equal(
          (await service.accept(identity('github|bob'), second, verified('bob@acme.test'))).status,
          'accepted',
        );
      });

      it('Scenario: Given the provider fails on a resend, when the old link is used, then it still works and the new link is kept as withdrawn', async t => {
        const { service, admin, mail, store } = await fixture(t, open);
        const created = await service.create(admin, { email: 'bob@acme.test' });
        const first = mail.token('bob@acme.test');
        mail.fail();
        await assert.rejects(service.resend(admin, created.id), { status: 503 });
        const tokens = await store.rows('tokens');
        assert.deepEqual(tokens.map(row => [row.tokenHash === sha256(first), row.status]).sort(), [
          [false, 'withdrawn'],
          [true, 'active'],
        ]);
        assert.equal(
          (await service.accept(identity('github|bob'), first, verified('bob@acme.test'))).status,
          'accepted',
        );
      });

      it('Scenario: Given a member of the organization, when it opens an invitation with any email, then it only opens the organization: no claim, no role change, and the invitee can still accept', async t => {
        const { service, admin, mail, calls, access, store } = await fixture(t, open);
        await service.create(admin, { email: 'bob@acme.test' });
        const token = mail.token('bob@acme.test');
        for (const details of [verified('alice@acme.test'), verified('bob@acme.test'), {}])
          assert.deepEqual(await service.accept(identity('github|admin'), token, details), {
            status: 'member',
            company: ACME,
          });
        const [kept] = (await service.list(admin)).invitations;
        assert.equal(kept.status, 'pending');
        assert.equal(kept.claimedBy, undefined);
        assert.deepEqual(await store.rows('claims'), []);
        assert.deepEqual(calls, []);
        assert.equal(access.role(admin), 'administrator');
        assert.equal(
          (await service.accept(identity('github|bob'), token, verified('bob@acme.test'))).status,
          'accepted',
        );
      });

      it('Scenario: Given a removed identity, when it accepts with the verified invited email, then it waits for approval as previously removed and is not admitted', async t => {
        const { service, admin, mail, access, calls } = await fixture(t, open);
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
        const [held] = (await service.list(admin)).invitations;
        assert.equal(held.status, 'awaiting_approval');
        assert.equal(held.claimedBy.previouslyRemoved, true);
        assert.deepEqual(calls, []);
        assert.equal(access.wasRemoved(identity('github|bob'), ACME), true);
      });
    });

    describe('Feature: an administrator approves accounts whose email does not match', () => {
      it('Scenario: Given a different, missing or unverified email, when the invitee accepts, then the invitation waits for approval, grants nothing, and keeps each claim', async t => {
        const { service, admin, mail, calls, store } = await fixture(t, open);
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
        const [held] = (await service.list(admin)).invitations;
        assert.equal(held.status, 'awaiting_approval');
        assert.deepEqual(held.claimedBy, {
          subject: 'github|bob',
          provider: 'github',
          displayName: 'Bob',
          email: 'bob@acme.test',
          emailVerified: false,
        });
        assert.deepEqual(calls, []);
        assert.deepEqual((await store.rows('claims')).map(row => row.status).sort(), [
          'held',
          'superseded',
          'superseded',
        ]);
      });

      it('Scenario: Given a held claim, when an administrator approves the account they were shown, then it joins with the invited role', async t => {
        const { service, admin, mail, calls, access } = await fixture(t, open);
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
        const { service, admin, mail, calls } = await fixture(t, open);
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
        await assert.rejects(
          service.accept(identity('github|eve'), token, verified('eve@evil.test')),
          { status: 410 },
        );
      });

      it('Scenario: Given an administrator invitation, when the invitee accepts with the verified invited email, then it still waits for approval', async t => {
        const { service, admin, mail, calls } = await fixture(t, open);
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
        const { service, admin, mail, access, calls } = await fixture(t, open);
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
        const { start, service, admin, mail, calls, store } = await fixture(t, open);
        const created = await service.create(admin, { email: 'bob@acme.test' });
        await service.accept(
          identity('github|bob'),
          mail.token('bob@acme.test'),
          verified('bob@personal.test'),
        );
        await store.edit('claims', row => {
          row.claimantSubject = 'google-oauth2|bob';
        });
        await assert.rejects(
          start({ records: store.reopen() }).approve(admin, created.id, {
            subject: 'google-oauth2|bob',
          }),
          { status: 409, message: 'This account can no longer sign in. Decline it instead.' },
        );
        assert.deepEqual(calls, []);
      });

      it('Scenario: Given a claim held for an account that is now a member, when an administrator approves it, then it is refused, its role is unchanged, and declining it still works', async t => {
        const { service, admin, mail, calls, access, members } = await fixture(t, open);
        const created = await service.create(admin, { email: 'bob@acme.test' });
        // As stored before members were recognized: the administrator's own claim on the link.
        members.get(ACME.organizationId).delete('github|admin');
        await service.accept(
          identity('github|admin'),
          mail.token('bob@acme.test'),
          verified('alice@acme.test'),
        );
        members.get(ACME.organizationId).add('github|admin');
        await assert.rejects(service.approve(admin, created.id, { subject: 'github|admin' }), {
          status: 409,
          message: 'This account is already a member of this organization. Decline it instead.',
        });
        assert.deepEqual(calls, []);
        assert.equal(access.role(admin), 'administrator');
        assert.equal(
          (await service.decline(admin, created.id, { subject: 'github|admin' })).status,
          'declined',
        );
      });

      it('Scenario: Given a held claim, when an administrator declines it, then the link stops working and nothing is granted', async t => {
        const { service, admin, mail, calls } = await fixture(t, open);
        const created = await service.create(admin, { email: 'bob@acme.test' });
        const token = mail.token('bob@acme.test');
        await service.accept(identity('github|eve'), token, verified('eve@evil.test'));
        await assert.rejects(service.resend(admin, created.id), { status: 409 });
        assert.equal(
          (await service.decline(admin, created.id, { subject: 'github|eve' })).status,
          'declined',
        );
        await assert.rejects(
          service.accept(identity('github|bob'), token, verified('bob@acme.test')),
          { status: 410 },
        );
        assert.deepEqual(calls, []);
        assert.deepEqual((await service.list(admin)).invitations, []);
      });
    });

    describe('Rule: nothing stored is ever removed', () => {
      it('Scenario: Given each way an invitation ends, when it ends, then every row written so far is still stored and its history only grows', async t => {
        const { service, admin, mail, clock, store } = await fixture(t, open);
        const token = email => mail.token(email);
        const steps = [
          ['withdraw', () => (mail.fail(), service.create(admin, { email: 'w@acme.test' }))],
          ['create', () => service.create(admin, { email: 'a@acme.test' })],
          [
            'resend fails',
            async () => {
              const [item] = (await service.list(admin)).invitations;
              mail.fail();
              await service.resend(admin, item.id);
            },
          ],
          [
            'accept',
            () =>
              service.accept(identity('github|a'), token('a@acme.test'), verified('a@acme.test')),
          ],
          [
            'revoke',
            async () =>
              service.revoke(admin, (await service.create(admin, { email: 'r@acme.test' })).id),
          ],
          [
            'decline',
            async () => {
              const created = await service.create(admin, { email: 'd@acme.test' });
              await service.accept(identity('github|eve'), token('d@acme.test'), {});
              await service.decline(admin, created.id, { subject: 'github|eve' });
            },
          ],
          [
            'expire',
            async () => {
              await service.create(admin, { email: 'e@acme.test' });
              clock.time += TTL_MS;
              await service.create(admin, { email: 'later@acme.test' });
            },
          ],
        ];
        let before = await rowIds(store);
        for (const [step, run] of steps) {
          await run().catch(() => {});
          const after = await rowIds(store);
          for (const collection of COLLECTIONS)
            for (const id of before[collection])
              assert.ok(after[collection].includes(id), `${step}: a ${collection} row was removed`);
          assert.ok(after.events.length > before.events.length, `${step}: no event recorded`);
          before = after;
        }
        assert.deepEqual(
          [...new Set((await store.rows('invitations')).map(row => row.status))].sort(),
          ['accepted', 'declined', 'expired', 'pending', 'revoked', 'withdrawn'],
        );
      });
    });
  });

describe('Rule: a sub-address of the invited mailbox is the same mailbox', () => {
  it('Scenario Outline: Given two email addresses, when they are compared, then only equal bases before any + at the same domain match', () => {
    for (const [signedIn, invited, same] of [
      ['bob@acme.test', 'bob@acme.test', true],
      ['Bob+GH@ACME.test', 'bob@acme.test', true],
      ['bob+@acme.test', 'bob+other@acme.test', true],
      ['bob+a+b@acme.test', 'bob@acme.test', true],
      ['b.ob@acme.test', 'bob@acme.test', false],
      ['bobby@acme.test', 'bob@acme.test', false],
      ['bob@acme.test', 'bob@example.com', false],
      ['bob@mail.acme.test', 'bob@acme.test', false],
      ['bob@xn--acme-9qa.test', 'bob@acme.test', false],
      ['+gh@acme.test', '+@acme.test', false],
      ['+GH@acme.test', '+gh@acme.test', true],
      ['"bob+a"@acme.test', '"bob+b"@acme.test', false],
      ['bob@acme', 'bob@acme', false],
      ['bob@@acme.test', 'bob@acme.test', false],
      ['', 'bob@acme.test', false],
      [undefined, 'bob@acme.test', false],
      ['bob@acme.test', null, false],
    ])
      assert.equal(sameMailbox(signedIn, invited), same, `${signedIn} and ${invited}`);
  });
});

describe('Feature: the loopback development store keeps the gateway document', () => {
  it('Scenario: Given the database does not confirm a new or resent invitation, when it is sent, then no email goes out, the invitation is withdrawn or its earlier link given back', async t => {
    const { service, admin, mail, state, store } = await fixture(t, documentStore);
    state.confirm = false;
    await assert.rejects(service.create(admin, { email: 'bob@acme.test' }), {
      status: 503,
      code: 'database_unavailable',
      message: NOT_SENT,
    });
    assert.equal(mail.sent.length, 0);
    assert.deepEqual((await service.list(admin)).invitations, []);
    assert.equal((await store.rows('invitations'))[0].status, 'withdrawn');
    state.confirm = true;
    const created = await service.create(admin, { email: 'bob@acme.test' });
    const first = mail.token('bob@acme.test');
    state.confirm = false;
    await assert.rejects(service.resend(admin, created.id), { code: 'database_unavailable' });
    assert.equal(mail.sent.length, 1);
    state.confirm = true;
    assert.equal(
      (await service.accept(identity('github|bob'), first, verified('bob@acme.test'))).status,
      'accepted',
    );
  });

  it('Scenario: Given a version 1 store with 200 open, an expired and an accepted invitation, when the service starts, then it is converted in place to the encrypted version 2 without dropping anything and the 200 cap holds', async t => {
    const { start, admin, clock, store } = await fixture(t, documentStore);
    const item = (index, overrides = {}) => ({
      id: crypto.randomUUID(),
      organizationId: ACME.organizationId,
      tokenHash: sha256(`token-${index}`),
      email: `user${index}@acme.test`,
      role: 'viewer',
      invitedBy: { issuer: ISSUER, subject: 'github|admin', displayName: 'Alice Admin' },
      createdAt: clock.time - 2 * DAY,
      expiresAt: clock.time + 5 * DAY,
      status: 'pending',
      history: [{ event: 'created', at: clock.time - 2 * DAY, by: identity('github|admin') }],
      ...overrides,
    });
    const items = [
      ...Array.from({ length: 200 }, (_, index) => item(index)),
      item(200, { expiresAt: clock.time - DAY }),
      item(201, {
        status: 'accepted',
        acceptedBy: identity('github|bob'),
        history: [
          { event: 'created', at: clock.time - 2 * DAY, by: identity('github|admin') },
          { event: 'accepted', at: clock.time - DAY, by: identity('github|bob') },
        ],
      }),
    ];
    fs.mkdirSync(path.dirname(store.file), { recursive: true });
    fs.writeFileSync(store.file, JSON.stringify({ version: 1, items }));
    const service = start({ records: store.reopen() });
    const converted = JSON.parse(fs.readFileSync(store.file, 'utf8'));
    assert.equal(converted.version, 2);
    assert.equal(converted.invitations.length, 202);
    assert.ok(!fs.readFileSync(store.file, 'utf8').includes('user1@acme.test'));
    assert.deepEqual(
      Object.fromEntries(
        ['pending', 'expired', 'accepted'].map(status => [
          status,
          converted.invitations.filter(row => row.status === status).length,
        ]),
      ),
      { pending: 200, expired: 1, accepted: 1 },
    );
    assert.equal((await service.list(admin)).invitations.length, 200);
    await assert.rejects(service.create(admin, { email: 'more@acme.test' }), {
      status: 409,
      message: 'This organization has 200 pending invitations. Revoke some before sending more.',
    });
  });

  it('Scenario: Given a corrupt or unexpected store, when the service starts, then it refuses and preserves the file', async t => {
    const { service, admin, store } = await fixture(t, documentStore);
    await service.create(admin, { email: 'bob@acme.test' });
    const data = JSON.parse(fs.readFileSync(store.file, 'utf8'));
    const [invitation] = data.invitations;
    const v1 = {
      id: invitation.id,
      organizationId: ACME.organizationId,
      tokenHash: data.tokens[0].tokenHash,
      email: 'bob@acme.test',
      role: 'viewer',
      invitedBy: { issuer: ISSUER, subject: 'github|admin', displayName: 'Alice' },
      createdAt: 1,
      expiresAt: 2,
      status: 'pending',
      history: [{ event: 'created', at: 1 }],
    };
    for (const broken of [
      '{not json',
      JSON.stringify({ ...data, version: 3 }),
      JSON.stringify({ ...data, invitations: [{ ...invitation, email: 'bob@acme.test' }] }),
      JSON.stringify({ ...data, invitations: [{ ...invitation, status: 'unknown' }] }),
      JSON.stringify({ ...data, invitations: [invitation, { ...invitation }] }),
      JSON.stringify({
        ...data,
        tokens: [{ ...data.tokens[0], invitationId: crypto.randomUUID() }],
      }),
      // Sealed for another row: the binding refuses it.
      JSON.stringify({
        ...data,
        invitations: [{ ...invitation, id: crypto.randomUUID() }],
        tokens: [],
        events: [],
      }),
      JSON.stringify({ version: 1, items: [{ ...v1, token: 'plain' }] }),
      JSON.stringify({
        version: 1,
        items: [{ ...v1, invitedBy: { ...v1.invitedBy, issuer: 'https://other.test/' } }],
      }),
    ]) {
      fs.writeFileSync(store.file, broken);
      assert.throws(
        () => store.reopen(),
        /The invitation store could not be read; original data was preserved/,
        broken.slice(0, 80),
      );
      assert.equal(fs.readFileSync(store.file, 'utf8'), broken);
    }
  });
});
