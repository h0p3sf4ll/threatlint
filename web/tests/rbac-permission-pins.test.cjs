'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createAccessControl, PERMISSIONS, ROLES } = require('../lib/rbac.cjs');

const ISSUER = 'https://tenant.example.test/';
const ACME = { slug: 'acme', name: 'Acme', organizationId: 'org_Acme123' };
const MANAGE_ONLY = { status: 403, message: 'Only company administrators can manage members' };
const uuid = index => `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`;

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-rbac-pins-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }));
  return root;
}

function companyUser(index) {
  return {
    id: uuid(index),
    displayName: `User ${index}`,
    email: 'user@example.test',
    company: ACME,
  };
}

/**
 * An access store written straight to disk: 1,500 saved identity members, 100 legacy profile members and 50
 * removed identities, plus a remote membership of 2,000 in a fixed, shuffled order that includes the removed
 * identities, the legacy profiles and members who never signed in.
 */
function largeCompany(t) {
  const root = directory(t);
  const admin = companyUser(9999);
  const members = [
    {
      issuer: ISSUER,
      subject: 'github|admin',
      userId: admin.id,
      displayName: 'Administrator',
      email: 'admin@example.test',
      role: 'administrator',
      source: 'administrator',
    },
  ];
  for (let index = 0; index < 1500; index++)
    members.push({
      issuer: ISSUER,
      subject: `github|m${index}`,
      userId: index % 3 === 0 ? uuid(index) : null,
      displayName: `Member ${index}`,
      email: `m${index}@example.test`,
      role: ROLES[index % 3],
      source: index % 2 ? 'identity' : 'administrator',
    });
  const legacyMembers = Array.from({ length: 100 }, (_, index) => ({
    userId: uuid(5000 + index),
    displayName: `Legacy ${index}`,
    email: `legacy${index}@example.test`,
    role: index % 2 ? 'viewer' : 'administrator',
    source: 'identity',
  }));
  const removed = Array.from({ length: 50 }, (_, index) => ({
    issuer: ISSUER,
    subject: `github|r${index}`,
    userId: index % 2 ? uuid(7000 + index) : null,
  }));
  const control = createAccessControl({ directory: root, adminSubjects: [] });
  const scope = control.scopeDirectory(admin);
  fs.mkdirSync(scope, { recursive: true });
  fs.writeFileSync(
    path.join(scope, 'access.json'),
    JSON.stringify({ version: 2, members, legacyMembers, removed }),
  );
  const subjects = [
    ...members.map(member => member.subject),
    ...removed.map(member => member.subject),
    ...legacyMembers.map((_, index) => `github|legacy${index}`),
  ];
  while (subjects.length < 2000) subjects.push(`github|new${subjects.length}`);
  const order = subject => crypto.createHash('sha256').update(subject).digest('hex');
  subjects.sort((a, b) => (order(a) < order(b) ? -1 : 1));
  const remote = subjects.map(subject => ({ user_id: subject, name: `Remote ${subject}` }));
  const profileForIdentity = value => {
    const match = /^github\|legacy(\d+)$/.exec(value.subject);
    return match ? { id: uuid(5000 + Number(match[1])) } : null;
  };
  return { control, admin, remote, profileForIdentity };
}

describe('Feature: only company administrators manage members', () => {
  it('Scenario: Given a company analyst, when they assign, update or merge members, then each call is refused with 403', t => {
    const control = createAccessControl({
      directory: directory(t),
      adminSubjects: ['github|bootstrap'],
    });
    const admin = companyUser(1),
      analyst = companyUser(2);
    control.observe(admin, { issuer: ISSUER, subject: 'github|bootstrap' });
    control.observe(analyst, { issuer: ISSUER, subject: 'github|analyst' });
    assert.equal(control.access(analyst).role, 'analyst');
    assert.throws(
      () =>
        control.assignIdentity(analyst, { issuer: ISSUER, subject: 'github|x', role: 'viewer' }),
      MANAGE_ONLY,
    );
    assert.throws(() => control.update(analyst, { userId: admin.id, role: 'viewer' }), MANAGE_ONLY);
    assert.throws(
      () => control.mergeMembers(analyst, [{ user_id: 'github|bootstrap' }], { issuer: ISSUER }),
      MANAGE_ONLY,
    );
    assert.throws(
      () => control.update({ ...admin, company: undefined }, { userId: admin.id, role: 'viewer' }),
      MANAGE_ONLY,
      'a personal profile never manages company members',
    );
  });
});

describe('Feature: an administrator sees the merged member list', () => {
  it('Scenario: Given an administrator after mergeMembers with a removed identity, when access is read, then the keys and members match the recorded list', t => {
    const control = createAccessControl({
      directory: directory(t),
      adminSubjects: ['github|bootstrap'],
    });
    const admin = companyUser(1),
      member = companyUser(2),
      gone = companyUser(3);
    control.observe(admin, { issuer: ISSUER, subject: 'github|bootstrap' });
    control.observe(member, { issuer: ISSUER, subject: 'github|member' });
    control.observe(gone, { issuer: ISSUER, subject: 'github|gone' });
    control.assignIdentity(admin, { issuer: ISSUER, subject: 'github|member', role: 'viewer' });
    control.removeIdentity(admin, { issuer: ISSUER, subject: 'github|gone' });
    const merged = control.mergeMembers(
      admin,
      [
        { user_id: 'github|gone', name: 'Gone' },
        { user_id: 'github|member', name: 'Member' },
        { user_id: 'github|bootstrap', name: 'Boss' },
        { user_id: 'github|future', name: 'Future', email: 'future@example.test' },
      ],
      { issuer: ISSUER },
    );
    const current = control.access(admin);
    assert.deepEqual(Object.keys(merged), ['role', 'permissions', 'roles', 'members']);
    assert.deepEqual(Object.keys(current), ['role', 'permissions', 'roles', 'members']);
    assert.equal(current.role, 'administrator');
    assert.equal(current.permissions, PERMISSIONS.administrator);
    assert.equal(current.roles, ROLES);
    assert.deepEqual(current.members, [
      {
        issuer: ISSUER,
        subject: 'github|gone',
        userId: gone.id,
        displayName: 'Gone',
        email: '',
        role: 'viewer',
        blocked: true,
      },
      {
        issuer: ISSUER,
        subject: 'github|member',
        userId: member.id,
        displayName: 'Member',
        email: 'user@example.test',
        role: 'viewer',
      },
      {
        issuer: ISSUER,
        subject: 'github|bootstrap',
        userId: admin.id,
        displayName: 'Boss',
        email: 'user@example.test',
        role: 'administrator',
      },
      {
        issuer: ISSUER,
        subject: 'github|future',
        userId: null,
        displayName: 'Future',
        email: 'future@example.test',
        role: 'analyst',
      },
    ]);
    assert.deepEqual(current, merged);
  });

  it('Scenario: Given 2,000 merged members with saved, legacy and removed entries, when access is read, then the order, roles and blocked flags equal the recorded list', t => {
    const { control, admin, remote, profileForIdentity } = largeCompany(t);
    const merged = control.mergeMembers(admin, remote, { issuer: ISSUER, profileForIdentity });
    const { members } = control.access(admin);
    assert.deepEqual(members, merged.members);
    assert.equal(members.length, 2000);
    assert.deepEqual(
      members.map(member => member.subject),
      remote.map(member => member.user_id),
    );
    const bySubject = new Map(members.map(member => [member.subject, member]));
    assert.deepEqual(bySubject.get('github|r1'), {
      issuer: ISSUER,
      subject: 'github|r1',
      userId: uuid(7001),
      displayName: 'Remote github|r1',
      email: '',
      role: 'viewer',
      blocked: true,
    });
    assert.equal(bySubject.get('github|r0').userId, null);
    assert.equal(members.filter(member => member.blocked).length, 50);
    assert.equal(bySubject.get('github|legacy0').role, 'administrator');
    assert.equal(bySubject.get('github|legacy1').role, 'viewer');
    assert.equal(bySubject.get('github|legacy1').userId, uuid(5001));
    assert.equal(bySubject.get('github|legacy1').email, 'legacy1@example.test');
    assert.equal(bySubject.get('github|m4').role, 'analyst');
    assert.equal(bySubject.get('github|m5').role, 'viewer');
    assert.equal(bySubject.get('github|m3').role, 'administrator');
    assert.equal(bySubject.get('github|m6').userId, uuid(6));
    assert.equal(bySubject.get('github|new1651').role, 'analyst');
    const digest = crypto.createHash('sha256').update(JSON.stringify(members)).digest('hex');
    assert.equal(digest, 'b20fee7c8b7ab35306e59907daf627a60943d667b5c993b1b383232fca216a26');
  });
});
