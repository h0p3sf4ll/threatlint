'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createAccessControl } = require('../lib/rbac.cjs');

const ISSUER = 'https://tenant.example.test/';
const ACME = { slug: 'acme', name: 'Acme', organizationId: 'org_Acme123' };
const uuid = index => `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`;
const companyUser = index => ({
  id: uuid(index),
  displayName: `User ${index}`,
  email: 'user@example.test',
  company: ACME,
});

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-member-index-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }));
  return root;
}

const roles = members =>
  Object.fromEntries(
    members.map(member => [member.subject, `${member.role}${member.blocked ? ' blocked' : ''}`]),
  );

describe('Feature: the member list follows every saved change at once', () => {
  it('Scenario: Given merged members, when a role is assigned, an identity removed, merged again and re-added, then each access() shows the change', t => {
    const control = createAccessControl({
      directory: directory(t),
      adminSubjects: ['github|boss'],
    });
    const admin = companyUser(1),
      member = companyUser(2);
    control.observe(admin, { issuer: ISSUER, subject: 'github|boss' });
    control.observe(member, { issuer: ISSUER, subject: 'github|member' });
    const remote = [
      { user_id: 'github|boss' },
      { user_id: 'github|member' },
      { user_id: 'github|future' },
    ];
    control.mergeMembers(admin, remote, { issuer: ISSUER });
    assert.deepEqual(roles(control.access(admin).members), {
      'github|boss': 'administrator',
      'github|member': 'analyst',
      'github|future': 'analyst',
    });
    control.assignIdentity(admin, { issuer: ISSUER, subject: 'github|future', role: 'viewer' });
    assert.equal(roles(control.access(admin).members)['github|future'], 'viewer');
    control.removeIdentity(admin, { issuer: ISSUER, subject: 'github|member' });
    assert.deepEqual(roles(control.access(admin).members), {
      'github|boss': 'administrator',
      'github|future': 'viewer',
    });
    control.mergeMembers(admin, remote, { issuer: ISSUER });
    assert.equal(roles(control.access(admin).members)['github|member'], 'viewer blocked');
    assert.equal(
      control.access(admin).members.find(item => item.subject === 'github|member').userId,
      member.id,
      'a removed identity keeps its profile binding',
    );
    control.assignIdentity(admin, { issuer: ISSUER, subject: 'github|member', role: 'analyst' });
    assert.equal(roles(control.access(admin).members)['github|member'], 'analyst');
    assert.equal(control.access(member).role, 'analyst');
    control.updateIdentity(admin, {
      issuer: ISSUER,
      subject: 'github|member',
      role: 'administrator',
    });
    assert.equal(roles(control.access(admin).members)['github|member'], 'administrator');
    assert.equal(control.permissionsFor(member).role, 'administrator');
  });
});
