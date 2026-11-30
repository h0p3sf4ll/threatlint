'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createAccessControl, PERMISSIONS } = require('../lib/rbac.cjs');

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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-permissions-for-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }));
  return root;
}

describe('Feature: permissionsFor answers a permission check without the member list', () => {
  it('Scenario: Given a personal user, when permissionsFor is called, then it returns the administrator permissions and touches no store', t => {
    const root = directory(t);
    const control = createAccessControl({ directory: root, adminSubjects: [] });
    const result = control.permissionsFor({ id: uuid(1), displayName: 'Owner', email: '' });
    assert.deepEqual(result, { role: 'administrator', permissions: PERMISSIONS.administrator });
    assert.equal(result.permissions, PERMISSIONS.administrator);
    assert.deepEqual(fs.readdirSync(root), []);
  });

  it('Scenario: Given a removed company member, when permissionsFor is called, then it throws 403 "Company membership was removed" exactly like access()', t => {
    const control = createAccessControl({
      directory: directory(t),
      adminSubjects: ['github|boss'],
    });
    const admin = companyUser(1),
      member = companyUser(2);
    control.observe(admin, { issuer: ISSUER, subject: 'github|boss' });
    control.observe(member, { issuer: ISSUER, subject: 'github|member' });
    control.removeIdentity(admin, { issuer: ISSUER, subject: 'github|member' });
    const removed = { status: 403, message: 'Company membership was removed' };
    assert.throws(() => control.access(member), removed);
    assert.throws(() => control.permissionsFor(member), removed);
  });

  it('Scenario: Given a corrupt access store, when permissionsFor is called, then it throws the store error and keeps the data', t => {
    const root = directory(t);
    const control = createAccessControl({ directory: root, adminSubjects: [] });
    const member = companyUser(2);
    const file = path.join(control.scopeDirectory(member), 'access.json');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, '{"version": 9}');
    assert.throws(() => control.permissionsFor(member), {
      message: 'The access-control store could not be read; original data was preserved',
    });
    assert.equal(fs.readFileSync(file, 'utf8'), '{"version": 9}');
  });

  it('Scenario: Given an administrator with 2,000 merged members, when permissionsFor is called, then it equals the role and permissions of access() and has no members', t => {
    const control = createAccessControl({
      directory: directory(t),
      adminSubjects: ['github|boss'],
    });
    const admin = companyUser(1),
      viewer = companyUser(2);
    control.observe(admin, { issuer: ISSUER, subject: 'github|boss' });
    control.observe(viewer, { issuer: ISSUER, subject: 'github|viewer' });
    control.assignIdentity(admin, { issuer: ISSUER, subject: 'github|viewer', role: 'viewer' });
    const remote = [{ user_id: 'github|boss' }, { user_id: 'github|viewer' }];
    for (let index = 0; index < 1998; index++) remote.push({ user_id: `github|member${index}` });
    control.mergeMembers(admin, remote, { issuer: ISSUER });
    const full = control.access(admin);
    assert.equal(full.members.length, 2000);
    const narrow = control.permissionsFor(admin);
    assert.deepEqual(Object.keys(narrow), ['role', 'permissions']);
    assert.deepEqual(narrow, { role: full.role, permissions: full.permissions });
    assert.deepEqual(control.permissionsFor(viewer), {
      role: 'viewer',
      permissions: PERMISSIONS.viewer,
    });
  });

  it('Scenario: Given a company user with an invalid profile id, when permissionsFor is called, then it throws 401 "A verified profile is required"', t => {
    const control = createAccessControl({ directory: directory(t), adminSubjects: [] });
    assert.throws(() => control.permissionsFor({ id: 'not-a-uuid', company: ACME }), {
      status: 401,
      message: 'A verified profile is required',
    });
  });
});
