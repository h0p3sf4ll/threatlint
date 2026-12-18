'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createAuth, sessionCookie, clearCookie, ANONYMOUS_ISSUER } = require('../lib/web-auth.cjs');
const { createCompanies } = require('../lib/companies.cjs');

const ISSUER = 'https://tenant.example.auth0.com/';
const request = token => ({ headers: { cookie: `unrelated=1; threatlint_session=${token}` } });
function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-auth-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function identity(fields = {}) {
  return {
    issuer: ISSUER,
    subject: 'oauth2|example|user-123',
    email: 'Alice@Example.test',
    displayName: ' Alice ',
    expiresAt: Date.now() + 3600000,
    ...fields,
  };
}

it('revokes all sessions of one exact organization identity while preserving personal and other profiles', t => {
  const root = directory(t);
  let auth = createAuth({ directory: root });
  const company = { slug: 'acme', name: 'Acme', organizationId: 'org_Acme' };
  const first = auth.establish(identity({ company })),
    second = auth.establish(identity({ company }));
  const personal = auth.establish(identity()),
    other = auth.establish(identity({ subject: 'github|other', company }));
  assert.deepEqual(auth.identity(first.user.id), { issuer: ISSUER, subject: identity().subject });
  assert.equal(
    auth.profile({ issuer: ISSUER, subject: identity().subject, organizationId: 'org_Acme' }).id,
    first.user.id,
  );
  assert.equal(auth.identity('missing'), null);
  auth.revoke({ issuer: ISSUER, subject: identity().subject, organizationId: 'org_Acme' });
  auth = createAuth({ directory: root });
  assert.equal(auth.authenticate(request(first.token)), null);
  assert.equal(auth.authenticate(request(second.token)), null);
  assert.equal(auth.authenticate(request(personal.token)).user.id, personal.user.id);
  assert.equal(auth.authenticate(request(other.token)).user.id, other.user.id);
  assert.equal(
    auth.profile({ issuer: ISSUER, subject: identity().subject, organizationId: 'org_Acme' }).id,
    first.user.id,
    'revocation preserves profile data and UUID',
  );
});

it('restores a stable issuer/subject profile without persisting provider or session tokens', t => {
  const root = directory(t),
    auth = createAuth({ directory: root });
  assert.deepEqual(Object.keys(auth).sort(), [
    'authenticate',
    'establish',
    'establishAnonymous',
    'identity',
    'logout',
    'profile',
    'revoke',
  ]);
  const first = auth.establish(
    identity({
      accessToken: 'unpersisted-oidc-access-token',
      idToken: 'unpersisted-oidc-id-token',
    }),
  );
  assert.deepEqual(Object.keys(first.user).sort(), ['displayName', 'email', 'id']);
  assert.equal(first.user.email, 'alice@example.test');
  assert.equal(first.user.displayName, 'Alice');
  const profile = path.join(root, 'profiles', first.user.id);
  fs.mkdirSync(profile, { recursive: true });
  fs.writeFileSync(path.join(profile, 'settings.json'), '{"provider":"fixture"}');
  const filename = path.join(root, 'identities.json'),
    contents = fs.readFileSync(filename, 'utf8'),
    saved = JSON.parse(contents);
  assert.equal(saved.version, 3);
  assert.equal(saved.users[0].issuer, ISSUER);
  assert.equal(saved.users[0].subject, 'oauth2|example|user-123');
  assert.equal(contents.includes(first.token), false);
  assert.doesNotMatch(contents, /unpersisted-oidc|password|salt|accessToken|idToken|refreshToken/);
  assert.deepEqual(Object.keys(saved.users[0]).sort(), [
    'displayName',
    'email',
    'id',
    'issuer',
    'subject',
  ]);
  if (process.platform !== 'win32') assert.equal(fs.statSync(filename).mode & 0o777, 0o600);
  const restored = createAuth({ directory: root });
  assert.deepEqual(restored.authenticate(request(first.token)).user, first.user);
  const next = restored.establish(
    identity({ email: 'renamed@example.test', displayName: 'New Name' }),
  );
  assert.equal(next.user.id, first.user.id);
  assert.notEqual(next.token, first.token);
  assert.equal(
    fs.readFileSync(path.join(root, 'profiles', next.user.id, 'settings.json'), 'utf8'),
    '{"provider":"fixture"}',
  );
  assert.equal(JSON.parse(fs.readFileSync(filename, 'utf8')).users.length, 1);
});

it('never links profiles by matching email and keeps subjects case-sensitive and issuers exact', t => {
  const auth = createAuth({ directory: directory(t) });
  const profiles = [
    auth.establish(identity()),
    auth.establish(identity({ subject: 'github|user-123' })),
    auth.establish(identity({ subject: 'apple|user-123' })),
    auth.establish(identity({ subject: 'oauth2|example|User-123' })),
    auth.establish(identity({ issuer: 'https://other.example.auth0.com/' })),
  ];
  assert.equal(new Set(profiles.map(item => item.user.id)).size, profiles.length);
  assert.equal(new Set(profiles.map(item => item.user.email)).size, 1);
  assert.equal(auth.establish(identity()).user.id, profiles[0].user.id);
  assert.equal(
    auth.establish(identity({ subject: 'github|user-123', email: 'changed@example.test' })).user.id,
    profiles[1].user.id,
  );
});

it('accepts supported human identities and rejects database, passwordless and machine subjects', t => {
  const root = directory(t),
    auth = createAuth({ directory: root });
  for (const strategy of ['apple', 'github', 'waad', 'ad', 'adfs', 'samlp', 'oidc', 'oauth2']) {
    const profile = auth.establish(
      identity({ subject: `${strategy}|fixture`, email: undefined, displayName: undefined }),
    );
    assert.equal(profile.user.email, '');
    assert.equal(profile.user.displayName, 'Threatlint user');
  }
  const before = fs.readFileSync(path.join(root, 'identities.json'), 'utf8');
  for (const subject of [
    'google-oauth2|removed-provider',
    'auth0|local',
    'email|passwordless',
    'sms|123',
    'anonymous|123',
    'M2M|123',
    'client-credentials|123',
    'machine@clients',
    'oauth2|machine@clients',
    'github|',
    'github|user\nforged',
    'github|' + 'a'.repeat(1024),
  ]) {
    assert.throws(
      () => auth.establish(identity({ subject })),
      error => error.status === 401,
      subject,
    );
  }
  assert.equal(fs.readFileSync(path.join(root, 'identities.json'), 'utf8'), before);
});

it('bounds display metadata and rejects malformed or expired verified identity metadata', t => {
  const auth = createAuth({ directory: directory(t) });
  const profile = auth.establish(identity({ displayName: `  Alice\n\t${'x'.repeat(90)} ` }));
  assert.equal(profile.user.displayName.length, 80);
  assert.doesNotMatch(profile.user.displayName, /[\x00-\x1f\x7f]/);
  assert.equal(
    auth.establish(identity({ displayName: undefined, email: undefined })).user.displayName,
    profile.user.displayName,
  );
  for (const fields of [
    { issuer: 'http://tenant.example/' },
    { issuer: 'https://name:secret@tenant.example/' },
    { issuer: 'https://tenant.example/?secret=1' },
    { issuer: ' https://tenant.example/' },
    { email: 'invalid' },
    { email: 'a'.repeat(255) + '@example.test' },
    { email: {} },
    { displayName: {} },
    { expiresAt: 0 },
    { expiresAt: Date.now() - 1 },
    { expiresAt: Infinity },
    { expiresAt: '1234567890' },
  ]) {
    assert.throws(
      () => auth.establish(identity(fields)),
      error => error.status === 401,
    );
  }
});

it('bounds session expiry by verified identity expiry and local TTL and persists expiry/logout', t => {
  const root = directory(t);
  let current = 1700000000000;
  const options = { directory: root, sessionTtlMs: 2000, now: () => current },
    auth = createAuth(options);
  const first = auth.establish(identity({ expiresAt: current + 5000 })),
    second = auth.establish(identity({ expiresAt: current + 1000 }));
  assert.equal(first.expiresAt, current + 2000);
  assert.equal(second.expiresAt, current + 1000);
  auth.logout(request(first.token));
  const restored = createAuth(options);
  assert.equal(restored.authenticate(request(first.token)), null);
  assert.ok(restored.authenticate(request(second.token)));
  current += 1000;
  assert.equal(restored.authenticate(request(second.token)), null);
  assert.equal(createAuth(options).authenticate(request(second.token)), null);
});

it('limits active sessions per profile and rejects forged or ambiguous cookies', t => {
  const auth = createAuth({ directory: directory(t) });
  const sessions = Array.from({ length: 21 }, () => auth.establish(identity()));
  assert.equal(auth.authenticate(request(sessions[0].token)), null);
  assert.ok(auth.authenticate(request(sessions[1].token)));
  for (const req of [
    {},
    request('a'.repeat(43)),
    request('../identities.json'),
    {
      headers: {
        cookie: `threatlint_session=${sessions[20].token}; threatlint_session=${sessions[20].token}`,
      },
    },
  ])
    assert.equal(auth.authenticate(req), null);
});

it('keeps desktop app sessions bearer-only and browser sessions cookie-only, refuses both together, and signs a desktop session out by its bearer', t => {
  const root = directory(t);
  const current = 1700000000000;
  const options = { directory: root, sessionTtlMs: 2000, now: () => current };
  const auth = createAuth(options);
  const bearer = token => ({ headers: { authorization: `Bearer ${token}` } });
  const web = auth.establish(identity()),
    desktop = auth.establish(identity({ expiresAt: current + 1000 }), { kind: 'desktop' });
  assert.equal(desktop.user.id, web.user.id, 'one profile for both clients');
  assert.equal(desktop.expiresAt, current + 1000, 'bounded by the access token expiry');
  const restored = createAuth(options);
  assert.deepEqual(restored.authenticate(bearer(desktop.token)), {
    user: desktop.user,
    tokenHash: crypto.createHash('sha256').update(desktop.token).digest('hex'),
    expiresAt: desktop.expiresAt,
    kind: 'desktop',
  });
  assert.equal(Object.hasOwn(restored.authenticate(request(web.token)), 'kind'), false);
  for (const [name, req] of [
    ['a desktop token as a cookie', request(desktop.token)],
    ['a browser token as a bearer', bearer(web.token)],
    [
      'a bearer and a cookie together',
      { headers: { ...bearer(desktop.token).headers, cookie: 'unrelated=1' } },
    ],
    ['a lowercase scheme', { headers: { authorization: `bearer ${desktop.token}` } }],
    ['a bearer with a trailing value', bearer(`${desktop.token} x`)],
  ])
    assert.equal(restored.authenticate(req), null, name);
  // An Auth0 access token in Authorization (a sign-in exchange) leaves the cookie session usable.
  assert.ok(
    restored.authenticate({
      headers: { ...request(web.token).headers, authorization: 'Bearer a.b.c' },
    }),
  );
  restored.logout(request(desktop.token));
  restored.logout(bearer(web.token));
  assert.ok(restored.authenticate(bearer(desktop.token)), 'a token of the other kind ends nothing');
  assert.ok(restored.authenticate(request(web.token)));
  restored.logout(bearer(desktop.token));
  assert.equal(createAuth(options).authenticate(bearer(desktop.token)), null);
  assert.ok(createAuth(options).authenticate(request(web.token)));
  assert.throws(() => restored.establish(identity(), { kind: 'cookie' }), /verified federated/);
  const file = path.join(root, 'identities.json');
  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  for (const kind of ['web', 7, null]) {
    fs.writeFileSync(
      file,
      JSON.stringify({ ...saved, sessions: saved.sessions.map(item => ({ ...item, kind })) }),
    );
    assert.throws(() => createAuth(options), /original data was preserved/, String(kind));
  }
});

it('ignores legacy local accounts/cookies without touching their profiles or linking a matching email', t => {
  const root = directory(t),
    legacyId = '00000000-0000-4000-8000-000000000001',
    oldToken = 'a'.repeat(43);
  const legacy = JSON.stringify({
    version: 1,
    users: [{ id: legacyId, email: 'alice@example.test', passwordHash: 'legacy-value' }],
    sessions: [{ token: oldToken, userId: legacyId }],
  });
  fs.writeFileSync(path.join(root, 'accounts.json'), legacy);
  const oldProfile = path.join(root, 'profiles', legacyId);
  fs.mkdirSync(oldProfile, { recursive: true });
  fs.writeFileSync(path.join(oldProfile, 'settings.json'), 'untouched local settings');
  const auth = createAuth({ directory: root });
  assert.equal(auth.authenticate(request(oldToken)), null);
  assert.equal(Object.hasOwn(auth, 'register'), false);
  assert.equal(Object.hasOwn(auth, 'login'), false);
  const federated = auth.establish(identity());
  assert.notEqual(federated.user.id, legacyId);
  assert.equal(fs.readFileSync(path.join(root, 'accounts.json'), 'utf8'), legacy);
  assert.equal(
    fs.readFileSync(path.join(oldProfile, 'settings.json'), 'utf8'),
    'untouched local settings',
  );
});

it('fails closed on corrupt federated state and sets secure HTTP-only cookies', t => {
  const root = directory(t),
    file = path.join(root, 'identities.json');
  fs.writeFileSync(file, '{ broken private contents');
  assert.throws(() => createAuth({ directory: root }), /original data was preserved/);
  assert.equal(fs.readFileSync(file, 'utf8'), '{ broken private contents');
  const value = { token: 'a'.repeat(43), expiresAt: 1700000000000 };
  assert.match(sessionCookie(value), /Path=\/; HttpOnly; SameSite=Lax; Secure; Expires=/);
  assert.doesNotMatch(sessionCookie(value, { secure: false }), /Secure/);
  assert.match(clearCookie(), /HttpOnly; SameSite=Lax; Secure; Max-Age=0/);
  assert.throws(() => sessionCookie({ token: '\r\ninjected=1' }), /valid session/);
});

it('gives the same verified person separate personal and company profiles, scoped by immutable organization IDs', t => {
  const root = directory(t),
    auth = createAuth({ directory: root });
  const registry = createCompanies({
    companies: [
      { slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme' },
      { slug: 'example', name: 'Example', auth0OrganizationId: 'org_Example' },
    ],
  });
  const personal = auth.establish(identity());
  const acme = auth.establish(identity({ company: registry.get('acme') }));
  const example = auth.establish(identity({ company: registry.get('example') }));
  assert.equal(new Set([personal.user.id, acme.user.id, example.user.id]).size, 3);
  assert.equal(Object.hasOwn(personal.user, 'company'), false);
  assert.deepEqual(acme.user.company, { slug: 'acme', name: 'Acme', organizationId: 'org_Acme' });
  assert.equal(auth.authenticate(request(acme.token)).user.company.organizationId, 'org_Acme');
  assert.equal(
    auth.authenticate(request(example.token)).user.company.organizationId,
    'org_Example',
  );
  auth.logout(request(acme.token));
  assert.equal(auth.authenticate(request(acme.token)), null);
  assert.ok(auth.authenticate(request(example.token)));
  assert.ok(auth.authenticate(request(personal.token)));
  const changed = auth.establish(
    identity({
      company: { slug: 'acme-renamed', name: 'Acme Renamed', organizationId: 'org_Acme' },
    }),
  );
  assert.equal(changed.user.id, acme.user.id);
  assert.equal(changed.user.company.slug, 'acme-renamed');
  const restored = createAuth({ directory: root });
  assert.equal(
    restored.establish(identity({ company: changed.user.company })).user.id,
    acme.user.id,
  );
  assert.equal(restored.establish(identity()).user.id, personal.user.id);
});

it('preserves version 2 personal UUIDs, sessions and settings when upgrading the identity store', t => {
  const root = directory(t),
    first = createAuth({ directory: root }).establish(identity());
  const filename = path.join(root, 'identities.json'),
    version2 = JSON.parse(fs.readFileSync(filename, 'utf8'));
  version2.version = 2;
  fs.writeFileSync(filename, JSON.stringify(version2));
  const profile = path.join(root, 'profiles', first.user.id);
  fs.mkdirSync(profile, { recursive: true });
  fs.writeFileSync(path.join(profile, 'settings.json'), 'existing personal settings');
  const restored = createAuth({ directory: root });
  assert.equal(restored.authenticate(request(first.token)).user.id, first.user.id);
  assert.equal(Object.hasOwn(restored.authenticate(request(first.token)).user, 'company'), false);
  const company = restored.establish(
    identity({ company: { slug: 'acme', name: 'Acme', organizationId: 'org_Acme' } }),
  );
  assert.notEqual(company.user.id, first.user.id);
  assert.equal(restored.establish(identity()).user.id, first.user.id);
  assert.equal(JSON.parse(fs.readFileSync(filename, 'utf8')).version, 3);
  assert.equal(
    fs.readFileSync(path.join(profile, 'settings.json'), 'utf8'),
    'existing personal settings',
  );
});

it('does not infer company membership from client-shaped org fields and rejects corrupt company metadata', t => {
  const root = directory(t),
    auth = createAuth({ directory: root }),
    personal = auth.establish(identity());
  const untrusted = auth.establish(
    identity({ org_id: 'org_Attacker', organizationId: 'org_Attacker', slug: 'attacker' }),
  );
  assert.equal(untrusted.user.id, personal.user.id);
  assert.equal(Object.hasOwn(untrusted.user, 'company'), false);
  for (const company of [
    null,
    'acme',
    { slug: 'acme', name: 'Acme' },
    { slug: '../acme', name: 'Acme', organizationId: 'org_Acme' },
    { slug: 'acme', name: 'Acme', organizationId: 'org_Acme', accessToken: 'forged' },
  ]) {
    assert.throws(
      () => auth.establish(identity({ company })),
      error => error.status === 401,
    );
  }
  auth.establish(identity({ company: { slug: 'acme', name: 'Acme', organizationId: 'org_Acme' } }));
  const filename = path.join(root, 'identities.json'),
    stored = JSON.parse(fs.readFileSync(filename, 'utf8'));
  stored.users.find(user => user.company).company.organizationId = '../invalid';
  const corrupt = JSON.stringify(stored);
  fs.writeFileSync(filename, corrupt);
  assert.throws(() => createAuth({ directory: root }), /original data was preserved/);
  assert.equal(fs.readFileSync(filename, 'utf8'), corrupt);
});

it('a saved Google account still loads but its session ends, it cannot sign in again, and it can be revoked', t => {
  const root = directory(t);
  const token = crypto.randomBytes(32).toString('base64url');
  const google = {
    id: crypto.randomUUID(),
    issuer: ISSUER,
    subject: 'google-oauth2|legacy',
    email: 'legacy@example.test',
    displayName: 'Legacy',
    company: { slug: 'acme', name: 'Acme', organizationId: 'org_Acme' },
  };
  fs.writeFileSync(
    path.join(root, 'identities.json'),
    JSON.stringify({
      version: 3,
      users: [google],
      sessions: [
        {
          tokenHash: crypto.createHash('sha256').update(token).digest('hex'),
          userId: google.id,
          expiresAt: Date.now() + 3600000,
        },
      ],
    }),
  );
  const auth = createAuth({ directory: root });
  assert.equal(auth.authenticate(request(token)), null);
  assert.throws(
    () => auth.establish(identity({ subject: google.subject })),
    error => error.status === 401,
  );
  const current = auth.establish(identity());
  assert.equal(auth.authenticate(request(current.token)).user.id, current.user.id);
  assert.notEqual(current.user.id, google.id);
  auth.revoke({ issuer: ISSUER, subject: google.subject, organizationId: 'org_Acme' });
  const saved = JSON.parse(fs.readFileSync(path.join(root, 'identities.json'), 'utf8'));
  assert.equal(
    saved.sessions.some(session => session.userId === google.id),
    false,
  );
  assert.equal(
    createAuth({ directory: root }).authenticate(request(current.token)).user.id,
    current.user.id,
  );
});

it('opens anonymous personal workspaces that end with their session, are capped, and are pruned once unreachable', t => {
  const root = directory(t);
  let clock = Date.now();
  const auth = createAuth({ directory: root, now: () => clock });
  const first = auth.establishAnonymous({ ttlMs: 60_000, limit: 2 });
  assert.equal(first.user.anonymous, true);
  assert.equal(first.user.email, '');
  assert.equal(first.user.displayName, 'Anonymous user');
  assert.equal(first.user.company, undefined);
  assert.equal(first.expiresAt, clock + 60_000);
  assert.equal(auth.authenticate(request(first.token)).user.id, first.user.id);
  assert.equal(auth.identity(first.user.id).issuer, ANONYMOUS_ISSUER);
  assert.match(auth.identity(first.user.id).subject, /^anonymous\|[0-9a-f-]{36}$/);
  const second = auth.establishAnonymous({ ttlMs: 60_000, limit: 2 });
  assert.notEqual(second.user.id, first.user.id);
  assert.throws(
    () => auth.establishAnonymous({ ttlMs: 60_000, limit: 2 }),
    error => error.status === 503 && /at capacity/.test(error.message),
  );
  // A real account is never counted against the anonymous cap.
  assert.equal(auth.establish(identity()).user.anonymous, undefined);
  clock += 60_001;
  assert.equal(auth.authenticate(request(first.token)), null);
  const third = auth.establishAnonymous({ ttlMs: 60_000, limit: 2 });
  const saved = JSON.parse(fs.readFileSync(path.join(root, 'identities.json'), 'utf8'));
  assert.deepEqual(
    saved.users.filter(user => user.issuer === ANONYMOUS_ISSUER).map(user => user.id),
    [third.user.id],
    'expired anonymous workspaces are dropped',
  );
  assert.equal(saved.users.filter(user => user.issuer === ISSUER).length, 1);
  const reloaded = createAuth({ directory: root, now: () => clock });
  assert.equal(reloaded.authenticate(request(third.token)).user.anonymous, true);
});

it('never lets a verified identity claim the anonymous issuer or subject, and refuses an anonymous company profile', t => {
  const root = directory(t);
  const auth = createAuth({ directory: root });
  for (const fields of [
    { issuer: ANONYMOUS_ISSUER },
    { issuer: ANONYMOUS_ISSUER, subject: `anonymous|${crypto.randomUUID()}` },
    { subject: `anonymous|${crypto.randomUUID()}` },
  ])
    assert.throws(
      () => auth.establish(identity(fields)),
      error => error.status === 401,
    );
  const company = { slug: 'acme', name: 'Acme', organizationId: 'org_Acme' };
  fs.writeFileSync(
    path.join(root, 'identities.json'),
    JSON.stringify({
      version: 3,
      users: [
        {
          id: crypto.randomUUID(),
          issuer: ANONYMOUS_ISSUER,
          subject: `anonymous|${crypto.randomUUID()}`,
          email: '',
          displayName: 'Anonymous user',
          company,
        },
      ],
      sessions: [],
    }),
  );
  assert.throws(() => createAuth({ directory: root }), /identity store could not be read/);
});
