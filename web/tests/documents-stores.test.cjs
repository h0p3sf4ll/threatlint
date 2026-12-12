'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const { createPgDocuments, loadDocumentSnapshot } = require('../lib/data/documents.cjs');
const { createAuth } = require('../lib/web-auth.cjs');
const { createCompanies } = require('../lib/companies.cjs');
const { createOrganizationService } = require('../lib/organization-service.cjs');
const { createAccessControl } = require('../lib/rbac.cjs');
const { createManagementStore } = require('../lib/integration-management.cjs');
const { registerManagementRoutes } = require('../lib/routes/management.cjs');
const { registerGatewayManagement } = require('../lib/management-gateway.cjs');
const { createWebApp } = require('../web-server.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { createDocumentsTable } = require('./helpers/documents-table.cjs');

const ISSUER = 'https://tenant.auth0.test/';
const COMPANY = Object.freeze({ slug: 'acme-team', name: 'Acme', organizationId: 'org_Acme123' });
const COMPANY_HASH = crypto.createHash('sha256').update(COMPANY.organizationId).digest('hex');
const TRACKER = Object.freeze({
  provider: 'github-issues',
  kind: 'tracker',
  name: 'Engineering issues',
  repository: 'example/application',
  token: 'fixture-tracker-token',
});

function temporaryDirectory(t, prefix = 'threatlint-documents-stores-') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  return root;
}

function filesUnder(root) {
  return fs
    .readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile())
    .map(entry =>
      path
        .relative(root, path.join(entry.parentPath ?? entry.path, entry.name))
        .split(path.sep)
        .join('/'),
    )
    .sort();
}

/**
 * A gateway state directory whose documents live in the table fake. start() opens a Postgres adapter
 * over a fresh snapshot, as a gateway start does, so a second start() is a restart.
 */
function database(t) {
  const root = temporaryDirectory(t);
  const table = createDocumentsTable();
  const adapters = [];
  return {
    root,
    table,
    async start() {
      const documents = createPgDocuments({
        db: table,
        root,
        snapshot: await loadDocumentSnapshot(table, { root }),
        log: message => assert.fail(`unexpected document save failure: ${message}`),
      });
      adapters.push(documents);
      return documents;
    },
    flush: () => Promise.all(adapters.map(documents => documents.flush())),
    document: name => table.bodies()[name],
  };
}

function member(company = COMPANY) {
  return {
    id: crypto.randomUUID(),
    displayName: 'Alice',
    email: 'alice@example.test',
    ...(company ? { company } : {}),
  };
}

describe('Feature: each gateway store persists through the documents adapter it is given', () => {
  it('Scenario: Given the identity store on the database, when a session is established and the gateway restarts, then the session still authenticates and no identities.json is written to disk', async t => {
    const db = database(t);
    const auth = createAuth({ directory: db.root, documents: await db.start() });
    const session = auth.establish({
      issuer: ISSUER,
      subject: 'github|alice',
      expiresAt: Date.now() + 60_000,
      email: 'alice@example.test',
    });
    // Read-your-writes: the store's own next read sees the write before it is saved.
    assert.equal(
      auth.authenticate({ headers: { cookie: `threatlint_session=${session.token}` } }).user.id,
      session.user.id,
    );
    await db.flush();
    const saved = db.document('identities.json');
    assert.deepEqual(saved, `${JSON.stringify(JSON.parse(saved), null, 2)}\n`);
    assert.equal(JSON.parse(saved).users[0].subject, 'github|alice');
    assert.equal(saved.includes(session.token), false, 'only the token hash is saved');
    assert.deepEqual(filesUnder(db.root), []);
    const restarted = createAuth({ directory: db.root, documents: await db.start() });
    const cookie = `threatlint_session=${session.token}`;
    assert.equal(restarted.authenticate({ headers: { cookie } }).user.id, session.user.id);
  });

  it('Scenario: Given the organization registry on the database, when an organization is remembered and the gateway restarts, then it is found again', async t => {
    const db = database(t);
    const companies = createCompanies({
      directory: db.root,
      companies: [],
      documents: await db.start(),
    });
    companies.remember(COMPANY);
    await db.flush();
    assert.deepEqual(JSON.parse(db.document('organizations.json')), {
      version: 1,
      companies: [COMPANY],
    });
    const restarted = createCompanies({
      directory: db.root,
      companies: [],
      documents: await db.start(),
    });
    assert.deepEqual(restarted.forOrganization(COMPANY.organizationId), COMPANY);
    assert.deepEqual(filesUnder(db.root), []);
  });

  it('Scenario: Given the organization operation journal on the database, when a creation is journaled and the gateway restarts, then the journaled request is still bound to its name', async t => {
    const db = database(t);
    const management = {
      connections: ['con_Fixture'],
      async listUserOrganizations() {
        return [];
      },
      async getOrganizationByName() {
        throw new Error('stop after the journal entry');
      },
    };
    const open = async () => {
      const documents = await db.start();
      const companies = createCompanies({ directory: db.root, companies: [], documents });
      return createOrganizationService({
        directory: db.root,
        issuer: ISSUER,
        companies,
        management,
        grantCreator: async () => {},
        documents,
      });
    };
    const identity = { issuer: ISSUER, subject: 'github|creator' };
    const idempotencyKey = crypto.randomUUID();
    await assert.rejects(
      (await open()).create(identity, { name: 'Team', idempotencyKey }),
      /stop after the journal entry/,
    );
    await db.flush();
    const journal = JSON.parse(db.document('organization-operations.json'));
    assert.equal(journal.operations.length, 1);
    assert.equal(journal.operations[0].name, 'Team');
    await assert.rejects((await open()).create(identity, { name: 'Other', idempotencyKey }), {
      status: 409,
      message: 'This creation request already belongs to another organization name',
    });
    assert.deepEqual(filesUnder(db.root), []);
  });

  it('Scenario: Given company access on the database, when a member is observed and the gateway restarts, then the role is read back from the scope document and no scope folder is created on disk', async t => {
    const db = database(t);
    const options = { directory: db.root, adminSubjects: [], issuer: ISSUER };
    const access = createAccessControl({ ...options, documents: await db.start() });
    const viewer = member();
    access.observe(viewer, { issuer: ISSUER, subject: 'github|viewer', roles: ['viewer'] });
    await db.flush();
    const name = `management/organizations/${COMPANY_HASH}/access.json`;
    assert.equal(JSON.parse(db.document(name)).members[0].role, 'viewer');
    assert.deepEqual(Object.keys(db.table.bodies()), [name]);
    assert.deepEqual(filesUnder(db.root), []);
    assert.equal(fs.existsSync(path.join(db.root, 'management')), false);
    const restarted = createAccessControl({ ...options, documents: await db.start() });
    assert.equal(restarted.permissionsFor(viewer).role, 'viewer');
  });

  it('Scenario: Given an integration registry on the database, when a connection with a token is saved and the store restarts, then the token decrypts, the database holds only its ciphertext, and the key stays a private file', async t => {
    const db = database(t);
    const scope = path.join(db.root, 'management', 'organizations', COMPANY_HASH);
    const store = createManagementStore(scope, { documents: await db.start() });
    const id = store.transaction(() => store.upsert(TRACKER)).id;
    await db.flush();
    const name = `management/organizations/${COMPANY_HASH}/integration-management.json`;
    const saved = db.document(name);
    assert.equal(saved, JSON.stringify(JSON.parse(saved), null, 2), 'pretty, no trailing newline');
    assert.equal(saved.includes(TRACKER.token), false);
    assert.equal(typeof JSON.parse(saved).connections[0].encryptedToken, 'string');
    assert.deepEqual(filesUnder(db.root), [
      `management/organizations/${COMPANY_HASH}/integration-management.key`,
    ]);
    const key = fs.readFileSync(path.join(scope, 'integration-management.key'));
    assert.equal(
      Object.values(db.table.bodies()).some(body => body.includes(key.toString('base64'))),
      false,
    );
    if (process.platform !== 'win32')
      assert.equal(fs.statSync(path.join(scope, 'integration-management.key')).mode & 0o777, 0o600);
    const restarted = createManagementStore(scope, { documents: await db.start() });
    assert.equal(restarted.connection(id, { kind: 'tracker' }).token, TRACKER.token);
  });

  it('Scenario: Given an integration registry in the database whose key file is missing, when the store opens, then it is refused and no new key is made', async t => {
    const db = database(t);
    const scope = path.join(db.root, 'management', 'personal', crypto.randomUUID());
    const store = createManagementStore(scope, { documents: await db.start() });
    store.transaction(() => store.upsert(TRACKER));
    await db.flush();
    fs.rmSync(path.join(scope, 'integration-management.key'));
    const documents = await db.start();
    assert.throws(
      () => createManagementStore(scope, { documents }),
      /The integration encryption key is unavailable; existing data was preserved/,
    );
    assert.equal(fs.existsSync(path.join(scope, 'integration-management.key')), false);
  });

  it('Scenario: Given a corrupt document in the database, when its store opens, then it is refused with the store message and the row is left as it was', async t => {
    const db = database(t);
    db.table.rows.set('identities.json', { version: 4, body: 'not json' });
    db.table.rows.set('organizations.json', { version: 1, body: '{"version":9}' });
    db.table.rows.set('organization-operations.json', { version: 1, body: '[]' });
    db.table.rows.set(`management/organizations/${COMPANY_HASH}/access.json`, {
      version: 1,
      body: '{',
    });
    const documents = await db.start();
    assert.throws(
      () => createAuth({ directory: db.root, documents }),
      /The identity store could not be read; original data was preserved/,
    );
    assert.throws(
      () => createCompanies({ directory: db.root, companies: [], documents }),
      /The organization registry could not be read; original data was preserved/,
    );
    assert.throws(
      () =>
        createOrganizationService({
          directory: db.root,
          issuer: ISSUER,
          companies: createCompanies({ companies: [] }),
          documents,
        }),
      /The organization operation store could not be read; original data was preserved/,
    );
    const access = createAccessControl({
      directory: db.root,
      adminSubjects: [],
      issuer: ISSUER,
      documents,
    });
    assert.throws(
      () => access.permissionsFor(member()),
      /The access-control store could not be read; original data was preserved/,
    );
    assert.equal(db.document('identities.json'), 'not json');
    assert.equal(db.table.rows.get('identities.json').version, 4);
  });

  it('Scenario: Given the management routes with a documents adapter, when per-scope stores are opened, then each scope persists through it under its own name', async t => {
    const db = database(t);
    const documents = await db.start();
    const routes = registerManagementRoutes(express(), {
      scopeDirectory: req => path.join(db.root, 'management', 'personal', req.scope),
      documents,
    });
    const first = await routes.storeFor({ scope: 'p1' });
    const second = await routes.storeFor({ scope: 'p2' });
    first.transaction(() => first.upsert(TRACKER));
    second.transaction(() => second.upsert({ ...TRACKER, name: 'Second' }));
    assert.equal(await routes.storeFor({ scope: 'p1' }), first);
    await db.flush();
    assert.deepEqual(Object.keys(db.table.bodies()).sort(), [
      'management/personal/p1/integration-management.json',
      'management/personal/p2/integration-management.json',
    ]);
    assert.equal(
      JSON.parse(db.document('management/personal/p2/integration-management.json')).connections[0]
        .name,
      'Second',
    );
  });

  it('Scenario: Given the gateway management mount with a documents adapter, when a scope store is opened, then the adapter reaches it', async t => {
    const db = database(t);
    const documents = await db.start();
    const routes = registerGatewayManagement(express(), {
      scopeDirectory: () => path.join(db.root, 'management', 'organizations', COMPANY_HASH),
      userForRequest: () => ({ id: 'member-1' }),
      workers: { acquire: async () => assert.fail('no worker call is expected') },
      documents,
    });
    const store = await routes.storeFor({});
    store.transaction(() => store.upsert(TRACKER));
    await db.flush();
    assert.ok(db.document(`management/organizations/${COMPANY_HASH}/integration-management.json`));
  });
});

describe('Feature: the web gateway hands one documents adapter to every gateway store', () => {
  it('Scenario: Given createWebApp with a documents adapter, when it starts, signs a member in and closes, then every gateway document goes through the adapter and close saves them', async t => {
    const db = database(t);
    const documents = await db.start();
    const reads = [];
    const recorded = {
      kind: documents.kind,
      read: (file, options) => {
        reads.push(path.relative(db.root, file).split(path.sep).join('/'));
        return documents.read(file, options);
      },
      write: (file, text, options) => documents.write(file, text, options),
      flush: () => documents.flush(),
      status: () => documents.status(),
    };
    const provider = createAuth0Fixture();
    const web = createWebApp({
      directory: db.root,
      origin: 'http://127.0.0.1:9',
      mode: 'process',
      auth0: provider.configuration,
      auth0Fetch: provider.fetch,
      companies: [],
      documents: recorded,
    });
    let closed = false;
    t.after(() => (closed ? undefined : web.close()));
    assert.deepEqual(reads.sort(), [
      'identities.json',
      'organization-operations.json',
      'organizations.json',
    ]);
    const session = web.auth.establish({
      issuer: ISSUER,
      subject: 'github|alice',
      expiresAt: Date.now() + 60_000,
    });
    web.access.observe(
      { ...session.user, company: COMPANY },
      { issuer: ISSUER, subject: 'github|alice' },
    );
    await web.close();
    closed = true;
    assert.equal(documents.status().pending, 0, 'close() saved every document');
    assert.equal(JSON.parse(db.document('identities.json')).users[0].subject, 'github|alice');
    assert.ok(db.document(`management/organizations/${COMPANY_HASH}/access.json`));
    // No gateway document was written to disk as a file.
    assert.equal(
      filesUnder(db.root).some(file => file.endsWith('.json')),
      false,
    );
  });
});

describe('Feature: without an adapter the stores keep their files byte for byte', () => {
  it('Scenario: Given every gateway store on disk, when each is written, then each file is its JSON pretty-printed, with a trailing newline except the integration registry', async t => {
    const root = temporaryDirectory(t);
    const auth = createAuth({ directory: root });
    auth.establish({ issuer: ISSUER, subject: 'github|alice', expiresAt: Date.now() + 60_000 });
    const companies = createCompanies({ directory: root, companies: [] });
    companies.remember(COMPANY);
    const access = createAccessControl({ directory: root, adminSubjects: [], issuer: ISSUER });
    access.observe(member(), { issuer: ISSUER, subject: 'github|bob' });
    const organizations = createOrganizationService({
      directory: root,
      issuer: ISSUER,
      companies,
      management: {
        connections: ['con_Fixture'],
        listUserOrganizations: async () => [],
        getOrganizationByName: async () => {
          throw new Error('stop after the journal entry');
        },
      },
      grantCreator: async () => {},
    });
    await assert.rejects(
      organizations.create(
        { issuer: ISSUER, subject: 'github|creator' },
        { name: 'Team', idempotencyKey: crypto.randomUUID() },
      ),
      /stop after the journal entry/,
    );
    const scope = path.join(root, 'management', 'organizations', COMPANY_HASH);
    const store = createManagementStore(scope);
    store.transaction(() => store.upsert(TRACKER));
    for (const [name, newline] of [
      ['identities.json', '\n'],
      ['organizations.json', '\n'],
      ['organization-operations.json', '\n'],
      [`management/organizations/${COMPANY_HASH}/access.json`, '\n'],
      [`management/organizations/${COMPANY_HASH}/integration-management.json`, ''],
    ]) {
      const text = fs.readFileSync(path.join(root, ...name.split('/')), 'utf8');
      assert.equal(text, `${JSON.stringify(JSON.parse(text), null, 2)}${newline}`, name);
    }
    if (process.platform !== 'win32')
      assert.equal(fs.statSync(scope).mode & 0o777, 0o700, 'scope folders stay private');
  });
});
