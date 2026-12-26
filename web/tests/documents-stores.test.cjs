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
const { createManagementFixture } = require('./helpers/auth0-management.cjs');
const { createMailFixture } = require('./helpers/mailer.cjs');
const { createDocumentsTable } = require('./helpers/documents-table.cjs');
const { recordsFake } = require('./helpers/organization-records.cjs');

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
        records: recordsFake(),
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
    assert.deepEqual(filesUnder(db.root), [`management/organizations/${COMPANY_HASH}/secrets.key`]);
    const key = fs.readFileSync(path.join(scope, 'secrets.key'));
    assert.equal(
      Object.values(db.table.bodies()).some(body => body.includes(key.toString('base64'))),
      false,
    );
    if (process.platform !== 'win32')
      assert.equal(fs.statSync(path.join(scope, 'secrets.key')).mode & 0o777, 0o600);
    const restarted = createManagementStore(scope, { documents: await db.start() });
    assert.equal(restarted.connection(id, { kind: 'tracker' }).token, TRACKER.token);
  });

  it('Scenario: Given an integration registry in the database whose key file is missing, when the store opens, then it is refused and no new key is made', async t => {
    const db = database(t);
    const scope = path.join(db.root, 'management', 'personal', crypto.randomUUID());
    const store = createManagementStore(scope, { documents: await db.start() });
    store.transaction(() => store.upsert(TRACKER));
    await db.flush();
    fs.rmSync(path.join(scope, 'secrets.key'));
    const documents = await db.start();
    assert.throws(
      () => createManagementStore(scope, { documents }),
      /The Threatlint secrets key \(secrets\.key\) is missing; saved secrets were preserved/,
    );
    assert.equal(fs.existsSync(path.join(scope, 'secrets.key')), false);
  });

  it('Scenario: Given an older registry in the database and its integration-management.key on disk, when the store opens, then it re-seals the registry and retires the old key only once the database holds it', async t => {
    const db = database(t);
    const scope = path.join(db.root, 'management', 'organizations', COMPANY_HASH);
    fs.mkdirSync(scope, { recursive: true });
    const key = crypto.randomBytes(32);
    fs.writeFileSync(path.join(scope, 'integration-management.key'), key);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const sealed = Buffer.concat([cipher.update(TRACKER.token, 'utf8'), cipher.final()]);
    const { token: _token, ...row } = { ...TRACKER, id: crypto.randomUUID(), enabled: true };
    const name = `management/organizations/${COMPANY_HASH}/integration-management.json`;
    db.table.rows.set(name, {
      version: 1,
      body: JSON.stringify({
        version: 2,
        connections: [
          {
            ...row,
            encryptedToken: Buffer.concat([iv, cipher.getAuthTag(), sealed]).toString('base64'),
          },
        ],
        findings: [],
        operations: [],
        audit: [],
      }),
    });
    const store = createManagementStore(scope, { documents: await db.start() });
    assert.equal(store.connection(row.id).token, TRACKER.token);
    assert.equal(fs.existsSync(path.join(scope, 'integration-management.key')), true);
    await db.flush();
    await new Promise(setImmediate);
    assert.match(JSON.parse(db.document(name)).connections[0].encryptedToken, /^tlsec1:/);
    assert.equal(fs.existsSync(path.join(scope, 'integration-management.key')), false);
    assert.equal(fs.existsSync(path.join(scope, 'integration-management.key.retired')), true);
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
          records: recordsFake(),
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
      workers: {
        acquire: async () => assert.fail('no worker call is expected'),
        stopProfile: async () => false,
      },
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
      'management/invitations.json',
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
      records: recordsFake(),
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

describe('Feature: a gateway on a failing database refuses changes instead of acknowledging them', () => {
  const COMPANIES = [{ slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' }];
  const ACCESS = `management/organizations/${COMPANY_HASH}/access.json`;

  /**
   * A gateway over the documents table fake, listening on loopback, with signed-in members. A sign-out,
   * role change or member removal waits at most 300 ms (changeSaveMs) for its save.
   */
  async function gatewayOnTable(t, options = {}) {
    const root = temporaryDirectory(t);
    const table = createDocumentsTable();
    const lines = [];
    const documents = createPgDocuments({
      db: table,
      root,
      snapshot: await loadDocumentSnapshot(table, { root }),
      log: line => lines.push(line),
    });
    const provider = createAuth0Fixture();
    const reserve = require('node:http').createServer();
    await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
    const port = reserve.address().port;
    await new Promise(resolve => reserve.close(resolve));
    const origin = `http://127.0.0.1:${port}`;
    // The profiles whose Workbench a role change or removal stopped (none of them runs here).
    const stopped = [];
    const web = createWebApp({
      directory: root,
      origin,
      mode: 'process',
      workers: {
        acquire: async () => assert.fail('no worker'),
        stopProfile: async id => {
          stopped.push(id);
          return false;
        },
        close: async () => {},
      },
      companies: COMPANIES,
      auth0: provider.configuration,
      auth0Fetch: provider.fetch,
      adminSubjects: ['github|bootstrap'],
      documents,
      shutdownFlushMs: 0,
      changeSaveMs: 300,
      ...options,
    });
    await new Promise(resolve => web.server.listen(port, '127.0.0.1', resolve));
    let closed = false;
    t.after(async () => {
      if (!closed) {
        table.beforeUpsert = null;
        await web.close().catch(() => {});
      }
    });
    async function call(route, { cookie, method = 'GET', json, headers = {} } = {}) {
      const response = await fetch(`${origin}${route}`, {
        method,
        headers: {
          Connection: 'close',
          ...(cookie ? { Cookie: cookie } : {}),
          ...(method !== 'GET' ? { Origin: origin } : {}),
          ...(json === undefined ? {} : { 'Content-Type': 'application/json' }),
          ...headers,
        },
        ...(json === undefined ? {} : { body: JSON.stringify(json) }),
      });
      const text = await response.text();
      let body = text;
      try {
        body = JSON.parse(text);
      } catch {}
      return {
        status: response.status,
        body,
        cookie: response.headers.get('set-cookie')?.split(';')[0],
        retryAfter: response.headers.get('retry-after'),
      };
    }
    const login = subject =>
      call('/auth/session', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${provider.issue({
            subject,
            email: `${subject.replace(/[^a-z]/g, '')}@example.test`,
            claims: { org_id: COMPANIES[0].auth0OrganizationId },
          })}`,
        },
        json: {},
      });
    return {
      root,
      table,
      documents,
      lines,
      stopped,
      provider,
      call,
      login,
      web,
      close: async () => {
        closed = true;
        return web.close();
      },
    };
  }

  /** Resolves once the adapter's background save has failed (or succeeded) as many times as asked. */
  async function until(condition) {
    for (let round = 0; round < 200 && !condition(); round++)
      await new Promise(resolve => setTimeout(resolve, 10));
    assert.ok(condition(), 'the condition was reached');
  }
  const outage = () => {
    throw Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:5432'), {
      code: 'ECONNREFUSED',
    });
  };
  /** Holds every save until answer() is called: a database that stops answering. */
  function silence(table) {
    const held = [];
    table.beforeUpsert = () => new Promise(resolve => held.push(resolve));
    return {
      answer() {
        table.beforeUpsert = null;
        for (const resolve of held.splice(0)) resolve();
      },
    };
  }
  /** What a restart would load: a new adapter over the table, and the session a cookie opens there. */
  async function sessionAfterRestart(gateway, cookie) {
    const documents = createPgDocuments({
      db: gateway.table,
      root: gateway.root,
      snapshot: await loadDocumentSnapshot(gateway.table, { root: gateway.root }),
    });
    return createAuth({ directory: gateway.root, documents }).authenticate({ headers: { cookie } });
  }
  /** A gateway whose Auth0 organization org_Acme123 lists the bootstrap administrator and subjects. */
  async function gatewayWithMembers(t, subjects, options = {}) {
    const management = createManagementFixture();
    for (const subject of ['github|bootstrap', ...subjects]) management.user(subject);
    management.organization('org_Acme123', 'acme', ['github|bootstrap', ...subjects]);
    const gateway = await gatewayOnTable(t, {
      auth0Management: management.options,
      auth0ManagementFetch: management.fetch,
      ...options,
    });
    return { ...gateway, management };
  }

  it('Scenario: Given the database stops accepting saves, when an administrator changes a role, then the change applies at once but is answered 503 as not saved yet; a further change is refused with 503 and changes nothing; once the database is back the held change is saved and changes succeed again', async t => {
    const gateway = await gatewayOnTable(t);
    const admin = await gateway.login('github|bootstrap');
    const member = await gateway.login('github|member');
    assert.equal(admin.body.role, 'administrator');
    const userId = member.body.user.id;
    await gateway.documents.flush();
    gateway.table.beforeUpsert = outage;
    const change = role =>
      gateway.call('/api/access/members', {
        cookie: admin.cookie,
        method: 'POST',
        json: { userId, role },
      });
    const role = async () =>
      (await gateway.call('/auth/session', { cookie: member.cookie })).body.role;
    // The change is made before its save fails: it applies, and the answer says it is not saved.
    const held = await change('viewer');
    assert.equal(held.status, 503);
    assert.equal(held.retryAfter, '5');
    assert.equal(held.body.code, 'database_unavailable');
    assert.equal(
      held.body.error,
      'The role change is in effect on this gateway. The database has not confirmed it yet: the gateway keeps saving it, and if the gateway restarts before it is saved, the change is undone. Check again in a few seconds.',
    );
    assert.equal(await role(), 'viewer');
    // Review was taken away: the member's Workbench is stopped before the save, so the 503 does not
    // leave it running.
    assert.deepEqual(gateway.stopped, [userId]);
    const refused = await change('administrator');
    assert.equal(refused.status, 503);
    assert.equal(refused.retryAfter, '5');
    assert.deepEqual(refused.body, {
      error: 'The database is unavailable; nothing was changed. Try again shortly.',
      code: 'database_unavailable',
    });
    assert.equal(await role(), 'viewer');
    // The database is back: the held change is saved, and changes are accepted again.
    gateway.table.beforeUpsert = null;
    // Saved here, not by the background retry: after these failures that is due only in 2 s or more
    // (documents.test.cjs covers it with a clock of its own).
    await gateway.documents.flush();
    assert.equal(gateway.documents.status().failures, 0);
    assert.match(gateway.table.bodies()[ACCESS], /"role": "viewer"/);
    assert.equal((await change('analyst')).status, 200);
    assert.equal(await role(), 'analyst');
    assert.match(gateway.table.bodies()[ACCESS], /"role": "analyst"/);
  });

  it('Scenario: Given a database that refuses saves, when a signed-in member signs out, then the gateway answers 503 with the database message, its code and Retry-After, and the member is still signed in, as nothing changed', async t => {
    const gateway = await gatewayOnTable(t);
    const member = await gateway.login('github|member');
    await gateway.documents.flush();
    gateway.table.beforeUpsert = outage;
    // Another member's sign-in is saved behind its answer, and that save fails.
    assert.equal((await gateway.login('github|other')).status, 200);
    await until(() => gateway.documents.status().failures > 0);
    const signOut = await gateway.call('/auth/logout', {
      cookie: member.cookie,
      method: 'POST',
      json: {},
    });
    assert.equal(signOut.status, 503);
    assert.equal(signOut.retryAfter, '5');
    assert.deepEqual(signOut.body, {
      error: 'The database is unavailable; nothing was changed. Try again shortly.',
      code: 'database_unavailable',
    });
    assert.equal(signOut.cookie, undefined, 'the session was not ended, so the cookie stays');
    assert.equal((await gateway.call('/auth/session', { cookie: member.cookie })).status, 200);
  });

  it('Scenario: Given a database that stops answering, when a member signs out, then the answer waits for the save at most changeSaveMs and is still a success, so the browser goes on to end the identity provider session, with saved false and a warning that the sign-out is not saved yet; the cookie goes and the session no longer works, and once the database answers the sign-out is saved, so a restart does not bring the session back', async t => {
    const gateway = await gatewayOnTable(t);
    const member = await gateway.login('github|member');
    await gateway.documents.flush();
    const database = silence(gateway.table);
    const started = Date.now();
    const signOut = await gateway.call('/auth/logout', {
      cookie: member.cookie,
      method: 'POST',
      json: {},
    });
    assert.ok(Date.now() - started >= 290, 'the answer waited for the save');
    assert.equal(signOut.status, 200);
    assert.equal(signOut.retryAfter, null);
    assert.deepEqual(Object.keys(signOut.body), ['ok', 'saved', 'warning']);
    assert.equal(signOut.body.ok, true);
    assert.equal(signOut.body.saved, false);
    assert.equal(
      signOut.body.warning,
      'You are signed out on this gateway. The database has not confirmed it yet: the gateway keeps saving it, and if the gateway restarts before it is saved, the change is undone. Check again in a few seconds.',
    );
    assert.equal(signOut.cookie, 'threatlint_session=');
    assert.equal((await gateway.call('/auth/session', { cookie: member.cookie })).status, 401);
    assert.ok(await sessionAfterRestart(gateway, member.cookie), 'not saved yet');
    database.answer();
    await gateway.documents.flush();
    assert.equal(await sessionAfterRestart(gateway, member.cookie), null);
    // With the database answering, a sign-out is answered as before.
    const other = await gateway.login('github|other');
    const saved = await gateway.call('/auth/logout', {
      cookie: other.cookie,
      method: 'POST',
      json: {},
    });
    assert.equal(saved.status, 200);
    assert.deepEqual(saved.body, { ok: true });
    assert.equal(await sessionAfterRestart(gateway, other.cookie), null);
  });

  it('Scenario: Given a database that stops answering, when an administrator removes themselves, then they are removed and signed out at once, and the answer is still a success, as a sign-out is, with saved false and a warning; once the database answers the removal is saved, so a restart keeps them out', async t => {
    const gateway = await gatewayWithMembers(t, ['github|second']);
    const admin = await gateway.login('github|bootstrap');
    const second = await gateway.login('github|second');
    const promoted = await gateway.call('/api/access/members', {
      cookie: admin.cookie,
      method: 'POST',
      json: { userId: second.body.user.id, role: 'administrator' },
    });
    assert.equal(promoted.status, 200);
    await gateway.documents.flush();
    const database = silence(gateway.table);
    const removal = await gateway.call('/api/access/members/github%7Csecond', {
      cookie: second.cookie,
      method: 'DELETE',
    });
    assert.equal(removal.status, 200);
    assert.equal(removal.retryAfter, null);
    assert.equal(removal.body.removed, true);
    assert.equal(removal.body.signedOut, true);
    assert.equal(removal.body.saved, false);
    assert.match(
      removal.body.warning,
      /^The member is removed from the company and their sessions are ended on this gateway\. The database has not confirmed it yet/,
    );
    assert.equal(removal.cookie, 'threatlint_session=');
    assert.equal((await gateway.call('/auth/session', { cookie: second.cookie })).status, 401);
    assert.equal(gateway.management.memberships.get('org_Acme123').has('github|second'), false);
    assert.ok(await sessionAfterRestart(gateway, second.cookie), 'not saved yet');
    database.answer();
    await gateway.documents.flush();
    assert.equal(await sessionAfterRestart(gateway, second.cookie), null);
    const saved = JSON.parse(gateway.table.bodies()[ACCESS]);
    assert.equal(
      saved.members.some(entry => entry.subject === 'github|second'),
      false,
    );
  });

  it('Scenario: Given a database that stops answering, when an administrator removes a member, then the removal applies at once (their sessions end and Auth0 no longer lists them) and is answered 503 as not saved yet; once the database answers it is saved, so a restart keeps the member out', async t => {
    const gateway = await gatewayWithMembers(t, ['github|member']);
    const admin = await gateway.login('github|bootstrap');
    const member = await gateway.login('github|member');
    assert.equal(member.status, 200);
    await gateway.documents.flush();
    const database = silence(gateway.table);
    const removal = await gateway.call('/api/access/members/github%7Cmember', {
      cookie: admin.cookie,
      method: 'DELETE',
    });
    assert.equal(removal.status, 503);
    assert.equal(removal.retryAfter, '5');
    assert.equal(removal.body.code, 'database_unavailable');
    assert.match(
      removal.body.error,
      /^The member is removed from the company and their sessions are ended on this gateway\. The database has not confirmed it yet/,
    );
    assert.equal((await gateway.call('/auth/session', { cookie: member.cookie })).status, 401);
    assert.equal(gateway.management.memberships.get('org_Acme123').has('github|member'), false);
    assert.deepEqual(gateway.stopped, [member.body.user.id], 'their Workbench is stopped too');
    assert.ok(await sessionAfterRestart(gateway, member.cookie), 'not saved yet');
    database.answer();
    await gateway.documents.flush();
    assert.equal(await sessionAfterRestart(gateway, member.cookie), null);
    const saved = JSON.parse(gateway.table.bodies()[ACCESS]);
    assert.equal(
      saved.members.some(entry => entry.subject === 'github|member'),
      false,
    );
    assert.ok(saved.removed.some(entry => entry.subject === 'github|member'));
  });

  it('Scenario: Given a database that stops answering, when an invitee accepts an invitation, then Auth0 is not asked to add them, since a restart could lose their role, and the answer is 503 saying they were not added; once the database answers the same request adds them with the invited role', async t => {
    const mail = createMailFixture();
    const gateway = await gatewayWithMembers(t, [], {
      mail: mail.options,
      mailFetch: mail.fetch,
    });
    gateway.management.user('github|newcomer');
    const admin = await gateway.login('github|bootstrap');
    assert.equal(
      (
        await gateway.call('/api/access/invitations', {
          cookie: admin.cookie,
          method: 'POST',
          json: { email: 'newcomer@example.test', role: 'viewer' },
        })
      ).status,
      201,
    );
    const bearer = () =>
      `Bearer ${gateway.provider.issue({
        subject: 'github|newcomer',
        userInfo: {
          sub: 'github|newcomer',
          name: 'Newcomer',
          email: 'newcomer@example.test',
          email_verified: true,
        },
      })}`;
    const personal = await gateway.call('/auth/session', {
      method: 'POST',
      headers: { Authorization: bearer() },
      json: {},
    });
    assert.equal(personal.status, 200);
    await gateway.documents.flush();
    const database = silence(gateway.table);
    const accept = () =>
      gateway.call('/auth/invitations/accept', {
        cookie: personal.cookie,
        method: 'POST',
        headers: { Authorization: bearer() },
        json: { token: mail.token('newcomer@example.test') },
      });
    const refused = await accept();
    assert.equal(refused.status, 503);
    assert.equal(refused.retryAfter, '5');
    assert.deepEqual(refused.body, {
      error:
        'The member was not added: the database did not confirm their role in time. Try again in a few seconds.',
      code: 'database_unavailable',
    });
    assert.equal(gateway.management.memberships.get('org_Acme123').has('github|newcomer'), false);
    assert.equal(
      gateway.management.calls.some(call => call.method === 'POST' && /\/members$/.test(call.path)),
      false,
    );
    database.answer();
    await gateway.documents.flush();
    const accepted = await accept();
    assert.equal(accepted.status, 200);
    assert.equal(accepted.body.status, 'accepted');
    assert.equal(gateway.management.memberships.get('org_Acme123').has('github|newcomer'), true);
    const newcomer = await gateway.login('github|newcomer');
    assert.equal(newcomer.status, 200);
    assert.equal(newcomer.body.role, 'viewer');
  });

  it('Scenario: Given a change held while the database is down, when the gateway closes, then it reports the unsaved document before it closes the database, and close rejects as already reported', async t => {
    const order = [];
    // The gateway database itself (the documents use the table fake): only its close is watched.
    const database = {
      query: async () => ({ rows: [], rowCount: 0 }),
      transaction: async work => work({ query: async () => ({ rows: [], rowCount: 0 }) }),
      healthy: async () => false,
      close: async () => order.push('database closed'),
    };
    const gateway = await gatewayOnTable(t, { database, log: line => order.push(line) });
    const admin = await gateway.login('github|bootstrap');
    const member = await gateway.login('github|member');
    await gateway.documents.flush();
    gateway.table.beforeUpsert = outage;
    const demotion = await gateway.call('/api/access/members', {
      cookie: admin.cookie,
      method: 'POST',
      json: { userId: member.body.user.id, role: 'viewer' },
    });
    assert.equal(demotion.status, 503, 'in effect, not saved');
    assert.equal(demotion.body.code, 'database_unavailable');
    await assert.rejects(gateway.close(), error => {
      assert.match(error.message, /gateway document\(s\) could not be saved to the database/);
      assert.equal(error.reported, true);
      return true;
    });
    assert.equal(order.length, 2);
    assert.match(
      order[0],
      /^NOT SAVED: 1 gateway record\(s\) could not be saved to the database before the gateway stopped: management\/organizations\/[0-9a-f]{64}\/access\.json\./,
    );
    assert.match(order[0], /last error: connect ECONNREFUSED 127\.0\.0\.1:5432/);
    assert.equal(order[1], 'database closed', 'the report comes before the database is closed');
  });

  it('Scenario: Given a database that hangs instead of refusing, when the gateway closes, then it gives up on the save at the end of its window and still reports the unsaved document', async t => {
    const lines = [];
    const gateway = await gatewayOnTable(t, { log: line => lines.push(line) });
    const admin = await gateway.login('github|bootstrap');
    const member = await gateway.login('github|member');
    await gateway.documents.flush();
    gateway.table.beforeUpsert = () => new Promise(() => {});
    const demotion = await gateway.call('/api/access/members', {
      cookie: admin.cookie,
      method: 'POST',
      json: { userId: member.body.user.id, role: 'viewer' },
    });
    assert.equal(demotion.status, 503, 'the save never answered within changeSaveMs');
    // shutdownFlushMs is 0 here: the window is already over, so close() must not wait for the save.
    await assert.rejects(gateway.close(), /did not answer within 0 s/);
    assert.equal(lines.length, 1);
    assert.match(lines[0], /^NOT SAVED: 1 gateway record\(s\)/);
  });
});
