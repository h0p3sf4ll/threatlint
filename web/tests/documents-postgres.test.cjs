'use strict';

/**
 * Opt-in: the documents repository against a real PostgreSQL server. Skipped unless
 * THREATLINT_TEST_DATABASE_URL names a database on this machine (localhost, 127.0.0.1 or ::1), so the
 * default run never needs a server and never reaches the network. Each run works in its own throwaway
 * schema, created and dropped here, with the gateway's real migrations applied.
 *
 *   THREATLINT_TEST_DATABASE_URL=postgres://user:password@127.0.0.1:5432/database npm --prefix web test
 */
const { describe, it, before, beforeEach, afterEach, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createDatabase } = require('../lib/data/database.cjs');
const { createPgDocuments, loadDocumentSnapshot } = require('../lib/data/documents.cjs');
const { createAuth } = require('../lib/web-auth.cjs');
const { createAccessControl } = require('../lib/rbac.cjs');
const { createManagementStore } = require('../lib/integration-management.cjs');

const ISSUER = 'https://tenant.auth0.test/';
const COMPANY = { slug: 'acme-team', name: 'Acme', organizationId: 'org_Acme123' };

function loopbackUrl(value) {
  if (!value) return null;
  try {
    const url = new URL(value);
    return ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) ? value : null;
  } catch {
    return null;
  }
}
const URL_VALUE = loopbackUrl(process.env.THREATLINT_TEST_DATABASE_URL);
const SKIP =
  !URL_VALUE &&
  'set THREATLINT_TEST_DATABASE_URL to a PostgreSQL database on localhost to run these tests';

describe('Feature: gateway documents on a real PostgreSQL server', { skip: SKIP }, () => {
  const schema = `threatlint_documents_${crypto.randomBytes(6).toString('hex')}`;
  let admin, pool, db, root;

  before(async () => {
    const { Pool } = require('pg');
    admin = new Pool({ connectionString: URL_VALUE, max: 1 });
    // The schema name is generated here from hex digits only, so it is safe as an identifier.
    await admin.query(`CREATE SCHEMA ${schema}`);
    pool = new Pool({ connectionString: URL_VALUE, max: 4, options: `-c search_path=${schema}` });
    db = createDatabase({ pool, log: () => {} });
    await db.migrate();
  });

  // Every scenario starts from an empty table and an empty state directory.
  beforeEach(async () => {
    await db.query('DELETE FROM documents');
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-documents-pg-'));
  });
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  after(async () => {
    await db?.close();
    await admin?.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await admin?.end();
  });

  const start = async () =>
    createPgDocuments({ db, root, snapshot: await loadDocumentSnapshot(db, { root }) });
  const row = async name =>
    (await db.query('SELECT version, body FROM documents WHERE name = $1', [name])).rows[0];

  it('Scenario: Given existing files and one existing row, when the first snapshot loads, then the missing files are imported and the row is kept', async () => {
    fs.writeFileSync(path.join(root, 'organizations.json'), '{"version":1,"companies":[]}\n');
    fs.writeFileSync(path.join(root, 'identities.json'), '{"from":"file"}\n');
    await db.query(
      "INSERT INTO documents (name, version, body, updated_at) VALUES ('identities.json', 7, $1, now())",
      ['{"from":"database"}\n'],
    );
    const snapshot = await loadDocumentSnapshot(db, { root });
    assert.equal(snapshot.get('identities.json'), '{"from":"database"}\n');
    assert.equal(snapshot.get('organizations.json'), '{"version":1,"companies":[]}\n');
    assert.equal((await row('identities.json')).version, '7');
    assert.equal((await row('organizations.json')).version, '1');
  });

  it('Scenario: Given the identity and access stores on the database, when they write and the gateway restarts, then the data and versions come back from PostgreSQL', async () => {
    const first = await start();
    const auth = createAuth({ directory: root, documents: first });
    const access = createAccessControl({
      directory: root,
      adminSubjects: [],
      issuer: ISSUER,
      documents: first,
    });
    const session = auth.establish({
      issuer: ISSUER,
      subject: 'github|alice',
      expiresAt: Date.now() + 60_000,
    });
    const viewer = { ...session.user, company: COMPANY };
    access.observe(viewer, { issuer: ISSUER, subject: 'github|alice', roles: ['viewer'] });
    for (let index = 0; index < 5; index++)
      auth.establish({
        issuer: ISSUER,
        subject: `github|user${index}`,
        expiresAt: Date.now() + 60_000,
      });
    await first.flush();
    assert.equal(first.status().pending, 0);
    const identities = await row('identities.json');
    assert.equal(JSON.parse(identities.body).users.length, 6);
    assert.ok(Number(identities.version) >= 1);
    const second = await start();
    const cookie = `threatlint_session=${session.token}`;
    assert.equal(
      createAuth({ directory: root, documents: second }).authenticate({ headers: { cookie } }).user
        .id,
      session.user.id,
    );
    const restored = createAccessControl({
      directory: root,
      adminSubjects: [],
      issuer: ISSUER,
      documents: second,
    });
    assert.equal(restored.permissionsFor(viewer).role, 'viewer');
  });

  it('Scenario: Given an integration registry on the database, when it saves a token, then PostgreSQL holds only ciphertext and the key stays on disk', async () => {
    const documents = await start();
    const scope = path.join(root, 'management', 'personal', crypto.randomUUID());
    const store = createManagementStore(scope, { documents });
    store.transaction(() =>
      store.upsert({
        provider: 'github-issues',
        kind: 'tracker',
        name: 'Engineering issues',
        repository: 'example/application',
        token: 'fixture-tracker-token',
      }),
    );
    await documents.flush();
    const name = `${path.relative(root, scope).split(path.sep).join('/')}/integration-management.json`;
    const saved = await row(name);
    assert.equal(saved.body.includes('fixture-tracker-token'), false);
    assert.ok(fs.existsSync(path.join(scope, 'integration-management.key')));
    assert.equal(
      (await db.query("SELECT count(*)::int AS count FROM documents WHERE name LIKE '%.key'"))
        .rows[0].count,
      0,
    );
  });

  it('Scenario: Given many writes to one document, when they are saved, then the newest text is in PostgreSQL and each statement raised the version once', async () => {
    const documents = await start();
    const file = path.join(root, 'organization-operations.json');
    for (let index = 0; index < 50; index++)
      documents.write(file, `{"version":1,"operations":[],"n":${index}}\n`);
    await documents.flush();
    const saved = await row('organization-operations.json');
    assert.equal(saved.body, '{"version":1,"operations":[],"n":49}\n');
    assert.equal(saved.version, '1', 'fifty writes in one turn are one statement');
  });
});
