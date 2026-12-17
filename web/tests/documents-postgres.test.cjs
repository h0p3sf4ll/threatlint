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
const { createDatabase, GATEWAY_LOCK_CLASS, schemaLockKey } = require('../lib/data/database.cjs');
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

/**
 * How long a scenario waits for something that must happen (a lock taken back, a session the
 * server ends). Only a bound on the wait: on a busy machine the database can take seconds to get
 * there. Where a scenario claims how fast something happens, it asserts that time separately.
 */
const SETTLES_MS = 30_000;
/**
 * The lock check timeout of the scenarios that scale the lock checks down to one every 50 ms: the
 * gateway's own (LOCK_CHECK_TIMEOUT_MS in database.cjs). A busy machine's database can take seconds
 * to answer, so a scenario never asks it to answer faster than a gateway does.
 */
const CHECK_TIMEOUT_MS = 5000;
/** Seconds of a statement that must outlast a lock check: its interval, its timeout and more. */
const OUTLASTS_CHECK_S = (CHECK_TIMEOUT_MS + 500) / 1000;

/** Whether condition(), which may be async, holds within `within` ms; polled every 10 ms. */
async function eventually(condition, within = SETTLES_MS) {
  const end = Date.now() + within;
  for (;;) {
    if (await condition()) return true;
    if (Date.now() >= end) return false;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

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
    await db.query('DELETE FROM documents_imports');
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

  it('Scenario: Given a file imported, then changed while the gateway ran from files, when the next start loads, then it is refused until the operator confirms the code, then imported again; when the row changed too, the start is refused and nothing changes', async () => {
    const name = 'management/organizations/abc/access.json';
    const file = path.join(root, ...name.split('/'));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, '{"members":["admin","mallory"]}\n');
    const log = () => {};
    await loadDocumentSnapshot(db, { root, log });
    const imported = (
      await db.query('SELECT sha256, version FROM documents_imports WHERE name = $1', [name])
    ).rows[0];
    assert.equal(imported.version, '1');
    assert.equal(
      imported.sha256,
      crypto.createHash('sha256').update('{"members":["admin","mallory"]}\n').digest('hex'),
    );
    fs.writeFileSync(file, '{"members":["admin"]}\n');
    // Written after the import (the file release ran for a while): newer than the imported file, as an
    // older copy restored without its file time would be too, so only the operator can confirm it.
    const later = new Date(Date.now() + 60_000);
    fs.utimesSync(file, later, later);
    let code;
    await assert.rejects(loadDocumentSnapshot(db, { root, log }), error => {
      code = error.reimportCode;
      return error.code === 'documents_conflict' && /^[0-9a-f]{20}$/.test(code);
    });
    assert.deepEqual(await row(name), { version: '1', body: '{"members":["admin","mallory"]}\n' });
    fs.writeFileSync(path.join(root, 'documents-reimport'), `${code}\n`);
    assert.equal(
      (await loadDocumentSnapshot(db, { root, log })).get(name),
      '{"members":["admin"]}\n',
    );
    assert.deepEqual(await row(name), { version: '2', body: '{"members":["admin"]}\n' });
    assert.equal(fs.existsSync(path.join(root, 'documents-reimport')), false);
    // The gateway changes the row; then the file changes again: both changed, so the start stops.
    const documents = createPgDocuments({
      db,
      root,
      snapshot: await loadDocumentSnapshot(db, { root, log }),
    });
    documents.write(file, '{"members":["admin","auditor"]}\n');
    await documents.flush();
    fs.writeFileSync(file, '{"members":[]}\n');
    await assert.rejects(
      loadDocumentSnapshot(db, { root, log }),
      error => error.code === 'documents_conflict' && error.documents.includes(name),
    );
    assert.deepEqual(await row(name), { version: '3', body: '{"members":["admin","auditor"]}\n' });
  });

  it('Scenario: Given an imported access file, when the copy from a week ago is restored over it without its file time, then the next start is refused and the removed member is not back', async () => {
    const name = 'management/organizations/abc/access.json';
    const file = path.join(root, ...name.split('/'));
    const backup = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-documents-pg-backup-'));
    try {
      const old = path.join(backup, 'access.json');
      fs.writeFileSync(old, '{"members":["admin","mallory"]}\n');
      const weekAgo = new Date(Date.now() - 7 * 24 * 3_600_000);
      fs.utimesSync(old, weekAgo, weekAgo);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, '{"members":["admin"]}\n');
      await loadDocumentSnapshot(db, { root, log: assert.fail });
      await new Promise(resolve => setTimeout(resolve, 20));
      // As cp without -p: the copy's own time. fs.copyFileSync keeps the source's time on Windows.
      fs.writeFileSync(file, fs.readFileSync(old));
      const copiedAt = new Date(Date.now() + 2000);
      fs.utimesSync(file, copiedAt, copiedAt);
      await assert.rejects(
        loadDocumentSnapshot(db, { root, log: assert.fail }),
        error => error.code === 'documents_conflict' && error.documents.includes(name),
      );
      assert.deepEqual(await row(name), { version: '1', body: '{"members":["admin"]}\n' });
    } finally {
      fs.rmSync(backup, { recursive: true, force: true });
    }
  });

  it('Scenario: Given a gateway holding its database, when a second gateway locks the same schema, then it is refused until the first closes, and a gateway on another schema is not affected', async () => {
    const { Pool } = require('pg');
    const other = `${schema}_other`;
    await admin.query(`CREATE SCHEMA ${other}`);
    const open = search =>
      createDatabase({
        pool: new Pool({
          connectionString: URL_VALUE,
          max: 2,
          options: `-c search_path=${search}`,
        }),
        log: () => {},
      });
    const first = open(schema),
      second = open(schema),
      elsewhere = open(other);
    try {
      await first.lockGateway();
      await assert.rejects(second.lockGateway(), error => error.code === 'gateway_locked');
      await elsewhere.lockGateway();
      await first.close();
      await second.lockGateway();
      assert.equal(await second.healthy(), true);
    } finally {
      await Promise.all([first.close(), second.close(), elsewhere.close()]);
      await admin.query(`DROP SCHEMA IF EXISTS ${other} CASCADE`);
    }
  });

  it('Scenario: Given a gateway holding its database, when PostgreSQL ends the lock session, then the gateway keeps running, reports unhealthy, and takes the lock back', async () => {
    const { Pool } = require('pg');
    const lines = [];
    const gateway = createDatabase({
      pool: new Pool({ connectionString: URL_VALUE, max: 2, options: `-c search_path=${schema}` }),
      log: line => lines.push(line),
    });
    try {
      await gateway.lockGateway();
      const ended = await admin.query(
        "SELECT pg_terminate_backend(pid) AS ended FROM pg_locks WHERE locktype = 'advisory' AND classid = $1 AND objsubid = 2 AND objid = $2::bigint & 4294967295 AND granted",
        [GATEWAY_LOCK_CLASS, schemaLockKey(schema)],
      );
      assert.deepEqual(ended.rows, [{ ended: true }]);
      await eventually(() => lines.length > 0);
      assert.match(lines[0], /connection holding this gateway's database lock was lost/);
      assert.equal(await gateway.healthy(), false);
      // Taken back a second later, or at the next attempt when the ended session still held it then.
      await eventually(() => gateway.healthy());
      assert.equal(await gateway.healthy(), true);
      assert.equal(lines.at(-1), 'This gateway holds its database lock again.');
    } finally {
      await gateway.close();
    }
  });

  it('Scenario: Given a statement on the lock session that runs longer than the lock check timeout (a large record save over a slow link, or a busy server), when lock checks come due meanwhile, then it completes and the lock stays held; when the database then stops answering mid-statement (a partition), the lock counts as lost within the check interval plus the check timeout', async () => {
    const net = require('node:net');
    const { Pool } = require('pg');
    // A loopback relay in front of the server that can stop passing bytes either way, as a partition does.
    const target = new URL(URL_VALUE);
    const sockets = new Set();
    let partitioned = false;
    const relay = net.createServer(client => {
      const upstream = net.connect(
        Number(target.port || 5432),
        target.hostname.replace(/^\[|\]$/g, ''),
      );
      for (const [from, to] of [
        [client, upstream],
        [upstream, client],
      ]) {
        sockets.add(from);
        from.on('data', chunk => {
          if (!partitioned) to.write(chunk);
        });
        from.on('error', () => {});
        from.on('close', () => to.destroy());
      }
    });
    await new Promise(resolve => relay.listen(0, '127.0.0.1', resolve));
    const relayed = new URL(URL_VALUE);
    relayed.hostname = '127.0.0.1';
    relayed.port = String(relay.address().port);
    const lines = [];
    // Scaled down: a check every 50 ms, with the gateway's own 5 s timeout.
    const lockCheckMs = 50;
    const gateway = createDatabase({
      pool: new Pool({
        connectionString: relayed.toString(),
        max: 2,
        options: `-c search_path=${schema}`,
      }),
      log: line => lines.push(line),
      lockCheckMs,
      lockCheckTimeoutMs: CHECK_TIMEOUT_MS,
    });
    let statement;
    try {
      await gateway.lockGateway();
      // The checks during a statement ask the server on the pool's other connection: it is opened now,
      // as a gateway's own check connection is opened when it takes the lock.
      await gateway.query('SELECT 1', []);
      // Longer than a check interval and its timeout, with nothing large to send: no slow link explains
      // it, the server is simply busy. A check queued behind it on the session would end the session
      // mid-statement.
      const { rows } = await gateway.lockedQuery('SELECT pg_sleep($1::float8) AS slept', [
        OUTLASTS_CHECK_S,
      ]);
      assert.deepEqual(rows, [{ slept: '' }]);
      assert.equal(gateway.lockState(), 'held');
      assert.deepEqual(lines, []);
      // The partition comes mid-statement: neither the statement nor the check through the pool is
      // answered, and the lock counts as lost after the check timeout. The statement is sent in the
      // turn the last one was answered in, so every check from now on is one during a save.
      statement = gateway
        .lockedQuery('SELECT pg_sleep($1::float8) AS slept', [0.5])
        .catch(error => error);
      await new Promise(resolve => setTimeout(resolve, 20));
      partitioned = true;
      const cut = Date.now();
      const within = lockCheckMs + CHECK_TIMEOUT_MS + 400;
      await eventually(() => gateway.lockState() !== 'held', 2 * within);
      const noticed = Date.now() - cut;
      assert.equal(gateway.lockState(), 'lost');
      assert.ok(noticed < within, `within the interval and the timeout (${noticed} ms)`);
      assert.match(
        lines[0],
        new RegExp(
          `lock was lost \\(the database did not confirm the lock within ${CHECK_TIMEOUT_MS} ms while a save ran on the lock connection\\)`,
        ),
      );
    } finally {
      // Connections held up by the partition end with the relay, so the pool can close.
      const relayClosed = new Promise(resolve => relay.close(resolve));
      for (const socket of sockets) socket.destroy();
      await gateway.close();
      await relayClosed;
      await lockFreed();
    }
    assert.ok((await statement) instanceof Error, 'the statement on the given-up session failed');
  });

  /** The pid of the session holding this schema's gateway lock, if one does. */
  const LOCK_SESSION =
    "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND classid = $1 AND objsubid = 2 AND objid = $2::bigint & 4294967295 AND granted";
  /** Waits until no session holds this schema's gateway lock (the server ends a given-up session). */
  async function lockFreed() {
    await eventually(
      async () =>
        !(await admin.query(LOCK_SESSION, [GATEWAY_LOCK_CLASS, schemaLockKey(schema)])).rows.length,
    );
  }

  it('Scenario: Given a gateway database made from its URL whose pool is kept busy by other traffic (report library downloads and publishing), when a statement on the lock session runs longer than the lock check timeout, then every check is answered on the check connection of its own and the lock stays held', async () => {
    const url = new URL(URL_VALUE);
    url.searchParams.set('options', `-c search_path=${schema}`);
    const lines = [];
    // Scaled down: a check every 50 ms, with the gateway's own 5 s timeout.
    const gateway = createDatabase({
      url: url.toString(),
      log: line => lines.push(line),
      lockCheckMs: 50,
      lockCheckTimeoutMs: CHECK_TIMEOUT_MS,
    });
    // Other traffic: statements that run until the scenario cancels them.
    const busy = `SELECT pg_sleep(20) -- other traffic in ${schema}`;
    let traffic = [];
    try {
      await gateway.lockGateway();
      // The pool has ten connections: the lock session holds one, other traffic the other nine.
      traffic = Array.from({ length: 9 }, () => gateway.query(busy, []).catch(error => error));
      assert.ok(
        await eventually(
          async () =>
            (
              await admin.query(
                "SELECT count(*)::int AS running FROM pg_stat_activity WHERE query = $1 AND state = 'active'",
                [busy],
              )
            ).rows[0].running === 9,
        ),
        'other traffic holds the rest of the pool',
      );
      // Longer than a check interval and its timeout.
      const { rows } = await gateway.lockedQuery('SELECT pg_sleep($1::float8) AS slept', [
        OUTLASTS_CHECK_S,
      ]);
      assert.deepEqual(rows, [{ slept: '' }]);
      assert.equal(gateway.lockState(), 'held');
      assert.deepEqual(lines, []);
    } finally {
      await admin.query('SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE query = $1', [
        busy,
      ]);
      await Promise.all(traffic);
      await gateway.close();
      await lockFreed();
    }
  });

  it('Scenario: Given a gateway database made from its URL, when PostgreSQL starts refusing new connections (the role connection limit reached by other clients) while statements on the lock session run longer than the lock check timeout, then the checks are answered on the check connection kept since the lock was taken, or are inconclusive once that one is gone, and the statements complete with the lock held', async () => {
    const net = require('node:net');
    // A loopback relay in front of the server that can answer each new connection as PostgreSQL does at
    // its connection limit (FATAL 53300), while the connections already open keep working.
    const target = new URL(URL_VALUE);
    const relayed = [];
    let refuseNew = false;
    const tooMany = () => {
      const fields = Buffer.from(
        'SFATAL\0VFATAL\0C53300\0Mtoo many connections for role "threatlint"\0\0',
      );
      const head = Buffer.alloc(5);
      head.write('E', 0);
      head.writeInt32BE(fields.length + 4, 1);
      return Buffer.concat([head, fields]);
    };
    const relay = net.createServer(client => {
      client.on('error', () => {});
      if (refuseNew) return void client.once('data', () => client.end(tooMany()));
      const upstream = net.connect(
        Number(target.port || 5432),
        target.hostname.replace(/^\[|\]$/g, ''),
      );
      upstream.on('error', () => {});
      relayed.push({ client, upstream });
      client.pipe(upstream);
      upstream.pipe(client);
      client.on('close', () => upstream.destroy());
      upstream.on('close', () => client.destroy());
    });
    await new Promise(resolve => relay.listen(0, '127.0.0.1', resolve));
    const url = new URL(URL_VALUE);
    url.hostname = '127.0.0.1';
    url.port = String(relay.address().port);
    url.searchParams.set('options', `-c search_path=${schema}`);
    // A name of its own for the gateway's sessions: the server says when the check connection is open.
    const application = `${schema}_refused`;
    url.searchParams.set('application_name', application);
    const lines = [];
    // The gateway's own timers, counted: a lock check is scheduled each time the one before it ended.
    const lockCheckMs = 50;
    let checksEnded = 0;
    const timers = {
      setTimeout(callback, delay) {
        if (delay === lockCheckMs) checksEnded++;
        return setTimeout(callback, delay);
      },
      clearTimeout,
    };
    // Scaled down: a check every 50 ms, with the gateway's own 5 s timeout.
    const gateway = createDatabase({
      url: url.toString(),
      log: line => lines.push(line),
      timers,
      lockCheckMs,
      lockCheckTimeoutMs: CHECK_TIMEOUT_MS,
    });
    const lost = () => lines.filter(line => /database lock was lost/.test(line));
    try {
      await gateway.lockGateway();
      // The lock session and, right after it, the check connection.
      await eventually(() => relayed.length >= 2);
      assert.equal(relayed.length, 2, 'the check connection is opened when the lock is taken');
      // Open: the session that does not hold the lock has answered its first statement.
      assert.ok(
        await eventually(
          async () =>
            (
              await admin.query(
                `SELECT 1 FROM pg_stat_activity WHERE application_name = $3 AND state = 'idle' AND query = 'SELECT 1' AND pid NOT IN (${LOCK_SESSION})`,
                [GATEWAY_LOCK_CLASS, schemaLockKey(schema), application],
              )
            ).rows.length === 1,
        ),
        'the check connection is open',
      );
      refuseNew = true;
      // Longer than a check interval and its timeout.
      const slept = await gateway.lockedQuery('SELECT pg_sleep($1::float8) AS slept', [
        OUTLASTS_CHECK_S,
      ]);
      assert.deepEqual(slept.rows, [{ slept: '' }]);
      assert.equal(gateway.lockState(), 'held');
      assert.deepEqual(lost(), []);
      assert.equal(
        lines.some(line => /could not be confirmed/.test(line)),
        false,
        'the kept check connection answered every check',
      );
      // The check connection breaks; a new one is refused: the checks are inconclusive, not a loss.
      relayed[1].upstream.destroy();
      // The check pool notices: an idle check connection is dropped from it, and a check that was on
      // its way when it broke is inconclusive (the save that was running has just been answered).
      const noticed = () => lines.some(line => /connection lost|could not be confirmed/.test(line));
      assert.ok(await eventually(noticed), 'the broken check connection is noticed');
      // Idle checks on the lock session confirm the lock meanwhile: two more checks end, so at least
      // one ran whole after the break was noticed.
      const ended = checksEnded;
      await eventually(() => checksEnded >= ended + 2);
      const before = lines.length;
      const again = await gateway.lockedQuery('SELECT pg_sleep($1::float8) AS slept', [
        OUTLASTS_CHECK_S,
      ]);
      assert.deepEqual(again.rows, [{ slept: '' }]);
      assert.equal(gateway.lockState(), 'held');
      assert.deepEqual(lost(), []);
      // Each check during the save opens a new check connection, which the server refuses: logged once.
      assert.deepEqual(lines.slice(before), [
        `The database lock could not be confirmed while a save ran on the lock connection (too many connections for role "threatlint"). Nothing shows the database unreachable, so the lock is kept; the lock connection's own errors and the save's time limit still end it.`,
      ]);
    } finally {
      refuseNew = false;
      const relayClosed = new Promise(resolve => relay.close(resolve));
      await gateway.close();
      for (const { client, upstream } of relayed) {
        client.destroy();
        upstream.destroy();
      }
      await relayClosed;
      await lockFreed();
    }
  });

  it('Scenario: Given a pool whose statements PostgreSQL cancels after 500 ms, when a statement on the lock session takes 2 s and sends enough bytes to earn that time, then it completes; a small statement that takes as long reaches its time limit and the session is given up', async () => {
    const { Pool } = require('pg');
    const lines = [];
    // Scaled down: a 500 ms server limit, and 1.5 s plus a second per 500 KB on the lock session. Any
    // other answer may take 10 s, as a busy machine's database can.
    const gateway = createDatabase({
      pool: new Pool({
        connectionString: URL_VALUE,
        max: 2,
        options: `-c search_path=${schema}`,
        statement_timeout: 500,
        query_timeout: 10_000,
      }),
      // The lock checks on a connection of their own, as a gateway made from its URL has: the pool's
      // 500 ms server limit is for the statements this scenario sends.
      checkPool: new Pool({
        connectionString: URL_VALUE,
        max: 1,
        options: `-c search_path=${schema}`,
      }),
      log: line => lines.push(line),
      lockCheckMs: 50,
      lockCheckTimeoutMs: CHECK_TIMEOUT_MS,
      saveTimeoutMs: 1500,
      slowestLinkBytesPerSecond: 500_000,
    });
    try {
      await gateway.lockGateway();
      await assert.rejects(gateway.query('SELECT pg_sleep(2)', []), /statement timeout/);
      // 2 MB earn 4 s more: 5.5 s in all.
      const { rows } = await gateway.lockedQuery(
        'SELECT pg_sleep($1::float8) AS slept, length($2::text) AS n',
        [2, 'x'.repeat(2_000_000)],
      );
      assert.deepEqual(rows, [{ slept: '', n: 2_000_000 }]);
      assert.equal(gateway.lockState(), 'held');
      assert.deepEqual(lines, []);
      await assert.rejects(
        gateway.lockedQuery('SELECT pg_sleep($1::float8) AS slept', [2]),
        /Query read timeout/,
      );
      assert.equal(gateway.lockState(), 'lost');
      assert.match(
        lines[0],
        /lock was lost \(a save on the lock connection got no answer within its time limit of 2 s\)/,
      );
    } finally {
      await gateway.close();
      await lockFreed();
    }
  });

  describe('a gateway that loses its database lock', () => {
    /** Timers whose relock attempt the test fires: the gateway's own lock is then taken back on cue. */
    function cueTimers() {
      const pending = [];
      return {
        setTimeout(callback, delay) {
          const timer = { callback, delay, unref() {} };
          pending.push(timer);
          return timer;
        },
        clearTimeout(timer) {
          if (pending.includes(timer)) pending.splice(pending.indexOf(timer), 1);
        },
        fire() {
          const timer = pending.shift();
          assert.ok(timer, 'a relock attempt is waiting');
          timer.callback();
        },
      };
    }
    /** A gateway on the test schema: its database (lock checks off, relock on cue) and documents. */
    async function gateway(name) {
      const { Pool } = require('pg');
      const timers = cueTimers();
      const lines = [];
      const superseded = [];
      const database = createDatabase({
        pool: new Pool({
          connectionString: URL_VALUE,
          max: 3,
          options: `-c search_path=${schema}`,
          application_name: name,
        }),
        timers,
        lockCheckMs: 0,
        log: line => lines.push(line),
        onSuperseded: error => superseded.push(error),
      });
      await database.lockGateway();
      const documents = createPgDocuments({
        db: database,
        root,
        snapshot: await loadDocumentSnapshot(database, { root }),
        log: line => lines.push(line),
      });
      return { database, documents, timers, lines, superseded };
    }
    /** Ends the session holding the gateway lock, as a PostgreSQL restart or a network reset would. */
    async function endLockSession(holder) {
      const ended = await admin.query(
        "SELECT pg_terminate_backend(pid) AS ended FROM pg_locks WHERE locktype = 'advisory' AND classid = $1 AND objsubid = 2 AND objid = $2::bigint & 4294967295 AND granted",
        [GATEWAY_LOCK_CLASS, schemaLockKey(schema)],
      );
      assert.deepEqual(ended.rows, [{ ended: true }]);
      await eventually(() => holder.database.lockState() === 'lost');
      assert.equal(holder.database.lockState(), 'lost');
    }
    const settled = async condition => assert.ok(await eventually(condition));

    it('Scenario: Given gateway A whose lock session ends and gateway B that takes the lock, when A takes its lock back, then A refused every change meanwhile, is superseded, and B alone writes the record', async () => {
      const file = path.join(root, 'identities.json');
      const a = await gateway('gateway-a');
      let b;
      try {
        a.documents.write(file, 'A-1');
        await a.documents.flush();
        await endLockSession(a);
        b = await gateway('gateway-b');
        // The member removal on A is refused: nothing changes on A, nothing reaches the database.
        assert.throws(
          () => a.documents.write(file, 'A-2 (member removed on A)'),
          error => error.status === 503 && error.code === 'database_unavailable',
        );
        assert.equal(a.documents.read(file), 'A-1');
        a.timers.fire();
        await settled(() => a.superseded.length === 1);
        assert.equal(a.superseded[0].code, 'gateway_superseded');
        assert.match(a.superseded[0].message, /another gateway holds it now/);
        assert.equal(a.database.lockState(), 'superseded');
        assert.equal(await a.database.healthy(), false);
        b.documents.write(file, 'B-1');
        await b.documents.flush();
        assert.throws(
          () => a.documents.write(file, 'A-3'),
          error => error.status === 503,
        );
        assert.deepEqual(await row('identities.json'), { version: '2', body: 'B-1' });
      } finally {
        await a.database.close();
        await b?.database.close();
      }
    });

    it('Scenario: Given gateway A whose lock session ends while gateway B takes the lock, writes and stops, when A takes the lock back, then A finds the record changed and is superseded instead of saving over it', async () => {
      const file = path.join(root, 'identities.json');
      const a = await gateway('gateway-a');
      try {
        a.documents.write(file, 'A-1');
        await a.documents.flush();
        await endLockSession(a);
        const b = await gateway('gateway-b');
        b.documents.write(file, 'B-1');
        await b.documents.flush();
        await b.database.close();
        a.timers.fire();
        await settled(() => a.superseded.length === 1);
        assert.deepEqual(a.superseded[0].documents, ['identities.json']);
        assert.match(a.superseded[0].message, /its records changed in the database meanwhile/);
        assert.equal(a.database.lockState(), 'superseded');
        assert.deepEqual(await row('identities.json'), { version: '2', body: 'B-1' });
      } finally {
        await a.database.close();
      }
    });

    it("Scenario: Given gateway A's save held up on the server (a busy row) when A's lock session ends and gateway B takes the lock and writes, then A's save never lands, neither when the row is free again nor over B's row, and A is superseded", async () => {
      const { Client } = require('pg');
      const file = path.join(root, 'identities.json');
      const a = await gateway('gateway-a');
      // A session of its own (the admin pool has one connection, which endLockSession needs).
      const locker = new Client({ connectionString: URL_VALUE });
      await locker.connect();
      let b;
      try {
        a.documents.write(file, 'A-1');
        await a.documents.flush();
        await locker.query('BEGIN');
        await locker.query(`SELECT body FROM ${schema}.documents WHERE name = $1 FOR UPDATE`, [
          'identities.json',
        ]);
        a.documents.write(file, 'A-2 (member removed on A)');
        // The save is on A's lock session, waiting for the row.
        assert.ok(
          await eventually(
            async () =>
              (
                await admin.query(
                  "SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE 'INSERT INTO documents%'",
                )
              ).rows.length > 0,
          ),
          "A's save waits for the row",
        );
        await endLockSession(a);
        await locker.query('COMMIT');
        assert.deepEqual(await row('identities.json'), { version: '1', body: 'A-1' });
        b = await gateway('gateway-b');
        b.documents.write(file, 'B-1');
        await b.documents.flush();
        a.timers.fire();
        await settled(() => a.superseded.length === 1);
        await new Promise(resolve => setTimeout(resolve, 300));
        assert.deepEqual(await row('identities.json'), { version: '2', body: 'B-1' });
        assert.equal(a.database.lockState(), 'superseded');
      } finally {
        await locker.end().catch(() => {});
        await a.database.close();
        await b?.database.close();
      }
    });

    it('Scenario: Given a gateway whose lock session ends with no other gateway, when it takes the lock back, then its records check out and changes are accepted and saved again', async () => {
      const file = path.join(root, 'identities.json');
      const a = await gateway('gateway-a');
      try {
        a.documents.write(file, 'A-1');
        await a.documents.flush();
        await endLockSession(a);
        assert.throws(
          () => a.documents.write(file, 'refused'),
          error => error.status === 503,
        );
        a.timers.fire();
        await settled(() => a.database.lockState() === 'held');
        assert.equal(a.superseded.length, 0);
        assert.equal(a.lines.at(-1), 'This gateway holds its database lock again.');
        a.documents.write(file, 'A-2');
        await a.documents.flush();
        assert.deepEqual(await row('identities.json'), { version: '2', body: 'A-2' });
      } finally {
        await a.database.close();
      }
    });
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
