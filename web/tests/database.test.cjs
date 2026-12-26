'use strict';

/**
 * The gateway database (web/lib/data/database.cjs) over an injected fake pg pool: no server, no network.
 * The real-server behavior is covered by the opt-in library-database-integration.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const {
  createDatabase,
  transientDatabaseError,
  untilDatabaseReady,
  GATEWAY_LOCK_CLASS,
  MIGRATION_LOCK,
  SAVE_TIMEOUT_MS,
  SLOWEST_LINK_BYTES_PER_SECOND,
  schemaLockKey,
  statementBytes,
} = require('../lib/data/database.cjs');
const { MIGRATIONS } = require('../lib/data/migrations.cjs');

/**
 * A pg.Pool stand-in that records every statement. answer(text, params) may return rows or throw;
 * applied is the schema_migrations content.
 */
function fakePool({ answer = () => [], applied = [] } = {}) {
  const log = [];
  const state = { ended: 0, released: [], listeners: {} };
  const run = (who, text, params) => {
    log.push({ who, text: text.replace(/\s+/g, ' ').trim(), params });
    if (/^SELECT id FROM schema_migrations/.test(text))
      return { rows: applied.map(id => ({ id })), rowCount: applied.length };
    const rows = answer(text, params) || [];
    return { rows, rowCount: rows.length };
  };
  const pool = {
    log,
    state,
    async query(text, params) {
      return run('pool', text, params);
    },
    async connect() {
      return {
        query: async (text, params) => run('client', text, params),
        release: error => state.released.push(error || null),
      };
    },
    async end() {
      state.ended++;
    },
    on(event, listener) {
      state.listeners[event] = listener;
    },
  };
  return pool;
}

describe('Feature: queries and transactions', () => {
  it('Scenario: Given a database when a query runs then the text and parameters reach the pool unchanged, and a missing parameter array or empty text is refused', async () => {
    const pool = fakePool({ answer: () => [{ ok: 1 }] });
    const db = createDatabase({ pool });
    assert.deepEqual((await db.query('SELECT $1::int AS ok', [1])).rows, [{ ok: 1 }]);
    assert.deepEqual(pool.log.at(-1), { who: 'pool', text: 'SELECT $1::int AS ok', params: [1] });
    await assert.rejects(db.query('SELECT 1', 'not-an-array'), /parameters must be an array/);
    await assert.rejects(db.query('   ', []), /SQL statement is required/);
  });

  it('Scenario: Given a transaction whose work succeeds then BEGIN, the work and COMMIT run on one client, which is released', async () => {
    const pool = fakePool();
    const db = createDatabase({ pool });
    const result = await db.transaction(async client => {
      await client.query('UPDATE documents SET body = $1 WHERE name = $2', ['{}', 'a.json']);
      return 'done';
    });
    assert.equal(result, 'done');
    assert.deepEqual(
      pool.log.map(entry => `${entry.who}:${entry.text}`),
      ['client:BEGIN', 'client:UPDATE documents SET body = $1 WHERE name = $2', 'client:COMMIT'],
    );
    assert.deepEqual(pool.state.released, [null]);
  });

  it('Scenario: Given a transaction whose work fails then it rolls back, rethrows the original error and releases the client; a failed rollback discards the client', async () => {
    const pool = fakePool();
    const db = createDatabase({ pool });
    await assert.rejects(
      db.transaction(async () => {
        throw new Error('work failed');
      }),
      /work failed/,
    );
    assert.deepEqual(
      pool.log.map(entry => entry.text),
      ['BEGIN', 'ROLLBACK'],
    );
    assert.deepEqual(pool.state.released, [null]);
    const broken = fakePool({
      answer: text => {
        if (text === 'ROLLBACK') throw new Error('connection reset');
        return [];
      },
    });
    const other = createDatabase({ pool: broken });
    await assert.rejects(
      other.transaction(async () => {
        throw new Error('work failed');
      }),
      /work failed/,
    );
    assert.match(broken.state.released[0].message, /connection reset/);
  });
});

describe('Feature: migrations', () => {
  it('Scenario: Given a fresh database when migrate runs then it takes the advisory lock, creates schema_migrations, applies each migration in its own transaction in order, records it and unlocks', async () => {
    const pool = fakePool();
    const db = createDatabase({ pool });
    assert.deepEqual(await db.migrate(), { applied: MIGRATIONS.map(migration => migration.id) });
    const texts = pool.log.map(entry => entry.text);
    assert.equal(texts[0], 'SELECT pg_advisory_lock($1)');
    assert.deepEqual(pool.log[0].params, [MIGRATION_LOCK]);
    assert.match(texts[1], /^CREATE TABLE IF NOT EXISTS schema_migrations/);
    assert.equal(texts.at(-1), 'SELECT pg_advisory_unlock($1)');
    const expected = MIGRATIONS.flatMap(migration => [
      'BEGIN',
      migration.sql.replace(/\s+/g, ' ').trim(),
      'INSERT INTO schema_migrations (id) VALUES ($1)',
      'COMMIT',
    ]);
    assert.deepEqual(texts.slice(3, -1), expected);
    assert.deepEqual(
      pool.log
        .filter(entry => entry.text.startsWith('INSERT INTO schema_migrations'))
        .map(e => e.params),
      MIGRATIONS.map(migration => [migration.id]),
    );
    assert.ok(pool.log.every(entry => entry.who === 'client'));
    assert.deepEqual(pool.state.released, [null]);
  });

  it('Scenario: Given every migration already applied when migrate runs then it applies none', async () => {
    const pool = fakePool({ applied: MIGRATIONS.map(migration => migration.id) });
    assert.deepEqual(await createDatabase({ pool }).migrate(), { applied: [] });
    assert.equal(
      pool.log.some(entry => entry.text === 'BEGIN'),
      false,
    );
  });

  it('Scenario: Given a migration that fails when migrate runs then it rolls back, names the migration, runs no later one, and still unlocks', async () => {
    const migrations = [
      { id: '0001_first', sql: 'CREATE TABLE first (id int)' },
      { id: '0002_broken', sql: 'CREATE TABLE broken (' },
      { id: '0003_later', sql: 'CREATE TABLE later (id int)' },
    ];
    const pool = fakePool({
      answer: text => {
        if (text.startsWith('CREATE TABLE broken')) throw new Error('syntax error at end of input');
        return [];
      },
    });
    const db = createDatabase({ pool, migrations });
    await assert.rejects(
      db.migrate(),
      error =>
        error.code === 'database_unavailable' &&
        /Database migration 0002_broken failed: syntax error at end of input\. No later migration ran\./.test(
          error.message,
        ),
    );
    const texts = pool.log.map(entry => entry.text);
    assert.equal(texts.includes('CREATE TABLE later (id int)'), false);
    assert.equal(texts.at(-1), 'SELECT pg_advisory_unlock($1)');
    assert.ok(texts.includes('ROLLBACK'));
  });

  it('Scenario: Given migration lists with a duplicate id, a malformed id or no SQL when a database is created then it is refused', () => {
    const pool = fakePool();
    for (const migrations of [
      [
        { id: '0001_a', sql: 'SELECT 1' },
        { id: '0001_a', sql: 'SELECT 2' },
      ],
      [{ id: 'first', sql: 'SELECT 1' }],
      [{ id: '0001_a', sql: '  ' }],
    ])
      assert.throws(() => createDatabase({ pool, migrations }), /unique ids/);
  });

  it('Scenario: Given the shipped migrations when they are read then they only create, never drop, rename or alter a column type, and every library table is keyed by scope first', () => {
    for (const migration of MIGRATIONS) {
      assert.match(migration.id, /^\d{4}_[a-z0-9_]+$/);
      assert.doesNotMatch(migration.sql, /\bDROP\b|\bRENAME\b|ALTER\s+COLUMN|\bTRUNCATE\b/i);
    }
    const sql = MIGRATIONS.map(migration => migration.sql).join('\n');
    for (const table of [
      'library_reports',
      'library_artifacts',
      'library_findings',
      'library_known_findings',
    ])
      assert.match(
        sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${table} \\(\\s*scope text NOT NULL,`),
      );
    assert.match(sql, /PRIMARY KEY \(scope, id\)/);
    assert.match(sql, /PRIMARY KEY \(scope, report_id, format\)/);
    assert.match(sql, /found_count integer NOT NULL CHECK \(found_count >= 0\)/);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS documents \(\s*name text NOT NULL,/);
  });
});

describe('Feature: health and close', () => {
  it('Scenario: Given a database when health is checked twice within a second then one query runs; a failing or hanging pool reports false', async t => {
    let time = 0;
    const pool = fakePool();
    const db = createDatabase({ pool, now: () => time });
    assert.equal(await db.healthy(), true);
    assert.equal(await db.healthy(), true);
    assert.equal(pool.log.filter(entry => entry.text === 'SELECT 1').length, 1);
    time = 1500;
    assert.equal(await db.healthy(), true);
    assert.equal(pool.log.filter(entry => entry.text === 'SELECT 1').length, 2);
    const failing = createDatabase({
      pool: fakePool({
        answer: () => {
          throw new Error('connection refused');
        },
      }),
    });
    assert.equal(await failing.healthy(), false);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const hanging = createDatabase({
      pool: { ...fakePool(), query: () => new Promise(() => {}) },
    });
    const pending = hanging.healthy();
    t.mock.timers.tick(2000);
    assert.equal(await pending, false);
  });

  it('Scenario: Given a database when close is called twice then the pool ends once, health is false and queries are refused', async () => {
    const pool = fakePool();
    const db = createDatabase({ pool });
    await Promise.all([db.close(), db.close()]);
    assert.equal(pool.state.ended, 1);
    assert.equal(await db.healthy(), false);
    await assert.rejects(db.query('SELECT 1', []), /closed/);
    await assert.rejects(
      db.transaction(async () => {}),
      /closed/,
    );
  });

  it('Scenario: Given an idle connection error on the pool when it is emitted then it is logged and does not throw', () => {
    const pool = fakePool();
    const lines = [];
    createDatabase({ pool, log: line => lines.push(line) });
    pool.state.listeners.error(new Error('terminating connection due to administrator command'));
    assert.match(lines[0], /PostgreSQL connection lost.*administrator command/);
  });
});

describe('Feature: the database URL and the lazy driver', () => {
  it('Scenario: Given malformed URLs when a database is created then each is refused with a message that never repeats the URL or its password', () => {
    for (const [url, message] of [
      ['', /is empty/],
      ['not a url secret-pass', /not a valid URL/],
      ['mysql://user:secret-pass@127.0.0.1/db', /must start with postgres/],
      ['postgres://user:secret-pass@127.0.0.1', /must name a database/],
    ]) {
      assert.throws(
        () => createDatabase({ url }),
        error => message.test(error.message) && !error.message.includes('secret-pass'),
      );
    }
  });

  it('Scenario: Given an injected pool when a database is created then pg is not loaded, and given a URL it is, without connecting', async () => {
    const pgEntry = require.resolve('pg');
    const loadedBefore = Object.keys(require.cache).some(file =>
      file.startsWith(path.dirname(pgEntry)),
    );
    createDatabase({ pool: fakePool() });
    if (!loadedBefore)
      assert.equal(
        Object.keys(require.cache).some(file => file.startsWith(path.dirname(pgEntry))),
        false,
      );
    const db = createDatabase({ url: 'postgres://threatlint:fixture@127.0.0.1:1/threatlint' });
    assert.equal(db.kind, 'postgres');
    assert.ok(Object.keys(require.cache).includes(pgEntry));
    await db.close();
  });

  it('Scenario: Given a pool without query, connect or end when a database is created then it is refused', () => {
    assert.throws(() => createDatabase({ pool: { query() {} } }), /query, connect and end/);
  });
});

/**
 * A pg.Pool stand-in for the gateway lock: every client is an EventEmitter (as a pg Client is) with a
 * session pid, that records its statements (and the time limit of one sent as a query config, as
 * timeoutMs) and how it was released; `held` is the session that holds the lock now ({ pid } for a
 * session of another process), as a server would track it across sessions. `answer(client, text)`,
 * when set, may answer (or hold, or fail) a client statement first.
 */
function lockPool({ locked = false } = {}) {
  const server = { held: locked ? { pid: 9001 } : false, clients: [], ended: 0, answer: null };
  const pool = {
    server,
    log: [],
    async query(text, params) {
      pool.log.push({ text: text.replace(/\s+/g, ' ').trim(), params });
      // Who holds the gateway lock (pg_locks), for a gateway whose lock was refused.
      if (/FROM pg_locks/.test(text))
        return { rows: server.held ? [{ pid: server.held.pid }] : [], rowCount: 1 };
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      const client = new EventEmitter();
      client.pid = 101 + server.clients.length;
      client.log = [];
      client.released = undefined;
      client.query = async (statement, values) => {
        const config = typeof statement === 'string' ? { text: statement, values } : statement;
        const { text, values: params } = config;
        client.log.push({
          text,
          params,
          ...(config.query_timeout !== undefined ? { timeoutMs: config.query_timeout } : {}),
        });
        const answered = server.answer?.(client, text, params);
        if (answered !== undefined) return answered;
        if (text === 'SELECT current_schema() AS schema, pg_backend_pid() AS pid')
          return { rows: [{ schema: 'threatlint', pid: client.pid }] };
        if (text === 'SELECT pg_try_advisory_lock($1, $2) AS locked') {
          if (server.held) return { rows: [{ locked: false }] };
          server.held = client;
          return { rows: [{ locked: true }] };
        }
        return { rows: [] };
      };
      client.release = value => {
        assert.equal(client.released, undefined, 'a client is released once');
        client.released = value ?? null;
        // Ending a session frees what it holds; a pooled client keeps its session.
        if (value && server.held === client) server.held = false;
      };
      server.clients.push(client);
      return client;
    },
    async end() {
      server.ended++;
    },
    on() {},
  };
  return pool;
}

/**
 * The check connection of its own, as createDatabase makes from a URL (a pool of one connection), over
 * a lockPool's server: it answers who holds the gateway lock (pg_locks) and SELECT 1, and records each
 * statement in `asked`. `fail(text)`, when set, may return an error for a statement to fail with (or a
 * promise that never settles, for one without an answer).
 */
function checkConnection(pool) {
  const checkPool = {
    asked: [],
    ended: 0,
    fail: null,
    async query(text, params) {
      checkPool.asked.push({ text: text.replace(/\s+/g, ' ').trim(), params });
      const failure = checkPool.fail?.(text);
      if (failure instanceof Error) throw failure;
      if (failure) return failure;
      if (text === 'SELECT 1') return { rows: [{ '?column?': 1 }], rowCount: 1 };
      const holder = pool.server.held;
      return { rows: holder ? [{ pid: holder.pid }] : [], rowCount: holder ? 1 : 0 };
    },
    async connect() {
      throw new Error('the check connection is only queried');
    },
    async end() {
      checkPool.ended++;
    },
    on() {},
  };
  return checkPool;
}

/** Timers a test fires by hand. */
function handTimers() {
  const pending = [];
  return {
    pending,
    setTimeout(callback, delay) {
      const timer = { callback, delay, unref() {} };
      pending.push(timer);
      return timer;
    },
    clearTimeout(timer) {
      const index = pending.indexOf(timer);
      if (index >= 0) pending.splice(index, 1);
    },
    /** Fires the pending timer with this delay. */
    fire(delay) {
      const timer = pending.find(entry => entry.delay === delay);
      assert.ok(timer, `a ${delay} ms timer is pending`);
      pending.splice(pending.indexOf(timer), 1);
      timer.callback();
    },
  };
}
const settle = () => new Promise(resolve => setImmediate(resolve));
const LOCK_STATEMENTS = [
  'SET tcp_keepalives_idle = 30',
  'SET tcp_keepalives_interval = 10',
  'SET tcp_keepalives_count = 6',
  'SET tcp_user_timeout = 90000',
  'SET statement_timeout = 0',
  'SET lock_timeout = 30000',
  'SET client_connection_check_interval = 5000',
  'SELECT current_schema() AS schema, pg_backend_pid() AS pid',
  'SELECT pg_try_advisory_lock($1, $2) AS locked',
];

describe('Feature: one gateway per database', () => {
  it('Scenario: Given a free database when the gateway locks it then one connection of its own sets short keepalives, takes the session lock for its schema and is kept until close ends it', async () => {
    const pool = lockPool();
    const db = createDatabase({ pool, log: () => {}, lockCheckMs: 0 });
    assert.equal(db.lockState(), 'none');
    await db.lockGateway();
    const [client] = pool.server.clients;
    assert.deepEqual(
      client.log.map(entry => entry.text),
      LOCK_STATEMENTS,
    );
    assert.deepEqual(client.log.at(-1).params, [GATEWAY_LOCK_CLASS, schemaLockKey('threatlint')]);
    assert.ok(Number.isInteger(schemaLockKey('threatlint')));
    assert.notEqual(schemaLockKey('threatlint'), schemaLockKey('other_schema'));
    assert.equal(client.released, undefined, 'the lock connection stays checked out');
    assert.equal(pool.server.held, client);
    assert.equal(db.lockState(), 'held');
    await db.lockGateway();
    assert.equal(pool.server.clients.length, 1, 'locking again reuses the held lock');
    await db.close();
    assert.equal(client.released, true, 'close ends the lock session instead of pooling it');
    assert.equal(pool.server.held, false);
    assert.equal(pool.server.ended, 1);
    assert.equal(db.lockState(), 'closed');
  });

  it('Scenario: Given another gateway holding the database when this gateway locks it then it is refused with a specific message and its connection goes back to the pool', async () => {
    const pool = lockPool({ locked: true });
    const db = createDatabase({ pool, log: () => {} });
    await assert.rejects(db.lockGateway(), error => {
      assert.equal(error.code, 'gateway_locked');
      assert.match(
        error.message,
        /^Another Threatlint gateway is using this database \(schema threatlint\)\. Only one gateway may use a database/,
      );
      assert.match(error.message, /One gateway per database/);
      return true;
    });
    assert.equal(pool.server.clients[0].released, null);
    assert.deepEqual(
      pool.server.clients[0].log.map(entry => entry.text),
      [...LOCK_STATEMENTS, 'RESET ALL'],
      'the lock session settings (no statement time limit) are reset before the connection is pooled',
    );
    assert.equal(db.lockState(), 'none');
    assert.equal(
      transientDatabaseError(new Error('x', { cause: { code: 'gateway_locked' } })),
      true,
    );
  });

  it('Scenario: Given another gateway holding the database and a connection that cannot be reset when this gateway locks it then it is refused and that connection is ended instead of pooled', async () => {
    const pool = lockPool({ locked: true });
    const resetFailure = new Error('the connection was reset');
    pool.server.answer = (client, text) => {
      if (text === 'RESET ALL') throw resetFailure;
    };
    const db = createDatabase({ pool, log: () => {} });
    await assert.rejects(db.lockGateway(), { code: 'gateway_locked' });
    assert.equal(pool.server.clients[0].released, resetFailure);
    assert.equal(db.lockState(), 'none');
  });

  it('Scenario: Given a database without the lock and then with it, when statements run through lockedQuery, then they use the pool first and the lock session once it is held', async () => {
    const pool = lockPool();
    const db = createDatabase({ pool, log: () => {}, lockCheckMs: 0 });
    await db.lockedQuery('SELECT 1', []);
    assert.deepEqual(
      pool.log.map(entry => entry.text),
      ['SELECT 1'],
      'no lock yet: the pool',
    );
    await db.lockGateway();
    const [client] = pool.server.clients;
    await db.lockedQuery('UPDATE documents SET body = $1', ['x']);
    assert.deepEqual(client.log.at(-1), {
      text: 'UPDATE documents SET body = $1',
      params: ['x'],
      timeoutMs: 35_002,
    });
    assert.equal(pool.log.length, 1, 'the pool is not used once the lock is held');
    await db.close();
  });

  it('Scenario: Given a held lock whose connection is lost when statements and health checks run then they are refused until the lock is taken back, the gateway waiting out its own old session', async () => {
    const pool = lockPool();
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({ pool, timers, log: line => lines.push(line), lockCheckMs: 0 });
    let resumed = 0;
    db.onRelock(
      async () => {},
      () => resumed++,
    );
    await db.lockGateway();
    const [first] = pool.server.clients;
    first.emit('error', new Error('terminating connection due to administrator command'));
    first.emit('end');
    assert.ok(first.released instanceof Error, 'the broken client is discarded');
    // The server has not noticed yet: the old session (this gateway's own) still holds the lock.
    pool.server.held = { pid: first.pid };
    assert.equal(db.lockState(), 'lost');
    assert.equal(await db.healthy(), false);
    await assert.rejects(db.lockedQuery('UPDATE documents SET body = $1', ['x']), error => {
      assert.equal(error.code, 'gateway_lock_lost');
      return true;
    });
    assert.match(
      lines[0],
      /connection holding this gateway's database lock was lost.*administrator command.*refuses changes to its records/,
    );
    assert.deepEqual(
      timers.pending.map(timer => timer.delay),
      [1000],
    );
    timers.fire(1000);
    await settle();
    assert.equal(
      db.lockState(),
      'lost',
      'its own old session is waited out, not taken for another gateway',
    );
    assert.match(
      lines.at(-1),
      /could not take its database lock back yet: Another Threatlint gateway/,
    );
    assert.deepEqual(
      timers.pending.map(timer => timer.delay),
      [2000],
      'the retry backs off',
    );
    pool.server.held = false;
    timers.fire(2000);
    await settle();
    assert.equal(lines.at(-1), 'This gateway holds its database lock again.');
    assert.equal(db.lockState(), 'held');
    assert.equal(resumed, 1);
    assert.equal(await db.healthy(), true);
    const third = pool.server.clients.at(-1);
    await db.lockedQuery('UPDATE documents SET body = $1', ['y']);
    assert.equal(third.log.at(-1).params[0], 'y');
    await db.close();
    assert.equal(timers.pending.length, 0);
  });

  it('Scenario: Given a lost lock that another gateway took meanwhile when this gateway tries to take it back then it is superseded: told once, refused for good, unhealthy, and it stops trying', async () => {
    const pool = lockPool();
    const timers = handTimers();
    const lines = [];
    const superseded = [];
    const db = createDatabase({
      pool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 0,
      onSuperseded: error => superseded.push(error),
    });
    await db.lockGateway();
    const [first] = pool.server.clients;
    first.emit('end');
    pool.server.held = { pid: 4242 };
    timers.fire(1000);
    await settle();
    assert.equal(superseded.length, 1);
    assert.equal(superseded[0].code, 'gateway_superseded');
    assert.match(
      superseded[0].message,
      /^This gateway lost its database lock and another gateway holds it now\. It refuses every change from now on and stops/,
    );
    assert.equal(lines.at(-1), superseded[0].message);
    assert.equal(db.lockState(), 'superseded');
    assert.equal(await db.healthy(), false);
    await assert.rejects(db.lockedQuery('SELECT 1', []), error => error === superseded[0]);
    assert.equal(timers.pending.length, 0, 'no further attempt to take the lock');
    assert.match(
      pool.log.at(-1).text,
      /^SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted/,
    );
    assert.deepEqual(pool.log.at(-1).params, [GATEWAY_LOCK_CLASS, schemaLockKey('threatlint')]);
    await db.close();
  });

  it('Scenario: Given a lost lock taken back when a relock check finds records changed meanwhile then the lock is let go and the gateway is superseded; a check that fails otherwise is retried', async () => {
    const pool = lockPool();
    const timers = handTimers();
    const superseded = [];
    const db = createDatabase({
      pool,
      timers,
      log: () => {},
      lockCheckMs: 0,
      onSuperseded: error => superseded.push(error),
    });
    const checks = [];
    let outcome = () => {
      throw new Error('Connection terminated unexpectedly');
    };
    db.onRelock(async query => {
      checks.push((await query('SELECT name, body, version, updated_at FROM documents', [])).rows);
      outcome();
    });
    await db.lockGateway();
    pool.server.clients[0].emit('end');
    timers.fire(1000);
    await settle();
    const second = pool.server.clients[1];
    assert.equal(second.log.at(-1).text, 'SELECT name, body, version, updated_at FROM documents');
    assert.equal(second.released, true, 'a lock that could not be checked is let go');
    assert.equal(db.lockState(), 'lost');
    assert.equal(superseded.length, 0);
    outcome = () => {
      throw Object.assign(new Error('records changed'), { code: 'gateway_superseded' });
    };
    timers.fire(2000);
    await settle();
    assert.equal(checks.length, 2);
    assert.equal(superseded.length, 1);
    assert.equal(superseded[0].message, 'records changed');
    assert.equal(pool.server.clients[2].released, true);
    assert.equal(pool.server.held, false, 'the superseded gateway does not keep the lock');
    assert.equal(db.lockState(), 'superseded');
    await db.close();
  });

  it('Scenario: Given a held lock whose connection stops answering when the lock check runs then after the check timeout the lock counts as lost and is taken again', async () => {
    const pool = lockPool();
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({
      pool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 5000,
      lockCheckTimeoutMs: 10_000,
    });
    await db.lockGateway();
    const [first] = pool.server.clients;
    timers.fire(5000);
    await settle();
    assert.equal(first.log.at(-1).text, 'SELECT 1');
    assert.deepEqual(
      timers.pending.map(timer => timer.delay),
      [5000],
      'an answered check schedules the next',
    );
    // The network drops without a reset: the next check never gets an answer.
    pool.server.answer = (client, text) =>
      client === first && text === 'SELECT 1' ? new Promise(() => {}) : undefined;
    timers.fire(5000);
    await settle();
    assert.equal(db.lockState(), 'held', 'not lost before the timeout');
    timers.fire(10_000);
    await settle();
    assert.equal(db.lockState(), 'lost');
    assert.ok(first.released instanceof Error, 'the silent session is ended');
    assert.match(lines[0], /lock was lost \(the lock connection did not answer within 10000 ms\)/);
    // The server freed the lock with the session; the next attempt takes it on a new connection.
    timers.fire(1000);
    await settle();
    assert.equal(db.lockState(), 'held');
    assert.equal(pool.server.held, pool.server.clients[1]);
    await db.close();
    assert.equal(timers.pending.length, 0);
  });

  it('Scenario: Given a save on the lock session that takes longer than the check timeout (a large record over a slow link, or a busy server) when checks come due then nothing is queued behind it on the session, the server is asked on another connection whether the session still holds the lock, and the lock stays held until the save lands; the checks on the session resume once it is answered', async () => {
    const pool = lockPool();
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({
      pool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 2000,
      lockCheckTimeoutMs: 5000,
    });
    await db.lockGateway();
    const [session] = pool.server.clients;
    // The session answers one statement at a time, as a pg client does: a statement sent while the save
    // runs is answered only after it.
    let finishSave;
    const saveDone = new Promise(resolve => {
      finishSave = resolve;
    });
    pool.server.answer = (client, text) => {
      if (client !== session) return undefined;
      if (text.startsWith('INSERT INTO documents'))
        return saveDone.then(() => ({ rows: [{ name: 'a', version: '2' }], rowCount: 1 }));
      if (text === 'SELECT 1') return saveDone.then(() => ({ rows: [{ '?column?': 1 }] }));
      return undefined;
    };
    // A small record: its size explains nothing, the server is simply slow to answer.
    const save = db.lockedQuery('INSERT INTO documents (name, body) VALUES ($1, $2)', [
      'a',
      '{"members":[]}',
    ]);
    await settle();
    // Nine checks come due over 18 s; each asks the server through the pool, which names this session.
    for (let round = 0; round < 9; round++) {
      timers.fire(2000);
      await settle();
      assert.deepEqual(
        timers.pending.map(timer => timer.delay),
        [2000],
        'an answered check arms only the next one',
      );
    }
    assert.equal(session.log.filter(entry => entry.text === 'SELECT 1').length, 0);
    const asked = pool.log.filter(entry => /FROM pg_locks/.test(entry.text));
    assert.equal(asked.length, 9);
    assert.deepEqual(asked[0].params, [GATEWAY_LOCK_CLASS, schemaLockKey('threatlint')]);
    assert.equal(db.lockState(), 'held');
    assert.equal(session.released, undefined, 'the session is not ended mid-save');
    finishSave();
    assert.deepEqual((await save).rows, [{ name: 'a', version: '2' }]);
    // Answered: the next check is sent on the session as usual, and a silent one still loses the lock.
    pool.server.answer = (client, text) =>
      client === session && text === 'SELECT 1' ? new Promise(() => {}) : undefined;
    timers.fire(2000);
    await settle();
    assert.equal(session.log.at(-1).text, 'SELECT 1');
    timers.fire(5000);
    await settle();
    assert.equal(db.lockState(), 'lost');
    assert.deepEqual(lines, [
      "The connection holding this gateway's database lock was lost (the lock connection did not answer within 5000 ms); taking the lock again. Until then the gateway refuses changes to its records and health checks report the database unavailable.",
    ]);
    await db.close();
  });

  it('Scenario: Given a save on the lock session when the database stops answering (a network partition) then the check through the pool gets no answer either, and the lock counts as lost once the check timeout has passed', async () => {
    const pool = lockPool();
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({
      pool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 2000,
      lockCheckTimeoutMs: 5000,
    });
    await db.lockGateway();
    const [session] = pool.server.clients;
    pool.server.answer = (client, text) =>
      client === session && text.startsWith('INSERT INTO documents')
        ? new Promise(() => {})
        : undefined;
    db.lockedQuery('INSERT INTO documents (name, body) VALUES ($1, $2)', ['a', '{"members":[]}']);
    await settle();
    const query = pool.query;
    pool.query = (text, params) =>
      /FROM pg_locks/.test(text) ? new Promise(() => {}) : query(text, params);
    timers.fire(2000);
    await settle();
    assert.deepEqual(
      timers.pending.map(timer => timer.delay),
      [5000],
      'the check waits for its timeout',
    );
    assert.equal(db.lockState(), 'held', 'not lost within the check timeout');
    timers.fire(5000);
    await settle();
    assert.equal(db.lockState(), 'lost');
    assert.ok(session.released instanceof Error, 'the silent session is ended');
    assert.equal(session.log.filter(entry => entry.text === 'SELECT 1').length, 0);
    assert.match(
      lines[0],
      /lock was lost \(the database did not confirm the lock within 5000 ms while a save ran on the lock connection\)/,
    );
    await db.close();
  });

  it('Scenario: Given a save on the lock session when the server reports that the session no longer holds the lock (it ended the session) then the lock counts as lost at that check and is taken again', async () => {
    const pool = lockPool();
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({
      pool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 2000,
      lockCheckTimeoutMs: 5000,
    });
    await db.lockGateway();
    const [session] = pool.server.clients;
    pool.server.answer = (client, text) =>
      client === session && text.startsWith('INSERT INTO documents')
        ? new Promise(() => {})
        : undefined;
    db.lockedQuery('INSERT INTO documents (name, body) VALUES ($1, $2)', ['a', '{"members":[]}']);
    await settle();
    // The server ended the session; the gateway has not heard of it yet.
    pool.server.held = false;
    timers.fire(2000);
    await settle();
    assert.equal(db.lockState(), 'lost');
    assert.ok(session.released instanceof Error);
    assert.match(
      lines[0],
      /lock was lost \(the database reports that the lock session no longer holds the lock\)/,
    );
    timers.fire(1000);
    await settle();
    assert.equal(db.lockState(), 'held');
    assert.equal(pool.server.held, pool.server.clients[1]);
    await db.close();
  });

  it('Scenario: Given a save on the lock session that reaches its time limit when it fails then the session, on which pg leaves the statement running, is given up at once and the lock is taken again on a new connection', async () => {
    const pool = lockPool();
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({
      pool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 2000,
      lockCheckTimeoutMs: 5000,
    });
    await db.lockGateway();
    const [session] = pool.server.clients;
    let timeOut;
    pool.server.answer = (client, text) => {
      if (client !== session) return undefined;
      if (text.startsWith('INSERT INTO documents'))
        return new Promise((_, reject) => {
          timeOut = () => reject(new Error('Query read timeout'));
        });
      return undefined;
    };
    const save = db.lockedQuery('INSERT INTO documents (name) VALUES ($1)', ['a']);
    await settle();
    timeOut();
    await assert.rejects(save, /Query read timeout/);
    assert.equal(db.lockState(), 'lost', 'given up at once, not after more checks');
    assert.ok(session.released instanceof Error, 'the session is ended, not pooled');
    assert.match(
      lines[0],
      /lock was lost \(a save on the lock connection got no answer within its time limit of 35 s\)/,
    );
    await assert.rejects(
      db.lockedQuery('SELECT 1', []),
      error => error.code === 'gateway_lock_lost',
    );
    timers.fire(1000);
    await settle();
    assert.equal(db.lockState(), 'held');
    assert.equal(pool.server.held, pool.server.clients[1]);
    await db.close();
  });

  it('Scenario: Given a save on the lock session while other traffic keeps every pool connection busy (report library downloads and publishing), when checks come due, then the server is asked on the check connection of its own, never queued behind the pool, and the lock stays held until the save lands', async () => {
    const pool = lockPool();
    const checkPool = checkConnection(pool);
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({
      pool,
      checkPool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 2000,
      lockCheckTimeoutMs: 5000,
    });
    await db.lockGateway();
    const [session] = pool.server.clients;
    // Every connection of the pool is busy: a statement sent through it waits, here for good.
    pool.query = () => new Promise(() => {});
    let finishSave;
    pool.server.answer = (client, text) =>
      client === session && text.startsWith('INSERT INTO documents')
        ? new Promise(resolve => {
            finishSave = () => resolve({ rows: [{ name: 'a', version: '2' }], rowCount: 1 });
          })
        : undefined;
    // A 3 MB record over a slow link: about 40 s on the wire.
    const save = db.lockedQuery('INSERT INTO documents (name, body) VALUES ($1, $2)', [
      'a',
      'x'.repeat(3_000_000),
    ]);
    await settle();
    for (let round = 0; round < 20; round++) {
      timers.fire(2000);
      await settle();
      assert.deepEqual(
        timers.pending.map(timer => timer.delay),
        [2000],
        'each check is answered at once and arms only the next one',
      );
    }
    const asked = checkPool.asked.filter(entry => /FROM pg_locks/.test(entry.text));
    assert.equal(asked.length, 20);
    assert.match(
      asked[0].text,
      /^SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted/,
    );
    assert.deepEqual(asked[0].params, [GATEWAY_LOCK_CLASS, schemaLockKey('threatlint')]);
    assert.equal(db.lockState(), 'held');
    assert.equal(session.released, undefined, 'the session is not ended mid-save');
    finishSave();
    assert.deepEqual((await save).rows, [{ name: 'a', version: '2' }]);
    assert.deepEqual(lines, []);
    await db.close();
    assert.equal(pool.server.ended, 1);
    assert.equal(checkPool.ended, 1, 'close ends the check connection too');
  });

  it('Scenario: Given a gateway database with a check connection of its own, when it takes its lock, and again when it takes a lost lock back, then the check connection is opened at once, before any save needs it, so a server that later refuses new connections still answers the checks; one that cannot be opened yet is logged and the lock is held anyway', async () => {
    const pool = lockPool();
    const checkPool = checkConnection(pool);
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({
      pool,
      checkPool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 2000,
      lockCheckTimeoutMs: 5000,
    });
    await db.lockGateway();
    await settle();
    assert.deepEqual(
      checkPool.asked.map(entry => entry.text),
      ['SELECT 1'],
      'opened when the lock is taken',
    );
    pool.server.clients[0].emit('end');
    // The server refuses new connections when the lock is taken back: the lock is held all the same.
    checkPool.fail = () =>
      Object.assign(new Error('too many connections for role "threatlint"'), { code: '53300' });
    timers.fire(1000);
    await settle();
    assert.equal(db.lockState(), 'held');
    assert.deepEqual(
      checkPool.asked.map(entry => entry.text),
      ['SELECT 1', 'SELECT 1'],
    );
    assert.equal(
      lines.at(-1),
      'The lock check connection could not be opened yet; it is opened again when a check needs it: too many connections for role "threatlint"',
    );
    await db.close();
    // Checks that share the gateway's pool (no check connection of its own) open nothing more.
    const shared = lockPool();
    const sharing = createDatabase({ pool: shared, timers: handTimers(), log: () => {} });
    await sharing.lockGateway();
    await settle();
    assert.deepEqual(shared.log, []);
    await sharing.close();
  });

  it('Scenario: Given a save on the lock session, when the server refuses or resets a new check connection (its connection limit reached by other clients, a changed password, a restart in progress), then the check is inconclusive: the lock stays held, the save is not ended, and it is logged once until a check confirms the lock again', async () => {
    const pool = lockPool();
    const checkPool = checkConnection(pool);
    const timers = handTimers();
    const lines = [];
    const db = createDatabase({
      pool,
      checkPool,
      timers,
      log: line => lines.push(line),
      lockCheckMs: 2000,
      lockCheckTimeoutMs: 5000,
    });
    await db.lockGateway();
    await settle();
    const [session] = pool.server.clients;
    let finishSave;
    pool.server.answer = (client, text) =>
      client === session && text.startsWith('INSERT INTO documents')
        ? new Promise(resolve => {
            finishSave = () => resolve({ rows: [{ name: 'a', version: '2' }], rowCount: 1 });
          })
        : undefined;
    // A 3 MB record over a slow link: longer than the check interval and timeout.
    const save = db.lockedQuery('INSERT INTO documents (name, body) VALUES ($1, $2)', [
      'a',
      'x'.repeat(3_000_000),
    ]);
    await settle();
    const tooMany = Object.assign(new Error('too many connections for role "threatlint"'), {
      code: '53300',
      severity: 'FATAL',
    });
    for (const refusal of [
      tooMany,
      Object.assign(new Error('password authentication failed for user "threatlint"'), {
        code: '28P01',
      }),
      Object.assign(new Error('the database system is starting up'), { code: '57P03' }),
      Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' }),
      new Error('Connection terminated unexpectedly'),
      Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:5432'), { code: 'ECONNREFUSED' }),
    ]) {
      checkPool.fail = text => (/FROM pg_locks/.test(text) ? refusal : undefined);
      timers.fire(2000);
      await settle();
      assert.equal(db.lockState(), 'held', refusal.message);
      assert.deepEqual(
        timers.pending.map(timer => timer.delay),
        [2000],
        'the next check comes due as usual',
      );
    }
    assert.equal(session.released, undefined, 'the session is not ended mid-save');
    assert.deepEqual(lines, [
      `The database lock could not be confirmed while a save ran on the lock connection (too many connections for role "threatlint"). Nothing shows the database unreachable, so the lock is kept; the lock connection's own errors and the save's time limit still end it.`,
    ]);
    // A check that confirms the lock ends the streak; the next inconclusive one is logged again.
    checkPool.fail = null;
    timers.fire(2000);
    await settle();
    checkPool.fail = text => (/FROM pg_locks/.test(text) ? tooMany : undefined);
    timers.fire(2000);
    await settle();
    assert.equal(lines.length, 2);
    finishSave();
    assert.deepEqual((await save).rows, [{ name: 'a', version: '2' }]);
    assert.equal(db.lockState(), 'held');
    // The lock session itself still loses the lock at once when it fails.
    session.emit('error', new Error('terminating connection due to administrator command'));
    assert.equal(db.lockState(), 'lost');
    await db.close();
  });

  it('Scenario: Given a save on the lock session, when the check connection shows the database unreachable (a connect or query that timed out, no route to the host or its network), then the lock counts as lost at that check, as for a check without an answer', async () => {
    const aggregate = new AggregateError(
      [Object.assign(new Error('connect ETIMEDOUT 10.0.0.5:5432'), { code: 'ETIMEDOUT' })],
      'connect failed',
    );
    for (const unreachable of [
      new Error('timeout exceeded when trying to connect'),
      new Error('Connection terminated due to connection timeout'),
      new Error('Query read timeout'),
      Object.assign(new Error('connect EHOSTUNREACH 10.0.0.5:5432'), { code: 'EHOSTUNREACH' }),
      Object.assign(new Error('connect ENETUNREACH 10.0.0.5:5432'), { code: 'ENETUNREACH' }),
      Object.assign(new Error('connect EHOSTDOWN 10.0.0.5:5432'), { code: 'EHOSTDOWN' }),
      Object.assign(new Error('connect ENETDOWN 10.0.0.5:5432'), { code: 'ENETDOWN' }),
      aggregate,
    ]) {
      const pool = lockPool();
      const checkPool = checkConnection(pool);
      const timers = handTimers();
      const lines = [];
      const db = createDatabase({
        pool,
        checkPool,
        timers,
        log: line => lines.push(line),
        lockCheckMs: 2000,
        lockCheckTimeoutMs: 5000,
      });
      await db.lockGateway();
      await settle();
      const [session] = pool.server.clients;
      pool.server.answer = (client, text) =>
        client === session && text.startsWith('INSERT INTO documents')
          ? new Promise(() => {})
          : undefined;
      db.lockedQuery('INSERT INTO documents (name, body) VALUES ($1, $2)', ['a', '{}']).catch(
        () => {},
      );
      await settle();
      checkPool.fail = text => (/FROM pg_locks/.test(text) ? unreachable : undefined);
      timers.fire(2000);
      await settle();
      assert.equal(db.lockState(), 'lost', unreachable.message);
      assert.ok(session.released instanceof Error, 'the session is ended');
      assert.equal(
        lines[0],
        `The connection holding this gateway's database lock was lost (${unreachable.message}); taking the lock again. Until then the gateway refuses changes to its records and health checks report the database unavailable.`,
      );
      await db.close();
    }
  });

  it('Scenario: Given statements of different sizes on the lock session when they are sent then each has a time limit of 35 s plus a second for every 16 KB it sends, so a 3 MB record over a slow link is not given up at 35 s', async () => {
    assert.equal(SAVE_TIMEOUT_MS, 35_000);
    assert.equal(SLOWEST_LINK_BYTES_PER_SECOND, 16 * 1024);
    // Text, arrays of text (a batch of records), numbers, JSON and bytes, as pg sends them.
    assert.equal(
      statementBytes('SELECT $1', [['ab', 'é'], null, 7, { a: 1 }, Buffer.from('xyz')]),
      9 + 2 + 2 + 1 + 7 + 3,
    );
    const pool = lockPool();
    const db = createDatabase({ pool, log: () => {}, lockCheckMs: 0 });
    await db.lockGateway();
    const [session] = pool.server.clients;
    const upsert =
      'INSERT INTO documents (name, body) SELECT * FROM unnest($1::text[], $2::text[])';
    await db.lockedQuery(upsert, [['identities.json'], ['{}']]);
    await db.lockedQuery(upsert, [['integration-management.json'], ['x'.repeat(3_000_000)]]);
    const [small, large] = session.log.slice(-2).map(entry => entry.timeoutMs);
    assert.equal(small, 35_000 + 6, 'a small record: 35 s');
    // 3 MB at 16 KB/s is about 183 s more.
    assert.equal(large, 35_000 + Math.ceil(((3_000_000 + 27 + upsert.length) * 1000) / 16_384));
    assert.ok(large > 218_000 && large < 219_000);
    await db.close();
    const scaledPool = lockPool();
    const scaled = createDatabase({
      pool: scaledPool,
      log: () => {},
      lockCheckMs: 0,
      saveTimeoutMs: 1000,
      slowestLinkBytesPerSecond: 1000,
    });
    await scaled.lockGateway();
    await scaled.lockedQuery('SELECT $1', ['x'.repeat(2000)]);
    // 1 s, and 2009 bytes over a 1000-byte-a-second link.
    assert.equal(scaledPool.server.clients[0].log.at(-1).timeoutMs, 1000 + 2009);
    await scaled.close();
  });

  it('Scenario: Given malformed lock check times, save time limits or a non-function onSuperseded when a database is created then each is refused', () => {
    const pool = lockPool();
    assert.throws(() => createDatabase({ pool, lockCheckMs: -1 }), /Lock check times/);
    assert.throws(() => createDatabase({ pool, lockCheckTimeoutMs: 0 }), /Lock check times/);
    assert.throws(() => createDatabase({ pool, saveTimeoutMs: 0 }), /save time limit/);
    assert.throws(
      () => createDatabase({ pool, slowestLinkBytesPerSecond: 1.5 }),
      /slowest link speed/,
    );
    assert.throws(
      () => createDatabase({ pool, checkPool: { query() {} } }),
      /query, connect and end/,
    );
    assert.throws(() => createDatabase({ pool, onSuperseded: 'stop' }), /onSuperseded/);
    assert.throws(() => createDatabase({ pool }).onRelock('check'), /onRelock needs/);
  });
});

describe('Feature: a start waits for a database that is not reachable yet', () => {
  const refused = () =>
    Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:5432'), { code: 'ECONNREFUSED' });

  it('Scenario: Given connection, start-up and lock errors and configuration errors when they are classified then only the first kind is waited out, also inside a cause or an AggregateError', () => {
    for (const error of [
      refused(),
      Object.assign(new Error('the database system is starting up'), { code: '57P03' }),
      Object.assign(new Error('sorry, too many clients already'), { code: '53300' }),
      Object.assign(new Error('could not connect'), { code: '08006' }),
      new Error('Connection terminated unexpectedly'),
      new Error('timeout exceeded when trying to connect'),
      Object.assign(new Error('Database migration 0004_x failed'), { cause: refused() }),
      new AggregateError([refused()], 'connect failed'),
    ])
      assert.equal(transientDatabaseError(error), true, error.message);
    for (const error of [
      Object.assign(new Error('password authentication failed for user "threatlint"'), {
        code: '28P01',
      }),
      Object.assign(new Error('database "threatlint" does not exist'), { code: '3D000' }),
      Object.assign(new Error('syntax error'), { code: '42601' }),
      Object.assign(new Error('protocol violation'), { code: '08P01' }),
      new TypeError('THREATLINT_DATABASE_URL must start with postgres://'),
      Object.assign(new Error('changed both'), { code: 'documents_conflict' }),
      null,
    ])
      assert.equal(transientDatabaseError(error), false, String(error?.message));
  });

  it('Scenario: Given a database that refuses connections three times when the start waits then it retries with doubling delays, logs each attempt without the URL and resolves', async () => {
    let time = 0;
    const slept = [];
    const lines = [];
    let calls = 0;
    const result = await untilDatabaseReady(
      async attempt => {
        calls++;
        assert.equal(attempt, calls);
        if (calls <= 3) throw refused();
        return 'ready';
      },
      {
        waitMs: 300_000,
        now: () => time,
        sleep: async ms => {
          slept.push(ms);
          time += ms;
        },
        log: line => lines.push(line),
      },
    );
    assert.equal(result, 'ready');
    assert.deepEqual(slept, [1000, 2000, 4000]);
    assert.equal(
      lines[0],
      'The PostgreSQL database is not ready (attempt 1): connect ECONNREFUSED 127.0.0.1:5432. Trying again in 1 s; the gateway waits up to 300 s in all.',
    );
  });

  it('Scenario: Given a database that stays down when the wait runs out then the last error is thrown with the attempts and time waited, the delays never passing the limit', async () => {
    let time = 0;
    const slept = [];
    await assert.rejects(
      untilDatabaseReady(
        async () => {
          throw refused();
        },
        {
          waitMs: 10_000,
          maxDelayMs: 4000,
          now: () => time,
          sleep: async ms => {
            slept.push(ms);
            time += ms;
          },
          log: () => {},
        },
      ),
      error => error.code === 'ECONNREFUSED' && error.attempts === 5 && error.waitedMs === 10_000,
    );
    assert.deepEqual(slept, [1000, 2000, 4000, 3000]);
  });

  it('Scenario: Given a configuration error or a wait of zero when the start runs then it fails at once without sleeping', async () => {
    const sleep = async () => assert.fail('no wait');
    await assert.rejects(
      untilDatabaseReady(
        async () => {
          throw Object.assign(new Error('password authentication failed'), { code: '28P01' });
        },
        { waitMs: 300_000, sleep, log: () => {} },
      ),
      error => error.code === '28P01' && error.attempts === 1,
    );
    await assert.rejects(
      untilDatabaseReady(
        async () => {
          throw refused();
        },
        { waitMs: 0, sleep, log: () => {} },
      ),
      /ECONNREFUSED/,
    );
    await assert.rejects(
      untilDatabaseReady(async () => 1, { waitMs: -1 }),
      /waitMs/,
    );
  });

  it('Scenario: Given a stop request while the start waits then the wait ends at once with the abort', async () => {
    const stop = new AbortController();
    const waiting = untilDatabaseReady(
      async () => {
        throw refused();
      },
      { waitMs: 300_000, signal: stop.signal, log: () => {} },
    );
    await settle();
    stop.abort();
    await assert.rejects(waiting, error => error.name === 'AbortError');
  });
});
