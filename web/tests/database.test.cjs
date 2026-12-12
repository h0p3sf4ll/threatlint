'use strict';

/**
 * The gateway database (web/lib/data/database.cjs) over an injected fake pg pool: no server, no network.
 * The real-server behavior is covered by the opt-in library-database-integration.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { createDatabase, MIGRATION_LOCK } = require('../lib/data/database.cjs');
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
    for (const table of ['library_reports', 'library_artifacts', 'library_findings'])
      assert.match(
        sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${table} \\(\\s*scope text NOT NULL,`),
      );
    assert.match(sql, /PRIMARY KEY \(scope, id\)/);
    assert.match(sql, /PRIMARY KEY \(scope, report_id, format\)/);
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
