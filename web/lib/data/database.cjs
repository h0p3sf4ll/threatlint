'use strict';

/**
 * The web gateway's PostgreSQL connection: a pool, parameterized queries, transactions, the schema
 * migration runner and a health probe. Only web-server.cjs creates it, from THREATLINT_DATABASE_URL;
 * profile workers never receive the URL or a connection. `pg` is required only here and only when a
 * URL is given, so the desktop Workbench and a gateway without a database never load it.
 */
const { MIGRATIONS } = require('./migrations.cjs');

/** The advisory lock that serializes migrate() across gateways sharing one database. */
const MIGRATION_LOCK = 7_204_301_911;
const HEALTH_TIMEOUT_MS = 2000;
const HEALTH_CACHE_MS = 1000;

function databaseError(message, cause) {
  return Object.assign(new Error(message), { code: 'database_unavailable', cause });
}

/** Parses a postgres:// or postgresql:// URL without ever echoing it: it can hold a password. */
function checkedUrl(url) {
  if (typeof url !== 'string' || !url.trim())
    throw new TypeError('THREATLINT_DATABASE_URL is empty; set it to a postgres:// URL');
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new TypeError(
      'THREATLINT_DATABASE_URL is not a valid URL; use postgres://user:password@host:port/database',
    );
  }
  if (!['postgres:', 'postgresql:'].includes(parsed.protocol))
    throw new TypeError('THREATLINT_DATABASE_URL must start with postgres:// or postgresql://');
  if (!parsed.pathname || parsed.pathname === '/')
    throw new TypeError(
      'THREATLINT_DATABASE_URL must name a database, as in postgres://host/threatlint',
    );
  return url;
}

function checkedMigrations(migrations) {
  const ids = new Set();
  for (const migration of migrations) {
    if (
      typeof migration?.id !== 'string' ||
      !/^\d{4}_[a-z0-9_]+$/.test(migration.id) ||
      typeof migration.sql !== 'string' ||
      !migration.sql.trim() ||
      ids.has(migration.id)
    )
      throw new TypeError('Database migrations need unique ids such as 0001_name and SQL text');
    ids.add(migration.id);
  }
  return migrations;
}

/**
 * Creates the gateway database. Give `url` (production) or `pool` (tests: any object with query,
 * connect and end like pg.Pool). Every query takes its values as parameters, never as SQL text.
 *
 * @returns {{ query(text: string, params?: unknown[]): Promise<{rows: object[], rowCount: number}>,
 *   transaction<T>(work: (client: {query: Function}) => Promise<T>): Promise<T>,
 *   migrate(): Promise<{ applied: string[] }>, healthy(): Promise<boolean>, close(): Promise<void> }}
 */
function createDatabase({
  url,
  pool,
  migrations = MIGRATIONS,
  log = message => console.error(message),
  now = Date.now,
} = {}) {
  checkedMigrations(migrations);
  if (!pool) {
    const connectionString = checkedUrl(url);
    // Lazy: only a gateway configured with a database loads the driver.
    const { Pool } = require('pg');
    pool = new Pool({
      connectionString,
      application_name: 'threatlint-web',
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
      statement_timeout: 30_000,
      query_timeout: 35_000,
    });
  }
  if (
    typeof pool?.query !== 'function' ||
    typeof pool.connect !== 'function' ||
    typeof pool.end !== 'function'
  )
    throw new TypeError('The database pool must provide query, connect and end');
  // An idle client that loses its connection emits on the pool; without a listener Node would exit.
  pool.on?.('error', error =>
    log(`PostgreSQL connection lost; the pool reconnects on the next query: ${error.message}`),
  );
  let closed = false,
    closing = null,
    health = null;

  function assertOpen() {
    if (closed) throw databaseError('The database connection is closed');
  }
  function checkedQuery(text, params) {
    if (typeof text !== 'string' || !text.trim())
      throw new TypeError('A SQL statement is required');
    if (!Array.isArray(params)) throw new TypeError('SQL parameters must be an array');
  }

  async function query(text, params = []) {
    checkedQuery(text, params);
    assertOpen();
    return pool.query(text, params);
  }

  async function transaction(work) {
    assertOpen();
    const client = await pool.connect();
    let broken = null;
    try {
      await client.query('BEGIN');
      const scoped = {
        query: (text, params = []) => {
          checkedQuery(text, params);
          return client.query(text, params);
        },
      };
      const result = await work(scoped);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        // A client that cannot roll back is discarded rather than returned to the pool.
        broken = rollbackError;
      }
      throw error;
    } finally {
      client.release(broken || undefined);
    }
  }

  async function migrate() {
    assertOpen();
    const client = await pool.connect();
    let broken = null;
    const applied = [];
    try {
      await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK]);
      try {
        await client.query(
          'CREATE TABLE IF NOT EXISTS schema_migrations (id text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())',
        );
        const done = new Set(
          (await client.query('SELECT id FROM schema_migrations')).rows.map(row => row.id),
        );
        for (const migration of migrations) {
          if (done.has(migration.id)) continue;
          await client.query('BEGIN');
          try {
            await client.query(migration.sql);
            await client.query('INSERT INTO schema_migrations (id) VALUES ($1)', [migration.id]);
            await client.query('COMMIT');
          } catch (error) {
            await client.query('ROLLBACK').catch(rollbackError => {
              broken = rollbackError;
            });
            throw databaseError(
              `Database migration ${migration.id} failed: ${error.message}. No later migration ran.`,
              error,
            );
          }
          applied.push(migration.id);
        }
      } finally {
        await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_LOCK]).catch(error => {
          // A session lock that cannot be released ends with the discarded connection.
          broken = broken || error;
        });
      }
    } finally {
      client.release(broken || undefined);
    }
    return { applied };
  }

  /** True when the database answers within 2 s. Checks are shared and reused for 1 s. */
  function healthy() {
    if (closed) return Promise.resolve(false);
    if (health && (health.pending || now() - health.at < HEALTH_CACHE_MS)) return health.result;
    let timer;
    const current = { result: null, pending: true, at: now() };
    current.result = Promise.race([
      Promise.resolve()
        .then(() => pool.query('SELECT 1'))
        .then(() => true),
      new Promise(resolve => {
        timer = setTimeout(() => resolve(false), HEALTH_TIMEOUT_MS);
        timer.unref?.();
      }),
    ])
      .catch(() => false)
      .finally(() => {
        clearTimeout(timer);
        current.pending = false;
        current.at = now();
      });
    health = current;
    return current.result;
  }

  function close() {
    if (closing) return closing;
    closed = true;
    closing = Promise.resolve().then(() => pool.end());
    return closing;
  }

  return { kind: 'postgres', query, transaction, migrate, healthy, close };
}

module.exports = { createDatabase, MIGRATION_LOCK };
