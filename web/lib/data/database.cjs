'use strict';

/**
 * The web gateway's PostgreSQL connection: a pool, parameterized queries, transactions, the schema
 * migration runner, the one-gateway-per-database lock (which also fences the gateway's record saves), a
 * start-up wait for a database that is not reachable yet and a health probe. Only web-server.cjs creates it, from THREATLINT_DATABASE_URL;
 * profile workers never receive the URL or a connection. `pg` is required only here and only when a
 * URL is given, so the desktop Workbench and a gateway without a database never load it.
 */
const crypto = require('node:crypto');
const { setTimeout: sleepFor } = require('node:timers/promises');
const { MIGRATIONS } = require('./migrations.cjs');

/** The advisory lock that serializes migrate(), whichever process runs it. */
const MIGRATION_LOCK = 7_204_301_911;
/**
 * The session advisory lock (this class, and a key from the schema name) that one gateway holds for its
 * whole life: the gateway serves its records from a snapshot and overwrites whole documents, so a second
 * gateway on the same tables would lose the first one's changes. Gateways in different schemas or
 * databases do not share tables and do not exclude each other.
 */
const GATEWAY_LOCK_CLASS = 720_430_191;
/**
 * Session settings for the connection that holds the gateway lock. PostgreSQL ends the session (and
 * frees the lock) about 90 s after a gateway host stops answering, instead of after the system's TCP
 * keepalive time, which is often two hours. The server's statement time limit, which counts the time a
 * statement takes to arrive, is lifted: each statement on this session has a time limit of its own
 * (lockedQuery), so a large save over a slow link is not cancelled at 30 s. A save never waits more
 * than 30 s for a row lock, and a statement still running when the gateway gives up its session ends
 * within 5 s (PostgreSQL 14 and later check that the client is still connected).
 */
const LOCK_SESSION_SETTINGS = Object.freeze([
  'SET tcp_keepalives_idle = 30',
  'SET tcp_keepalives_interval = 10',
  'SET tcp_keepalives_count = 6',
  'SET tcp_user_timeout = 90000',
  'SET statement_timeout = 0',
  'SET lock_timeout = 30000',
  'SET client_connection_check_interval = 5000',
]);
const HEALTH_TIMEOUT_MS = 2000;
const HEALTH_CACHE_MS = 1000;
/**
 * How often the lock connection is checked and how long a check may take. An idle lock session is
 * checked with SELECT 1 on it. While a record save runs on it, nothing is sent on the session (it
 * answers one statement at a time, so a check would only wait behind the save, time out on a large
 * save over a slow link or a busy server, and end the session mid-save, again at every retry): the
 * server is asked instead whether the lock session still holds the lock (pg_locks), on a check
 * connection of its own, outside the pool, so other traffic that keeps the pool busy (report library
 * downloads and publishing) never delays a check. Either way, a database that stops answering (a
 * network partition, a stopped or hung server) or a session the server ended is noticed within about
 * LOCK_CHECK_MS + LOCK_CHECK_TIMEOUT_MS (7 s), and the gateway's record saves stop with it. A lock
 * connection that died mid-save while the server still holds its session is noticed once the server
 * ends that session, within about 90 s (LOCK_SESSION_SETTINGS), or when the save reaches its time
 * limit. A server that still answers but cannot finish a save (a stalled disk) is not noticed by a
 * check, which PostgreSQL answers from memory, only by that time limit. The checks also keep the
 * session from ever being idle, so an idle_session_timeout cannot end it.
 *
 * The check connection is opened when the lock is taken and kept, so a server that later refuses new
 * connections (its connection limit reached by other clients, a changed password or pg_hba.conf) still
 * answers checks. When it has to be opened again meanwhile and the server refuses or resets it, the
 * check during a save is inconclusive, not a lost lock (UNREACHABLE_CODES): giving the session up
 * would end a healthy save, at every retry, and a server that refuses new connections would not let
 * the lock be taken back. The lock session's own error and end events, and the save's time limit,
 * still apply.
 */
const LOCK_CHECK_MS = 2000;
const LOCK_CHECK_TIMEOUT_MS = 5000;
/**
 * The errors of a check on the check connection that show the database unreachable from this host
 * (a connect or a query that timed out, no route to the host or its network): like a check without an
 * answer, they count as a lost lock. Any other error of that check is inconclusive.
 */
const UNREACHABLE_CODES = new Set([
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EHOSTDOWN',
  'ENETDOWN',
]);
const UNREACHABLE_MESSAGE =
  /timeout exceeded when trying to connect|Connection terminated due to connection timeout|Query read timeout/i;
/** The code of a check whose answer is that the lock session no longer holds the gateway lock. */
const LOCK_NOT_HELD = 'gateway_lock_not_held';
/**
 * The time limit of a statement on the lock session (a record save): SAVE_TIMEOUT_MS, plus one second
 * for every SLOWEST_LINK_BYTES_PER_SECOND bytes it sends, so a large record over a slow link is not cut
 * short (a 7 MB record: about 8 minutes). Past it, the session is given up and the save retried on a
 * new one.
 */
const SAVE_TIMEOUT_MS = 35_000;
const SLOWEST_LINK_BYTES_PER_SECOND = 16 * 1024;
/** The longest timer Node.js arms; a longer time limit is cut to it (about 24 days). */
const LONGEST_TIMER_MS = 2_147_483_647;
/** The error pg gives a statement that got no answer within its query_timeout (pg/lib/client.js). */
const QUERY_READ_TIMEOUT = 'Query read timeout';
/** The session holding a gateway lock, as pg_locks shows a two-key advisory lock in this database. */
const LOCK_HOLDER = `SELECT pid FROM pg_locks
WHERE locktype = 'advisory' AND granted AND classid = $1 AND objid = $2::bigint & 4294967295 AND objsubid = 2
AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`;

/** The bytes a statement sends: its text and its values, as pg serializes them (text, arrays, JSON). */
function statementBytes(text, params) {
  let bytes = Buffer.byteLength(text, 'utf8');
  const add = value => {
    if (value === null || value === undefined) return;
    if (Array.isArray(value)) return value.forEach(add);
    if (Buffer.isBuffer(value)) bytes += value.length;
    else if (typeof value === 'object') bytes += Buffer.byteLength(JSON.stringify(value), 'utf8');
    else bytes += Buffer.byteLength(String(value), 'utf8');
  };
  params.forEach(add);
  return bytes;
}

function databaseError(message, cause) {
  return Object.assign(new Error(message), { code: 'database_unavailable', cause });
}

/** Node network errors and PostgreSQL states that a database coming up, failing over or busy gives. */
const TRANSIENT_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ECONNABORTED',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'EHOSTDOWN',
  'ENETUNREACH',
  'ENETDOWN',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EPIPE',
  // admin_shutdown, crash_shutdown, cannot_connect_now (starting up), too_many_connections
  '57P01',
  '57P02',
  '57P03',
  '53300',
  // Another gateway's session still holds this database (it may be one that just stopped).
  'gateway_locked',
]);
const TRANSIENT_MESSAGE =
  /Connection terminated|timeout exceeded when trying to connect|connection timeout|the database system is (?:starting up|shutting down|in recovery mode)/i;

/**
 * Whether an error means the database is not reachable yet, as opposed to a configuration or schema
 * problem that waiting cannot fix (a wrong password, a missing database, a failed migration's SQL).
 * Looks through `cause` and AggregateError `errors`.
 */
function transientDatabaseError(error, depth = 0) {
  if (!error || typeof error !== 'object' || depth > 5) return false;
  const code = typeof error.code === 'string' ? error.code : '';
  // SQLSTATE class 08 is a connection exception; 08P01 (protocol violation) is not a server coming up.
  if (TRANSIENT_CODES.has(code) || (/^08[0-9A-Z]{3}$/.test(code) && code !== '08P01')) return true;
  if (typeof error.message === 'string' && TRANSIENT_MESSAGE.test(error.message)) return true;
  if (
    Array.isArray(error.errors) &&
    error.errors.some(item => transientDatabaseError(item, depth + 1))
  )
    return true;
  return transientDatabaseError(error.cause, depth + 1);
}

/** Whether a lock check's error shows the database unreachable from this host (UNREACHABLE_CODES). */
function unreachableError(error, depth = 0) {
  if (!error || typeof error !== 'object' || depth > 5) return false;
  if (typeof error.code === 'string' && UNREACHABLE_CODES.has(error.code)) return true;
  if (typeof error.message === 'string' && UNREACHABLE_MESSAGE.test(error.message)) return true;
  // A connect that tried several addresses fails with an AggregateError of their errors.
  return (
    Array.isArray(error.errors) && error.errors.some(item => unreachableError(item, depth + 1))
  );
}

/**
 * Runs attempt() until it resolves, waiting out a database that is not reachable yet: an error that
 * transientDatabaseError accepts is retried after initialDelayMs, doubling up to maxDelayMs, for at most
 * waitMs in all; any other error is thrown at once, and the last one when the time is up, with
 * `attempts` and `waitedMs` on it. Each retry is logged, without the URL. An aborted signal stops the
 * wait (the abort reason is thrown).
 */
async function untilDatabaseReady(
  attempt,
  {
    waitMs,
    initialDelayMs = 1000,
    maxDelayMs = 30_000,
    log = message => console.error(message),
    now = Date.now,
    sleep = (ms, signal) => sleepFor(ms, undefined, { signal }),
    signal,
  } = {},
) {
  if (!Number.isSafeInteger(waitMs) || waitMs < 0)
    throw new TypeError('waitMs must be whole milliseconds');
  const started = now();
  for (let attempts = 1; ; attempts++) {
    signal?.throwIfAborted();
    try {
      return await attempt(attempts);
    } catch (error) {
      signal?.throwIfAborted();
      const waited = now() - started;
      const remaining = waitMs - waited;
      if (!transientDatabaseError(error) || remaining <= 0)
        throw Object.assign(error, { attempts, waitedMs: waited });
      const delay = Math.min(
        remaining,
        maxDelayMs,
        initialDelayMs * 2 ** Math.min(attempts - 1, 30),
      );
      log(
        `The PostgreSQL database is not ready (attempt ${attempts}): ${error.message}. Trying again in ${Math.ceil(delay / 1000)} s; the gateway waits up to ${Math.round(waitMs / 1000)} s in all.`,
      );
      await sleep(delay, signal);
    }
  }
}

/** A 32-bit lock key for a schema name, the same in every gateway. */
function schemaLockKey(schema) {
  return crypto
    .createHash('sha256')
    .update(String(schema || ''), 'utf8')
    .digest()
    .readInt32BE(0);
}

function gatewayLockedError(schema) {
  return Object.assign(
    new Error(
      `Another Threatlint gateway is using this database (schema ${schema || 'unknown'}). Only one gateway may use a database: stop the other gateway, or give each gateway its own database or schema. ` +
        'A gateway host that stopped without closing its connection holds it for up to about two minutes more (see "One gateway per database" in deploy/postgres/README.md).',
    ),
    { code: 'gateway_locked', schema },
  );
}

/**
 * The end of a gateway that lost its database lock to another gateway, or found its records changed
 * while it did not hold the lock: its snapshot can no longer be trusted, so it must stop (main() exits
 * with status 1 and systemd starts it again, from a fresh snapshot).
 */
function supersededError(reason) {
  return Object.assign(
    new Error(
      `This gateway lost its database lock and ${reason}. It refuses every change from now on and stops, so that it never serves or saves records another gateway changed; a restart loads them again. See "One gateway per database" in deploy/postgres/README.md.`,
    ),
    { code: 'gateway_superseded' },
  );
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
 * connect and end like pg.Pool). Every query takes its values as parameters, never as SQL text. With a
 * URL, the lock checks get a pool of one connection of their own (checkPool); a test that gives a pool
 * may give checkPool too, and otherwise its checks use the pool.
 *
 * The gateway lock (lockGateway) is held on a connection of its own, checked every lockCheckMs (with
 * SELECT 1 on it, or, while lockedQuery statements run on it, by asking the server on the check
 * connection whether that session still holds the lock; a refused check connection is inconclusive,
 * not a lost lock). Each lockedQuery statement has a time limit
 * of saveTimeoutMs plus one second per slowestLinkBytesPerSecond bytes it sends; past it the session is
 * given up and the lock taken again. Once it is taken, lockedQuery() runs statements on that
 * connection only, so a statement that must not land after another gateway took over (a record save)
 * cannot: the server ends a session's statements with the session, and while the lock is lost a
 * statement is refused (code 'gateway_lock_lost'). A lost lock is taken back in the
 * background; before it counts as held again, every check given to onRelock(check) must pass. When
 * another gateway holds the lock, or a check fails, the database is superseded: lockState() says so,
 * lockedQuery() refuses with code 'gateway_superseded' and onSuperseded(error) is called once, for the
 * gateway to stop.
 *
 * @returns {{ query(text: string, params?: unknown[]): Promise<{rows: object[], rowCount: number}>,
 *   lockedQuery(text: string, params?: unknown[]): Promise<{rows: object[], rowCount: number}>,
 *   transaction<T>(work: (client: {query: Function}) => Promise<T>): Promise<T>,
 *   migrate(): Promise<{ applied: string[] }>, lockGateway(): Promise<void>,
 *   lockState(): 'none'|'held'|'lost'|'superseded'|'closed',
 *   onRelock(check: (query: Function) => Promise<void>, resumed?: () => void): void,
 *   healthy(): Promise<boolean>, close(): Promise<void> }}
 */
function createDatabase({
  url,
  pool,
  checkPool,
  migrations = MIGRATIONS,
  log = message => console.error(message),
  now = Date.now,
  timers = { setTimeout, clearTimeout },
  lockCheckMs = LOCK_CHECK_MS,
  lockCheckTimeoutMs = LOCK_CHECK_TIMEOUT_MS,
  saveTimeoutMs = SAVE_TIMEOUT_MS,
  slowestLinkBytesPerSecond = SLOWEST_LINK_BYTES_PER_SECOND,
  onSuperseded = null,
} = {}) {
  checkedMigrations(migrations);
  if (
    !Number.isSafeInteger(lockCheckMs) ||
    lockCheckMs < 0 ||
    !Number.isSafeInteger(lockCheckTimeoutMs) ||
    lockCheckTimeoutMs < 1
  )
    throw new TypeError('Lock check times must be whole milliseconds');
  if (
    !Number.isSafeInteger(saveTimeoutMs) ||
    saveTimeoutMs < 1 ||
    !Number.isSafeInteger(slowestLinkBytesPerSecond) ||
    slowestLinkBytesPerSecond < 1
  )
    throw new TypeError('The save time limit and the slowest link speed must be positive integers');
  if (onSuperseded !== null && typeof onSuperseded !== 'function')
    throw new TypeError('onSuperseded must be a function');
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
    // The lock check's own connection, opened when the lock is taken and kept open (with TCP
    // keepalives, so a firewall or NAT does not drop it between saves): never queued behind the pool's
    // other traffic, and still there when the server refuses new connections. A check without an
    // answer in time is discarded with its connection, and the next check opens a new one.
    checkPool = new Pool({
      connectionString,
      application_name: 'threatlint-web-lock-check',
      max: 1,
      idleTimeoutMillis: 0,
      keepAlive: true,
      keepAliveInitialDelayMillis: 10_000,
      connectionTimeoutMillis: lockCheckTimeoutMs,
      statement_timeout: lockCheckTimeoutMs,
      query_timeout: lockCheckTimeoutMs,
    });
  }
  checkPool = checkPool || pool;
  for (const candidate of [pool, checkPool])
    if (
      typeof candidate?.query !== 'function' ||
      typeof candidate.connect !== 'function' ||
      typeof candidate.end !== 'function'
    )
      throw new TypeError('The database pool must provide query, connect and end');
  // An idle client that loses its connection emits on the pool; without a listener Node would exit.
  for (const candidate of new Set([pool, checkPool]))
    candidate.on?.('error', error =>
      log(`PostgreSQL connection lost; the pool reconnects on the next query: ${error.message}`),
    );
  let closed = false,
    closing = null,
    health = null,
    // The gateway lock: the session holding it ({ client, pid }), whether it was ever taken, whether it
    // was lost and is being taken back, and the reason this gateway was superseded, if it was.
    lock = null,
    locked = false,
    lockLost = false,
    superseded = null,
    lockPid = null,
    relockTimer = null,
    relockAttempts = 0,
    checkTimer = null;
  const relockChecks = [];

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

  /**
   * Opens a session of its own and takes the gateway lock on it. Resolves to { client, pid, schema }
   * with the client still checked out; rejects with code 'gateway_locked' (and `schema`) when another
   * session holds the lock, after resetting the client's session settings and giving it back.
   */
  async function takeLock() {
    const client = await pool.connect();
    // A checked-out client that fails emits 'error'; without a listener Node would exit. A client that
    // goes back to the pool sheds it, so repeated attempts never pile listeners onto one connection.
    const ignore = () => {};
    client.on?.('error', ignore);
    const giveBack = error => {
      client.removeListener?.('error', ignore);
      client.release(error);
    };
    let taken = false,
      schema = '',
      pid = null;
    try {
      for (const setting of LOCK_SESSION_SETTINGS) await client.query(setting).catch(() => {});
      const session = (
        await client.query('SELECT current_schema() AS schema, pg_backend_pid() AS pid')
      ).rows[0];
      schema = session?.schema || '';
      pid = session?.pid ?? null;
      const { rows } = await client.query('SELECT pg_try_advisory_lock($1, $2) AS locked', [
        GATEWAY_LOCK_CLASS,
        schemaLockKey(schema),
      ]);
      taken = rows[0]?.locked === true;
    } catch (error) {
      giveBack(error);
      throw error;
    }
    if (!taken) {
      // The lock session settings (no server-side statement time limit among them) must not stay on a
      // connection that goes back to the pool: RESET ALL restores the pool's own (its connection
      // options), and a connection that cannot be reset is ended instead of pooled.
      giveBack(
        await client.query('RESET ALL').then(
          () => undefined,
          error => error,
        ),
      );
      throw gatewayLockedError(schema);
    }
    return { client, pid, schema };
  }
  /**
   * Makes a taken lock the held one: it watches the connection and checks it every lockCheckMs. The
   * check connection of its own (a URL-made database) is opened now, while the server accepts
   * connections, and kept for the checks that run during saves.
   */
  function hold(taken) {
    // running: the lockedQuery statements sent on this session and not answered yet; unconfirmed:
    // whether the last check during a save was inconclusive (logged once until a check confirms).
    const held = {
      ...taken,
      running: 0,
      unconfirmed: false,
      lost: error => lockConnectionLost(held, error),
    };
    taken.client.on?.('error', held.lost);
    taken.client.on?.('end', held.lost);
    lock = held;
    locked = true;
    lockLost = false;
    lockPid = taken.pid;
    if (lockCheckMs && checkPool !== pool)
      Promise.resolve()
        .then(() => checkPool.query('SELECT 1'))
        .catch(error => {
          if (!closed)
            log(
              `The lock check connection could not be opened yet; it is opened again when a check needs it: ${error.message}`,
            );
        });
    scheduleCheck(held);
  }
  function scheduleCheck(held) {
    if (!lockCheckMs || closed || lock !== held) return;
    checkTimer = timers.setTimeout(() => {
      checkTimer = null;
      checkLock(held);
    }, lockCheckMs);
    checkTimer?.unref?.();
  }
  /**
   * Resolves when the server reports, on the check connection (another session), that the held session
   * still holds the gateway lock; rejects when it names no session or another one.
   */
  async function serverHolds(held) {
    const holder = await lockHolder(held.schema);
    if (holder === null || held.pid === null || String(holder) !== String(held.pid))
      throw Object.assign(
        new Error('the database reports that the lock session no longer holds the lock'),
        { code: LOCK_NOT_HELD },
      );
  }
  /**
   * Checks the held lock; no answer within lockCheckTimeoutMs counts as a lost connection. An idle
   * session is sent SELECT 1, and any failure of it counts as lost too. While lockedQuery statements
   * run on it, nothing is sent there: the session answers one statement at a time, so a check would
   * only measure how long they take (a large record save over a slow link, a busy server), and ending
   * the session for that would kill the save, and every retry of it. The server is asked on the check
   * connection instead whether the session still holds the lock: a partition or a stopped server leaves
   * that question unanswered too (or fails it as unreachable), and a session the server ended no longer
   * holds it. The check connection is not the pool's, so a pool kept busy by other traffic never
   * delays that answer. Any other failure of that question (the server refused or reset a new check
   * connection) is inconclusive: the lock is kept, and the next check comes due as usual.
   */
  function checkLock(held) {
    if (closed || lock !== held) return;
    const running = held.running > 0;
    let timer, answered;
    // Sent now, in this turn, so no save can be queued on the session ahead of a SELECT 1.
    try {
      answered = Promise.resolve(running ? serverHolds(held) : held.client.query('SELECT 1'));
    } catch (error) {
      answered = Promise.reject(error);
    }
    Promise.race([
      answered.then(
        () => null,
        error => {
          if (!running || error?.code === LOCK_NOT_HELD || unreachableError(error)) throw error;
          return error;
        },
      ),
      new Promise((_, reject) => {
        timer = timers.setTimeout(
          () =>
            reject(
              new Error(
                running
                  ? `the database did not confirm the lock within ${lockCheckTimeoutMs} ms while a save ran on the lock connection`
                  : `the lock connection did not answer within ${lockCheckTimeoutMs} ms`,
              ),
            ),
          lockCheckTimeoutMs,
        );
        timer?.unref?.();
      }),
    ]).then(
      inconclusive => {
        timers.clearTimeout(timer);
        if (lock !== held) return;
        if (!inconclusive) held.unconfirmed = false;
        else if (!held.unconfirmed) {
          held.unconfirmed = true;
          log(
            `The database lock could not be confirmed while a save ran on the lock connection (${inconclusive.message}). Nothing shows the database unreachable, so the lock is kept; the lock connection's own errors and the save's time limit still end it.`,
          );
        }
        scheduleCheck(held);
      },
      error => {
        timers.clearTimeout(timer);
        lockConnectionLost(held, error);
      },
    );
  }

  /**
   * Takes the gateway lock on a connection of its own and keeps that connection for the gateway's
   * life; close() ends it, which frees the lock. Rejects with code 'gateway_locked' when another
   * session holds it. If the connection is lost later (an error, its end, or a failed check), the lock
   * is taken again in the background with backoff, and healthy() reports false and lockedQuery()
   * refuses until it is held again.
   */
  async function lockGateway() {
    assertOpen();
    if (lock) return;
    const taken = await takeLock();
    if (closed || lock) {
      // Closed (or locked by a concurrent call) meanwhile: ending this session frees what it took.
      taken.client.release(true);
      assertOpen();
      return;
    }
    hold(taken);
  }
  function lockConnectionLost(held, error) {
    if (lock !== held) return;
    lock = null;
    if (checkTimer) timers.clearTimeout(checkTimer);
    checkTimer = null;
    // Ending the session (rather than pooling the client) frees the lock if the server still holds it.
    held.client.release(error instanceof Error ? error : true);
    if (closed || superseded) return;
    lockLost = true;
    log(
      `The connection holding this gateway's database lock was lost${error?.message ? ` (${error.message})` : ''}; taking the lock again. Until then the gateway refuses changes to its records and health checks report the database unavailable.`,
    );
    relock();
  }
  function supersede(error) {
    if (superseded || closed) return;
    superseded = error;
    lockLost = true;
    if (relockTimer) timers.clearTimeout(relockTimer);
    relockTimer = null;
    log(error.message);
    try {
      onSuperseded?.(error);
    } catch (callbackError) {
      log(`Stopping the superseded gateway failed: ${callbackError.message}`);
    }
  }
  /** The process id of the session that holds the gateway lock for schema now, or null. */
  async function lockHolder(schema) {
    const { rows } = await checkPool.query(LOCK_HOLDER, [
      GATEWAY_LOCK_CLASS,
      schemaLockKey(schema),
    ]);
    return rows[0]?.pid ?? null;
  }
  function relock() {
    if (closed || superseded || relockTimer) return;
    const delay = Math.min(30_000, 1000 * 2 ** Math.min(relockAttempts++, 5));
    relockTimer = timers.setTimeout(() => {
      relockTimer = null;
      takeLock().then(
        async taken => {
          if (closed || superseded) return taken.client.release(true);
          // Not held yet: nothing is saved until every check has passed on this very session.
          const query = (text, params = []) => {
            checkedQuery(text, params);
            return taken.client.query(text, params);
          };
          try {
            for (const { check } of relockChecks) await check(query);
          } catch (error) {
            taken.client.release(true);
            if (closed) return;
            if (error?.code === 'gateway_superseded') return supersede(error);
            log(
              `The gateway's database lock was taken again but could not be checked yet: ${error.message}`,
            );
            return relock();
          }
          if (closed || superseded) return taken.client.release(true);
          hold(taken);
          relockAttempts = 0;
          log('This gateway holds its database lock again.');
          for (const { resumed } of relockChecks) resumed?.();
        },
        async error => {
          if (closed || superseded) return;
          if (error.code === 'gateway_locked') {
            // Its own old session, not yet ended by the server, is waited out; any other is a gateway.
            const holder = await lockHolder(error.schema).catch(() => undefined);
            if (closed || superseded) return;
            if (holder !== undefined && holder !== null && String(holder) !== String(lockPid))
              return supersede(supersededError('another gateway holds it now'));
            log(`This gateway could not take its database lock back yet: ${error.message}`);
          } else log(`The gateway's database lock could not be taken again yet: ${error.message}`);
          relock();
        },
      );
    }, delay);
    relockTimer?.unref?.();
  }

  /** Ends a pool (the gateway's, or the lock check's own) and its connections. */
  function endPool(pool) {
    return pool.end();
  }

  /** 'none' (never locked), 'held', 'lost' (being taken back), 'superseded' or 'closed'. */
  function lockState() {
    if (closed) return 'closed';
    if (superseded) return 'superseded';
    if (lock && !lockLost) return 'held';
    return locked ? 'lost' : 'none';
  }

  /** A lockedQuery statement's time limit: saveTimeoutMs plus a second per slowest-link second. */
  function timeLimit(text, params) {
    const bytes = statementBytes(text, params);
    return Math.min(
      LONGEST_TIMER_MS,
      saveTimeoutMs + Math.ceil((bytes * 1000) / slowestLinkBytesPerSecond),
    );
  }

  /**
   * Runs a statement on the gateway lock's own session, so it can only run while this gateway holds the
   * lock. Before the lock is first taken it runs on the pool (a database used without the lock). The
   * statement's time limit grows with its size (timeLimit), and the session has no server-side limit
   * (LOCK_SESSION_SETTINGS). A statement that reaches its time limit gives the session up: pg keeps
   * waiting for its answer on the connection, which sends nothing else until then, so the lock is
   * taken again on a new one.
   */
  async function lockedQuery(text, params = []) {
    checkedQuery(text, params);
    assertOpen();
    if (superseded) throw superseded;
    if (lock && !lockLost) {
      const held = lock;
      const limitMs = timeLimit(text, params);
      held.running++;
      try {
        return await held.client.query({ text, values: params, query_timeout: limitMs });
      } catch (error) {
        if (error?.message === QUERY_READ_TIMEOUT)
          lockConnectionLost(
            held,
            new Error(
              `a save on the lock connection got no answer within its time limit of ${Math.round(limitMs / 1000)} s`,
            ),
          );
        throw error;
      } finally {
        held.running--;
      }
    }
    if (!locked) return pool.query(text, params);
    throw Object.assign(
      databaseError(
        'This gateway does not hold its database lock right now; the statement was not sent. It is taken back in the background.',
      ),
      { code: 'gateway_lock_lost' },
    );
  }

  /**
   * Registers a check that a lock taken back must pass before anything is saved again (it runs on the
   * lock's session, through the query function it is given), and a function called once it is held
   * again. A check that throws an error with code 'gateway_superseded' supersedes this gateway.
   */
  function onRelock(check, resumed) {
    if (typeof check !== 'function' || (resumed !== undefined && typeof resumed !== 'function'))
      throw new TypeError('onRelock needs a check function (and optionally a resumed function)');
    relockChecks.push({ check, resumed });
  }

  /**
   * True when the database answers within 2 s (and, once this gateway has taken its lock, while it
   * holds it). Checks are shared and reused for 1 s.
   */
  function healthy() {
    if (closed || lockLost || superseded) return Promise.resolve(false);
    if (health && (health.pending || now() - health.at < HEALTH_CACHE_MS)) return health.result;
    let timer;
    const current = { result: null, pending: true, at: now() };
    current.result = Promise.race([
      Promise.resolve()
        .then(() => pool.query('SELECT 1'))
        .then(() => true),
      new Promise(resolve => {
        // Not unref'd: readiness awaits this bound (finally clears it), so the process waits for it.
        timer = setTimeout(() => resolve(false), HEALTH_TIMEOUT_MS);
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
    if (relockTimer) timers.clearTimeout(relockTimer);
    relockTimer = null;
    if (checkTimer) timers.clearTimeout(checkTimer);
    checkTimer = null;
    const held = lock;
    lock = null;
    // Ending the lock's session frees the lock; pool.end() would otherwise wait for that client.
    held?.client.release(true);
    closing = Promise.resolve()
      .then(() => Promise.all([...new Set([pool, checkPool])].map(endPool)))
      .then(() => {});
    return closing;
  }

  return {
    kind: 'postgres',
    query,
    lockedQuery,
    transaction,
    migrate,
    lockGateway,
    lockState,
    onRelock,
    healthy,
    close,
  };
}

module.exports = {
  createDatabase,
  transientDatabaseError,
  untilDatabaseReady,
  GATEWAY_LOCK_CLASS,
  MIGRATION_LOCK,
  SAVE_TIMEOUT_MS,
  SLOWEST_LINK_BYTES_PER_SECOND,
  schemaLockKey,
  statementBytes,
};
