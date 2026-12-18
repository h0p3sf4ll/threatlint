'use strict';

/**
 * A Supabase project for tests, backed by a throwaway PostgreSQL database with the REAL migrations
 * (every deploy/supabase/migrations/*.sql, in name order) applied, behind fetchImpl: the shared
 * library's Node side (lib/shared-library) talks to it exactly as it talks to a project, and row
 * level security, the grants and the security definer functions decide every answer.
 *
 *   const project = await supabaseProject(t, { users: [ALICE, BOB, CAROL], members: [ALICE, BOB] });
 *   createWorkbench({ integrations: { sharedLibrary: { fetchImpl: project.fetchImpl, now: project.now } } })
 *
 * The database (supabaseDatabase, shared with the shared-library and directory suites) stubs what the
 * migrations rely on, as a project has it: the API roles anon, authenticated and service_role,
 * auth.users (with GoTrue's deleted_at and banned_until) with auth.uid() and auth.jwt() reading
 * request.jwt.claims as PostgREST sets them, storage.buckets and storage.objects (row level security
 * on, with current Storage's user_metadata column) with storage.foldername(), the extensions schema
 * (the migration installs pgcrypto there), and Supabase's default privileges (every new public table,
 * function and sequence granted to the API roles), so the migrations' revokes are what keeps them out.
 * Every migration is applied in order, and the latest once more. Each file runs on a connection of
 * its own that is closed afterwards, so what a file sets for its session (0001's guard makes the rest
 * of a session read-only once 0002 is applied) never reaches a later query.
 *
 * Vault is a shim: vault.secrets keeps each secret in plain text, and vault.decrypted_secrets,
 * vault.create_secret(new_secret, new_name, new_description, new_key_id) and
 * vault.update_secret(secret_id, new_secret, new_name, new_description, new_key_id) have the names and
 * arguments the migration calls. Vault's encryption with the project's root key is not modelled, so
 * no test asserts on vault.secrets.secret. No API role has USAGE on the vault schema.
 *
 * The services, as far as the Workbench uses them, follow the real ones (supabase/auth, PostgREST,
 * supabase/storage; supa-review/review-1.md has the verified details):
 *
 * - Every request needs the project's apikey (401 Invalid API key otherwise).
 * - GoTrue (/auth/v1):
 *   - POST /otp { email, create_user: false }: an unknown email is 422 otp_disabled, an unconfirmed
 *     user 422 signup_disabled, a second code within emailFrequencySeconds 429
 *     over_email_send_rate_limit. Otherwise the code is "mailed": project.lastCode(email).
 *   - POST /verify { type: 'email', email, token }: the last code, within otpExpirySeconds and used
 *     once; anything else is 403 otp_expired. Answers a session (a new session id).
 *   - POST /token?grant_type=refresh_token { refresh_token }: single-use rotation. A revoked token
 *     that is the parent of the session's active one answers the active pair (a lost answer); any
 *     other revoked token within reuseIntervalSeconds of its revocation is swapped once more; later,
 *     the whole family is revoked and the answer is 400 refresh_token_already_used. An unknown token
 *     is 400 refresh_token_not_found.
 *   - POST /logout?scope=local|global|others needs a valid access token (401 no_authorization, 403
 *     bad_jwt when expired or unknown, 403 session_not_found when the session is gone) and answers 204.
 *   - Errors are { code: '<string>', message } with X-Supabase-Api-Version 2024-01-01, else the older
 *     { code: <status>, error_code, msg }; the x-sb-error-code header is always set.
 *   Access and refresh tokens are opaque strings the emulator maps to a user, a session and an expiry
 *   (project.now() is the clock; advance(ms) moves it, expireAccessTokens() expires every issued
 *   access token on the server side only). PostgREST and Storage check only that an access token is
 *   known and unexpired, as they check a JWT's signature and exp: a token outlives its session.
 * - PostgREST (/rest/v1), each request one transaction with SET LOCAL ROLE authenticated (anon
 *   without a token), statement_timeout 8s (Supabase's authenticated default; anon 3s) and
 *   request.jwt.claims set for the transaction, as PostgREST does:
 *   - POST /rpc/<fn> { named args }: SELECT public.<fn>(arg := …) over json_to_record of the body, the
 *     overload chosen by its argument names (404 PGRST202 when none fits); the answer is the result.
 *     A function declared with its own statement_timeout (SET in pg_proc.proconfig) runs under that
 *     one instead of the role's, as PostgREST 12 and later hoist it into the transaction.
 *   - GET /<table>?select=a,b&col=eq.v&col=is.null&limit=n (eq, neq, gt, gte, lt, lte, is): a JSON array.
 *   - Errors are { code, message, details, hint } with PostgREST's status: 42501 401 for anon and 403
 *     for authenticated, P0001 400, 23503 and 23505 409, 42883 and 42P01 404, 08* and 53* 503, 25*,
 *     2D*, 38*, 39*, 3B*, 40*, 54* to 58*, F0*, HV*, P0* (not P0001) and XX* 500, anything else 400
 *     (so another 23xxx, a 23514 check violation, is 400 as PostgREST answers it). An unknown token is
 *     401 PGRST301, an expired one 401 PGRST303 'JWT expired'.
 * - Storage (/storage/v1), bucket threatlint-reports with the bucket row's own limits:
 *   - POST /object/<bucket>/<name> (x-upsert): the object row is written AS the member, so the
 *     storage.objects policies decide (owner_id = sub, metadata { size, mimetype, … }, user_metadata
 *     {} as Storage writes it when the upload sends none; an upsert keeps created_at and sets
 *     updated_at); the bucket's
 *     file_size_limit (413 EntityTooLarge) and allowed_mime_types (415 InvalidMimeType, parameters such
 *     as charset ignored) are enforced first. The bytes are kept in memory (project.objects). Without
 *     x-upsert: true (x-upsert: false, or no header) a name that exists answers Duplicate (409) and
 *     the row and its bytes stay as they were; with it, the update policies decide.
 *   - GET /object/authenticated/<bucket>/<name>: the row is selected through the policies.
 *   - POST /object/move { bucketId, sourceKey, destinationKey }, as storage-api's move is understood
 *     (unverified), in one transaction AS the member: the source row is selected through the policies
 *     (none: NoSuchKey), then UPDATE … SET name = destinationKey, updated_at = now() … RETURNING id,
 *     so the update policy's USING sees the source row, its WITH CHECK the moved row (which keeps the
 *     source's id), and the select policies the moved row (RETURNING); the insert policy is not
 *     asked. A refusal or no row updated is AccessDenied, a destination that exists Duplicate (409).
 *     The bytes move with the row; answers { message: 'Successfully moved' }.
 *   - DELETE /object/<bucket> { prefixes: [names] }: exactly those names (1 to 1000), through the
 *     policies; answers the deleted rows.
 *   - Errors are HTTP 400 (500 for a 500) with the real status in the body: { statusCode: '<real>',
 *     code, error, message }: InvalidJWT (400), AccessDenied (403, error Unauthorized), NoSuchKey (404,
 *     error not_found), Duplicate (409), EntityTooLarge (413), InvalidMimeType (415).
 *
 * project.offline = true makes every request fail as a network error. project.calls lists what was
 * asked ('POST /auth/v1/otp', 'rpc:threatlint_publish_report', 'GET /rest/v1/threatlint_members',
 * 'upload:<name>', 'download:<name>', 'move:<name>', 'remove:<n>'). project.db.query runs SQL as the
 * superuser (the project owner in the SQL editor). Members are added and removed as the owner does
 * it, with threatlint_private.add_member and remove_member_by_id: a removed member's row stays.
 *
 * Opt-in: SKIP says why when THREATLINT_TEST_DATABASE_URL does not name a loopback postgres:// server.
 * The role in the URL must be a superuser, as a throwaway container's default user is: each database
 * threatlint_supabase_<hex> is created for one scenario and dropped afterwards, and the cluster roles
 * anon and authenticated (NOLOGIN) and service_role (NOLOGIN BYPASSRLS) are created once when missing
 * and left in place. The server needs the pgcrypto contrib extension.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DATABASE_URL = process.env.THREATLINT_TEST_DATABASE_URL || '';

function loopbackUrl(text) {
  try {
    const url = new URL(text);
    return (
      ['postgres:', 'postgresql:'].includes(url.protocol) &&
      ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)
    );
  } catch {
    return false;
  }
}

const SKIP = loopbackUrl(DATABASE_URL)
  ? false
  : 'set THREATLINT_TEST_DATABASE_URL to a loopback postgres:// URL to run against PostgreSQL';

const MIGRATIONS_DIR = path.join(__dirname, '..', '..', '..', 'deploy', 'supabase', 'migrations');

/** Every migration, in the order a project applies them: [{ name, sql }] by file name. */
const MIGRATIONS = Object.freeze(
  fs
    .readdirSync(MIGRATIONS_DIR)
    .filter(name => name.endsWith('.sql'))
    .sort()
    .map(name =>
      Object.freeze({ name, sql: fs.readFileSync(path.join(MIGRATIONS_DIR, name), 'utf8') }),
    ),
);

/** The latest migration's SQL. */
const MIGRATION = MIGRATIONS.at(-1).sql;

/**
 * The index in MIGRATIONS of through: a file name, or its number ('0001'). Unknown names throw, so a
 * renamed file fails its suites instead of applying the wrong set.
 */
function migrationIndex(through) {
  const index = MIGRATIONS.findIndex(
    migration => migration.name === through || migration.name.startsWith(`${through}_`),
  );
  if (index < 0) throw new Error(`No migration ${through} in deploy/supabase/migrations`);
  return index;
}

/** Supabase's API roles: cluster-wide, so created only when missing (a parallel run may race). */
const ROLES = `DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    CREATE ROLE service_role NOLOGIN NOINHERIT BYPASSRLS;
  END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $$`;

/** The Supabase platform pieces the migrations depend on, as a project has them. */
const SUPABASE_STUB = `
CREATE SCHEMA auth;
CREATE TABLE auth.users (
  id uuid PRIMARY KEY,
  email text,
  email_confirmed_at timestamptz,
  encrypted_password text,
  is_anonymous boolean NOT NULL DEFAULT false,
  -- GoTrue's soft delete and ban.
  deleted_at timestamptz,
  banned_until timestamptz
);
CREATE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb $$;
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT nullif(auth.jwt() ->> 'sub', '')::uuid $$;
CREATE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT auth.jwt() ->> 'role' $$;
GRANT USAGE ON SCHEMA auth TO anon, authenticated;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA auth TO anon, authenticated;

CREATE SCHEMA storage;
CREATE TABLE storage.buckets (
  id text PRIMARY KEY,
  name text NOT NULL,
  owner uuid,
  public boolean DEFAULT false,
  file_size_limit bigint,
  allowed_mime_types text[],
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);
CREATE TABLE storage.objects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bucket_id text REFERENCES storage.buckets (id),
  name text,
  owner_id text,
  metadata jsonb,
  user_metadata jsonb,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now(),
  UNIQUE (bucket_id, name)
);
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
CREATE FUNCTION storage.foldername(name text) RETURNS text[] LANGUAGE plpgsql AS $$
DECLARE _parts text[];
BEGIN
  SELECT string_to_array(name, '/') INTO _parts;
  RETURN _parts[1 : array_length(_parts, 1) - 1];
END $$;
GRANT USAGE ON SCHEMA storage TO anon, authenticated;
GRANT ALL ON storage.objects, storage.buckets TO anon, authenticated;

GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO anon, authenticated, service_role;

CREATE SCHEMA extensions;

-- Vault, as a shim: the secret is kept plain (Vault encrypts it with the project's root key).
CREATE SCHEMA vault;
CREATE TABLE vault.secrets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE,
  description text NOT NULL DEFAULT '',
  secret text NOT NULL,
  key_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE VIEW vault.decrypted_secrets AS
  SELECT id, name, description, secret, secret AS decrypted_secret, key_id, created_at, updated_at
  FROM vault.secrets;
CREATE FUNCTION vault.create_secret(new_secret text, new_name text DEFAULT NULL,
    new_description text DEFAULT '', new_key_id uuid DEFAULT NULL)
  RETURNS uuid LANGUAGE sql AS $$
  INSERT INTO vault.secrets (secret, name, description, key_id)
  VALUES (new_secret, new_name, new_description, new_key_id) RETURNING id $$;
CREATE FUNCTION vault.update_secret(secret_id uuid, new_secret text DEFAULT NULL,
    new_name text DEFAULT NULL, new_description text DEFAULT NULL, new_key_id uuid DEFAULT NULL)
  RETURNS void LANGUAGE sql AS $$
  UPDATE vault.secrets SET secret = coalesce(new_secret, secret), name = coalesce(new_name, name),
    description = coalesce(new_description, description), key_id = coalesce(new_key_id, key_id),
    updated_at = now()
  WHERE id = secret_id $$;
REVOKE ALL ON SCHEMA vault FROM PUBLIC;
`;

/**
 * Runs sql on a connection of its own, closed afterwards (release(true) ends it): a migration's
 * session settings (0001's guard sets default_transaction_read_only once 0002 is applied) stay with it.
 */
async function applyOnce(pool, sql) {
  const client = await pool.connect();
  try {
    return await client.query(sql);
  } finally {
    client.release(true);
  }
}

/**
 * A new database with the Supabase stub and every migration up to through (a file name or its number,
 * '0001'; the latest by default) applied in order, the last of them twice; dropped after the scenario
 * (t.after). db.query runs as the connecting superuser; db.pool is for transactions of one's own.
 * db.migrate() applies the latest migration (again); db.migrateAll() applies every one in order.
 */
async function supabaseDatabase(t, { through = MIGRATIONS.at(-1).name } = {}) {
  const applied = MIGRATIONS.slice(0, migrationIndex(through) + 1);
  const { Pool } = require('pg');
  const name = `threatlint_supabase_${crypto.randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: DATABASE_URL, max: 1 });
  await admin.query(ROLES);
  await admin.query(`CREATE DATABASE ${name} TEMPLATE template0 ENCODING 'UTF8'`);
  const url = new URL(DATABASE_URL);
  url.pathname = `/${name}`;
  const pool = new Pool({ connectionString: url.href, max: 8 });
  // An idle connection that ends (the drop below, a server restart) must not crash the test process;
  // a query on a broken connection still fails where it was made.
  const idleErrors = [];
  for (const each of [admin, pool]) each.on('error', error => idleErrors.push(error));
  let dropped = null;
  const db = {
    name,
    pool,
    idleErrors,
    closed: false,
    /** Run (in order) before the drop: what still uses the database, such as a Workbench, closes. */
    beforeDrop: [],
    query: (sql, params = []) => pool.query(sql, params),
    migrate: () => applyOnce(pool, MIGRATION),
    async migrateAll() {
      for (const migration of MIGRATIONS) await applyOnce(pool, migration.sql);
    },
    drop() {
      dropped ||= (async () => {
        try {
          for (const close of db.beforeDrop) await close();
        } finally {
          db.closed = true;
          await pool.end().finally(async () => {
            await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
            await admin.end();
          });
        }
      })();
      return dropped;
    },
  };
  t.after(() => db.drop());
  await pool.query(SUPABASE_STUB);
  for (const migration of applied) await applyOnce(pool, migration.sql);
  await applyOnce(pool, applied.at(-1).sql);
  return db;
}

/**
 * Makes { id, name } a member with a raw insert of the sealed name and its blind index, as the
 * project owner could: for fixtures that threatlint_private.add_member refuses (an anonymous user).
 */
function insertMember(db, { id, name }) {
  return db.query(
    `INSERT INTO public.threatlint_members (user_id, display_name, display_name_key)
     SELECT $1::uuid, threatlint_private.seal($2::text, k.data_key),
       threatlint_private.blind('member-name', lower(normalize($2::text, NFKC)), k.index_key)
     FROM (SELECT threatlint_private.data_key() AS data_key,
                  threatlint_private.index_key() AS index_key) k`,
    [id, name],
  );
}

// ── The project ──────────────────────────────────────────────────────────────

const PROJECT_URL = 'https://abcdefghijklmnopqrst.supabase.co';
const PUBLISHABLE_KEY = 'sb_publishable_example';
const PROJECT_ENV = Object.freeze({
  THREATLINT_SUPABASE_URL: PROJECT_URL,
  THREATLINT_SUPABASE_PUBLISHABLE_KEY: PUBLISHABLE_KEY,
});
const BUCKET = 'threatlint-reports';
/** Storage's own upload ceiling (FILE_SIZE_LIMIT), under any bucket's file_size_limit. */
const GLOBAL_FILE_SIZE_LIMIT = 50 * 1024 * 1024;
/** storage's isValidKey. */
const VALID_KEY = /^(\w|\/|!|-|\.|\*|'|\(|\)| |&|\$|@|=|;|:|\+|,|\?)*$/;
const IDENTIFIER = /^[a-z_][a-z0-9_]{0,62}$/;
const FILTER_OPERATORS = Object.freeze({
  eq: '=',
  neq: '<>',
  gt: '>',
  gte: '>=',
  lt: '<',
  lte: '<=',
});
/** Supabase's per-role statement timeouts, which PostgREST applies to the impersonated role. */
const ROLE_TIMEOUTS = Object.freeze({ anon: '3s', authenticated: '8s' });

const json = (status, body, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });
const randomToken = prefix => `${prefix}${crypto.randomBytes(18).toString('base64url')}`;

/** PostgREST's HTTP status for a SQLSTATE (docs/references/errors.rst). */
function postgrestStatus(code, role) {
  const value = String(code || '');
  if (value === '42501') return role === 'anon' ? 401 : 403;
  if (value === 'P0001') return 400;
  if (value === '23503' || value === '23505') return 409;
  if (value === '25006') return 405;
  if (value === '42883' || value === '42P01') return 404;
  if (value === '42P17') return 500;
  if (/^(08|53)/.test(value)) return 503;
  if (/^(0L|0P|28)/.test(value)) return 403;
  if (/^(09|25|2D|38|39|3B|40|54|55|56|57|58|F0|HV|P0|XX)/.test(value)) return 500;
  return 400;
}

/**
 * users: [{ id, email, confirmed = true, anonymous = false }] in auth.users; members: [{ id, name,
 * email }] (each also a user) added with threatlint_private.add_member. Settings: otpLength (6),
 * otpExpirySeconds (3600), emailFrequencySeconds (60), accessTokenSeconds (3600),
 * reuseIntervalSeconds (10).
 */
async function supabaseProject(
  t,
  {
    users = [],
    members = [],
    otpLength = 6,
    otpExpirySeconds = 3600,
    emailFrequencySeconds = 60,
    accessTokenSeconds = 3600,
    reuseIntervalSeconds = 10,
  } = {},
) {
  const db = await supabaseDatabase(t);
  let offset = 0;
  const now = () => Date.now() + offset;
  const project = {
    url: PROJECT_URL,
    key: PUBLISHABLE_KEY,
    env: PROJECT_ENV,
    db,
    now,
    offline: false,
    calls: [],
    /** Mail the project sent: [{ to, code, at }]. */
    mail: [],
    /** Storage's backend: object name -> { bytes, contentType }. */
    objects: new Map(),
  };
  const otps = new Map();
  const sessions = new Map();
  const refreshTokens = new Map();
  const accessTokens = new Map();

  for (const user of [...users, ...members.filter(m => !users.some(u => u.id === m.id))])
    await addUser(user);
  for (const member of members) await addMember(member);

  async function addUser({ id, email, confirmed = true, anonymous = false }) {
    await db.query(
      `INSERT INTO auth.users (id, email, email_confirmed_at, is_anonymous)
       VALUES ($1, $2, CASE WHEN $3 THEN now() END, $4)`,
      [id, email, confirmed, anonymous],
    );
  }

  /** Adds the user whose email is email as name, as the owner does; answers add_member's text. */
  async function addMember({ name, email }) {
    const { rows } = await db.query('SELECT threatlint_private.add_member($1, $2) AS answer', [
      email,
      name,
    ]);
    return rows[0].answer;
  }

  // ── GoTrue ──

  /** A GoTrue error answer in the shape the request's API version asks for. */
  function authError(headers, status, code, message) {
    const current = (headers.get('x-supabase-api-version') || '') >= '2024-01-01';
    return json(
      status,
      current ? { code, message } : { code: status, error_code: code, msg: message },
      { 'x-sb-error-code': code },
    );
  }

  async function userByEmail(email) {
    const { rows } = await db.query(
      `SELECT id::text, email, email_confirmed_at IS NOT NULL AS confirmed, is_anonymous
       FROM auth.users WHERE lower(email) = lower($1)`,
      [email],
    );
    return rows[0] || null;
  }

  async function userById(id) {
    const { rows } = await db.query(
      `SELECT id::text, email, email_confirmed_at IS NOT NULL AS confirmed, is_anonymous
       FROM auth.users WHERE id = $1`,
      [id],
    );
    return rows[0] || null;
  }

  /** A new access token of session for user, and the answer GoTrue gives with refreshToken. */
  function sessionAnswer(user, session, refreshToken) {
    const issuedAt = Math.floor(now() / 1000);
    const access = randomToken('sb-at-');
    accessTokens.set(access, {
      userId: user.id,
      sessionId: session.id,
      email: user.email,
      issuedAt,
      expiresAt: (issuedAt + accessTokenSeconds) * 1000,
    });
    return {
      access_token: access,
      token_type: 'bearer',
      expires_in: accessTokenSeconds,
      expires_at: issuedAt + accessTokenSeconds,
      refresh_token: refreshToken,
      user: {
        id: user.id,
        aud: 'authenticated',
        role: 'authenticated',
        email: user.email,
        email_confirmed_at: new Date(now()).toISOString(),
        app_metadata: { provider: 'email', providers: ['email'] },
        user_metadata: {},
        is_anonymous: false,
      },
    };
  }

  function grantRefreshToken(session, parent = null) {
    const token = randomToken('sb-rt-');
    refreshTokens.set(token, {
      sessionId: session.id,
      userId: session.userId,
      parent,
      revoked: false,
      updatedAt: now(),
    });
    session.active = token;
    return token;
  }

  /** The access token of a request: { token, entry, expired } or null without a bearer token. */
  function bearer(headers) {
    const header = headers.get('authorization') || '';
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match) return null;
    const entry = accessTokens.get(match[1]) || null;
    return { token: match[1], entry, expired: Boolean(entry) && entry.expiresAt <= now() };
  }

  async function otp(headers, body) {
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!email)
      return authError(
        headers,
        422,
        'validation_failed',
        'You must provide either an email or phone number.',
      );
    const user = await userByEmail(email);
    if (!user) {
      if (body.create_user === false)
        return authError(headers, 422, 'otp_disabled', 'Signups not allowed for otp');
      return authError(headers, 422, 'signup_disabled', 'Signups not allowed for this instance');
    }
    // magic_link.go: an unconfirmed user is signed up, which is off.
    if (!user.confirmed)
      return authError(headers, 422, 'signup_disabled', 'Signups not allowed for this instance');
    const last = otps.get(user.id);
    if (last && now() - last.sentAt < emailFrequencySeconds * 1000) {
      const wait = Math.ceil((last.sentAt + emailFrequencySeconds * 1000 - now()) / 1000);
      return authError(
        headers,
        429,
        'over_email_send_rate_limit',
        `For security purposes, you can only request this after ${wait} seconds.`,
      );
    }
    const code = String(crypto.randomInt(0, 10 ** otpLength)).padStart(otpLength, '0');
    otps.set(user.id, { code, sentAt: now() });
    project.mail.push({ to: user.email, code, at: now() });
    return json(200, {});
  }

  async function verify(headers, body) {
    const expired = () => authError(headers, 403, 'otp_expired', 'Token has expired or is invalid');
    if (body.type !== 'email' && body.type !== 'magiclink')
      return authError(headers, 400, 'validation_failed', 'Verify requires a verification type');
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const user = email ? await userByEmail(email) : null;
    if (!user) return expired();
    const sent = otps.get(user.id);
    if (
      !sent ||
      typeof body.token !== 'string' ||
      body.token !== sent.code ||
      now() > sent.sentAt + otpExpirySeconds * 1000
    )
      return expired();
    // A code is used once.
    otps.set(user.id, { code: null, sentAt: sent.sentAt });
    const session = { id: crypto.randomUUID(), userId: user.id, active: null };
    sessions.set(session.id, session);
    return json(200, sessionAnswer(user, session, grantRefreshToken(session)));
  }

  async function token(headers, url, body) {
    if (url.searchParams.get('grant_type') !== 'refresh_token')
      return authError(headers, 400, 'validation_failed', 'unsupported_grant_type');
    const presented = typeof body.refresh_token === 'string' ? body.refresh_token : '';
    const notFound = () =>
      authError(
        headers,
        400,
        'refresh_token_not_found',
        'Invalid Refresh Token: Refresh Token Not Found',
      );
    const record = refreshTokens.get(presented);
    if (!record) return notFound();
    const session = sessions.get(record.sessionId);
    if (!session) return notFound();
    const user = await userById(record.userId);
    if (!user) return authError(headers, 403, 'user_not_found', 'User not found');
    if (record.revoked) {
      const active = session.active ? refreshTokens.get(session.active) : null;
      if (active && !active.revoked && active.parent === presented)
        // The client lost the answer of its last refresh: the active pair again, no new token.
        return json(200, sessionAnswer(user, session, session.active));
      if (now() > record.updatedAt + reuseIntervalSeconds * 1000) {
        // Reuse detection: the whole session's tokens are revoked.
        for (const other of refreshTokens.values())
          if (other.sessionId === session.id && !other.revoked) {
            other.revoked = true;
            other.updatedAt = now();
          }
        session.active = null;
        return authError(
          headers,
          400,
          'refresh_token_already_used',
          'Invalid Refresh Token: Already Used',
        );
      }
    }
    record.revoked = true;
    record.updatedAt = now();
    return json(200, sessionAnswer(user, session, grantRefreshToken(session, presented)));
  }

  function endSession(session) {
    sessions.delete(session.id);
    for (const [value, record] of refreshTokens)
      if (record.sessionId === session.id) refreshTokens.delete(value);
  }

  function logout(headers, url) {
    const presented = bearer(headers);
    if (!presented)
      return authError(
        headers,
        401,
        'no_authorization',
        'This endpoint requires a valid Bearer token',
      );
    if (!presented.entry || presented.expired)
      return authError(
        headers,
        403,
        'bad_jwt',
        presented.entry
          ? 'invalid JWT: unable to parse or verify signature, token has invalid claims: token is expired'
          : 'invalid JWT: unable to parse or verify signature, token is malformed',
      );
    const session = sessions.get(presented.entry.sessionId);
    if (!session)
      return authError(
        headers,
        403,
        'session_not_found',
        'Session from session_id claim in JWT does not exist',
      );
    const scope = url.searchParams.get('scope') || 'global';
    if (!['global', 'local', 'others'].includes(scope))
      return authError(headers, 400, 'validation_failed', `Unsupported logout scope "${scope}"`);
    for (const other of [...sessions.values()])
      if (
        other.userId === session.userId &&
        (scope === 'global' || (scope === 'local') === (other.id === session.id))
      )
        endSession(other);
    return new Response(null, { status: 204 });
  }

  async function auth(method, url, headers, body) {
    const route = url.pathname.slice('/auth/v1'.length);
    if (method === 'POST' && route === '/otp') return otp(headers, body);
    if (method === 'POST' && route === '/verify') return verify(headers, body);
    if (method === 'POST' && route === '/token') return token(headers, url, body);
    if (method === 'POST' && route === '/logout') return logout(headers, url);
    return authError(headers, 404, 'not_found', 'Not found');
  }

  // ── The role of a PostgREST or Storage request ──

  /**
   * { role, claims } of a request's token, or { error } for a token the service refuses (the caller
   * answers it in its service's shape). No token: anon, as the API gateway sends the anon role.
   */
  function roleOf(headers) {
    const presented = bearer(headers);
    if (!presented) return { role: 'anon', claims: { iss: 'supabase', role: 'anon' } };
    if (!presented.entry) return { error: 'unknown' };
    if (presented.expired) return { error: 'expired' };
    const entry = presented.entry;
    return {
      role: 'authenticated',
      claims: {
        iss: `${PROJECT_URL}/auth/v1`,
        sub: entry.userId,
        aud: 'authenticated',
        exp: Math.floor(entry.expiresAt / 1000),
        iat: entry.issuedAt,
        email: entry.email,
        phone: '',
        app_metadata: { provider: 'email', providers: ['email'] },
        user_metadata: {},
        role: 'authenticated',
        aal: 'aal1',
        amr: [{ method: 'otp', timestamp: entry.issuedAt }],
        session_id: entry.sessionId,
        is_anonymous: false,
      },
    };
  }

  /**
   * work(client) in one transaction as who, as PostgREST and Storage run a request. statementTimeout
   * (a function's own, which PostgREST hoists) replaces the role's.
   */
  async function asRole(
    who,
    work,
    { readOnly = false, method = 'POST', target = '/', statementTimeout = null } = {},
  ) {
    const client = await db.pool.connect();
    try {
      await client.query(readOnly ? 'BEGIN READ ONLY' : 'BEGIN');
      await client.query(`SET LOCAL ROLE ${who.role}`);
      await client.query(
        `SELECT set_config('request.jwt.claims', $1, true), set_config('request.method', $2, true),
           set_config('request.path', $3, true), set_config('statement_timeout', $4, true)`,
        [
          JSON.stringify(who.claims),
          method,
          target,
          statementTimeout || ROLE_TIMEOUTS[who.role] || '8s',
        ],
      );
      const result = await work(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  // ── PostgREST ──

  function restError(status, body) {
    return json(
      status,
      {
        code: body.code,
        message: body.message,
        details: body.details ?? null,
        hint: body.hint ?? null,
      },
      body.code ? { 'proxy-status': `PostgREST; error=${body.code}` } : {},
    );
  }

  function sqlFailure(error, role) {
    if (typeof error?.code !== 'string' || !/^[0-9A-Z]{5}$/.test(error.code)) throw error;
    return restError(postgrestStatus(error.code, role), {
      code: error.code,
      message: error.message,
      details: error.detail,
      hint: error.hint,
    });
  }

  function tokenRefused(kind) {
    return json(
      401,
      kind === 'expired'
        ? { code: 'PGRST303', message: 'JWT expired', details: null, hint: null }
        : {
            code: 'PGRST301',
            message: 'No suitable key or wrong key type',
            details: null,
            hint: null,
          },
      {
        'www-authenticate': `Bearer error="invalid_token", error_description="${kind === 'expired' ? 'JWT expired' : 'JWT invalid'}"`,
      },
    );
  }

  async function rpc(name, body, who) {
    if (!IDENTIFIER.test(name))
      return restError(404, {
        code: 'PGRST202',
        message: `Could not find the function public.${name}`,
      });
    const args = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const keys = Object.keys(args).sort();
    const { rows: overloads } = await db.query(
      `SELECT coalesce(p.proargnames, '{}') AS names, p.pronargs AS count,
         p.pronargdefaults AS defaults, coalesce(p.proconfig, '{}') AS config,
         array(SELECT format_type(a.type, NULL) FROM unnest(p.proargtypes) WITH ORDINALITY AS a(type, n)
               ORDER BY a.n) AS types
       FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.proname = $1`,
      [name],
    );
    const chosen = overloads.find(overload => {
      const names = overload.names.slice(0, overload.count);
      const required = names.slice(0, overload.count - overload.defaults);
      return keys.every(key => names.includes(key)) && required.every(key => keys.includes(key));
    });
    if (!chosen)
      return restError(404, {
        code: 'PGRST202',
        message: `Could not find the function public.${name}(${keys.join(', ')}) in the schema cache`,
        hint: null,
      });
    const names = chosen.names.slice(0, chosen.count);
    const used = names.filter(key => keys.includes(key));
    for (const key of used)
      if (!IDENTIFIER.test(key))
        return restError(400, { code: 'PGRST100', message: `bad argument ${key}` });
    const call = `public.${name}(${used.map(key => `${key} := a.${key}`).join(', ')})`;
    const columns = used.map(key => `${key} ${chosen.types[names.indexOf(key)]}`).join(', ');
    const sql = used.length
      ? `SELECT (${call})::text AS result FROM json_to_record($1::json) AS a(${columns})`
      : `SELECT (public.${name}())::text AS result`;
    // PostgREST 12+ applies the function's own statement_timeout to the transaction (hoisting).
    const hoisted = chosen.config
      .map(setting => /^statement_timeout=(.+)$/.exec(setting)?.[1])
      .find(Boolean);
    try {
      const result = await asRole(
        who,
        client => client.query(sql, used.length ? [JSON.stringify(args)] : []),
        { target: `/rpc/${name}`, statementTimeout: hoisted || null },
      );
      const text = result.rows[0]?.result;
      return new Response(text ?? 'null', {
        status: 200,
        headers: { 'content-type': 'application/json; charset=utf-8' },
      });
    } catch (error) {
      return sqlFailure(error, who.role);
    }
  }

  async function select(table, url, who) {
    if (!IDENTIFIER.test(table))
      return restError(404, {
        code: 'PGRST205',
        message: `Could not find the table 'public.${table}'`,
      });
    const exists = await db.query(
      `SELECT 1 FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relname = $1`,
      [table],
    );
    if (!exists.rows.length)
      return restError(404, {
        code: 'PGRST205',
        message: `Could not find the table 'public.${table}' in the schema cache`,
      });
    const params = [];
    const where = [];
    let columns = '*';
    let limit = '';
    for (const [key, value] of url.searchParams) {
      if (key === 'select') {
        const names = value.split(',').map(name => name.trim());
        if (!names.every(name => name === '*' || IDENTIFIER.test(name)))
          return restError(400, {
            code: 'PGRST100',
            message: `failed to parse select parameter (${value})`,
          });
        columns = names.map(name => (name === '*' ? '*' : `"${name}"`)).join(', ');
      } else if (key === 'limit') {
        if (!/^\d+$/.test(value))
          return restError(400, { code: 'PGRST100', message: `failed to parse limit (${value})` });
        limit = ` LIMIT ${Number(value)}`;
      } else if (IDENTIFIER.test(key)) {
        const match = /^(eq|neq|gt|gte|lt|lte|is)\.(.*)$/s.exec(value);
        if (!match)
          return restError(400, {
            code: 'PGRST100',
            message: `"failed to parse filter (${value})" (line 1, column 1)`,
          });
        const [, operator, operand] = match;
        if (operator === 'is') {
          if (!['null', 'true', 'false'].includes(operand.toLowerCase()))
            return restError(400, {
              code: 'PGRST100',
              message: `failed to parse filter (${value})`,
            });
          where.push(`"${key}" IS ${operand.toUpperCase()}`);
        } else {
          params.push(operand);
          where.push(`"${key}" ${FILTER_OPERATORS[operator]} $${params.length}`);
        }
      } else
        return restError(400, { code: 'PGRST100', message: `failed to parse filter (${key})` });
    }
    const sql = `SELECT coalesce(json_agg(t), '[]')::text AS body FROM (SELECT ${columns}
      FROM public."${table}"${where.length ? ` WHERE ${where.join(' AND ')}` : ''}${limit}) t`;
    try {
      const result = await asRole(who, client => client.query(sql, params), {
        readOnly: true,
        method: 'GET',
        target: `/${table}`,
      });
      return new Response(result.rows[0].body, {
        status: 200,
        headers: { 'content-type': 'application/json; charset=utf-8', 'content-range': '0-*/*' },
      });
    } catch (error) {
      return sqlFailure(error, who.role);
    }
  }

  async function rest(method, url, headers, body) {
    const who = roleOf(headers);
    if (who.error) return tokenRefused(who.error);
    const route = url.pathname.slice('/rest/v1'.length);
    const call = /^\/rpc\/([^/]+)$/.exec(route);
    if (call && method === 'POST') return rpc(call[1], body, who);
    const table = /^\/([^/]+)$/.exec(route);
    if (table && method === 'GET') return select(table[1], url, who);
    return restError(405, { code: 'PGRST117', message: `Unsupported HTTP method: ${method}` });
  }

  // ── Storage ──

  const CODES = Object.freeze({
    InvalidJWT: { status: 400, error: 'InvalidJWT' },
    AccessDenied: { status: 403, error: 'Unauthorized' },
    NoSuchBucket: { status: 404, error: 'Bucket not found' },
    NoSuchKey: { status: 404, error: 'not_found' },
    Duplicate: { status: 409, error: 'Duplicate' },
    InvalidKey: { status: 400, error: 'InvalidKey' },
    InvalidRequest: { status: 400, error: 'Bad Request' },
    EntityTooLarge: { status: 413, error: 'Payload too large' },
    InvalidMimeType: { status: 415, error: 'invalid_mime_type' },
  });

  /** A Storage error: HTTP 400 (500 for a 500) with the real status in the body. */
  function storageError(code, message) {
    const known = CODES[code] || { status: 500, error: 'internal' };
    return json(known.status === 500 ? 500 : 400, {
      statusCode: String(known.status),
      code,
      error: known.error,
      message,
    });
  }

  /** The storage error of a database error (storage's DBError: 42501 is AccessDenied). */
  function storageDbFailure(error) {
    if (error?.code === '42501')
      return storageError('AccessDenied', 'new row violates row-level security policy');
    if (error?.code === '23505') return storageError('Duplicate', 'The resource already exists');
    if (typeof error?.code === 'string' && /^[0-9A-Z]{5}$/.test(error.code))
      return storageError('DatabaseError', error.message);
    throw error;
  }

  async function bucketRow(id) {
    const { rows } = await db.query(
      'SELECT id, file_size_limit, allowed_mime_types FROM storage.buckets WHERE id = $1',
      [id],
    );
    return rows[0] || null;
  }

  /** storage's validateMimeType: the type without its parameters, against the bucket's list. */
  function mimeAllowed(contentType, allowed) {
    if (!Array.isArray(allowed) || !allowed.length) return true;
    const type = String(contentType || '')
      .split(';')[0]
      .trim()
      .toLowerCase();
    return allowed.some(pattern => {
      const wanted = String(pattern).toLowerCase();
      if (wanted.endsWith('/*')) return type.startsWith(wanted.slice(0, -1));
      return type === wanted;
    });
  }

  function objectNameOf(encoded) {
    try {
      return encoded.split('/').map(decodeURIComponent).join('/');
    } catch {
      return null;
    }
  }

  async function upload(bucketId, name, headers, bytes, who) {
    project.calls.push(`upload:${name}`);
    const bucket = await bucketRow(bucketId);
    if (!bucket) return storageError('NoSuchBucket', 'Bucket not found');
    if (!name || !VALID_KEY.test(name)) return storageError('InvalidKey', `Invalid key: ${name}`);
    const contentType = headers.get('content-type') || 'text/plain;charset=UTF-8';
    if (!mimeAllowed(contentType, bucket.allowed_mime_types))
      return storageError('InvalidMimeType', `mime type ${contentType} is not supported`);
    const limit = Math.min(
      GLOBAL_FILE_SIZE_LIMIT,
      bucket.file_size_limit === null ? Infinity : Number(bucket.file_size_limit),
    );
    if (bytes.length > limit)
      return storageError('EntityTooLarge', 'The object exceeded the maximum allowed size');
    const upsert = (headers.get('x-upsert') || '').toLowerCase() === 'true';
    const metadata = {
      eTag: `"${crypto.createHash('md5').update(bytes).digest('hex')}"`,
      size: bytes.length,
      mimetype: contentType,
      cacheControl: headers.get('cache-control') || 'no-cache',
      lastModified: new Date(now()).toISOString(),
      contentLength: bytes.length,
      httpStatusCode: 200,
    };
    const owner = who.claims.sub || null;
    let row;
    try {
      row = await asRole(
        who,
        async client =>
          (
            await client.query(
              `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
               VALUES ($1, $2, $3, $4, '{}'::jsonb)
               ${upsert ? 'ON CONFLICT (bucket_id, name) DO UPDATE SET owner_id = excluded.owner_id, metadata = excluded.metadata, user_metadata = excluded.user_metadata, updated_at = now()' : ''}
               RETURNING id`,
              [bucketId, name, owner, JSON.stringify(metadata)],
            )
          ).rows[0],
        { target: `/object/${bucketId}/${name}` },
      );
    } catch (error) {
      return storageDbFailure(error);
    }
    project.objects.set(name, { bytes: Buffer.from(bytes), contentType });
    return json(200, { Id: row.id, Key: `${bucketId}/${name}` });
  }

  async function download(bucketId, name, who) {
    project.calls.push(`download:${name}`);
    let row;
    try {
      row = await asRole(
        who,
        async client =>
          (
            await client.query(
              'SELECT name, metadata FROM storage.objects WHERE bucket_id = $1 AND name = $2',
              [bucketId, name],
            )
          ).rows[0],
        { readOnly: true, method: 'GET', target: `/object/authenticated/${bucketId}/${name}` },
      );
    } catch (error) {
      return storageDbFailure(error);
    }
    const stored = row && project.objects.get(name);
    if (!stored) return storageError('NoSuchKey', 'Object not found');
    return new Response(stored.bytes, {
      status: 200,
      headers: {
        'content-type': row.metadata?.mimetype || stored.contentType,
        'content-length': String(stored.bytes.length),
      },
    });
  }

  /**
   * Storage's move, as it is understood (unverified): the source is selected, then renamed by one
   * UPDATE … RETURNING as the member, so the row keeps its id and the policies decide.
   */
  async function move(body, who) {
    const { bucketId, sourceKey, destinationKey } = body || {};
    if (![bucketId, sourceKey, destinationKey].every(value => typeof value === 'string' && value))
      return storageError(
        'InvalidRequest',
        "body must have required properties 'bucketId', 'sourceKey', 'destinationKey'",
      );
    project.calls.push(`move:${sourceKey}`);
    if (!(await bucketRow(bucketId))) return storageError('NoSuchBucket', 'Bucket not found');
    if (!VALID_KEY.test(destinationKey))
      return storageError('InvalidKey', `Invalid key: ${destinationKey}`);
    let outcome;
    try {
      outcome = await asRole(
        who,
        async client => {
          const source = await client.query(
            'SELECT id FROM storage.objects WHERE bucket_id = $1 AND name = $2',
            [bucketId, sourceKey],
          );
          if (!source.rows.length) return 'missing';
          const moved = await client.query(
            `UPDATE storage.objects SET name = $3, updated_at = now()
             WHERE bucket_id = $1 AND name = $2 RETURNING id`,
            [bucketId, sourceKey, destinationKey],
          );
          return moved.rows.length ? 'moved' : 'refused';
        },
        { target: '/object/move' },
      );
    } catch (error) {
      return storageDbFailure(error);
    }
    if (outcome === 'missing') return storageError('NoSuchKey', 'Object not found');
    if (outcome === 'refused')
      return storageError('AccessDenied', 'new row violates row-level security policy');
    const stored = project.objects.get(sourceKey);
    if (stored) {
      project.objects.set(destinationKey, stored);
      project.objects.delete(sourceKey);
    }
    return json(200, { message: 'Successfully moved' });
  }

  async function remove(bucketId, body, who) {
    const prefixes = body?.prefixes;
    if (!Array.isArray(prefixes) || !prefixes.every(name => typeof name === 'string'))
      return storageError('InvalidRequest', 'body/prefixes must be array');
    if (prefixes.length < 1)
      return storageError('InvalidRequest', 'body/prefixes must NOT have fewer than 1 items');
    if (prefixes.length > 1000)
      return storageError('InvalidRequest', 'body/prefixes must NOT have more than 1000 items');
    project.calls.push(`remove:${prefixes.length}`);
    let rows;
    try {
      rows = await asRole(
        who,
        async client =>
          (
            await client.query(
              `DELETE FROM storage.objects WHERE bucket_id = $1 AND name = ANY($2::text[])
               RETURNING id, bucket_id, name, owner_id, metadata, created_at, updated_at`,
              [bucketId, prefixes],
            )
          ).rows,
        { method: 'DELETE', target: `/object/${bucketId}` },
      );
    } catch (error) {
      return storageDbFailure(error);
    }
    for (const row of rows) project.objects.delete(row.name);
    return json(200, rows);
  }

  async function storage(method, url, headers, bytes) {
    const who = roleOf(headers);
    if (who.error)
      return storageError(
        'InvalidJWT',
        who.error === 'expired' ? 'jwt expired' : 'invalid signature',
      );
    const route = url.pathname.slice('/storage/v1'.length);
    if (route === '/object/move' && method === 'POST') {
      let body;
      try {
        body = JSON.parse(bytes.toString('utf8'));
      } catch {
        return storageError('InvalidRequest', 'Body is not valid JSON');
      }
      return move(body, who);
    }
    const authenticated = /^\/object\/authenticated\/([^/]+)\/(.+)$/.exec(route);
    if (authenticated && method === 'GET') {
      const name = objectNameOf(authenticated[2]);
      return name
        ? download(authenticated[1], name, who)
        : storageError('InvalidKey', 'Invalid key');
    }
    const object = /^\/object\/([^/]+)\/(.+)$/.exec(route);
    if (object && method === 'POST') {
      const name = objectNameOf(object[2]);
      return name
        ? upload(object[1], name, headers, bytes, who)
        : storageError('InvalidKey', 'Invalid key');
    }
    const bucket = /^\/object\/([^/]+)$/.exec(route);
    if (bucket && method === 'DELETE') {
      let body;
      try {
        body = JSON.parse(bytes.toString('utf8'));
      } catch {
        return storageError('InvalidRequest', 'Body is not valid JSON');
      }
      return remove(bucket[1], body, who);
    }
    return json(404, {
      statusCode: '404',
      code: 'NotFound',
      error: 'Not Found',
      message: 'Route not found',
    });
  }

  // ── fetch ──

  function bodyBytes(body) {
    if (body === undefined || body === null) return Buffer.alloc(0);
    if (Buffer.isBuffer(body)) return body;
    if (typeof body === 'string') return Buffer.from(body, 'utf8');
    if (body instanceof Uint8Array)
      return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
    if (body instanceof ArrayBuffer) return Buffer.from(body);
    throw new TypeError('The emulator reads string or binary request bodies only');
  }

  project.fetchImpl = async (input, init = {}) => {
    if (project.offline || db.closed) throw new TypeError('fetch failed');
    const url = new URL(String(input));
    if (url.origin !== PROJECT_URL)
      throw new TypeError(`fetch failed: unexpected host ${url.origin}`);
    const method = String(init.method || 'GET').toUpperCase();
    const headers = new Headers(init.headers || {});
    const bytes = bodyBytes(init.body);
    const rpcName = /^\/rest\/v1\/rpc\/([^/]+)$/.exec(url.pathname)?.[1];
    if (!url.pathname.startsWith('/storage/v1/object/'))
      project.calls.push(rpcName ? `rpc:${rpcName}` : `${method} ${url.pathname}`);
    if (headers.get('apikey') !== PUBLISHABLE_KEY)
      return json(401, {
        message: 'Invalid API key',
        hint: 'Double check your Supabase `anon` or `service_role` API key.',
      });
    let body = {};
    if (!url.pathname.startsWith('/storage/v1/') && bytes.length) {
      try {
        body = JSON.parse(bytes.toString('utf8'));
      } catch {
        return json(400, {
          code: 'PGRST102',
          message: 'Empty or invalid json',
          details: null,
          hint: null,
        });
      }
    }
    if (url.pathname.startsWith('/auth/v1/')) return auth(method, url, headers, body);
    if (url.pathname.startsWith('/rest/v1/')) return rest(method, url, headers, body);
    if (url.pathname.startsWith('/storage/v1/')) return storage(method, url, headers, bytes);
    return json(404, { message: 'no Route matched with those values' });
  };

  /** The last code mailed to email, or null. */
  project.lastCode = email =>
    project.mail.findLast(sent => sent.to.toLowerCase() === String(email).toLowerCase())?.code ??
    null;
  /** Moves the project's clock (and so token and code expiry) forward by ms. */
  project.advance = ms => {
    offset += ms;
  };
  /** Expires every access token issued so far, on the server side only. */
  project.expireAccessTokens = () => {
    for (const entry of accessTokens.values())
      entry.expiresAt = Math.min(entry.expiresAt, now() - 1);
  };
  /**
   * Ages the bucket's objects (all, or those names) by ms, as if uploaded (and last re-uploaded)
   * that long ago: both created_at and updated_at.
   */
  project.ageObjects = (ms, names = null) =>
    db.query(
      `UPDATE storage.objects
       SET created_at = created_at - make_interval(secs => $1::double precision / 1000),
           updated_at = updated_at - make_interval(secs => $1::double precision / 1000)
       WHERE bucket_id = $2 AND ($3::text[] IS NULL OR name = ANY($3::text[]))`,
      [ms, BUCKET, names],
    );
  /** The names in the bucket, in byte order (the database's view, as the project owner sees it). */
  project.objectNames = async (prefix = '') =>
    (
      await db.query(
        `SELECT name FROM storage.objects WHERE bucket_id = $1 AND starts_with(name, $2)
         ORDER BY name COLLATE "C"`,
        [BUCKET, prefix],
      )
    ).rows.map(row => row.name);
  /**
   * Archived names of user uid (archive/<plan id>/<uid>/…), in byte order, as the project owner sees
   * them.
   */
  project.archivedNames = async uid =>
    (
      await db.query(
        `SELECT name FROM storage.objects
         WHERE bucket_id = $1 AND name ~ '^archive/[0-9]+/' AND split_part(name, '/', 3) = $2
         ORDER BY name COLLATE "C"`,
        [BUCKET, uid],
      )
    ).rows.map(row => row.name);
  /**
   * The threatlint_reports row of id with its current version's version, title, has_pdf and has_docx
   * and its current publication's time as updated_at (as the project owner sees it), or null.
   */
  project.reportRow = async id =>
    (
      await db.query(
        `SELECT r.*, v.version, v.title, v.has_pdf, v.has_docx, p.published_at AS updated_at
         FROM public.threatlint_reports r
           JOIN public.threatlint_report_publications p ON p.id = r.current_publication_id
           JOIN public.threatlint_report_versions v ON v.id = p.version_id
         WHERE r.id = $1`,
        [id],
      )
    ).rows[0] || null;
  /**
   * count reports of ownerId (seed-1 … seed-<count>), each with one version and one publication of
   * 10 bytes, in one statement: its transaction checks the deferred current publication at commit.
   */
  project.seedReports = (ownerId, count) =>
    db.query(
      `WITH seeds AS MATERIALIZED (
         SELECT 'seed-' || g AS id,
           nextval(pg_get_serial_sequence('public.threatlint_report_publications', 'id')) AS publication
         FROM generate_series(1, $2::integer) g
       ), k AS MATERIALIZED (
         SELECT threatlint_private.seal('', threatlint_private.data_key()) AS empty
       ), reports AS (
         INSERT INTO public.threatlint_reports (id, owner_id, published_at, current_publication_id)
         SELECT id, $1::uuid, 1, publication FROM seeds
         RETURNING id
       ), versions AS (
         INSERT INTO public.threatlint_report_versions
           (report_id, version, agent_id, title, source_label, workspace, created_at, summary,
            quality_note, conversion_note)
         SELECT r.id, 'aaaaaaaaaaaaaaaaaaaaaaaa', 'appsec-threat-modeler', 'Seed', k.empty, k.empty, 1,
           k.empty, k.empty, k.empty
         FROM reports r CROSS JOIN k
         RETURNING id, report_id
       )
       INSERT INTO public.threatlint_report_publications (id, version_id, origin, bytes, published_at)
       SELECT s.publication, v.id, 'dddddddd-dddd-4ddd-8ddd-dddddddddddd', 10, 1
       FROM versions v JOIN seeds s ON s.id = v.report_id`,
      [ownerId, count],
    );
  project.addUser = addUser;
  project.addMember = addMember;
  /** Ends user id's membership as the owner does: the row stays, with deleted_at. */
  project.removeMember = id => db.query('SELECT threatlint_private.remove_member_by_id($1)', [id]);
  /** Refresh tokens the project still knows for user id (for assertions; never their values). */
  project.liveSessions = userId => [...sessions.values()].filter(s => s.userId === userId).length;
  return project;
}

module.exports = {
  supabaseDatabase,
  supabaseProject,
  insertMember,
  loopbackUrl,
  postgrestStatus,
  SKIP,
  DATABASE_URL,
  MIGRATION,
  MIGRATIONS,
  ROLES,
  SUPABASE_STUB,
  PROJECT_URL,
  PUBLISHABLE_KEY,
  PROJECT_ENV,
  BUCKET,
};
