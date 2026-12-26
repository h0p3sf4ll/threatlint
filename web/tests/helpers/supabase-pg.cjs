'use strict';

/**
 * A Supabase project for tests, backed by a throwaway PostgreSQL database with the REAL migrations
 * (deploy/supabase/migrations/*.sql, in the order of their numbers) applied, behind fetchImpl: the
 * shared library's Node side (lib/shared-library) talks to it exactly as it talks to a project, and
 * row level security, the grants and the security definer functions decide every answer.
 *
 *   const project = await supabaseProject(t, { users: [ALICE, BOB, CAROL], members: [ALICE, BOB] });
 *   createWorkbench({ integrations: { sharedLibrary: { fetchImpl: project.fetchImpl, now: project.now } } })
 *
 * The database (supabaseDatabase, shared with shared-library-rls.test.cjs) stubs what the migration
 * relies on, as a project has it: the API roles anon and authenticated, auth.users with auth.uid() and
 * auth.jwt() reading request.jwt.claims as PostgREST sets them, storage.buckets and storage.objects
 * (row level security on, with current Storage's user_metadata column) with storage.foldername(),
 * and Supabase's default privileges (every new
 * public table and function granted to the API roles), so the migration's revokes are what keeps
 * them out. The migrations are applied twice.
 *
 * The services, as far as the Workbench uses them, follow the real ones (supabase/auth, PostgREST,
 * supabase/storage; supa-review/review-1.md has the verified details):
 *
 * - Every request needs the project's apikey (401 Invalid API key otherwise): the publishable key,
 *   or the secret key (SECRET_KEY), with which a PostgREST request without a token runs as
 *   service_role, as the web gateway's organization records call it (lib/organization-records).
 * - GoTrue (/auth/v1):
 *   - POST /otp { email, create_user: false }: an unknown email is 422 otp_disabled, an unconfirmed
 *     user 422 signup_disabled, a second code within emailFrequencySeconds 429
 *     over_email_send_rate_limit. Otherwise the code is "mailed": project.lastCode(email).
 *   - POST /verify { type: 'email', email, token }: the last code, within otpExpirySeconds and used
 *     once; anything else is 403 otp_expired. Answers a session (a new session id).
 *   - POST /token?grant_type=refresh_token { refresh_token }: rotation. A revoked token that is the
 *     parent of the session's active one answers the active pair (a lost answer), however late; any
 *     other revoked token within reuseIntervalSeconds of its revocation is swapped once more; later,
 *     the answer is 400 refresh_token_already_used and nothing is revoked: the session goes on for
 *     whoever holds its active token, as Supabase Auth v2.200.0 did (deploy/supabase/README.md,
 *     Phase 0 check 14). An unknown token is 400 refresh_token_not_found.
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
 *     as charset ignored) are enforced first. The bytes are kept in memory (project.objects).
 *   - GET /object/authenticated/<bucket>/<name>: the row is selected through the policies.
 *   - DELETE /object/<bucket> { prefixes: [names] }: exactly those names (1 to 1000), through the
 *     policies; answers the deleted rows.
 *   - Errors are HTTP 400 (500 for a 500) with the real status in the body: { statusCode: '<real>',
 *     code, error, message }: InvalidJWT (400), AccessDenied (403, error Unauthorized), NoSuchKey (404,
 *     error not_found), Duplicate (409), EntityTooLarge (413), InvalidMimeType (415).
 *
 * project.offline = true makes every request fail as a network error. project.calls lists what was
 * asked ('POST /auth/v1/otp', 'rpc:threatlint_publish_report', 'GET /rest/v1/threatlint_members',
 * 'upload:<name>', 'download:<name>', 'remove:<n>'). project.db.query runs SQL as the superuser (the
 * project owner in the SQL editor).
 *
 * Opt-in: SKIP says why when THREATLINT_TEST_DATABASE_URL does not name a loopback postgres:// server.
 * The role in the URL must be a superuser, as a throwaway container's default user is: each database
 * threatlint_supabase_<hex> is created for one scenario and dropped afterwards, and the cluster roles
 * anon, authenticated and service_role (NOLOGIN; service_role BYPASSRLS, as Supabase has it) are
 * created once when missing and left in place. A scenario's database is a copy of one that this process
 * made and migrated for the first scenario that needed those migrations; it is dropped at the end.
 *
 * Organizations (migration 0004, deploy/supabase/organizations-contract.md): supabaseDatabase(t,
 * { migrations: ['0001', '0002', '0003', '0004'] }) applies the listed migrations in order, then those
 * that came later (0005 to 0009), as a project of today has them, and the last one again. With
 * later: false it stops at the list: for what a migration does by itself, or to a project that has
 * not got the next one yet, such as applying 0005 again, which 0009 refuses. Naming the migrations also stubs what 0004 relies on, as a project has it:
 * auth.identities (one row per sign-in provider of a user), auth.users' last_sign_in_at and metadata
 * columns, the supabase_realtime publication, and the cluster role threatlint_gateway (NOLOGIN,
 * created once when missing). Without the option the database has DEFAULT_MIGRATIONS (0001 to 0003), each applied
 * twice. The helpers below act as a person (asPerson: SET LOCAL ROLE authenticated with the claims
 * PostgREST sets) or as the gateway (asGateway: SET LOCAL ROLE threatlint_gateway), record a GitHub
 * sign-in (addGithubPerson, signInAgain) and upload through the storage policies (uploadAs).
 *
 * supabaseProject(t, { migrations, people }) serves such a database as a project whose people sign in
 * with GitHub (without migrations it is the project above, unchanged). people are GitHub accounts
 * ({ githubId, login, name, email, userId }); userId is the Supabase user their first sign-in makes.
 * The project has, besides:
 *
 *   project.config, project.env   the project with the GitHub sign-in method
 *   project.authorize(url, { user })   the browser at the authorize URL, GitHub having answered as
 *                     user: { status: 302, location: <redirect_to>?code=<code> }. Supabase Auth
 *                     records the sign-in then: the first makes the auth.users row and its github
 *                     identity, each later one rewrites the identity and moves its updated_at
 *   project.signIn(person)   the same sign-in on another device: an access token
 *   GET /auth/v1/settings (GitHub is offered) and POST /auth/v1/token?grant_type=pkce { auth_code,
 *                     code_verifier }: a session once per code, else 404 flow_state_not_found, 422
 *                     flow_state_expired (300 s), 400 bad_code_verifier. Its user has the identities
 *
 * Its token claims say app_metadata.provider github. Times in answers are UTC, as on Supabase; the
 * database's clock is the server's, which project.advance does not move (ageObjects ages files).
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { after } = require('node:test');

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

const MIGRATIONS_DIRECTORY = path.join(
  __dirname,
  '..',
  '..',
  '..',
  'deploy',
  'supabase',
  'migrations',
);
const migrationTexts = new Map();

/**
 * The SQL of migration <version> (such as '0004'): its <version>_*.sql file in migrations/, or in
 * migrations/retired/ once it is retired. Read once.
 */
function migrationSql(version) {
  if (migrationTexts.has(version)) return migrationTexts.get(version);
  for (const folder of [MIGRATIONS_DIRECTORY, path.join(MIGRATIONS_DIRECTORY, 'retired')]) {
    const name = (fs.existsSync(folder) ? fs.readdirSync(folder) : [])
      .sort()
      .find(file => file.startsWith(`${version}_`) && file.endsWith('.sql'));
    if (name) {
      const text = fs.readFileSync(path.join(folder, name), 'utf8');
      migrationTexts.set(version, text);
      return text;
    }
  }
  throw new Error(`No migration ${version}_*.sql in ${MIGRATIONS_DIRECTORY} or its retired folder`);
}

/**
 * The migrations a project has without organizations, in order: the shared library (0001), the web
 * gateway's directory (0002) and the report list's agent aliases (0003). Organizations (0004) are
 * applied only when a scenario names them.
 */
const DEFAULT_MIGRATIONS = Object.freeze(['0001', '0002', '0003']);
const MIGRATIONS = DEFAULT_MIGRATIONS.map(migrationSql);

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

/** The Supabase platform pieces the migration depends on, as a project has them. */
const SUPABASE_STUB = `
CREATE SCHEMA auth;
CREATE TABLE auth.users (
  id uuid PRIMARY KEY,
  email text,
  email_confirmed_at timestamptz,
  encrypted_password text,
  is_anonymous boolean NOT NULL DEFAULT false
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
`;

/**
 * The cluster role migration 0004 relies on beyond ROLES, created only when missing: the web
 * gateway's own role, which the migration also creates when missing.
 */
const ORGANIZATION_ROLES = [
  `DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatlint_gateway') THEN
    CREATE ROLE threatlint_gateway NOLOGIN;
  END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $$`,
];

/**
 * What migration 0004 relies on beyond SUPABASE_STUB, as a project has it: auth.identities (one row
 * per provider account of a user; GitHub's provider_id is the account number and identity_data what
 * GitHub answered at the last sign-in), auth.users' last_sign_in_at and the metadata a user can edit,
 * service_role's rights on the auth and storage schemas, and the (empty) supabase_realtime
 * publication.
 */
const ORGANIZATIONS_STUB = `
ALTER TABLE auth.users
  ADD COLUMN last_sign_in_at timestamptz,
  ADD COLUMN raw_app_meta_data jsonb,
  ADD COLUMN raw_user_meta_data jsonb;
CREATE TABLE auth.identities (
  provider_id text NOT NULL,
  user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  identity_data jsonb NOT NULL,
  provider text NOT NULL,
  last_sign_in_at timestamptz,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now(),
  email text GENERATED ALWAYS AS (lower(identity_data ->> 'email')) STORED,
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  CONSTRAINT identities_provider_id_provider_unique UNIQUE (provider, provider_id)
);
CREATE INDEX identities_user_id_idx ON auth.identities (user_id);

GRANT USAGE ON SCHEMA auth, storage TO service_role;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA auth TO service_role;
GRANT ALL ON storage.objects, storage.buckets TO service_role;

CREATE PUBLICATION supabase_realtime;
`;

/** The server's address with database name for the path. */
const urlOf = name => Object.assign(new URL(DATABASE_URL), { pathname: `/${name}` }).href;
const newName = () => `threatlint_supabase_${crypto.randomBytes(6).toString('hex')}`;

/** One statement of the server's own (a database made or dropped), on a connection that ends. */
async function onServer(...queries) {
  const { Client } = require('pg');
  const client = new Client({ connectionString: DATABASE_URL });
  await client.connect();
  try {
    for (const sql of queries) await client.query(sql);
  } finally {
    await client.end();
  }
}

/**
 * The migrated databases the scenarios of this process are copies of, by their migrations: applying
 * them takes a second or more, a copy a tenth of that. Nothing connects to one once it is made. They
 * are dropped when the process' tests have ended.
 */
const prepared = new Map();
after(async () => {
  for (const name of await Promise.allSettled(prepared.values()))
    if (name.value) await onServer(`DROP DATABASE IF EXISTS ${name.value} WITH (FORCE)`);
});

/** The migrations of organizations that came after 0004. */
const LATER_MIGRATIONS = Object.freeze(['0005', '0006', '0007', '0008', '0009']);

/** The listed migrations, and after 0004 also the later ones, unless later is false. */
function withLater(migrations, later) {
  if (!later || !migrations?.includes('0004')) return migrations;
  return [...migrations, ...LATER_MIGRATIONS.filter(version => !migrations.includes(version))];
}

async function prepare(migrations) {
  const { Client } = require('pg');
  const name = newName();
  await onServer(
    ROLES,
    ...(migrations ? ORGANIZATION_ROLES : []),
    `CREATE DATABASE ${name} TEMPLATE template0 ENCODING 'UTF8'`,
  );
  const client = new Client({ connectionString: urlOf(name), options: '-c timezone=UTC' });
  try {
    await client.connect();
    await client.query(SUPABASE_STUB);
    if (migrations) await client.query(ORGANIZATIONS_STUB);
    const applied = migrations
      ? [...migrations, ...migrations.slice(-1)]
      : [...DEFAULT_MIGRATIONS, ...DEFAULT_MIGRATIONS];
    for (const version of applied) await client.query(migrationSql(version));
  } catch (error) {
    await client.end();
    await onServer(`DROP DATABASE ${name} WITH (FORCE)`);
    throw error;
  }
  await client.end();
  return name;
}

/**
 * A new database with the Supabase stub and the default migrations (0001 to 0003) applied twice;
 * dropped after the scenario (t.after). db.query runs as the connecting superuser; db.pool is for
 * transactions of one's own.
 *
 * options.migrations (such as ['0001', '0002', '0003', '0004']) applies those migrations in order
 * and the last one again, over a stub that also has what 0004 relies on (ORGANIZATIONS_STUB); an
 * empty list applies none, and one with 0004 also the later ones, unless options.later is false.
 * db.migrate(version) applies one migration again, and db.migrate() every
 * default one.
 */
async function supabaseDatabase(t, options = {}) {
  const { Pool } = require('pg');
  const migrations = withLater(options.migrations, options.later ?? true);
  const key = JSON.stringify(migrations ?? null);
  if (!prepared.has(key)) prepared.set(key, prepare(migrations));
  const template = await prepared.get(key);
  const name = newName();
  const admin = new Pool({ connectionString: DATABASE_URL, max: 1 });
  await admin.query(`CREATE DATABASE ${name} TEMPLATE ${template}`);
  // Supabase's databases run in UTC, whatever this server's own setting is.
  const pool = new Pool({ connectionString: urlOf(name), max: 8, options: '-c timezone=UTC' });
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
    /** Applies migration <version> again, or with no version every default migration in order. */
    migrate: async version => {
      if (version !== undefined) return pool.query(migrationSql(version));
      for (const migration of MIGRATIONS) await pool.query(migration);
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
  return db;
}

// ── Acting as a person or as the gateway (migration 0004) ────────────────────

/**
 * Who a signed-in person is to PostgREST: SET LOCAL ROLE authenticated with request.jwt.claims
 * { sub, role: 'authenticated', is_anonymous }. claims replaces or adds claims (a JWT whose role is
 * not authenticated, a missing sub).
 */
function personRole(person, { anonymous = false, claims = {} } = {}) {
  return {
    role: 'authenticated',
    claims: { sub: person.userId, role: 'authenticated', is_anonymous: anonymous, ...claims },
  };
}

/** The web gateway: SET LOCAL ROLE threatlint_gateway, with no JWT claims. */
const GATEWAY_ROLE = Object.freeze({ role: 'threatlint_gateway', claims: null });
/** A request without a token: PostgREST's anon role. */
const ANON_ROLE = Object.freeze({ role: 'anon', claims: Object.freeze({ role: 'anon' }) });

/**
 * A transaction acting as who ({ role, claims }), as PostgREST runs a request: { client, pid,
 * end(commit) }. The claims are set for the transaction only, so a pooled connection keeps none.
 */
async function transaction(db, who) {
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL ROLE ${who.role}`);
    if (who.claims)
      await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
        JSON.stringify(who.claims),
      ]);
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    client.release();
    throw error;
  }
  const pid = (await client.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
  let ended = false;
  return {
    client,
    pid,
    async end(commit) {
      if (ended) return;
      ended = true;
      try {
        await client.query(commit ? 'COMMIT' : 'ROLLBACK');
      } finally {
        client.release();
      }
    },
  };
}

/** One statement as who, in its own transaction: committed, or rolled back when it fails. */
async function runAs(db, who, sql, params = []) {
  const request = await transaction(db, who);
  try {
    const result = await request.client.query(sql, params);
    await request.end(true);
    return result;
  } catch (error) {
    await request.end(false).catch(() => {});
    throw error;
  }
}

/** One statement as the signed-in person ({ userId }). */
const asPerson = (db, person, sql, params = []) => runAs(db, personRole(person), sql, params);
/** One statement as the web gateway's role. */
const asGateway = (db, sql, params = []) => runAs(db, GATEWAY_ROLE, sql, params);

/**
 * An auth.identities row of user userId, as Supabase Auth writes one at a first sign-in: provider,
 * provider_id, identity_data, and last_sign_in_at, created_at and updated_at all at signedInAt (else
 * the database's now()).
 */
async function addIdentity(db, userId, { provider, providerId, identityData, signedInAt = null }) {
  const { rows } = await db.query(
    `INSERT INTO auth.identities (user_id, provider, provider_id, identity_data, last_sign_in_at,
       created_at, updated_at)
     VALUES ($1, $2, $3, $4, coalesce($5::timestamptz, now()), coalesce($5::timestamptz, now()),
       coalesce($5::timestamptz, now()))
     RETURNING id::text`,
    [userId, provider, String(providerId), JSON.stringify(identityData), signedInAt],
  );
  return rows[0].id;
}

/** identity_data as Supabase's GitHub provider fills it from GitHub's answer. */
function githubIdentityData({ githubId, login, name, email, emailVerified = true }) {
  return {
    iss: 'https://api.github.com',
    sub: String(githubId),
    provider_id: String(githubId),
    preferred_username: login,
    user_name: login,
    full_name: name,
    email,
    email_verified: emailVerified,
    phone_verified: false,
  };
}

/**
 * A person who signed in with GitHub: an auth.users row (userId) and one github identity whose
 * provider_id is the account number (githubId), with identity_data { preferred_username, user_name,
 * full_name, email, email_verified }, signed in first at signedInAt (else now()). anonymous marks the
 * user as an anonymous sign-in; userMetadata is what the person could edit themselves.
 */
async function addGithubPerson(
  db,
  {
    userId,
    githubId,
    login,
    name = null,
    email = null,
    emailVerified = true,
    signedInAt = null,
    anonymous = false,
    userMetadata = {},
  },
) {
  await db.query(
    `INSERT INTO auth.users (id, email, email_confirmed_at, is_anonymous, last_sign_in_at,
       raw_app_meta_data, raw_user_meta_data)
     VALUES ($1, $2, CASE WHEN $3 THEN now() END, $4, coalesce($5::timestamptz, now()),
       '{"provider": "github", "providers": ["github"]}', $6)`,
    [userId, email, emailVerified, anonymous, signedInAt, JSON.stringify(userMetadata)],
  );
  return addIdentity(db, userId, {
    provider: 'github',
    providerId: githubId,
    identityData: githubIdentityData({ githubId, login, name, email, emailVerified }),
    signedInAt,
  });
}

/**
 * The person ({ userId }) signs in with GitHub again, as Supabase Auth records it: identity_data takes
 * what GitHub answers now (login as preferred_username and user_name, name as full_name, email and
 * emailVerified, each only when given; the rest as GitHub answered before) and the identity's
 * updated_at moves to at (else now()), in one statement. The identity's last_sign_in_at does not move:
 * Auth writes back the value it loaded (internal/api/external.go, case AccountExists). The user's
 * last_sign_in_at moves to at, as Auth sets it when it issues the session.
 */
async function signInAgain(db, person, { login, name, email, emailVerified, at = null } = {}) {
  const changes = {};
  if (login !== undefined) Object.assign(changes, { preferred_username: login, user_name: login });
  if (name !== undefined) changes.full_name = name;
  if (email !== undefined) changes.email = email;
  if (emailVerified !== undefined) changes.email_verified = emailVerified;
  await db.query(
    `UPDATE auth.identities
     SET identity_data = identity_data || $3::jsonb, updated_at = coalesce($2::timestamptz, now())
     WHERE user_id = $1 AND provider = 'github'`,
    [person.userId, at, JSON.stringify(changes)],
  );
  await db.query(
    'UPDATE auth.users SET last_sign_in_at = coalesce($2::timestamptz, now()) WHERE id = $1',
    [person.userId, at],
  );
}

/**
 * What the Storage API does for an upload by who: an insert into storage.objects through the
 * policies, owner_id = the caller's sub, metadata { size, mimetype } and user_metadata ({} when the
 * upload sends none, as Storage writes it). upsert replaces an existing object as x-upsert does.
 */
function uploadAs(
  db,
  who,
  name,
  { size = 90, mimetype = 'text/markdown', userMetadata = {}, upsert = false } = {},
) {
  return runAs(
    db,
    who,
    `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
     VALUES ($1, $2, $3, $4, $5)
     ${upsert ? 'ON CONFLICT (bucket_id, name) DO UPDATE SET owner_id = excluded.owner_id, metadata = excluded.metadata, user_metadata = excluded.user_metadata, updated_at = now()' : ''}
     RETURNING id`,
    [
      BUCKET,
      name,
      who.claims?.sub ?? null,
      JSON.stringify({ size, mimetype }),
      userMetadata === null ? null : JSON.stringify(userMetadata),
    ],
  );
}

// ── The project ──────────────────────────────────────────────────────────────

const PROJECT_URL = 'https://abcdefghijklmnopqrst.supabase.co';
const PUBLISHABLE_KEY = 'sb_publishable_example';
/** The project's secret key: a request with it and no token runs as service_role (the web gateway). */
const SECRET_KEY = 'sb_secret_example';
const PROJECT_ENV = Object.freeze({
  THREATLINT_SUPABASE_URL: PROJECT_URL,
  THREATLINT_SUPABASE_PUBLISHABLE_KEY: PUBLISHABLE_KEY,
});
/** GoTrue forgets a PKCE flow this long after /authorize. */
const FLOW_MS = 300_000;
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
 * email }] (each also a user) in threatlint_members. Settings: otpLength (6), otpExpirySeconds
 * (3600), emailFrequencySeconds (60), accessTokenSeconds (3600), reuseIntervalSeconds (10).
 * migrations and people make a project with organizations (see the header).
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
    migrations,
    people = [],
  } = {},
) {
  const github = migrations !== undefined;
  const db = await supabaseDatabase(t, github ? { migrations } : {});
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
  /** PKCE flows GitHub has answered: code -> { challenge, userId, at }. */
  const flows = new Map();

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

  async function addMember({ id, name, email }) {
    await db.query(
      'INSERT INTO public.threatlint_members (user_id, display_name, email) VALUES ($1, $2, $3)',
      [id, name, email],
    );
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
    if (rows[0] && github) rows[0].identities = await identitiesOf(id);
    return rows[0] || null;
  }

  /** A user's identities as GoTrue answers them: id is the provider's account number. */
  async function identitiesOf(userId) {
    const { rows } = await db.query(
      `SELECT id::text AS identity_id, provider_id AS id, user_id::text, identity_data, provider,
         last_sign_in_at, created_at, updated_at, email
       FROM auth.identities WHERE user_id = $1 ORDER BY created_at, id`,
      [userId],
    );
    return rows;
  }

  const appMetadata = provider => ({ provider, providers: [provider] });

  /** A new access token of session for user, and the answer GoTrue gives with refreshToken. */
  function sessionAnswer(user, session, refreshToken) {
    const issuedAt = Math.floor(now() / 1000);
    const access = randomToken('sb-at-');
    accessTokens.set(access, {
      userId: user.id,
      sessionId: session.id,
      email: user.email,
      provider: github ? 'github' : 'email',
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
        app_metadata: appMetadata(github ? 'github' : 'email'),
        user_metadata: {},
        ...(user.identities ? { identities: user.identities } : {}),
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
    return json(200, newSession(user));
  }

  // ── GitHub sign-ins (a project with migrations and people) ──

  /** What Supabase Auth records once GitHub has answered as person. */
  async function githubSignIn(person) {
    if (!people.some(({ githubId }) => String(githubId) === String(person.githubId)))
      throw new TypeError(`@${person.login} is not one of the project's people`);
    const { login, name, email } = person;
    if (await userById(person.userId)) await signInAgain(db, person, { login, name, email });
    else await addGithubPerson(db, person);
  }

  function newSession(user) {
    const session = { id: crypto.randomUUID(), userId: user.id, active: null };
    sessions.set(session.id, session);
    return sessionAnswer(user, session, grantRefreshToken(session));
  }

  async function exchange(headers, body) {
    if (!body.auth_code || !body.code_verifier)
      return authError(headers, 400, 'validation_failed', 'invalid request');
    const flow = flows.get(body.auth_code);
    if (!flow)
      return authError(
        headers,
        404,
        'flow_state_not_found',
        'invalid flow state, no valid flow state found',
      );
    if (now() - flow.at > FLOW_MS)
      return authError(
        headers,
        422,
        'flow_state_expired',
        'invalid flow state, flow state has expired',
      );
    const challenge = crypto.createHash('sha256').update(body.code_verifier).digest('base64url');
    if (challenge !== flow.challenge)
      return authError(
        headers,
        400,
        'bad_code_verifier',
        'code challenge does not match previously saved code verifier',
      );
    flows.delete(body.auth_code);
    return json(200, newSession(await userById(flow.userId)));
  }

  async function token(headers, url, body) {
    if (github && url.searchParams.get('grant_type') === 'pkce') return exchange(headers, body);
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
      if (now() > record.updatedAt + reuseIntervalSeconds * 1000)
        // Refused, and nothing else changes: the session's active token goes on working.
        return authError(
          headers,
          400,
          'refresh_token_already_used',
          'Invalid Refresh Token: Already Used',
        );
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
    if (github && method === 'GET' && route === '/settings')
      return json(200, { external: { github: true, email: false }, disable_signup: false });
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
        app_metadata: appMetadata(entry.provider),
        user_metadata: {},
        role: 'authenticated',
        aal: 'aal1',
        amr: [{ method: github ? 'oauth' : 'otp', timestamp: entry.issuedAt }],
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

  /** PostgREST's answer when no function has this name and these argument names. */
  function noFunction(name, keys) {
    const listed = keys.join(', ');
    return restError(404, {
      code: 'PGRST202',
      message: `Could not find the function public.${name}${listed ? `(${listed})` : ' without parameters'} in the schema cache`,
      details: `Searched for the function public.${name}${
        listed ? ` with parameter${keys.length > 1 ? 's' : ''} ${listed}` : ' without parameters'
      } or with a single unnamed json/jsonb parameter, but no matches were found in the schema cache.`,
    });
  }

  async function rpc(name, body, who) {
    const args = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const keys = Object.keys(args).sort();
    if (!IDENTIFIER.test(name)) return noFunction(name, keys);
    const { rows: overloads } = await db.query(
      `SELECT coalesce(p.proargnames, '{}') AS names, p.pronargs AS count,
         p.pronargdefaults AS defaults, coalesce(p.proconfig, '{}') AS config,
         p.provolatile <> 'v' AS readonly, p.prorettype = 'void'::regtype AS void,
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
    if (!chosen) return noFunction(name, keys);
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
        {
          // PostgREST runs a stable or immutable function in a read-only transaction, POST or not.
          readOnly: chosen.readonly,
          target: `/rpc/${name}`,
          statementTimeout: hoisted || null,
        },
      );
      if (chosen.void) return new Response(null, { status: 204 });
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
    const who =
      headers.get('apikey') === SECRET_KEY && !bearer(headers)
        ? { role: 'service_role', claims: { iss: 'supabase', role: 'service_role' } }
        : roleOf(headers);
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
    // Custom metadata comes base64-encoded; an upload without any writes {}.
    const custom = headers.get('x-metadata');
    const userMetadata = custom ? Buffer.from(custom, 'base64').toString('utf8') : '{}';
    let row;
    try {
      row = await asRole(
        who,
        async client =>
          (
            await client.query(
              `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
               VALUES ($1, $2, $3, $4, $5)
               ${upsert ? 'ON CONFLICT (bucket_id, name) DO UPDATE SET owner_id = excluded.owner_id, metadata = excluded.metadata, user_metadata = excluded.user_metadata, updated_at = now()' : ''}
               RETURNING id`,
              [bucketId, name, owner, JSON.stringify(metadata), userMetadata],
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
    if (![PUBLISHABLE_KEY, SECRET_KEY].includes(headers.get('apikey')))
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
  /** The threatlint_reports row of id (as the project owner sees it), or null. */
  project.reportRow = async id =>
    (await db.query('SELECT * FROM public.threatlint_reports WHERE id = $1', [id])).rows[0] || null;
  if (github) {
    project.env = Object.freeze({ ...PROJECT_ENV, THREATLINT_SUPABASE_SIGN_IN: 'github' });
    project.config = Object.freeze({
      url: PROJECT_URL,
      key: PUBLISHABLE_KEY,
      host: new URL(PROJECT_URL).host,
      signIn: 'github',
    });
    project.authorize = async (target, { user }) => {
      const url = new URL(target);
      const query = url.searchParams;
      if (url.origin !== PROJECT_URL || url.pathname !== '/auth/v1/authorize')
        throw new TypeError(`not the project's authorize URL: ${url.origin}${url.pathname}`);
      const challenge = query.get('code_challenge');
      if (
        query.get('provider') !== 'github' ||
        !challenge ||
        String(query.get('code_challenge_method')).toLowerCase() !== 's256'
      )
        return { status: 400, location: null };
      // GoTrue accepts an IP-literal loopback redirect without an allow-list entry.
      const back = query.get('redirect_to') || '';
      if (!/^http:\/\/127\.0\.0\.1:\d+\//.test(back))
        return { status: 302, location: 'https://threatlint.example/' };
      await githubSignIn(user);
      const code = crypto.randomUUID();
      flows.set(code, { challenge, userId: user.userId, at: now() });
      return { status: 302, location: `${back}?${new URLSearchParams({ code })}` };
    };
    project.signIn = async person => {
      await githubSignIn(person);
      return newSession(await userById(person.userId)).access_token;
    };
  }
  project.addUser = addUser;
  project.addMember = addMember;
  project.removeMember = id =>
    db.query('DELETE FROM public.threatlint_members WHERE user_id = $1', [id]);
  /** Refresh tokens the project still knows for user id (for assertions; never their values). */
  project.liveSessions = userId => [...sessions.values()].filter(s => s.userId === userId).length;
  return project;
}

module.exports = {
  supabaseDatabase,
  supabaseProject,
  loopbackUrl,
  postgrestStatus,
  migrationSql,
  personRole,
  transaction,
  runAs,
  asPerson,
  asGateway,
  addIdentity,
  githubIdentityData,
  addGithubPerson,
  signInAgain,
  uploadAs,
  SKIP,
  DATABASE_URL,
  MIGRATIONS,
  ROLES,
  SUPABASE_STUB,
  ORGANIZATION_ROLES,
  ORGANIZATIONS_STUB,
  GATEWAY_ROLE,
  ANON_ROLE,
  PROJECT_URL,
  PUBLISHABLE_KEY,
  SECRET_KEY,
  PROJECT_ENV,
  BUCKET,
};
