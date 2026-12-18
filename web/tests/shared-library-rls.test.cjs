'use strict';

/**
 * The Supabase shared library migrations (deploy/supabase/migrations: 0001_threatlint_shared_library.sql
 * and 0002_threatlint_history_encryption_directory.sql, applied in order) against a real PostgreSQL
 * server, with the parts of Supabase they rely on stubbed (helpers/supabase-pg.cjs): the API roles
 * anon, authenticated and service_role, auth.users with auth.uid() and auth.jwt() reading
 * request.jwt.claims as PostgREST sets them, storage.buckets and storage.objects with
 * storage.foldername(), the extensions schema with pgcrypto, a Vault shim, and Supabase's default
 * privileges (every new public table, sequence and function granted to the API roles, so the
 * migrations' revokes are what keeps them out). Every member acts as PostgREST does: SET LOCAL ROLE
 * authenticated with the JWT claims set for the transaction; the gateway's secret key acts as
 * service_role. db.query is the project owner in the SQL editor.
 *
 * Opt-in, like library-database-integration.test.cjs: every scenario is skipped unless
 * THREATLINT_TEST_DATABASE_URL names a server on this machine (127.0.0.1, ::1 or localhost) that has
 * the pgcrypto contrib extension. The role in the URL must be a superuser, as a throwaway container's
 * default user is: each scenario creates its own database threatlint_supabase_<hex> (dropped
 * afterwards), and the cluster roles anon, authenticated and service_role (NOLOGIN) are created once
 * when missing and left in place.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const model = require('../lib/data/library-model.cjs');
const {
  publishedReport,
  finding,
  NO_REPORT_FILTERS,
  NO_FINDING_FILTERS,
} = require('./helpers/library-conformance.cjs');
const {
  supabaseDatabase: emptyDatabase,
  insertMember,
  MIGRATIONS,
  SKIP,
} = require('./helpers/supabase-pg.cjs');

const ALICE = Object.freeze({
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Alice',
  email: 'alice@example.com',
});
const BOB = Object.freeze({
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Bob',
  email: 'bob@example.com',
});
/** A confirmed user who is not a member. */
const CAROL = Object.freeze({
  id: '33333333-3333-4333-8333-333333333333',
  email: 'carol@example.com',
});
/** An anonymous sign-in whose id is (wrongly) in threatlint_members. */
const DAVE = Object.freeze({
  id: '44444444-4444-4444-8444-444444444444',
  name: 'Dave',
  email: 'dave@example.com',
});

const member = person => ({
  role: 'authenticated',
  claims: { sub: person.id, role: 'authenticated', is_anonymous: false },
});
const AS_ALICE = member(ALICE);
const AS_BOB = member(BOB);
const AS_CAROL = member(CAROL);
const AS_DAVE = {
  role: 'authenticated',
  claims: { sub: DAVE.id, role: 'authenticated', is_anonymous: true },
};
const AS_ANON = { role: 'anon', claims: { role: 'anon' } };
/** The web gateway's secret key: PostgREST runs it as service_role. */
const AS_SERVICE = { role: 'service_role', claims: { role: 'service_role' } };

const ORIGIN = 'aaaaaaaa-0000-4000-8000-0000000000a1';
const BUCKET = 'threatlint-reports';
const RPCS = [
  'public.threatlint_publish_report(jsonb, jsonb)',
  'public.threatlint_delete_report(text)',
  'public.threatlint_my_versions()',
  'public.threatlint_list_reports(jsonb)',
  'public.threatlint_list_findings(jsonb)',
  'public.threatlint_facets()',
  'public.threatlint_get_report(text)',
  'public.threatlint_stale_objects(integer)',
  'public.threatlint_id_taken(text)',
  'public.threatlint_me()',
  'public.threatlint_report_exists(text)',
  'public.threatlint_report_file(text)',
  'public.threatlint_archive_plan(integer)',
];
/** The RPCs that only read: they select from the private views and the members table only. */
const READ_RPCS = [
  'public.threatlint_list_reports(jsonb)',
  'public.threatlint_list_findings(jsonb)',
  'public.threatlint_facets()',
  'public.threatlint_get_report(text)',
  'public.threatlint_stale_objects(integer)',
  'public.threatlint_id_taken(text)',
  'public.threatlint_me()',
  'public.threatlint_report_exists(text)',
  'public.threatlint_report_file(text)',
];
const DIRECTORY_RPCS = [
  'public.threatlint_directory_record_organization(jsonb)',
  'public.threatlint_directory_record_member(jsonb)',
  'public.threatlint_directory_remove_member(jsonb)',
  'public.threatlint_directory_sync_members(jsonb)',
  'public.threatlint_directory_record_invitation(jsonb)',
];
const TABLES = [
  'threatlint_members',
  'threatlint_member_name_history',
  'threatlint_reports',
  'threatlint_report_versions',
  'threatlint_report_publications',
  'threatlint_findings',
  'threatlint_quality_issues',
  'threatlint_identities',
  'threatlint_identity_history',
  'threatlint_organizations',
  'threatlint_organization_history',
  'threatlint_organization_members',
  'threatlint_invitations',
  'threatlint_invitation_events',
];
const PRIVATE_TABLES = [
  'archive_moves',
  'key_check',
  'legacy_member_emails',
  'legacy_report_deleters',
  'legacy_report_quality',
];
/** Every function of threatlint_private; the storage policies call the four granted to members. */
const PRIVATE_HELPERS = [
  'add_member',
  'archive_name',
  'blind',
  'data_key',
  'directory_identity',
  'directory_known_identity',
  'directory_membership',
  'directory_organization',
  'directory_subject',
  'file_state',
  'finding_id_key',
  'index_key',
  'is_member',
  'list_members',
  'may_archive',
  'may_read',
  'may_upload',
  'member_name',
  'refuse',
  'refuse_delete',
  'remove_member',
  'remove_member_by_id',
  'rename_member',
  'report_item',
  'rotate_keys',
  'seal',
  'severity_rank',
  'size_text',
  'text_field',
  'unpublished_archive_full',
  'unseal',
  'valid_display_name',
  'version_quality',
];
const POLICY_HELPERS = ['is_member', 'may_archive', 'may_read', 'may_upload'];

let versions = 0;
/** A distinct 24-hex-digit report version, as the local library's manifest issues one. */
function nextVersion() {
  versions++;
  return crypto.createHash('sha256').update(`version ${versions}`).digest('hex').slice(0, 24);
}

/** A PublishedReport with a manifest version. */
function report(overrides = {}) {
  return publishedReport({ version: nextVersion(), ...overrides });
}

function objectName(ownerId, id, version, format = 'md') {
  return `${ownerId}/${id}/${version}/report.${format}`;
}

/** SELECT call AS result as the project owner: an owner function's answer. */
async function owner(db, call, params = []) {
  return (await db.query(`SELECT ${call} AS result`, params)).rows[0].result;
}

/**
 * A new database with the Supabase stub and the migrations applied, the latest twice
 * (helpers/supabase-pg.cjs), dropped after the scenario, with Alice, Bob and Carol and the anonymous
 * Dave as users. Alice and Bob are added as the project owner adds members (add_member); Dave, whom
 * add_member refuses, is written in by hand. db.query runs as the connecting superuser (the project
 * owner in the SQL editor).
 */
async function supabaseDatabase(t) {
  const db = await emptyDatabase(t);
  await db.query(
    `INSERT INTO auth.users (id, email, email_confirmed_at, is_anonymous) VALUES
       ($1, $2, now(), false), ($3, $4, now(), false), ($5, $6, now(), false), ($7, $8, now(), true)`,
    [ALICE.id, ALICE.email, BOB.id, BOB.email, CAROL.id, CAROL.email, DAVE.id, DAVE.email],
  );
  for (const person of [ALICE, BOB])
    assert.equal(
      await owner(db, 'threatlint_private.add_member($1, $2)', [person.email, person.name]),
      'added',
    );
  await insertMember(db, DAVE);
  return db;
}

/** A transaction acting as who, as PostgREST runs a request. Returns { client, pid, end(commit) }. */
async function session(db, who) {
  const client = await db.pool.connect();
  await client.query('BEGIN');
  await client.query(`SET LOCAL ROLE ${who.role}`);
  await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
    JSON.stringify(who.claims),
  ]);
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

/** One statement as who, in its own transaction (committed unless it fails). */
async function act(db, who, sql, params = []) {
  const request = await session(db, who);
  try {
    const result = await request.client.query(sql, params);
    await request.end(true);
    return result;
  } catch (error) {
    await request.end(false).catch(() => {});
    throw error;
  }
}

/** SELECT call AS result as who: an RPC's jsonb answer. */
async function rpc(db, who, call, params = []) {
  return (await act(db, who, `SELECT ${call} AS result`, params)).rows[0].result;
}

/** What the Storage API does for an upload: an insert into storage.objects as the member. */
function upload(db, who, name, size = 90) {
  return act(
    db,
    who,
    `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata) VALUES ($1, $2, $3, $4)`,
    [BUCKET, name, who.claims.sub, JSON.stringify({ size, mimetype: 'text/markdown' })],
  );
}

/**
 * What the Storage API does for a move: the row keeps its id and takes the new name, as the member,
 * and answers the moved row (so the read policy sees the new name).
 */
function move(db, who, from, to) {
  return act(
    db,
    who,
    `UPDATE storage.objects SET name = $1, updated_at = now()
     WHERE bucket_id = $2 AND name = $3 RETURNING id`,
    [to, BUCKET, from],
  );
}

/** The object names who may read (the storage select policy). */
async function readable(db, who) {
  const { rows } = await act(db, who, 'SELECT name FROM storage.objects ORDER BY name COLLATE "C"');
  return rows.map(row => row.name);
}

/**
 * Makes the objects whose names match pattern (LIKE) written interval earlier: an upload made then.
 * A file is hidden once a publication of its version after it was written counted it and it is no
 * longer current (a later version replaced it, or its report was deleted).
 */
function age(db, pattern, interval) {
  return db.query(
    `UPDATE storage.objects SET created_at = created_at - $2::interval,
       updated_at = updated_at - $2::interval
     WHERE name LIKE $1`,
    [pattern, interval],
  );
}

/** The RPC arguments of a PublishedReport, shaped as the repository sends it. */
function publishArguments(published, formats) {
  const { findings, ...fields } = model.normalizePublishedReport(published);
  return [
    JSON.stringify({
      ...fields,
      origin: ORIGIN,
      formats: { md: true, pdf: formats.includes('pdf'), docx: formats.includes('docx') },
    }),
    JSON.stringify(findings),
  ];
}

const PUBLISH = 'public.threatlint_publish_report($1::jsonb, $2::jsonb)';

/** Uploads the report's files as who (unless upload is false), then publishes it. */
async function publish(db, who, published, { formats = ['md', 'pdf'], files = true } = {}) {
  if (files)
    for (const format of formats)
      await upload(db, who, objectName(who.claims.sub, published.id, published.version, format));
  return rpc(db, who, PUBLISH, publishArguments(published, formats));
}

/** An assertion for a refusal: SQLSTATE P0001 and the message '<code>: …'. */
function refused(code) {
  return error => {
    assert.equal(error.code, 'P0001', error.message);
    assert.ok(error.message.startsWith(`${code}: `), error.message);
    return true;
  };
}

const denied = error => {
  assert.equal(error.code, '42501', error.message);
  return true;
};

const notMember = error => {
  assert.equal(error.code, '42501', error.message);
  assert.match(error.message, /^not_member: /);
  return true;
};

/** An assertion for a key failure: SQLSTATE 55000 and the message '<code>: …'. */
function keyFailure(code) {
  return error => {
    assert.equal(error.code, '55000', error.message);
    assert.ok(error.message.startsWith(`${code}: `), error.message);
    return true;
  };
}

/** An assertion for the no-delete triggers: 42501 library_no_delete (of table, when given). */
function noDelete(table) {
  return error => {
    assert.equal(error.code, '42501', error.message);
    assert.ok(
      error.message.startsWith(`library_no_delete: the library keeps every row of ${table || ''}`),
      error.message,
    );
    return true;
  };
}

async function count(db, table) {
  return Number((await db.query(`SELECT count(*) AS n FROM public.${table}`)).rows[0].n);
}

/** The row count of every threatlint table, public and private, by schema-qualified name. */
async function rowCounts(db) {
  const { rows } = await db.query(
    `SELECT c.relnamespace::regnamespace::text || '.' || c.relname AS name FROM pg_class c
     WHERE c.relkind = 'r'
       AND ((c.relnamespace = 'public'::regnamespace AND c.relname LIKE 'threatlint\\_%')
         OR c.relnamespace = 'threatlint_private'::regnamespace)
     ORDER BY 1`,
  );
  const counts = {};
  for (const { name } of rows)
    counts[name] = Number((await db.query(`SELECT count(*) AS n FROM ${name}`)).rows[0].n);
  return counts;
}

/** What the library keeps of report id: its versions, publications and findings. */
async function history(db, id) {
  const { rows } = await db.query(
    `SELECT
       (SELECT count(*)::int FROM public.threatlint_report_versions v WHERE v.report_id = $1)
         AS versions,
       (SELECT count(*)::int FROM public.threatlint_report_publications p
          JOIN public.threatlint_report_versions v ON v.id = p.version_id WHERE v.report_id = $1)
         AS publications,
       (SELECT count(*)::int FROM public.threatlint_findings f
          JOIN public.threatlint_report_versions v ON v.id = f.version_id WHERE v.report_id = $1)
         AS findings`,
    [id],
  );
  return rows[0];
}

/** Sets the bytes the current publication of report id counted (the byte quotas read them). */
function setBytes(db, id, bytes) {
  return db.query(
    `UPDATE public.threatlint_report_publications p SET bytes = $1
     FROM public.threatlint_reports r WHERE r.id = $2 AND p.id = r.current_publication_id`,
    [bytes, id],
  );
}

/** The Vault secrets as the owner reads them: [name, id, value] by name. */
async function vaultSecrets(db) {
  const { rows } = await db.query(
    'SELECT name, id, decrypted_secret FROM vault.decrypted_secrets ORDER BY name COLLATE "C"',
  );
  return rows.map(row => [row.name, row.id, row.decrypted_secret]);
}

/**
 * What the migrations define, as text without object ids: the columns, row security and grants of
 * every threatlint table and view, their constraints, triggers and views, the storage policies, and
 * the body, settings and grants of every threatlint function.
 */
async function catalog(db) {
  const { rows } = await db.query(
    `WITH rel AS (
       SELECT c.oid, c.relkind, c.relnamespace::regnamespace::text || '.' || c.relname AS name
       FROM pg_class c
       WHERE c.relkind IN ('r', 'p', 'v')
         AND ((c.relnamespace = 'public'::regnamespace AND c.relname LIKE 'threatlint\\_%')
           OR c.relnamespace = 'threatlint_private'::regnamespace)
     )
     SELECT line FROM (
       SELECT 'column ' || r.name || ' ' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod)
           || ' ' || a.attnotnull || ' ' || a.attidentity || a.attgenerated || ' '
           || coalesce(pg_get_expr(d.adbin, d.adrelid), '') AS line
       FROM rel r
         JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
         LEFT JOIN pg_attrdef d ON d.adrelid = r.oid AND d.adnum = a.attnum
       UNION ALL
       SELECT 'relation ' || r.name || ' ' || c.relrowsecurity || ' ' || coalesce(c.relacl::text, '')
       FROM rel r JOIN pg_class c ON c.oid = r.oid
       UNION ALL
       SELECT 'constraint ' || r.name || ' ' || k.conname || ' ' || pg_get_constraintdef(k.oid)
       FROM rel r JOIN pg_constraint k ON k.conrelid = r.oid
       UNION ALL
       SELECT 'index ' || r.name || ' ' || pg_get_indexdef(i.indexrelid)
       FROM rel r JOIN pg_index i ON i.indrelid = r.oid
       UNION ALL
       SELECT 'trigger ' || r.name || ' ' || pg_get_triggerdef(g.oid)
       FROM rel r JOIN pg_trigger g ON g.tgrelid = r.oid AND NOT g.tgisinternal
       UNION ALL
       SELECT 'view ' || r.name || ' ' || pg_get_viewdef(r.oid)
       FROM rel r WHERE r.relkind = 'v'
       UNION ALL
       SELECT 'policy ' || p.polname || ' ' || p.polcmd || ' '
           || coalesce(pg_get_expr(p.polqual, p.polrelid), '') || ' '
           || coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '')
       FROM pg_policy p WHERE p.polrelid = 'storage.objects'::regclass
       UNION ALL
       SELECT 'function ' || p.oid::regprocedure::text || ' ' || md5(p.prosrc) || ' '
           || p.prosecdef || ' ' || coalesce(array_to_string(p.proconfig, ','), '') || ' '
           || coalesce(p.proacl::text, '')
       FROM pg_proc p
       WHERE p.pronamespace = 'threatlint_private'::regnamespace
         OR (p.pronamespace = 'public'::regnamespace AND p.proname LIKE 'threatlint\\_%')
     ) f
     ORDER BY line COLLATE "C"`,
  );
  return rows.map(row => row.line);
}

/**
 * The statements of a SQL script, as psql sends them one by one: split at each ; outside quotes,
 * dollar quotes and comments.
 */
function sqlStatements(sql) {
  const statements = [];
  let start = 0;
  for (let index = 0; index < sql.length; index++) {
    const char = sql[index];
    if (char === '-' && sql[index + 1] === '-') {
      index = sql.indexOf('\n', index);
      if (index < 0) break;
    } else if (char === '/' && sql[index + 1] === '*') {
      index = sql.indexOf('*/', index + 2) + 1;
    } else if (char === "'" || char === '"') {
      index = sql.indexOf(char, index + 1);
    } else if (char === '$') {
      const tag = /^\$[A-Za-z_]*\$/.exec(sql.slice(index, index + 64));
      if (tag) index = sql.indexOf(tag[0], index + tag[0].length) + tag[0].length - 1;
    } else if (char === ';') {
      statements.push(sql.slice(start, index));
      start = index + 1;
    }
    if (index < 0) throw new Error('An unterminated quote in the migration');
  }
  statements.push(sql.slice(start));
  return statements
    .map(statement => statement.trim())
    .filter(statement => statement.replace(/^\s*--.*$/gm, '').trim());
}

const README = path.join(__dirname, '..', '..', 'deploy', 'supabase', 'README.md');

/**
 * The SQL statements of the owner's README (deploy/supabase/README.md) in the ```sql block of the
 * section whose heading starts with heading and that contains marker, without their comments.
 */
function readmeStatements(heading, marker) {
  const text = fs.readFileSync(README, 'utf8');
  const section = text.split(/^## /m).find(part => part.startsWith(heading));
  assert.ok(section, `README section ${heading}`);
  const block = [...section.matchAll(/```sql\n([\s\S]*?)```/g)]
    .map(match => match[1])
    .find(sql => sql.includes(marker));
  assert.ok(block, `README ${heading}: a sql block with ${marker}`);
  return block
    .replace(/^\s*--.*$/gm, '')
    .split(';')
    .map(statement => statement.trim())
    .filter(Boolean);
}

describe('Feature: the Supabase shared library migrations', { skip: SKIP }, () => {
  describe('Rule: the migrations can be applied again and keep the API roles out of every table', () => {
    it('Scenario: Given a Supabase project when the migrations are applied then every library table has row security and both no-delete triggers, no API role holds a table or sequence privilege, members call the library functions, only the secret key calls the directory, the private schemas are out of reach, no policy deletes a file and every foreign key restricts deletes', async t => {
      const db = await supabaseDatabase(t);
      const { rows: tables } = await db.query(
        `SELECT c.relname, c.relnamespace::regnamespace::text AS schema, c.relrowsecurity AS rls,
           (SELECT array_agg(g.tgname::text ORDER BY g.tgname) FROM pg_trigger g
             WHERE g.tgrelid = c.oid AND NOT g.tgisinternal) AS triggers,
           has_table_privilege('anon', c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') AS anon,
           has_table_privilege('authenticated', c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') AS authenticated,
           has_table_privilege('service_role', c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') AS service_role
         FROM pg_class c
         WHERE c.relkind IN ('r', 'p')
           AND ((c.relnamespace = 'public'::regnamespace AND c.relname LIKE 'threatlint\\_%')
             OR c.relnamespace = 'threatlint_private'::regnamespace)
         ORDER BY c.relname COLLATE "C"`,
      );
      assert.deepEqual(
        tables.filter(row => row.schema === 'public').map(row => row.relname),
        [...TABLES].sort(),
      );
      assert.deepEqual(
        tables.filter(row => row.schema === 'threatlint_private').map(row => row.relname),
        PRIVATE_TABLES,
      );
      for (const row of tables)
        assert.deepEqual(
          [row.rls, row.triggers, row.anon, row.authenticated, row.service_role],
          [true, ['threatlint_keep_rows', 'threatlint_keep_table'], false, false, false],
          row.relname,
        );
      for (const view of ['threatlint_private.live_reports', 'threatlint_private.live_findings']) {
        const { rows } = await db.query(
          `SELECT has_table_privilege('anon', $1::regclass, 'SELECT') AS anon,
             has_table_privilege('authenticated', $1::regclass, 'SELECT') AS authenticated,
             has_table_privilege('service_role', $1::regclass, 'SELECT') AS service_role`,
          [view],
        );
        assert.deepEqual(rows[0], { anon: false, authenticated: false, service_role: false }, view);
      }
      const { rows: sequences } = await db.query(
        `SELECT s.oid::regclass::text AS name,
           has_sequence_privilege('anon', s.oid, 'USAGE, SELECT, UPDATE') AS anon,
           has_sequence_privilege('authenticated', s.oid, 'USAGE, SELECT, UPDATE') AS authenticated,
           has_sequence_privilege('service_role', s.oid, 'USAGE, SELECT, UPDATE') AS service_role
         FROM pg_class s
           JOIN pg_depend d ON d.objid = s.oid AND d.classid = 'pg_class'::regclass
             AND d.deptype IN ('a', 'i')
           JOIN pg_class t ON t.oid = d.refobjid
         WHERE s.relkind = 'S'
           AND ((t.relnamespace = 'public'::regnamespace AND t.relname LIKE 'threatlint\\_%')
             OR t.relnamespace = 'threatlint_private'::regnamespace)`,
      );
      assert.ok(sequences.length >= 6, `${sequences.length} identity sequences`);
      for (const row of sequences)
        assert.deepEqual(
          [row.anon, row.authenticated, row.service_role],
          [false, false, false],
          row.name,
        );
      const functions = async (signatures, expected) => {
        for (const signature of signatures) {
          const { rows } = await db.query(
            `SELECT has_function_privilege('anon', $1::regprocedure, 'EXECUTE') AS anon,
               has_function_privilege('authenticated', $1::regprocedure, 'EXECUTE') AS authenticated,
               has_function_privilege('service_role', $1::regprocedure, 'EXECUTE') AS service_role`,
            [signature],
          );
          assert.deepEqual(rows[0], expected, signature);
        }
      };
      await functions(RPCS, { anon: false, authenticated: true, service_role: false });
      await functions(DIRECTORY_RPCS, { anon: false, authenticated: false, service_role: true });
      const helpers = await db.query(
        `SELECT p.proname, has_function_privilege('anon', p.oid, 'EXECUTE') AS anon,
           has_function_privilege('authenticated', p.oid, 'EXECUTE') AS authenticated,
           has_function_privilege('service_role', p.oid, 'EXECUTE') AS service_role
         FROM pg_proc p WHERE p.pronamespace = 'threatlint_private'::regnamespace
         ORDER BY p.proname COLLATE "C"`,
      );
      assert.deepEqual(
        helpers.rows.map(row => [row.proname, row.anon, row.authenticated, row.service_role]),
        [...PRIVATE_HELPERS]
          .sort()
          .map(name => [name, false, POLICY_HELPERS.includes(name), false]),
      );
      const schemas = await db.query(
        `SELECT r.rolname, has_schema_privilege(r.rolname, 'threatlint_private', 'USAGE') AS private,
           has_schema_privilege(r.rolname, 'vault', 'USAGE') AS vault
         FROM pg_roles r WHERE r.rolname IN ('anon', 'authenticated', 'service_role')
         ORDER BY r.rolname`,
      );
      assert.deepEqual(schemas.rows, [
        { rolname: 'anon', private: false, vault: false },
        { rolname: 'authenticated', private: false, vault: false },
        { rolname: 'service_role', private: false, vault: false },
      ]);
      const policies = await db.query(
        `SELECT polname, polcmd FROM pg_policy WHERE polrelid = 'storage.objects'::regclass
         ORDER BY polname`,
      );
      assert.deepEqual(
        policies.rows.map(row => [row.polname, row.polcmd]),
        [
          ['threatlint: members archive own reports', 'w'],
          ['threatlint: members read reports', 'r'],
          ['threatlint: members upload own reports', 'a'],
        ],
      );
      const { rows: keys } = await db.query(
        `SELECT k.conrelid::regclass::text AS name, k.conname, k.confdeltype
         FROM pg_constraint k JOIN pg_class t ON t.oid = k.conrelid
         WHERE k.contype = 'f'
           AND ((t.relnamespace = 'public'::regnamespace AND t.relname LIKE 'threatlint\\_%')
             OR t.relnamespace = 'threatlint_private'::regnamespace)`,
      );
      assert.ok(keys.length >= 15, `${keys.length} foreign keys`);
      // Every key restricts deletes, but 0001's two keys to auth.users keep their CASCADE: the
      // threatlint_keep_rows trigger refuses the cascade's delete (as the migration's check allows).
      const cascading = ['threatlint_members_user_id_fkey', 'threatlint_reports_owner_id_fkey'];
      for (const key of keys)
        assert.equal(
          key.confdeltype,
          cascading.includes(key.conname) ? 'c' : 'r',
          `${key.name} ${key.conname}`,
        );
      const bucket = await db.query(
        'SELECT public, file_size_limit, allowed_mime_types FROM storage.buckets WHERE id = $1',
        [BUCKET],
      );
      assert.deepEqual(bucket.rows, [
        {
          public: false,
          file_size_limit: '33554432',
          allowed_mime_types: [
            'text/markdown',
            'application/pdf',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          ],
        },
      ]);
    });

    it('Scenario: Given the private helpers when a member, a non-member or anon calls one directly, also one a later migration adds without revoking it, then the schema is out of reach while every policy and RPC still works', async t => {
      const db = await supabaseDatabase(t);
      // A helper a later migration adds and forgets to revoke: PostgreSQL grants PUBLIC EXECUTE on
      // it, but without USAGE on the schema no API role reaches it.
      await db.query(
        'CREATE FUNCTION threatlint_private.later_helper() RETURNS boolean LANGUAGE sql SECURITY DEFINER AS $$ SELECT true $$',
      );
      const { rows } = await db.query(
        `SELECT has_function_privilege('authenticated', 'threatlint_private.later_helper()', 'EXECUTE') AS execute`,
      );
      assert.deepEqual(rows[0], { execute: true });
      for (const who of [AS_ALICE, AS_CAROL, AS_ANON, AS_SERVICE])
        for (const call of [
          'threatlint_private.is_member()',
          `threatlint_private.may_upload('${ALICE.id}/r1/${nextVersion()}/report.md')`,
          'threatlint_private.data_key()',
          'threatlint_private.later_helper()',
        ])
          await assert.rejects(
            act(db, who, `SELECT ${call} AS result`),
            error => {
              assert.equal(error.code, '42501', error.message);
              assert.match(error.message, /permission denied for schema threatlint_private/);
              return true;
            },
            `${who.role} ${who.claims.sub || ''} ${call}`,
          );
      // The policies and the RPCs reach the helpers without USAGE: a member uploads, publishes,
      // reads, plans her archive and deletes.
      const published = report();
      assert.equal((await publish(db, AS_ALICE, published)).status, 'published');
      assert.equal(
        (await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}'])).total,
        1,
      );
      assert.equal((await readable(db, AS_BOB)).length, 2);
      assert.deepEqual(await rpc(db, AS_ALICE, 'public.threatlint_archive_plan(10)'), []);
      assert.deepEqual(await rpc(db, AS_ALICE, 'public.threatlint_stale_objects(10)'), []);
      assert.equal(
        (await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [published.id])).id,
        published.id,
      );
    });

    it('Scenario: Given the bucket was made public and unlimited by hand when the migration is applied again then it is private with its limits', async t => {
      const db = await supabaseDatabase(t);
      await db.query(
        'UPDATE storage.buckets SET public = true, file_size_limit = NULL, allowed_mime_types = NULL WHERE id = $1',
        [BUCKET],
      );
      await db.migrate();
      const { rows } = await db.query(
        'SELECT public, file_size_limit, cardinality(allowed_mime_types) AS types FROM storage.buckets WHERE id = $1',
        [BUCKET],
      );
      assert.deepEqual(rows, [{ public: false, file_size_limit: '33554432', types: 3 }]);
    });

    it("Scenario: Given the migrated project when the owner runs the README's checks of step 1 then they answer what the README documents", async t => {
      const db = await supabaseDatabase(t);
      const [bucket, grants, keys, vault, ...rest] = readmeStatements(
        '1. Apply the migrations',
        'storage.buckets',
      );
      assert.deepEqual(rest, []);
      assert.deepEqual((await db.query(bucket)).rows, [
        {
          public: false,
          file_size_limit: '33554432',
          allowed_mime_types: [
            'text/markdown',
            'application/pdf',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          ],
        },
      ]);
      // "no rows: the API roles reach the library only through its functions"
      assert.deepEqual((await db.query(grants)).rows, []);
      assert.deepEqual(
        (await db.query(keys)).rows.map(row => row.name),
        ['threatlint_data_key', 'threatlint_index_key'],
      );
      assert.deepEqual((await db.query(vault)).rows, [
        { rolname: 'anon', vault: false },
        { rolname: 'authenticated', vault: false },
      ]);
    });

    it('Scenario: Given a library with members, reports and keys when migration 0002 is applied again then no definition, row or key changes, and both Vault secrets keep their ids and values', async t => {
      const db = await supabaseDatabase(t);
      await publish(db, AS_ALICE, report());
      await owner(db, 'threatlint_private.rename_member($1, $2)', [BOB.email, 'Bob Analyst']);
      const before = {
        catalog: await catalog(db),
        rows: await rowCounts(db),
        vault: await vaultSecrets(db),
      };
      assert.deepEqual(
        before.vault.map(([name]) => name),
        ['threatlint_data_key', 'threatlint_index_key'],
      );
      await db.migrate();
      assert.deepEqual(
        {
          catalog: await catalog(db),
          rows: await rowCounts(db),
          vault: await vaultSecrets(db),
        },
        before,
      );
    });

    it('Scenario: Given a project with migration 0002 when migration 0001 is run again, whole or statement by statement, then it changes nothing: the whole run fails read-only and rolls back, and each statement after its guard is refused', async t => {
      const db = await supabaseDatabase(t);
      await publish(db, AS_ALICE, report());
      const first = MIGRATIONS[0];
      assert.match(first.name, /^0001_/);
      const before = await catalog(db);
      const rows = await rowCounts(db);
      // The SQL editor's Run: one query, one transaction.
      const whole = await db.pool.connect();
      try {
        await assert.rejects(whole.query(first.sql), error => {
          assert.equal(error.code, '25006', error.message);
          return true;
        });
      } finally {
        whole.release(true);
      }
      assert.deepEqual(await catalog(db), before);
      // A client that sends each statement on its own, in autocommit, on one connection.
      const statements = sqlStatements(first.sql);
      assert.ok(statements.length > 40, `${statements.length} statements`);
      assert.ok(statements.some(statement => statement.includes('threatlint_report_versions')));
      const one = await db.pool.connect();
      const failures = [];
      try {
        for (const statement of statements)
          await one.query(statement).catch(error => failures.push(error.code));
      } finally {
        one.release(true);
      }
      assert.ok(failures.includes('25006'), failures.join(' '));
      assert.deepEqual(await catalog(db), before);
      assert.deepEqual(await rowCounts(db), rows);
      const { rows: definition } = await db.query(
        `SELECT pg_get_functiondef('threatlint_private.is_member()'::regprocedure) AS body`,
      );
      assert.match(definition[0].body, /deleted_at is null/);
      // Other connections are not read-only.
      assert.equal((await publish(db, AS_ALICE, report())).status, 'published');
    });
  });

  describe('Rule: the library is sealed with two Vault keys that the migration never replaces', () => {
    it('Scenario: Given the data key is gone from Vault when a member reads or the migration is applied again then the read stops with library_key_missing, the migration refuses and creates no key, and a key of another value stops both with library_key_wrong', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await publish(db, AS_ALICE, published);
      const read = () => rpc(db, AS_BOB, 'public.threatlint_get_report($1)', [published.id]);
      await db.query(
        "UPDATE vault.secrets SET name = 'threatlint_data_key_lost' WHERE name = 'threatlint_data_key'",
      );
      await assert.rejects(read(), keyFailure('library_key_missing'));
      await assert.rejects(
        rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}']),
        keyFailure('library_key_missing'),
      );
      await assert.rejects(db.migrate(), error => {
        assert.match(
          error.message,
          /^library_key_missing: this library is sealed with Vault keys that are missing/,
        );
        return true;
      });
      assert.deepEqual(
        (await vaultSecrets(db)).map(([name]) => name),
        ['threatlint_data_key_lost', 'threatlint_index_key'],
      );
      await db.query(
        "UPDATE vault.secrets SET name = 'threatlint_data_key' WHERE name = 'threatlint_data_key_lost'",
      );
      assert.equal((await read()).report.id, published.id);

      const [[, dataId, dataKey]] = await vaultSecrets(db);
      await db.query(
        "SELECT vault.update_secret($1, encode(extensions.gen_random_bytes(32), 'base64'))",
        [dataId],
      );
      await assert.rejects(read(), keyFailure('library_key_wrong'));
      await assert.rejects(db.migrate(), keyFailure('library_key_wrong'));
      await db.query('SELECT vault.update_secret($1, $2)', [dataId, dataKey]);
      assert.equal((await read()).report.id, published.id);

      // The lookup key: names and emails are found through it.
      await db.query(
        "UPDATE vault.secrets SET name = 'threatlint_index_key_lost' WHERE name = 'threatlint_index_key'",
      );
      await assert.rejects(
        owner(db, 'threatlint_private.add_member($1, $2)', [CAROL.email, 'Carol']),
        keyFailure('library_key_missing'),
      );
      await db.query(
        "UPDATE vault.secrets SET name = 'threatlint_index_key' WHERE name = 'threatlint_index_key_lost'",
      );
      assert.equal(
        await owner(db, 'threatlint_private.add_member($1, $2)', [CAROL.email, 'Carol']),
        'added',
      );
    });

    it("Scenario: Given a library with reports, renamed members and a directory when the owner rotates the keys as the README's step 7 says then every answer stays the same, names stay unique, and the old keys are kept under retired names", async t => {
      const db = await supabaseDatabase(t);
      const published = report({ workspace: 'payments-service' });
      await publish(db, AS_ALICE, published);
      await owner(db, 'threatlint_private.rename_member($1, $2)', [BOB.email, 'Bob Analyst']);
      const organization = { id: 'org_Example1', slug: 'example-team', name: 'Example Team' };
      const person = {
        issuer: 'https://tenant.example.com/',
        subject: 'auth0|alice',
        email: ALICE.email,
        display_name: 'Alice',
      };
      const record = () =>
        rpc(db, AS_SERVICE, 'public.threatlint_directory_record_member($1::jsonb)', [
          JSON.stringify({ organization, member: person, role: 'analyst' }),
        ]);
      assert.deepEqual(await record(), { status: 'created' });
      const answers = async () => ({
        report: await rpc(db, AS_BOB, 'public.threatlint_get_report($1)', [published.id]),
        reports: await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', [
          JSON.stringify({ q: 'payments' }),
        ]),
        findings: await rpc(db, AS_BOB, 'public.threatlint_list_findings($1::jsonb)', ['{}']),
        me: await rpc(db, AS_BOB, 'public.threatlint_me()'),
        members: (await db.query('SELECT * FROM threatlint_private.list_members()')).rows,
      });
      const before = await answers();
      assert.equal(before.reports.total, 1);
      const old = await vaultSecrets(db);
      const [rotate, ...rest] = readmeStatements('7. ', 'rotate_keys');
      assert.deepEqual(rest, []);
      assert.deepEqual((await db.query(rotate)).rows, [{ rotate_keys: 'rotated' }]);
      assert.deepEqual(await answers(), before);
      const secrets = await vaultSecrets(db);
      assert.deepEqual(
        secrets.map(([name]) => name.replace(/_\d{8}T\d{6}$/, '_<stamp>')),
        [
          'threatlint_data_key',
          'threatlint_data_key_retired_<stamp>',
          'threatlint_index_key',
          'threatlint_index_key_retired_<stamp>',
        ],
      );
      // The retired secrets are the old ones, renamed; the canonical names hold new values.
      assert.deepEqual([secrets[1][1], secrets[1][2]], [old[0][1], old[0][2]]);
      assert.deepEqual([secrets[3][1], secrets[3][2]], [old[1][1], old[1][2]]);
      assert.notEqual(secrets[0][2], old[0][2]);
      assert.notEqual(secrets[2][2], old[1][2]);
      // The lookups are keyed again: a look-alike name is still refused, the identity still found.
      await assert.rejects(
        owner(db, 'threatlint_private.add_member($1, $2)', [CAROL.email, 'ALICE']),
        refused('library_member_name_taken'),
      );
      assert.deepEqual(await record(), { status: 'existing' });
      // The migration applied again adopts the new keys.
      await db.migrate();
      assert.deepEqual(await answers(), before);
    });
  });

  describe('Rule: the project owner adds and removes members, and a membership is never deleted', () => {
    it('Scenario: Given users the owner may not add when add_member is called then a missing, ambiguous, unconfirmed, anonymous, password, deleted or banned user is refused, a look-alike name is refused, a name with control, bidi or invisible characters is refused, and nothing is added', async t => {
      const db = await supabaseDatabase(t);
      await db.query(
        `INSERT INTO auth.users
           (id, email, email_confirmed_at, is_anonymous, encrypted_password, deleted_at, banned_until)
         VALUES
           ('55555555-5555-4555-8555-555555555551', 'twice@example.com', now(), false, NULL, NULL, NULL),
           ('55555555-5555-4555-8555-555555555552', 'Twice@example.com', now(), false, NULL, NULL, NULL),
           ('55555555-5555-4555-8555-555555555553', 'unconfirmed@example.com', NULL, false, NULL, NULL, NULL),
           ('55555555-5555-4555-8555-555555555554', 'anonymous@example.com', now(), true, NULL, NULL, NULL),
           ('55555555-5555-4555-8555-555555555555', 'password@example.com', now(), false, 'example-password-hash', NULL, NULL),
           ('55555555-5555-4555-8555-555555555556', 'deleted@example.com', now(), false, NULL, now(), NULL),
           ('55555555-5555-4555-8555-555555555557', 'banned@example.com', now(), false, NULL, NULL, now() + interval '1 day'),
           ('55555555-5555-4555-8555-555555555558', 'unbanned@example.com', now(), false, NULL, NULL, now() - interval '1 day')`,
      );
      const add = (email, name) =>
        owner(db, 'threatlint_private.add_member($1, $2)', [email, name]);
      for (const email of [
        'nobody@example.com',
        'twice@example.com',
        'unconfirmed@example.com',
        'anonymous@example.com',
        'password@example.com',
        'deleted@example.com',
        'banned@example.com',
      ])
        await assert.rejects(add(email, 'New member'), error => {
          refused('library_member_missing')(error);
          assert.equal(
            error.message,
            'library_member_missing: no confirmed, active user without a password has that email',
          );
          return true;
        });
      await assert.rejects(add(CAROL.email, 'Ａｌｉｃｅ'), refused('library_member_name_taken'));
      await assert.rejects(add(CAROL.email, 'ALICE'), refused('library_member_name_taken'));
      for (const name of ['Car\u202eol', 'Carol\u200b', ' Carol', 'Car\nol', '', 'C'.repeat(81)])
        await assert.rejects(
          add(CAROL.email, name),
          refused('library_invalid_member'),
          JSON.stringify(name),
        );
      // Every invisible format character the check names, each end of its ranges included (the
      // migration writes them as regex escapes), and both ends of the C1 controls, which it names
      // explicitly because the members of [[:cntrl:]] depend on the database's locale.
      const invisible = [0xad, 0x61c, 0x180e, 0x200b, 0x200d, 0x200f, 0x202a, 0x202e, 0x2060];
      for (const code of invisible.concat(0x2066, 0x2069, 0xfeff, 0x7f, 0x80, 0x9f))
        await assert.rejects(
          add(CAROL.email, `Car${String.fromCodePoint(code)}ol`),
          refused('library_invalid_member'),
          code.toString(16),
        );
      assert.equal(await count(db, 'threatlint_members'), 3);
      assert.equal(await add(' Carol@Example.com ', 'Carol Analyst'), 'added');
      assert.equal(await add(CAROL.email, 'Carol Analyst'), 'already a member');
      assert.equal(await add(ALICE.email, 'Alice'), 'already a member');
      assert.equal(await add('unbanned@example.com', 'Unbanned'), 'added');
      assert.equal(await count(db, 'threatlint_members'), 5);
    });

    it('Scenario: Given Bob can read the library when the owner removes him then his row stays, his very next requests answer empty or not_member, and adding him again starts a second membership', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await publish(db, AS_ALICE, published);
      assert.equal(
        (await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}'])).total,
        1,
      );
      assert.equal(await owner(db, 'threatlint_private.remove_member($1)', [BOB.email]), 'removed');
      assert.equal(
        await owner(db, 'threatlint_private.remove_member($1)', [BOB.email]),
        'not a member',
      );
      const rowsOf = async () =>
        (
          await db.query(
            `SELECT deleted_at IS NOT NULL AS removed FROM public.threatlint_members
             WHERE user_id = $1 ORDER BY id`,
            [BOB.id],
          )
        ).rows.map(row => row.removed);
      assert.deepEqual(await rowsOf(), [true]);
      assert.deepEqual(await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}']), {
        total: 0,
        items: [],
      });
      assert.deepEqual(
        await rpc(db, AS_BOB, 'public.threatlint_list_findings($1::jsonb)', ['{}']),
        { total: 0, items: [] },
      );
      assert.deepEqual(await rpc(db, AS_BOB, 'public.threatlint_facets()'), {
        reports: [],
        findings: [],
      });
      assert.equal(await rpc(db, AS_BOB, 'public.threatlint_get_report($1)', [published.id]), null);
      assert.equal(await rpc(db, AS_BOB, 'public.threatlint_me()'), null);
      assert.equal(
        await rpc(db, AS_BOB, 'public.threatlint_report_exists($1)', [published.id]),
        false,
      );
      assert.equal(
        await rpc(db, AS_BOB, 'public.threatlint_report_file($1)', [published.id]),
        null,
      );
      assert.deepEqual(await rpc(db, AS_BOB, 'public.threatlint_my_versions()'), {});
      assert.deepEqual(await readable(db, AS_BOB), []);
      await assert.rejects(publish(db, AS_BOB, report(), { files: false }), notMember);
      await assert.rejects(rpc(db, AS_BOB, 'public.threatlint_archive_plan(10)'), notMember);
      await assert.rejects(rpc(db, AS_BOB, 'public.threatlint_stale_objects(10)'), notMember);
      await assert.rejects(
        rpc(db, AS_BOB, 'public.threatlint_delete_report($1)', [published.id]),
        notMember,
      );
      assert.equal(
        await owner(db, 'threatlint_private.add_member($1, $2)', [BOB.email, BOB.name]),
        'added',
      );
      assert.deepEqual(await rowsOf(), [true, false]);
      assert.equal(
        (await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}'])).total,
        1,
      );
    });

    it("Scenario: Given members when one is removed, another renamed and a third's email changes then a new member may take the removed name, a rename keeps the old name, remove_member_by_id still finds the changed email, and list_members opens every name", async t => {
      const db = await supabaseDatabase(t);
      assert.equal(await owner(db, 'threatlint_private.remove_member($1)', [BOB.email]), 'removed');
      assert.equal(
        await owner(db, 'threatlint_private.add_member($1, $2)', [CAROL.email, 'Bob']),
        'added',
      );
      const rename = name =>
        owner(db, 'threatlint_private.rename_member($1, $2)', [CAROL.email, name]);
      assert.equal(await rename('Carol'), 'renamed');
      assert.equal(await rename('Carol'), 'unchanged');
      await assert.rejects(rename('ＡＬＩＣＥ'), refused('library_member_name_taken'));
      await assert.rejects(rename('Car\u200bol'), refused('library_invalid_member'));
      assert.equal(
        await owner(db, 'threatlint_private.rename_member($1, $2)', [BOB.email, 'Robert']),
        'not a member',
      );
      const { rows: names } = await db.query(
        `SELECT h.position,
           threatlint_private.unseal(h.display_name, threatlint_private.data_key()) AS name
         FROM public.threatlint_member_name_history h
           JOIN public.threatlint_members m ON m.id = h.member_id
         WHERE m.user_id = $1 ORDER BY h.position`,
        [CAROL.id],
      );
      assert.deepEqual(names, [{ position: 0, name: 'Bob' }]);
      assert.equal(await rename('Carol Analyst'), 'renamed');
      assert.equal(
        Number(
          (
            await db.query(
              `SELECT max(h.position) AS last FROM public.threatlint_member_name_history h
               JOIN public.threatlint_members m ON m.id = h.member_id WHERE m.user_id = $1`,
              [CAROL.id],
            )
          ).rows[0].last,
        ),
        1,
      );

      await db.query('UPDATE auth.users SET email = $1 WHERE id = $2', [
        'alice.new@example.com',
        ALICE.id,
      ]);
      assert.equal(
        await owner(db, 'threatlint_private.remove_member($1)', [ALICE.email]),
        'not a member',
      );
      assert.equal(
        await owner(db, 'threatlint_private.remove_member_by_id($1)', [ALICE.id]),
        'removed',
      );
      assert.equal(
        await owner(db, 'threatlint_private.remove_member_by_id($1)', [ALICE.id]),
        'not a member',
      );
      const { rows } = await db.query(
        'SELECT user_id, display_name, email, removed_at IS NOT NULL AS removed FROM threatlint_private.list_members()',
      );
      assert.deepEqual(
        rows.map(row => [row.user_id, row.display_name, row.email, row.removed]),
        [
          [ALICE.id, 'Alice', 'alice.new@example.com', true],
          [BOB.id, 'Bob', BOB.email, true],
          [DAVE.id, 'Dave', DAVE.email, false],
          [CAROL.id, 'Carol Analyst', CAROL.email, false],
        ],
      );
    });
  });

  describe('Rule: only members read, and they read every live report', () => {
    it('Scenario: Given Alice published a report when anon, a non-member and an anonymous user call the library then none of them sees anything or may publish', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      assert.equal((await publish(db, AS_ALICE, published)).status, 'published');
      await assert.rejects(
        rpc(db, AS_ANON, 'public.threatlint_list_reports($1::jsonb)', ['{}']),
        denied,
      );
      assert.deepEqual(await readable(db, AS_ANON), []);
      for (const who of [AS_CAROL, AS_DAVE]) {
        assert.deepEqual(await rpc(db, who, 'public.threatlint_list_reports($1::jsonb)', ['{}']), {
          total: 0,
          items: [],
        });
        assert.deepEqual(await rpc(db, who, 'public.threatlint_list_findings($1::jsonb)', ['{}']), {
          total: 0,
          items: [],
        });
        assert.deepEqual(await rpc(db, who, 'public.threatlint_facets()'), {
          reports: [],
          findings: [],
        });
        assert.equal(await rpc(db, who, 'public.threatlint_get_report($1)', [published.id]), null);
        assert.deepEqual(await rpc(db, who, 'public.threatlint_my_versions()'), {});
        assert.equal(await rpc(db, who, 'public.threatlint_me()'), null);
        assert.equal(
          await rpc(db, who, 'public.threatlint_report_exists($1)', [published.id]),
          false,
        );
        assert.equal(await rpc(db, who, 'public.threatlint_report_file($1)', [published.id]), null);
        assert.deepEqual(await readable(db, who), []);
        await assert.rejects(publish(db, who, report(), { files: false }), notMember);
        await assert.rejects(rpc(db, who, 'public.threatlint_stale_objects(10)'), notMember);
        await assert.rejects(rpc(db, who, 'public.threatlint_archive_plan(10)'), notMember);
        await assert.rejects(
          rpc(db, who, 'public.threatlint_id_taken($1)', [published.id]),
          notMember,
        );
      }
    });

    it("Scenario: Given reports of Alice and Bob when Bob reads then he sees both, named by their owners, with Alice's findings and her current files, and his own membership", async t => {
      const db = await supabaseDatabase(t);
      const own = report({ title: 'Alice review' });
      const other = report({ title: 'Bob review', createdAt: 1_700_000_000_001 });
      await publish(db, AS_ALICE, own);
      await publish(db, AS_BOB, other, { formats: ['md'] });
      const listed = await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}']);
      assert.equal(listed.total, 2);
      assert.deepEqual(
        listed.items.map(row => [row.id, row.owner_id, row.owner_name, row.has_pdf]),
        [
          [other.id, BOB.id, 'Bob', false],
          [own.id, ALICE.id, 'Alice', true],
        ],
      );
      const read = await rpc(db, AS_BOB, 'public.threatlint_get_report($1)', [own.id]);
      assert.equal(read.report.owner_name, 'Alice');
      assert.equal(read.report.origin, ORIGIN);
      assert.equal(read.report.summary, '## Executive summary\n\nTwo findings.');
      assert.deepEqual(read.report.quality, {
        status: 'needs-review',
        issues: ['AR-002: severity was not explicitly reported.'],
      });
      assert.deepEqual(
        read.findings.map(row => [row.position, row.finding_id, row.severity, row.body]),
        [
          [0, 'AR-001', 'HIGH', '- Severity: MEDIUM\n\nBody of AR-001.'],
          [1, 'AR-002', 'LOW', '- Severity: MEDIUM\n\nBody of AR-002.'],
        ],
      );
      assert.deepEqual(await readable(db, AS_BOB), [
        objectName(ALICE.id, own.id, own.version, 'md'),
        objectName(ALICE.id, own.id, own.version, 'pdf'),
        objectName(BOB.id, other.id, other.version, 'md'),
      ]);
      assert.deepEqual(await rpc(db, AS_BOB, 'public.threatlint_me()'), {
        user_id: BOB.id,
        display_name: 'Bob',
        email: BOB.email,
      });
      assert.equal(await rpc(db, AS_BOB, 'public.threatlint_report_exists($1)', [own.id]), true);
      assert.deepEqual(await rpc(db, AS_BOB, 'public.threatlint_report_file($1)', [own.id]), {
        id: own.id,
        owner_id: ALICE.id,
        version: own.version,
        title: 'Alice review',
        has_pdf: true,
        has_docx: false,
      });
    });
  });

  describe('Rule: the library tables are hidden: members and the gateway reach them only through functions', () => {
    it('Scenario: Given every library table when a member, anon or the secret key (service_role) uses it directly then every statement is refused with 42501, and the read RPCs never name the version tables', async t => {
      const db = await supabaseDatabase(t);
      await publish(db, AS_ALICE, report());
      for (const table of TABLES) {
        const { rows } = await db.query(
          `SELECT attname FROM pg_attribute
           WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped
           ORDER BY attnum LIMIT 1`,
          [`public.${table}`],
        );
        const column = `"${rows[0].attname}"`;
        for (const who of [AS_ALICE, AS_ANON, AS_SERVICE])
          for (const sql of [
            `SELECT * FROM public.${table}`,
            `INSERT INTO public.${table} DEFAULT VALUES`,
            `UPDATE public.${table} SET ${column} = ${column}`,
            `DELETE FROM public.${table}`,
            `TRUNCATE public.${table}`,
          ])
            await assert.rejects(act(db, who, sql), denied, `${who.role} ${sql}`);
      }
      for (const view of ['threatlint_private.live_reports', 'threatlint_private.live_findings'])
        for (const who of [AS_ALICE, AS_ANON, AS_SERVICE])
          await assert.rejects(act(db, who, `SELECT * FROM ${view}`), denied, view);
      const { rows } = await db.query(
        `SELECT p.oid::regprocedure::text AS name, p.prosrc FROM pg_proc p
         WHERE p.oid = ANY($1::text[]::regprocedure[])`,
        [READ_RPCS],
      );
      assert.equal(rows.length, READ_RPCS.length);
      for (const row of rows)
        assert.doesNotMatch(
          row.prosrc,
          /public\.threatlint_(report_versions|report_publications|findings|quality_issues)\b/,
          row.name,
        );
    });

    it('Scenario: Given a member when she writes the storage or the library with a forged owner, or publishes an id Bob holds, then nothing of Bob changes and every row she wrote is hers', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await publish(db, AS_ALICE, published);
      const taken = { ...published, version: nextVersion(), title: 'Taken over' };
      await assert.rejects(upload(db, AS_BOB, objectName(BOB.id, taken.id, taken.version)), denied);
      await assert.rejects(
        rpc(db, AS_BOB, PUBLISH, publishArguments(taken, ['md'])),
        refused('library_owner_conflict'),
      );
      await assert.rejects(
        rpc(db, AS_BOB, 'public.threatlint_delete_report($1)', [published.id]),
        error => {
          refused('library_delete_forbidden')(error);
          assert.equal(
            error.message,
            'library_delete_forbidden: Only Alice can delete this report',
          );
          return true;
        },
      );
      const forged = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, forged.id, forged.version));
      const [fields, findings] = publishArguments(forged, ['md']);
      await rpc(db, AS_ALICE, PUBLISH, [
        JSON.stringify({ ...JSON.parse(fields), owner_id: BOB.id, ownerId: BOB.id }),
        findings,
      ]);
      const { rows } = await db.query(
        `SELECT r.id, r.owner_id, v.version, r.deleted_at
         FROM public.threatlint_reports r
           JOIN public.threatlint_report_publications p ON p.id = r.current_publication_id
           JOIN public.threatlint_report_versions v ON v.id = p.version_id`,
      );
      assert.deepEqual(
        new Map(rows.map(row => [row.id, [row.owner_id, row.version, row.deleted_at]])),
        new Map([
          [published.id, [ALICE.id, published.version, null]],
          [forged.id, [ALICE.id, forged.version, null]],
        ]),
      );
      assert.deepEqual(await history(db, published.id), {
        versions: 1,
        publications: 1,
        findings: 2,
      });
    });
  });

  describe('Rule: publishing keeps every version of the caller once its files are uploaded', () => {
    it('Scenario: Given a published report when its owner publishes the same version, a new one and then the first again then the same answers unchanged, every version is kept with its findings, and the first published again adds only a publication', async t => {
      const db = await supabaseDatabase(t);
      const first = report();
      assert.deepEqual(await publish(db, AS_ALICE, first), {
        status: 'published',
        id: first.id,
        version: first.version,
        previous_version: null,
      });
      assert.deepEqual(await publish(db, AS_ALICE, first, { files: false }), {
        status: 'unchanged',
        id: first.id,
        version: first.version,
      });
      await age(db, `%/${first.id}/${first.version}/%`, '1 minute');
      const second = {
        ...first,
        version: nextVersion(),
        title: 'Checkout service review, again',
        findings: [finding('AR-009', { severity: 'CRITICAL' })],
      };
      // The repository may send the column names instead of the model's camelCase keys.
      const { findings, ...shaped } = model.normalizePublishedReport(second);
      await upload(db, AS_ALICE, objectName(ALICE.id, second.id, second.version));
      const answer = await rpc(db, AS_ALICE, PUBLISH, [
        JSON.stringify({
          id: shaped.id,
          version: shaped.version,
          origin: ORIGIN,
          agent_id: shaped.agentId,
          label: shaped.label,
          title: shaped.title,
          source_kind: shaped.sourceKind,
          source_label: shaped.sourceLabel,
          workspace: shaped.workspace,
          created_at: shaped.createdAt,
          summary: shaped.summary,
          quality: shaped.quality,
          conversion_note: shaped.conversionNote,
          upload: shaped.upload,
          local: shaped.local,
          formats: { md: true, pdf: false, docx: false },
        }),
        JSON.stringify(findings),
      ]);
      assert.deepEqual(answer, {
        status: 'published',
        id: first.id,
        version: second.version,
        previous_version: first.version,
      });
      const read = await rpc(db, AS_BOB, 'public.threatlint_get_report($1)', [first.id]);
      assert.equal(read.report.title, 'Checkout service review, again');
      assert.equal(read.report.version, second.version);
      assert.deepEqual(read.report.formats, { md: true, pdf: false, docx: false });
      assert.deepEqual(read.report.severity_counts, {
        CRITICAL: 1,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        INFO: 0,
        UNSPECIFIED: 0,
      });
      assert.deepEqual(
        read.findings.map(row => row.finding_id),
        ['AR-009'],
      );
      assert.deepEqual(await rpc(db, AS_ALICE, 'public.threatlint_my_versions()'), {
        [first.id]: second.version,
      });
      assert.deepEqual(await history(db, first.id), {
        versions: 2,
        publications: 2,
        findings: 3,
      });
      // Every member, Alice too, reads only the current version's file: the replaced ones are
      // hidden until her Workbench archives them.
      for (const who of [AS_ALICE, AS_BOB])
        assert.deepEqual(await readable(db, who), [objectName(ALICE.id, first.id, second.version)]);

      await age(db, `%/${first.id}/${second.version}/%`, '1 minute');
      assert.deepEqual(await publish(db, AS_ALICE, first, { files: false }), {
        status: 'published',
        id: first.id,
        version: first.version,
        previous_version: second.version,
      });
      assert.deepEqual(await history(db, first.id), {
        versions: 2,
        publications: 3,
        findings: 3,
      });
      const again = await rpc(db, AS_BOB, 'public.threatlint_get_report($1)', [first.id]);
      assert.equal(again.report.title, first.title);
      assert.deepEqual(again.report.formats, { md: true, pdf: true, docx: false });
      assert.deepEqual(
        again.findings.map(row => row.finding_id),
        ['AR-001', 'AR-002'],
      );
      for (const who of [AS_ALICE, AS_BOB])
        assert.deepEqual(await readable(db, who), [
          objectName(ALICE.id, first.id, first.version, 'md'),
          objectName(ALICE.id, first.id, first.version, 'pdf'),
        ]);
    });

    it('Scenario: Given a report whose Markdown, or a declared PDF, is not uploaded when it is published then it is refused with library_artifact_missing and nothing is stored', async t => {
      const db = await supabaseDatabase(t);
      await assert.rejects(
        publish(db, AS_ALICE, report(), { files: false }),
        refused('library_artifact_missing'),
      );
      const partly = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, partly.id, partly.version, 'md'));
      await assert.rejects(
        rpc(db, AS_ALICE, PUBLISH, publishArguments(partly, ['md', 'pdf'])),
        refused('library_artifact_missing'),
      );
      // A file of another version does not count.
      const stale = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, stale.id, nextVersion(), 'md'));
      await assert.rejects(
        rpc(db, AS_ALICE, PUBLISH, publishArguments(stale, ['md'])),
        refused('library_artifact_missing'),
      );
      assert.equal(await count(db, 'threatlint_reports'), 0);
      assert.equal(await count(db, 'threatlint_report_versions'), 0);
      assert.equal(await count(db, 'threatlint_findings'), 0);
    });

    it('Scenario: Given malformed reports when they are published then each is refused with library_invalid_report and nothing is stored', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, published.id, published.version));
      const [fields, findings] = publishArguments(published, ['md']).map(text => JSON.parse(text));
      const many = Array.from({ length: 5001 }, (_, index) => ({ id: `F-${index}` }));
      const cases = [
        [{ ...fields, version: 'v1' }, findings],
        [{ ...fields, origin: 'not-a-uuid' }, findings],
        [{ ...fields, title: '' }, findings],
        [{ ...fields, title: 'x'.repeat(501) }, findings],
        [{ ...fields, sourceKind: 'avit' }, findings],
        [{ ...fields, createdAt: Date.now() + 3 * 86_400_000 }, findings],
        [{ ...fields, createdAt: 1.5 }, findings],
        [{ ...fields, quality: { status: 'ok', issues: ['x'.repeat(1_100_000)] } }, findings],
        [{ ...fields, quality: { status: 'ok', issues: [], extra: 1 } }, findings],
        [{ ...fields, quality: { status: 'ok', issues: ['text', 7] } }, findings],
        [{ ...fields, quality: { status: 'ok', issues: 'text' } }, findings],
        [{ ...fields, quality: { status: 'x'.repeat(41), issues: [] } }, findings],
        [
          { ...fields, upload: { state: 'failed', records: [], message: 'x'.repeat(70_000) } },
          findings,
        ],
        [{ ...fields, upload: 'https://example.com' }, findings],
        [{ ...fields, formats: { md: true, exe: true } }, findings],
        [fields, { id: 'AR-001' }],
        [fields, many],
        [fields, [{ ...findings[0], severity: 'SEVERE' }]],
        [fields, [{ ...findings[0], id: '' }]],
        [fields, [{ ...findings[0], unverified: 'yes' }]],
        [fields, [{ ...findings[0], evidence: 'src/a.js:1' }]],
        [fields, [{ ...findings[0], evidence: ['x'.repeat(140_000)] }]],
        [fields, [{ ...findings[0], body: 'x'.repeat(200_001) }]],
        [fields, [{ ...findings[0], title: { text: 'not text' } }]],
      ];
      for (const [shaped, list] of cases)
        await assert.rejects(
          rpc(db, AS_ALICE, PUBLISH, [JSON.stringify(shaped), JSON.stringify(list)]),
          refused('library_invalid_report'),
          JSON.stringify(shaped).slice(0, 120),
        );
      assert.equal(await count(db, 'threatlint_reports'), 0);
      assert.equal(await count(db, 'threatlint_report_versions'), 0);
      assert.equal(await count(db, 'threatlint_findings'), 0);
    });

    it('Scenario: Given a report at every text limit of library-model.cjs in three-byte characters when it is published then it is stored, and evidence, quality notes, an upload or a local record past the byte limits are refused with a readable reason', async t => {
      const db = await supabaseDatabase(t);
      const wide = n => '漢'.repeat(n);
      const maximal = report({
        quality: {
          status: 'needs-review',
          issues: Array.from({ length: 200 }, () => wide(1000)),
          note: wide(2000),
        },
        upload: {
          target: 'servicenow',
          state: 'succeeded',
          message: wide(1000),
          records: Array.from({ length: 50 }, (_, index) => ({
            number: `RITM${String(index).padStart(36, '0')}`,
            state: 'succeeded',
            warning: wide(160),
          })),
          finishedAt: 1_700_000_000_000,
        },
        findings: [finding('AR-001', { evidence: Array.from({ length: 50 }, () => wide(500)) })],
      });
      const shaped = model.normalizePublishedReport(maximal);
      const jsonBytes = value => Buffer.byteLength(JSON.stringify(value));
      // The model keeps it all, past the byte limits the library had before (256 KiB, 16 KiB, 32 KiB).
      assert.equal(shaped.quality.issues.length, 200);
      assert.equal(shaped.upload.records.filter(record => record.warning).length, 50);
      assert.equal(shaped.findings[0].evidence.length, 50);
      assert.ok(jsonBytes(shaped.quality) > 262_144, 'quality bytes');
      assert.ok(jsonBytes(shaped.upload) > 16_384, 'upload bytes');
      assert.ok(jsonBytes(shaped.findings[0].evidence) > 32_768, 'evidence bytes');
      assert.equal((await publish(db, AS_ALICE, maximal, { formats: ['md'] })).status, 'published');
      const read = await rpc(db, AS_BOB, 'public.threatlint_get_report($1)', [maximal.id]);
      assert.deepEqual(read.report.quality, shaped.quality);
      assert.deepEqual(read.report.upload, shaped.upload);
      assert.deepEqual(read.findings[0].evidence, shaped.findings[0].evidence);

      const next = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, next.id, next.version));
      const [fields, findings] = publishArguments(next, ['md']).map(text => JSON.parse(text));
      const reasons = [
        [
          fields,
          [{ ...findings[0], evidence: [wide(45_000)] }],
          'the evidence of one of its findings is larger than the shared library accepts (128 KiB)',
        ],
        [
          { ...fields, quality: { status: 'ok', issues: [wide(360_000)] } },
          findings,
          'its quality notes are larger than the shared library accepts (1 MiB)',
        ],
        [
          { ...fields, upload: { state: 'failed', records: [], message: wide(22_000) } },
          findings,
          'its upload record is larger than the shared library accepts (64 KiB)',
        ],
        [
          { ...fields, local: { sessionId: 'x'.repeat(1100) } },
          findings,
          'it breaks the library rule threatlint_reports_local_check',
        ],
        [
          { ...fields, quality: { status: 'ok', issues: [{ detail: 'not text' }] } },
          findings,
          'its quality notes are not a status, a list of issues and a note',
        ],
      ];
      for (const [shapedFields, list, reason] of reasons)
        await assert.rejects(
          rpc(db, AS_ALICE, PUBLISH, [JSON.stringify(shapedFields), JSON.stringify(list)]),
          error => {
            refused('library_invalid_report')(error);
            assert.equal(error.message, `library_invalid_report: ${reason}`);
            return true;
          },
        );
      assert.equal(await count(db, 'threatlint_reports'), 1);
    });

    it('Scenario: Given Alice deletes her report when anyone reads it or she publishes it again then it is hidden everywhere but kept whole, her versions say deleted and the republish answers deleted', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await publish(db, AS_ALICE, published);
      assert.deepEqual(
        await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [published.id]),
        {
          id: published.id,
          version: published.version,
          formats: { md: true, pdf: true, docx: false },
        },
      );
      assert.equal(
        await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [published.id]),
        null,
      );
      assert.equal(
        await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', ['no-such-report']),
        null,
      );
      for (const who of [AS_ALICE, AS_BOB]) {
        assert.equal(await rpc(db, who, 'public.threatlint_get_report($1)', [published.id]), null);
        assert.equal(
          (await rpc(db, who, 'public.threatlint_list_reports($1::jsonb)', ['{}'])).total,
          0,
        );
        assert.equal(
          (await rpc(db, who, 'public.threatlint_list_findings($1::jsonb)', ['{}'])).total,
          0,
        );
        assert.equal(
          await rpc(db, who, 'public.threatlint_report_exists($1)', [published.id]),
          false,
        );
        assert.equal(await rpc(db, who, 'public.threatlint_report_file($1)', [published.id]), null);
      }
      assert.deepEqual(await readable(db, AS_BOB), []);
      assert.deepEqual(await rpc(db, AS_ALICE, 'public.threatlint_my_versions()'), {
        [published.id]: 'deleted',
      });
      const again = { ...published, version: nextVersion() };
      assert.deepEqual(await publish(db, AS_ALICE, again, { formats: ['md'] }), {
        status: 'deleted',
        id: published.id,
      });
      // Reads hide her deleted report from Bob, yet its id stays hers: id_taken tells him so.
      assert.equal(await rpc(db, AS_BOB, 'public.threatlint_id_taken($1)', [published.id]), true);
      assert.equal(
        await rpc(db, AS_ALICE, 'public.threatlint_id_taken($1)', [published.id]),
        false,
      );
      assert.equal(
        await rpc(db, AS_BOB, 'public.threatlint_id_taken($1)', ['no-such-report']),
        false,
      );
      // Nothing of it is removed: its version keeps its text and its findings.
      const { rows } = await db.query(
        `SELECT r.deleted_at IS NOT NULL AS deleted, v.title,
           threatlint_private.unseal(v.workspace, threatlint_private.data_key()) AS workspace
         FROM public.threatlint_reports r
           JOIN public.threatlint_report_publications p ON p.id = r.current_publication_id
           JOIN public.threatlint_report_versions v ON v.id = p.version_id`,
      );
      assert.deepEqual(rows, [
        { deleted: true, title: published.title, workspace: 'checkout-service' },
      ]);
      assert.deepEqual(await history(db, published.id), {
        versions: 1,
        publications: 1,
        findings: 2,
      });
    });

    it("Scenario: Given Alice's report when the owner removes her and Bob deletes it then he is refused, the report naming its owner without a name", async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await publish(db, AS_ALICE, published);
      await owner(db, 'threatlint_private.remove_member($1)', [ALICE.email]);
      await assert.rejects(
        rpc(db, AS_BOB, 'public.threatlint_delete_report($1)', [published.id]),
        error => {
          refused('library_delete_forbidden')(error);
          assert.equal(
            error.message,
            'library_delete_forbidden: Only its owner can delete this report',
          );
          return true;
        },
      );
      // Her report stays in the library, now without an owner name.
      const listed = await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}']);
      assert.deepEqual(
        listed.items.map(row => [row.id, row.owner_name]),
        [[published.id, '']],
      );
    });
  });

  describe('Rule: the library keeps report text, findings and names encrypted at rest', () => {
    it('Scenario: Given a published report when its stored columns are read as bytes then no sensitive text is in them, the data key opens each, and another key opens none', async t => {
      const db = await supabaseDatabase(t);
      const quiet = report({
        sourceLabel: 'Quiet source label',
        workspace: 'quiet-workspace',
        summary: 'Quiet summary text',
        conversionNote: 'Quiet conversion note',
        quality: { status: 'needs-review', issues: ['Quiet issue'], note: 'Quiet note' },
        upload: {
          target: 'servicenow',
          state: 'succeeded',
          message: 'Quiet upload',
          records: [{ number: 'RITM0000001', state: 'succeeded' }],
          finishedAt: 1_700_000_000_000,
        },
        local: {
          sessionId: 'quiet-session',
          agentId: 'appsec-code-reviewer',
          timestamp: 1_700_000_000_000,
        },
        findings: [
          finding('AR-001', {
            body: 'Quiet finding body',
            evidence: ['src/quiet.js:1'],
            fingerprint: 'quietfingerprint',
          }),
        ],
      });
      await publish(db, AS_ALICE, quiet, { formats: ['md'] });
      const columns = [
        ['threatlint_report_versions', 'source_label', 'Quiet source label'],
        ['threatlint_report_versions', 'workspace', 'quiet-workspace'],
        ['threatlint_report_versions', 'summary', 'Quiet summary text'],
        ['threatlint_report_versions', 'quality_note', 'Quiet note'],
        ['threatlint_report_versions', 'conversion_note', 'Quiet conversion note'],
        ['threatlint_report_versions', 'upload', 'Quiet upload'],
        ['threatlint_report_versions', 'local', 'quiet-session'],
        ['threatlint_quality_issues', 'detail', 'Quiet issue'],
        ['threatlint_findings', 'location', 'src/quiet.js:1'],
        ['threatlint_findings', 'fingerprint', 'quietfingerprint'],
        ['threatlint_findings', 'body', 'Quiet finding body'],
        ['threatlint_findings', 'evidence', 'src/quiet.js:1'],
        ['threatlint_members', 'display_name', 'Alice'],
      ];
      for (const [table, column, plain] of columns) {
        const { rows } = await db.query(
          `SELECT
             (SELECT data_type FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2) AS type,
             count(*) FILTER (WHERE position(convert_to($3, 'UTF8') IN t.${column}) > 0)::int AS plain,
             count(*) FILTER (WHERE strpos(threatlint_private.unseal(t.${column}, k.key), $3) > 0)::int
               AS opened
           FROM public.${table} t CROSS JOIN (SELECT threatlint_private.data_key() AS key) k`,
          [table, column, plain],
        );
        assert.deepEqual(rows, [{ type: 'bytea', plain: 0, opened: 1 }], `${table}.${column}`);
        await assert.rejects(
          db.query(
            `SELECT threatlint_private.unseal(${column}, 'not the library key') FROM public.${table}
             WHERE ${column} IS NOT NULL`,
          ),
          `${table}.${column}`,
        );
      }
    });
  });

  describe('Rule: nothing is ever deleted: rows are marked, and every delete is refused', () => {
    it("Scenario: Given rows in every library table when the project owner deletes or truncates any of them, or deletes a member's or a report owner's user, then each is refused and every row stays", async t => {
      const db = await supabaseDatabase(t);
      await publish(db, AS_ALICE, report());
      await publish(db, AS_BOB, report(), { formats: ['md'] });
      await owner(db, 'threatlint_private.rename_member($1, $2)', [ALICE.email, 'Alice Analyst']);
      await owner(db, 'threatlint_private.remove_member($1)', [BOB.email]);
      const directory = (name, p) =>
        rpc(db, AS_SERVICE, `public.threatlint_directory_${name}($1::jsonb)`, [JSON.stringify(p)]);
      const organization = { id: 'org_Example1', slug: 'example-team', name: 'Example Team' };
      const person = {
        issuer: 'https://tenant.example.com/',
        subject: 'auth0|alice',
        email: ALICE.email,
        display_name: 'Alice',
      };
      await directory('record_organization', {
        ...organization,
        source: 'created',
        creator: person,
      });
      const renamed = { ...organization, name: 'Example Team Renamed' };
      await directory('record_organization', { ...renamed, source: 'registered' });
      await directory('record_member', {
        organization: renamed,
        member: { ...person, email: 'alice.new@example.com' },
        role: 'analyst',
      });
      await directory('record_invitation', {
        id: 'inv-1',
        organization: renamed,
        email: 'invitee@example.com',
        role: 'viewer',
        invited_by: person,
        status: 'pending',
        expires_at: Date.UTC(2031, 0, 1),
      });
      const counts = await rowCounts(db);
      for (const table of TABLES) assert.ok(counts[`public.${table}`] > 0, table);
      for (const [name, rows] of Object.entries(counts)) {
        const table = name.split('.')[1];
        if (rows > 0) await assert.rejects(db.query(`DELETE FROM ${name}`), noDelete(table), name);
        await assert.rejects(db.query(`TRUNCATE ${name} CASCADE`), noDelete(), name);
      }
      // The two keys to auth.users cascade, and the threatlint_keep_rows trigger refuses the
      // cascade's delete of the membership or the report (whichever the cascade reaches first).
      const restricted = error => {
        assert.equal(error.code, '42501', error.message);
        assert.match(
          error.message,
          /^library_no_delete: the library keeps every row of threatlint_(members|reports);/,
        );
        return true;
      };
      await assert.rejects(
        db.query('DELETE FROM auth.users WHERE id = $1', [ALICE.id]),
        restricted,
      );
      // Bob is no longer a member, but his membership and his report stay.
      await assert.rejects(db.query('DELETE FROM auth.users WHERE id = $1', [BOB.id]), restricted);
      assert.deepEqual(await rowCounts(db), counts);
    });
  });

  describe('Rule: the bucket holds each member’s files in their own folder, and no file is overwritten or deleted', () => {
    it('Scenario: Given upload paths when a member uploads then only her own folder, a report id, a 24-digit version and a report file are accepted, and no member deletes a file', async t => {
      const db = await supabaseDatabase(t);
      const version = nextVersion();
      const refusedNames = [
        objectName(BOB.id, 'r1', version),
        `${ALICE.id}/r1/report.md`,
        `${ALICE.id}/r1/v1/report.md`,
        `${ALICE.id}/r1/${version}/report.exe`,
        `${ALICE.id}/r1/${version}/report.md\n`,
        `${ALICE.id}/../${BOB.id}/${version}/report.md`,
        `${ALICE.id}/r1/${version}/nested/report.md`,
        `/${ALICE.id}/r1/${version}/report.md`,
        `archive/1/${ALICE.id}/r1/${version}/report.md`,
      ];
      for (const name of refusedNames)
        await assert.rejects(upload(db, AS_ALICE, name), denied, JSON.stringify(name));
      await assert.rejects(upload(db, AS_CAROL, objectName(CAROL.id, 'r1', version)), denied);
      await assert.rejects(upload(db, AS_DAVE, objectName(DAVE.id, 'r1', version)), denied);
      for (const format of ['md', 'pdf', 'docx'])
        await upload(db, AS_ALICE, objectName(ALICE.id, 'r1', version, format));
      await upload(db, AS_BOB, objectName(BOB.id, 'r2', version));
      for (const who of [AS_ALICE, AS_BOB]) {
        const removed = await act(db, who, 'DELETE FROM storage.objects RETURNING name');
        assert.equal(removed.rowCount, 0);
      }
      // Removed from the library, Bob deletes nothing either.
      await owner(db, 'threatlint_private.remove_member($1)', [BOB.email]);
      assert.equal(
        (await act(db, AS_BOB, 'DELETE FROM storage.objects RETURNING name')).rowCount,
        0,
      );
      const { rows } = await db.query('SELECT count(*) AS n FROM storage.objects');
      assert.equal(rows[0].n, '4');
    });

    it('Scenario: Given an uploaded file when its owner, another member or an upsert changes it then every change is refused: no overwrite, no new metadata, and no rename outside the archive', async t => {
      const db = await supabaseDatabase(t);
      const version = nextVersion();
      const own = objectName(ALICE.id, 'r1', version);
      await upload(db, AS_ALICE, own);
      await assert.rejects(
        act(
          db,
          AS_ALICE,
          `UPDATE storage.objects SET metadata = '{"size": 95, "mimetype": "text/markdown"}' WHERE name = $1`,
          [own],
        ),
        denied,
      );
      const foreign = await act(
        db,
        AS_BOB,
        `UPDATE storage.objects SET metadata = '{"size": 1}' WHERE name = $1`,
        [own],
      );
      assert.equal(foreign.rowCount, 0);
      // Storage's x-upsert overwrite of a name that exists.
      const upsert = (who, name) =>
        act(
          db,
          who,
          `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata) VALUES ($1, $2, $3, '{"size": 1}')
           ON CONFLICT (bucket_id, name) DO UPDATE SET metadata = excluded.metadata, updated_at = now()`,
          [BUCKET, name, who.claims.sub],
        );
      await assert.rejects(upsert(AS_ALICE, own), denied);
      await assert.rejects(upsert(AS_BOB, own), denied);
      for (const name of [
        objectName(BOB.id, 'r1', version),
        objectName(ALICE.id, 'r2', version),
        `${ALICE.id}/r1/${version}/evil.exe`,
        `${ALICE.id}/r1/report.md`,
        `archive/1/${own}`,
      ])
        await assert.rejects(move(db, AS_ALICE, own, name), denied, name);
      const { rows } = await db.query('SELECT name, owner_id, metadata FROM storage.objects');
      assert.deepEqual(rows, [
        { name: own, owner_id: ALICE.id, metadata: { size: 90, mimetype: 'text/markdown' } },
      ]);
    });

    it('Scenario: Given Storage keeps custom object metadata when a member uploads a file then metadata is refused while none or {} is accepted, and without that column the migration still applies', async t => {
      const db = await supabaseDatabase(t);
      const version = nextVersion();
      const name = (id, format) => objectName(ALICE.id, id, version, format);
      // A Storage without user_metadata: the policies are created without the clause.
      await db.query('ALTER TABLE storage.objects DROP COLUMN IF EXISTS user_metadata CASCADE');
      await db.migrate();
      await upload(db, AS_ALICE, name('r1', 'md'));
      // Current Storage has the column (jsonb): the migration applied again refuses custom metadata.
      await db.query('ALTER TABLE storage.objects ADD COLUMN user_metadata jsonb');
      await db.migrate();
      const put = (object, metadata) =>
        act(
          db,
          AS_ALICE,
          `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
           VALUES ($1, $2, $3, '{"size": 90}', $4)`,
          [BUCKET, object, ALICE.id, metadata],
        );
      const PAD = JSON.stringify({ pad: 'x' });
      await put(name('r1', 'pdf'), null);
      await put(name('r1', 'docx'), '{}');
      await assert.rejects(put(name('r2', 'md'), PAD), denied);
      await put(name('r2', 'md'), '{}');
      await assert.rejects(
        act(db, AS_ALICE, 'UPDATE storage.objects SET user_metadata = $1 WHERE name = $2', [
          PAD,
          name('r1', 'pdf'),
        ]),
        denied,
      );
      const { rows } = await db.query(
        `SELECT count(*) AS n, count(*) FILTER (WHERE user_metadata = $1::jsonb) AS padded
         FROM storage.objects`,
        [PAD],
      );
      assert.deepEqual(rows, [{ n: '4', padded: '0' }]);
    });

    it('Scenario: Given Alice’s folder at 6100 objects or at 2 GiB + 128 MiB when she uploads then it is refused, one object or one byte under the cap it is accepted, and archived objects never count', async t => {
      const db = await supabaseDatabase(t);
      const version = nextVersion();
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         SELECT $1, $2::text || '/seed-' || g || '/' || $3::text || '/report.md', $2::text,
           '{"size": 1}'
         FROM generate_series(1, 6100) g`,
        [BUCKET, ALICE.id, version],
      );
      await assert.rejects(upload(db, AS_ALICE, objectName(ALICE.id, 'r1', version)), denied);
      // The archive (archive/<plan>/<name>) is outside her folder.
      const archive = pattern =>
        db.query(`UPDATE storage.objects SET name = 'archive/0/' || name WHERE name LIKE $1`, [
          pattern,
        ]);
      await archive(`${ALICE.id}/seed-1/%`);
      await upload(db, AS_ALICE, objectName(ALICE.id, 'r1', version));
      await archive(`${ALICE.id}/%`);
      const cap = 2 * 1024 ** 3 + 128 * 1024 ** 2;
      const seed = `${ALICE.id}/seed/${version}/report.pdf`;
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         VALUES ($1, $2, $3, jsonb_build_object('size', $4::bigint))`,
        [BUCKET, seed, ALICE.id, cap],
      );
      await assert.rejects(upload(db, AS_ALICE, objectName(ALICE.id, 'r2', version)), denied);
      await db.query(
        `UPDATE storage.objects SET metadata = jsonb_build_object('size', $1::bigint) WHERE name = $2`,
        [cap - 1, seed],
      );
      await upload(db, AS_ALICE, objectName(ALICE.id, 'r2', version));
      // Bob's folder is counted on its own.
      await upload(db, AS_BOB, objectName(BOB.id, 'r3', version));
      const { rows } = await db.query(
        "SELECT count(*) AS n FROM storage.objects WHERE name LIKE 'archive/%'",
      );
      assert.equal(rows[0].n, '6101');
    });

    it("Scenario: Given Alice's pending, published, replaced and deleted versions when members read the bucket then Bob reads only the current version of her live report, and Alice reads her current and pending files but no hidden one", async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, published.id, published.version));
      assert.deepEqual(await readable(db, AS_BOB), []);
      assert.deepEqual(await readable(db, AS_ALICE), [
        objectName(ALICE.id, published.id, published.version),
      ]);
      await publish(db, AS_ALICE, published, { files: false, formats: ['md'] });
      assert.deepEqual(await readable(db, AS_BOB), [
        objectName(ALICE.id, published.id, published.version),
      ]);
      await age(db, `%/${published.id}/%`, '1 minute');
      const next = { ...published, version: nextVersion() };
      await publish(db, AS_ALICE, next, { formats: ['md'] });
      const current = objectName(ALICE.id, published.id, next.version);
      assert.deepEqual(await readable(db, AS_BOB), [current]);
      const deleted = report();
      await publish(db, AS_ALICE, deleted, { formats: ['md'] });
      await age(db, `%/${deleted.id}/%`, '1 minute');
      await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [deleted.id]);
      const pending = report();
      const pendingName = objectName(ALICE.id, pending.id, pending.version);
      await upload(db, AS_ALICE, pendingName);
      assert.deepEqual(await readable(db, AS_BOB), [current]);
      assert.deepEqual(await readable(db, AS_ALICE), [current, pendingName].sort());
    });
  });

  describe('Rule: a member’s Workbench moves her hidden and refused files into the archive, never removing one', () => {
    it("Scenario: Given Alice's replaced, deleted, refused and late files when her Workbench asks for an archive plan then counted files of replaced versions and deleted reports are due at once, refused uploads and uploads under a deleted report after an hour, a plan is reused for 15 minutes and skipped for 6 hours, and no current or fresh file or Bob's is listed", async t => {
      const db = await supabaseDatabase(t);
      const kept = report();
      await publish(db, AS_ALICE, kept);
      await age(db, `%/${kept.id}/${kept.version}/%`, '1 minute');
      const current = { ...kept, version: nextVersion() };
      await publish(db, AS_ALICE, current, { formats: ['md'] });
      const deleted = report();
      await publish(db, AS_ALICE, deleted, { formats: ['md'] });
      await age(db, `%/${deleted.id}/%`, '1 minute');
      await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [deleted.id]);
      // An upload for the deleted report, after its deletion (a Workbench that had not heard): no
      // publication counted it, so it is unpublished and due only an hour after its upload.
      const late = objectName(ALICE.id, deleted.id, nextVersion());
      await upload(db, AS_ALICE, late);
      const refusedUpload = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, refusedUpload.id, refusedUpload.version));
      await age(db, `%/${refusedUpload.id}/%`, '2 hours');
      const fresh = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, fresh.id, fresh.version));
      await publish(db, AS_BOB, report(), { formats: ['md'] });
      const due = [
        objectName(ALICE.id, kept.id, kept.version, 'md'),
        objectName(ALICE.id, kept.id, kept.version, 'pdf'),
        objectName(ALICE.id, deleted.id, deleted.version),
        objectName(ALICE.id, refusedUpload.id, refusedUpload.version),
      ].sort();
      const planned = () => rpc(db, AS_ALICE, 'public.threatlint_archive_plan(1000)');
      const plan = await planned();
      assert.deepEqual(
        plan.map(item => item.from),
        due,
      );
      for (const item of plan) assert.match(item.to, /^archive\/[0-9]+\//);
      for (const item of plan)
        assert.equal(item.to, `archive/${item.to.split('/')[1]}/${item.from}`);
      // Asked again within 15 minutes: the same plans.
      assert.deepEqual(await planned(), plan);
      assert.deepEqual(
        await rpc(db, AS_ALICE, 'public.threatlint_archive_plan(2)'),
        plan.slice(0, 2),
      );
      assert.deepEqual(await rpc(db, AS_BOB, 'public.threatlint_archive_plan(1000)'), []);
      await assert.rejects(rpc(db, AS_CAROL, 'public.threatlint_archive_plan(1000)'), notMember);
      // A move planned 20 minutes ago that did not happen waits until 6 hours have passed.
      await db.query(
        "UPDATE threatlint_private.archive_moves SET planned_at = planned_at - interval '20 minutes'",
      );
      assert.deepEqual(await planned(), []);
      await db.query(
        "UPDATE threatlint_private.archive_moves SET planned_at = planned_at - interval '6 hours'",
      );
      const again = await planned();
      assert.deepEqual(
        again.map(item => item.from),
        due,
      );
      for (const [index, item] of again.entries()) assert.notEqual(item.to, plan[index].to);
      // An hour after its upload, the upload under the deleted report is due too.
      await age(db, late, '2 hours');
      assert.deepEqual(
        (await planned()).map(item => item.from),
        [...due, late].sort(),
      );
    });

    it('Scenario: Given an archive plan when Alice moves her files then each planned file moves into the archive and she reads it there for 15 minutes, while a current file, another object to a planned name, Bob’s move of her file and a move after 15 minutes are refused', async t => {
      const db = await supabaseDatabase(t);
      const kept = report();
      await publish(db, AS_ALICE, kept);
      await age(db, `%/${kept.id}/${kept.version}/%`, '1 minute');
      const next = { ...kept, version: nextVersion() };
      await publish(db, AS_ALICE, next, { formats: ['md'] });
      const current = objectName(ALICE.id, kept.id, next.version);
      const [md, pdf] = await rpc(db, AS_ALICE, 'public.threatlint_archive_plan(1000)');
      assert.equal(md.from, objectName(ALICE.id, kept.id, kept.version, 'md'));
      assert.equal(pdf.from, objectName(ALICE.id, kept.id, kept.version, 'pdf'));
      // While its move is planned, Alice reads the hidden source (the move reads it).
      assert.deepEqual(await readable(db, AS_ALICE), [current, md.from, pdf.from].sort());
      await assert.rejects(move(db, AS_ALICE, pdf.from, md.to), denied);
      await assert.rejects(move(db, AS_ALICE, current, md.to), denied);
      await assert.rejects(move(db, AS_ALICE, current, `archive/999999/${current}`), denied);
      assert.equal((await move(db, AS_BOB, md.from, md.to)).rowCount, 0);
      assert.equal((await move(db, AS_ALICE, md.from, md.to)).rowCount, 1);
      assert.deepEqual(await readable(db, AS_ALICE), [current, pdf.from, md.to].sort());
      assert.deepEqual(await readable(db, AS_BOB), [current]);
      // Moved, it is no longer due.
      assert.deepEqual(
        (await rpc(db, AS_ALICE, 'public.threatlint_archive_plan(1000)')).map(item => item.from),
        [pdf.from],
      );
      await db.query(
        "UPDATE threatlint_private.archive_moves SET planned_at = planned_at - interval '20 minutes'",
      );
      await assert.rejects(move(db, AS_ALICE, pdf.from, pdf.to), denied);
      // After its window nobody reads the archive or the hidden file; both are still stored.
      assert.deepEqual(await readable(db, AS_ALICE), [current]);
      assert.deepEqual(await readable(db, AS_BOB), [current]);
      const { rows } = await db.query('SELECT name FROM storage.objects ORDER BY name COLLATE "C"');
      assert.deepEqual(
        rows.map(row => row.name),
        [current, pdf.from, md.to].sort(),
      );
    });

    it("Scenario: Given Alice's archive holds 6100 files of published versions and then 6100 refused uploads when she plans and moves then the first never counts, and at the second her refused uploads are no longer planned or moved while a hidden file still is", async t => {
      const db = await supabaseDatabase(t);
      const kept = report();
      await publish(db, AS_ALICE, kept, { formats: ['md'] });
      await age(db, `%/${kept.id}/${kept.version}/%`, '1 minute');
      await publish(db, AS_ALICE, { ...kept, version: nextVersion() }, { formats: ['md'] });
      const hidden = objectName(ALICE.id, kept.id, kept.version);
      const refusedUpload = report();
      const refusedName = objectName(ALICE.id, refusedUpload.id, refusedUpload.version);
      await upload(db, AS_ALICE, refusedName);
      await age(db, `%/${refusedUpload.id}/%`, '2 hours');
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         SELECT $1, 'archive/' || g || '/' || $2 || '/' || $3 || '/' || $4 || '/report.md', $2,
           '{"size": 1}'
         FROM generate_series(1000001, 1006100) g`,
        [BUCKET, ALICE.id, kept.id, kept.version],
      );
      // Archived files of a published version: no cap counts them.
      const fresh = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, fresh.id, fresh.version));
      const plan = await rpc(db, AS_ALICE, 'public.threatlint_archive_plan(1000)');
      assert.deepEqual(
        plan.map(item => item.from),
        [hidden, refusedName].sort(),
      );
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         SELECT $1, 'archive/' || g || '/' || $2 || '/never-' || g || '/' || $3 || '/report.md', $2,
           '{"size": 1}'
         FROM generate_series(2000001, 2006100) g`,
        [BUCKET, ALICE.id, nextVersion()],
      );
      assert.deepEqual(
        (await rpc(db, AS_ALICE, 'public.threatlint_archive_plan(1000)')).map(item => item.from),
        [hidden],
      );
      const byName = new Map(plan.map(item => [item.from, item.to]));
      await assert.rejects(move(db, AS_ALICE, refusedName, byName.get(refusedName)), denied);
      assert.equal((await move(db, AS_ALICE, hidden, byName.get(hidden))).rowCount, 1);
    });
  });

  describe('Rule: the quotas of library-model.cjs hold under concurrent publishes', () => {
    /**
     * Reports of owner written as the project owner: n reports (ids of their own each call), each
     * with one version of findings findings and one publication of bytes bytes, published long ago.
     */
    async function seedRows(db, owner, n, { bytes = 100, findings = 0, deleted = false } = {}) {
      await db.query(
        `WITH seeds AS MATERIALIZED (
           SELECT g, 'seed-' || $3::text || '-' || g AS id,
             nextval(pg_get_serial_sequence('public.threatlint_report_publications', 'id'))
               AS publication
           FROM generate_series(1, $7::integer) g
         ), k AS MATERIALIZED (
           SELECT threatlint_private.seal('', d.key) AS empty,
             threatlint_private.seal('[]', d.key) AS evidence
           FROM (SELECT threatlint_private.data_key() AS key) d
         ), reports AS (
           INSERT INTO public.threatlint_reports
             (id, owner_id, published_at, deleted_at, current_publication_id)
           SELECT s.id, $1::uuid, 0, CASE WHEN $6::boolean THEN 1 END, s.publication FROM seeds s
         ), versions AS (
           INSERT INTO public.threatlint_report_versions
             (report_id, version, agent_id, title, source_label, workspace, created_at, summary,
              quality_note, conversion_note)
           SELECT s.id, $3::text, 'appsec-code-reviewer', 'Seed ' || s.g, k.empty, k.empty,
             1600000000000, k.empty, k.empty, k.empty
           FROM seeds s CROSS JOIN k
           RETURNING id, report_id
         ), publications AS (
           INSERT INTO public.threatlint_report_publications
             (id, version_id, origin, bytes, published_at)
           SELECT s.publication, v.id, $2::text, $4::bigint, 0
           FROM versions v JOIN seeds s ON s.id = v.report_id
         )
         INSERT INTO public.threatlint_findings
           (version_id, position, finding_id, fingerprint, body, evidence)
         SELECT v.id, f, 'SEED-' || f, k.empty, k.empty, k.evidence
         FROM versions v CROSS JOIN k CROSS JOIN generate_series(0, $5::integer - 1) f`,
        [owner.id, ORIGIN, nextVersion(), bytes, findings, deleted, n],
      );
    }

    /** Waits until the backend pid waits for a lock. */
    async function waitingForLock(db, pid) {
      for (let tries = 0; tries < 100; tries++) {
        const { rows } = await db.query(
          'SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1',
          [pid],
        );
        if (rows[0]?.wait_event_type === 'Lock') return true;
        await new Promise(resolve => setTimeout(resolve, 50));
      }
      return false;
    }

    it("Scenario: Given Alice's publish holds her lock when she publishes again, or Bob publishes the id she is writing, then each wait ends after about 3 s with 55P03 (retried later, not a statement timeout), Bob's own publish never waits, and once she commits both go on", async t => {
      const db = await supabaseDatabase(t);
      const first = report();
      const second = report();
      const bobs = report();
      for (const published of [first, second])
        await upload(db, AS_ALICE, objectName(ALICE.id, published.id, published.version));
      await upload(db, AS_BOB, objectName(BOB.id, bobs.id, bobs.version));
      const contested = { ...first, version: nextVersion() };
      const one = await session(db, AS_ALICE);
      try {
        const answer = await one.client.query(
          `SELECT ${PUBLISH} AS result`,
          publishArguments(first, ['md']),
        );
        assert.equal(answer.rows[0].result.status, 'published');
        // Another member publishes while Alice's publish is open: no wait for her lock. (Under
        // PostgREST's 8 s statement timeout, so a library-wide lock fails here instead of hanging.)
        let started = Date.now();
        const other = await session(db, AS_BOB);
        try {
          await other.client.query("SET LOCAL statement_timeout = '8s'");
          const answer = await other.client.query(
            `SELECT ${PUBLISH} AS result`,
            publishArguments(bobs, ['md']),
          );
          assert.equal(answer.rows[0].result.status, 'published');
          await other.end(true);
        } finally {
          await other.end(false).catch(() => {});
        }
        assert.ok(Date.now() - started < 2000, `Bob waited ${Date.now() - started} ms`);
        // Alice's second publish, under PostgREST's 8 s statement timeout, waits for her lock.
        const two = await session(db, AS_ALICE);
        try {
          await two.client.query("SET LOCAL statement_timeout = '8s'");
          started = Date.now();
          await assert.rejects(
            two.client.query(`SELECT ${PUBLISH} AS result`, publishArguments(second, ['md'])),
            error => {
              assert.equal(error.code, '55P03', error.message);
              return true;
            },
          );
          const waited = Date.now() - started;
          assert.ok(waited >= 2500 && waited < 7000, `waited ${waited} ms`);
        } finally {
          await two.end(false).catch(() => {});
        }
        // Bob publishing the id Alice is writing waits for her row, and is told so the same way.
        await upload(db, AS_BOB, objectName(BOB.id, contested.id, contested.version));
        const three = await session(db, AS_BOB);
        try {
          await three.client.query("SET LOCAL statement_timeout = '8s'");
          const waiting = three.client.query(
            `SELECT ${PUBLISH} AS result`,
            publishArguments(contested, ['md']),
          );
          waiting.catch(() => {});
          assert.ok(await waitingForLock(db, three.pid));
          await assert.rejects(waiting, error => {
            assert.equal(error.code, '55P03', error.message);
            return true;
          });
        } finally {
          await three.end(false).catch(() => {});
        }
        await one.end(true);
      } finally {
        await one.end(false).catch(() => {});
      }
      assert.equal(
        (await rpc(db, AS_ALICE, PUBLISH, publishArguments(second, ['md']))).status,
        'published',
      );
      await assert.rejects(
        rpc(db, AS_BOB, PUBLISH, publishArguments(contested, ['md'])),
        refused('library_owner_conflict'),
      );
    });

    it('Scenario: Given Alice keeps 1999 reports when two of her new reports are published at the same moment then her publish lock lets exactly one in, and a new version of a held report is still published at 2000', async t => {
      const db = await supabaseDatabase(t);
      await seedRows(db, ALICE, 1999);
      const first = report();
      const second = report();
      for (const published of [first, second])
        await upload(db, AS_ALICE, objectName(ALICE.id, published.id, published.version));
      const one = await session(db, AS_ALICE);
      const other = await session(db, AS_ALICE);
      try {
        const answer = await one.client.query(
          `SELECT ${PUBLISH} AS result`,
          publishArguments(first, ['md']),
        );
        assert.equal(answer.rows[0].result.status, 'published');
        const waiting = other.client.query(
          `SELECT ${PUBLISH} AS result`,
          publishArguments(second, ['md']),
        );
        waiting.catch(() => {});
        // The second publish waits for the first one's lock before it counts.
        assert.ok(await waitingForLock(db, other.pid));
        await one.end(true);
        await assert.rejects(waiting, error => {
          refused('library_quota_exceeded:ownerReports')(error);
          assert.match(
            error.message,
            /you already keep 2000 reports in the library, the most one member may keep/,
          );
          return true;
        });
      } finally {
        await one.end(false).catch(() => {});
        await other.end(false).catch(() => {});
      }
      assert.equal(await count(db, 'threatlint_reports'), 2000);
      const updated = { ...first, version: nextVersion(), title: 'Updated at the quota' };
      assert.equal((await publish(db, AS_ALICE, updated, { formats: ['md'] })).status, 'published');
      // Bob, below his own quota, still publishes.
      assert.equal((await publish(db, AS_BOB, report(), { formats: ['md'] })).status, 'published');
    });

    it('Scenario: Given Alice is at her byte quota when a new report or a larger version is published then it is refused for ownerBytes, while a version that does not grow is published', async t => {
      const db = await supabaseDatabase(t);
      const big = report();
      await publish(db, AS_ALICE, big, { formats: ['md'] });
      await setBytes(db, big.id, 2 * 1024 ** 3 - 100);
      await assert.rejects(
        publish(db, AS_ALICE, report(), { formats: ['md'] }),
        refused('library_quota_exceeded:ownerBytes'),
      );
      const smaller = { ...big, version: nextVersion(), findings: [] };
      assert.equal((await publish(db, AS_ALICE, smaller, { formats: ['md'] })).status, 'published');
      // A minor update (no new findings, at most 64 KiB more) may grow into a sixteenth of headroom
      // past the bound (2 GiB + 128 MiB), and no further.
      await setBytes(db, big.id, 10);
      await seedRows(db, ALICE, 1, { bytes: 2 * 1024 ** 3 });
      const minor = { ...big, version: nextVersion(), findings: [] };
      assert.equal((await publish(db, AS_ALICE, minor, { formats: ['md'] })).status, 'published');
      await setBytes(db, big.id, 10);
      await db.query(
        `UPDATE public.threatlint_report_publications p SET bytes = $1
         FROM public.threatlint_reports r
         WHERE r.id LIKE 'seed-%' AND r.owner_id = $2 AND p.id = r.current_publication_id`,
        [2 * 1024 ** 3 + 200 * 1024 ** 2, ALICE.id],
      );
      const grown = { ...big, version: nextVersion(), findings: [] };
      await assert.rejects(
        publish(db, AS_ALICE, grown, { formats: ['md'] }),
        refused('library_quota_exceeded:ownerBytes'),
      );
    });

    it("Scenario: Given Alice's publications of the last 30 days hold 8 GiB when she publishes a new version or a new report then it is refused for ownerHistory, and once they are older than 30 days it is published", async t => {
      const db = await supabaseDatabase(t);
      const first = report();
      await publish(db, AS_ALICE, first, { formats: ['md'] });
      await publish(db, AS_ALICE, { ...first, version: nextVersion() }, { formats: ['md'] });
      const replaced = `UPDATE public.threatlint_report_publications p SET %s
         FROM public.threatlint_report_versions v
         WHERE v.id = p.version_id AND v.report_id = $1 AND v.version = $2`;
      await db.query(replaced.replace('%s', 'bytes = $3'), [
        first.id,
        first.version,
        8 * 1024 ** 3,
      ]);
      // Her live reports hold little: only the history refuses.
      const third = { ...first, version: nextVersion() };
      await assert.rejects(publish(db, AS_ALICE, third, { formats: ['md'] }), error => {
        refused('library_quota_exceeded:ownerHistory')(error);
        assert.match(
          error.message,
          /The library keeps every version\. Publish this report later\./,
        );
        return true;
      });
      await assert.rejects(
        publish(db, AS_ALICE, report(), { formats: ['md'] }),
        refused('library_quota_exceeded:ownerHistory'),
      );
      // Bob's history is his own.
      assert.equal((await publish(db, AS_BOB, report(), { formats: ['md'] })).status, 'published');
      await db.query(
        replaced.replace('%s', 'published_at = published_at - 31::bigint * 86400000'),
        [first.id, first.version],
      );
      assert.equal(
        (await publish(db, AS_ALICE, third, { formats: ['md'], files: false })).status,
        'published',
      );
    });

    it('Scenario: Given Alice has 19,999 rows, almost all deleted reports, when she publishes new reports then the 20,000th row is published, the next new id is refused for ownerReports naming her deleted reports, and once the owner purges old deleted reports as README step 7 says they no longer count', async t => {
      const db = await supabaseDatabase(t);
      const held = report();
      await publish(db, AS_ALICE, held, { formats: ['md'] });
      await seedRows(db, ALICE, 19_998, { deleted: true });
      const latest = report();
      assert.equal((await publish(db, AS_ALICE, latest, { formats: ['md'] })).status, 'published');
      await assert.rejects(publish(db, AS_ALICE, report(), { formats: ['md'] }), error => {
        refused('library_quota_exceeded:ownerReports')(error);
        assert.match(
          error.message,
          /keeps 20000 reports of yours, counting the 19998 you deleted, .*Deleted reports count/,
        );
        return true;
      });
      const updated = { ...held, version: nextVersion() };
      assert.equal((await publish(db, AS_ALICE, updated, { formats: ['md'] })).status, 'published');
      // Bob, with rows of his own only, still publishes.
      assert.equal((await publish(db, AS_BOB, report(), { formats: ['md'] })).status, 'published');
      // Once the library owner purges deleted reports older than 180 days (README step 7), Alice
      // publishes again; a report deleted today stays a tombstone, and every row stays.
      const [purge, ...rest] = readmeStatements('7. ', 'update public.threatlint_reports');
      assert.deepEqual(rest, []);
      await db.query(
        'UPDATE public.threatlint_reports SET deleted_at = 1 WHERE deleted_at IS NOT NULL',
      );
      await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [latest.id]);
      assert.equal((await db.query(purge)).rowCount, 19_998);
      assert.equal((await db.query(purge)).rowCount, 0);
      assert.deepEqual(
        (
          await db.query(
            'SELECT id FROM public.threatlint_reports WHERE deleted_at IS NOT NULL AND purged_at IS NULL',
          )
        ).rows,
        [{ id: latest.id }],
      );
      assert.equal(await count(db, 'threatlint_reports'), 20_001);
      const next = report();
      assert.equal((await publish(db, AS_ALICE, next, { formats: ['md'] })).status, 'published');
      assert.deepEqual(await rpc(db, AS_ALICE, 'public.threatlint_my_versions()'), {
        [held.id]: updated.version,
        [latest.id]: 'deleted',
        [next.id]: next.version,
      });
    });

    it('Scenario: Given the library one report short of 20,000 when Bob and then Alice publish new reports then Bob is published and Alice is refused for scopeReports', async t => {
      const db = await supabaseDatabase(t);
      await seedRows(db, CAROL, 19_999);
      assert.equal((await publish(db, AS_BOB, report(), { formats: ['md'] })).status, 'published');
      await assert.rejects(
        publish(db, AS_ALICE, report(), { formats: ['md'] }),
        refused('library_quota_exceeded:scopeReports'),
      );
    });

    it('Scenario: Given Alice two findings short of 100,000 when she publishes two new reports of two findings then the first is published and the second refused for ownerFindings', async t => {
      const db = await supabaseDatabase(t);
      await seedRows(db, ALICE, 19, { findings: 5000 });
      await seedRows(db, ALICE, 1, { findings: 4998 });
      assert.equal(
        (await publish(db, AS_ALICE, report(), { formats: ['md'] })).status,
        'published',
      );
      await assert.rejects(
        publish(db, AS_ALICE, report(), { formats: ['md'] }),
        refused('library_quota_exceeded:ownerFindings'),
      );
    });

    it('Scenario: Given the library two findings short of 500,000 when Bob and then Alice publish two findings each then Bob is published and Alice is refused for scopeFindings', async t => {
      const db = await supabaseDatabase(t);
      await seedRows(db, CAROL, 99, { findings: 5000 });
      await seedRows(db, CAROL, 1, { findings: 4998 });
      assert.equal((await publish(db, AS_BOB, report(), { formats: ['md'] })).status, 'published');
      await assert.rejects(
        publish(db, AS_ALICE, report(), { formats: ['md'] }),
        refused('library_quota_exceeded:scopeFindings'),
      );
    });

    it('Scenario: Given the library 1 MiB short of 20 GiB when Bob publishes then he is published, and at 20 GiB Alice is refused for scopeBytes', async t => {
      const db = await supabaseDatabase(t);
      const limit = 20 * 1024 ** 3;
      await seedRows(db, CAROL, 1, { bytes: limit - 1024 ** 2 });
      assert.equal((await publish(db, AS_BOB, report(), { formats: ['md'] })).status, 'published');
      await db.query(
        `UPDATE public.threatlint_report_publications p SET bytes = $1
         FROM public.threatlint_reports r WHERE r.owner_id = $2 AND p.id = r.current_publication_id`,
        [limit - 10, CAROL.id],
      );
      await assert.rejects(
        publish(db, AS_ALICE, report(), { formats: ['md'] }),
        refused('library_quota_exceeded:scopeBytes'),
      );
    });
  });

  describe('Rule: the read RPCs order, filter and count as every library does (library-conformance.cjs)', () => {
    async function seeded(t) {
      const db = await supabaseDatabase(t);
      const old = report({
        title: 'Old import',
        sourceKind: 'scan-import',
        sourceLabel: 'MobSF import',
        agentId: 'appsec-fp-reviewer',
        workspace: 'mobile-app',
        createdAt: 1_600_000_000_000,
        findings: [
          finding('FP-001', { severity: 'CRITICAL', disposition: 'FALSE POSITIVE' }),
          finding('FP-002', { severity: 'HIGH', disposition: 'TRUE POSITIVE', unverified: true }),
        ],
      });
      const recent = report({
        title: 'Recent review',
        createdAt: 1_700_000_000_000,
        findings: [
          finding('AR-001', { severity: 'HIGH' }),
          finding('AR-002', { severity: 'INFO', location: 'https://app.example.test/login' }),
          finding('AR-002', { severity: 'INFO', title: 'Duplicate id kept' }),
        ],
      });
      await publish(db, AS_ALICE, old);
      await publish(db, AS_BOB, recent);
      return { db, old, recent };
    }

    const findingsOf = (db, filters) =>
      rpc(db, AS_ALICE, 'public.threatlint_list_findings($1::jsonb)', [
        JSON.stringify({ ...NO_FINDING_FILTERS, ...filters }),
      ]);
    const reportsOf = (db, filters) =>
      rpc(db, AS_ALICE, 'public.threatlint_list_reports($1::jsonb)', [
        JSON.stringify({ ...NO_REPORT_FILTERS, ...filters }),
      ]);

    it('Scenario: Given reports from two members when findings are listed then they come CRITICAL first, then newest report, then finding id, duplicates included, with the report columns and no body', async t => {
      const { db, old, recent } = await seeded(t);
      const result = await findingsOf(db, {});
      assert.equal(result.total, 5);
      assert.deepEqual(
        result.items.map(row => [row.finding_id, row.report_id, row.owner_id === ALICE.id]),
        [
          ['FP-001', old.id, true],
          ['AR-001', recent.id, false],
          ['FP-002', old.id, true],
          ['AR-002', recent.id, false],
          ['AR-002', recent.id, false],
        ],
      );
      const first = result.items[0];
      assert.deepEqual(first, {
        report_id: old.id,
        position: 0,
        finding_id: 'FP-001',
        title: 'Finding FP-001',
        severity: 'CRITICAL',
        confidence: 'PLAUSIBLE',
        disposition: 'FALSE POSITIVE',
        unverified: false,
        rule: 'rule.fp-001',
        cwe: 'CWE-79',
        scanner: 'semgrep',
        location: 'src/fp-001.js:10',
        fingerprint: first.fingerprint,
        id: old.id,
        report_title: 'Old import',
        source_kind: 'scan-import',
        source_label: 'MobSF import',
        created_at: 1_600_000_000_000,
        owner_id: ALICE.id,
        owner_name: 'Alice',
        local: old.local,
        origin: ORIGIN,
      });
      assert.equal(result.items[3].location, 'https://app.example.test/login');
    });

    it('Scenario: Given findings of one severity in one report when they are listed then finding ids come in natural order, FP-2 before FP-10', async t => {
      const db = await supabaseDatabase(t);
      await publish(
        db,
        AS_ALICE,
        report({
          findings: ['FP-10', 'FP-2', 'FP-1', 'FP-001', 'AR-3'].map(id =>
            finding(id, { severity: 'HIGH' }),
          ),
        }),
      );
      const listed = await findingsOf(db, {});
      assert.deepEqual(
        listed.items.map(row => row.finding_id),
        ['AR-3', 'FP-001', 'FP-1', 'FP-2', 'FP-10'],
      );
    });

    it('Scenario: Given seeded findings when each filter is applied then only matching findings are counted and returned', async t => {
      const { db, recent } = await seeded(t);
      const ids = async filters => (await findingsOf(db, filters)).items.map(row => row.finding_id);
      assert.deepEqual(await ids({ severity: 'HIGH' }), ['AR-001', 'FP-002']);
      assert.deepEqual(await ids({ disposition: 'UNVERIFIED' }), ['FP-002']);
      assert.deepEqual(await ids({ disposition: 'FALSE POSITIVE' }), ['FP-001']);
      assert.deepEqual(await ids({ disposition: 'NONE' }), ['AR-001', 'AR-002', 'AR-002']);
      assert.deepEqual(await ids({ source: 'scan-import' }), ['FP-001', 'FP-002']);
      assert.deepEqual(await ids({ report: recent.id }), ['AR-001', 'AR-002', 'AR-002']);
      assert.deepEqual(await ids({ mine: true }), ['FP-001', 'FP-002']);
      assert.deepEqual(await ids({ q: 'rule.fp-002' }), ['FP-002']);
      assert.deepEqual(await ids({ q: 'old import' }), ['FP-001', 'FP-002']);
      assert.deepEqual(await ids({ q: 'Old Import' }), ['FP-001', 'FP-002']);
      assert.deepEqual(await ids({ q: "%' or 1=1 --" }), []);
      assert.deepEqual(await ids({ q: '%' }), []);
      const page = await findingsOf(db, { offset: 1, limit: 2 });
      assert.equal(page.total, 5);
      assert.deepEqual(
        page.items.map(row => row.finding_id),
        ['AR-001', 'FP-002'],
      );
      const clamped = await findingsOf(db, { offset: -5, limit: 5000 });
      assert.equal(clamped.items.length, 5);
    });

    it('Scenario: Given sealed report text when members search then q matches the workspace and source label of reports, but never a finding location (which is sealed)', async t => {
      const { db, old } = await seeded(t);
      const reportIds = async q => (await reportsOf(db, { q })).items.map(row => row.id);
      const findingIds = async q => (await findingsOf(db, { q })).items.map(row => row.finding_id);
      assert.deepEqual(await reportIds('mobile-app'), [old.id]);
      assert.deepEqual(await reportIds('MOBSF'), [old.id]);
      assert.deepEqual(await findingIds('app.example.test'), []);
      assert.deepEqual(await findingIds('src/fp-001.js'), []);
      assert.deepEqual(await findingIds('mobile-app'), []);
    });

    it('Scenario: Given seeded reports when report filters are applied then search, source, agent, mine and pages narrow the newest-first list', async t => {
      const { db, old, recent } = await seeded(t);
      const ids = async filters => (await reportsOf(db, filters)).items.map(row => row.id);
      assert.deepEqual(await ids({}), [recent.id, old.id]);
      assert.deepEqual(await ids({ q: 'mobsf' }), [old.id]);
      assert.deepEqual(await ids({ q: 'mobile-app' }), [old.id]);
      assert.deepEqual(await ids({ source: 'agent-review' }), [recent.id]);
      assert.deepEqual(await ids({ agent: 'appsec-fp-reviewer' }), [old.id]);
      assert.deepEqual(await ids({ mine: true }), [old.id]);
      assert.deepEqual(await ids({ offset: 1, limit: 1 }), [old.id]);
      assert.deepEqual(await ids({ q: '_' }), []);
      const empty = await reportsOf(db, { offset: 9 });
      assert.deepEqual(empty, { total: 2, items: [] });
      const row = (await reportsOf(db, { mine: true })).items[0];
      assert.deepEqual(Object.keys(row).sort(), [
        'agent_id',
        'created_at',
        'finding_count',
        'has_docx',
        'has_pdf',
        'id',
        'label',
        'local',
        'origin',
        'owner_id',
        'owner_name',
        'quality_issue_count',
        'quality_status',
        'severity_counts',
        'source_kind',
        'source_label',
        'title',
        'upload',
        'version',
        'workspace',
      ]);
      assert.equal(row.quality_status, 'needs-review');
      assert.equal(row.quality_issue_count, 1);
    });

    it('Scenario: Given seeded reports when facets are read and folded with the model then reports, findings, mine, severity, disposition and source are counted', async t => {
      const { db } = await seeded(t);
      const rows = await rpc(db, AS_ALICE, 'public.threatlint_facets()');
      const facets = model.emptyFacets();
      for (const row of rows.reports)
        model.addReportFacet(
          facets,
          { sourceKind: row.source_kind, mine: row.mine === true },
          Number(row.count),
        );
      for (const row of rows.findings)
        model.addFindingFacet(
          facets,
          {
            severity: row.severity,
            disposition: row.disposition,
            unverified: row.unverified === true,
            mine: row.mine === true,
          },
          Number(row.count),
        );
      assert.deepEqual(facets, {
        reports: 2,
        findings: 5,
        mine: { reports: 1, findings: 2 },
        severity: { CRITICAL: 1, HIGH: 2, MEDIUM: 0, LOW: 0, INFO: 2, UNSPECIFIED: 0 },
        disposition: { NONE: 3, UNVERIFIED: 1, 'FALSE POSITIVE': 1, 'TRUE POSITIVE': 1 },
        source: {
          'agent-review': 1,
          'scan-import': 1,
          'scanner-review': 0,
          'mcp-client-review': 0,
          other: 0,
        },
      });
    });
  });
});
