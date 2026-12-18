'use strict';

/**
 * The Supabase shared library migration (deploy/supabase/migrations/0001_threatlint_shared_library.sql)
 * against a real PostgreSQL server, with the parts of Supabase it relies on stubbed: the API roles
 * anon and authenticated, auth.users with auth.uid() and auth.jwt() reading request.jwt.claims as
 * PostgREST sets them, storage.buckets and storage.objects with storage.foldername(), and Supabase's
 * default privileges (every new public table and function granted to the API roles, so the
 * migration's revokes are what keeps them out). Every member acts as PostgREST does: SET LOCAL ROLE
 * authenticated with the JWT claims set for the transaction.
 *
 * Opt-in, like library-database-integration.test.cjs: every scenario is skipped unless
 * THREATLINT_TEST_DATABASE_URL names a server on this machine (127.0.0.1, ::1 or localhost). The
 * role in the URL must be a superuser, as a throwaway container's default user is: each scenario
 * creates its own database threatlint_supabase_<hex> (dropped afterwards), and the cluster roles
 * anon and authenticated (NOLOGIN) are created once when missing and left in place.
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
const { supabaseDatabase: emptyDatabase, SKIP } = require('./helpers/supabase-pg.cjs');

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
];
const TABLES = ['threatlint_members', 'threatlint_reports', 'threatlint_findings'];
/** The web gateway's tables (0002_threatlint_gateway_directory.sql). */
const GATEWAY_TABLES = [
  'threatlint_organizations',
  'threatlint_invitations',
  'threatlint_invitation_tokens',
  'threatlint_invitation_claims',
  'threatlint_invitation_events',
];
const GATEWAY_RPCS = [
  'save_organizations',
  'create_invitation',
  'withdraw_invitation',
  'resend_invitation',
  'restore_token',
  'list_invitations',
  'get_invitation',
  'find_token',
  'revoke_invitation',
  'hold_claim',
  'decline_claim',
  'accept_invitation',
  'import_invitations',
  'rekey_page',
  'rekey_save',
].map(name => `public.threatlint_gateway_${name}(jsonb)`);
const AS_SERVICE = { role: 'service_role', claims: { role: 'service_role' } };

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

/**
 * A new database with the Supabase stub and the migration applied twice (helpers/supabase-pg.cjs),
 * dropped after the scenario, with Alice, Bob and Carol and the anonymous Dave as users and every one
 * of them but Carol a member. db.query runs as the connecting superuser (the project owner in the SQL
 * editor).
 */
async function supabaseDatabase(t) {
  const db = await emptyDatabase(t);
  await db.query(
    `INSERT INTO auth.users (id, email, email_confirmed_at, is_anonymous) VALUES
       ($1, $2, now(), false), ($3, $4, now(), false), ($5, $6, now(), false), ($7, $8, now(), true)`,
    [ALICE.id, ALICE.email, BOB.id, BOB.email, CAROL.id, CAROL.email, DAVE.id, DAVE.email],
  );
  await db.query(
    `INSERT INTO public.threatlint_members (user_id, display_name, email) VALUES
       ($1, $2, $3), ($4, $5, $6), ($7, $8, $9)`,
    [
      ALICE.id,
      ALICE.name,
      ALICE.email,
      BOB.id,
      BOB.name,
      BOB.email,
      DAVE.id,
      DAVE.name,
      DAVE.email,
    ],
  );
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

/** The object names who may read (the storage select policy). */
async function readable(db, who) {
  const { rows } = await act(db, who, 'SELECT name FROM storage.objects ORDER BY name COLLATE "C"');
  return rows.map(row => row.name);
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

async function count(db, table) {
  return Number((await db.query(`SELECT count(*) AS n FROM public.${table}`)).rows[0].n);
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

describe('Feature: the Supabase shared library migration', { skip: SKIP }, () => {
  describe('Rule: the migration can be applied again and keeps the API roles to reading', () => {
    it('Scenario: Given a Supabase project when the migration is applied twice then every table has row security, members may only read, anon reaches nothing and the bucket is private', async t => {
      const db = await supabaseDatabase(t);
      for (const table of TABLES) {
        const { rows } = await db.query(
          `SELECT c.relrowsecurity,
             has_table_privilege('anon', c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') AS anon_any,
             has_table_privilege('authenticated', c.oid, 'SELECT') AS can_select,
             has_table_privilege('authenticated', c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') AS can_write
           FROM pg_class c WHERE c.oid = $1::regclass`,
          [`public.${table}`],
        );
        assert.deepEqual(
          rows[0],
          { relrowsecurity: true, anon_any: false, can_select: true, can_write: false },
          table,
        );
      }
      for (const signature of RPCS) {
        const { rows } = await db.query(
          `SELECT has_function_privilege('anon', $1::regprocedure, 'EXECUTE') AS anon,
             has_function_privilege('authenticated', $1::regprocedure, 'EXECUTE') AS authenticated`,
          [signature],
        );
        assert.deepEqual(rows[0], { anon: false, authenticated: true }, signature);
      }
      const helpers = await db.query(
        `SELECT p.proname, has_function_privilege('anon', p.oid, 'EXECUTE') AS anon,
           has_function_privilege('authenticated', p.oid, 'EXECUTE') AS authenticated
         FROM pg_proc p WHERE p.pronamespace = 'threatlint_private'::regnamespace ORDER BY p.proname`,
      );
      assert.deepEqual(
        helpers.rows.map(row => [row.proname, row.anon, row.authenticated]),
        [
          ['finding_id_key', false, false],
          ['gateway_email_budget', false, false],
          ['gateway_expire', false, false],
          ['gateway_invitation_json', false, false],
          ['gateway_lock', false, false],
          ['gateway_open_invitation', false, false],
          ['gateway_organization', false, false],
          ['gateway_organization_id', false, false],
          ['is_member', false, true],
          ['may_upload', false, true],
          ['refuse', false, false],
          ['refuse_hard_delete', false, false],
          ['size_text', false, false],
          ['text_field', false, false],
        ],
      );
      const schema = await db.query(
        `SELECT has_schema_privilege('anon', 'threatlint_private', 'USAGE') AS anon,
           has_schema_privilege('authenticated', 'threatlint_private', 'USAGE') AS authenticated`,
      );
      assert.deepEqual(schema.rows[0], { anon: false, authenticated: false });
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

    it('Scenario: Given both migrations applied twice when the API roles and the secret key reach for the gateway tables then no role has a right on them, only service_role runs the gateway RPCs, and nobody deletes a row, not even the owner', async t => {
      const db = await supabaseDatabase(t);
      for (const table of GATEWAY_TABLES) {
        const { rows } = await db.query(
          `SELECT c.relrowsecurity,
             has_table_privilege('anon', c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') AS anon,
             has_table_privilege('authenticated', c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') AS authenticated,
             has_table_privilege('service_role', c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') AS service_role
           FROM pg_class c WHERE c.oid = $1::regclass`,
          [`public.${table}`],
        );
        assert.deepEqual(
          rows[0],
          { relrowsecurity: true, anon: false, authenticated: false, service_role: false },
          table,
        );
      }
      for (const signature of GATEWAY_RPCS) {
        const { rows } = await db.query(
          `SELECT has_function_privilege('anon', $1::regprocedure, 'EXECUTE') AS anon,
             has_function_privilege('authenticated', $1::regprocedure, 'EXECUTE') AS authenticated,
             has_function_privilege('service_role', $1::regprocedure, 'EXECUTE') AS service_role`,
          [signature],
        );
        assert.deepEqual(
          rows[0],
          { anon: false, authenticated: false, service_role: true },
          signature,
        );
      }
      const organizations = JSON.stringify({
        issuer: 'https://tenant.auth0.test/',
        at: 1,
        organizations: [
          { organizationId: 'org_Acme', slug: 'acme', nameCiphertext: 'v1:0011aabb:AAAA' },
        ],
      });
      for (const who of [AS_ANON, AS_ALICE])
        await assert.rejects(
          rpc(db, who, 'public.threatlint_gateway_save_organizations($1::jsonb)', [organizations]),
          denied,
        );
      assert.deepEqual(
        await rpc(db, AS_SERVICE, 'public.threatlint_gateway_save_organizations($1::jsonb)', [
          organizations,
        ]),
        { saved: 1 },
      );
      await assert.rejects(
        act(db, AS_SERVICE, 'SELECT * FROM public.threatlint_organizations'),
        denied,
      );
      // As the project owner in the SQL editor: TRUNCATE is refused on every table, and a DELETE on
      // the row that exists.
      for (const table of GATEWAY_TABLES)
        await assert.rejects(
          db.query(`TRUNCATE public.${table} CASCADE`),
          refused('hard_delete_refused'),
          table,
        );
      await assert.rejects(
        db.query('DELETE FROM public.threatlint_organizations'),
        refused('hard_delete_refused'),
      );
      assert.equal(await count(db, 'threatlint_organizations'), 1);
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
      for (const who of [AS_ALICE, AS_CAROL, AS_ANON])
        for (const call of [
          'threatlint_private.is_member()',
          `threatlint_private.may_upload('${ALICE.id}/r1/${nextVersion()}/report.md')`,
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
      // reads, sweeps and deletes.
      const published = report();
      assert.equal((await publish(db, AS_ALICE, published)).status, 'published');
      assert.equal(
        (await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}'])).total,
        1,
      );
      assert.equal((await readable(db, AS_BOB)).length, 2);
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
      const [bucket, grants, ...rest] = readmeStatements(
        '1. Apply the migration',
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
      // "exactly three rows: authenticated, SELECT, one for each threatlint table"
      assert.deepEqual(
        (await db.query(grants)).rows.map(row => [row.grantee, row.table_name, row.privilege_type]),
        TABLES.map(table => ['authenticated', table, 'SELECT']).sort((a, b) =>
          a[1].localeCompare(b[1]),
        ),
      );
      // "one row for each threatlint_gateway function: false | false | true"
      const [functions, ...others] = readmeStatements('1. Apply the migration', 'service_role');
      assert.deepEqual(others, []);
      assert.deepEqual(
        (await db.query(functions)).rows
          .map(row => [
            `public.${row.proname}(jsonb)`,
            row.anon,
            row.authenticated,
            row.service_role,
          ])
          .sort(),
        [...GATEWAY_RPCS].sort().map(signature => [signature, false, false, true]),
      );
    });
  });

  describe('Rule: only members read, and they read every live report', () => {
    it('Scenario: Given Alice published a report when anon, a non-member and an anonymous user read then none of them sees anything or may publish', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      assert.equal((await publish(db, AS_ALICE, published)).status, 'published');
      for (const table of TABLES)
        await assert.rejects(act(db, AS_ANON, `SELECT * FROM public.${table}`), denied);
      await assert.rejects(
        rpc(db, AS_ANON, 'public.threatlint_list_reports($1::jsonb)', ['{}']),
        denied,
      );
      assert.deepEqual(await readable(db, AS_ANON), []);
      for (const who of [AS_CAROL, AS_DAVE]) {
        for (const table of TABLES)
          assert.equal(
            (await act(db, who, `SELECT * FROM public.${table}`)).rows.length,
            0,
            `${who.claims.sub} ${table}`,
          );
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
        assert.deepEqual(await readable(db, who), []);
        await assert.rejects(publish(db, who, report(), { files: false }), error => {
          assert.equal(error.code, '42501');
          assert.match(error.message, /^not_member: /);
          return true;
        });
        await assert.rejects(rpc(db, who, 'public.threatlint_stale_objects(10)'), denied);
        await assert.rejects(
          rpc(db, who, 'public.threatlint_id_taken($1)', [published.id]),
          denied,
        );
      }
    });

    it("Scenario: Given reports of Alice and Bob when Bob reads then he sees both, named by their owners, with Alice's findings and her current files", async t => {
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
    });

    it('Scenario: Given Bob can read the library when the owner removes his membership then his very next requests see nothing and he can no longer publish', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await publish(db, AS_ALICE, published);
      assert.equal(
        (await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}'])).total,
        1,
      );
      await db.query('DELETE FROM public.threatlint_members WHERE user_id = $1', [BOB.id]);
      assert.equal(
        (await rpc(db, AS_BOB, 'public.threatlint_list_reports($1::jsonb)', ['{}'])).total,
        0,
      );
      assert.equal(await rpc(db, AS_BOB, 'public.threatlint_get_report($1)', [published.id]), null);
      assert.deepEqual(await readable(db, AS_BOB), []);
      await assert.rejects(publish(db, AS_BOB, report(), { files: false }), denied);
    });

    it('Scenario: Given Bob uploaded files when the owner removes his membership then his delete of his own files removes nothing', async t => {
      const db = await supabaseDatabase(t);
      const published = report();
      await publish(db, AS_BOB, published);
      await db.query('DELETE FROM public.threatlint_members WHERE user_id = $1', [BOB.id]);
      const removed = await act(db, AS_BOB, 'DELETE FROM storage.objects RETURNING name');
      assert.equal(removed.rowCount, 0);
      const { rows } = await db.query(
        'SELECT count(*) AS n FROM storage.objects WHERE owner_id = $1',
        [BOB.id],
      );
      assert.equal(rows[0].n, '2');
    });
  });

  describe('Rule: a member changes only their own reports, and only through the RPCs', () => {
    it('Scenario: Given a member when she writes a table directly then every insert, update and delete is refused: no planted finding, renamed id, forged owner or new member', async t => {
      const db = await supabaseDatabase(t);
      const own = report();
      const other = report();
      await publish(db, AS_ALICE, own);
      await publish(db, AS_BOB, other);
      const attempts = [
        [
          `INSERT INTO public.threatlint_members (user_id, display_name, email) VALUES ($1, 'Carol', 'carol@example.com')`,
          [CAROL.id],
        ],
        [
          `UPDATE public.threatlint_members SET display_name = 'Bob' WHERE user_id = $1`,
          [ALICE.id],
        ],
        ['DELETE FROM public.threatlint_members WHERE user_id = $1', [BOB.id]],
        [`UPDATE public.threatlint_reports SET id = 'renamed' WHERE id = $1`, [own.id]],
        ['UPDATE public.threatlint_reports SET owner_id = $1 WHERE id = $2', [ALICE.id, other.id]],
        [`UPDATE public.threatlint_reports SET title = 'Defaced' WHERE id = $1`, [other.id]],
        ['DELETE FROM public.threatlint_reports WHERE id = $1', [other.id]],
        [
          `INSERT INTO public.threatlint_reports (id, owner_id, origin, agent_id, title, created_at, version, published_at, updated_at)
           VALUES ('planted', $1, $2, 'appsec-code-reviewer', 'Planted', 1, $3, 1, 1)`,
          [ALICE.id, ORIGIN, nextVersion()],
        ],
        [
          `INSERT INTO public.threatlint_findings (report_id, owner_id, position, finding_id, severity, severity_rank, created_at)
           VALUES ($1, $2, 9, 'PLANTED', 'LOW', 3, 1)`,
          [other.id, BOB.id],
        ],
        [
          'UPDATE public.threatlint_findings SET report_id = $1 WHERE report_id = $2',
          [other.id, own.id],
        ],
        ['DELETE FROM public.threatlint_findings WHERE report_id = $1', [other.id]],
      ];
      for (const [sql, params] of attempts)
        await assert.rejects(act(db, AS_ALICE, sql, params), denied, sql);
      const { rows } = await db.query(
        'SELECT id, owner_id, title, finding_count FROM public.threatlint_reports ORDER BY owner_id',
      );
      assert.deepEqual(
        rows.map(row => [row.id, row.owner_id, row.finding_count]),
        [
          [own.id, ALICE.id, 2],
          [other.id, BOB.id, 2],
        ],
      );
      assert.equal(await count(db, 'threatlint_findings'), 4);
      assert.equal(await count(db, 'threatlint_members'), 3);
    });

    it("Scenario: Given Alice's report when Bob publishes or deletes the same id, or Alice names Bob as the owner, then Bob is refused and the report stays Alice's", async t => {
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
        'SELECT id, owner_id, title, version, deleted_at FROM public.threatlint_reports',
      );
      assert.deepEqual(
        new Map(rows.map(row => [row.id, [row.owner_id, row.version, row.deleted_at]])),
        new Map([
          [published.id, [ALICE.id, published.version, null]],
          [forged.id, [ALICE.id, forged.version, null]],
        ]),
      );
      assert.equal(
        (
          await db.query(
            'SELECT count(*) AS n FROM public.threatlint_findings WHERE owner_id <> $1',
            [ALICE.id],
          )
        ).rows[0].n,
        '0',
      );
    });

    it('Scenario: Given the project owner adds members when a name is a look-alike of another, or hides control or bidi characters, then it is refused', async t => {
      const db = await supabaseDatabase(t);
      const add = name =>
        db.query(
          'INSERT INTO public.threatlint_members (user_id, display_name, email) VALUES ($1, $2, $3)',
          [CAROL.id, name, CAROL.email],
        );
      await assert.rejects(add('Ａｌｉｃｅ'), error => error.code === '23505');
      await assert.rejects(add('ALICE'), error => error.code === '23505');
      for (const name of ['Car\u202eol', 'Carol\u200b', ' Carol', 'Car\nol', '', 'C'.repeat(81)])
        await assert.rejects(add(name), error => error.code === '23514', JSON.stringify(name));
      // Every invisible format character the check names, each end of its ranges included (the
      // migration writes them as regex escapes).
      const invisible = [0xad, 0x61c, 0x180e, 0x200b, 0x200d, 0x200f, 0x202a, 0x202e, 0x2060];
      for (const code of invisible.concat(0x2066, 0x2069, 0xfeff, 0x7f, 0x9f)) {
        const name = `Car${String.fromCodePoint(code)}ol`;
        await assert.rejects(add(name), error => error.code === '23514', code.toString(16));
      }
      await add('Carol Analyst');
      assert.equal(await count(db, 'threatlint_members'), 4);
    });
  });

  describe('Rule: publishing stores a version of the caller once its files are uploaded', () => {
    it('Scenario: Given a published report when its owner publishes the same version and then a new one then the first is unchanged and the second replaces the row and its findings', async t => {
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
      // Bob reads only the current version's file; Alice still sees her replaced ones until swept.
      assert.deepEqual(await readable(db, AS_BOB), [
        objectName(ALICE.id, first.id, second.version),
      ]);
      assert.equal((await readable(db, AS_ALICE)).length, 3);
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
      assert.equal(await count(db, 'threatlint_findings'), 0);
    });

    it('Scenario: Given a report at every text limit of library-model.cjs in three-byte characters when it is published then it is stored, and evidence, quality notes or an upload past the byte limits are refused with a readable reason', async t => {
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

    it('Scenario: Given Alice deletes her report when anyone reads it or she publishes it again then it is gone, her versions say deleted and the republish answers deleted', async t => {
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
      // The tombstone keeps the title, but no label, source label, workspace or agent.
      const { rows } = await db.query(
        `SELECT title, label, source_label, workspace, agent_id, summary, quality, upload, local,
           finding_count, deleted_by, deleted_at IS NOT NULL AS deleted
         FROM public.threatlint_reports`,
      );
      assert.deepEqual(rows, [
        {
          title: published.title,
          label: '',
          source_label: '',
          workspace: '',
          agent_id: 'deleted',
          summary: '',
          quality: {},
          upload: null,
          local: null,
          finding_count: 0,
          deleted_by: ALICE.id,
          deleted: true,
        },
      ]);
      assert.equal(await count(db, 'threatlint_findings'), 0);
    });
  });

  describe('Rule: the bucket holds each member’s files in their own folder', () => {
    it('Scenario: Given upload paths when a member uploads then only her own folder, a report id, a 24-digit version and a report file are accepted', async t => {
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
      ];
      for (const name of refusedNames)
        await assert.rejects(upload(db, AS_ALICE, name), denied, JSON.stringify(name));
      await assert.rejects(upload(db, AS_CAROL, objectName(CAROL.id, 'r1', version)), denied);
      await assert.rejects(upload(db, AS_DAVE, objectName(DAVE.id, 'r1', version)), denied);
      for (const format of ['md', 'pdf', 'docx'])
        await upload(db, AS_ALICE, objectName(ALICE.id, 'r1', version, format));
      // Bucket rows of another bucket or of another member are never Alice's to replace or delete.
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata) VALUES ($1, $2, $3, '{"size": 1}')`,
        [BUCKET, objectName(BOB.id, 'r2', version), BOB.id],
      );
      const removed = await act(db, AS_ALICE, 'DELETE FROM storage.objects RETURNING name');
      assert.deepEqual(removed.rows.map(row => row.name).sort(), [
        objectName(ALICE.id, 'r1', version, 'docx'),
        objectName(ALICE.id, 'r1', version, 'md'),
        objectName(ALICE.id, 'r1', version, 'pdf'),
      ]);
    });

    it('Scenario: Given an uploaded file when its owner, another member or an upsert changes it then only the owner changes it in place, and no upsert or rename leaves her folder or the report file names', async t => {
      const db = await supabaseDatabase(t);
      const version = nextVersion();
      const own = objectName(ALICE.id, 'r1', version);
      await upload(db, AS_ALICE, own);
      const changed = await act(
        db,
        AS_ALICE,
        `UPDATE storage.objects SET metadata = '{"size": 95, "mimetype": "text/markdown"}' WHERE name = $1`,
        [own],
      );
      assert.equal(changed.rowCount, 1);
      const foreign = await act(
        db,
        AS_BOB,
        `UPDATE storage.objects SET metadata = '{"size": 1}' WHERE name = $1`,
        [own],
      );
      assert.equal(foreign.rowCount, 0);
      const upsert = (who, name) =>
        act(
          db,
          who,
          `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata) VALUES ($1, $2, $3, '{"size": 1}')
           ON CONFLICT (bucket_id, name) DO UPDATE SET metadata = excluded.metadata, updated_at = now()`,
          [BUCKET, name, who.claims.sub],
        );
      await assert.rejects(upsert(AS_BOB, own), denied);
      for (const name of [
        objectName(BOB.id, 'r1', version),
        `${ALICE.id}/r1/${version}/evil.exe`,
        `${ALICE.id}/r1/report.md`,
      ])
        await assert.rejects(
          act(db, AS_ALICE, 'UPDATE storage.objects SET name = $1 WHERE name = $2', [name, own]),
          denied,
          name,
        );
      const { rows } = await db.query('SELECT name, owner_id, metadata FROM storage.objects');
      assert.deepEqual(rows, [
        { name: own, owner_id: ALICE.id, metadata: { size: 95, mimetype: 'text/markdown' } },
      ]);
    });

    it('Scenario: Given Storage keeps custom object metadata when a member uploads or replaces a file then metadata is refused while none or {} is accepted, and without that column the migration still applies', async t => {
      const db = await supabaseDatabase(t);
      const version = nextVersion();
      const name = format => objectName(ALICE.id, 'r1', version, format);
      // A Storage without user_metadata: the policies are created without the clause.
      await db.query('ALTER TABLE storage.objects DROP COLUMN IF EXISTS user_metadata CASCADE');
      await db.migrate();
      await upload(db, AS_ALICE, name('md'));
      // Current Storage has the column (jsonb): the migration applied again refuses custom metadata.
      await db.query('ALTER TABLE storage.objects ADD COLUMN user_metadata jsonb');
      await db.migrate();
      const put = (format, metadata) =>
        act(
          db,
          AS_ALICE,
          `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
           VALUES ($1, $2, $3, '{"size": 90}', $4)
           ON CONFLICT (bucket_id, name) DO UPDATE
             SET user_metadata = excluded.user_metadata, updated_at = now()`,
          [BUCKET, name(format), ALICE.id, metadata],
        );
      const PAD = JSON.stringify({ pad: 'x' });
      await put('pdf', null);
      await put('docx', '{}');
      await assert.rejects(put('md', PAD), denied);
      await put('md', '{}');
      await assert.rejects(
        act(db, AS_ALICE, 'UPDATE storage.objects SET user_metadata = $1 WHERE name = $2', [
          PAD,
          name('pdf'),
        ]),
        denied,
      );
      await db.query('DELETE FROM storage.objects');
      await assert.rejects(put('md', PAD), denied);
      const { rows } = await db.query('SELECT count(*) AS n FROM storage.objects');
      assert.equal(rows[0].n, '0');
    });

    it('Scenario: Given Alice’s folder at 6100 objects or at 2 GiB + 128 MiB when she uploads then it is refused, and one object or one byte under the cap it is accepted', async t => {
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
      await db.query('DELETE FROM storage.objects WHERE name = $1', [
        `${ALICE.id}/seed-1/${version}/report.md`,
      ]);
      await upload(db, AS_ALICE, objectName(ALICE.id, 'r1', version));
      await db.query('DELETE FROM storage.objects');
      const cap = 2 * 1024 ** 3 + 128 * 1024 ** 2;
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         VALUES ($1, $2, $3, jsonb_build_object('size', $4::bigint))`,
        [BUCKET, `${ALICE.id}/seed/${version}/report.pdf`, ALICE.id, cap],
      );
      await assert.rejects(upload(db, AS_ALICE, objectName(ALICE.id, 'r2', version)), denied);
      await db.query(
        `UPDATE storage.objects SET metadata = jsonb_build_object('size', $1::bigint)`,
        [cap - 1],
      );
      await upload(db, AS_ALICE, objectName(ALICE.id, 'r2', version));
      // Bob's folder is counted on its own.
      await upload(db, AS_BOB, objectName(BOB.id, 'r3', version));
    });

    it("Scenario: Given Alice's pending, published, replaced and deleted versions when Bob reads the bucket then he reads only the current version of her live report, while Alice reads all of hers", async t => {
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
      const next = { ...published, version: nextVersion() };
      await publish(db, AS_ALICE, next, { formats: ['md'] });
      assert.deepEqual(await readable(db, AS_BOB), [
        objectName(ALICE.id, published.id, next.version),
      ]);
      const deleted = report();
      await publish(db, AS_ALICE, deleted, { formats: ['md'] });
      await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [deleted.id]);
      assert.deepEqual(await readable(db, AS_BOB), [
        objectName(ALICE.id, published.id, next.version),
      ]);
      assert.equal((await readable(db, AS_ALICE)).length, 3);
    });

    it("Scenario: Given files of replaced, deleted and refused versions when Alice asks for stale objects then she gets those uploaded more than an hour ago, never a file uploaded again since, her current version's or Bob's", async t => {
      const db = await supabaseDatabase(t);
      const kept = report();
      await publish(db, AS_ALICE, kept);
      const replaced = { ...kept };
      const current = { ...kept, version: nextVersion() };
      await publish(db, AS_ALICE, current, { formats: ['md'] });
      const deleted = report();
      await publish(db, AS_ALICE, deleted, { formats: ['md'] });
      await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [deleted.id]);
      const orphan = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, orphan.id, orphan.version));
      const recent = report();
      await upload(db, AS_ALICE, objectName(ALICE.id, recent.id, recent.version));
      const reuploaded = report();
      const reuploadedName = objectName(ALICE.id, reuploaded.id, reuploaded.version);
      await upload(db, AS_ALICE, reuploadedName);
      const bobs = report();
      await publish(db, AS_BOB, bobs, { formats: ['md'] });
      await db.query('DELETE FROM public.threatlint_reports WHERE id = $1', [bobs.id]);
      await db.query(
        `UPDATE storage.objects SET created_at = now() - interval '2 hours',
           updated_at = now() - interval '2 hours' WHERE name NOT LIKE $1`,
        [`%/${recent.id}/%`],
      );
      // A file uploaded again (Storage's x-upsert keeps created_at and moves updated_at) is fresh: its
      // publish may be about to commit.
      await act(
        db,
        AS_ALICE,
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata) VALUES ($1, $2, $3, $4)
         ON CONFLICT (bucket_id, name) DO UPDATE SET metadata = excluded.metadata, updated_at = now()`,
        [BUCKET, reuploadedName, ALICE.id, JSON.stringify({ size: 91, mimetype: 'text/markdown' })],
      );
      const { rows: aged } = await db.query(
        `SELECT created_at < now() - interval '1 hour' AS old FROM storage.objects WHERE name = $1`,
        [reuploadedName],
      );
      assert.deepEqual(aged, [{ old: true }]);
      const stale = [
        objectName(ALICE.id, deleted.id, deleted.version),
        objectName(ALICE.id, orphan.id, orphan.version),
        objectName(ALICE.id, replaced.id, replaced.version, 'md'),
        objectName(ALICE.id, replaced.id, replaced.version, 'pdf'),
      ].sort();
      assert.deepEqual(await rpc(db, AS_ALICE, 'public.threatlint_stale_objects(1000)'), stale);
      assert.deepEqual(
        await rpc(db, AS_ALICE, 'public.threatlint_stale_objects(2)'),
        stale.slice(0, 2),
      );
      assert.deepEqual(await rpc(db, AS_BOB, 'public.threatlint_stale_objects(1000)'), [
        objectName(BOB.id, bobs.id, bobs.version),
      ]);
    });
  });

  describe('Rule: the quotas of library-model.cjs hold under concurrent publishes', () => {
    /** Alice's n live reports, written as the project owner, each counting bytes. */
    async function seedReports(db, n, bytes = 100) {
      await db.query(
        `INSERT INTO public.threatlint_reports (id, owner_id, origin, agent_id, title, created_at,
           version, bytes, published_at, updated_at)
         SELECT 'seed-' || g, $1, $2, 'appsec-code-reviewer', 'Seed ' || g, 1600000000000, $3, $4, 0, 0
         FROM generate_series(1, $5::integer) g`,
        [ALICE.id, ORIGIN, nextVersion(), bytes, n],
      );
    }

    /** Rows of owner written as the project owner: n reports with bytes and findings each (ids of their own each call). */
    async function seedRows(db, owner, n, { bytes = 100, findings = 0, deleted = false } = {}) {
      await db.query(
        `INSERT INTO public.threatlint_reports (id, owner_id, origin, agent_id, title, created_at,
           version, bytes, finding_count, published_at, updated_at, deleted_at)
         SELECT 'seed-' || $3 || '-' || g, $1::uuid, $2, 'appsec-code-reviewer', 'Seed ' || g,
           1600000000000, $3, $4, $5, 0, 0, CASE WHEN $6 THEN 1 END
         FROM generate_series(1, $7::integer) g`,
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
      await seedReports(db, 1999);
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
        let state = '';
        for (let tries = 0; tries < 100 && state !== 'Lock'; tries++) {
          const { rows } = await db.query(
            'SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1',
            [other.pid],
          );
          state = rows[0]?.wait_event_type || '';
          if (state !== 'Lock') await new Promise(resolve => setTimeout(resolve, 50));
        }
        assert.equal(state, 'Lock');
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
      await db.query('UPDATE public.threatlint_reports SET bytes = $1 WHERE id = $2', [
        2 * 1024 ** 3 - 100,
        big.id,
      ]);
      await assert.rejects(
        publish(db, AS_ALICE, report(), { formats: ['md'] }),
        refused('library_quota_exceeded:ownerBytes'),
      );
      const smaller = { ...big, version: nextVersion(), findings: [] };
      assert.equal((await publish(db, AS_ALICE, smaller, { formats: ['md'] })).status, 'published');
      // A minor update (no new findings, at most 64 KiB more) may grow into a sixteenth of headroom
      // past the bound (2 GiB + 128 MiB), and no further.
      await db.query('UPDATE public.threatlint_reports SET bytes = 10 WHERE id = $1', [big.id]);
      await seedReports(db, 1, 2 * 1024 ** 3);
      const minor = { ...big, version: nextVersion(), findings: [] };
      assert.equal((await publish(db, AS_ALICE, minor, { formats: ['md'] })).status, 'published');
      await db.query('UPDATE public.threatlint_reports SET bytes = 10 WHERE id = $1', [big.id]);
      await db.query('UPDATE public.threatlint_reports SET bytes = $1 WHERE id = $2', [
        2 * 1024 ** 3 + 200 * 1024 ** 2,
        'seed-1',
      ]);
      const grown = { ...big, version: nextVersion(), findings: [] };
      await assert.rejects(
        publish(db, AS_ALICE, grown, { formats: ['md'] }),
        refused('library_quota_exceeded:ownerBytes'),
      );
    });

    it('Scenario: Given Alice has 19,999 rows, almost all deleted reports, when she publishes new reports then the 20,000th row is published, the next new id is refused for ownerReports naming her deleted reports, and a new version of a held report is still published', async t => {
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
      // publishes again; a report deleted today stays a tombstone.
      const [purge, ...rest] = readmeStatements('7. ', 'delete from public.threatlint_reports');
      assert.deepEqual(rest, []);
      await db.query(
        'UPDATE public.threatlint_reports SET deleted_at = 1 WHERE deleted_at IS NOT NULL',
      );
      await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [latest.id]);
      assert.equal((await db.query(purge)).rowCount, 19_998);
      assert.deepEqual(
        (await db.query('SELECT id FROM public.threatlint_reports WHERE deleted_at IS NOT NULL'))
          .rows,
        [{ id: latest.id }],
      );
      assert.equal(
        (await publish(db, AS_ALICE, report(), { formats: ['md'] })).status,
        'published',
      );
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
      await db.query('UPDATE public.threatlint_reports SET bytes = $1 WHERE owner_id = $2', [
        limit - 10,
        CAROL.id,
      ]);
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
        agentId: 'appsec-findings-reviewer',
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
      assert.deepEqual(await ids({ q: 'app.example.test' }), ['AR-002']);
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

    it('Scenario: Given seeded reports when report filters are applied then search, source, agent, mine and pages narrow the newest-first list', async t => {
      const { db, old, recent } = await seeded(t);
      const ids = async filters => (await reportsOf(db, filters)).items.map(row => row.id);
      assert.deepEqual(await ids({}), [recent.id, old.id]);
      assert.deepEqual(await ids({ q: 'mobsf' }), [old.id]);
      assert.deepEqual(await ids({ q: 'mobile-app' }), [old.id]);
      assert.deepEqual(await ids({ source: 'agent-review' }), [recent.id]);
      assert.deepEqual(await ids({ agent: 'appsec-findings-reviewer' }), [old.id]);
      // A row published before the agent was renamed keeps its stored id (migration 0003): agents
      // lists it under every id of the agent, whichever id it was stored with and in either order,
      // and agent alone answers as it did before: the stored id only.
      const agents = ['appsec-findings-reviewer', 'appsec-fp-reviewer'];
      for (const [stored, other] of [agents, [...agents].reverse()]) {
        await db.query('UPDATE public.threatlint_reports SET agent_id = $1 WHERE id = $2', [
          stored,
          old.id,
        ]);
        for (const order of [agents, [...agents].reverse()])
          assert.deepEqual(await ids({ agent: order[0], agents: order }), [old.id]);
        assert.deepEqual(await ids({ agent: stored }), [old.id]);
        assert.deepEqual(await ids({ agent: other }), []);
      }
      assert.deepEqual(await ids({ agents: [] }), [recent.id, old.id]);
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
