'use strict';

/**
 * Migrating a team library in place: a Supabase project with only
 * deploy/supabase/migrations/0001_threatlint_shared_library.sql, holding members, reports, findings
 * and a deleted report, gets 0002_threatlint_history_encryption_directory.sql. Every library function
 * answers its members as before, nothing 0001 kept is lost (what the new tables do not hold goes to
 * the private legacy tables), no plaintext column is left, and the rewritten tables have new files.
 * The last scenario measures the reads at the library's full size.
 *
 * Real PostgreSQL with the parts of Supabase the migrations rely on stubbed (helpers/supabase-pg.cjs:
 * the API roles, auth.users, storage, the extensions schema with pgcrypto and a Vault shim). Members
 * act as PostgREST runs them: SET LOCAL ROLE authenticated with the JWT claims set for the transaction.
 *
 * Opt-in, like shared-library-rls.test.cjs: every scenario is skipped unless
 * THREATLINT_TEST_DATABASE_URL names a superuser on a server on this machine (127.0.0.1, ::1 or
 * localhost) that has the pgcrypto contrib extension. Each scenario creates its own database
 * threatlint_supabase_<hex> (dropped afterwards).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const model = require('../lib/data/library-model.cjs');
const { publishedReport, finding } = require('./helpers/library-conformance.cjs');
const { supabaseDatabase, SKIP } = require('./helpers/supabase-pg.cjs');

const ALICE = Object.freeze({
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Alice',
  email: 'alice@example.com',
});
/** A member whose email in 0001's members table is not the one auth.users has now. */
const BOB = Object.freeze({
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Bob',
  email: 'bob@example.com',
  memberEmail: 'bob.previous@example.com',
});
/** A user who is not a member: the hand-set deleter of a 0001 tombstone. */
const CAROL = Object.freeze({
  id: '33333333-3333-4333-8333-333333333333',
  email: 'carol@example.com',
});

const member = person => ({
  role: 'authenticated',
  claims: { sub: person.id, role: 'authenticated', is_anonymous: false },
});
const AS_ALICE = member(ALICE);
const AS_BOB = member(BOB);

const ORIGIN = 'aaaaaaaa-0000-4000-8000-0000000000a1';
const BUCKET = 'threatlint-reports';
const PUBLISH = 'public.threatlint_publish_report($1::jsonb, $2::jsonb)';
/** Quality notes as 0001 kept them: free JSON, here with issues that are not text and another key. */
const QUIRKY_QUALITY = Object.freeze({
  status: 'needs-review',
  issues: ['AR-002: severity was not explicitly reported.', 7, { detail: 'not text' }, null],
  note: 'The scanner ran without its rules file.',
  extra: 1,
});

let versions = 0;
/** A distinct 24-hex-digit report version, as the local library's manifest issues one. */
function nextVersion() {
  versions++;
  return crypto.createHash('sha256').update(`migration ${versions}`).digest('hex').slice(0, 24);
}

function report(overrides = {}) {
  return publishedReport({ version: nextVersion(), ...overrides });
}

/** One statement as who, in its own transaction (committed unless it fails). */
async function act(db, who, sql, params = []) {
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL ROLE ${who.role}`);
    await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
      JSON.stringify(who.claims),
    ]);
    const result = await client.query(sql, params);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

/** SELECT call AS result as who: an RPC's jsonb answer. */
async function rpc(db, who, call, params = []) {
  return (await act(db, who, `SELECT ${call} AS result`, params)).rows[0].result;
}

/** Uploads the report's files as who (Storage's insert as the member), then publishes it. */
async function publish(db, who, published, { formats = ['md', 'pdf'], quality } = {}) {
  for (const format of formats)
    await act(
      db,
      who,
      `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata) VALUES ($1, $2, $3, $4)`,
      [
        BUCKET,
        `${who.claims.sub}/${published.id}/${published.version}/report.${format}`,
        who.claims.sub,
        JSON.stringify({ size: 90, mimetype: 'text/markdown' }),
      ],
    );
  const { findings, ...fields } = model.normalizePublishedReport(published);
  return rpc(db, who, PUBLISH, [
    JSON.stringify({
      ...fields,
      ...(quality ? { quality } : {}),
      origin: ORIGIN,
      formats: { md: true, pdf: formats.includes('pdf'), docx: formats.includes('docx') },
    }),
    JSON.stringify(findings),
  ]);
}

/**
 * A project with only 0001 (applied twice), as a library that ran it: Alice and Bob members (Bob
 * with his earlier email), two live reports with findings, quality notes 0001 accepted as free JSON,
 * an upload and a local record, and Alice's deleted report whose deleter was set to Carol by hand.
 */
async function libraryOf0001(t) {
  const db = await supabaseDatabase(t, { through: '0001' });
  await db.query(
    `INSERT INTO auth.users (id, email, email_confirmed_at) VALUES
       ($1, $2, now()), ($3, $4, now()), ($5, $6, now())`,
    [ALICE.id, ALICE.email, BOB.id, BOB.email, CAROL.id, CAROL.email],
  );
  await db.query(
    `INSERT INTO public.threatlint_members (user_id, display_name, email) VALUES
       ($1, $2, $3), ($4, $5, $6)`,
    [ALICE.id, ALICE.name, ALICE.email, BOB.id, BOB.name, BOB.memberEmail],
  );
  const quirky = report({
    title: 'Quirky quality',
    workspace: 'payments-service',
    upload: {
      target: 'servicenow',
      state: 'succeeded',
      message: 'Uploaded.',
      records: [{ number: 'RITM0000001', state: 'succeeded' }],
      finishedAt: 1_700_000_000_000,
    },
    findings: [
      finding('AR-001', { severity: 'HIGH' }),
      finding('AR-002', { severity: 'LOW', evidence: ['src/payments.js:12'] }),
    ],
  });
  const bobs = report({ title: 'Bob review', createdAt: 1_700_000_000_001 });
  const gone = report({ title: 'Deleted review' });
  assert.equal(
    (await publish(db, AS_ALICE, quirky, { quality: QUIRKY_QUALITY })).status,
    'published',
  );
  assert.equal((await publish(db, AS_BOB, bobs, { formats: ['md'] })).status, 'published');
  assert.equal((await publish(db, AS_ALICE, gone, { formats: ['md'] })).status, 'published');
  assert.equal(
    (await rpc(db, AS_ALICE, 'public.threatlint_delete_report($1)', [gone.id])).id,
    gone.id,
  );
  await db.query('UPDATE public.threatlint_reports SET deleted_by = $1 WHERE id = $2', [
    CAROL.id,
    gone.id,
  ]);
  return { db, quirky, bobs, gone };
}

/** What Alice and Bob read through every library function. */
async function answers(db, { quirky, bobs, gone }) {
  const result = {};
  for (const [name, who] of [
    ['alice', AS_ALICE],
    ['bob', AS_BOB],
  ])
    result[name] = {
      reports: await rpc(db, who, 'public.threatlint_list_reports($1::jsonb)', ['{}']),
      findings: await rpc(db, who, 'public.threatlint_list_findings($1::jsonb)', ['{}']),
      facets: await rpc(db, who, 'public.threatlint_facets()'),
      quirky: await rpc(db, who, 'public.threatlint_get_report($1)', [quirky.id]),
      bobs: await rpc(db, who, 'public.threatlint_get_report($1)', [bobs.id]),
      gone: await rpc(db, who, 'public.threatlint_get_report($1)', [gone.id]),
      versions: await rpc(db, who, 'public.threatlint_my_versions()'),
    };
  return result;
}

/**
 * The answers of 0001 as 0002 gives them: the quirky report's quality notes hold only its text
 * issues and no other key (library-model.cjs normalizeQuality drops the rest on read too).
 */
function as0002(before, quirky) {
  const after = structuredClone(before);
  const kept = {
    status: QUIRKY_QUALITY.status,
    issues: QUIRKY_QUALITY.issues.filter(issue => typeof issue === 'string'),
    note: QUIRKY_QUALITY.note,
  };
  for (const view of Object.values(after)) {
    for (const item of view.reports.items)
      if (item.id === quirky.id) item.quality_issue_count = kept.issues.length;
    view.quirky.report.quality = kept;
    view.quirky.report.quality_issue_count = kept.issues.length;
  }
  return after;
}

/** The column:type entries of the three converted tables, by table, sorted. */
async function convertedColumns(db) {
  const { rows } = await db.query(
    `SELECT table_name, column_name || ':' || data_type AS column
     FROM information_schema.columns
     WHERE table_schema = 'public'
       AND table_name IN ('threatlint_members', 'threatlint_reports', 'threatlint_findings')
     ORDER BY table_name, column_name`,
  );
  const columns = {};
  for (const row of rows) (columns[row.table_name] ||= []).push(row.column);
  for (const list of Object.values(columns)) list.sort();
  return columns;
}

async function filenodes(db) {
  const { rows } = await db.query(
    `SELECT pg_relation_filenode('public.threatlint_members') AS members,
       pg_relation_filenode('public.threatlint_reports') AS reports,
       pg_relation_filenode('public.threatlint_findings') AS findings`,
  );
  return rows[0];
}

/** The row count of every threatlint table, public and private. */
async function rowCounts(db) {
  const { rows } = await db.query(
    `SELECT c.oid::regclass::text AS name FROM pg_class c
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

async function vaultSecrets(db) {
  return (
    await db.query(
      'SELECT id, name, decrypted_secret FROM vault.decrypted_secrets ORDER BY name COLLATE "C"',
    )
  ).rows;
}

/** Whether a node of an EXPLAIN (FORMAT JSON) plan reads relation through index. */
function usesIndex(plan, relation, index) {
  if (!plan || typeof plan !== 'object') return false;
  if (plan['Relation Name'] === relation && plan['Index Name'] === index) return true;
  if (plan['Index Name'] === index && plan['Node Type'] === 'Bitmap Index Scan') return true;
  return Object.values(plan).some(value =>
    Array.isArray(value)
      ? value.some(each => usesIndex(each, relation, index))
      : usesIndex(value, relation, index),
  );
}

describe('Feature: migrating a team library from 0001 to 0002 in place', { skip: SKIP }, () => {
  describe('Rule: members read the same library, and nothing 0001 kept is lost', () => {
    it('Scenario: Given a 0001 library with members, reports, findings and a deleted report when 0002 is applied then every function answers as before, the tombstone stays deleted, earlier emails, quality notes and deleters are kept, and no plaintext column is left', async t => {
      const seeded = await libraryOf0001(t);
      const { db, quirky, gone } = seeded;
      const before = await answers(db, seeded);
      assert.equal(before.alice.reports.total, 2);
      assert.equal(before.alice.findings.total, 4);
      assert.deepEqual(before.alice.versions[gone.id], 'deleted');
      assert.equal(before.alice.quirky.report.quality_issue_count, 4);
      const { rows: findingsBefore } = await db.query(
        'SELECT count(*) AS n FROM public.threatlint_findings',
      );
      const nodes = await filenodes(db);

      await db.migrate();

      assert.deepEqual(await answers(db, seeded), as0002(before, quirky));
      // Bob's email is now the one auth.users has.
      assert.deepEqual(await rpc(db, AS_BOB, 'public.threatlint_me()'), {
        user_id: BOB.id,
        display_name: BOB.name,
        email: BOB.email,
      });

      // The tombstone: one version and one publication, and a publish of it answers deleted.
      const { rows: tombstone } = await db.query(
        `SELECT r.deleted_at IS NOT NULL AS deleted,
           (SELECT count(*) FROM public.threatlint_report_versions v WHERE v.report_id = r.id)::int
             AS versions,
           (SELECT count(*) FROM public.threatlint_report_publications p
              JOIN public.threatlint_report_versions v ON v.id = p.version_id
            WHERE v.report_id = r.id)::int AS publications
         FROM public.threatlint_reports r WHERE r.id = $1`,
        [gone.id],
      );
      assert.deepEqual(tombstone, [{ deleted: true, versions: 1, publications: 1 }]);
      const { findings, ...fields } = model.normalizePublishedReport({
        ...gone,
        version: nextVersion(),
      });
      assert.deepEqual(
        await rpc(db, AS_ALICE, PUBLISH, [
          JSON.stringify({ ...fields, origin: ORIGIN, formats: { md: true } }),
          JSON.stringify(findings),
        ]),
        { status: 'deleted', id: gone.id },
      );

      // What the new tables do not hold is kept, sealed, in the private legacy tables.
      const { rows: emails } = await db.query(
        `SELECT m.user_id,
           threatlint_private.unseal(l.email, threatlint_private.data_key()) AS email
         FROM threatlint_private.legacy_member_emails l
           JOIN public.threatlint_members m ON m.id = l.member_id
         ORDER BY m.user_id`,
      );
      assert.deepEqual(emails, [
        { user_id: ALICE.id, email: ALICE.email },
        { user_id: BOB.id, email: BOB.memberEmail },
      ]);
      const { rows: deleters } = await db.query(
        'SELECT report_id, deleted_by FROM threatlint_private.legacy_report_deleters',
      );
      assert.deepEqual(deleters, [{ report_id: gone.id, deleted_by: CAROL.id }]);
      const { rows: qualities } = await db.query(
        `SELECT v.report_id,
           threatlint_private.unseal(q.quality, threatlint_private.data_key()) AS quality
         FROM threatlint_private.legacy_report_quality q
           JOIN public.threatlint_report_versions v ON v.id = q.version_id`,
      );
      assert.equal(qualities.length, 1);
      assert.equal(qualities[0].report_id, quirky.id);
      assert.deepEqual(JSON.parse(qualities[0].quality), QUIRKY_QUALITY);

      // Every finding hangs off its report's version, with its natural-order key.
      const { rows: hung } = await db.query(
        `SELECT count(*)::int AS total,
           count(*) FILTER (WHERE f.id_key IS DISTINCT FROM threatlint_private.finding_id_key(f.finding_id))::int AS wrong_key
         FROM public.threatlint_findings f
           JOIN public.threatlint_report_versions v ON v.id = f.version_id`,
      );
      assert.deepEqual(hung, [{ total: Number(findingsBefore[0].n), wrong_key: 0 }]);

      // No plaintext column is left, and the rewrites gave the three tables new files.
      assert.deepEqual(await convertedColumns(db), {
        threatlint_findings: [
          'body:bytea',
          'confidence:text',
          'cwe:text',
          'disposition:text',
          'evidence:bytea',
          'finding_id:text',
          'fingerprint:bytea',
          'id_key:text',
          'located:boolean',
          'location:bytea',
          'position:integer',
          'rule:text',
          'scanner:text',
          'severity:text',
          'title:text',
          'unverified:boolean',
          'version_id:bigint',
        ],
        threatlint_members: [
          'added_at:timestamp with time zone',
          'deleted_at:timestamp with time zone',
          'display_name:bytea',
          'display_name_key:bytea',
          'id:bigint',
          'user_id:uuid',
        ],
        threatlint_reports: [
          'current_publication_id:bigint',
          'deleted_at:bigint',
          'id:text',
          'owner_id:uuid',
          'published_at:bigint',
          'purged_at:bigint',
        ],
      });
      const after = await filenodes(db);
      for (const table of ['members', 'reports', 'findings'])
        assert.notEqual(after[table], nodes[table], table);
      // The sealed text holds no plaintext.
      const { rows: plain } = await db.query(
        `SELECT count(*)::int AS n FROM public.threatlint_report_versions
         WHERE position(convert_to('payments-service', 'UTF8') IN workspace) > 0`,
      );
      assert.deepEqual(plain, [{ n: 0 }]);
    });

    it('Scenario: Given a library migrated to 0002 when 0002 is applied again then no answer, row, column, file or key changes', async t => {
      const seeded = await libraryOf0001(t);
      const { db } = seeded;
      await db.migrate();
      const state = async () => ({
        answers: await answers(db, seeded),
        rows: await rowCounts(db),
        columns: await convertedColumns(db),
        files: await filenodes(db),
        vault: await vaultSecrets(db),
      });
      const before = await state();
      await db.migrate();
      assert.deepEqual(await state(), before);
    });
  });

  describe('Rule: the library answers within its time limit at full size', () => {
    it('Scenario: Given 20,000 live reports, 500,000 live findings and 1,000,000 findings of replaced versions when findings and reports are listed then each answers within 20 s, and a report reaches its findings through their primary key', async t => {
      const db = await supabaseDatabase(t);
      await db.query(
        'INSERT INTO auth.users (id, email, email_confirmed_at) VALUES ($1, $2, now())',
        [ALICE.id, ALICE.email],
      );
      await db.query('SELECT threatlint_private.add_member($1, $2)', [ALICE.email, ALICE.name]);
      const current = 'c'.repeat(24);
      // 20,000 reports of Alice; the first 100 have two replaced versions before their current one.
      await db.query(
        `WITH seeds AS MATERIALIZED (
           SELECT g, 'scale-' || g AS id,
             nextval(pg_get_serial_sequence('public.threatlint_report_publications', 'id')) AS publication
           FROM generate_series(1, 20000) g
         ), k AS MATERIALIZED (
           SELECT threatlint_private.seal('', d.key) AS empty,
             threatlint_private.seal('scale workspace', d.key) AS workspace,
             threatlint_private.seal('Scale import', d.key) AS source_label
           FROM (SELECT threatlint_private.data_key() AS key) d
         ), reports AS (
           INSERT INTO public.threatlint_reports (id, owner_id, published_at, current_publication_id)
           SELECT id, $1::uuid, 1, publication FROM seeds
           RETURNING id
         ), versions AS (
           INSERT INTO public.threatlint_report_versions
             (report_id, version, agent_id, title, source_label, workspace, created_at, summary,
              quality_note, conversion_note)
           SELECT s.id, v.version, 'appsec-code-reviewer', 'Scale report ' || s.g, k.source_label,
             k.workspace, 1600000000000 + s.g, k.empty, k.empty, k.empty
           FROM seeds s CROSS JOIN k
             CROSS JOIN LATERAL unnest(CASE WHEN s.g <= 100
               THEN array[repeat('a', 24), repeat('b', 24), $2] ELSE array[$2] END) AS v(version)
           RETURNING id, report_id, version
         )
         INSERT INTO public.threatlint_report_publications (id, version_id, origin, bytes, published_at)
         SELECT CASE WHEN v.version = $2
             THEN s.publication
             ELSE nextval(pg_get_serial_sequence('public.threatlint_report_publications', 'id')) END,
           v.id, $3, 10, CASE WHEN v.version = $2 THEN 3 ELSE 1 END
         FROM versions v JOIN seeds s ON s.id = v.report_id`,
        [ALICE.id, current, ORIGIN],
      );
      // 5,000 findings on each version of the first 100 reports: a third of them current.
      await db.query(
        `WITH k AS MATERIALIZED (
           SELECT threatlint_private.seal('', d.key) AS empty,
             threatlint_private.seal('[]', d.key) AS evidence
           FROM (SELECT threatlint_private.data_key() AS key) d
         )
         INSERT INTO public.threatlint_findings
           (version_id, position, finding_id, title, severity, fingerprint, body, evidence)
         SELECT v.id, f, 'SC-' || f, 'Scale finding ' || f,
           (array['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'])[1 + f % 5], k.empty, k.empty,
           k.evidence
         FROM public.threatlint_report_versions v CROSS JOIN k
           CROSS JOIN generate_series(0, 4999) f
         WHERE v.report_id IN (SELECT 'scale-' || g FROM generate_series(1, 100) g)`,
      );
      await db.query('ANALYZE');
      const { rows } = await db.query(
        `SELECT count(*) FILTER (WHERE v.version = $1)::int AS live, count(*)::int AS total
         FROM public.threatlint_findings f
           JOIN public.threatlint_report_versions v ON v.id = f.version_id`,
        [current],
      );
      assert.deepEqual(rows, [{ live: 500_000, total: 1_500_000 }]);

      const timed = async (call, params) => {
        const started = Date.now();
        const answer = await rpc(db, AS_ALICE, call, params);
        return { answer, ms: Date.now() - started };
      };
      const all = await timed('public.threatlint_list_findings($1::jsonb)', ['{}']);
      assert.equal(all.answer.total, 500_000);
      assert.ok(all.ms < 20_000, `list_findings took ${all.ms} ms`);
      const searched = await timed('public.threatlint_list_findings($1::jsonb)', [
        JSON.stringify({ q: 'sc-4999' }),
      ]);
      assert.equal(searched.answer.total, 100);
      assert.ok(searched.ms < 20_000, `list_findings with q took ${searched.ms} ms`);
      // No title or label holds the text: every report's workspace is opened to match it.
      const reports = await timed('public.threatlint_list_reports($1::jsonb)', [
        JSON.stringify({ q: 'workspace' }),
      ]);
      assert.equal(reports.answer.total, 20_000);
      assert.ok(reports.ms < 20_000, `list_reports with q took ${reports.ms} ms`);

      const { rows: plan } = await db.query(
        `EXPLAIN (FORMAT JSON) SELECT f.position, f.body FROM threatlint_private.live_findings f
         WHERE f.report_id = 'scale-1'`,
      );
      assert.ok(
        usesIndex(plan[0]['QUERY PLAN'], 'threatlint_findings', 'threatlint_findings_pkey'),
        JSON.stringify(plan[0]['QUERY PLAN']),
      );
    });
  });
});
