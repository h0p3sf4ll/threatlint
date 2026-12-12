'use strict';

/**
 * The report library and gateway database against a real PostgreSQL server. Opt-in: every scenario is
 * skipped unless THREATLINT_TEST_DATABASE_URL names a server on this machine (127.0.0.1, ::1 or
 * localhost), for example a throwaway container:
 *
 *   THREATLINT_TEST_DATABASE_URL=postgres://user:password@127.0.0.1:5432/threatlint npm --prefix web test
 *
 * Each scenario works in its own new schema, dropped afterwards, so the database's other content is
 * never touched. The scenarios are those every repository passes (helpers/library-conformance.cjs) plus
 * the migration runner.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createDatabase } = require('../lib/data/database.cjs');
const { MIGRATIONS } = require('../lib/data/migrations.cjs');
const { createPgReportLibrary } = require('../lib/data/report-library-pg.cjs');
const {
  runLibraryConformance,
  publishedReport,
  files,
  ACME,
  ALICE,
} = require('./helpers/library-conformance.cjs');

const URL_TEXT = process.env.THREATLINT_TEST_DATABASE_URL || '';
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
const SKIP = loopbackUrl(URL_TEXT)
  ? false
  : 'set THREATLINT_TEST_DATABASE_URL to a loopback postgres:// URL to run against PostgreSQL';

/** A database whose connections all use a new schema; the schema is dropped after the scenario. */
async function schemaDatabase(t) {
  const { Pool } = require('pg');
  const schema = `threatlint_test_${crypto.randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: URL_TEXT, max: 1 });
  await admin.query(`CREATE SCHEMA ${schema}`);
  const pool = new Pool({
    connectionString: URL_TEXT,
    max: 4,
    options: `-c search_path=${schema}`,
  });
  const db = createDatabase({ pool });
  t.after(async () => {
    await db.close();
    await admin.query(`DROP SCHEMA ${schema} CASCADE`);
    await admin.end();
  });
  return { db, schema, admin };
}

describe('Feature: the gateway database on PostgreSQL', { skip: SKIP }, () => {
  it('Scenario: Given an empty schema when migrate runs twice then every migration is applied once, in order, and the second run applies nothing', async t => {
    const { db } = await schemaDatabase(t);
    assert.deepEqual(await db.migrate(), { applied: MIGRATIONS.map(migration => migration.id) });
    assert.deepEqual(await db.migrate(), { applied: [] });
    const recorded = await db.query('SELECT id FROM schema_migrations ORDER BY id', []);
    assert.deepEqual(
      recorded.rows.map(row => row.id),
      MIGRATIONS.map(migration => migration.id),
    );
    const tables = await db.query(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() ORDER BY table_name`,
      [],
    );
    assert.deepEqual(
      tables.rows.map(row => row.table_name),
      [
        'documents',
        'library_artifacts',
        'library_findings',
        'library_reports',
        'schema_migrations',
      ],
    );
    assert.equal(await db.healthy(), true);
  });

  it('Scenario: Given two gateways migrating at once when both finish then each migration ran exactly once', async t => {
    const { db, schema } = await schemaDatabase(t);
    const { Pool } = require('pg');
    const other = createDatabase({
      pool: new Pool({ connectionString: URL_TEXT, max: 2, options: `-c search_path=${schema}` }),
    });
    t.after(() => other.close());
    const [first, second] = await Promise.all([db.migrate(), other.migrate()]);
    assert.deepEqual(
      [...first.applied, ...second.applied].sort(),
      MIGRATIONS.map(migration => migration.id).sort(),
    );
  });

  it('Scenario: Given a failing statement inside a transaction when it rejects then nothing it wrote is kept', async t => {
    const { db } = await schemaDatabase(t);
    await db.migrate();
    await assert.rejects(
      db.transaction(async client => {
        await client.query(`INSERT INTO documents (name, version, body) VALUES ($1, 1, $2)`, [
          'rolled-back.json',
          '{}',
        ]);
        await client.query('SELECT * FROM no_such_table', []);
      }),
      /no_such_table/,
    );
    assert.equal((await db.query('SELECT count(*) AS n FROM documents', [])).rows[0].n, '0');
  });

  it('Scenario: Given a stored artifact when it is read back then the bytes are identical, NUL and high bytes included', async t => {
    const { db } = await schemaDatabase(t);
    await db.migrate();
    const library = createPgReportLibrary({ db });
    const report = publishedReport();
    const pdf = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x00, 0xff, 0xfe, 0x0a, 0x00]);
    await library.upsert(ACME, ALICE, report, { ...files(), pdf });
    assert.deepEqual((await library.artifact(ACME, report.id, 'pdf')).content, pdf);
  });
});

describe(
  'Feature: the PostgreSQL report library meets the repository contract',
  { skip: SKIP },
  () => {
    runLibraryConformance({
      describe,
      it,
      create: async t => {
        const { db } = await schemaDatabase(t);
        await db.migrate();
        return createPgReportLibrary({ db });
      },
    });
  },
);
