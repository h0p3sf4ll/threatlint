'use strict';

/**
 * How often a finding was found (deploy/supabase/migrations/0007_threatlint_found_counts.sql), on a real
 * PostgreSQL. Runs only with THREATLINT_TEST_DATABASE_URL (a disposable loopback server, as
 * helpers/supabase-pg.cjs says). What the counts are for each publish, change and delete is a scenario of
 * helpers/organizations-conformance.cjs, which runs against the database too; here is what only the
 * database has: reports from before the migration, applying it again, two people at once, and its rights.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const model = require('../lib/data/library-model.cjs');
const { publishedReport } = require('./helpers/library-conformance.cjs');
const {
  supabaseDatabase,
  personRole,
  runAs,
  addGithubPerson,
  uploadAs,
  SKIP,
} = require('./helpers/supabase-pg.cjs');

const BEFORE = Object.freeze(['0001', '0002', '0003', '0004', '0005', '0006']);
const MIGRATIONS = Object.freeze([...BEFORE, '0007']);
const ALICE = Object.freeze({
  ...{ userId: '11111111-1111-4111-8111-111111111111', githubId: 1000001 },
  ...{ login: 'alice', name: 'alice', email: 'alice@example.com' },
});
const BOB = Object.freeze({
  ...{ userId: '22222222-2222-4222-8222-222222222222', githubId: 1000002 },
  ...{ login: 'bob', name: 'bob', email: 'bob@example.com' },
});
const SIZE = 90;
const ORIGIN = 'aaaaaaaa-0000-4000-8000-0000000000a1';
const TYPES = { p_org: 'text', p_name: 'text', p_login: 'text', p_role: 'text', p_id: 'text' };
const CASTS = { ...TYPES, p_request: 'uuid', p_github_id: 'bigint' };
const sha256 = text => crypto.createHash('sha256').update(text).digest('hex');

/** public.threatlint_<name> as a person, each argument named as PostgREST passes it. */
async function desk(db, who, name, args = {}) {
  const named = Object.keys(args).map((key, n) => `${key} => $${n + 1}::${CASTS[key] ?? 'jsonb'}`);
  const values = Object.values(args).map(value =>
    value && typeof value === 'object' ? JSON.stringify(value) : value,
  );
  const { rows } = await runAs(
    db,
    personRole(who),
    `SELECT public.threatlint_${name}(${named.join(', ')}) AS answer`,
    values,
  );
  return rows[0].answer;
}

const rowsOf = async (db, sql, params = []) => (await db.query(sql, params)).rows;

async function publish(db, who, org, id, more = {}) {
  const published = publishedReport({ id, ...more });
  const version = sha256(`${id} ${JSON.stringify(more)}`).slice(0, 24);
  const { findings, ...fields } = model.normalizePublishedReport({ ...published, version });
  await uploadAs(db, personRole(who), `${org}/${id}/${version}/report.md`, { size: SIZE });
  const p_report = {
    ...{ ...fields, sourceKind: published.sourceKind, origin: ORIGIN },
    formats: { md: true, pdf: false, docx: false },
    artifacts: { md: { sha256: sha256(`${id}/${version}`), size: SIZE } },
  };
  return desk(db, who, 'publish_report', { p_org: org, p_report, p_findings: findings });
}

/** Acme with its administrator Alice and the analyst Bob, in a project with these migrations. */
async function project(t, migrations = MIGRATIONS) {
  const db = await supabaseDatabase(t, { migrations, later: migrations !== BEFORE });
  for (const person of [ALICE, BOB]) {
    await addGithubPerson(db, person);
    await desk(db, person, 'sync_me');
  }
  const request = { p_name: 'Acme', p_request: crypto.randomUUID() };
  const { id: acme } = await desk(db, ALICE, 'create_organization', request);
  const bob = { p_github_id: BOB.githubId, p_login: BOB.login, p_name: BOB.name };
  await desk(db, ALICE, 'add_member', { p_org: acme, ...bob, p_role: 'analyst' });
  await desk(db, BOB, 'accept_organization', { p_org: acme });
  return { db, acme };
}

const listed = async (db, org) =>
  (await desk(db, ALICE, 'list_findings', { p_org: org, p: {} })).items.map(row => [
    row.report_id,
    row.finding_id,
    row.found_count,
  ]);
const COUNTS = `SELECT org_id, finding_key, found_count FROM threatlint_private.found_findings
  ORDER BY org_id, finding_key`;

describe('Feature: found counts in a real project', { skip: SKIP }, () => {
  it('Scenario: Given reports from before 0007, one deleted, when it is applied, and again after the counts went wrong, then every live finding has its key and count, and 0005 and 0006 can still be applied', async t => {
    const { db, acme } = await project(t, BEFORE);
    for (const id of ['r-1', 'r-2', 'r-3']) await publish(db, BOB, acme, id);
    await desk(db, ALICE, 'delete_report', { p_org: acme, p_id: 'r-3' });
    await db.migrate('0007');
    const answer = await listed(db, acme);
    assert.deepEqual(
      answer.map(([, , count]) => count),
      [2, 2, 2, 2],
    );
    const keys = await rowsOf(
      db,
      `SELECT finding_key FROM threatlint_private.finding_keys WHERE report_id = 'r-1' ORDER BY position`,
    );
    assert.deepEqual(
      keys.map(row => row.finding_key),
      model.knownFindingKeys(model.normalizePublishedReport(publishedReport({ id: 'r-1' }))),
      'the keys of library-model.cjs',
    );
    const counts = await rowsOf(db, COUNTS);
    await db.query('UPDATE threatlint_private.found_findings SET found_count = 9');
    for (const migration of ['0007', '0006', '0005']) await db.migrate(migration);
    assert.deepEqual(await rowsOf(db, COUNTS), counts);
    assert.deepEqual(await listed(db, acme), answer);
    await publish(db, ALICE, acme, 'r-4');
    assert.ok((await listed(db, acme)).every(([, , count]) => count === 3));
  });

  it('Scenario: Given a deleted report, one finding of it in another report too, when its hashes are replaced as the README says, then none of its own is left and the other count stays', async t => {
    const { db, acme } = await project(t);
    await publish(db, BOB, acme, 'r-1');
    const own = { findings: [publishedReport().findings[0]] };
    await publish(db, BOB, acme, 'r-2', own);
    await desk(db, ALICE, 'delete_report', { p_org: acme, p_id: 'r-1' });
    const readme = fs.readFileSync(path.join(__dirname, '../../deploy/supabase/README.md'), 'utf8');
    const [step] = readme.match(/begin;\nalter table threatlint_private\.finding_keys[^`]*commit;/);
    const stored = async () =>
      (await rowsOf(db, COUNTS)).filter(row => row.org_id === acme).map(row => row.finding_key);
    const keys = model.knownFindingKeys(model.normalizePublishedReport(publishedReport()));
    assert.deepEqual((await stored()).sort(), [...keys].sort());
    await db.query(step.replaceAll('<org_id>', acme).replaceAll('<report id>', 'r-1'));
    const left = await stored();
    assert.deepEqual(
      [left.includes(keys[0]), left.includes(keys[1]), left.length],
      [true, false, 2],
    );
    assert.deepEqual(
      (await listed(db, acme)).map(([report, , count]) => [report, count]),
      [['r-2', 1]],
    );
    await assert.rejects(
      db.query('UPDATE threatlint_private.finding_keys SET position = position'),
      /append_only/,
    );
  });

  it('Scenario: Given two people who publish the same findings at once, when both are done, then each counts', async t => {
    const { db, acme } = await project(t);
    await Promise.all([publish(db, ALICE, acme, 'r-1'), publish(db, BOB, acme, 'r-2')]);
    assert.ok((await listed(db, acme)).every(([, , count]) => count === 2));
  });

  it('Scenario: Given a project without 0006, when 0007 is applied, then it refuses and changes nothing', async t => {
    const db = await supabaseDatabase(t, { migrations: BEFORE.slice(0, 5), later: false });
    await assert.rejects(
      db.migrate('0007'),
      /Apply 0006_threatlint_organization_decisions.sql first/,
    );
    const [row] = await rowsOf(db, "SELECT to_regclass('threatlint_private.finding_keys') AS t");
    assert.equal(row.t, null);
  });

  it('Scenario: Given the tables of 0007, when a person reads one or their owner deletes or rewrites rows, then it is refused, and applying 0007 again takes a wrong grant back', async t => {
    const { db, acme } = await project(t);
    await publish(db, BOB, acme, 'r-1');
    for (const table of ['finding_keys', 'found_findings']) {
      await assert.rejects(
        runAs(db, personRole(ALICE), `SELECT * FROM threatlint_private.${table}`),
        /permission denied/,
      );
      await assert.rejects(
        db.query(`DELETE FROM threatlint_private.${table}`),
        /hard_delete_refused/,
      );
    }
    await assert.rejects(
      db.query('UPDATE threatlint_private.finding_keys SET position = position'),
      /append_only/,
    );
    await db.query('GRANT SELECT ON threatlint_private.found_findings TO authenticated');
    await db.migrate('0007');
    const [held] = await rowsOf(
      db,
      `SELECT has_table_privilege('authenticated', 'threatlint_private.found_findings', 'SELECT') AS held`,
    );
    assert.equal(held.held, false);
  });
});
