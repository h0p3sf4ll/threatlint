'use strict';

/**
 * The triage decisions of an organization: migration 0006
 * (deploy/supabase/migrations/0006_threatlint_organization_decisions.sql) over 0001 to 0005 on a real
 * PostgreSQL server, checked against deploy/supabase/organizations-contract.md, section 12. What a
 * decision answers, refuses and needs as evidence is in organizations-conformance.cjs, which runs on
 * this database too; here is what only the database shows: its entrances and grants, rows that never
 * change, decisions at the same moment, and the migration itself.
 *
 * Alice is Acme's administrator, Bob an analyst and Carol a viewer; Dave is Beta's administrator and a
 * stranger in Acme.
 *
 * Opt-in like shared-library-org-data-rls.test.cjs: skipped unless THREATLINT_TEST_DATABASE_URL names a
 * loopback server.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const model = require('../lib/data/library-model.cjs');
const { publishedReport } = require('./helpers/library-conformance.cjs');
const {
  supabaseDatabase,
  personRole,
  runAs,
  addGithubPerson,
  uploadAs,
  SKIP,
  GATEWAY_ROLE,
  ANON_ROLE,
} = require('./helpers/supabase-pg.cjs');

const MIGRATIONS = Object.freeze(['0001', '0002', '0003', '0004', '0005', '0006']);
const person = (n, githubId, login) =>
  Object.freeze({
    userId: `${String(n).repeat(8)}-${String(n).repeat(4)}-4${String(n).repeat(3)}-8${String(n).repeat(3)}-${String(n).repeat(12)}`,
    ...{ githubId, login, name: login, email: `${login}@example.com` },
  });
const ALICE = person(1, 1000001, 'alice');
const BOB = person(2, 1000002, 'bob');
const CAROL = person(3, 1000003, 'carol');
const DAVE = person(4, 1000004, 'dave');

const TABLES = Object.freeze([
  'finding_decision_basis',
  'finding_decision_citations',
  'finding_decision_evidence',
  'finding_decision_findings',
  'finding_decision_words',
  'finding_decisions',
]);
const TYPES = Object.freeze({
  ...{ p_org: 'text', p_after: 'text', p_report: 'text', p_name: 'text', p_login: 'text' },
  ...{ p_role: 'text', p_request: 'uuid', p_github_id: 'bigint' },
});

// ── Calls ────────────────────────────────────────────────────────────────────

/** public.threatlint_<name> as a person, each argument named as PostgREST passes it. */
async function desk(db, who, name, args = {}, prefix = '', params = []) {
  const typeOf = key => (name === 'publish_report' && key === 'p_report' ? 'jsonb' : TYPES[key]);
  const list = Object.keys(args).map(
    (key, n) => `${key} => $${params.length + n + 1}::${typeOf(key) ?? 'jsonb'}`,
  );
  const actor = params.length ? ['p_actor => $1::bigint'] : [];
  const values = Object.values(args).map(value =>
    value && typeof value === 'object' ? JSON.stringify(value) : value,
  );
  const { rows } = await runAs(
    db,
    who.userId ? personRole(who) : who,
    `SELECT public.threatlint_${prefix}${name}(${[...actor, ...list].join(', ')}) AS result`,
    [...params, ...values],
  );
  return rows[0].result;
}
/** public.threatlint_gw_<name> as the web gateway, for the person. */
const gate = (db, who, name, args) => desk(db, GATEWAY_ROLE, name, args, 'gw_', [who.githubId]);
const ENTRANCES = Object.freeze({ desktop: desk, gateway: gate });

const refusal = (state, code) => error => {
  assert.equal(error.code, state, error.message);
  assert.ok(String(error.message).startsWith(`${code}:`), `expected ${code}: ${error.message}`);
  return true;
};
const NOT_MEMBER = refusal('42501', 'not_member');
const FORBIDDEN = refusal('42501', 'forbidden');
const NOT_FOUND = refusal('P0001', 'not_found');
const CONFLICT = refusal('P0001', 'conflict');
const DENIED = error => (assert.equal(error.code, '42501', error.message), true);

const all = async (db, sql, params = []) => (await db.query(sql, params)).rows;
/** Everything 0006 keeps, and the change numbers, for "nothing changed". */
async function contents(db) {
  const kept = {};
  for (const table of [...TABLES, 'events', 'organization_changes'])
    kept[table] = await all(
      db,
      `SELECT to_jsonb(r)::text AS row FROM threatlint_private.${table} r ORDER BY 1`,
    );
  return kept;
}

// ── A project with decided findings ──────────────────────────────────────────

/** Waits until `most` calls wait for an advisory lock. */
async function waitFor(db, most) {
  const end = Date.now() + 2500;
  for (let waiting = 0; waiting < most;) {
    assert.ok(Date.now() < end, `${waiting} of ${most} decisions wait for the lock`);
    [{ waiting }] = await all(
      db,
      `SELECT count(*)::int AS waiting FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
    );
  }
}

const SIZE = 90;
/** The computer the reports are published from. */
const ORIGIN = 'aaaaaaaa-0000-4000-8000-0000000000a1';
const versionOf = text => crypto.createHash('sha256').update(text).digest('hex').slice(0, 24);

/** The person publishes report id, with the two findings of the shared fixture: its version. */
async function publish(db, who, org, id, more = {}) {
  const published = publishedReport({
    id,
    version: versionOf(`${id} ${JSON.stringify(more)}`),
    ...more,
  });
  const { findings, ...fields } = model.normalizePublishedReport(published);
  const { version } = published;
  await uploadAs(db, personRole(who), `${org}/${id}/${version}/report.md`, { size: SIZE });
  const sha256 = crypto.createHash('sha256').update(`${id}/${version}`).digest('hex');
  const sent = {
    ...{ ...fields, sourceKind: published.sourceKind, origin: ORIGIN },
    ...{
      formats: { md: true, pdf: false, docx: false },
      artifacts: { md: { sha256, size: SIZE } },
    },
  };
  await desk(db, who, 'publish_report', { p_org: org, p_report: sent, p_findings: findings });
  return version;
}

/** A project with Acme and Beta, and Bob's report r-1 in Acme: { db, acme, beta, version }. */
async function project(t, { later = true } = {}) {
  const db = await supabaseDatabase(t, { migrations: MIGRATIONS, later });
  for (const each of [ALICE, BOB, CAROL, DAVE]) {
    await addGithubPerson(db, each);
    await desk(db, each, 'sync_me');
  }
  const create = async (who, name) =>
    (await desk(db, who, 'create_organization', { p_name: name, p_request: crypto.randomUUID() }))
      .id;
  const acme = await create(ALICE, 'Acme');
  const beta = await create(DAVE, 'Beta');
  for (const [who, role] of [
    [BOB, 'analyst'],
    [CAROL, 'viewer'],
  ]) {
    const { githubId, login, name } = who;
    const member = { p_github_id: githubId, p_login: login, p_name: name, p_role: role };
    await desk(db, ALICE, 'add_member', { p_org: acme, ...member });
    await desk(db, who, 'accept_organization', { p_org: acme });
  }
  return { db, acme, beta, version: await publish(db, BOB, acme, 'r-1') };
}

const evidence = {
  ...{ path: 'src/pay.js', line: 12, reference: '', quote: 'authorize(user)', kind: 'code' },
  ...{ verified: true, method: 'read the source', refutes: null },
};
const decision = {
  ...{ disposition: 'TRUE POSITIVE', reason: 'The caller is never checked.', safeBehavior: '' },
  evidence: [evidence],
  basis: [{ claim: 'No check runs first.', evidence: [{ decision: null, position: 0 }] }],
};
/** The arguments that record a decision about finding 0 of r-1, last decided by `from`. */
const recording = (org, version, from = null) => ({
  p_org: org,
  p_findings: [{ report: 'r-1', version, position: 0, from }],
  p_decision: decision,
});
/** Every operation of 0006, with arguments that would do something. */
const operations = (org, version) => ({
  decisions: { p_org: org },
  report_decisions: { p_org: org, p_report: 'r-1' },
  record_decision: recording(org, version),
});

describe('Feature: the triage decisions of an organization (0006)', { skip: SKIP }, () => {
  describe('Rule: only the functions reach a decision, each for its own entrance', () => {
    for (const [entrance, act] of Object.entries(ENTRANCES))
      it(`Scenario: Given the ${entrance} entrance when each person calls each function then members read, an analyst decides, a viewer is refused, and a stranger learns nothing of Acme`, async t => {
        const { db, acme, beta, version } = await project(t);
        const before = await contents(db);
        await assert.rejects(
          act(db, CAROL, 'record_decision', recording(acme, version)),
          FORBIDDEN,
        );
        const nobody = `org_${'0'.repeat(32)}`;
        for (const name of Object.keys(operations(acme, version))) {
          const said = [];
          for (const org of [acme, nobody])
            await assert.rejects(act(db, DAVE, name, operations(org, version)[name]), error => {
              said.push(error.message);
              return NOT_MEMBER(error);
            });
          assert.equal(said[0], said[1], name);
        }
        // Acme's report named in his own organization is not there.
        await assert.rejects(act(db, DAVE, 'record_decision', recording(beta, version)), NOT_FOUND);
        assert.deepEqual(await contents(db), before);

        const { id, by } = await act(db, BOB, 'record_decision', recording(acme, version));
        assert.deepEqual(by, { githubId: BOB.githubId, login: 'bob' });
        for (const who of [ALICE, BOB, CAROL]) {
          const { change, reports } = await act(db, who, 'decisions', { p_org: acme });
          assert.equal(change, 1);
          assert.deepEqual(
            reports.flatMap(each => each.findings.map(finding => finding.decision)),
            [id],
          );
          const read = await act(db, who, 'report_decisions', operations(acme).report_decisions);
          assert.equal(read.decisions[0].reason, decision.reason);
        }
      });

    it('Scenario: Given the API roles when they reach for the tables, the private functions or each other’s entrance then permission is denied', async t => {
      const { db, acme, version } = await project(t);
      for (const who of [ANON_ROLE, personRole(ALICE), GATEWAY_ROLE]) {
        for (const table of TABLES)
          for (const sql of ['SELECT * FROM', 'DELETE FROM'])
            await assert.rejects(
              runAs(db, who, `${sql} threatlint_private.${table}`),
              DENIED,
              `${who.role} ${sql} ${table}`,
            );
        await assert.rejects(
          runAs(db, who, 'SELECT threatlint_private.op_decisions(1000001, $1, null)', [acme]),
          DENIED,
        );
      }
      for (const [name, args] of Object.entries(operations(acme, version))) {
        await assert.rejects(desk(db, ANON_ROLE, name, args), DENIED, name);
        await assert.rejects(desk(db, GATEWAY_ROLE, name, args), DENIED, name);
        await assert.rejects(desk(db, ALICE, name, args, 'gw_', [ALICE.githubId]), DENIED, name);
      }
    });
  });

  describe('Rule: of two decisions about one finding, the second starts from the first', () => {
    it('Scenario: Given two members who opened the same finding when both decide at the same moment then one is kept, and the other is told who decided', async t => {
      const { db, acme, version } = await project(t);
      const outcomes = await Promise.allSettled(
        [ALICE, BOB].map(who => desk(db, who, 'record_decision', recording(acme, version))),
      );
      assert.deepEqual(outcomes.map(({ status }) => status).sort(), ['fulfilled', 'rejected']);
      const { reason } = outcomes.find(({ status }) => status === 'rejected');
      CONFLICT(reason);
      const { value } = outcomes.find(({ status }) => status === 'fulfilled');
      assert.ok(reason.message.includes(`@${value.by.login} decided this`), reason.message);
      assert.equal((await contents(db)).finding_decisions.length, 1);
    });
  });

  describe('Rule: a decision counts only for exactly the same finding', () => {
    it('Scenario: Given two findings when any one column differs then they are the same only when it is their place in the report', async t => {
      const { db, acme, version } = await project(t);
      const columns = await all(
        db,
        `SELECT column_name AS name, data_type AS type FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'threatlint_findings'`,
      );
      const other = {
        ...{ text: 'other', integer: 7, boolean: null, jsonb: [{ path: 'other.js' }] },
        ...{ severity: 'INFO', confidence: 'THEORETICAL', version: 'f'.repeat(24) },
      };
      const same = [];
      for (const { name, type } of columns) {
        const [row] = await all(
          db,
          `SELECT threatlint_private.finding_words(f) = threatlint_private.finding_words(jsonb_populate_record(f, jsonb_build_object(
             $4::text, CASE WHEN $5 THEN to_jsonb(NOT (to_jsonb(f) ->> $4)::boolean) ELSE $6::jsonb END
           ))) AS same
           FROM public.threatlint_findings f
           WHERE f.org_id = $1 AND f.report_id = $2 AND f.version = $3 AND f.position = 0`,
          [
            ...[acme, 'r-1', version, name, type === 'boolean'],
            JSON.stringify(other[name] ?? other[type] ?? null),
          ],
        );
        if (row.same) same.push(name);
      }
      // The version is what a republish changes; located is computed from the location.
      assert.deepEqual(same.sort(), ['located', 'position', 'version']);
      // The digests of decided findings are kept: a migration that changes this one has to work them
      // out again, or the decisions made before it no longer apply.
      const [{ digest }] = await all(
        db,
        `SELECT encode(threatlint_private.finding_words(jsonb_populate_record(
           NULL::public.threatlint_findings, $1)), 'hex') AS digest`,
        [
          JSON.stringify({
            ...{ org_id: 'org', report_id: 'r-1', version: 'v', position: 0, finding_id: 'F-1' },
            ...{ title: 'Größe', severity: 'HIGH', unverified: false, body: 'a\nb' },
            evidence: [{ path: 'a.js', line: 1.5 }],
          }),
        ],
      );
      assert.equal(digest, '5b599eba0a8180e0d2a9c38504e2d2cc6e74938ce8cb873cc2603a1d72f09c82');
    });

    it('Scenario: Given decided findings when their decisions are read then no text of them is read again, and only the changed version’s own after a republish', async t => {
      const { db, acme, version } = await project(t);
      const { id } = await desk(db, ALICE, 'record_decision', recording(acme, version));
      const [{ source }] = await all(
        db,
        "SELECT pg_get_functiondef('threatlint_private.finding_words'::regproc) AS source",
      );
      const newest = async () => {
        const { reports } = await desk(db, CAROL, 'decisions', { p_org: acme });
        const read = await desk(db, CAROL, 'report_decisions', operations(acme).report_decisions);
        assert.deepEqual(
          read.decisions.map(each => each.id),
          reports.flatMap(each => each.findings.map(({ decision: last }) => last)),
        );
        return read.decisions.map(each => each.id);
      };
      const refuseToRead = () =>
        db.query(
          source.replace(/\$function\$[^]*\$function\$/, '$f$ SELECT (1 / 0)::text::bytea $f$'),
        );
      await refuseToRead();
      assert.deepEqual(await newest(), [id]);
      await db.query(source);
      await publish(db, BOB, acme, 'r-1', { title: 'Published again' });
      assert.deepEqual(await newest(), [id]);
      await refuseToRead();
      await assert.rejects(newest(), error => (assert.equal(error.code, '22012'), true));
    });
  });

  describe('Rule: the decisions of one place are those of its report there', () => {
    it('Scenario: Given a decided finding when the decisions of the organization or of a report are asked for then each says the same of it', async t => {
      const { db, acme, version } = await project(t);
      const { id } = await desk(db, ALICE, 'record_decision', recording(acme, version));
      const { reports } = await desk(db, CAROL, 'decisions', { p_org: acme });
      assert.deepEqual(
        reports.map(({ id: report, findings }) => [
          report,
          findings.map(({ position, decision: newest }) => [position, newest]),
        ]),
        [['r-1', [[0, id]]]],
      );
      for (const [report, isFound] of [
        ['r-1', true],
        ['r-2', false],
      ])
        assert.deepEqual(
          await all(
            db,
            `SELECT positions, decisions::integer[] AS decisions
             FROM threatlint_private.decided_findings($1, $2)`,
            [acme, report],
          ),
          isFound ? [{ positions: [0], decisions: [id] }] : [],
          report,
        );
    });
  });

  describe('Rule: a decision never changes and is never deleted', () => {
    it('Scenario: Given the project owner when rows are deleted, truncated or changed, or a decision is tied to a finding of another organization, then the database refuses, also as a replica', async t => {
      const { db, acme, beta, version } = await project(t);
      const { id } = await desk(db, ALICE, 'record_decision', recording(acme, version));
      await publish(db, DAVE, beta, 'r-2');
      const client = await db.pool.connect();
      try {
        for (const role of ['origin', 'replica']) {
          await client.query(`SET session_replication_role = ${role}`);
          for (const table of TABLES)
            for (const [sql, code] of [
              [`DELETE FROM threatlint_private.${table}`, 'hard_delete_refused'],
              [`TRUNCATE threatlint_private.${table} CASCADE`, 'hard_delete_refused'],
              [
                `UPDATE threatlint_private.${table} SET ${
                  { finding_decisions: 'reason = reason', finding_decision_words: 'words = words' }[
                    table
                  ] ?? 'decision_id = decision_id'
                }`,
                'append_only',
              ],
            ])
              await assert.rejects(client.query(sql), refusal('P0001', code), sql);
        }
      } finally {
        await client.query('RESET session_replication_role');
        client.release();
      }
      const [{ version: theirs }] = await all(
        db,
        'SELECT version FROM public.threatlint_reports WHERE org_id = $1',
        [beta],
      );
      for (const org of [acme, beta])
        await assert.rejects(
          db.query(
            `INSERT INTO threatlint_private.finding_decision_findings
               (decision_id, org_id, report_id, version, position) VALUES ($1, $2, 'r-2', $3, 0)`,
            [id, org, theirs],
          ),
          error => (assert.equal(error.code, '23503', error.message), true),
        );
    });
  });

  describe('Rule: however many decisions one person sends at once, the members can be changed', () => {
    it('Scenario: Given an analyst whose decisions wait for one another when an administrator makes them a viewer then that is done at once, and the decisions that waited are refused', async t => {
      const { db, acme, version } = await project(t);
      const holder = await db.pool.connect();
      try {
        await holder.query('BEGIN');
        await holder.query(
          "SELECT pg_advisory_xact_lock(hashtext('threatlint_decide'), hashtext($1))",
          [String(BOB.githubId)],
        );
        const sent = Promise.allSettled(
          [0, 1, 2].map(() => desk(db, BOB, 'record_decision', recording(acme, version))),
        );
        await waitFor(db, 3);
        await desk(db, ALICE, 'set_role', {
          ...{ p_org: acme, p_github_id: BOB.githubId, p_role: 'viewer' },
        });
        await holder.query('COMMIT');
        for (const { reason } of await sent) FORBIDDEN(reason);
      } finally {
        holder.release();
      }
      assert.equal((await contents(db)).finding_decisions.length, 0);
    });
  });

  describe('Rule: decisions take only the room that the limits give them', () => {
    const about = (org, id, version, from = null) => ({
      ...recording(org, version, from),
      p_findings: [{ report: id, version, position: 0, from }],
    });
    const limit = (db, column, bytes) =>
      db.query(`UPDATE threatlint_private.settings SET ${column} = $1`, [bytes]);

    for (const [of, column, lock] of [
      ['an organization', 'decision_bytes_per_org', 'threatlint_decisions'],
      ['a person in two organizations', 'decision_bytes_per_person', 'threatlint_decide'],
    ])
      it(`Scenario: Given room for one decision of ${of} when two are recorded at the same moment then they wait for each other and exactly one is kept`, async t => {
        const { db, acme, version } = await project(t);
        const second = { who: BOB, org: acme, id: 'r-2' };
        if (column.endsWith('person')) {
          const { id: org } = await desk(db, ALICE, 'create_organization', {
            ...{ p_name: 'Gamma', p_request: crypto.randomUUID() },
          });
          Object.assign(second, { who: ALICE, org });
        }
        second.version = await publish(db, second.who, second.org, second.id);
        await limit(db, column, 4000);
        const holder = await db.pool.connect();
        let outcomes;
        try {
          await holder.query('BEGIN');
          await holder.query('SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))', [
            ...[lock, column.endsWith('person') ? String(ALICE.githubId) : acme],
          ]);
          const both = Promise.allSettled([
            desk(db, ALICE, 'record_decision', about(acme, 'r-1', version)),
            desk(db, second.who, 'record_decision', about(second.org, second.id, second.version)),
          ]);
          await waitFor(db, 2);
          await holder.query('COMMIT');
          outcomes = await both;
        } finally {
          holder.release();
        }
        assert.deepEqual(outcomes.map(({ status }) => status).sort(), ['fulfilled', 'rejected']);
        assert.match(
          outcomes.find(({ status }) => status === 'rejected').reason.message,
          /^limit: .* reached 3\.9 KiB, the most /,
        );
        assert.equal((await contents(db)).finding_decisions.length, 1);
      });

    it('Scenario: Given one person who used up their share of a report when they decide again then they are refused, and the others go on until the report is full', async t => {
      const { db, acme, version } = await project(t);
      await limit(db, 'decision_bytes_per_report', 1000);
      await assert.rejects(
        desk(db, BOB, 'record_decision', about(acme, 'r-1', version)),
        /^error: limit: the decisions about this report reached 1000 bytes, /,
        'also the first decision',
      );
      await limit(db, 'decision_bytes_per_report', 12_000);
      const { id } = await desk(db, BOB, 'record_decision', about(acme, 'r-1', version));
      await assert.rejects(
        desk(db, BOB, 'record_decision', about(acme, 'r-1', version, id)),
        /^error: limit: your decisions about this report reached 3\.9 KiB, /,
      );
      const { id: next } = await desk(
        db,
        ALICE,
        'record_decision',
        about(acme, 'r-1', version, id),
      );
      await limit(db, 'decision_bytes_per_report', 8000);
      await assert.rejects(
        desk(db, ALICE, 'record_decision', about(acme, 'r-1', version, next)),
        /^error: limit: the decisions about this report reached 7\.8 KiB, /,
      );
    });

    it('Scenario: Given a decision with many claims and citations when it is recorded then it counts at least what it takes, stored and in an answer', async t => {
      const { db, acme, version } = await project(t);
      const cited = Array.from({ length: 100 }, (_, position) => ({ position }));
      const { id } = await desk(db, ALICE, 'record_decision', {
        ...recording(acme, version),
        p_decision: {
          ...decision,
          evidence: cited.map(({ position }) => ({ ...evidence, line: position + 1 })),
          basis: Array(30).fill({ claim: 'So it is.', evidence: cited }),
        },
      });
      const [{ bytes, answer, stored }] = await all(
        db,
        `SELECT d.bytes, octet_length(threatlint_private.decision_entry(d.id)::text) AS answer,
           (${TABLES.map(table => {
             const [ofThis] = [
               table === 'finding_decisions' && 'x.id = d.id',
               // The only decision there is.
               table === 'finding_decision_words' && 'true',
               'x.decision_id = d.id',
             ].filter(Boolean);
             return `(SELECT coalesce(sum(pg_column_size(x)), 0) FROM threatlint_private.${table} x WHERE ${ofThis})`;
           }).join(' + ')})::int AS stored
         FROM threatlint_private.finding_decisions d WHERE d.id = $1`,
        [id],
      );
      assert.ok(bytes >= answer && bytes >= 2 * stored, JSON.stringify({ bytes, answer, stored }));
    });
  });

  describe('Rule: 0006 builds on 0005 and can be applied again', () => {
    it('Scenario: Given a project with decisions and an owner’s limit when 0006 and 0005 are applied again then nothing changes, and 0004 refuses', async t => {
      const { db, acme, version } = await project(t, { later: false });
      await desk(db, ALICE, 'record_decision', recording(acme, version));
      await db.query(
        'UPDATE threatlint_private.settings SET decisions_per_org_per_day = 7, decision_bytes_per_org = 8000',
      );
      const before = await contents(db);
      for (const migration of ['0006', '0005', '0006']) await db.migrate(migration);
      assert.deepEqual(await contents(db), before);
      const [limits] = await all(
        db,
        'SELECT decisions_per_org_per_day AS n, decision_bytes_per_org::int AS bytes FROM threatlint_private.settings',
      );
      assert.deepEqual([limits.n, limits.bytes], [7, 8000]);
      await assert.rejects(db.migrate('0004'), /which builds on 0004/);
      assert.equal((await desk(db, CAROL, 'decisions', { p_org: acme })).reports.length, 1);
    });

    it('Scenario: Given decisions from before the digests were kept when 0006 is applied again then each decided finding has its digest, and the decisions still apply', async t => {
      const { db, acme, version } = await project(t);
      await desk(db, ALICE, 'record_decision', recording(acme, version));
      const before = await contents(db);
      await db.query('DROP TABLE threatlint_private.finding_decision_words CASCADE');
      await db.migrate('0006');
      assert.deepEqual(await contents(db), before);
      assert.equal((await desk(db, CAROL, 'decisions', { p_org: acme })).reports.length, 1);
      await publish(db, BOB, acme, 'r-2');
      await assert.rejects(
        db.query(
          `INSERT INTO threatlint_private.finding_decision_findings
             (decision_id, org_id, report_id, version, position)
           SELECT d.id, r.org_id, r.id, r.version, 0
           FROM threatlint_private.finding_decisions d, public.threatlint_reports r WHERE r.id = 'r-2'`,
        ),
        /finding_decision_findings_words_fkey/,
        'a decided finding without a digest',
      );
    });

    it('Scenario: Given a project without 0005 when 0006 is applied then it refuses and changes nothing', async t => {
      const db = await supabaseDatabase(t, { migrations: MIGRATIONS.slice(0, 4), later: false });
      await assert.rejects(db.migrate('0006'), /Apply 0005_threatlint_organization_data.sql first/);
      const [{ t: table }] = await all(
        db,
        "SELECT to_regclass('threatlint_private.finding_decisions') AS t",
      );
      assert.equal(table, null);
    });

    it('Scenario: Given a grant that should not be there when 0006 is applied again then its closing check takes it back or names it', async t => {
      const db = await supabaseDatabase(t, { migrations: MIGRATIONS });
      await db.query('GRANT EXECUTE ON FUNCTION public.threatlint_decisions(text, text) TO anon');
      await db.query('GRANT SELECT ON threatlint_private.finding_decisions TO authenticated');
      await db.migrate('0006');
      const [held] = await all(
        db,
        `SELECT has_function_privilege('anon', 'public.threatlint_decisions(text, text)', 'EXECUTE') AS fn,
          has_table_privilege('authenticated', 'threatlint_private.finding_decisions', 'SELECT') AS tbl`,
      );
      assert.deepEqual(held, { fn: false, tbl: false });
      // A function of 0005 is not 0006's to repair: it is named.
      await db.query(
        'GRANT EXECUTE ON FUNCTION threatlint_private.op_integrations(bigint, text) TO anon',
      );
      await assert.rejects(
        db.migrate('0006'),
        /anon must execute exactly its own functions.*op_integrations/,
      );
    });
  });
});
