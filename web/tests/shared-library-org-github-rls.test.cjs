'use strict';

/**
 * Access through a GitHub organization: migration 0008
 * (deploy/supabase/migrations/0008_threatlint_github_access.sql) over 0001 to 0007 on a real PostgreSQL
 * server, checked against deploy/supabase/organizations-contract.md, section 14. GitHub is never asked
 * here: the scenarios record its answers as the Edge Function threatlint-github does, as service_role.
 *
 * Alice is Acme's administrator, Bob an analyst and Carol a viewer, all lasting; Dave is Beta's
 * administrator and a stranger in Acme. Acme is linked to the GitHub organization acme-corp, whose
 * members are Octocat, Hubot and Mona.
 *
 * Opt-in like shared-library-org-data-rls.test.cjs: skipped unless THREATLINT_TEST_DATABASE_URL names a
 * loopback server.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createRecordCodec } = require('../lib/organization-records/codec.cjs');
const model = require('../lib/data/library-model.cjs');
const { publishedReport } = require('./helpers/library-conformance.cjs');
const {
  supabaseDatabase,
  personRole,
  transaction,
  runAs,
  asPerson,
  addGithubPerson,
  signInAgain,
  uploadAs,
  SKIP,
  GATEWAY_ROLE,
  ANON_ROLE,
} = require('./helpers/supabase-pg.cjs');

const BEFORE = Object.freeze(['0001', '0002', '0003', '0004', '0005', '0006', '0007']);
const MIGRATIONS = Object.freeze([...BEFORE, '0008']);
const person = (n, githubId, login) =>
  Object.freeze({
    userId: `${String(n).repeat(8)}-${String(n).repeat(4)}-4${String(n).repeat(3)}-8${String(n).repeat(3)}-${String(n).repeat(12)}`,
    ...{ githubId, login, name: login, email: `${login}@example.com` },
  });
const ALICE = person(1, 1000001, 'alice');
const BOB = person(2, 1000002, 'bob');
const CAROL = person(3, 1000003, 'carol');
const DAVE = person(4, 1000004, 'dave');
const OCTOCAT = person(5, 583231, 'octocat');
const HUBOT = person(6, 480938, 'hubot');
const MONA = person(7, 1000007, 'mona');
const PEOPLE = Object.freeze([ALICE, BOB, CAROL, DAVE, OCTOCAT, HUBOT, MONA]);

/** The project's App, and acme-corp with its installation of it. */
const APP = 424242;
const CORP = Object.freeze({ id: 9001, login: 'acme-corp', installation: 7001 });
const LABS = Object.freeze({ id: 9002, login: 'beta-labs', installation: 7002 });
const SERVICE_ROLE = Object.freeze({
  role: 'service_role',
  claims: Object.freeze({ role: 'service_role' }),
});

const TABLES = Object.freeze(['github_checks', 'github_links', 'github_scans']);
const TYPES = Object.freeze({
  ...{ p_org: 'text', p_id: 'text', p_name: 'text', p_login: 'text', p_role: 'text' },
  ...{ p_via: 'text', p_scope: 'text', p_purpose: 'text', p_request: 'uuid', p_link: 'uuid' },
  ...{ p_position: 'uuid', p_invitation: 'uuid', p_integration: 'uuid', p_revision: 'integer' },
  ...{ p_github_id: 'bigint', p_actor: 'bigint', p_app: 'bigint', p_github_org: 'bigint' },
  ...{ p_as_of: 'timestamptz', p_invited_at: 'timestamptz', p_done: 'boolean' },
});

// ── Calls ────────────────────────────────────────────────────────────────────

const statement = (name, args) => {
  const typeOf = key =>
    name === 'svc_github_connect' && key === 'p_installation' ? 'bigint' : (TYPES[key] ?? 'jsonb');
  const list = Object.keys(args).map((key, n) => `${key} => $${n + 1}::${typeOf(key)}`);
  return [
    `SELECT public.threatlint_${name}(${list.join(', ')}) AS result`,
    Object.values(args).map(value =>
      value && typeof value === 'object' ? JSON.stringify(value) : value,
    ),
  ];
};
/** public.threatlint_<name> as a person or a role, each argument named as PostgREST passes it. */
async function desk(db, who, name, args = {}) {
  const { rows } = await runAs(db, who.userId ? personRole(who) : who, ...statement(name, args));
  return rows[0].result;
}
/** public.threatlint_gw_<name> as the web gateway, for the person. */
const gate = (db, who, name, args) =>
  desk(db, GATEWAY_ROLE, `gw_${name}`, { p_actor: who.githubId, ...args });
const ENTRANCES = Object.freeze({ desktop: desk, gateway: gate });
/** public.threatlint_svc_github_<name> as the Edge Function. */
const service = (db, name, args) => desk(db, SERVICE_ROLE, `svc_github_${name}`, args);

const refusal = (state, code) => error => {
  assert.equal(error.code, state, error.message);
  assert.ok(String(error.message).startsWith(`${code}:`), `expected ${code}: ${error.message}`);
  return true;
};
const NOT_MEMBER = refusal('42501', 'not_member');
const NOT_ACCEPTED = refusal('42501', 'not_accepted');
const FORBIDDEN = refusal('42501', 'forbidden');
const INVALID = refusal('P0001', 'invalid');
const NOT_FOUND = refusal('P0001', 'not_found');
const CONFLICT = refusal('P0001', 'conflict');
const LIMIT = refusal('P0001', 'limit');
const LAST_ADMIN = refusal('P0001', 'last_admin');
const SUSPENDED = refusal('P0001', 'suspended');
const DENIED = error => (assert.match(error.message, /permission denied/), true);

const all = async (db, sql, params = []) => (await db.query(sql, params)).rows;
const one = async (db, sql, params = []) => (await all(db, sql, params))[0] ?? null;
const configure = (db, column, value) =>
  db.query(`UPDATE threatlint_private.settings SET ${column} = $1`, [value]);
/** Everything this database keeps of organizations, for "nothing changed". */
async function contents(db, tables) {
  const names =
    tables ??
    (
      await all(
        db,
        `SELECT tablename AS name FROM pg_tables WHERE schemaname = 'threatlint_private'
         AND tablename <> 'schema_version' ORDER BY 1`,
      )
    ).map(({ name }) => name);
  const kept = {};
  for (const name of names)
    kept[name] = await all(
      db,
      `SELECT to_jsonb(r)::text AS row FROM threatlint_private.${name} r ORDER BY 1`,
    );
  return kept;
}
/** The memberships the person has or had in org, oldest first. */
const membershipsOf = (db, org, who) =>
  all(
    db,
    `SELECT role, via, accepted_at IS NOT NULL AS accepted, end_reason AS ended, ended_by::int AS by
     FROM threatlint_private.memberships WHERE org_id = $1 AND github_id = $2
     ORDER BY added_at, ended_at NULLS LAST`,
    [org, who.githubId],
  );
/** The current membership, in short: 'administrator github_organization', or null. */
const standing = async (db, org, who) => {
  const current = (await membershipsOf(db, org, who)).find(({ ended }) => !ended);
  return current ? `${current.role} ${current.via}` : null;
};
const eventsOf = (db, kinds) =>
  all(
    db,
    `SELECT kind, actor::int, subject_github_id::int AS subject, role, reason
     FROM threatlint_private.events WHERE kind = ANY ($1) ORDER BY id`,
    [kinds],
  );
const membersNumber = async (db, org) =>
  (await desk(db, ALICE, 'organization_state', { p_org: org })).changes.members;

// ── GitHub's answers ─────────────────────────────────────────────────────────

const yes = who => ({ githubId: who.githubId, login: who.login, member: true });
const no = who => ({ githubId: who.githubId, login: who.login, member: false });
const silent = who => ({ githubId: who.githubId, login: null, member: null });
const now = async db => (await one(db, 'SELECT now()::text AS at')).at;
const ago = async (db, interval) =>
  (await one(db, 'SELECT (now() - $1::interval)::text AS at', [interval])).at;
const recording = (link, checks, { state = 'active', at, app = APP, ...more } = {}) => ({
  ...{ p_link: link, p_app: app, p_as_of: at, p_checks: checks },
  p_installation: state && {
    state,
    login: state === 'gone' ? null : CORP.login,
    refused: false,
    ...more,
  },
});
/** GitHub answered this about the link just now, or at options.at. */
const record = async (db, link, checks = [], options = {}) =>
  service(db, 'record', recording(link, checks, { ...options, at: options.at ?? (await now(db)) }));
/** What a record call changes nothing of. */
const NOTHING = Object.freeze({ joined: [], ended: [], refused: [], busy: false });

const connecting = (who, org, github = CORP, role = 'administrator') => ({
  ...{ p_actor: who.githubId, p_org: org, p_app: APP, p_installation: github.installation },
  ...{ p_github_org: github.id, p_login: github.login, p_role: role },
});
const connect = (db, ...args) => service(db, 'connect', connecting(...args));
const linkOf = async (db, org) =>
  (
    await one(
      db,
      'SELECT id FROM threatlint_private.github_links WHERE org_id = $1 AND ended_at IS NULL',
      [org],
    )
  )?.id ?? null;

/** Moves everything known about the people of the links back by interval, as if that time had passed. */
const later = (db, interval) =>
  db.query(
    `WITH checks AS (
       UPDATE threatlint_private.github_checks SET checked_at = checked_at - $1::interval,
         unanswered_at = unanswered_at - $1::interval, asked_at = asked_at - $1::interval
     ), scans AS (
       UPDATE threatlint_private.github_scans SET started_at = started_at - $1::interval,
         scanned_at = scanned_at - $1::interval, handed_at = handed_at - $1::interval,
         moved_at = moved_at - $1::interval, connect_at = connect_at - $1::interval,
         connect_hour_at = connect_hour_at - $1::interval
     )
     UPDATE threatlint_private.github_links SET looked_at = looked_at - $1::interval,
       linked_at = linked_at - $1::interval`,
    [interval],
  );

// ── A linked project ─────────────────────────────────────────────────────────

const pinning = (org, { githubId, login, name }, role) => ({
  ...{ p_org: org, p_github_id: githubId, p_login: login, p_name: name, p_role: role },
});
async function addLasting(db, org, who, role, by = ALICE) {
  await desk(db, by, 'add_member', pinning(org, who, role));
  await desk(db, who, 'accept_organization', { p_org: org });
}
const createOrganization = async (db, who, name) =>
  (await desk(db, who, 'create_organization', { p_name: name, p_request: crypto.randomUUID() })).id;

/** Acme with Alice, Bob and Carol, and Dave's Beta: { db, acme, beta }. */
async function unlinked(t, options = { migrations: MIGRATIONS }) {
  const db = await supabaseDatabase(t, options);
  for (const each of PEOPLE) await addGithubPerson(db, each);
  for (const each of [ALICE, BOB, CAROL, DAVE]) await desk(db, each, 'sync_me');
  const acme = await createOrganization(db, ALICE, 'Acme');
  const beta = await createOrganization(db, DAVE, 'Beta');
  await addLasting(db, acme, BOB, 'analyst');
  await addLasting(db, acme, CAROL, 'viewer');
  return { db, acme, beta };
}

/** The same with Acme linked, and the people of `joined` in it: { db, acme, beta, link }. */
async function linked(t, { joined = [OCTOCAT], role, later = true } = {}) {
  const project = await unlinked(t, { migrations: MIGRATIONS, later });
  const { db, acme } = project;
  await connect(db, ALICE, acme, CORP, role);
  const link = await linkOf(db, acme);
  if (joined.length) {
    const { joined: ids } = await record(db, link, joined.map(yes));
    assert.equal(ids.length, joined.length);
    for (const each of joined) await desk(db, each, 'sync_me');
  }
  return { ...project, link };
}

const SIZE = 90;
/** The person publishes report r-1: the name of its file. */
async function publish(db, who, org) {
  const published = publishedReport({ id: 'r-1', version: 'a'.repeat(24) });
  const { findings, ...fields } = model.normalizePublishedReport(published);
  const file = `${org}/r-1/${published.version}/report.md`;
  await uploadAs(db, personRole(who), file, { size: SIZE });
  await desk(db, who, 'publish_report', {
    p_org: org,
    p_report: {
      ...{ ...fields, sourceKind: published.sourceKind },
      origin: 'aaaaaaaa-0000-4000-8000-0000000000a1',
      formats: { md: true, pdf: false, docx: false },
      artifacts: { md: { sha256: 'b'.repeat(64), size: SIZE } },
    },
    p_findings: findings,
  });
  return file;
}

/** Waits until a call waits for a lock that the transaction of pid holds. */
async function waitForBlocked(db, pid) {
  const end = Date.now() + 2500;
  for (let blocked = 0; !blocked;) {
    assert.ok(Date.now() < end, 'a call waits for the lock');
    ({ blocked } = await one(
      db,
      'SELECT count(*)::int AS blocked FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid))',
      [pid],
    ));
  }
}
/**
 * first runs and stays open; second then runs on another connection and waits for it; first commits.
 * Each is [who, name, args]. Resolves to the outcome of second.
 */
async function inTurn(db, first, second) {
  const open = await transaction(db, first[0].userId ? personRole(first[0]) : first[0]);
  try {
    await open.client.query(...statement(first[1], first[2]));
    const waiting = Promise.allSettled([desk(db, ...second)]);
    await waitForBlocked(db, open.pid);
    await open.end(true);
    return (await waiting)[0];
  } finally {
    await open.end(false);
  }
}

/** Whether the person has access to org by every way in, and what the sync answers of it. */
async function access(db, org, file, who) {
  const allowed = async run => {
    try {
      await run();
      return true;
    } catch (error) {
      assert.equal(error.code, '42501', error.message);
      return false;
    }
  };
  const rows = async (sql, params) => (await asPerson(db, who, sql, params)).rows.length > 0;
  const synced = await desk(db, who, 'sync_me');
  const ways = {
    desktop: await allowed(() => desk(db, who, 'organization_state', { p_org: org })),
    gateway: await allowed(() => gate(db, who, 'organization_state', { p_org: org })),
    membership: (await gate(db, who, 'membership', { p_org: org })) !== null,
    open: await allowed(() => desk(db, who, 'open_organization', { p_org: org })),
    table: await rows('SELECT 1 FROM public.threatlint_reports WHERE org_id = $1', [org]),
    findings: await rows('SELECT 1 FROM public.threatlint_findings WHERE org_id = $1', [org]),
    file: await rows('SELECT 1 FROM storage.objects WHERE name = $1', [file]),
    upload: await allowed(() =>
      uploadAs(db, personRole(who), `${org}/${crypto.randomUUID()}/${'c'.repeat(24)}/report.md`),
    ),
    listed: synced.organizations.some(({ id }) => id === org),
  };
  const answers = new Set(Object.values(ways));
  assert.equal(answers.size, 1, JSON.stringify(ways));
  return {
    access: ways.desktop,
    paused: synced.paused,
    last: (await desk(db, who, 'sync_me')).lastOrgId,
  };
}

describe('Feature: access through a GitHub organization (0008)', { skip: SKIP }, () => {
  describe('Rule: each function has its own entrance, and nobody reaches a table', () => {
    it('Scenario: Given the API roles when they reach for the tables, the private functions or the service’s entrance then permission is denied, and a stray grant opens it to nobody else', async t => {
      const { db, acme, link } = await linked(t);
      const at = await now(db);
      const calls = {
        candidates: { p_actor: ALICE.githubId, p_scope: 'mine' },
        scanned: { p_actor: ALICE.githubId, p_position: null, p_done: true },
        record: recording(link, [yes(DAVE)], { at }),
        connect: connecting(DAVE, acme, LABS),
      };
      const others = [ANON_ROLE, personRole(DAVE), GATEWAY_ROLE];
      const refused = async expected => {
        for (const who of others)
          for (const [name, args] of Object.entries(calls))
            await assert.rejects(desk(db, who, `svc_github_${name}`, args), expected, name);
      };
      for (const who of [...others, SERVICE_ROLE]) {
        for (const table of TABLES)
          for (const sql of ['SELECT * FROM', 'DELETE FROM'])
            await assert.rejects(runAs(db, who, `${sql} threatlint_private.${table}`), DENIED);
        await assert.rejects(
          runAs(db, who, 'SELECT threatlint_private.op_github_candidates(1000001, $1)', ['all']),
          DENIED,
        );
        if (who.role !== 'authenticated')
          await assert.rejects(desk(db, who, 'github_link', { p_org: acme }), DENIED);
      }
      await refused(DENIED);
      await db.query(
        `DO $$ DECLARE f text; BEGIN
           FOR f IN SELECT p.oid::regprocedure::text FROM pg_proc p
             WHERE p.proname LIKE 'threatlint\\_svc\\_%' LOOP
             EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO anon, authenticated, threatlint_gateway', f);
           END LOOP;
         END $$`,
      );
      await refused(FORBIDDEN);
      assert.equal(await standing(db, acme, DAVE), null);
      await record(db, link, [yes(HUBOT)]);
      assert.equal(await standing(db, acme, HUBOT), 'administrator github_organization');
    });

    it('Scenario: Given a row of a link when the project owner deletes it then it is refused', async t => {
      const { db } = await linked(t);
      await desk(db, ALICE, 'github_caller').then(answer =>
        assert.deepEqual(answer, { githubId: ALICE.githubId }),
      );
      await service(db, 'candidates', { p_actor: DAVE.githubId, p_scope: 'all' });
      for (const table of TABLES)
        for (const sql of ['DELETE FROM', 'TRUNCATE'])
          await assert.rejects(
            db.query(`${sql} threatlint_private.${table}${sql === 'TRUNCATE' ? ' CASCADE' : ''}`),
            refusal('P0001', 'hard_delete_refused'),
            `${sql} ${table}`,
          );
    });

    it('Scenario: Given a linked organization when each person reads the link and tries to change it then members read it, and only a lasting administrator changes it', async t => {
      const { db, acme, link } = await linked(t);
      await record(db, link, [silent(OCTOCAT)], { refused: true });
      const read = who => desk(db, who, 'github_link', { p_org: acme });
      const { link: shown, mayChange } = await read(ALICE);
      const { linkedAt, refusedSince, ...rest } = shown;
      assert.ok(Date.parse(linkedAt) && Date.parse(refusedSince) && mayChange);
      assert.deepEqual(rest, {
        githubOrganization: { id: CORP.id, login: CORP.login },
        defaultRole: 'administrator',
        linkedBy: { githubId: ALICE.githubId, login: 'alice' },
        suspended: false,
      });
      assert.deepEqual(await read(OCTOCAT), { link: shown, mayChange: false });
      assert.deepEqual(await read(CAROL), {
        link: { ...shown, refusedSince: null },
        mayChange: false,
      });
      await assert.rejects(read(DAVE), NOT_MEMBER);

      const changes = {
        set_github_role: { p_org: acme, p_role: 'viewer' },
        unlink_github: { p_org: acme },
        github_caller: { p_org: acme },
      };
      const before = await contents(db);
      for (const [name, args] of Object.entries(changes)) {
        for (const who of [OCTOCAT, BOB, CAROL])
          await assert.rejects(desk(db, who, name, args), FORBIDDEN, `${who.login} ${name}`);
        await assert.rejects(desk(db, DAVE, name, args), NOT_MEMBER, name);
      }
      await assert.rejects(
        desk(db, ALICE, 'set_github_role', { p_org: acme, p_role: 'owner' }),
        INVALID,
      );
      assert.deepEqual(await contents(db), before);

      for (let n = 0; n < 2; n += 1) {
        const changed = await desk(db, ALICE, 'set_github_role', changes.set_github_role);
        assert.equal(changed.link.defaultRole, 'viewer');
      }
      assert.deepEqual(await eventsOf(db, ['github_role_set']), [
        {
          ...{ kind: 'github_role_set', actor: ALICE.githubId, subject: null },
          ...{ role: 'viewer', reason: 'administrator' },
        },
      ]);
      // The next answer of GitHub that is one clears the note.
      await record(db, link, [yes(OCTOCAT)]);
      assert.equal((await read(ALICE)).link.refusedSince, null);
      assert.deepEqual(await desk(db, ALICE, 'unlink_github', { p_org: acme }), {
        link: null,
        mayChange: true,
      });
      for (const name of ['unlink_github', 'set_github_role'])
        await assert.rejects(desk(db, ALICE, name, changes[name]), NOT_FOUND, name);
    });
  });

  describe('Rule: a member of the GitHub organization gets in without an invitation', () => {
    it('Scenario: Given a linked organization when GitHub answers about people then who is a member joins with the link’s role, and nobody else leaves a trace', async t => {
      const { db, acme, link } = await linked(t, { joined: [], role: 'analyst' });
      const number = await membersNumber(db, acme);
      const answer = await record(db, link, [yes(OCTOCAT), no(DAVE), silent(HUBOT)]);
      assert.deepEqual(answer, { ...NOTHING, joined: [OCTOCAT.githubId] });
      assert.ok((await membersNumber(db, acme)) > number);
      assert.deepEqual(await eventsOf(db, ['member_joined']), [
        {
          ...{ kind: 'member_joined', actor: OCTOCAT.githubId, subject: OCTOCAT.githubId },
          ...{ role: 'analyst', reason: null },
        },
      ]);
      const { organizations, paused, lastOrgId } = await desk(db, OCTOCAT, 'sync_me');
      const [entry] = organizations;
      assert.deepEqual(
        [entry.id, entry.role, entry.accepted, entry.via, entry.lasting, entry.addedBy],
        [acme, 'analyst', true, 'github_organization', false, null],
      );
      assert.deepEqual([paused, lastOrgId], [[], null]);
      const [own] = (await desk(db, ALICE, 'sync_me')).organizations;
      assert.deepEqual([own.via, own.lasting], ['creator', true]);
      const { members } = await desk(db, ALICE, 'members', { p_org: acme });
      const shown = members.find(({ githubId }) => githubId === OCTOCAT.githubId);
      assert.deepEqual([shown.login, shown.accepted, shown.paused], ['octocat', true, false]);
      assert.deepEqual(
        await all(db, 'SELECT github_id::int AS id FROM threatlint_private.github_checks'),
        [{ id: OCTOCAT.githubId }],
      );
      // Confirming writes no event and moves no number.
      const before = await contents(db, ['events', 'memberships', 'organization_changes']);
      assert.deepEqual(await record(db, link, [yes(OCTOCAT)]), NOTHING);
      assert.deepEqual(
        await contents(db, ['events', 'memberships', 'organization_changes']),
        before,
      );
    });

    it('Scenario: Given lasting members, one not accepted yet, when GitHub says yes or no about them then nothing of theirs changes', async t => {
      const { db, acme, link } = await linked(t, { joined: [] });
      await desk(db, ALICE, 'add_member', pinning(acme, HUBOT, 'viewer'));
      const before = await contents(db, ['memberships', 'events', 'github_checks', 'people']);
      for (const answer of [yes, no, silent])
        assert.deepEqual(await record(db, link, [BOB, CAROL, HUBOT].map(answer)), NOTHING);
      assert.deepEqual(
        await contents(db, ['memberships', 'events', 'github_checks', 'people']),
        before,
      );
      await assert.rejects(desk(db, HUBOT, 'organization_state', { p_org: acme }), NOT_ACCEPTED);
    });

    const keptOut = {
      'was removed': async (db, org) =>
        desk(db, ALICE, 'remove_member', { p_org: org, p_github_id: OCTOCAT.githubId }),
      left: async (db, org) => desk(db, OCTOCAT, 'leave_organization', { p_org: org }),
      'declined a lasting membership': async (db, org, link) => {
        await record(db, link, [no(OCTOCAT)]);
        await desk(db, ALICE, 'add_member', pinning(org, OCTOCAT, 'viewer'));
        await desk(db, OCTOCAT, 'decline_organization', { p_org: org });
      },
      'was removed as a lasting member': async (db, org) => {
        await desk(db, ALICE, 'add_member', pinning(org, OCTOCAT, 'viewer'));
        await desk(db, ALICE, 'remove_member', { p_org: org, p_github_id: OCTOCAT.githubId });
      },
    };
    for (const [how, end] of Object.entries(keptOut))
      it(`Scenario: Given someone who ${how} when GitHub still says they are a member then they stay out, whatever came after, until an administrator adds them`, async t => {
        const { db, acme, link } = await linked(t);
        await end(db, acme, link);
        assert.deepEqual(await record(db, link, [yes(OCTOCAT)]), NOTHING);
        // An invitation that was taken back later does not let them in again.
        await signInAgain(db, OCTOCAT);
        await desk(db, ALICE, 'invite', { p_org: acme, p_login: 'octocat', p_role: 'viewer' });
        await signInAgain(db, OCTOCAT);
        await desk(db, OCTOCAT, 'sync_me');
        const { id } = await one(
          db,
          `SELECT invitation_id AS id FROM threatlint_private.memberships
           WHERE github_id = $1 AND ended_at IS NULL`,
          [OCTOCAT.githubId],
        );
        await desk(db, ALICE, 'revoke_invitation', { p_org: acme, p_invitation: id });
        assert.deepEqual(await record(db, link, [yes(OCTOCAT)]), NOTHING);
        assert.equal(await standing(db, acme, OCTOCAT), null);
        const { links } = await service(db, 'candidates', {
          ...{ p_actor: OCTOCAT.githubId, p_scope: 'all' },
        });
        assert.deepEqual(links, [], 'they are not asked about either');
        await addLasting(db, acme, OCTOCAT, 'analyst');
        assert.equal(await standing(db, acme, OCTOCAT), 'analyst github_account');
      });

    it('Scenario: Given a role an administrator set when the person leaves GitHub and comes back then they have that role again, not the link’s', async t => {
      const { db, acme, link } = await linked(t, { joined: [OCTOCAT, HUBOT] });
      for (const role of ['viewer', 'analyst'])
        await desk(db, ALICE, 'set_role', {
          ...{ p_org: acme, p_github_id: OCTOCAT.githubId, p_role: role },
        });
      const { ended } = await record(db, link, [no(OCTOCAT), no(HUBOT)]);
      assert.deepEqual(ended, [HUBOT.githubId, OCTOCAT.githubId]);
      await record(db, link, [yes(OCTOCAT), yes(HUBOT)]);
      assert.equal(await standing(db, acme, OCTOCAT), 'analyst github_organization');
      assert.equal(await standing(db, acme, HUBOT), 'administrator github_organization');
    });

    it('Scenario: Given an organization with one place left, or a day with one new person left, when several join then only who does not fit is refused', async t => {
      const { db, acme, link } = await linked(t, { joined: [] });
      const three = [HUBOT, OCTOCAT, MONA].map(yes);
      await configure(db, 'members_per_org', 4);
      assert.deepEqual(await record(db, link, three), {
        ...{ joined: [HUBOT.githubId], ended: [], busy: false },
        refused: [OCTOCAT, MONA].map(({ githubId }) => ({ githubId, reason: 'full' })),
      });
      await configure(db, 'members_per_org', 500);
      const { n } = await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.people');
      await configure(db, 'daily_new_people', n + 1);
      assert.deepEqual(await record(db, link, three), {
        ...{ joined: [OCTOCAT.githubId], ended: [], busy: false },
        refused: [{ githubId: MONA.githubId, reason: 'limit' }],
      });
      assert.equal(await standing(db, acme, MONA), null);
    });
  });

  describe('Rule: an invitation comes before joining, and makes an automatic member a lasting one', () => {
    it('Scenario: Given an open invitation when GitHub says the person is a member then they do not join, and accept or decline as always', async t => {
      const { db, acme, link } = await linked(t, { joined: [] });
      const invite = { p_org: acme, p_login: 'octocat', p_role: 'viewer' };
      await desk(db, ALICE, 'invite', invite);
      const waits = { ...NOTHING, refused: [{ githubId: OCTOCAT.githubId, reason: 'invited' }] };
      assert.deepEqual(await record(db, link, [yes(OCTOCAT)]), waits);
      await signInAgain(db, OCTOCAT);
      const [entry] = (await desk(db, OCTOCAT, 'sync_me')).organizations;
      assert.deepEqual([entry.role, entry.accepted, entry.lasting], ['viewer', false, true]);
      // Under another login, or expired, it stands in nobody's way.
      await desk(db, ALICE, 'invite', { ...invite, p_login: 'hubot' });
      await db.query(
        "UPDATE threatlint_private.invitations SET expires_at = now() - interval '1 second' WHERE login = 'hubot'",
      );
      assert.deepEqual((await record(db, link, [yes(HUBOT)])).joined, [HUBOT.githubId]);
    });

    for (const [entrance, act] of Object.entries(ENTRANCES))
      it(`Scenario: Given the ${entrance} entrance when an administrator adds an automatic member then the membership is lasting and accepted, with the chosen role, also in a full organization`, async t => {
        const { db, acme, link } = await linked(t, { joined: [OCTOCAT, HUBOT] });
        await desk(db, OCTOCAT, 'open_organization', { p_org: acme });
        await desk(db, OCTOCAT, 'invite', { p_org: acme, p_login: 'mona', p_role: 'viewer' });
        await configure(db, 'members_per_org', 5);
        const added = await act(db, ALICE, 'add_member', pinning(acme, OCTOCAT, 'administrator'));
        assert.deepEqual(
          [added.accepted, added.role, added.via, added.paused, added.addedBy.login],
          [true, 'administrator', 'github_account', false, 'alice'],
        );
        assert.deepEqual(await membershipsOf(db, acme, OCTOCAT), [
          {
            ...{ role: 'administrator', via: 'github_organization', accepted: true },
            ...{ ended: 'github', by: null },
          },
          {
            ...{ role: 'administrator', via: 'github_account', accepted: true },
            ...{ ended: null, by: null },
          },
        ]);
        const [entry] = (await desk(db, OCTOCAT, 'sync_me')).organizations;
        assert.deepEqual([entry.lasting, entry.opened], [true, true]);
        assert.equal((await desk(db, OCTOCAT, 'sync_me')).lastOrgId, acme);
        const [left] = await eventsOf(db, ['member_left_github']);
        assert.deepEqual([left.actor, left.reason], [ALICE.githubId, null]);
        assert.deepEqual(
          (await desk(db, ALICE, 'members', { p_org: acme })).invitations,
          [],
          'what they had granted is dropped',
        );
        // GitHub has no say any more, and the new administrator may do everything.
        await configure(db, 'members_per_org', 500);
        assert.deepEqual(await record(db, link, [no(OCTOCAT)]), NOTHING);
        await act(db, OCTOCAT, 'add_member', pinning(acme, HUBOT, 'administrator'));
        await assert.rejects(
          act(db, OCTOCAT, 'add_member', pinning(acme, HUBOT, 'viewer')),
          CONFLICT,
        );
      });

    it('Scenario: Given an automatic member with an invitation when they sign in then an administrator’s makes them lasting at once, and their own does not', async t => {
      const { db, acme, link } = await linked(t, { joined: [OCTOCAT, HUBOT] });
      await assert.rejects(
        desk(db, OCTOCAT, 'add_member', pinning(acme, OCTOCAT, 'analyst')),
        CONFLICT,
      );
      await desk(db, OCTOCAT, 'invite', { p_org: acme, p_login: 'octocat', p_role: 'analyst' });
      await desk(db, ALICE, 'invite', { p_org: acme, p_login: 'hubot', p_role: 'analyst' });
      await later(db, '3 hours');
      for (const who of [OCTOCAT, HUBOT]) {
        await signInAgain(db, who);
        await desk(db, who, 'sync_me');
      }
      assert.equal(await standing(db, acme, OCTOCAT), 'administrator github_organization');
      assert.equal(await standing(db, acme, HUBOT), 'analyst github_login');
      await desk(db, HUBOT, 'organization_state', { p_org: acme });
      assert.deepEqual(
        await all(db, 'SELECT DISTINCT status FROM threatlint_private.invitations'),
        [{ status: 'used' }],
      );
      assert.deepEqual((await record(db, link, [no(OCTOCAT), no(HUBOT)])).ended, [
        OCTOCAT.githubId,
      ]);
    });
  });

  describe('Rule: an automatic membership counts only while GitHub confirms it', () => {
    /** Since when GitHub last said yes, since when it was last asked in vain, and whether that counts. */
    const TIMES = [
      ['59 minutes', null, true],
      ['61 minutes', null, false],
      ['23 hours', '59 minutes', true],
      ['23 hours', '61 minutes', false],
      ['25 hours', '1 minute', false],
      ['61 minutes', '62 minutes', false],
    ];
    it('Scenario: Given GitHub’s last answer and the last question without one when they grow old then the membership pauses after an hour, and after 24 while GitHub does not answer', async t => {
      const { db, acme } = await linked(t);
      for (const [checked, unanswered, counts] of TIMES) {
        await db.query(
          `UPDATE threatlint_private.github_checks SET checked_at = now() - $1::interval,
             unanswered_at = now() - $2::interval`,
          [checked, unanswered],
        );
        const { paused, organizations } = await desk(db, OCTOCAT, 'sync_me');
        assert.deepEqual(
          [organizations.length, paused],
          counts ? [1, []] : [0, [{ id: acme, name: 'Acme' }]],
          `${checked}, ${unanswered}`,
        );
      }
    });

    it('Scenario: Given an automatic member when their membership is paused, over or confirmed again then every way in closes and opens together, and only a pause is called one', async t => {
      const { db, acme, link } = await linked(t);
      const file = await publish(db, BOB, acme);
      const pause = [{ id: acme, name: 'Acme' }];
      const see = () => access(db, acme, file, OCTOCAT);
      assert.deepEqual(await see(), { access: true, paused: [], last: acme });
      await later(db, '2 hours');
      assert.deepEqual(await see(), { access: false, paused: pause, last: null });
      const nobody = `org_${'0'.repeat(32)}`;
      const said = await Promise.all(
        [acme, nobody].map(org =>
          desk(db, OCTOCAT, 'organization_state', { p_org: org }).catch(error => error.message),
        ),
      );
      assert.equal(said[0], said[1], 'refused as a stranger is');
      const listed = async who =>
        (await desk(db, who, 'members', { p_org: acme })).members.map(each => each.paused);
      assert.deepEqual((await listed(ALICE)).filter(Boolean), [true]);
      assert.deepEqual(new Set(await listed(CAROL)), new Set([null]));
      const { theirs } = await one(
        db,
        'SELECT threatlint_private.cannot_delete_in($1, $2) AS theirs',
        [OCTOCAT.githubId, acme],
      );
      assert.equal(theirs, true, 'what they published counts as the organization’s');
      // Handed out, and the check cut short: nothing was answered, so nothing changes.
      await service(db, 'candidates', { p_actor: OCTOCAT.githubId, p_scope: 'mine' });
      assert.equal((await see()).access, false);
      // Asked, and GitHub did not answer: the answer of two hours ago is good for a day.
      assert.deepEqual(await record(db, link, [silent(OCTOCAT)], { state: null }), NOTHING);
      assert.deepEqual(await see(), { access: true, paused: [], last: acme });
      await later(db, '2 hours');
      assert.equal((await see()).access, false);
      assert.deepEqual(await record(db, link, [yes(OCTOCAT)]), NOTHING);
      assert.deepEqual(await see(), { access: true, paused: [], last: acme });
      // A no that is recorded while the row is still there is no pause.
      await db.query('UPDATE threatlint_private.github_checks SET is_member = false');
      assert.deepEqual(await see(), { access: false, paused: [], last: null });
      assert.equal(await standing(db, acme, OCTOCAT), 'administrator github_organization');
      const { links } = await service(db, 'candidates', {
        ...{ p_actor: ALICE.githubId, p_scope: 'mine' },
      });
      assert.deepEqual(
        links.map(({ people }) => people),
        [[OCTOCAT.githubId]],
        'to be ended',
      );
      assert.deepEqual((await record(db, link, [no(OCTOCAT)])).ended, [OCTOCAT.githubId]);
      assert.deepEqual(await see(), { access: false, paused: [], last: null });
    });

    it('Scenario: Given an administrator who is paused when others change the members then they are treated as the member they still are', async t => {
      const { db, acme } = await linked(t, { joined: [OCTOCAT, HUBOT] });
      await desk(db, OCTOCAT, 'invite', { p_org: acme, p_login: 'mona', p_role: 'viewer' });
      await later(db, '2 hours');
      await signInAgain(db, MONA);
      const [entry] = (await desk(db, MONA, 'sync_me')).organizations;
      assert.equal(entry.addedBy.login, 'octocat', 'their invitation still binds');
      await desk(db, MONA, 'accept_organization', { p_org: acme });
      const set = { p_org: acme, p_github_id: OCTOCAT.githubId, p_role: 'analyst' };
      await desk(db, ALICE, 'set_role', set);
      await desk(db, ALICE, 'remove_member', { p_org: acme, p_github_id: HUBOT.githubId });
      await assert.rejects(desk(db, OCTOCAT, 'leave_organization', { p_org: acme }), NOT_MEMBER);
      assert.equal(await standing(db, acme, OCTOCAT), 'analyst github_organization');
    });

    it('Scenario: Given secrets on a member’s computer when the membership pauses, ends and begins again then the member is listed only once it ended', async t => {
      const { db, acme, link } = await linked(t);
      const codec = createRecordCodec({ key: crypto.randomBytes(32) });
      const id = crypto.randomUUID();
      await desk(db, ALICE, 'save_integration', {
        ...{ p_org: acme, p_integration: id, p_revision: 0 },
        p_connection: {
          ...{ provider: 'jira', name: 'Jira', enabled: true, isDefault: false },
          fields: {
            ...{ baseUrl: 'https://acme.atlassian.net', username: 'bot@example.com' },
            ...{ project: 'SEC', issueType: 'Task' },
          },
        },
        p_secrets: { token: codec.seal('secret', 'anything') },
      });
      const use = { p_org: acme, p_integration: id, p_purpose: 'test' };
      await desk(db, OCTOCAT, 'use_integration', use);
      const listed = async () =>
        (await desk(db, ALICE, 'received_secrets', { p_org: acme })).people.map(
          each => each.person.login,
        );
      await later(db, '2 hours');
      assert.deepEqual(await listed(), []);
      await assert.rejects(desk(db, OCTOCAT, 'use_integration', use), NOT_MEMBER);
      await record(db, link, [no(OCTOCAT)]);
      assert.deepEqual(await listed(), ['octocat']);
      await record(db, link, [yes(OCTOCAT)]);
      assert.deepEqual(await listed(), []);
    });
  });

  describe('Rule: a late answer never wins', () => {
    it('Scenario: Given newer answers when an older one arrives then it changes nothing, about the person or the installation', async t => {
      const { db, acme, link } = await linked(t);
      const before = await contents(db);
      const old = await ago(db, '5 minutes');
      for (const [state, ...answers] of [
        ['active', no(OCTOCAT), silent(OCTOCAT)],
        ['suspended', yes(HUBOT), no(OCTOCAT)],
        ['gone', yes(HUBOT), no(OCTOCAT)],
      ])
        for (const answer of answers)
          assert.deepEqual(await record(db, link, [answer], { state, at: old }), NOTHING, state);
      assert.deepEqual(await contents(db), before);
      // An answer newer than the installation's, but older than the person's.
      await later(db, '8 minutes');
      await db.query(
        "UPDATE threatlint_private.github_checks SET checked_at = now() - interval '1 minute'",
      );
      const checks = await contents(db, ['github_checks']);
      for (const answer of [no, silent])
        assert.deepEqual(await record(db, link, [answer(OCTOCAT)], { at: old }), NOTHING);
      assert.deepEqual(await contents(db, ['github_checks']), checks);
      assert.equal(await standing(db, acme, OCTOCAT), 'administrator github_organization');
      const { at } = await one(
        db,
        'SELECT looked_at = $1::timestamptz AS at FROM threatlint_private.github_links',
        [old],
      );
      assert.equal(at, true, 'the time is the question’s');
    });

    it('Scenario: Given two checks at the same time when the later one is recorded first then the earlier one still counts for its people, and moves nothing of the link back', async t => {
      const { db, acme, link } = await linked(t, { joined: [OCTOCAT, HUBOT] });
      await later(db, '6 minutes');
      const asking = (who, scope) =>
        service(db, 'candidates', { p_actor: who.githubId, p_scope: scope });
      const first = await asking(MONA, 'all');
      const second = await asking(OCTOCAT, 'mine');
      assert.ok(second.asOf > first.asOf);
      const renamed = { at: second.asOf, login: 'acme-renamed', refused: true };
      await record(db, link, [yes(OCTOCAT)], renamed);
      const before = await contents(db, ['github_links']);
      assert.deepEqual(await record(db, link, [yes(MONA), no(HUBOT)], { at: first.asOf }), {
        ...{ ...NOTHING, joined: [MONA.githubId], ended: [HUBOT.githubId] },
      });
      assert.deepEqual(await contents(db, ['github_links']), before);
      assert.equal(await standing(db, acme, MONA), 'administrator github_organization');
    });

    it('Scenario: Given a link that has ended, or answers of another App, when they are recorded then nothing changes', async t => {
      const { db, acme, link } = await linked(t);
      const before = await contents(db);
      for (const state of ['gone', 'suspended', 'active'])
        assert.deepEqual(
          await record(db, link, [yes(HUBOT), no(OCTOCAT)], { state, app: APP + 1 }),
          NOTHING,
        );
      assert.deepEqual(await contents(db), before);
      await desk(db, ALICE, 'unlink_github', { p_org: acme });
      const ended = await contents(db);
      for (const state of ['active', 'gone'])
        assert.deepEqual(await record(db, link, [yes(OCTOCAT)], { state }), NOTHING);
      assert.deepEqual(await contents(db), ended);
    });

    it('Scenario: Given answers that are not what the service sends when they are recorded then they are refused and nothing changes', async t => {
      const { db, link } = await linked(t);
      const at = await now(db);
      const good = recording(link, [yes(HUBOT)], { at });
      const { login, ...nameless } = yes(HUBOT);
      assert.equal(login, 'hubot');
      const bad = {
        'a time to come': { p_as_of: '2999-01-01T00:00:00Z' },
        'no time': { p_as_of: null },
        'an old time': { p_as_of: await ago(db, '11 minutes') },
        'no answers': { p_checks: null },
        'too many answers': {
          p_checks: Array.from({ length: 51 }, (_, n) => ({ ...yes(HUBOT), githubId: n + 1 })),
        },
        'a person twice': { p_checks: [yes(HUBOT), no(HUBOT)] },
        'a number as text': { p_checks: [{ ...yes(HUBOT), githubId: '480938' }] },
        'a number too large': { p_checks: [{ ...yes(HUBOT), githubId: 1e19 }] },
        'a person zero': { p_checks: [{ ...yes(HUBOT), githubId: 0 }] },
        'no answer about membership': { p_checks: [{ githubId: 1, login: 'hubot' }] },
        'a member as text': { p_checks: [{ ...yes(HUBOT), member: 'true' }] },
        'a member without a login': { p_checks: [nameless] },
        'a login that is none': { p_checks: [{ ...yes(HUBOT), login: 'hu bot' }] },
        'an unknown state': { p_installation: { state: 'deleted', login: null } },
        'an installation without a state': { p_installation: {} },
        'an installation that is a list': { p_installation: [] },
        'a name that is none': { p_installation: { state: 'active', login: 'a/b' } },
        'a member without an installation': { p_installation: null },
      };
      const before = await contents(db);
      for (const [what, change] of Object.entries(bad))
        await assert.rejects(service(db, 'record', { ...good, ...change }), INVALID, what);
      await assert.rejects(
        service(db, 'record', { ...good, p_link: crypto.randomUUID() }),
        NOT_FOUND,
      );
      assert.deepEqual(await contents(db), before);
      assert.deepEqual((await service(db, 'record', good)).joined, [HUBOT.githubId]);
    });
  });

  describe('Rule: whatever ends an automatic membership, nothing of it stays open', () => {
    const ENDS = {
      not_a_member: ({ db, link }) => record(db, link, [no(OCTOCAT)]),
      suspended: ({ db, link }) => record(db, link, [], { state: 'suspended' }),
      uninstalled: ({ db, link }) => record(db, link, [], { state: 'gone' }),
      disconnected: ({ db, acme }) => desk(db, ALICE, 'unlink_github', { p_org: acme }),
      organization_deleted: ({ db, acme }) =>
        desk(db, ALICE, 'delete_organization', { p_org: acme }),
      'organization_deleted in the SQL editor': ({ db, acme }) =>
        db.query('UPDATE threatlint_private.organizations SET deleted_at = now() WHERE id = $1', [
          acme,
        ]),
    };
    const LINK_ENDS = {
      uninstalled: 'uninstalled',
      disconnected: 'disconnected',
      organization_deleted: 'organization_deleted',
    };
    for (const [cause, end] of Object.entries(ENDS))
      it(`Scenario: Given an automatic administrator who invited and added people when the membership ends (${cause}) then what they granted is dropped, and the lasting members stay`, async t => {
        const project = await linked(t);
        const { db, acme } = project;
        const [reason] = cause.split(' ');
        const byAlice = ['disconnected', 'organization_deleted'].includes(cause)
          ? ALICE.githubId
          : null;
        await desk(db, OCTOCAT, 'open_organization', { p_org: acme });
        await desk(db, OCTOCAT, 'invite', { p_org: acme, p_login: 'mona', p_role: 'viewer' });
        await desk(db, OCTOCAT, 'add_member', pinning(acme, HUBOT, 'analyst'));
        await end(project);
        assert.deepEqual(await membershipsOf(db, acme, OCTOCAT), [
          {
            ...{ role: 'administrator', via: 'github_organization', accepted: true },
            ...{ ended: 'github', by: null },
          },
        ]);
        const dropper = byAlice ?? OCTOCAT.githubId;
        assert.deepEqual(
          await eventsOf(db, ['member_left_github', 'invitation_dropped', 'membership_dropped']),
          [
            ['member_left_github', byAlice, OCTOCAT, 'administrator', reason],
            ['invitation_dropped', dropper, OCTOCAT, 'viewer', 'left_github'],
            ['membership_dropped', dropper, HUBOT, 'analyst', 'left_github'],
          ].map(([kind, actor, { githubId }, role, why]) => ({
            ...{ kind, actor, subject: githubId, role, reason: why },
          })),
        );
        const { last } = await one(
          db,
          'SELECT last_org_id AS last FROM threatlint_private.people WHERE github_id = $1',
          [OCTOCAT.githubId],
        );
        assert.equal(last, null);
        const ended = await one(
          db,
          'SELECT end_reason AS reason, ended_by::int AS by FROM threatlint_private.github_links',
        );
        const ends = LINK_ENDS[reason] ?? null;
        assert.deepEqual(ended, { reason: ends, by: ends ? byAlice : null });
        assert.deepEqual(
          (await eventsOf(db, ['github_unlinked'])).map(each => [each.actor, each.reason]),
          ends ? [[byAlice, ends]] : [],
        );
        assert.equal(await standing(db, acme, BOB), 'analyst github_account');
        assert.equal(await standing(db, acme, ALICE), 'administrator creator');
      });

    it('Scenario: Given a suspended App when it is used again then the link goes on, and people join again with the role they had', async t => {
      const { db, acme, link } = await linked(t);
      const role = { p_org: acme, p_github_id: OCTOCAT.githubId, p_role: 'viewer' };
      await desk(db, ALICE, 'set_role', role);
      for (let n = 0; n < 2; n += 1) await record(db, link, [], { state: 'suspended' });
      const shown = async () => (await desk(db, ALICE, 'github_link', { p_org: acme })).link;
      assert.equal((await shown()).suspended, true);
      const { links } = await service(db, 'candidates', {
        ...{ p_actor: ALICE.githubId, p_scope: 'mine' },
      });
      assert.deepEqual(
        links.map(each => [each.id, each.people]),
        [[link, []]],
        'a suspended link is always looked at',
      );
      const renamed = { login: 'acme-renamed' };
      assert.deepEqual((await record(db, link, [yes(OCTOCAT)], renamed)).joined, [
        OCTOCAT.githubId,
      ]);
      const { suspended, githubOrganization } = await shown();
      assert.deepEqual([suspended, githubOrganization.login], [false, 'acme-renamed']);
      assert.equal(await standing(db, acme, OCTOCAT), 'viewer github_organization');
      assert.deepEqual(
        (await eventsOf(db, ['github_link_suspended', 'github_link_resumed'])).map(e => e.kind),
        ['github_link_suspended', 'github_link_resumed'],
      );
    });
  });

  describe('Rule: an automatic administrator makes nobody a lasting one, and an organization keeps one', () => {
    for (const [entrance, act] of Object.entries(ENTRANCES))
      it(`Scenario: Given the ${entrance} entrance when an automatic administrator manages the members then every way to a lasting administrator, and the deletion, is forbidden, and the rest is theirs`, async t => {
        const { db, acme } = await linked(t, { joined: [OCTOCAT, HUBOT] });
        await desk(db, ALICE, 'add_member', pinning(acme, DAVE, 'viewer'));
        const invite = { p_org: acme, p_login: 'mona', p_role: 'administrator' };
        const role = (who, to) => ({ p_org: acme, p_github_id: who.githubId, p_role: to });
        const before = await contents(db);
        const forbidden = [
          ['add_member', pinning(acme, MONA, 'administrator')],
          ['add_member', pinning(acme, HUBOT, 'administrator')],
          ['invite', invite],
          ['set_role', role(BOB, 'administrator')],
          ['set_role', role(DAVE, 'administrator')],
          ['delete_organization', { p_org: acme }],
        ];
        if (act === gate)
          forbidden.push([
            'add_member',
            {
              ...pinning(acme, MONA, 'administrator'),
              ...{ p_via: 'email_invitation', p_invited_at: await now(db) },
            },
          ]);
        for (const [name, args] of forbidden)
          await assert.rejects(act(db, OCTOCAT, name, args), FORBIDDEN, name);
        for (const [name, args] of [
          ['set_role', role(ALICE, 'viewer')],
          ['remove_member', { p_org: acme, p_github_id: ALICE.githubId }],
        ])
          await assert.rejects(act(db, OCTOCAT, name, args), LAST_ADMIN, name);
        assert.deepEqual(await contents(db), before);

        await act(db, OCTOCAT, 'invite', { ...invite, p_role: 'analyst' });
        await act(db, OCTOCAT, 'add_member', pinning(acme, MONA, 'analyst'));
        await act(db, OCTOCAT, 'set_role', role(BOB, 'viewer'));
        for (const to of ['viewer', 'administrator'])
          await act(db, OCTOCAT, 'set_role', role(HUBOT, to));
        await act(db, OCTOCAT, 'remove_member', { p_org: acme, p_github_id: CAROL.githubId });
        // The last lasting administrator stays, however many automatic ones there are; those may go.
        await assert.rejects(act(db, ALICE, 'leave_organization', { p_org: acme }), LAST_ADMIN);
        await act(db, HUBOT, 'set_role', role(OCTOCAT, 'viewer'));
        await act(db, HUBOT, 'leave_organization', { p_org: acme });
        await act(db, ALICE, 'set_role', role(BOB, 'administrator'));
        await act(db, ALICE, 'leave_organization', { p_org: acme });
        assert.equal(await standing(db, acme, BOB), 'administrator github_account');
      });

    it('Scenario: Given only one lasting administrator when the project owner’s SQL makes the membership automatic or ends it then the change is refused at commit', async t => {
      const { db, acme } = await linked(t);
      for (const change of [
        "via = 'github_organization'",
        "ended_at = now(), ended_by = 1, end_reason = 'removed'",
        "role = 'viewer'",
      ])
        await assert.rejects(
          db.query(
            `UPDATE threatlint_private.memberships SET ${change} WHERE org_id = $1 AND github_id = $2`,
            [acme, ALICE.githubId],
          ),
          LAST_ADMIN,
          change,
        );
    });
  });

  describe('Rule: one GitHub organization, one organization', () => {
    it('Scenario: Given linked organizations when another is connected to either side then it is a conflict that names nobody, until the first link ends', async t => {
      const { db, acme, beta } = await linked(t);
      const taken = error =>
        CONFLICT(error) &&
        (assert.match(error.message, /by uninstalling the Threatlint app on GitHub/),
        assert.doesNotMatch(error.message, /Acme|alice/),
        true);
      await assert.rejects(connect(db, DAVE, beta), taken);
      await assert.rejects(
        service(db, 'connect', { ...connecting(DAVE, beta), p_app: APP + 1 }),
        CONFLICT,
      );
      await assert.rejects(connect(db, ALICE, acme, LABS), CONFLICT);
      await assert.rejects(desk(db, ALICE, 'github_caller', { p_org: acme }), CONFLICT);
      await desk(db, ALICE, 'delete_organization', { p_org: acme });
      const { link, mayChange } = await connect(db, DAVE, beta, CORP, 'viewer');
      assert.deepEqual(
        [link.githubOrganization.id, link.defaultRole, link.linkedBy.login, mayChange],
        [CORP.id, 'viewer', 'dave', true],
      );
    });

    it('Scenario: Given a link of an installation that is gone when the owners install the App again and connect then the old link and its memberships end in the same step', async t => {
      const { db, acme, beta } = await linked(t);
      const again = { ...CORP, installation: CORP.installation + 1 };
      await connect(db, DAVE, beta, again);
      assert.equal(await linkOf(db, acme), null);
      assert.equal(await standing(db, acme, OCTOCAT), null);
      const [unlinkedBy, left] = await eventsOf(db, ['github_unlinked', 'member_left_github']);
      assert.deepEqual([unlinkedBy.actor, unlinkedBy.reason], [null, 'uninstalled']);
      assert.deepEqual([left.actor, left.reason], [null, 'uninstalled']);
      const link = await linkOf(db, beta);
      assert.deepEqual((await record(db, link, [yes(OCTOCAT)])).joined, [OCTOCAT.githubId]);
    });

    it('Scenario: Given someone who may not connect, or values that are none, when the service connects then it is refused and nothing changes', async t => {
      const { db, acme } = await unlinked(t);
      const before = await contents(db);
      await assert.rejects(connect(db, DAVE, acme), NOT_MEMBER);
      await assert.rejects(connect(db, BOB, acme), FORBIDDEN);
      const good = connecting(ALICE, acme);
      for (const change of [
        ...[{ p_role: 'owner' }, { p_role: null }, { p_login: 'a/b' }, { p_login: null }],
        ...[{ p_app: 0 }, { p_installation: null }, { p_github_org: -1 }],
      ])
        await assert.rejects(
          service(db, 'connect', { ...good, ...change }),
          INVALID,
          JSON.stringify(change),
        );
      assert.deepEqual(await contents(db), before);
      await db.query('UPDATE threatlint_private.organizations SET suspended_at = now()');
      await assert.rejects(connect(db, ALICE, acme), SUSPENDED);
      await assert.rejects(desk(db, ALICE, 'github_caller', { p_org: acme }), SUSPENDED);
    });

    for (const [setting, value] of [
      ['github_links_per_project', 1],
      ['github_links_per_person', 0],
      ['daily_new_github_links', 1],
    ])
      it(`Scenario: Given ${setting} is reached when an organization is connected then it is a limit`, async t => {
        const { db, beta } = await linked(t, { joined: [] });
        await configure(db, setting, value);
        await assert.rejects(connect(db, DAVE, beta, LABS), LIMIT);
        await configure(db, setting, value + 1);
        await connect(db, DAVE, beta, LABS);
      });

    it('Scenario: Given someone who connected and disconnected a third of the day’s links when they connect again then it is a limit for them alone', async t => {
      const { db, acme, beta } = await unlinked(t);
      await configure(db, 'daily_new_github_links', 4);
      for (let n = 0; n < 2; n += 1) {
        await connect(db, ALICE, acme);
        await desk(db, ALICE, 'unlink_github', { p_org: acme });
      }
      await assert.rejects(connect(db, ALICE, acme), LIMIT);
      await connect(db, DAVE, beta);
      await later(db, '1 day');
      await connect(db, ALICE, acme, LABS);
    });

    it('Scenario: Given someone who tries to connect again and again when the tries are counted then one in 5 seconds and 10 in an hour are let through, and the service’s own step costs none', async t => {
      const { db, acme } = await unlinked(t);
      const attempt = () => desk(db, ALICE, 'github_caller', { p_org: acme });
      assert.deepEqual(await attempt(), { githubId: ALICE.githubId });
      await assert.rejects(attempt(), LIMIT);
      await desk(db, ALICE, 'github_caller');
      for (let n = 0; n < 9; n += 1) {
        await later(db, '6 seconds');
        await attempt();
      }
      await later(db, '6 seconds');
      await assert.rejects(attempt(), LIMIT, 'the eleventh in the hour');
      await later(db, '1 hour');
      await attempt();
      await connect(db, ALICE, acme);
    });
  });

  describe('Rule: whoever is online keeps the list right, and nobody is asked about too often', () => {
    const ask = (db, who, scope = 'mine') =>
      service(db, 'candidates', { p_actor: who.githubId, p_scope: scope });
    const peopleIn = ({ links }) => links.map(({ people }) => people);

    it('Scenario: Given automatic members when members ask who is due then each is handed out once, themselves after 5 minutes and others after 10', async t => {
      const { db, link } = await linked(t, { joined: [OCTOCAT, HUBOT] });
      for (const scope of [null, 'everything'])
        await assert.rejects(
          service(db, 'candidates', { p_actor: ALICE.githubId, p_scope: scope }),
          INVALID,
        );
      assert.deepEqual(peopleIn(await ask(db, OCTOCAT)), [], 'just answered');
      await later(db, '6 minutes');
      const first = await ask(db, OCTOCAT);
      assert.ok(Date.parse(first.asOf));
      assert.deepEqual(
        { ...first, asOf: null },
        {
          ...{ asOf: null, throttled: false, more: false, position: null },
          links: [
            {
              ...{ id: link, appId: APP, installationId: CORP.installation, githubOrgId: CORP.id },
              people: [OCTOCAT.githubId],
            },
          ],
        },
      );
      await later(db, '5 minutes');
      assert.deepEqual(peopleIn(await ask(db, CAROL)), [[HUBOT.githubId]], 'a lasting viewer asks');
      assert.deepEqual(peopleIn(await ask(db, HUBOT)), [[]], 'claimed; only the link is due');
      await record(db, link, []);
      assert.deepEqual(peopleIn(await ask(db, HUBOT)), []);
      assert.deepEqual(peopleIn(await ask(db, DAVE)), [], 'a stranger');
    });

    it('Scenario: Given more people due than one call takes when a member asks then it is the 20 not looked at for longest, and those GitHub said no about first', async t => {
      const { db, acme, link } = await linked(t);
      await db.query(
        `WITH added AS (
           INSERT INTO threatlint_private.memberships (org_id, github_id, role, via, accepted_at)
           SELECT $1, 2000000 + n, 'viewer', 'github_organization', now() FROM generate_series(1, 30) n
         )
         INSERT INTO threatlint_private.github_checks (link_id, github_id, is_member, checked_at)
         SELECT $2, 2000000 + n, n <> 1, now() - CASE n WHEN 1 THEN interval '1 minute'
           ELSE interval '11 minutes' + n * interval '1 minute' END FROM generate_series(1, 29) n`,
        [acme, link],
      );
      const [people] = peopleIn(await ask(db, ALICE));
      // The thirtieth has no answer at all.
      const expected = [1, 30, ...Array.from({ length: 18 }, (_, n) => 29 - n)];
      assert.deepEqual(
        people,
        expected.map(n => 2000000 + n).sort((a, b) => a - b),
      );
      const [rest] = peopleIn(await ask(db, BOB));
      assert.equal(rest.length, 10);
      assert.equal(new Set([...people, ...rest]).size, 30);
    });

    /** n more linked organizations of somebody else. */
    const strangers = (db, n) =>
      db.query(
        `WITH made AS (
           INSERT INTO threatlint_private.organizations (id, slug, name, created_by, creation_request)
           SELECT 'org_' || md5(n::text), 'other-' || n, 'Other ' || n, 1000004, gen_random_uuid()
           FROM generate_series(1, $1) n RETURNING id, slug
         )
         INSERT INTO threatlint_private.github_links (org_id, github_org_id, app_id, installation_id,
           login, default_role, linked_by, linked_at, looked_at)
         SELECT id, 10000 + substr(slug, 7)::int, $2, 20000 + substr(slug, 7)::int, slug, 'viewer',
           1000004, now() - interval '1 hour', now() FROM made`,
        [n, APP],
      );

    it('Scenario: Given more links than one call takes when a newcomer looks at all then the pass goes on batch by batch, and only as fast as it is worked off', async t => {
      const { db } = await linked(t, { joined: [] });
      await strangers(db, 29);
      const seen = async () => {
        const answer = await ask(db, MONA, 'all');
        return { ...answer, ids: answer.links.map(({ id }) => id) };
      };
      const report = (position, done) =>
        service(db, 'scanned', {
          ...{ p_actor: MONA.githubId, p_position: position, p_done: done },
        });
      const first = await seen();
      assert.deepEqual([first.ids.length, first.more, first.throttled], [25, true, false]);
      assert.deepEqual(first.ids, first.ids.toSorted());
      assert.equal(first.position, first.ids[24]);
      assert.deepEqual(
        new Set(first.links.map(({ people }) => people.join())),
        new Set(['1000007']),
      );
      // Not worked off: nothing for 15 seconds, then the same batch.
      await later(db, '3 seconds');
      const early = await seen();
      assert.deepEqual([early.ids, early.more, early.throttled], [[], true, true]);
      await later(db, '13 seconds');
      assert.deepEqual((await seen()).ids, first.ids);
      // Worked off: on after 2 seconds. It is not done while links are left, and a position past
      // what was handed out counts as the end of that.
      await report('ffffffff-ffff-4fff-bfff-ffffffffffff', true);
      assert.equal((await seen()).throttled, true);
      await later(db, '2 seconds');
      const second = await seen();
      assert.deepEqual([second.ids.length, second.more], [5, false]);
      assert.equal(new Set([...first.ids, ...second.ids]).size, 30);
      await report(second.position, true);
      await later(db, '4 minutes');
      const done = await seen();
      assert.deepEqual([done.ids, done.more, done.throttled], [[], false, true]);
      const before = await contents(db, ['github_scans']);
      await report(first.position, true);
      await report(null, true);
      assert.deepEqual(await contents(db, ['github_scans']), before);
      await later(db, '1 minute');
      assert.deepEqual((await seen()).ids, first.ids, 'the next pass');
    });

    it('Scenario: Given a finished pass when a new link is made then the next pass may begin at once, and a person with a membership there is not asked about', async t => {
      const { db, acme, beta } = await unlinked(t);
      const none = await ask(db, MONA, 'all');
      assert.deepEqual([none.links, none.more, none.throttled], [[], false, false]);
      assert.equal((await ask(db, MONA, 'all')).throttled, true);
      await connect(db, ALICE, acme);
      await connect(db, DAVE, beta, LABS);
      await desk(db, ALICE, 'add_member', pinning(acme, MONA, 'viewer'));
      const { links, throttled } = await ask(db, MONA, 'all');
      assert.deepEqual(
        [links.map(({ githubOrgId, join }) => [githubOrgId, join]), throttled],
        [[[LABS.id, true]], false],
      );
    });
  });

  describe('Rule: what happens at the same moment happens in one order', () => {
    it('Scenario: Given two organizations when both connect the same GitHub organization at once then one is linked and the other is told of the conflict', async t => {
      const { db, acme, beta } = await unlinked(t);
      for (const [first, second] of [
        [connecting(ALICE, acme), connecting(DAVE, beta)],
        [connecting(DAVE, beta, LABS), connecting(ALICE, acme, LABS)],
      ]) {
        const { status, reason } = await inTurn(
          db,
          [SERVICE_ROLE, 'svc_github_connect', first],
          [SERVICE_ROLE, 'svc_github_connect', second],
        );
        assert.equal(status, 'rejected');
        CONFLICT(reason);
        await db.query(
          "UPDATE threatlint_private.github_links SET ended_at = now(), end_reason = 'uninstalled' WHERE ended_at IS NULL",
        );
      }
    });

    it('Scenario: Given a link whose installation is gone when it is taken back and disconnected at once then it ends once, and the GitHub organization is connected again', async t => {
      const again = { ...CORP, installation: CORP.installation + 1 };
      for (const takenFirst of [true, false]) {
        const { db, acme, beta } = await linked(t);
        const pair = [
          [SERVICE_ROLE, 'svc_github_connect', connecting(DAVE, beta, again)],
          [ALICE, 'unlink_github', { p_org: acme }],
        ];
        const { status, reason } = await inTurn(db, ...(takenFirst ? pair : pair.reverse()));
        if (takenFirst) NOT_FOUND(reason);
        else assert.equal(status, 'fulfilled');
        assert.deepEqual(
          (await eventsOf(db, ['github_unlinked'])).map(each => each.reason),
          [takenFirst ? 'uninstalled' : 'disconnected'],
        );
        assert.equal(await linkOf(db, acme), null);
        assert.ok(await linkOf(db, beta));
      }
    });

    const removal = org => [ALICE, 'remove_member', { p_org: org, p_github_id: OCTOCAT.githubId }];
    it('Scenario: Given a check that says no and a removal when either comes first then the membership ends once, and the other finds it ended', async t => {
      for (const checkFirst of [true, false]) {
        const { db, acme, link } = await linked(t);
        const check = [
          ...[SERVICE_ROLE, 'svc_github_record'],
          recording(link, [no(OCTOCAT)], { at: await now(db) }),
        ];
        const pair = [check, removal(acme)];
        const { status, value, reason } = await inTurn(db, ...(checkFirst ? pair : pair.reverse()));
        if (checkFirst) NOT_FOUND(reason);
        else assert.deepEqual([status, value], ['fulfilled', NOTHING]);
        const [{ ended }, ...more] = await membershipsOf(db, acme, OCTOCAT);
        assert.deepEqual([ended, more], [checkFirst ? 'github' : 'removed', []]);
      }
    });

    it('Scenario: Given someone who is being removed for good, or a link that is being ended, when a check would let them join then they stay out', async t => {
      const { db, acme, link } = await linked(t, { joined: [HUBOT] });
      await addLasting(db, acme, OCTOCAT, 'viewer');
      // While the removal is open, the person is still a member to everyone else, and Mona is new.
      const joining = async checks => [
        ...[SERVICE_ROLE, 'svc_github_record'],
        recording(link, checks, { at: await now(db) }),
      ];
      const { value } = await inTurn(db, removal(acme), await joining([yes(OCTOCAT), yes(MONA)]));
      assert.deepEqual(value, { ...NOTHING, joined: [MONA.githubId] });
      await record(db, link, [no(MONA)]);
      const unlinking = [ALICE, 'unlink_github', { p_org: acme }];
      const { value: late } = await inTurn(db, unlinking, await joining([yes(MONA)]));
      assert.deepEqual(late, NOTHING);
      for (const who of [OCTOCAT, HUBOT, MONA]) assert.equal(await standing(db, acme, who), null);
    });

    it('Scenario: Given an organization that is busy when GitHub’s answers arrive then a no and a suspension take the access away at once, and the next call ends the memberships', async t => {
      const { db, acme, beta, link } = await linked(t, { joined: [OCTOCAT, HUBOT] });
      await connect(db, DAVE, beta, LABS);
      const labs = await linkOf(db, beta);
      await record(db, labs, [yes(MONA)], { login: LABS.login });
      await later(db, '11 minutes');
      const asking = () => service(db, 'candidates', { p_actor: ALICE.githubId, p_scope: 'mine' });
      assert.equal((await asking()).links[0].people.length, 2);
      const holder = await db.pool.connect();
      let answers;
      try {
        await holder.query('BEGIN');
        await holder.query('SELECT 1 FROM threatlint_private.organizations FOR UPDATE');
        assert.deepEqual(
          await record(db, link, [yes(OCTOCAT)]),
          NOTHING,
          'a confirmation waits not',
        );
        answers = await Promise.all([
          record(db, link, [no(OCTOCAT), yes(HUBOT), yes(MONA)]),
          record(db, labs, [], { state: 'suspended', login: LABS.login }),
        ]);
      } finally {
        await holder.query('ROLLBACK');
        holder.release();
      }
      const busy = { ...NOTHING, busy: true };
      assert.deepEqual(answers, [busy, busy]);
      const refused = [
        [OCTOCAT, acme],
        [MONA, beta],
      ];
      for (const [who, org] of refused) {
        await assert.rejects(desk(db, who, 'organization_state', { p_org: org }), NOT_MEMBER);
        assert.equal(await standing(db, org, who), 'administrator github_organization');
      }
      // Read before the suspension, and recorded after it.
      const late = { login: LABS.login, at: await ago(db, '1 minute') };
      assert.deepEqual(await record(db, labs, [yes(MONA), yes(HUBOT)], late), NOTHING);
      await assert.rejects(desk(db, MONA, 'organization_state', { p_org: beta }), NOT_MEMBER);
      await desk(db, HUBOT, 'organization_state', { p_org: acme });
      const { links } = await asking();
      assert.deepEqual(
        links.map(({ people }) => people),
        [[OCTOCAT.githubId]],
        'handed out again at once',
      );
      const { ended, joined } = await record(db, link, [no(OCTOCAT), yes(MONA)]);
      assert.deepEqual([ended, joined], [[OCTOCAT.githubId], [MONA.githubId]]);
      const suspended = { state: 'suspended', login: LABS.login };
      assert.deepEqual((await record(db, labs, [], suspended)).ended, [MONA.githubId]);
      assert.equal((await eventsOf(db, ['github_link_suspended'])).length, 1);
    });
  });

  describe('Rule: 0008 builds on 0007 and can be applied again', () => {
    /** What people read of a project at any of these versions. */
    async function answers(db, acme) {
      const said = {};
      for (const who of [ALICE, BOB, CAROL, DAVE, HUBOT, MONA]) {
        said[`${who.login} sync`] = await desk(db, who, 'sync_me');
        for (const [name, args] of [
          ['members', { p_org: acme }],
          ['organization_state', { p_org: acme }],
          ['list_reports', { p_org: acme }],
        ])
          for (const [entrance, act] of Object.entries(ENTRANCES)) {
            if (act === gate && name === 'list_reports') continue;
            said[`${who.login} ${entrance} ${name}`] = await act(db, who, name, args).catch(
              error => error.message,
            );
          }
        said[`${who.login} membership`] = await gate(db, who, 'membership', { p_org: acme });
      }
      return said;
    }
    /** The functions of a project: what each is, who owns it and who may execute it. */
    const functions = db =>
      all(
        db,
        `SELECT p.oid::regprocedure::text AS name, p.provolatile, p.prosecdef, p.proowner::regrole::text,
           p.proconfig, pg_get_function_result(p.oid) AS result,
           (SELECT array_agg(a::text ORDER BY a::text) FROM unnest(p.proacl) a) AS acl
         FROM pg_proc p WHERE p.pronamespace = 'threatlint_private'::regnamespace
           OR (p.pronamespace = 'public'::regnamespace AND p.proname LIKE 'threatlint\\_%')
         ORDER BY 1`,
      );
    /** An answer without the keys that 0008 adds. */
    const without = value => {
      if (Array.isArray(value)) return value.map(without);
      if (!value || typeof value !== 'object') return value;
      const { paused, lasting, ...rest } = value;
      if (paused !== undefined) assert.ok(!paused || paused.length === 0, 'nobody is paused');
      if (lasting !== undefined) {
        assert.equal(lasting, true);
        delete rest.via;
      }
      return Object.fromEntries(Object.entries(rest).map(([key, each]) => [key, without(each)]));
    };

    it('Scenario: Given a project at 0007 with data when 0008 is applied then only the new keys are new, and every function of before is what it was', async t => {
      const { db, acme } = await unlinked(t, { migrations: BEFORE, later: false });
      await publish(db, BOB, acme);
      await desk(db, ALICE, 'add_member', pinning(acme, HUBOT, 'administrator'));
      await desk(db, ALICE, 'invite', { p_org: acme, p_login: 'mona', p_role: 'viewer' });
      await signInAgain(db, MONA);
      await desk(db, BOB, 'open_organization', { p_org: acme });
      // Everybody's first sync is behind them.
      await answers(db, acme);
      const [said, had, kept] = [await answers(db, acme), await functions(db), await contents(db)];
      await db.migrate('0008');
      const has = new Map((await functions(db)).map(each => [each.name, each]));
      for (const each of had) assert.deepEqual(has.get(each.name), each);
      const { settings, ...rest } = await contents(db);
      for (const table of TABLES) assert.deepEqual(rest[table], []);
      const row = JSON.parse(settings[0].row);
      const limits = [
        'github_links_per_project',
        'github_links_per_person',
        'daily_new_github_links',
      ];
      assert.deepEqual(
        limits.map(each => row[each]),
        [200, 3, 20],
      );
      for (const [table, rows] of Object.entries(kept))
        if (table !== 'settings') assert.deepEqual(rest[table], rows, table);
      const after = await answers(db, acme);
      assert.deepEqual(without(after), said);
      assert.deepEqual(after['alice sync'].paused, []);
    });

    it('Scenario: Given a linked project with members, ends and an owner’s limit when 0005 to 0008 are applied again, alone or in order, then nothing changes', async t => {
      const { db, acme, link } = await linked(t, { joined: [OCTOCAT, HUBOT], later: false });
      await record(db, link, [no(HUBOT)]);
      await desk(db, ALICE, 'set_github_role', { p_org: acme, p_role: 'viewer' });
      await configure(db, 'github_links_per_person', 7);
      const [before, had] = [await contents(db), await functions(db)];
      for (const migration of ['0008', '0005', '0006', '0007', '0008', '0007', '0006', '0005']) {
        await db.migrate(migration);
        assert.deepEqual(await contents(db), before, migration);
        assert.deepEqual(await functions(db), had, migration);
      }
      assert.deepEqual((await record(db, link, [yes(HUBOT)])).joined, [HUBOT.githubId]);
      await assert.rejects(db.migrate('0004'), /which builds on 0004/);
    });

    it('Scenario: Given a project without 0007 when 0008 is applied then it refuses and changes nothing', async t => {
      const db = await supabaseDatabase(t, { migrations: BEFORE.slice(0, 6), later: false });
      await assert.rejects(db.migrate('0008'), /Apply 0007_threatlint_found_counts.sql first/);
      const { t: table } = await one(
        db,
        "SELECT to_regclass('threatlint_private.github_links') AS t",
      );
      assert.equal(table, null);
    });

    it('Scenario: Given a grant that should not be there when 0008 is applied again then its closing check takes it back or names it', async t => {
      const db = await supabaseDatabase(t, { migrations: MIGRATIONS, later: false });
      const RECORD = 'public.threatlint_svc_github_record(uuid, bigint, timestamptz, jsonb, jsonb)';
      await db.query(`GRANT EXECUTE ON FUNCTION ${RECORD} TO authenticated`);
      await db.query('GRANT SELECT ON threatlint_private.github_links TO authenticated');
      // 0005 does not repair what 0008 made: it names it.
      await assert.rejects(
        db.migrate('0005'),
        /authenticated must execute exactly its own functions.*svc_github_record/,
      );
      await db.migrate('0008');
      const held = await one(
        db,
        `SELECT has_function_privilege('authenticated', $1, 'EXECUTE') AS fn,
           has_table_privilege('authenticated', 'threatlint_private.github_links', 'SELECT') AS tbl`,
        [RECORD],
      );
      assert.deepEqual(held, { fn: false, tbl: false });
      await db.query(
        'GRANT EXECUTE ON FUNCTION threatlint_private.op_members(bigint, text) TO service_role',
      );
      await assert.rejects(
        db.migrate('0008'),
        /service_role must execute exactly its own functions.*op_members/,
      );
    });
  });
});
