'use strict';

/**
 * Organizations in Supabase: the database contract (deploy/supabase/organizations-contract.md),
 * checked against migration 0004 (deploy/supabase/migrations/0004_threatlint_organizations.sql)
 * applied over 0001 (the shared library it replaces), 0002 (the web gateway's directory, which it
 * leaves as it is) and 0003 (the report list's agent aliases, which it does not require) on a real
 * PostgreSQL server. The parts of Supabase it relies on are stubbed
 * (helpers/supabase-pg.cjs): the API roles anon, authenticated and service_role with Supabase's
 * default privileges, auth.users and auth.identities with auth.uid() and auth.jwt() reading
 * request.jwt.claims as PostgREST sets them, storage.buckets and storage.objects, the
 * supabase_realtime publication, and the web gateway's role threatlint_gateway. A person acts as
 * PostgREST runs their request (SET LOCAL ROLE authenticated with their JWT claims); the web gateway
 * acts as its own role (SET LOCAL ROLE threatlint_gateway), and 0002's functions run as service_role
 * (the project's secret key).
 *
 * The suite checks the contract, not the migration's text: a refusal by its SQLSTATE and the code
 * before the colon of its message, an answer by the shape the contract names. Nothing is deleted
 * (contract §1): where a row used to go, the suite reads its status and end time.
 *
 * The people: Alice, Bob, Carol and Dave (GitHub accounts 1000001 to 1000004) and octocat (583231),
 * each a Supabase user with one GitHub identity whose verified email is <login>@example.com, which
 * the migration never reads or stores.
 *
 * Opt-in like shared-library-rls.test.cjs: every scenario is skipped unless
 * THREATLINT_TEST_DATABASE_URL names a loopback postgres:// server whose role is a superuser (each
 * scenario creates its own database threatlint_supabase_<hex> and drops it afterwards).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const model = require('../lib/data/library-model.cjs');
const { publishedReport } = require('./helpers/library-conformance.cjs');
const {
  supabaseDatabase,
  migrationSql,
  personRole,
  transaction,
  runAs,
  addIdentity,
  addGithubPerson,
  signInAgain,
  uploadAs,
  SKIP,
  DATABASE_URL,
  GATEWAY_ROLE,
  ANON_ROLE,
  BUCKET,
} = require('./helpers/supabase-pg.cjs');

// ── People ───────────────────────────────────────────────────────────────────

/** A person who signs in with GitHub: Supabase user n (a UUID of that digit) and account githubId. */
function githubPerson(n, githubId, login, name) {
  const digit = String(n);
  return Object.freeze({
    userId: `${digit.repeat(8)}-${digit.repeat(4)}-4${digit.repeat(3)}-8${digit.repeat(3)}-${digit.repeat(12)}`,
    githubId,
    login,
    name,
    email: `${login}@example.com`,
  });
}
const ALICE = githubPerson(1, 1000001, 'alice', 'Alice Example');
const BOB = githubPerson(2, 1000002, 'bob', 'Bob Example');
const CAROL = githubPerson(3, 1000003, 'carol', 'Carol Example');
const DAVE = githubPerson(4, 1000004, 'dave', 'Dave Example');
const OCTOCAT = githubPerson(5, 583231, 'octocat', 'The Octocat');
const EVERYONE = Object.freeze([ALICE, BOB, CAROL, DAVE, OCTOCAT]);
// Two more, for scenarios about people Threatlint has never recorded.
const EVE = githubPerson(6, 1000006, 'eve', 'Eve Example');
const FRANK = githubPerson(7, 1000007, 'frank', 'Frank Example');
// A company-managed account (Enterprise Managed Users): its username ends in _<short code>.
const MANAGED = githubPerson(8, 1000008, 'mona-cat_octo', 'Mona Cat');

// ── The contract ─────────────────────────────────────────────────────────────

const ORIGIN = 'aaaaaaaa-0000-4000-8000-0000000000a1';
const ORG_ID = /^org_[0-9a-f]{32}$/;
const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const RESERVED = Object.freeze([
  'admin',
  'api',
  'app',
  'assets',
  'auth',
  'c',
  'login',
  'logout',
  'management',
  'new',
  'settings',
  'static',
  'www',
]);
/** An organization id nobody created. */
const NO_ORG = `org_${'0'.repeat(32)}`;
const MIB = 1024 ** 2;
const GIB = 1024 ** 3;
const DEFAULT_SIZE = 90;
const MIME = Object.freeze({
  md: 'text/markdown',
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
});

/** The desktop wrappers (EXECUTE authenticated) and their named arguments, in order. */
const DESKTOP = Object.freeze({
  threatlint_sync_me: [],
  threatlint_create_organization: ['p_name', 'p_request'],
  threatlint_accept_organization: ['p_org'],
  threatlint_decline_organization: ['p_org'],
  threatlint_open_organization: ['p_org'],
  threatlint_leave_organization: ['p_org'],
  threatlint_delete_organization: ['p_org'],
  threatlint_members: ['p_org'],
  threatlint_add_member: ['p_org', 'p_github_id', 'p_login', 'p_name', 'p_role'],
  threatlint_invite: ['p_org', 'p_login', 'p_role'],
  threatlint_revoke_invitation: ['p_org', 'p_invitation'],
  threatlint_set_role: ['p_org', 'p_github_id', 'p_role'],
  threatlint_remove_member: ['p_org', 'p_github_id'],
  threatlint_publish_report: ['p_org', 'p_report', 'p_findings'],
  threatlint_delete_report: ['p_org', 'p_id'],
  threatlint_my_versions: ['p_org'],
  threatlint_id_taken: ['p_org', 'p_id'],
  threatlint_list_reports: ['p_org', 'p'],
  threatlint_list_findings: ['p_org', 'p'],
  threatlint_facets: ['p_org'],
  threatlint_get_report: ['p_org', 'p_id'],
  threatlint_stale_objects: ['p_org', 'p_limit'],
  threatlint_organization_state: ['p_org'],
  threatlint_metric_reports: ['p_org', 'p_after'],
  threatlint_metric_facts: ['p_org', 'p_reports'],
});
/** The desktop operations the gateway has a twin of (threatlint_gw_<name>, p_actor first). */
const TWINS = Object.freeze([
  'create_organization',
  'accept_organization',
  'decline_organization',
  'open_organization',
  'leave_organization',
  'delete_organization',
  'members',
  'add_member',
  'invite',
  'revoke_invitation',
  'set_role',
  'remove_member',
  'organization_state',
  'metric_reports',
  'metric_facts',
]);
/**
 * The gateway wrappers (EXECUTE threatlint_gateway only) and their named arguments, in order. The
 * gateway's add_member also takes p_via ('github_account' by default, or 'email_invitation') and,
 * for an emailed invitation only, p_invited_at (when it was made).
 */
const GATEWAY = Object.freeze({
  threatlint_gw_sync_person: ['p_actor', 'p_login', 'p_name', 'p_fresh_at'],
  ...Object.fromEntries(
    TWINS.map(name => [`threatlint_gw_${name}`, ['p_actor', ...DESKTOP[`threatlint_${name}`]]]),
  ),
  threatlint_gw_add_member: ['p_actor', ...DESKTOP.threatlint_add_member, 'p_via', 'p_invited_at'],
  threatlint_gw_membership: ['p_actor', 'p_org'],
  threatlint_gw_organization: ['p_id', 'p_slug'],
});
/** The helpers policies call, which keep EXECUTE for authenticated (caller_github_id too). */
const POLICY_HELPERS = Object.freeze([
  'caller_github_id',
  'is_pending_object',
  'may_change_object',
  'may_read_object',
  'may_upload_object',
  'my_org_ids',
]);
/** The roles that reach the database from outside: Supabase's API roles and the gateway's. */
const API_ROLES = Object.freeze(['anon', 'authenticated', 'service_role', 'threatlint_gateway']);
/** The project's secret key: a request without a token runs as service_role. */
const SERVICE_ROLE = Object.freeze({
  role: 'service_role',
  claims: Object.freeze({ role: 'service_role' }),
});
/** 0004's own tables in threatlint_private. */
const ORGANIZATION_TABLES = Object.freeze([
  'events',
  'invitations',
  'memberships',
  'organization_changes',
  'organizations',
  'people',
  'schema_version',
  'settings',
  'upload_hours',
  'upload_totals',
]);
/** 0001's library tables, moved into threatlint_private by 0004's first application. */
const ARCHIVE_TABLES = Object.freeze([
  'archive_0001_findings',
  'archive_0001_members',
  'archive_0001_reports',
]);
const PRIVATE_TABLES = Object.freeze([...ORGANIZATION_TABLES, ...ARCHIVE_TABLES]);
/** 0004's library tables in public. */
const LIBRARY_TABLES = Object.freeze([
  'threatlint_findings',
  'threatlint_report_files',
  'threatlint_report_versions',
  'threatlint_reports',
]);
/** Every table of 0004 and the archives (schema.name): each has both no-delete triggers. */
const KEPT_TABLES = Object.freeze([
  ...PRIVATE_TABLES.map(name => `threatlint_private.${name}`),
  ...LIBRARY_TABLES.map(name => `public.${name}`),
]);
/** The web gateway's directory (0002) in public, which 0004 leaves as it is. */
const DIRECTORY_TABLES = Object.freeze([
  'threatlint_invitation_claims',
  'threatlint_invitation_events',
  'threatlint_invitation_tokens',
  'threatlint_invitations',
  'threatlint_organizations',
]);
/** How a membership ends (contract §4). */
const END_REASONS = Object.freeze(['declined', 'dropped', 'left', 'removed', 'revoked']);
/** How an invitation ends (contract §4). */
const INVITATION_ENDS = Object.freeze(['dropped', 'revoked', 'superseded', 'used']);
const SETTINGS = Object.freeze({
  org_report_quota: 200,
  org_byte_quota: 500 * MIB,
  person_report_quota: 2000,
  person_byte_quota: 2 * GIB,
  person_history_rows: 1000000,
  orgs_per_creator: 10,
  orgs_per_creator_per_day: 3,
  members_per_org: 500,
  pending_per_org: 200,
  adds_per_org_per_hour: 100,
  daily_new_orgs: 500,
  daily_new_people: 5000,
  daily_upload_bytes: 20 * GIB,
  organizations_enabled: true,
  minimum_client: null,
});

const SYNC_KEYS = [
  'canCreate',
  'lastOrgId',
  'minimumClient',
  'organizations',
  'person',
  'retrySoon',
];
const PERSON_KEYS = ['githubId', 'login', 'name'];
const ENTRY_KEYS = [
  'accepted',
  'addedAt',
  'addedBy',
  'createdAt',
  'id',
  'name',
  'opened',
  'role',
  'slug',
  'suspended',
];
const MEMBER_KEYS = [
  'accepted',
  'addedAt',
  'addedBy',
  'githubId',
  'invitation',
  'invitedAs',
  'login',
  'name',
  'role',
  'via',
];
const INVITATION_KEYS = ['createdAt', 'expiresAt', 'id', 'invitedBy', 'login', 'role'];
/** 0001's severity counts, as the answers carry them. */
const NO_SEVERITIES = Object.freeze({
  CRITICAL: 0,
  HIGH: 0,
  MEDIUM: 0,
  LOW: 0,
  INFO: 0,
  UNSPECIFIED: 0,
});
/** The keys 0001's library answers carry (get_report, list_reports with 0003, list_findings, facets). */
const LIBRARY_ANSWER_KEYS = Object.freeze({
  report: [
    'agent_id',
    'conversion_note',
    'created_at',
    'finding_count',
    'formats',
    'has_docx',
    'has_pdf',
    'id',
    'label',
    'local',
    'origin',
    'owner_id',
    'owner_name',
    'published_at',
    'quality',
    'quality_issue_count',
    'quality_status',
    'severity_counts',
    'source_kind',
    'source_label',
    'summary',
    'title',
    'updated_at',
    'upload',
    'version',
    'workspace',
  ],
  finding: [
    'body',
    'confidence',
    'cwe',
    'disposition',
    'evidence',
    'finding_id',
    'fingerprint',
    'located',
    'location',
    'position',
    'rule',
    'scanner',
    'severity',
    'title',
    'unverified',
  ],
  listed: [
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
  ],
  listedFinding: [
    'confidence',
    'created_at',
    'cwe',
    'disposition',
    'finding_id',
    'fingerprint',
    'id',
    'local',
    'location',
    'origin',
    'owner_id',
    'owner_name',
    'position',
    'report_id',
    'report_title',
    'rule',
    'scanner',
    'severity',
    'source_kind',
    'source_label',
    'title',
    'unverified',
  ],
  reportFacet: ['count', 'mine', 'source_kind'],
  findingFacet: ['count', 'disposition', 'mine', 'severity', 'unverified'],
});
const MEMBERSHIP_KEYS = ['accepted', 'name', 'role', 'slug', 'suspended'];
const ORGANIZATION_KEYS = ['createdAt', 'deleted', 'id', 'name', 'slug', 'suspended'];

/** The SQL type of each named RPC argument. */
const TYPES = Object.freeze({
  p_org: 'text',
  p_name: 'text',
  p_request: 'uuid',
  p_github_id: 'bigint',
  p_login: 'text',
  p_role: 'text',
  p_via: 'text',
  p_invitation: 'uuid',
  p_report: 'jsonb',
  p_findings: 'jsonb',
  p_id: 'text',
  p: 'jsonb',
  p_limit: 'integer',
  p_after: 'text',
  p_reports: 'jsonb',
  p_actor: 'bigint',
  p_fresh_at: 'timestamptz',
  p_invited_at: 'timestamptz',
  p_slug: 'text',
});

// ── Calls ────────────────────────────────────────────────────────────────────

const keys = value => Object.keys(value).sort();
/** A GitHub number as text, whether the answer carries a number or a string. */
const number = value => (value === null || value === undefined ? value : String(value));
const isDate = value => typeof value === 'string' && !Number.isNaN(Date.parse(value));
const who = actor => (actor.userId ? personRole(actor) : actor);

/**
 * SELECT public.<fn>(name => $n::type, …) as who (a person, or { role, claims }), each argument named
 * as PostgREST passes it: the answer (jsonb as a value, void as null).
 */
async function call(db, actor, fn, args = {}) {
  const { sql, params } = callSql(fn, args);
  const { rows } = await runAs(db, who(actor), sql, params);
  return rows[0].result;
}

/** The statement and parameters of call(). */
function callSql(fn, args = {}) {
  const names = Object.keys(args);
  for (const name of names) assert.ok(TYPES[name], `the SQL type of ${name}`);
  const list = names.map((name, n) => `${name} => $${n + 1}::${TYPES[name]}`).join(', ');
  const params = names.map(name => {
    const value = args[name];
    return value !== null && typeof value === 'object' ? JSON.stringify(value) : value;
  });
  return { sql: `SELECT public.${fn}(${list}) AS result`, params };
}

/** A desktop RPC public.threatlint_<name>. */
const desk = (db, actor, name, args = {}) => call(db, actor, `threatlint_${name}`, args);
/** A gateway RPC public.threatlint_gw_<name>, as the gateway's role. */
const gw = (db, name, args = {}) => call(db, GATEWAY_ROLE, `threatlint_gw_${name}`, args);

/** One statement as the project owner, with request.jwt.claims set (rolled back afterwards). */
async function asOwnerWithClaims(db, claims, sql, params = []) {
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
      JSON.stringify(claims),
    ]);
    return (await client.query(sql, params)).rows;
  } finally {
    await client.query('ROLLBACK').catch(() => {});
    client.release();
  }
}

/** threatlint_private.caller_github_id() for these claims, as text (or null). */
async function callerId(db, claims) {
  const rows = await asOwnerWithClaims(
    db,
    claims,
    'SELECT threatlint_private.caller_github_id()::text AS id',
  );
  return rows[0].id;
}

// ── Refusals ─────────────────────────────────────────────────────────────────

/** A refusal with SQLSTATE state whose message is '<one of codes>: …'. */
function refusal(state, ...codes) {
  return error => {
    assert.equal(error.code, state, error.message);
    assert.ok(
      codes.some(code => String(error.message).startsWith(`${code}:`)),
      `expected ${codes.join(' or ')}: ${error.message}`,
    );
    return true;
  };
}

const NOT_SIGNED_IN = refusal('42501', 'not_signed_in');
const NOT_MEMBER = refusal('42501', 'not_member');
const NOT_ACCEPTED = refusal('42501', 'not_accepted');
const FORBIDDEN = refusal('42501', 'forbidden');
const INVALID = refusal('P0001', 'invalid');
const NOT_FOUND = refusal('P0001', 'not_found');
const CONFLICT = refusal('P0001', 'conflict');
const LIMIT = refusal('P0001', 'limit');
const LAST_ADMIN = refusal('P0001', 'last_admin');
const SUSPENDED = refusal('P0001', 'suspended');
/** The no-delete triggers (contract §1): DELETE and TRUNCATE, and UPDATE of events. */
const HARD_DELETE_REFUSED = refusal('P0001', 'hard_delete_refused');
const APPEND_ONLY = refusal('P0001', 'append_only');
// The library keeps 0001's refusal codes for the data it is given (contract §2).
/** A library quota: 0001's library_quota_exceeded:<quota>, with 0001's quota names. */
const quota = name => refusal('P0001', `library_quota_exceeded:${name}`);
const INVALID_REPORT = refusal('P0001', 'library_invalid_report');
/** A declared file that is not in storage, or not of the declared size. */
const ARTIFACT_MISSING = refusal('P0001', 'library_artifact_missing');
const OWNER_CONFLICT = refusal('P0001', 'library_owner_conflict');
/** Row level security, a missing grant or a refusing wrapper: SQLSTATE 42501. */
const DENIED = error => {
  assert.equal(error.code, '42501', error.message);
  return true;
};
/** PostgreSQL's own refusal: no EXECUTE, no USAGE, no table grant. */
const PERMISSION_DENIED = error => {
  assert.equal(error.code, '42501', error.message);
  assert.match(error.message, /^permission denied/);
  return true;
};

/** An outcome: { value } or { error }. */
const settle = promise =>
  promise.then(
    value => ({ value }),
    error => ({ error }),
  );

/** Refused with 42501, or changed no row: what RLS answers a write it hides. */
async function changesNothing(promise, what) {
  const outcome = await settle(promise);
  if (outcome.error) DENIED(outcome.error);
  else assert.equal(outcome.value.rowCount, 0, what);
}

// ── The database ─────────────────────────────────────────────────────────────

const one = async (db, sql, params = []) => (await db.query(sql, params)).rows[0] ?? null;
const all = async (db, sql, params = []) => (await db.query(sql, params)).rows;
/** The database's clock moved by interval, as text (microseconds kept). */
const clock = async (db, interval = '0 seconds') =>
  (await one(db, 'SELECT (clock_timestamp() + $1::interval)::text AS at', [interval])).at;

/** Changes settings (column = value) as the project owner. */
async function configure(db, values) {
  for (const [column, value] of Object.entries(values)) {
    assert.match(column, /^[a-z_]+$/);
    await db.query(`UPDATE threatlint_private.settings SET ${column} = $1`, [value]);
  }
}

/** The person's current membership of orgId (ended_at null), or null. */
const membershipOf = (db, orgId, person) =>
  one(
    db,
    `SELECT * FROM threatlint_private.memberships
     WHERE org_id = $1 AND github_id = $2 AND ended_at IS NULL`,
    [orgId, person.githubId],
  );
/** Every membership row of the person in orgId, current or ended, oldest first. */
const membershipsOf = (db, orgId, person) =>
  all(
    db,
    `SELECT * FROM threatlint_private.memberships WHERE org_id = $1 AND github_id = $2
     ORDER BY added_at, ended_at NULLS LAST`,
    [orgId, person.githubId],
  );
/** The person's last ended membership of orgId (its end_reason, ended_by, ended_at), or null. */
const endedOf = (db, orgId, person) =>
  one(
    db,
    `SELECT * FROM threatlint_private.memberships
     WHERE org_id = $1 AND github_id = $2 AND ended_at IS NOT NULL
     ORDER BY ended_at DESC LIMIT 1`,
    [orgId, person.githubId],
  );
/** The ended membership fields of a row, for one assertion (its reason one of the contract's). */
function ending(row) {
  if (!row) return row;
  assert.ok(END_REASONS.includes(row.end_reason), `end_reason ${row.end_reason}`);
  return {
    reason: row.end_reason,
    by: row.ended_by === null ? null : String(row.ended_by),
    at: row.ended_at !== null,
  };
}
const INVITATION_COLUMNS = `id::text, login, role, invited_by::text, status, status_by::text,
  status_at, created_at, extract(epoch FROM expires_at - created_at)::float8 AS lifetime,
  expires_at > now() + interval '6 days' AS fresh`;
/** The open invitations of orgId (pending and not expired), by login. */
const invitationsOf = (db, orgId) =>
  all(
    db,
    `SELECT ${INVITATION_COLUMNS} FROM threatlint_private.invitations
     WHERE org_id = $1 AND status = 'pending' AND expires_at > now() ORDER BY login`,
    [orgId],
  );
/** Every invitation row of orgId, open or ended, oldest first. */
const invitationHistory = (db, orgId) =>
  all(
    db,
    `SELECT ${INVITATION_COLUMNS} FROM threatlint_private.invitations
     WHERE org_id = $1 ORDER BY created_at, login`,
    [orgId],
  );
/** One invitation row by id (its status one of the contract's). */
async function invitationRow(db, id) {
  const row = await one(
    db,
    `SELECT ${INVITATION_COLUMNS} FROM threatlint_private.invitations WHERE id = $1::uuid`,
    [id],
  );
  if (row) assert.ok(['pending', ...INVITATION_ENDS].includes(row.status), `status ${row.status}`);
  return row;
}
const peopleRow = (db, person) =>
  one(db, 'SELECT * FROM threatlint_private.people WHERE github_id = $1', [person.githubId]);
const organizationRow = (db, orgId) =>
  one(db, 'SELECT * FROM threatlint_private.organizations WHERE id = $1', [orgId]);
const lastEvent = async db =>
  Number((await one(db, 'SELECT coalesce(max(id), 0) AS id FROM threatlint_private.events')).id);

/** Waits (up to 3 s) until the backend pid waits for a lock: true when it does. */
async function waitsForLock(db, pid) {
  for (let tries = 0; tries < 120; tries++) {
    const row = await one(db, 'SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1', [pid]);
    if (row?.wait_event_type === 'Lock') return true;
    await delay(25);
  }
  return false;
}

/**
 * Whether the call pending on backend pid (a callIn() promise) first waits for a lock ('waits') or
 * answers ('answered'); 'neither' after 3 s.
 */
async function waitsOrAnswers(db, pid, pending) {
  let answered = false;
  pending.then(() => {
    answered = true;
  });
  for (let tries = 0; tries < 120 && !answered; tries++) {
    const row = await one(db, 'SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1', [pid]);
    if (row?.wait_event_type === 'Lock') return 'waits';
    await delay(25);
  }
  return answered ? 'answered' : 'neither';
}

/** A connection of the project owner holding these rows (FOR UPDATE) until release(). */
async function holdRows(db, sql, params = []) {
  const client = await db.pool.connect();
  await client.query('BEGIN');
  try {
    await client.query(sql, params);
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    client.release();
    throw error;
  }
  let released = false;
  return async () => {
    if (released) return;
    released = true;
    try {
      await client.query('COMMIT');
    } finally {
      client.release();
    }
  };
}

/** call() on request (an open transaction()), settled: { value } (its result) or { error }. */
const callIn = (request, fn, args) => {
  const { sql, params } = callSql(fn, args);
  return settle(request.client.query(sql, params).then(result => result.rows[0].result));
};

/** A connection of its own to db (a new session: PL/pgSQL compiles every function anew there). */
async function freshClient(db) {
  const { Client } = require('pg');
  const url = new URL(DATABASE_URL);
  url.pathname = `/${db.name}`;
  const client = new Client({ connectionString: url.href });
  await client.connect();
  return client;
}

/** The statements of a migration, split as psql sends them (quotes, dollar quotes and comments kept). */
function statements(sql) {
  const parts = [];
  const dollar = /\$[A-Za-z_]*\$/y;
  const skipTo = (text, from) => {
    const at = sql.indexOf(text, from);
    return at === -1 ? sql.length : at + text.length;
  };
  let start = 0;
  let index = 0;
  while (index < sql.length) {
    dollar.lastIndex = index;
    const tag = dollar.exec(sql);
    if (sql.startsWith('--', index)) index = skipTo('\n', index);
    else if (sql[index] === "'" || sql[index] === '"') index = skipTo(sql[index], index + 1);
    else if (tag) index = skipTo(tag[0], index + tag[0].length);
    else if (sql[index] === ';') {
      parts.push(sql.slice(start, index + 1));
      start = ++index;
    } else index++;
  }
  return parts.filter(part => part.replace(/--[^\n]*/g, '').trim() !== ';');
}

/** A new project: 0001, 0002, 0003, then 0004 twice, with these people signed up with GitHub. */
async function project(t, people = EVERYONE) {
  const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003', '0004'] });
  for (const person of people) await addGithubPerson(db, person);
  return db;
}

/**
 * 0001's library holding a member, a report with two findings and the report's file in the bucket
 * (as the project owner wrote them, as 0001's RPCs would have): what 0004 archives.
 */
async function seedLibrary(db) {
  const { userId } = await bareUser(db);
  const version = 'a'.repeat(24);
  const name = `${userId}/kept-report/${version}/report.md`;
  await db.query(
    `INSERT INTO public.threatlint_members (user_id, display_name, email)
     VALUES ($1, 'Alice', 'alice@example.com')`,
    [userId],
  );
  await db.query(
    `INSERT INTO public.threatlint_reports (id, owner_id, origin, agent_id, title, created_at,
       version, published_at, updated_at)
     VALUES ('kept-report', $1, $2, 'appsec-code-reviewer', 'Kept', 1700000000000, $3, 0, 0)`,
    [userId, ORIGIN, version],
  );
  await db.query(
    `INSERT INTO public.threatlint_findings (report_id, owner_id, position, finding_id, created_at)
     VALUES ('kept-report', $1, 0, 'F-1', 1700000000000), ('kept-report', $1, 1, 'F-2', 1700000000000)`,
    [userId],
  );
  await db.query(
    `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
     VALUES ($1, $2, $3, '{"size": 1}')`,
    [BUCKET, name, userId],
  );
  return { userId, version, name };
}

/** The rows of a table, each as jsonb text, sorted: what "rows unchanged" compares. */
async function rowsOf(db, table) {
  const { rows } = await db.query(`SELECT to_jsonb(x)::text AS row FROM ${table} x`);
  return rows.map(row => row.row).sort();
}

/**
 * A new project whose 0001 library holds rows (seedLibrary) when 0004 is first applied (and then
 * again): 0001, 0002, 0003, the seed, 0004 twice. { db, seed, library: 0001's rows as they were }.
 */
async function archivedProject(t, people = EVERYONE) {
  const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003'] });
  const seed = await seedLibrary(db);
  const library = {};
  for (const table of ['members', 'reports', 'findings'])
    library[table] = await rowsOf(db, `public.threatlint_${table}`);
  await db.migrate('0004');
  await db.migrate('0004');
  for (const person of people) await addGithubPerson(db, person);
  return { db, seed, library };
}

/**
 * sql run as the project owner in one transaction with session_replication_role = replica, as a
 * restore or replication tool runs it: only triggers enabled always fire (foreign keys' actions do
 * not). The result.
 */
async function inReplica(db, sql) {
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL session_replication_role = replica');
    const result = await client.query(sql);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

/** The number of rows of every table of 0004 and the archives (KEPT_TABLES). */
async function rowCounts(db) {
  const counts = {};
  for (const table of KEPT_TABLES)
    counts[table] = (await one(db, `SELECT count(*)::int AS n FROM ${table}`)).n;
  return counts;
}

/** A Supabase user with no identity yet. */
async function bareUser(db) {
  const userId = crypto.randomUUID();
  await db.query('INSERT INTO auth.users (id, email, email_confirmed_at) VALUES ($1, $2, now())', [
    userId,
    `${userId.slice(0, 8)}@example.com`,
  ]);
  return { userId };
}

/** The desktop's sign-in sync: the sync answer. */
const signIn = (db, person) => desk(db, person, 'sync_me');

/** person signs in and creates an organization of name: its entry. */
async function organization(db, person, name = 'Acme') {
  await signIn(db, person);
  return desk(db, person, 'create_organization', {
    p_name: name,
    p_request: crypto.randomUUID(),
  });
}

/** admin pins person to orgId (what the administrator typed: login). */
const pin = (db, admin, orgId, person, role = 'analyst', login = person.login) =>
  desk(db, admin, 'add_member', {
    p_org: orgId,
    p_github_id: person.githubId,
    p_login: login,
    p_name: person.name,
    p_role: role,
  });

/** person signs in, admin pins them and they accept: an accepted member of orgId. */
async function join(db, admin, orgId, person, role = 'analyst') {
  await signIn(db, person);
  await pin(db, admin, orgId, person, role);
  return desk(db, person, 'accept_organization', { p_org: orgId });
}

/** admin invites a GitHub username (the only kind of invitation, contract §6). */
const invite = (db, admin, orgId, login, role = 'analyst') =>
  desk(db, admin, 'invite', { p_org: orgId, p_login: login, p_role: role });

/**
 * count organizations of creator, made as create_organization makes them (the creator their accepted
 * administrator) but by hand as the project owner, as the limits of one sign-in take many: each pins
 * the people pinned (unaccepted viewers) and invites login as a viewer, an hour ago. Their ids.
 */
async function crowdOf(db, creator, count, login, pinned = []) {
  const { rows } = await db.query(
    `WITH made AS (
       INSERT INTO threatlint_private.organizations (id, slug, name, created_by)
       SELECT 'org_' || md5(gen_random_uuid()::text), 'crowd-' || n, 'Crowd ' || n, $1
       FROM generate_series(1, $2::int) n
       RETURNING id
     ), administrators AS (
       INSERT INTO threatlint_private.memberships (id, org_id, github_id, role, via, accepted_at)
       SELECT gen_random_uuid(), made.id, $1, 'administrator', 'creator', now() FROM made
     ), pins AS (
       INSERT INTO threatlint_private.memberships (id, org_id, github_id, role, via, pinned_login,
         added_by)
       SELECT gen_random_uuid(), made.id, p.github_id, 'viewer', 'github_account', p.login, $1
       FROM made, unnest($4::bigint[], $5::text[]) AS p(github_id, login)
     ), invited AS (
       INSERT INTO threatlint_private.invitations (id, org_id, login, role, invited_by,
         created_at, expires_at, status)
       SELECT gen_random_uuid(), made.id, $3, 'viewer', $1, now() - interval '1 hour',
         now() + interval '6 days', 'pending'
       FROM made
     )
     SELECT id FROM made`,
    [
      creator.githubId,
      count,
      login,
      pinned.map(person => person.githubId),
      pinned.map(person => person.login),
    ],
  );
  return rows.map(row => row.id);
}

/** The entry of orgId in a sync answer, or null. */
const entryOf = (answer, orgId) => answer.organizations.find(entry => entry.id === orgId) || null;

/** The gateway's sync of person (GitHub's current login and name), fresh now unless freshAt. */
async function gatewaySync(db, person, { freshAt = null, login = person.login } = {}) {
  return gw(db, 'sync_person', {
    p_actor: person.githubId,
    p_login: login,
    p_name: person.name,
    p_fresh_at: freshAt ?? (await clock(db)),
  });
}

// ── The library ──────────────────────────────────────────────────────────────

let versions = 0;
/** A distinct 24-hex-digit report version. */
function nextVersion() {
  versions++;
  return crypto.createHash('sha256').update(`orgs version ${versions}`).digest('hex').slice(0, 24);
}

/** A PublishedReport with a manifest version. */
const report = (overrides = {}) => publishedReport({ version: nextVersion(), ...overrides });
const objectName = (orgId, id, version, format = 'md') =>
  `${orgId}/${id}/${version}/report.${format}`;
const sha256 = text => crypto.createHash('sha256').update(text).digest('hex');

/** person uploads a file of the report to orgId through the storage policies. */
const upload = (db, person, orgId, published, format = 'md', size = DEFAULT_SIZE, options = {}) =>
  uploadAs(db, personRole(person), objectName(orgId, published.id, published.version, format), {
    size,
    mimetype: MIME[format],
    ...options,
  });

/** The named arguments of threatlint_publish_report, with artifacts { <format>: { sha256, size } }. */
function publishArguments(orgId, published, { formats = ['md'], sizes = {}, artifacts } = {}) {
  const { findings, ...fields } = model.normalizePublishedReport(published);
  return {
    p_org: orgId,
    p_report: {
      ...fields,
      sourceKind: published.sourceKind ?? fields.sourceKind,
      origin: ORIGIN,
      formats: { md: true, pdf: formats.includes('pdf'), docx: formats.includes('docx') },
      artifacts:
        artifacts ??
        Object.fromEntries(
          formats.map(format => [
            format,
            {
              sha256: sha256(`${published.id}/${published.version}/${format}`),
              size: sizes[format] ?? DEFAULT_SIZE,
            },
          ]),
        ),
    },
    p_findings: findings,
  };
}

/** person uploads the report's files to orgId (unless files is false) and publishes it there. */
async function publish(db, person, orgId, published, options = {}) {
  const { formats = ['md'], sizes = {}, files = true } = options;
  if (files)
    for (const format of formats)
      await upload(db, person, orgId, published, format, sizes[format] ?? DEFAULT_SIZE);
  return desk(db, person, 'publish_report', publishArguments(orgId, published, options));
}

/** count characters of random base64, which pglz cannot compress: stored at their full size. */
const noise = count =>
  crypto
    .randomBytes(Math.ceil((count * 3) / 4) + 3)
    .toString('base64')
    .slice(0, count);

/** The text and jsonb columns of a library table, read from the catalog. */
async function textColumns(db, table) {
  const rows = await all(
    db,
    `SELECT attname FROM pg_attribute
     WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped
       AND atttypid IN ('text'::regtype, 'jsonb'::regtype)
     ORDER BY attnum`,
    [table],
  );
  return rows.map(row => row.attname);
}

/**
 * What the versions keep, as the bounds on every version measure it (contract §6): the stored size
 * (pg_column_size) of every text and jsonb column of each version's row and of its findings' rows,
 * of the versions of reports owned by owner (a person), of orgId, of report reportId and of version,
 * as given. The columns are read from the catalog, so none is left out.
 */
async function storedBytes(
  db,
  { owner = null, orgId = null, reportId = null, version = null } = {},
) {
  const sum = async table =>
    (await textColumns(db, table))
      .map(column => `coalesce(pg_column_size(x.${column}), 0)`)
      .join(' + ');
  const where = `($1::bigint IS NULL OR r.owner_github_id = $1)
    AND ($2::text IS NULL OR x.org_id = $2) AND ($3::text IS NULL OR x.report_id = $3)
    AND ($4::text IS NULL OR x.version = $4)`;
  const row = await one(
    db,
    `SELECT (SELECT coalesce(sum(${await sum('public.threatlint_report_versions')}), 0)
         FROM public.threatlint_report_versions x
           JOIN public.threatlint_reports r ON r.org_id = x.org_id AND r.id = x.report_id
         WHERE ${where})
       + (SELECT coalesce(sum(${await sum('public.threatlint_findings')}), 0)
         FROM public.threatlint_findings x
           JOIN public.threatlint_reports r ON r.org_id = x.org_id AND r.id = x.report_id
         WHERE ${where}) AS bytes`,
    [owner?.githubId ?? null, orgId, reportId, version],
  );
  return Number(row.bytes);
}

/**
 * The bytes version published of person would add in orgId (storedBytes of that version once
 * written), measured by uploading its file and publishing it in a transaction that is rolled back,
 * with the quotas out of the way: nothing of it stays.
 */
async function storedBytesOf(db, person, orgId, published) {
  const client = await db.pool.connect();
  const on = { query: (sql, params) => client.query(sql, params) };
  try {
    await client.query('BEGIN');
    await client.query(
      'UPDATE threatlint_private.settings SET person_byte_quota = $1, person_report_quota = 1000000',
      [2 ** 50],
    );
    await client.query(
      'UPDATE threatlint_private.organizations SET byte_quota = $1, report_quota = 1000000 WHERE id = $2',
      [2 ** 50, orgId],
    );
    const role = personRole(person);
    await client.query(`SET LOCAL ROLE ${role.role}`);
    await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
      JSON.stringify(role.claims),
    ]);
    await client.query(
      `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
       VALUES ($1, $2, $3, $4, '{}')`,
      [
        BUCKET,
        objectName(orgId, published.id, published.version),
        role.claims.sub,
        JSON.stringify({ size: DEFAULT_SIZE, mimetype: MIME.md }),
      ],
    );
    const { sql, params } = callSql(
      'threatlint_publish_report',
      publishArguments(orgId, published),
    );
    assert.equal((await client.query(sql, params)).rows[0].result.status, 'published');
    await client.query('RESET ROLE');
    return await storedBytes(on, { orgId, reportId: published.id, version: published.version });
  } finally {
    await client.query('ROLLBACK').catch(() => {});
    client.release();
  }
}

/**
 * A new version of base, published by person in orgId, without findings, whose texts take exactly
 * bytes as stored (storedBytesOf): its summary is random text of the length that makes them so.
 */
async function versionOfStoredBytes(db, person, orgId, base, bytes) {
  const empty = { ...base, version: nextVersion(), findings: [], summary: '' };
  const filler = noise(8000);
  let length = bytes - (await storedBytesOf(db, person, orgId, empty));
  for (let tries = 0; tries < 4 && length >= 0; tries++) {
    const version = { ...empty, summary: filler.slice(0, length) };
    const stored = await storedBytesOf(db, person, orgId, version);
    if (stored === bytes) return version;
    length += bytes - stored;
  }
  return assert.fail(`no version of base takes exactly ${bytes} bytes as stored`);
}

/** The object names person reads through the storage select policy. */
async function readable(db, person) {
  const { rows } = await runAs(
    db,
    personRole(person),
    'SELECT name FROM storage.objects ORDER BY name COLLATE "C"',
  );
  return rows.map(row => row.name);
}

/**
 * The refusal of migration version ('0001' or '0003') applied over 0004: its first statement raises
 * with a message naming 0004 and that migration (contract §10).
 */
const reappliedOver0004 = version => error => {
  assert.match(
    String(error.message),
    new RegExp(
      `^Migration 0004 \\(organizations\\) is applied: this migration \\(${version}\\) must not be applied again`,
    ),
  );
  return true;
};

/** An agent's current id and the retired id rows published before its rename keep (main's 0003). */
const CURRENT_AGENT = 'appsec-findings-reviewer';
const RETIRED_AGENT = 'appsec-fp-reviewer';

/**
 * The publish arguments of published to orgId as a Workbench sends them, with its agent id and its
 * local record's agent id as given (publishArguments maps a retired id to the current one) and,
 * unless undefined, agents: the agent's current and retired ids, which a publish of an earlier
 * version compares agent ids through. They are p_report.agents (contract §6), as list_reports takes
 * p.agents.
 */
function publishedAs(orgId, published, { agentId, localAgentId = agentId, agents } = {}) {
  const args = publishArguments(orgId, published);
  return {
    ...args,
    p_report: {
      ...args.p_report,
      agentId,
      local: { ...args.p_report.local, agentId: localAgentId },
      ...(agents === undefined ? {} : { agents }),
    },
  };
}

/**
 * The report list's agent filter, as 0003's list has it (contract §6): Alice publishes in a new Acme
 * reports stored under the current id of one agent, under its retired id (one of them deleted) and
 * under another agent, then lists them with p.agent and p.agents.
 */
async function assertAgentFilters(db) {
  const acme = await organization(db, ALICE, 'Acme');
  const other = report({ createdAt: 1_700_000_400_000 });
  const current = report({ agentId: CURRENT_AGENT, createdAt: 1_700_000_300_000 });
  const retired = report({ createdAt: 1_700_000_200_000 });
  const gone = report({ createdAt: 1_700_000_100_000 });
  await publish(db, ALICE, acme.id, other);
  await publish(db, ALICE, acme.id, current);
  // A report published before the agent was renamed keeps the id it was stored with (the model
  // maps a retired id to the current one, so the stored id is written into the arguments).
  for (const published of [retired, gone]) {
    await upload(db, ALICE, acme.id, published);
    const args = publishArguments(acme.id, published);
    await desk(db, ALICE, 'publish_report', {
      ...args,
      p_report: { ...args.p_report, agentId: RETIRED_AGENT },
    });
  }
  await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: gone.id });
  const list = p => desk(db, ALICE, 'list_reports', { p_org: acme.id, p });
  const ids = async p => (await list(p)).items.map(item => item.id);
  const listed = [other.id, current.id, retired.id];
  assert.deepEqual(await ids({}), listed, 'newest first, without the deleted one');
  // agent alone matches that stored id only, as before 0003.
  assert.deepEqual(await ids({ agent: CURRENT_AGENT }), [current.id]);
  assert.deepEqual(await ids({ agent: RETIRED_AGENT }), [retired.id]);
  // agents, an array, lists every stored id of the agent and replaces agent.
  const agents = [CURRENT_AGENT, RETIRED_AGENT];
  assert.deepEqual(await ids({ agent: CURRENT_AGENT, agents }), [current.id, retired.id]);
  assert.deepEqual(await ids({ agents }), [current.id, retired.id]);
  assert.deepEqual(await ids({ agent: 'appsec-code-reviewer', agents }), [current.id, retired.id]);
  assert.equal((await list({ agents })).total, 2);
  assert.deepEqual(await ids({ agents, mine: true }), [current.id, retired.id]);
  assert.deepEqual(await ids({ agents, offset: 1, limit: 1 }), [retired.id]);
  // An empty agents lists every report; agents that is no array leaves agent as it is.
  assert.deepEqual(await ids({ agents: [] }), listed);
  assert.deepEqual(await ids({ agent: CURRENT_AGENT, agents: [] }), listed);
  assert.deepEqual(await ids({ agent: CURRENT_AGENT, agents: RETIRED_AGENT }), [current.id]);
  // The row answers the id it was stored with; the Workbench maps it when it reads the row.
  const row = (await list({ agents })).items.find(item => item.id === retired.id);
  assert.equal(row.agent_id, RETIRED_AGENT);
}

/** Every desktop RPC of orgId with plausible arguments: [name, args]. */
function desktopCalls(orgId, reportId = 'aaaaaaaa-0000-4000-8000-00000000ffff') {
  return [
    ['accept_organization', { p_org: orgId }],
    ['decline_organization', { p_org: orgId }],
    ['open_organization', { p_org: orgId }],
    ['leave_organization', { p_org: orgId }],
    ['delete_organization', { p_org: orgId }],
    ['members', { p_org: orgId }],
    [
      'add_member',
      {
        p_org: orgId,
        p_github_id: OCTOCAT.githubId,
        p_login: 'octocat',
        p_name: 'The Octocat',
        p_role: 'viewer',
      },
    ],
    ['invite', { p_org: orgId, p_login: 'octocat', p_role: 'viewer' }],
    ['revoke_invitation', { p_org: orgId, p_invitation: crypto.randomUUID() }],
    ['set_role', { p_org: orgId, p_github_id: OCTOCAT.githubId, p_role: 'viewer' }],
    ['remove_member', { p_org: orgId, p_github_id: OCTOCAT.githubId }],
    ['publish_report', publishArguments(orgId, report())],
    ['delete_report', { p_org: orgId, p_id: reportId }],
    ['my_versions', { p_org: orgId }],
    ['id_taken', { p_org: orgId, p_id: reportId }],
    ['list_reports', { p_org: orgId, p: {} }],
    ['list_findings', { p_org: orgId, p: {} }],
    ['facets', { p_org: orgId }],
    ['get_report', { p_org: orgId, p_id: reportId }],
    ['stale_objects', { p_org: orgId, p_limit: 10 }],
    ['organization_state', { p_org: orgId }],
    ['metric_reports', { p_org: orgId }],
    ['metric_facts', { p_org: orgId, p_reports: [{ id: reportId, version: '0'.repeat(24) }] }],
  ];
}

/** The library RPCs of orgId: [name, args]. */
const libraryCalls = (orgId, reportId) =>
  desktopCalls(orgId, reportId).filter(([name]) =>
    [
      'publish_report',
      'delete_report',
      'my_versions',
      'id_taken',
      'list_reports',
      'list_findings',
      'facets',
      'get_report',
      'stale_objects',
      'organization_state',
      'metric_reports',
      'metric_facts',
    ].includes(name),
  );

/**
 * The calls that need a membership: every one but stale_objects, which lists only the caller's own
 * files and needs none (contract §6).
 */
const memberCalls = calls => calls.filter(([name]) => name !== 'stale_objects');

/** Every gateway RPC that takes p_actor, with plausible arguments for orgId: [name, args]. */
function gatewayCalls(orgId) {
  return [
    [
      'sync_person',
      {
        p_login: 'octocat',
        p_name: 'The Octocat',
        p_fresh_at: '2026-12-01T00:00:00Z',
      },
    ],
    ['create_organization', { p_name: 'Globex', p_request: crypto.randomUUID() }],
    ...desktopCalls(orgId).filter(([name]) => TWINS.includes(name)),
    ['membership', { p_org: orgId }],
  ];
}

// ── The catalog ──────────────────────────────────────────────────────────────

const SCHEMAS = `('public'::regnamespace, 'threatlint_private'::regnamespace)`;

/** What a migration defines: functions, relations, columns, constraints, policies and grants. */
async function catalog(db) {
  return (
    await one(
      db,
      `SELECT jsonb_build_object(
        'functions', (SELECT jsonb_agg(jsonb_build_object(
            'name', p.oid::regprocedure::text, 'source', md5(p.prosrc), 'definer', p.prosecdef,
            'config', p.proconfig, 'acl', p.proacl::text, 'owner', p.proowner::regrole::text,
            'result', pg_get_function_result(p.oid)) ORDER BY p.oid::regprocedure::text)
          FROM pg_proc p WHERE p.pronamespace IN ${SCHEMAS}),
        'relations', (SELECT jsonb_agg(jsonb_build_object(
            'name', c.oid::regclass::text, 'kind', c.relkind, 'rls', c.relrowsecurity,
            'acl', c.relacl::text) ORDER BY c.oid::regclass::text)
          FROM pg_class c WHERE c.relnamespace IN ${SCHEMAS}),
        'columns', (SELECT jsonb_agg(jsonb_build_object(
            'table', a.attrelid::regclass::text, 'name', a.attname,
            'type', format_type(a.atttypid, a.atttypmod), 'notnull', a.attnotnull,
            'default', pg_get_expr(d.adbin, d.adrelid)) ORDER BY a.attrelid::regclass::text, a.attnum)
          FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
            LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
          WHERE c.relnamespace IN ${SCHEMAS} AND c.relkind IN ('r', 'p', 'v')
            AND a.attnum > 0 AND NOT a.attisdropped),
        'constraints', (SELECT jsonb_agg(jsonb_build_object(
            'table', c.conrelid::regclass::text, 'name', c.conname,
            'definition', pg_get_constraintdef(c.oid)) ORDER BY c.conrelid::regclass::text, c.conname)
          FROM pg_constraint c WHERE c.connamespace IN ${SCHEMAS}),
        'indexes', (SELECT jsonb_agg(i.indexdef ORDER BY i.schemaname, i.indexname)
          FROM pg_indexes i WHERE i.schemaname IN ('public', 'threatlint_private')),
        'triggers', (SELECT jsonb_agg(pg_get_triggerdef(g.oid) ORDER BY g.tgrelid::regclass::text, g.tgname)
          FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid
          WHERE NOT g.tgisinternal
            AND c.relnamespace IN ('public'::regnamespace, 'threatlint_private'::regnamespace, 'storage'::regnamespace)),
        'policies', (SELECT jsonb_agg(jsonb_build_object(
            'table', p.schemaname || '.' || p.tablename, 'name', p.policyname, 'command', p.cmd,
            'roles', p.roles, 'using', p.qual, 'check', p.with_check)
            ORDER BY p.schemaname, p.tablename, p.policyname)
          FROM pg_policies p WHERE p.schemaname IN ('public', 'threatlint_private', 'storage')),
        'schemas', (SELECT jsonb_agg(jsonb_build_object('name', n.nspname, 'acl', n.nspacl::text)
            ORDER BY n.nspname)
          FROM pg_namespace n WHERE n.nspname IN ('public', 'threatlint_private', 'storage', 'auth')),
        'bucket', (SELECT to_jsonb(b) - 'created_at' - 'updated_at'
          FROM storage.buckets b WHERE b.id = 'threatlint-reports'),
        'publication', (SELECT jsonb_agg(t.schemaname || '.' || t.tablename
            ORDER BY t.schemaname, t.tablename)
          FROM pg_publication_tables t WHERE t.pubname = 'supabase_realtime'),
        'roles', (SELECT jsonb_agg(jsonb_build_object(
            'name', r.rolname, 'login', r.rolcanlogin, 'bypassrls', r.rolbypassrls) ORDER BY r.rolname)
          FROM pg_roles r WHERE r.rolname = ANY($1::text[]))
      ) AS catalog`,
      [API_ROLES],
    )
  ).catalog;
}

/** Every row of the threatlint tables and the bucket's objects (schema_version without its time). */
async function contents(db) {
  const tables = await all(
    db,
    `SELECT c.oid::regclass::text AS name FROM pg_class c
     WHERE c.relkind IN ('r', 'p')
       AND (c.relnamespace = 'threatlint_private'::regnamespace
         OR (c.relnamespace = 'public'::regnamespace AND c.relname LIKE 'threatlint\\_%'))`,
  );
  const result = {};
  for (const { name } of tables)
    result[name] = (
      await one(
        db,
        `SELECT coalesce(jsonb_agg(to_jsonb(x) - 'applied_at' ORDER BY to_jsonb(x)::text), '[]') AS rows
         FROM ${name} x`,
      )
    ).rows;
  result['storage.objects'] = (
    await one(
      db,
      `SELECT coalesce(jsonb_agg(jsonb_build_object('name', o.name, 'owner', o.owner_id,
         'metadata', o.metadata, 'user_metadata', o.user_metadata) ORDER BY o.name), '[]') AS rows
       FROM storage.objects o`,
    )
  ).rows;
  return result;
}

/** The tables of the supabase_realtime publication (schema.table), in order. */
async function realtimeTables(db) {
  const rows = await all(
    db,
    `SELECT schemaname || '.' || tablename AS name FROM pg_publication_tables
     WHERE pubname = 'supabase_realtime' ORDER BY 1`,
  );
  return rows.map(row => row.name);
}

/**
 * 0004 applied over a supabase_realtime publication that would publish its tables: refused by its
 * first statement (the preconditions), with a message that names the publication and matches each of
 * patterns, so neither psql without --single-transaction (each statement committed, stopping at the
 * first error) nor one transaction changes anything.
 */
async function assertRealtimeRefused(db, ...patterns) {
  const before = { contents: await contents(db), realtime: await realtimeTables(db) };
  const refused = error => {
    assert.match(error.message, /supabase_realtime/);
    assert.doesNotMatch(error.message, /Verification failed/);
    for (const pattern of patterns) assert.match(error.message, pattern);
    return true;
  };
  const [first, ...rest] = statements(migrationSql('0004'));
  assert.ok(rest.length > 0);
  await assert.rejects(db.query(first), refused, 'its first statement');
  await assert.rejects(db.migrate('0004'), refused, 'in one transaction');
  assert.deepEqual(
    { contents: await contents(db), realtime: await realtimeTables(db) },
    before,
    'nothing changed',
  );
}

/**
 * The functions (schema.name) role may execute among the threatlint ones, but the project owner's
 * optional Before User Created hook (README step 6), which keeps the grants the owner gave it.
 */
async function executable(db, role) {
  const rows = await all(
    db,
    `SELECT n.nspname || '.' || p.proname AS name
     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE ((n.nspname = 'public' AND p.proname LIKE 'threatlint%') OR n.nspname = 'threatlint_private')
       AND p.proname <> 'threatlint_before_user_created'
       AND has_function_privilege($1, p.oid, 'EXECUTE')`,
    [role],
  );
  return [...new Set(rows.map(row => row.name))].sort();
}

/**
 * The functions migration 0002 (the web gateway's directory) creates, as schema.name: 0004 leaves
 * them, their settings and their grants as they are (contract §10).
 */
function directoryFunctions() {
  const created = migrationSql('0002').matchAll(
    /create\s+or\s+replace\s+function\s+((?:public|threatlint_private)\.\w+)/gi,
  );
  return [...new Set([...created].map(match => match[1]))].sort();
}

/** 0002's RPCs (public.threatlint_gateway_*), the only functions service_role executes. */
const directoryRpcs = () =>
  directoryFunctions().filter(name => name.startsWith('public.threatlint_gateway_'));

/**
 * The tables of KEPT_TABLES (or tables) that lack a no-delete trigger: { table, delete, truncate },
 * each true when the table has a BEFORE DELETE row trigger, or BEFORE TRUNCATE statement trigger,
 * that fires always (tgenabled 'A'), also with session_replication_role = replica. pg_trigger.tgtype
 * bits: 1 row, 2 before, 8 delete, 32 truncate.
 */
async function noDeleteTriggers(db, tables = KEPT_TABLES) {
  return all(
    db,
    `SELECT n.name AS table,
       coalesce(bool_or(t.tgtype::int & 11 = 11 AND t.tgenabled = 'A'), false) AS delete,
       coalesce(bool_or(t.tgtype::int & 35 = 34 AND t.tgenabled = 'A'), false) AS truncate
     FROM unnest($1::text[]) AS n(name)
       LEFT JOIN pg_trigger t ON t.tgrelid = n.name::regclass AND NOT t.tgisinternal
     GROUP BY n.name ORDER BY n.name`,
    [tables],
  );
}

/** The foreign keys from or to the tables of KEPT_TABLES that cascade a delete or an update. */
async function cascades(db) {
  return all(
    db,
    `SELECT c.conrelid::regclass::text AS table, c.conname AS name, c.confdeltype, c.confupdtype
     FROM pg_constraint c
     WHERE c.contype = 'f'
       AND (c.conrelid = ANY($1::text[]::regclass[]) OR c.confrelid = ANY($1::text[]::regclass[]))
       AND (c.confdeltype = 'c' OR c.confupdtype = 'c')`,
    [KEPT_TABLES],
  );
}

/**
 * The closing assertions of §10, checked from outside. strays: public threatlint_ tables a 0001 run
 * created again over 0004, which it leaves as they are (they may be read, never written).
 */
async function assertGrants(db, { strays = [] } = {}) {
  assert.deepEqual(await executable(db, 'anon'), [], 'anon executes no threatlint function');
  assert.deepEqual(
    await executable(db, 'authenticated'),
    [
      ...Object.keys(DESKTOP).map(name => `public.${name}`),
      ...POLICY_HELPERS.map(name => `threatlint_private.${name}`),
    ].sort(),
    'authenticated executes exactly the desktop wrappers and the policy helpers',
  );
  assert.deepEqual(
    await executable(db, 'threatlint_gateway'),
    Object.keys(GATEWAY)
      .map(name => `public.${name}`)
      .sort(),
    'threatlint_gateway executes exactly the gateway wrappers',
  );
  const rpcs = directoryRpcs();
  assert.ok(rpcs.length > 0, '0002 creates gateway RPCs');
  assert.deepEqual(
    await executable(db, 'service_role'),
    rpcs,
    'service_role executes exactly 0002’s threatlint_gateway_* functions and none of 0004’s',
  );
  for (const role of API_ROLES) {
    const schema = await one(
      db,
      `SELECT has_schema_privilege($1, 'threatlint_private', 'USAGE') AS usage,
         has_schema_privilege($1, 'threatlint_private', 'CREATE') AS create`,
      [role],
    );
    assert.deepEqual(schema, { usage: false, create: false }, `${role} on threatlint_private`);
  }
  const tables = await all(
    db,
    `SELECT c.oid::regclass::text AS name, c.relname, n.nspname AS schema, c.relrowsecurity AS rls
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p')
       AND ((n.nspname = 'public' AND c.relname LIKE 'threatlint\\_%') OR n.nspname = 'threatlint_private')`,
  );
  assert.deepEqual(
    tables
      .filter(table => table.schema === 'public')
      .map(table => table.name)
      .sort(),
    [...LIBRARY_TABLES, ...DIRECTORY_TABLES, ...strays].sort(),
    'the public threatlint tables are 0004’s library and 0002’s directory',
  );
  assert.deepEqual(
    tables
      .filter(table => table.schema === 'threatlint_private')
      .map(table => table.relname)
      .sort(),
    [...PRIVATE_TABLES].sort(),
    'the private tables are 0004’s and the archives of 0001',
  );
  for (const table of tables) {
    assert.equal(table.rls, true, `${table.name} has row level security`);
    for (const role of API_ROLES) {
      // A column grant counts as a grant (has_table_privilege alone does not see one).
      const { write, read, any } = await one(
        db,
        `SELECT has_table_privilege($1, $2::regclass, 'INSERT, UPDATE, DELETE, TRUNCATE')
             OR has_any_column_privilege($1, $2::regclass, 'INSERT, UPDATE') AS write,
           has_table_privilege($1, $2::regclass, 'SELECT') AS read,
           has_table_privilege($1, $2::regclass,
             'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
             OR has_any_column_privilege($1, $2::regclass, 'SELECT, INSERT, UPDATE, REFERENCES')
             AS any`,
        [role, table.name],
      );
      assert.equal(write, false, `${role} writes ${table.name}`);
      if (table.schema === 'threatlint_private')
        assert.equal(any, false, `${role} holds a grant on ${table.name}`);
      else if (!strays.includes(table.name)) {
        const reads = role === 'authenticated' && LIBRARY_TABLES.includes(table.name);
        assert.equal(read, reads, `${role} reads ${table.name}`);
      }
    }
  }
  const published = await one(
    db,
    `SELECT count(*)::int AS n FROM pg_publication_tables
     WHERE pubname = 'supabase_realtime'
       AND (schemaname = 'threatlint_private' OR tablename LIKE 'threatlint\\_%')`,
  );
  assert.equal(published.n, 0, 'no threatlint table in supabase_realtime');
  for (const row of await noDeleteTriggers(db))
    assert.deepEqual(
      row,
      { table: row.table, delete: true, truncate: true },
      `${row.table} has both no-delete triggers`,
    );
  assert.deepEqual(await cascades(db), [], 'no foreign key of 0004’s tables cascades');
}

describe('Feature: organizations in Supabase (migration 0004)', { skip: SKIP }, () => {
  describe('Rule: 0004 archives 0001 once, is applied again without change, leaves 0002 working, needs no 0003, and neither 0001 nor 0003 can return', () => {
    it("Scenario: Given 0001, 0002 and 0003 applied to an empty project when 0004 is applied then 0001's tables are archived in threatlint_private, its helpers, RPCs (0003's report list too) and storage policies are gone, refuse keeps its signature and schema_version holds 0004", async t => {
      const db = await project(t, []);
      assert.equal(
        (await one(db, "SELECT to_regclass('public.threatlint_members')::text AS name")).name,
        null,
      );
      for (const table of ARCHIVE_TABLES)
        assert.equal(
          (await one(db, 'SELECT to_regclass($1)::text AS name', [`threatlint_private.${table}`]))
            .name,
          `threatlint_private.${table}`,
          table,
        );
      for (const signature of [
        'threatlint_private.is_member()',
        'threatlint_private.may_upload(text)',
        'public.threatlint_publish_report(jsonb, jsonb)',
        'public.threatlint_delete_report(text)',
        'public.threatlint_my_versions()',
        'public.threatlint_id_taken(text)',
        'public.threatlint_list_reports(jsonb)',
        'public.threatlint_list_findings(jsonb)',
        'public.threatlint_facets()',
        'public.threatlint_get_report(text)',
        'public.threatlint_stale_objects(integer)',
      ])
        assert.equal(
          (await one(db, 'SELECT to_regprocedure($1)::text AS name', [signature])).name,
          null,
          signature,
        );
      // 0002's functions call refuse(text, text): it stays, with 0001's signature.
      assert.equal(
        (await one(db, "SELECT to_regprocedure('threatlint_private.refuse(text, text)') AS f")).f,
        'threatlint_private.refuse(text,text)',
      );
      const policies = await all(
        db,
        "SELECT policyname FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects'",
      );
      for (const name of [
        'threatlint: members read reports',
        'threatlint: members upload own reports',
        'threatlint: members replace own reports',
        'threatlint: members delete own reports',
      ])
        assert.ok(!policies.some(policy => policy.policyname === name), name);
      const applied = await all(db, 'SELECT version FROM threatlint_private.schema_version');
      assert.ok(
        applied.some(row => row.version === '0004'),
        JSON.stringify(applied),
      );
      // The bucket keeps 0001's limits and three types.
      assert.deepEqual(
        await one(
          db,
          `SELECT public, file_size_limit::bigint::text AS size, allowed_mime_types AS types
           FROM storage.buckets WHERE id = $1`,
          [BUCKET],
        ),
        { public: false, size: '33554432', types: Object.values(MIME) },
      );
      await assertGrants(db);
    });

    it('Scenario: Given 0001 holding a member, a report with findings and its file when 0004 is applied (twice) then the three tables move to threatlint_private unchanged, out of every role’s reach, the file stays in the bucket where no policy reaches it, and organizations start empty', async t => {
      const { db, seed, library } = await archivedProject(t);
      for (const table of ['members', 'reports', 'findings']) {
        const archive = `threatlint_private.archive_0001_${table}`;
        assert.deepEqual(await rowsOf(db, archive), library[table], archive);
        assert.ok(library[table].length > 0, `0001's ${table} held rows`);
        assert.equal(
          (await one(db, 'SELECT to_regclass($1)::text AS name', [`public.threatlint_${table}`]))
            ?.name ?? null,
          table === 'members' ? null : `threatlint_${table}`,
          `public.threatlint_${table} is ${table === 'members' ? 'gone' : '0004’s own'}`,
        );
      }
      // The archives are 0004's to keep: row level security, no grants, both no-delete triggers.
      for (const row of await noDeleteTriggers(
        db,
        ARCHIVE_TABLES.map(name => `threatlint_private.${name}`),
      ))
        assert.deepEqual(row, { table: row.table, delete: true, truncate: true }, row.table);
      await assertGrants(db);
      // The file stays, and no policy reaches it: not its uploader, who has no GitHub identity,
      // nor any member of an organization.
      assert.deepEqual(
        (await one(db, 'SELECT name FROM storage.objects WHERE bucket_id = $1', [BUCKET])).name,
        seed.name,
      );
      assert.deepEqual(await readable(db, { userId: seed.userId }), []);
      const acme = await organization(db, ALICE, 'Acme');
      assert.deepEqual(await readable(db, ALICE), []);
      assert.deepEqual(await desk(db, ALICE, 'stale_objects', { p_org: acme.id, p_limit: 10 }), []);
      // Organizations start empty: nothing of 0001 is carried into them.
      for (const table of LIBRARY_TABLES)
        assert.equal(
          (await one(db, `SELECT count(*)::int AS n FROM public.${table}`)).n,
          0,
          `public.${table}`,
        );
      assert.equal((await desk(db, ALICE, 'list_reports', { p_org: acme.id, p: {} })).total, 0);
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.organizations')).n,
        1,
      );
    });

    it("Scenario: Given 0004 applied when 0001 is applied again then 0001's first statement raises its refusal naming 0004 and 0001, and the catalog and rows are unchanged", async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await publish(db, ALICE, acme.id, report());
      assert.match(statements(migrationSql('0001'))[0], /schema_version/, 'its first statement');
      const before = { catalog: await catalog(db), contents: await contents(db) };
      await assert.rejects(db.migrate('0001'), reappliedOver0004('0001'));
      assert.deepEqual({ catalog: await catalog(db), contents: await contents(db) }, before);
    });

    it("Scenario: Given 0004 applied over 0001, 0002 and 0003 when 0003 is applied again then 0003's first statement raises its own refusal naming 0004 and 0003, the catalog and rows are unchanged, and the report list is still 0004's", async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report();
      await publish(db, ALICE, acme.id, published);
      assert.match(statements(migrationSql('0003'))[0], /schema_version/, 'its first statement');
      const before = { catalog: await catalog(db), contents: await contents(db) };
      await assert.rejects(db.migrate('0003'), reappliedOver0004('0003'));
      assert.deepEqual({ catalog: await catalog(db), contents: await contents(db) }, before);
      assert.equal(
        (await one(db, "SELECT to_regprocedure('public.threatlint_list_reports(jsonb)') AS f")).f,
        null,
        '0003’s list over 0001’s tables is not back',
      );
      assert.deepEqual(
        (await desk(db, ALICE, 'list_reports', { p_org: acme.id, p: { agents: [] } })).items.map(
          item => item.id,
        ),
        [published.id],
      );
    });

    it('Scenario: Given 0001 and 0002 without 0003 when 0004 is applied (twice) then it succeeds with the catalog it makes over 0003, schema_version holds 0004, its report list takes agents as 0003’s does, and 0003 applied afterwards is refused', async t => {
      const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0004'] });
      for (const person of EVERYONE) await addGithubPerson(db, person);
      const overAliases = await project(t, []);
      assert.deepEqual(await catalog(db), await catalog(overAliases));
      assert.deepEqual(
        (await all(db, 'SELECT version FROM threatlint_private.schema_version')).map(
          row => row.version,
        ),
        ['0004'],
      );
      await assertGrants(db);
      await assertAgentFilters(db);
      const before = { catalog: await catalog(db), contents: await contents(db) };
      await assert.rejects(db.migrate('0003'), reappliedOver0004('0003'));
      assert.deepEqual({ catalog: await catalog(db), contents: await contents(db) }, before);
    });

    it('Scenario: Given organizations, members, ended memberships, invitations, published reports and changed settings when 0004 is applied once more then the catalog, the grants and every row are unchanged', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await pin(db, ALICE, acme.id, CAROL, 'viewer');
      await invite(db, ALICE, acme.id, 'dave', 'viewer');
      await invite(db, ALICE, acme.id, 'dave', 'analyst');
      await publish(db, ALICE, acme.id, report(), { formats: ['md', 'pdf'] });
      const republished = report();
      await publish(db, BOB, acme.id, republished);
      await publish(db, BOB, acme.id, { ...republished, version: nextVersion() });
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: CAROL.githubId });
      await configure(db, { org_report_quota: 7, organizations_enabled: false });
      await db.query(
        'UPDATE threatlint_private.organizations SET byte_quota = 12345678 WHERE id = $1',
        [acme.id],
      );
      const before = { catalog: await catalog(db), contents: await contents(db) };
      await db.migrate('0004');
      assert.deepEqual({ catalog: await catalog(db), contents: await contents(db) }, before);
      await assertGrants(db);
    });

    it('Scenario: Given 0004 with Acme when 0002 is applied again then it succeeds and changes nothing, 0002’s gateway functions still work as service_role beside 0004, which service_role cannot reach, and 0004 applied again after it still holds its closing assertions', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await invite(db, ALICE, acme.id, 'dave', 'viewer');
      await publish(db, BOB, acme.id, report());
      const before = { catalog: await catalog(db), contents: await contents(db) };
      await db.migrate('0002');
      assert.deepEqual({ catalog: await catalog(db), contents: await contents(db) }, before);
      await assertGrants(db);

      // The web gateway's directory, as main's gateway calls it with the secret key.
      const rpc = async (name, body) =>
        (
          await runAs(
            db,
            SERVICE_ROLE,
            `SELECT public.threatlint_gateway_${name}($1::jsonb) AS result`,
            [JSON.stringify(body)],
          )
        ).rows[0].result;
      const issuer = 'https://tenant.auth0.test/';
      const at = Date.now();
      const directoryOrg = {
        organizationId: 'org_Acme',
        slug: 'acme',
        nameCiphertext: 'v1:0011aabb:AAAA',
      };
      assert.deepEqual(
        await rpc('save_organizations', { issuer, at, organizations: [directoryOrg] }),
        { saved: 1 },
      );
      const invitation = crypto.randomUUID();
      const created = await rpc('create_invitation', {
        issuer,
        at,
        organization: directoryOrg,
        id: invitation,
        emailCiphertext: 'v1:0011aabb:BBBB',
        emailIndex: sha256('octocat-index'),
        emailIndexes: [sha256('octocat-index')],
        role: 'viewer',
        invitedBySubject: `github|${ALICE.githubId}`,
        invitedByNameCiphertext: 'v1:0011aabb:CCCC',
        token: {
          id: crypto.randomUUID(),
          hash: sha256(invitation),
          createdAt: at,
          expiresAt: at + 7 * 86400000,
        },
        limits: { maxOpen: 10, maxEmailsPerDay: 10 },
      });
      assert.equal(created.id, invitation);
      assert.equal(created.status, 'pending');
      const listed = await rpc('list_invitations', { issuer, organizationId: 'org_Acme', at });
      assert.deepEqual(
        listed.map(row => row.id),
        [invitation],
      );
      // Its tables still refuse a delete, also the project owner's.
      await assert.rejects(
        db.query('DELETE FROM public.threatlint_invitations'),
        HARD_DELETE_REFUSED,
      );
      // service_role runs 0002's functions only: 0004's wrappers and tables are out of its reach.
      for (const sql of [
        'SELECT public.threatlint_sync_me() AS result',
        `SELECT public.threatlint_gw_organization(p_id => '${acme.id}') AS result`,
        'SELECT * FROM public.threatlint_reports',
        'SELECT * FROM threatlint_private.organizations',
      ])
        await assert.rejects(runAs(db, SERVICE_ROLE, sql), PERMISSION_DENIED, sql);
      // 0004 still works beside it, and applied again it still holds.
      assert.equal((await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} })).total, 1);
      await db.migrate('0004');
      await assertGrants(db);
      assert.deepEqual(
        (await rpc('list_invitations', { issuer, organizationId: 'org_Acme', at })).map(
          row => row.id,
        ),
        [invitation],
      );
    });

    it('Scenario: Given stray grants to the API roles on 0004’s functions and tables and on threatlint_private when 0004 is applied again then it revokes them and the closing assertions hold', async t => {
      const db = await project(t, []);
      const directory = directoryFunctions();
      const functions = (
        await all(
          db,
          `SELECT p.oid::regprocedure::text AS signature, n.nspname || '.' || p.proname AS name
           FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
           WHERE (n.nspname = 'public' AND p.proname LIKE 'threatlint\\_%')
             OR n.nspname = 'threatlint_private'`,
        )
      ).filter(fn => !directory.includes(fn.name));
      assert.ok(functions.length > Object.keys(DESKTOP).length, 'the functions of 0004');
      for (const fn of functions)
        await db.query(
          `GRANT EXECUTE ON FUNCTION ${fn.signature} TO anon, authenticated, service_role, threatlint_gateway`,
        );
      await db.query(
        `GRANT INSERT, UPDATE, DELETE, TRUNCATE ON public.threatlint_reports,
           public.threatlint_report_versions, public.threatlint_findings,
           public.threatlint_report_files
           TO anon, authenticated, service_role, threatlint_gateway`,
      );
      await db.query(
        'GRANT USAGE ON SCHEMA threatlint_private TO authenticated, anon, service_role, threatlint_gateway',
      );
      await db.query(
        `GRANT SELECT, INSERT ON threatlint_private.memberships, threatlint_private.archive_0001_members
           TO authenticated, service_role`,
      );
      await db.migrate('0004');
      await assertGrants(db);
    });

    it('Scenario: Given 0004 when its settings are read then one row (id true) holds the defaults of the contract, and a second row is refused', async t => {
      const db = await project(t, []);
      const rows = await all(db, 'SELECT * FROM threatlint_private.settings');
      assert.equal(rows.length, 1);
      assert.equal(rows[0].id, true);
      for (const [column, value] of Object.entries(SETTINGS))
        assert.equal(
          typeof value === 'number' ? Number(rows[0][column]) : rows[0][column],
          value,
          column,
        );
      assert.deepEqual(keys(rows[0]), [...Object.keys(SETTINGS), 'id'].sort());
      for (const version of ['1.4', 'v1.4.0', '1.4.0-beta', ''])
        await assert.rejects(
          configure(db, { minimum_client: version }),
          error => error.code === '23514',
          version,
        );
      for (const id of [true, false])
        await assert.rejects(
          db.query('INSERT INTO threatlint_private.settings (id) VALUES ($1)', [id]),
          error => {
            assert.match(String(error.code), /^23/, error.message);
            return true;
          },
          `settings id ${id}`,
        );
    });

    it("Scenario: Given 0004 when threatlint_private is inspected then its tables and the archives have row level security and no grants, and every function 0004 creates is security definer with search_path pg_catalog, pg_temp owned by the migration's role, while 0002's keep their own settings", async t => {
      const db = await project(t, []);
      const tables = await all(
        db,
        `SELECT c.relname, c.relrowsecurity FROM pg_class c
         WHERE c.relnamespace = 'threatlint_private'::regnamespace AND c.relkind IN ('r', 'p')`,
      );
      for (const name of PRIVATE_TABLES)
        assert.ok(
          tables.some(table => table.relname === name),
          `threatlint_private.${name}`,
        );
      for (const table of tables) {
        assert.equal(table.relrowsecurity, true, table.relname);
        for (const role of API_ROLES)
          assert.equal(
            (
              await one(
                db,
                `SELECT has_table_privilege($1, $2::regclass,
                   'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') AS any`,
                [role, `threatlint_private.${table.relname}`],
              )
            ).any,
            false,
            `${role} on ${table.relname}`,
          );
      }
      const directory = directoryFunctions();
      assert.ok(
        directory.includes('threatlint_private.refuse_hard_delete') &&
          directory.includes('public.threatlint_gateway_save_organizations'),
        directory.join(', '),
      );
      const functions = (
        await all(
          db,
          `SELECT p.oid::regprocedure::text AS signature, n.nspname || '.' || p.proname AS name,
             p.proname, p.prosecdef, coalesce(p.proconfig, '{}') AS config,
             p.proowner = (SELECT oid FROM pg_roles WHERE rolname = current_user) AS owned
           FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
           WHERE n.nspname = 'threatlint_private'
             OR (n.nspname = 'public' AND p.proname LIKE 'threatlint\\_%')`,
        )
      ).filter(fn => !directory.includes(fn.name));
      assert.ok(functions.some(fn => fn.proname === 'threatlint_gw_sync_person'));
      for (const name of [
        'caller_github_id',
        'caller_github_claims',
        'my_org_ids',
        'op_sync_person',
        'refuse',
        'severity_rank',
        'finding_id_key',
        ...POLICY_HELPERS,
      ])
        assert.ok(
          functions.some(fn => fn.proname === name),
          `threatlint_private.${name}`,
        );
      for (const signature of [
        'threatlint_private.caller_github_id()',
        'threatlint_private.caller_github_claims()',
        'threatlint_private.my_org_ids()',
        'threatlint_private.may_read_object(text)',
        'threatlint_private.may_upload_object(text)',
        'threatlint_private.may_change_object(text)',
        'threatlint_private.is_pending_object(text)',
        'threatlint_private.op_sync_person(bigint, uuid, text, text, timestamptz)',
      ])
        assert.notEqual(
          (await one(db, 'SELECT to_regprocedure($1)::text AS name', [signature])).name,
          null,
          signature,
        );
      // With an empty search_path PostgreSQL searches the caller's temporary schema first for type
      // names; naming pg_temp last keeps every type the function's own.
      for (const fn of functions) {
        assert.equal(fn.prosecdef, true, `${fn.signature} is security definer`);
        assert.ok(
          fn.config.includes('search_path=pg_catalog, pg_temp'),
          `${fn.signature} sets search_path pg_catalog, pg_temp: ${fn.config}`,
        );
        assert.equal(fn.owned, true, `${fn.signature} is owned by the migration's role`);
      }
      // 0002's functions are left as 0002 made them (search_path '').
      const kept = await all(
        db,
        `SELECT n.nspname || '.' || p.proname AS name, coalesce(p.proconfig, '{}') AS config
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname || '.' || p.proname = ANY($1::text[])`,
        [directory],
      );
      assert.equal(new Set(kept.map(fn => fn.name)).size, directory.length);
      for (const fn of kept)
        assert.ok(fn.config.includes('search_path=""'), `${fn.name}: ${fn.config}`);
    });

    it('Scenario: Given the library and private tables when their keys are read then reports are keyed (org_id, id), versions (org_id, report_id, version), findings (org_id, report_id, version, position), report files (org_id, report_id, version, format), a version references its report, its findings and files it, and a report its current version (deferrable), memberships and invitations by id with at most one current membership and one pending invitation, and the columns are the contract’s', async t => {
      const db = await project(t, []);
      const primaryKey = async table =>
        (
          await one(
            db,
            `SELECT array_agg(a.attname::text ORDER BY k.n) AS columns
             FROM pg_constraint c
               CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(attnum, n)
               JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
             WHERE c.conrelid = $1::regclass AND c.contype = 'p'`,
            [table],
          )
        ).columns;
      assert.deepEqual(await primaryKey('public.threatlint_reports'), ['org_id', 'id']);
      assert.deepEqual(await primaryKey('public.threatlint_report_versions'), [
        'org_id',
        'report_id',
        'version',
      ]);
      assert.deepEqual(await primaryKey('public.threatlint_findings'), [
        'org_id',
        'report_id',
        'version',
        'position',
      ]);
      assert.deepEqual(await primaryKey('public.threatlint_report_files'), [
        'org_id',
        'report_id',
        'version',
        'format',
      ]);
      assert.deepEqual(await primaryKey('threatlint_private.memberships'), ['id']);
      assert.deepEqual(await primaryKey('threatlint_private.invitations'), ['id']);
      assert.deepEqual(await primaryKey('threatlint_private.people'), ['github_id']);
      assert.deepEqual(await primaryKey('threatlint_private.organizations'), ['id']);
      assert.deepEqual(await primaryKey('threatlint_private.events'), ['id']);
      const columnsOf = async table =>
        Object.fromEntries(
          (
            await all(
              db,
              `SELECT a.attname, format_type(a.atttypid, a.atttypmod) AS type, a.attnotnull
               FROM pg_attribute a
               WHERE a.attrelid = $1::regclass AND a.attnum > 0 AND NOT a.attisdropped`,
              [table],
            )
          ).map(row => [row.attname, { type: row.type, notnull: row.attnotnull }]),
        );
      // A report is whose it is, which version is current and whether it is deleted; what a version
      // says is that version's row (contract §5).
      const reports = await columnsOf('public.threatlint_reports');
      assert.deepEqual(Object.keys(reports).sort(), [
        'deleted_at',
        'deleted_by',
        'id',
        'org_id',
        'owner_github_id',
        'updated_at',
        'version',
      ]);
      assert.deepEqual(reports.org_id, { type: 'text', notnull: true });
      assert.deepEqual(reports.owner_github_id, { type: 'bigint', notnull: true });
      assert.deepEqual(reports.deleted_by, { type: 'bigint', notnull: false });
      assert.equal(reports.updated_at.type, 'bigint');
      const versions = await columnsOf('public.threatlint_report_versions');
      assert.deepEqual(Object.keys(versions).sort(), [
        'agent_id',
        'conversion_note',
        'created_at',
        'label',
        'local',
        'org_id',
        'origin',
        'published_at',
        'quality',
        'report_id',
        'source_kind',
        'source_label',
        'summary',
        'title',
        'upload',
        'uploader_id',
        'version',
        'workspace',
      ]);
      assert.deepEqual(versions.org_id, { type: 'text', notnull: true });
      assert.deepEqual(versions.uploader_id, { type: 'uuid', notnull: false });
      assert.equal(versions.published_at.type, 'bigint');
      const foreignKeys = async table =>
        (
          await all(
            db,
            `SELECT c.confrelid::regclass::text AS refers,
               (SELECT array_agg(a.attname::text ORDER BY k.n)
                FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, n)
                  JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) AS columns,
               (SELECT array_agg(a.attname::text ORDER BY k.n)
                FROM unnest(c.confkey) WITH ORDINALITY AS k(attnum, n)
                  JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum) AS refcolumns,
               c.condeferrable AS deferrable, c.confdeltype AS ondelete
             FROM pg_constraint c WHERE c.conrelid = $1::regclass AND c.contype = 'f'`,
            [table],
          )
        )
          .map(key => ({
            ...key,
            to: `${key.refers}(${key.refcolumns.join(', ')})`,
            from: key.columns.join(', '),
          }))
          .sort((a, b) => a.to.localeCompare(b.to));
      /** The foreign keys of table to the library tables: 'from -> to', and whether deferrable. */
      const libraryKeys = async table =>
        (await foreignKeys(table))
          .filter(key => LIBRARY_TABLES.includes(key.refers))
          .map(key => ({ key: `${key.from} -> ${key.to}`, deferrable: key.deferrable }));
      const ofVersion =
        'org_id, report_id, version -> threatlint_report_versions(org_id, report_id, version)';
      for (const table of ['public.threatlint_findings', 'public.threatlint_report_files'])
        assert.deepEqual(
          (await libraryKeys(table)).map(key => key.key),
          [ofVersion],
          `${table} references its version`,
        );
      assert.deepEqual(
        (await libraryKeys('public.threatlint_report_versions')).map(key => key.key),
        ['org_id, report_id -> threatlint_reports(org_id, id)'],
      );
      assert.deepEqual(await libraryKeys('public.threatlint_reports'), [
        {
          key: 'org_id, id, version -> threatlint_report_versions(org_id, report_id, version)',
          deferrable: true,
        },
      ]);
      // The uploader is a Supabase user, set null when that user is deleted.
      assert.deepEqual(
        (await foreignKeys('public.threatlint_report_versions'))
          .filter(key => key.refers === 'auth.users')
          .map(key => [key.from, key.to, key.ondelete]),
        [['uploader_id', 'auth.users(id)', 'n']],
      );
      assert.ok(
        (await foreignKeys('public.threatlint_reports')).some(
          key => key.from === 'org_id' && key.to === 'threatlint_private.organizations(id)',
        ),
        'a report’s organization',
      );
      const findings = await columnsOf('public.threatlint_findings');
      assert.deepEqual(findings.org_id, { type: 'text', notnull: true });
      assert.equal(findings.version?.notnull, true, 'findings.version');
      const files = await columnsOf('public.threatlint_report_files');
      assert.equal(files.format?.type, 'text');
      assert.equal(files.sha256?.type, 'text');
      assert.equal(files.size?.type, 'bigint');
      const memberships = await columnsOf('threatlint_private.memberships');
      assert.deepEqual(Object.keys(memberships).sort(), [
        'accepted_at',
        'added_at',
        'added_by',
        'end_reason',
        'ended_at',
        'ended_by',
        'github_id',
        'id',
        'invitation_id',
        'opened_at',
        'org_id',
        'pinned_login',
        'role',
        'via',
      ]);
      assert.equal(memberships.id.type, 'uuid');
      const invitations = await columnsOf('threatlint_private.invitations');
      for (const column of [
        'id',
        'org_id',
        'login',
        'role',
        'invited_by',
        'created_at',
        'expires_at',
        'status',
        'status_at',
        'status_by',
      ])
        assert.ok(invitations[column], `invitations.${column}`);
      for (const column of ['kind', 'value', 'email'])
        assert.equal(invitations[column], undefined, `invitations.${column}`);
      const people = await columnsOf('threatlint_private.people');
      assert.ok(people.created_at, 'people.created_at');
      assert.ok(
        !Object.keys(people).some(column => /email/.test(column)),
        Object.keys(people).join(', '),
      );
      const organizations = await columnsOf('threatlint_private.organizations');
      assert.deepEqual(organizations.deleted_by, { type: 'bigint', notnull: false });
      const events = await columnsOf('threatlint_private.events');
      for (const column of [
        'id',
        'at',
        'actor',
        'org_id',
        'kind',
        'subject_github_id',
        'membership_id',
        'invitation_id',
        'report_id',
        'role',
        'reason',
        'count',
      ])
        assert.ok(events[column], `events.${column}`);
      assert.equal(events.id.type, 'bigint');
      assert.equal(events.count.type, 'integer');
      const indexes = (
        await all(
          db,
          `SELECT indexdef FROM pg_indexes
           WHERE schemaname = 'threatlint_private' AND tablename IN ('memberships', 'invitations', 'organizations')`,
        )
      ).map(row => row.indexdef);
      const has = (pattern, what) =>
        assert.ok(
          indexes.some(text => pattern.test(text)),
          `${what}:\n${indexes.join('\n')}`,
        );
      has(
        /^CREATE UNIQUE INDEX \S+ ON threatlint_private\.memberships USING btree \(org_id, github_id\) WHERE \(ended_at IS NULL\)$/,
        'one current membership per (org_id, github_id)',
      );
      has(
        /^CREATE UNIQUE INDEX \S+ ON threatlint_private\.invitations USING btree \(org_id, login\) WHERE \(status = 'pending'::text\)$/,
        'one pending invitation per (org_id, login)',
      );
      has(
        /^CREATE UNIQUE INDEX \S+ ON threatlint_private\.organizations USING btree \(created_by, creation_request\)$/,
        'unique (created_by, creation_request)',
      );
    });

    it('Scenario: Given the project owner writes organizations by hand when an id, a slug or a name breaks the grammar then the table refuses it', async t => {
      const db = await project(t);
      await signIn(db, ALICE);
      const insert = (id, slug, name) =>
        db.query(
          `INSERT INTO threatlint_private.organizations (id, slug, name, created_by, creation_request)
           VALUES ($1, $2, $3, $4, $5)`,
          [id, slug, name, ALICE.githubId, crypto.randomUUID()],
        );
      const fresh = () => `org_${crypto.randomBytes(16).toString('hex')}`;
      await insert(fresh(), 'northwind', 'Northwind');
      const violates = error => {
        assert.match(String(error.code), /^23/, error.message);
        return true;
      };
      const cases = [
        ['org-1', 'id-dash', 'Dash'],
        ['org_', 'id-empty', 'Empty'],
        ['org_ab!', 'id-bang', 'Bang'],
        [fresh(), 'northwind', 'Northwind again'],
        ...RESERVED.map(slug => [fresh(), slug, `Reserved ${slug}`]),
        [fresh(), 'Northwind', 'Upper'],
        [fresh(), 'n', 'Short'],
        [fresh(), 'x'.repeat(49), 'Long'],
        [fresh(), '-north', 'Leading dash'],
        [fresh(), 'north-', 'Trailing dash'],
        [fresh(), 'north--wind', 'Double dash'],
        [fresh(), 'north_wind', 'Underscore'],
        [fresh(), 'empty-name', ''],
        [fresh(), 'blank-name', '   '],
        [fresh(), 'long-name', 'x'.repeat(81)],
        [fresh(), 'control-name', 'North\u0007wind'],
        [fresh(), 'bidi-name', '\u202eNorthwind'],
      ];
      for (const [id, slug, name] of cases)
        await assert.rejects(insert(id, slug, name), violates, JSON.stringify([id, slug, name]));
      await insert(fresh(), 'x'.repeat(48), 'y'.repeat(80));
    });

    it('Scenario: Given 0001 is run again over 0004 one statement at a time, going on past its refusal, when 0004 is applied again then nothing of 0001’s rules is left, the members table that run made is left as it is but unwritable, the archives are unchanged; a stray storage policy naming the bucket fails the closing assertions', async t => {
      const { db, library } = await archivedProject(t);
      const leftovers = async () => ({
        policies: (
          await all(
            db,
            `SELECT policyname FROM pg_policies
             WHERE schemaname = 'storage' AND tablename = 'objects'
               AND policyname IN ('threatlint: members read reports',
                 'threatlint: members upload own reports', 'threatlint: members replace own reports',
                 'threatlint: members delete own reports')`,
          )
        ).length,
        // 0001's RPCs: the ones without p_org (0002's gateway functions take only p).
        rpcs: (
          await all(
            db,
            `SELECT p.oid::regprocedure::text AS name FROM pg_proc p
             WHERE p.pronamespace = 'public'::regnamespace AND p.proname LIKE 'threatlint\\_%'
               AND NOT 'p_org' = ANY (coalesce(p.proargnames, '{}'))
               AND p.proname NOT LIKE 'threatlint\\_gw\\_%'
               AND p.proname NOT LIKE 'threatlint\\_gateway\\_%'
               AND p.proname NOT IN ('threatlint_sync_me', 'threatlint_create_organization')`,
          )
        ).map(row => row.name),
        members: (await one(db, "SELECT to_regclass('public.threatlint_members')::text AS t")).t,
        helper: (await one(db, "SELECT to_regprocedure('threatlint_private.is_member()') AS f")).f,
        reportsPolicies: (
          await all(
            db,
            `SELECT qual FROM pg_policies
             WHERE schemaname = 'public' AND tablename = 'threatlint_reports'`,
          )
        ).map(row => row.qual),
      });
      const outcomes = [];
      for (const statement of statements(migrationSql('0001')))
        outcomes.push({ statement, ...(await settle(db.query(statement))) });
      // Its first statement is the refusal: 0004 is applied.
      assert.match(outcomes[0].statement, /schema_version/);
      assert.ok(outcomes[0].error, 'the first statement of 0001 raises');
      const stray = await leftovers();
      assert.ok(stray.policies > 0, 'the run left 0001’s storage policies');
      assert.ok(stray.rpcs.length && stray.members && stray.helper, JSON.stringify(stray));

      await db.migrate('0004');
      const after = await leftovers();
      assert.deepEqual(
        { policies: after.policies, rpcs: after.rpcs, helper: after.helper },
        { policies: 0, rpcs: [], helper: null },
      );
      assert.ok(after.reportsPolicies.length > 0);
      for (const qual of after.reportsPolicies) assert.match(qual, /my_org_ids/);
      // The table the run made again is left as it is (contract §10), and no API role writes it.
      assert.equal(after.members, 'threatlint_members');
      await assertGrants(db, { strays: ['threatlint_members'] });
      for (const table of ['members', 'reports', 'findings'])
        assert.deepEqual(
          await rowsOf(db, `threatlint_private.archive_0001_${table}`),
          library[table],
          table,
        );

      await db.query(
        `CREATE POLICY "reads the reports bucket" ON storage.objects FOR SELECT TO authenticated
         USING (bucket_id = 'threatlint-reports')`,
      );
      await assert.rejects(db.migrate('0004'), /polic/i);
    });

    it('Scenario: Given the project owner created the README’s Before User Created hook (step 6) on 0001 when 0004 is applied, and again, then it succeeds, the hook keeps its grants and settings, and the closing assertions leave it out', async t => {
      const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003'] });
      const text = fs.readFileSync(README, 'utf8');
      const section = text.split(/^## /m).find(part => part.startsWith('6. '));
      const [block] = [...section.matchAll(/```sql\n([\s\S]*?)```/g)].map(match => match[1]);
      // supabase_auth_admin is Supabase's own role, which the stub does not have.
      for (const statement of statements(block))
        if (!statement.includes('supabase_auth_admin')) await db.query(statement);
      const hook = async () =>
        one(
          db,
          `SELECT p.prosecdef, p.proconfig,
             has_function_privilege('authenticated', p.oid, 'EXECUTE') AS authenticated,
             has_function_privilege('anon', p.oid, 'EXECUTE') AS anon
           FROM pg_proc p
           WHERE p.oid = 'public.threatlint_before_user_created(jsonb)'::regprocedure`,
        );
      const before = await hook();
      assert.deepEqual(before, {
        prosecdef: false,
        proconfig: null,
        authenticated: false,
        anon: false,
      });
      await db.migrate('0004');
      await db.migrate('0004');
      assert.deepEqual(await hook(), before);
      await assertGrants(db);
    });

    it('Scenario: Given the project owner turned Realtime on for 0001’s reports and findings (the supabase_realtime publication) when 0004 is first applied, and again, then it succeeds, the archived tables are out of the publication, and its other tables stay in it', async t => {
      const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003'] });
      await db.query('CREATE TABLE public.chat_messages (id bigint PRIMARY KEY)');
      await db.query(
        `ALTER PUBLICATION supabase_realtime
         ADD TABLE public.threatlint_reports, public.threatlint_findings, public.chat_messages`,
      );
      const realtime = async () =>
        (
          await all(
            db,
            `SELECT schemaname || '.' || tablename AS name FROM pg_publication_tables
             WHERE pubname = 'supabase_realtime' ORDER BY 1`,
          )
        ).map(row => row.name);
      await db.migrate('0004');
      assert.deepEqual(await realtime(), ['public.chat_messages']);
      await db.migrate('0004');
      assert.deepEqual(await realtime(), ['public.chat_messages']);
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.schema_version')).n,
        1,
      );
      await assertGrants(db);
    });

    it('Scenario: Given the project owner made supabase_realtime publish every table of schema public (FOR TABLES IN SCHEMA public), which takes in 0002’s tables as it would 0004’s library tables, when 0004 is applied then it is refused by its first statement, before any change, with a message naming the publication and what to do, as the rest of 0004 would fail its closing assertion there (moving 0001’s tables out of public takes only those out); once the owner takes the schema out and adds back the table they stream, 0004 applies, and again, and only that table is in the publication', async t => {
      const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003'] });
      await db.query('CREATE TABLE public.chat_messages (id bigint PRIMARY KEY)');
      await db.query('DROP PUBLICATION supabase_realtime');
      await db.query('CREATE PUBLICATION supabase_realtime FOR TABLES IN SCHEMA public');
      const published = await realtimeTables(db);
      for (const table of [
        'public.chat_messages',
        'public.threatlint_invitations',
        'public.threatlint_reports',
      ])
        assert.ok(published.includes(table), `${table} is published`);
      await assertRealtimeRefused(db, /FOR TABLES IN SCHEMA/, /drop tables in schema public/);

      // Without that first statement, 0004 still fails, at its closing assertion, and changes
      // nothing: 0001's tables leave the publication with schema public, but the library tables 0004
      // creates in public, and 0002's, are in it.
      const before = { contents: await contents(db), realtime: await realtimeTables(db) };
      const [, ...rest] = statements(migrationSql('0004'));
      await assert.rejects(db.query(rest.join('\n')), error => {
        assert.match(
          error.message,
          /^Verification failed: .* is in the supabase_realtime publication$/,
        );
        for (const table of [
          'public.threatlint_invitations',
          'public.threatlint_reports',
          'public.threatlint_report_versions',
          'public.threatlint_findings',
        ])
          assert.ok(error.message.includes(table), `${table} in: ${error.message}`);
        assert.doesNotMatch(error.message, /archive_0001/);
        return true;
      });
      assert.deepEqual(
        { contents: await contents(db), realtime: await realtimeTables(db) },
        before,
        'nothing changed',
      );

      await db.query('ALTER PUBLICATION supabase_realtime DROP TABLES IN SCHEMA public');
      await db.query('ALTER PUBLICATION supabase_realtime ADD TABLE public.chat_messages');
      await db.migrate('0004');
      await db.migrate('0004');
      assert.deepEqual(await realtimeTables(db), ['public.chat_messages']);
      await assertGrants(db);
    });

    it('Scenario: Given the project owner made supabase_realtime a publication FOR ALL TABLES when 0004 is applied then it is refused by its first statement, before any change, with a message naming the publication and what to do; once the owner creates it again with the table they stream, 0004 applies, and again, and only that table is in the publication, and a publication FOR ALL TABLES made afterwards refuses 0004 again alike', async t => {
      const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003'] });
      await db.query('CREATE TABLE public.chat_messages (id bigint PRIMARY KEY)');
      await db.query('DROP PUBLICATION supabase_realtime');
      await db.query('CREATE PUBLICATION supabase_realtime FOR ALL TABLES');
      await assertRealtimeRefused(db, /FOR ALL TABLES/, /create publication supabase_realtime/);

      await db.query('DROP PUBLICATION supabase_realtime');
      await db.query('CREATE PUBLICATION supabase_realtime FOR TABLE public.chat_messages');
      await db.migrate('0004');
      await db.migrate('0004');
      assert.deepEqual(await realtimeTables(db), ['public.chat_messages']);
      await assertGrants(db);

      await db.query('DROP PUBLICATION supabase_realtime');
      await db.query('CREATE PUBLICATION supabase_realtime FOR ALL TABLES');
      await assertRealtimeRefused(db, /FOR ALL TABLES/, /create publication supabase_realtime/);
    });
  });

  describe('Rule: a person is the GitHub account of their one GitHub identity', () => {
    it("Scenario: Given a person's GitHub identity when the claims are read then the login is preferred_username lower-cased (else user_name), the name full_name (else name), fresh_at the time GitHub last answered (the identity's updated_at, never its last_sign_in_at, which Auth leaves at the first sign-in), no email is read, and user_metadata is never read", async t => {
      const db = await project(t, []);
      const octo = { userId: OCTOCAT.userId };
      await db.query(
        `INSERT INTO auth.users (id, email, email_confirmed_at, raw_user_meta_data)
         VALUES ($1, 'mallory@example.com', now(), $2)`,
        [
          octo.userId,
          JSON.stringify({
            preferred_username: 'mallory',
            user_name: 'mallory',
            full_name: 'Mallory',
            email: 'mallory@example.com',
            email_verified: true,
          }),
        ],
      );
      await addIdentity(db, octo.userId, {
        provider: 'github',
        providerId: 583231,
        identityData: {
          sub: '583231',
          preferred_username: 'OctoCat',
          user_name: 'someone-else',
          full_name: 'The Octocat',
          name: 'Not This',
          email: 'OctoCat@Example.COM',
          email_verified: true,
        },
      });
      const claims = personRole(octo, {
        claims: {
          email: 'mallory@example.com',
          user_metadata: { preferred_username: 'mallory', email: 'mallory@example.com' },
        },
      }).claims;
      const claimsOf = async (person, jwt = personRole(person).claims) =>
        (
          await asOwnerWithClaims(
            db,
            jwt,
            `SELECT c.github_id::text AS github_id, c.login, c.display_name,
               c.fresh_at = i.updated_at AS fresh
             FROM threatlint_private.caller_github_claims() c
               CROSS JOIN auth.identities i WHERE i.user_id = $1`,
            [person.userId],
          )
        )[0];
      assert.equal(await callerId(db, claims), '583231');
      assert.deepEqual(await claimsOf(octo, claims), {
        github_id: '583231',
        login: 'octocat',
        display_name: 'The Octocat',
        fresh: true,
      });
      const answer = await desk(db, personRole(octo, { claims }), 'sync_me');
      assert.deepEqual(
        { ...answer.person, githubId: number(answer.person.githubId) },
        { githubId: '583231', login: 'octocat', name: 'The Octocat' },
      );

      const mona = await bareUser(db);
      await addIdentity(db, mona.userId, {
        provider: 'github',
        providerId: 1000006,
        identityData: {
          user_name: 'MonaLisa',
          name: 'Mona Lisa Octocat',
          email: 'mona@example.com',
          email_verified: false,
        },
      });
      assert.deepEqual(await claimsOf(mona), {
        github_id: '1000006',
        login: 'monalisa',
        display_name: 'Mona Lisa Octocat',
        fresh: true,
      });
      // It reads no email: its columns are the GitHub number, login, name and freshness only.
      assert.equal(
        (
          await one(
            db,
            `SELECT pg_get_function_result('threatlint_private.caller_github_claims()'::regprocedure) AS result`,
          )
        ).result,
        'TABLE(github_id bigint, login text, display_name text, fresh_at timestamp with time zone)',
      );
    });

    it('Scenario: Given users with no identity, two identities, a non-GitHub identity or a malformed account number, or an anonymous, non-authenticated or subject-less JWT, when they call any desktop RPC then caller_github_id is null and each call is refused not_signed_in', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const nobody = await bareUser(db);
      const twice = await bareUser(db);
      for (const providerId of [2000001, 2000002])
        await addIdentity(db, twice.userId, {
          provider: 'github',
          providerId,
          identityData: { preferred_username: `twin-${providerId}`, email_verified: true },
        });
      const mixed = await bareUser(db);
      await addIdentity(db, mixed.userId, {
        provider: 'github',
        providerId: 2000003,
        identityData: { preferred_username: 'mixed' },
      });
      await addIdentity(db, mixed.userId, {
        provider: 'email',
        providerId: mixed.userId,
        identityData: { email: 'mixed@example.com', email_verified: true },
      });
      const googler = await bareUser(db);
      await addIdentity(db, googler.userId, {
        provider: 'google',
        providerId: 2000004,
        identityData: { email: 'googler@example.com', email_verified: true },
      });
      const malformed = [];
      for (const providerId of [
        'octocat',
        '0123',
        '0',
        '-5',
        '1e5',
        ' 583231',
        '12345678901234567890',
      ]) {
        const user = await bareUser(db);
        await addIdentity(db, user.userId, {
          provider: 'github',
          providerId,
          identityData: { preferred_username: 'malformed' },
        });
        malformed.push(user);
      }
      const callers = [
        ['no identity', personRole(nobody)],
        ['two GitHub identities', personRole(twice)],
        ['a GitHub and an email identity', personRole(mixed)],
        ['a Google identity', personRole(googler)],
        ...malformed.map((user, n) => [`malformed account number ${n}`, personRole(user)]),
        ['an anonymous JWT', personRole(OCTOCAT, { anonymous: true })],
        ['a JWT whose role is anon', personRole(OCTOCAT, { claims: { role: 'anon' } })],
        [
          'a JWT whose role is service_role',
          personRole(OCTOCAT, { claims: { role: 'service_role' } }),
        ],
        ['a JWT with no subject', personRole(OCTOCAT, { claims: { sub: undefined } })],
      ];
      // The same person with a valid JWT is a GitHub caller.
      assert.equal(await callerId(db, personRole(OCTOCAT).claims), '583231');
      for (const [what, caller] of callers) {
        assert.equal(await callerId(db, caller.claims), null, what);
        await assert.rejects(desk(db, caller, 'sync_me'), NOT_SIGNED_IN, `${what}: sync_me`);
        await assert.rejects(
          desk(db, caller, 'create_organization', {
            p_name: 'Initech',
            p_request: crypto.randomUUID(),
          }),
          NOT_SIGNED_IN,
          `${what}: create_organization`,
        );
      }
      for (const [name, args] of desktopCalls(acme.id))
        await assert.rejects(
          desk(db, personRole(nobody), name, args),
          NOT_SIGNED_IN,
          `no identity: ${name}`,
        );
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.organizations')).n,
        1,
      );
    });

    it('Scenario: Given the name on octocat’s GitHub profile is an email address when he signs in through the desktop, or Dave’s through the web gateway, then their person has no name and no answer carries the address; a name that is no address is kept, and the project owner cannot store an address as a name either', async t => {
      const db = await project(t, [OCTOCAT, DAVE]);
      await signInAgain(db, OCTOCAT, { name: 'octocat@example.com' });
      assert.equal((await signIn(db, OCTOCAT)).person.name, null);
      assert.equal((await peopleRow(db, OCTOCAT)).display_name, null);
      await gw(db, 'sync_person', {
        p_actor: DAVE.githubId,
        p_login: DAVE.login,
        p_name: 'Dave <dave@example.com>',
        p_fresh_at: await clock(db),
      });
      assert.equal((await peopleRow(db, DAVE)).display_name, null);
      assert.equal(
        (
          await one(
            db,
            `SELECT count(*)::int AS n FROM threatlint_private.people p
             WHERE to_jsonb(p)::text LIKE '%@example.com%'`,
          )
        ).n,
        0,
      );
      await signInAgain(db, OCTOCAT, { name: 'The Octocat' });
      assert.equal((await signIn(db, OCTOCAT)).person.name, 'The Octocat');
      await gatewaySync(db, DAVE);
      assert.equal((await peopleRow(db, DAVE)).display_name, DAVE.name);
      await assert.rejects(
        db.query(
          "UPDATE threatlint_private.people SET display_name = 'alice@example.com' WHERE github_id = $1",
          [OCTOCAT.githubId],
        ),
        error => error.code === '23514',
      );
    });

    it('Scenario: Given GitHub names that hold an at sign, plain, full-width (U+FF20) or small (U+FE6B), as an address with spaces or other full stops, or as a handle such as “Jane (@jane.doe)” or “Alice Smith @alice.bsky.social”, when Dave signs in through the web gateway then none is stored as his name (the login is shown instead), nor by the project owner, while names without an at sign are kept', async t => {
      const db = await project(t, [DAVE]);
      const withAt = [
        'alice @ example.com',
        'alice @example.com',
        'alice@ example.com',
        'Alice Example, alice @ example.com',
        'alice＠example.com',
        'alice﹫example.com',
        'alice@example．com',
        'alice@example。com',
        'alice@example｡com',
        'alice@example .com',
        'Jane (@jane.doe)',
        'Dave [@dave.example] Example',
        'Alice Smith @alice.bsky.social',
        'Octo Cat @octocat',
        '@octocat',
        'Dave＠Night',
      ];
      const sync = async name =>
        gw(db, 'sync_person', {
          p_actor: DAVE.githubId,
          p_login: DAVE.login,
          p_name: name,
          p_fresh_at: await clock(db),
        });
      for (const name of withAt) {
        const answer = await sync(name);
        assert.equal(answer.person.name, null, name);
        assert.equal(answer.person.login, DAVE.login, name);
        assert.equal((await peopleRow(db, DAVE)).display_name, null, name);
        await assert.rejects(
          db.query('UPDATE threatlint_private.people SET display_name = $1 WHERE github_id = $2', [
            name,
            DAVE.githubId,
          ]),
          error => error.code === '23514',
          name,
        );
      }
      for (const name of ['Jane Doe (jane.doe)', 'Dave。Example', 'Dave Example']) {
        await sync(name);
        assert.equal((await peopleRow(db, DAVE)).display_name, name, name);
      }
    });
  });

  describe('Rule: the sync answers who the person is and their organizations', () => {
    it('Scenario: Given a person with no organization when they sync then the answer is their GitHub number, login and name, no organizations, canCreate and no last organization, and people records them without an email', async t => {
      const db = await project(t);
      const answer = await signIn(db, OCTOCAT);
      assert.deepEqual(keys(answer), SYNC_KEYS);
      assert.deepEqual(keys(answer.person), PERSON_KEYS);
      assert.deepEqual(
        { ...answer.person, githubId: number(answer.person.githubId) },
        { githubId: '583231', login: 'octocat', name: 'The Octocat' },
      );
      assert.deepEqual(answer.organizations, []);
      assert.equal(answer.canCreate, true);
      assert.equal(answer.lastOrgId, null);
      const row = await peopleRow(db, OCTOCAT);
      assert.equal(row.user_id, OCTOCAT.userId);
      assert.equal(row.login, 'octocat');
      assert.equal(row.display_name, 'The Octocat');
      assert.equal(row.last_org_id, null);
      assert.ok(row.login_seen_at, 'login_seen_at');
      assert.ok(
        !Object.keys(row).some(column => /email/.test(column)),
        Object.keys(row).join(', '),
      );
      await signInAgain(db, OCTOCAT, { name: 'Octo Cat' });
      assert.equal((await signIn(db, OCTOCAT)).person.name, 'Octo Cat');
      assert.equal((await peopleRow(db, OCTOCAT)).display_name, 'Octo Cat');
    });

    it('Scenario: Given octocat pinned to Acme by Alice when he syncs, accepts and opens it then each entry has the contract shape: role, accepted, opened, addedBy, addedAt, createdAt, and lastOrgId follows the opened organization', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      assert.deepEqual(keys(acme), ENTRY_KEYS);
      await signIn(db, OCTOCAT);
      await pin(db, ALICE, acme.id, OCTOCAT, 'viewer');
      const before = await signIn(db, OCTOCAT);
      const entry = entryOf(before, acme.id);
      assert.ok(entry, JSON.stringify(before));
      assert.deepEqual(keys(entry), ENTRY_KEYS);
      assert.equal(entry.slug, 'acme');
      assert.equal(entry.name, 'Acme');
      assert.equal(entry.role, 'viewer');
      assert.equal(entry.accepted, false);
      assert.ok(!entry.opened, 'not opened');
      assert.deepEqual(
        { githubId: number(entry.addedBy?.githubId), login: entry.addedBy?.login },
        { githubId: '1000001', login: 'alice' },
      );
      assert.ok(isDate(entry.addedAt), entry.addedAt);
      assert.ok(isDate(entry.createdAt), entry.createdAt);
      assert.equal(before.lastOrgId, null);
      const own = entryOf(await signIn(db, ALICE), acme.id);
      assert.equal(own.role, 'administrator');
      assert.equal(own.accepted, true);
      const accepted = await desk(db, OCTOCAT, 'accept_organization', { p_org: acme.id });
      assert.deepEqual(keys(accepted), ENTRY_KEYS);
      assert.equal(accepted.accepted, true);
      const opened = await desk(db, OCTOCAT, 'open_organization', { p_org: acme.id });
      assert.deepEqual(keys(opened), ENTRY_KEYS);
      assert.equal(opened.id, acme.id);
      assert.ok(opened.opened, 'opened');
      const after = await signIn(db, OCTOCAT);
      assert.equal(after.lastOrgId, acme.id);
      assert.ok(entryOf(after, acme.id).opened);
      assert.equal((await peopleRow(db, OCTOCAT)).last_org_id, acme.id);
      assert.ok((await membershipOf(db, acme.id, OCTOCAT)).opened_at);
    });
  });

  describe('Rule: anyone signed in creates organizations within the limits', () => {
    it('Scenario: Given Alice creates Acme twice with one request when she syncs then there is one organization, org_ + 32 hex, slug acme, its trimmed name, and she is its accepted administrator by creation', async t => {
      const db = await project(t);
      await signIn(db, ALICE);
      const request = crypto.randomUUID();
      const create = (person, name) =>
        desk(db, person, 'create_organization', { p_name: name, p_request: request });
      const acme = await create(ALICE, '  Acme  ');
      assert.match(acme.id, ORG_ID);
      assert.equal(acme.slug, 'acme');
      assert.equal(acme.name, 'Acme');
      assert.equal(acme.role, 'administrator');
      assert.equal(acme.accepted, true);
      const again = await create(ALICE, '  Acme  ');
      assert.equal(again.id, acme.id);
      const row = await organizationRow(db, acme.id);
      assert.equal(String(row.created_by), '1000001');
      assert.equal(row.creation_request, request);
      assert.equal(row.slug, 'acme');
      assert.equal(row.name, 'Acme');
      assert.equal(row.deleted_at, null);
      assert.equal(row.suspended_at, null);
      const membership = await membershipOf(db, acme.id, ALICE);
      assert.equal(membership.role, 'administrator');
      assert.equal(membership.via, 'creator');
      assert.ok(membership.accepted_at, 'accepted at creation');
      // The same request of another creator is another organization.
      await signIn(db, BOB);
      const bobs = await create(BOB, 'Acme');
      assert.notEqual(bobs.id, acme.id);
      assert.equal(bobs.slug, 'acme-2');
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.organizations')).n,
        2,
      );
      assert.deepEqual(
        (await signIn(db, ALICE)).organizations.map(entry => entry.id),
        [acme.id],
      );
    });

    it('Scenario: Given names that collide, are reserved, carry punctuation, are long or have no Latin letters when organizations are created then each slug follows the grammar, is not reserved and collisions get -2, -3', async t => {
      const db = await project(t);
      await configure(db, { orgs_per_creator: 100, orgs_per_creator_per_day: 100 });
      await signIn(db, ALICE);
      const create = async name =>
        (
          await desk(db, ALICE, 'create_organization', {
            p_name: name,
            p_request: crypto.randomUUID(),
          })
        ).slug;
      assert.equal(await create('Acme'), 'acme');
      assert.equal(await create('ACME'), 'acme-2');
      assert.equal(await create('Acme!'), 'acme-3');
      assert.equal(await create('Big Corp, Inc.'), 'big-corp-inc');
      const slugs = [];
      for (const name of [
        'Admin',
        'API',
        'New',
        'Settings',
        'www',
        'C',
        'Northwind Traders International Holdings Group of Companies Worldwide Limited',
        '東京チーム',
        '---',
      ]) {
        const slug = await create(name);
        assert.match(slug, SLUG, name);
        assert.ok(slug.length >= 2 && slug.length <= 48, `${name}: ${slug}`);
        assert.ok(!RESERVED.includes(slug), `${name}: ${slug}`);
        slugs.push(slug);
      }
      const every = (await all(db, 'SELECT slug FROM threatlint_private.organizations')).map(
        row => row.slug,
      );
      assert.equal(new Set(every).size, every.length);
      assert.equal(every.length, 4 + slugs.length);
    });

    it('Scenario: Given names that are empty, blank, longer than 80 characters or carry control or bidi characters when an organization is created then it is refused invalid, while 80 characters with surrounding spaces are accepted', async t => {
      const db = await project(t);
      await signIn(db, ALICE);
      const create = name =>
        desk(db, ALICE, 'create_organization', { p_name: name, p_request: crypto.randomUUID() });
      for (const name of [
        '',
        '   ',
        'x'.repeat(81),
        'Acme\u0007',
        'Ac\nme',
        'Acme\u007f',
        'Acme\u202eevil',
        '\u2066Acme',
        'Acme\u200f',
        null,
      ])
        await assert.rejects(create(name), INVALID, JSON.stringify(name));
      assert.equal((await create(`  ${'y'.repeat(80)}  `)).name, 'y'.repeat(80));
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.organizations')).n,
        1,
      );
    });

    it('Scenario: Given a creator at 3 new organizations today, or at 10 live ones, when they create another then it is refused limit and canCreate is false, until an empty one of the 10 is deleted; deleting one that ever held a report, also one deleted since, makes no room', async t => {
      const db = await project(t);
      await signIn(db, ALICE);
      const create = (person, name) =>
        desk(db, person, 'create_organization', { p_name: name, p_request: crypto.randomUUID() });
      for (const n of [1, 2, 3]) await create(ALICE, `Acme ${n}`);
      assert.equal((await signIn(db, ALICE)).canCreate, false);
      await assert.rejects(create(ALICE, 'Acme 4'), LIMIT);
      await configure(db, { orgs_per_creator_per_day: 100 });
      assert.equal((await signIn(db, ALICE)).canCreate, true);
      await signIn(db, BOB);
      const bobs = [];
      for (let n = 1; n <= 10; n++) bobs.push(await create(BOB, `Globex ${n}`));
      const refused = async () => {
        assert.equal((await signIn(db, BOB)).canCreate, false);
        await assert.rejects(create(BOB, 'Globex 11'), LIMIT);
      };
      await refused();
      const gone = report();
      await publish(db, BOB, bobs[1].id, gone);
      await desk(db, BOB, 'delete_report', { p_org: bobs[1].id, p_id: gone.id });
      await publish(db, BOB, bobs[2].id, report());
      for (const n of [1, 2]) await desk(db, BOB, 'delete_organization', { p_org: bobs[n].id });
      await refused();
      await desk(db, BOB, 'delete_organization', { p_org: bobs[0].id });
      assert.equal((await signIn(db, BOB)).canCreate, true);
      assert.match((await create(BOB, 'Globex 11')).id, ORG_ID);
      await refused();
      await configure(db, { orgs_per_creator: 11 });
      assert.match((await create(BOB, 'Globex 12')).id, ORG_ID);
    });

    it('Scenario: Given the project-wide daily budget of new organizations is spent, or organizations are switched off, when someone creates one then it is refused, and with organizations off canCreate is false', async t => {
      const db = await project(t);
      await configure(db, { daily_new_orgs: 1 });
      await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      await assert.rejects(
        desk(db, BOB, 'create_organization', { p_name: 'Globex', p_request: crypto.randomUUID() }),
        LIMIT,
      );
      await configure(db, { daily_new_orgs: 500, organizations_enabled: false });
      assert.equal((await signIn(db, CAROL)).canCreate, false);
      await assert.rejects(
        desk(db, CAROL, 'create_organization', {
          p_name: 'Initech',
          p_request: crypto.randomUUID(),
        }),
        LIMIT,
      );
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.organizations')).n,
        1,
      );
    });

    it('Scenario: Given the day’s budget of new people is spent when Dave, never recorded, creates an organization (desktop or gateway), accepts the administrator pin Alice made for him (desktop or gateway) or opens an organization then each is refused limit and records nobody', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await configure(db, { daily_new_people: 1 });
      await assert.rejects(
        desk(db, DAVE, 'create_organization', { p_name: 'Globex', p_request: crypto.randomUUID() }),
        LIMIT,
      );
      await assert.rejects(
        gw(db, 'create_organization', {
          p_actor: DAVE.githubId,
          p_name: 'Globex',
          p_request: crypto.randomUUID(),
        }),
        LIMIT,
      );
      await assert.rejects(signIn(db, DAVE), LIMIT);
      // A pin needs no sync of his, so accepting is where a pinned person first acts.
      await pin(db, ALICE, acme.id, DAVE, 'administrator');
      await assert.rejects(desk(db, DAVE, 'accept_organization', { p_org: acme.id }), LIMIT);
      await assert.rejects(
        gw(db, 'accept_organization', { p_actor: DAVE.githubId, p_org: acme.id }),
        LIMIT,
      );
      assert.equal((await membershipOf(db, acme.id, DAVE)).accepted_at, null);
      await assert.rejects(publish(db, DAVE, acme.id, report()), DENIED);
      await assert.rejects(pin(db, DAVE, acme.id, BOB, 'viewer'), NOT_ACCEPTED);
      // A membership accepted without his being recorded (by the owner's own SQL, say) opens nothing.
      await db.query(
        'UPDATE threatlint_private.memberships SET accepted_at = now() WHERE org_id = $1 AND github_id = $2',
        [acme.id, DAVE.githubId],
      );
      await assert.rejects(desk(db, DAVE, 'open_organization', { p_org: acme.id }), LIMIT);
      await db.query(
        'UPDATE threatlint_private.memberships SET accepted_at = null WHERE org_id = $1 AND github_id = $2',
        [acme.id, DAVE.githubId],
      );
      assert.equal(await peopleRow(db, DAVE), null);
      const { n } = await one(
        db,
        'SELECT count(*)::int AS n FROM threatlint_private.organizations WHERE created_by = $1',
        [DAVE.githubId],
      );
      assert.equal(n, 0);
      const { recorded } = await one(
        db,
        `SELECT count(*)::int AS recorded FROM threatlint_private.people
         WHERE created_at > now() - interval '1 day'`,
      );
      assert.equal(recorded, 1);
      await configure(db, { daily_new_people: 2 });
      assert.equal(
        (await desk(db, DAVE, 'accept_organization', { p_org: acme.id })).accepted,
        true,
      );
      assert.ok(await peopleRow(db, DAVE));
      assert.equal((await desk(db, DAVE, 'open_organization', { p_org: acme.id })).id, acme.id);
    });
  });

  describe('Rule: a membership made by someone else opens nothing until the person accepts it', () => {
    it('Scenario: Given Bob pinned to Acme when he opens it, publishes, reads the library, lists members, selects tables or reads storage then each is refused or empty, and once he accepts he opens and reads', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report();
      await publish(db, ALICE, acme.id, published);
      await signIn(db, BOB);
      await pin(db, ALICE, acme.id, BOB, 'analyst');
      await assert.rejects(desk(db, BOB, 'open_organization', { p_org: acme.id }), NOT_ACCEPTED);
      for (const [name, args] of [
        ...memberCalls(libraryCalls(acme.id, published.id)),
        ['members', { p_org: acme.id }],
      ])
        await assert.rejects(desk(db, BOB, name, args), NOT_ACCEPTED, name);
      // stale_objects needs no membership: it lists only his own files, and he has none there.
      assert.deepEqual(await desk(db, BOB, 'stale_objects', { p_org: acme.id, p_limit: 10 }), []);
      for (const table of LIBRARY_TABLES)
        assert.equal(
          (await runAs(db, personRole(BOB), `SELECT * FROM public.${table}`)).rows.length,
          0,
          table,
        );
      assert.deepEqual(await readable(db, BOB), []);
      await assert.rejects(upload(db, BOB, acme.id, report()), DENIED);
      const myOrgs = async () =>
        (
          await asOwnerWithClaims(
            db,
            personRole(BOB).claims,
            'SELECT * FROM threatlint_private.my_org_ids() AS id',
          )
        ).map(row => Object.values(row)[0]);
      assert.deepEqual(await myOrgs(), []);
      assert.equal(entryOf(await signIn(db, BOB), acme.id).accepted, false);
      assert.equal(
        (await gw(db, 'membership', { p_actor: BOB.githubId, p_org: acme.id })).accepted,
        false,
      );

      const accepted = await desk(db, BOB, 'accept_organization', { p_org: acme.id });
      assert.equal(accepted.id, acme.id);
      assert.equal(accepted.accepted, true);
      assert.ok((await membershipOf(db, acme.id, BOB)).accepted_at);
      assert.equal((await desk(db, BOB, 'open_organization', { p_org: acme.id })).id, acme.id);
      assert.equal((await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} })).total, 1);
      assert.deepEqual(await myOrgs(), [acme.id]);
      assert.deepEqual(await readable(db, BOB), [
        objectName(acme.id, published.id, published.version),
      ]);
      assert.equal(
        (await runAs(db, personRole(BOB), 'SELECT * FROM public.threatlint_reports')).rows.length,
        1,
      );
    });

    it('Scenario: Given Bob pinned to Acme when he declines then his membership ends declined by him and stays, he can no longer accept, and Alice can pin him again in a new row; an accepted member cannot decline', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      await pin(db, ALICE, acme.id, BOB, 'viewer');
      const pinned = await membershipOf(db, acme.id, BOB);
      assert.equal(await desk(db, BOB, 'decline_organization', { p_org: acme.id }), null);
      assert.equal(await membershipOf(db, acme.id, BOB), null);
      // The decline is remembered, so an invitation made before it never binds later (a newer one does).
      const declined = await endedOf(db, acme.id, BOB);
      assert.equal(declined.id, pinned.id, 'the pin itself ends');
      assert.deepEqual(ending(declined), {
        reason: 'declined',
        by: String(BOB.githubId),
        at: true,
      });
      assert.equal(entryOf(await signIn(db, BOB), acme.id), null);
      await assert.rejects(desk(db, BOB, 'accept_organization', { p_org: acme.id }), NOT_MEMBER);
      await assert.rejects(desk(db, BOB, 'decline_organization', { p_org: acme.id }), NOT_MEMBER);
      // Someone never pinned accepts nothing.
      await signIn(db, CAROL);
      await assert.rejects(desk(db, CAROL, 'accept_organization', { p_org: acme.id }), NOT_MEMBER);
      await pin(db, ALICE, acme.id, BOB, 'viewer');
      const again = await membershipOf(db, acme.id, BOB);
      assert.equal(again.accepted_at, null);
      assert.notEqual(again.id, pinned.id, 'a new row');
      assert.equal((await membershipsOf(db, acme.id, BOB)).length, 2, 'the declined one stays');
      // An accepted membership is left (leave_organization), not declined.
      await join(db, ALICE, acme.id, DAVE, 'viewer');
      await assert.rejects(desk(db, DAVE, 'decline_organization', { p_org: acme.id }), CONFLICT);
      assert.notEqual((await membershipOf(db, acme.id, DAVE)).accepted_at, null);
    });

    it('Scenario: Given Carol, an administrator of Acme, pinned Dave as an administrator and her invitation bound octocat when she is demoted, removed or leaves then the unaccepted memberships she made end dropped, and a membership whose adder is no longer an administrator cannot be accepted', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, CAROL, 'administrator');
      await signIn(db, DAVE);
      const carolGrants = async () => {
        await pin(db, CAROL, acme.id, DAVE, 'administrator');
        await invite(db, CAROL, acme.id, 'octocat', 'administrator');
        await signInAgain(db, OCTOCAT);
        assert.ok(
          entryOf(await signIn(db, OCTOCAT), acme.id),
          'octocat bound by Carol’s invitation',
        );
        // A binding's grant is its invitation's inviter, not copied into the membership (§4).
        const bound = await membershipOf(db, acme.id, OCTOCAT);
        assert.equal(bound.added_by, null);
        assert.equal((await invitationRow(db, bound.invitation_id)).invited_by, '1000003');
      };
      const gone = async how => {
        assert.equal(await membershipOf(db, acme.id, DAVE), null, how);
        assert.equal(await membershipOf(db, acme.id, OCTOCAT), null, how);
        for (const person of [DAVE, OCTOCAT])
          assert.equal((await endedOf(db, acme.id, person))?.end_reason, 'dropped', how);
        for (const person of [DAVE, OCTOCAT])
          await assert.rejects(
            desk(db, person, 'accept_organization', { p_org: acme.id }),
            NOT_MEMBER,
            `${how}: ${person.login}`,
          );
      };

      await carolGrants();
      await desk(db, ALICE, 'set_role', {
        p_org: acme.id,
        p_github_id: CAROL.githubId,
        p_role: 'analyst',
      });
      await gone('demoted');
      assert.equal((await membershipOf(db, acme.id, CAROL)).role, 'analyst');

      await desk(db, ALICE, 'set_role', {
        p_org: acme.id,
        p_github_id: CAROL.githubId,
        p_role: 'administrator',
      });
      await carolGrants();
      await desk(db, CAROL, 'leave_organization', { p_org: acme.id });
      await gone('left');

      await join(db, ALICE, acme.id, CAROL, 'administrator');
      await carolGrants();
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: CAROL.githubId });
      await gone('removed');

      // Accepting checks the adder again (should any membership outlive its adder's authority).
      await pin(db, ALICE, acme.id, DAVE, 'viewer');
      await db.query(
        `UPDATE threatlint_private.memberships SET added_by = $3
         WHERE org_id = $1 AND github_id = $2 AND ended_at IS NULL`,
        [acme.id, DAVE.githubId, CAROL.githubId],
      );
      await assert.rejects(desk(db, DAVE, 'accept_organization', { p_org: acme.id }), FORBIDDEN);
      assert.equal((await membershipOf(db, acme.id, DAVE)).accepted_at, null);
    });

    it('Scenario: Given Alice pinned Dave as a viewer and Carol, another administrator, raised that pin to administrator when Carol is demoted, removed or leaves then the pin ends dropped with her and Dave cannot accept it, while a role set on an accepted member keeps who added them', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, DAVE);
      const carolRaises = async () => {
        await pin(db, ALICE, acme.id, DAVE, 'viewer');
        await desk(db, CAROL, 'set_role', {
          p_org: acme.id,
          p_github_id: DAVE.githubId,
          p_role: 'administrator',
        });
        const raised = await membershipOf(db, acme.id, DAVE);
        assert.equal(raised.role, 'administrator');
        assert.equal(raised.accepted_at, null);
      };
      const gone = async how => {
        assert.equal(await membershipOf(db, acme.id, DAVE), null, how);
        assert.equal((await endedOf(db, acme.id, DAVE))?.end_reason, 'dropped', how);
        await assert.rejects(
          desk(db, DAVE, 'accept_organization', { p_org: acme.id }),
          NOT_MEMBER,
          how,
        );
        assert.equal(entryOf(await signIn(db, DAVE), acme.id), null, how);
      };

      await join(db, ALICE, acme.id, CAROL, 'administrator');
      await carolRaises();
      await desk(db, ALICE, 'set_role', {
        p_org: acme.id,
        p_github_id: CAROL.githubId,
        p_role: 'viewer',
      });
      // A role set on an accepted member leaves who added them as it was.
      assert.equal(
        String((await membershipOf(db, acme.id, CAROL)).added_by),
        String(ALICE.githubId),
      );
      await gone('demoted');

      await desk(db, ALICE, 'set_role', {
        p_org: acme.id,
        p_github_id: CAROL.githubId,
        p_role: 'administrator',
      });
      await carolRaises();
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: CAROL.githubId });
      await gone('removed');

      await join(db, ALICE, acme.id, CAROL, 'administrator');
      await carolRaises();
      await desk(db, CAROL, 'leave_organization', { p_org: acme.id });
      await gone('left');

      // Alice's own pin, raised by Alice, stays hers and is accepted as an administrator.
      await pin(db, ALICE, acme.id, DAVE, 'viewer');
      await desk(db, ALICE, 'set_role', {
        p_org: acme.id,
        p_github_id: DAVE.githubId,
        p_role: 'administrator',
      });
      const accepted = await desk(db, DAVE, 'accept_organization', { p_org: acme.id });
      assert.equal(accepted.role, 'administrator');
      assert.equal(
        String((await membershipOf(db, acme.id, DAVE)).added_by),
        String(ALICE.githubId),
      );

      // The pin Carol raised became her grant: she decided its role.
      await join(db, ALICE, acme.id, CAROL, 'administrator');
      await signIn(db, OCTOCAT);
      await pin(db, ALICE, acme.id, OCTOCAT, 'viewer');
      await desk(db, CAROL, 'set_role', {
        p_org: acme.id,
        p_github_id: OCTOCAT.githubId,
        p_role: 'analyst',
      });
      assert.equal(
        String((await membershipOf(db, acme.id, OCTOCAT)).added_by),
        String(CAROL.githubId),
      );
    });
  });

  describe('Rule: members see who is in the organization, administrators also its invitations', () => {
    it('Scenario: Given accepted members, an unaccepted pin, an unaccepted login binding and a pending invitation when each member lists members then unaccepted members show only the login the administrator chose (login and invitedAs) without their account or name, and the invitation a binding came from and the invitations go to administrators only', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'viewer');
      await signIn(db, DAVE);
      // Alice's lookup returned Dave's former login: the listing shows what she chose.
      await pin(db, ALICE, acme.id, DAVE, 'analyst', 'dave-old');
      await invite(db, ALICE, acme.id, 'octocat', 'viewer');
      await signInAgain(db, OCTOCAT);
      assert.ok(entryOf(await signIn(db, OCTOCAT), acme.id), 'octocat bound by his login');
      await invite(db, ALICE, acme.id, 'zed', 'viewer');

      const listing = await desk(db, ALICE, 'members', { p_org: acme.id });
      assert.equal(listing.members.length, 5);
      for (const member of listing.members) assert.deepEqual(keys(member), MEMBER_KEYS);
      const byGithub = (answer, person) =>
        answer.members.find(member => number(member.githubId) === String(person.githubId));
      const byLogin = (answer, login) =>
        answer.members.find(member => !member.accepted && member.login === login);
      const alice = byGithub(listing, ALICE);
      assert.equal(alice.role, 'administrator');
      assert.equal(alice.via, 'creator');
      assert.equal(alice.accepted, true);
      const bob = byGithub(listing, BOB);
      assert.deepEqual(
        { login: bob.login, name: bob.name, role: bob.role, accepted: bob.accepted },
        { login: 'bob', name: 'Bob Example', role: 'analyst', accepted: true },
      );
      const unaccepted = member => ({
        githubId: member?.githubId,
        login: member?.login,
        invitedAs: member?.invitedAs,
        name: member?.name,
        role: member?.role,
        via: member?.via,
        accepted: member?.accepted,
      });
      const dave = byLogin(listing, 'dave-old');
      assert.deepEqual(unaccepted(dave), {
        githubId: null,
        login: 'dave-old',
        invitedAs: 'dave-old',
        name: null,
        role: 'analyst',
        via: 'github_account',
        accepted: false,
      });
      assert.equal(dave.invitation, null, 'a pin has no invitation');
      const octo = byLogin(listing, 'octocat');
      assert.deepEqual(unaccepted(octo), {
        githubId: null,
        login: 'octocat',
        invitedAs: 'octocat',
        name: null,
        role: 'viewer',
        via: 'github_login',
        accepted: false,
      });
      // The id of the invitation it was bound from, by which Alice revokes it (never his number).
      const bound = await membershipOf(db, acme.id, OCTOCAT);
      assert.equal(octo?.invitation, bound.invitation_id);
      assert.match(String(octo?.invitation), /^[0-9a-f-]{36}$/);
      const hidden = JSON.stringify(listing.members);
      for (const secret of ['1000004', 'Dave Example', '583231', 'The Octocat'])
        assert.ok(!hidden.includes(secret), secret);
      assert.ok(Array.isArray(listing.invitations));
      assert.equal(listing.invitations.length, 1);
      assert.deepEqual(keys(listing.invitations[0]), INVITATION_KEYS);
      assert.deepEqual(
        {
          login: listing.invitations[0].login,
          role: listing.invitations[0].role,
          invitedBy: number(
            listing.invitations[0].invitedBy?.githubId ?? listing.invitations[0].invitedBy,
          ),
        },
        { login: 'zed', role: 'viewer', invitedBy: String(ALICE.githubId) },
      );
      assert.ok(isDate(listing.invitations[0].createdAt));
      assert.ok(isDate(listing.invitations[0].expiresAt));

      // An analyst and a viewer see who is in, never the invitations or a binding's invitation id,
      // and never an unaccepted member's account or name.
      const othersSee = async () => {
        for (const member of [BOB, CAROL]) {
          const seen = await desk(db, member, 'members', { p_org: acme.id });
          assert.equal(seen.members.length, 5, member.login);
          assert.ok(!Object.hasOwn(seen, 'invitations'), `${member.login} sees no invitations`);
          for (const row of seen.members) {
            assert.deepEqual(keys(row), MEMBER_KEYS);
            assert.equal(row.invitation, null, member.login);
            if (!row.accepted)
              assert.deepEqual([row.githubId, row.name], [null, null], member.login);
          }
          const text = JSON.stringify(seen.members);
          for (const secret of ['zed', 'Dave Example', 'The Octocat'])
            assert.ok(!text.includes(secret), `${member.login} sees ${secret}`);
          assert.ok(
            !seen.members.some(row => !row.accepted && number(row.githubId) === '583231'),
            member.login,
          );
        }
      };
      await othersSee();

      await desk(db, DAVE, 'accept_organization', { p_org: acme.id });
      await desk(db, OCTOCAT, 'accept_organization', { p_org: acme.id });
      const afterwards = await desk(db, ALICE, 'members', { p_org: acme.id });
      const after = byGithub(afterwards, DAVE);
      assert.deepEqual(
        { login: after?.login, name: after?.name, accepted: after?.accepted },
        { login: 'dave', name: 'Dave Example', accepted: true },
      );
      assert.deepEqual(
        {
          login: byGithub(afterwards, OCTOCAT)?.login,
          invitation: byGithub(afterwards, OCTOCAT)?.invitation,
        },
        { login: 'octocat', invitation: null },
      );
      for (const member of [BOB, CAROL]) {
        const seen = await desk(db, member, 'members', { p_org: acme.id });
        assert.ok(!Object.hasOwn(seen, 'invitations'), member.login);
        for (const row of seen.members) assert.equal(row.invitation, null, member.login);
      }
    });

    it('Scenario: Given octocat is bound to Acme by a login invitation and has not accepted when Alice names his GitHub number then set_role and remove_member are not_found as for a stranger, add_member at a limit answers limit, and she revokes the binding by its invitation id, which ends it revoked', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, DAVE);
      await invite(db, ALICE, acme.id, 'octocat', 'viewer');
      await signInAgain(db, OCTOCAT);
      assert.ok(entryOf(await signIn(db, OCTOCAT), acme.id), 'octocat bound by his login');
      const bound = await membershipOf(db, acme.id, OCTOCAT);
      assert.equal(bound.via, 'github_login');

      // A binding is addressed by its invitation, never by number: his answers as a stranger's does.
      for (const person of [OCTOCAT, DAVE]) {
        await assert.rejects(
          desk(db, ALICE, 'set_role', {
            p_org: acme.id,
            p_github_id: person.githubId,
            p_role: 'viewer',
          }),
          NOT_FOUND,
          person.login,
        );
        await assert.rejects(
          desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: person.githubId }),
          NOT_FOUND,
          person.login,
        );
      }
      for (const [setting, value] of [
        ['adds_per_org_per_hour', 0],
        ['members_per_org', 2],
      ]) {
        await configure(db, { [setting]: value });
        for (const person of [OCTOCAT, DAVE])
          await assert.rejects(
            pin(db, ALICE, acme.id, person, 'viewer', 'anyone'),
            LIMIT,
            `${setting}: ${person.login}`,
          );
        await configure(db, { [setting]: SETTINGS[setting] });
      }
      assert.deepEqual(await membershipOf(db, acme.id, OCTOCAT), bound);
      assert.equal(await membershipOf(db, acme.id, DAVE), null);

      const row = (await desk(db, ALICE, 'members', { p_org: acme.id })).members.find(
        member => !member.accepted && member.login === 'octocat',
      );
      assert.equal(row?.invitation, bound.invitation_id);
      assert.equal(
        await desk(db, ALICE, 'revoke_invitation', {
          p_org: acme.id,
          p_invitation: row.invitation,
        }),
        null,
      );
      assert.equal(await membershipOf(db, acme.id, OCTOCAT), null);
      const revoked = await endedOf(db, acme.id, OCTOCAT);
      assert.equal(revoked.id, bound.id);
      assert.deepEqual(ending(revoked), {
        reason: 'revoked',
        by: String(ALICE.githubId),
        at: true,
      });
      await assert.rejects(
        desk(db, OCTOCAT, 'accept_organization', { p_org: acme.id }),
        NOT_MEMBER,
      );
      await assert.rejects(
        desk(db, ALICE, 'revoke_invitation', { p_org: acme.id, p_invitation: row.invitation }),
        NOT_FOUND,
      );
    });
  });

  describe('Rule: an administrator pins a GitHub account at once', () => {
    it('Scenario: Given Alice pins Bob when she pins him again, pins herself, an analyst pins someone or the role is unknown then each is refused, and the pin is an unaccepted github_account membership', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      await pin(db, ALICE, acme.id, BOB, 'analyst');
      const membership = await membershipOf(db, acme.id, BOB);
      assert.equal(membership.via, 'github_account');
      assert.equal(membership.role, 'analyst');
      assert.equal(membership.accepted_at, null);
      assert.equal(String(membership.added_by), '1000001');
      assert.equal(membership.pinned_login, 'bob');
      await assert.rejects(pin(db, ALICE, acme.id, BOB, 'viewer'), CONFLICT);
      await assert.rejects(pin(db, ALICE, acme.id, ALICE, 'viewer'), CONFLICT);
      await desk(db, BOB, 'accept_organization', { p_org: acme.id });
      await assert.rejects(pin(db, ALICE, acme.id, BOB, 'viewer'), CONFLICT);
      await assert.rejects(pin(db, BOB, acme.id, CAROL, 'viewer'), FORBIDDEN);
      for (const role of ['owner', 'Analyst', '', null])
        await assert.rejects(pin(db, ALICE, acme.id, CAROL, role), INVALID, JSON.stringify(role));
      await pin(db, ALICE, acme.id, CAROL, 'administrator');
      assert.equal((await membershipOf(db, acme.id, CAROL)).role, 'administrator');
    });

    it('Scenario: Given an organization at its hourly adds or at its member limit when an administrator pins or invites someone then it is refused limit, and another organization is counted on its own', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await configure(db, { adds_per_org_per_hour: 2 });
      await pin(db, ALICE, acme.id, BOB, 'analyst');
      await invite(db, ALICE, acme.id, 'zed');
      await assert.rejects(pin(db, ALICE, acme.id, CAROL, 'analyst'), LIMIT);
      await assert.rejects(invite(db, ALICE, acme.id, 'yan'), LIMIT);
      await pin(db, ALICE, globex.id, CAROL, 'analyst');

      await configure(db, { adds_per_org_per_hour: 100, members_per_org: 3 });
      await desk(db, BOB, 'accept_organization', { p_org: acme.id });
      await join(db, ALICE, acme.id, DAVE, 'viewer');
      await assert.rejects(pin(db, ALICE, acme.id, OCTOCAT, 'viewer'), LIMIT);
      assert.equal(await membershipOf(db, acme.id, OCTOCAT), null);
    });

    it('Scenario: Given Bob was removed from Acme when Alice pins him again then he is pinned, unaccepted, in a new row, and the ended membership stays as it was', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId });
      const removal = await endedOf(db, acme.id, BOB);
      assert.deepEqual(ending(removal), { reason: 'removed', by: '1000001', at: true });
      assert.notEqual(removal.accepted_at, null, 'it was accepted');
      await pin(db, ALICE, acme.id, BOB, 'viewer');
      // Kept, so an invitation made before the removal still never binds him.
      assert.deepEqual(await endedOf(db, acme.id, BOB), removal);
      const membership = await membershipOf(db, acme.id, BOB);
      assert.notEqual(membership.id, removal.id);
      assert.equal(membership.accepted_at, null);
      assert.equal(membership.role, 'viewer');
      assert.equal((await membershipsOf(db, acme.id, BOB)).length, 2);
    });
  });

  describe('Rule: invitations are by GitHub username only, validated, lower-cased, expire, and end with a status', () => {
    it('Scenario: Given GitHub usernames when Alice invites them then valid ones are stored lower-cased and pending for 7 days and the rest are refused invalid', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const valid = [
        'OctoCat',
        'a',
        'a-b',
        '0day',
        'octo-',
        'x'.repeat(39),
        // Company-managed accounts: an underscore and the company's short code.
        'Mona-Cat_Octo',
        '12345678_company',
        `${'x'.repeat(34)}_octo`,
      ];
      for (const value of valid) await invite(db, ALICE, acme.id, value);
      for (const value of [
        '',
        '-octo',
        '_octo',
        'octo_',
        'octo__cat',
        'mona_cat_octo',
        `${'x'.repeat(35)}_octo`,
        'octo cat',
        'octo.cat',
        '@octocat',
        'octo/cat',
        'x'.repeat(40),
        'ｏｃｔｏ',
        null,
      ])
        await assert.rejects(invite(db, ALICE, acme.id, value), INVALID, JSON.stringify(value));
      const rows = await invitationsOf(db, acme.id);
      assert.deepEqual(
        rows.map(row => row.login).sort(),
        valid.map(value => value.toLowerCase()).sort(),
      );
      for (const row of rows) {
        assert.equal(row.status, 'pending');
        // When and by whom it ended: neither while pending (created_at says when it was made).
        assert.deepEqual([row.status_at, row.status_by], [null, null], `${row.login}: status_at`);
        assert.equal(row.invited_by, '1000001');
        assert.ok(Math.abs(row.lifetime - 7 * 86400) < 60, `${row.login}: ${row.lifetime}`);
      }
      assert.equal((await invitationHistory(db, acme.id)).length, valid.length);
    });

    it('Scenario: Given a company-managed GitHub account (mona-cat_octo) when Alice invites its username or adds the account then it signs in under that username, joins, and the gateway records it the same', async t => {
      const db = await project(t, [...EVERYONE, MANAGED]);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await organization(db, BOB, 'Globex');
      await invite(db, ALICE, acme.id, 'Mona-Cat_Octo');
      await pin(db, BOB, globex.id, MANAGED);
      await signInAgain(db, MANAGED);
      const answer = await signIn(db, MANAGED);
      assert.equal(answer.person.login, 'mona-cat_octo');
      for (const orgId of [acme.id, globex.id]) {
        assert.equal(entryOf(answer, orgId)?.accepted, false, 'invited, not yet accepted');
        const entry = await desk(db, MANAGED, 'accept_organization', { p_org: orgId });
        assert.equal(entry.accepted, true);
      }
      assert.equal((await gatewaySync(db, MANAGED)).person.login, 'mona-cat_octo');
    });

    it('Scenario: Given a project that took 0004 when usernames had no underscore when 0004 is applied again then its three checks accept a company-managed username, and a second time changes nothing', async t => {
      const db = await project(t, [...EVERYONE, MANAGED]);
      const acme = await organization(db, ALICE, 'Acme');
      const checks = () =>
        all(
          db,
          `SELECT oid::text AS oid, conname, pg_get_constraintdef(oid) AS definition FROM pg_constraint
           WHERE connamespace = 'threatlint_private'::regnamespace
             AND conname IN ('people_login_check', 'invitations_login_check',
               'memberships_pinned_login_check')
           ORDER BY conname`,
        );
      const fresh = await checks();
      assert.equal(fresh.length, 3, 'the names the upgrade looks for');
      for (const [table, name, column] of [
        ['people', 'people_login_check', 'login'],
        ['invitations', 'invitations_login_check', 'login'],
        ['memberships', 'memberships_pinned_login_check', 'pinned_login'],
      ])
        await db.query(
          `ALTER TABLE threatlint_private.${table} DROP CONSTRAINT ${name},
             ADD CONSTRAINT ${name} CHECK (${column} IS NULL OR ${column} ~ '^[a-z0-9](?:[a-z0-9-]{0,38})$')`,
        );
      await assert.rejects(signIn(db, MANAGED), /people_login_check|unavailable|23514/);
      await db.migrate('0004');
      const upgraded = await checks();
      assert.deepEqual(
        upgraded.map(check => check.definition),
        fresh.map(check => check.definition),
      );
      await invite(db, ALICE, acme.id, MANAGED.login);
      await signInAgain(db, MANAGED);
      assert.ok(entryOf(await signIn(db, MANAGED), acme.id));
      await db.migrate('0004');
      assert.deepEqual(await checks(), upgraded, 'nothing left to replace');
    });

    it('Scenario: Given email addresses or unknown roles when Alice invites them then each is refused invalid and nothing is stored: there is no email kind, invitations name a GitHub username', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      for (const value of [
        'Alice.Smith@Example.COM',
        'zed@example.com',
        'first.last+tag@sub.example.org',
        '583231+octocat@users.noreply.github.com',
      ])
        await assert.rejects(invite(db, ALICE, acme.id, value), INVALID, JSON.stringify(value));
      for (const role of ['owner', 'VIEWER', 'Analyst', '', null])
        await assert.rejects(
          invite(db, ALICE, acme.id, 'zed', role),
          INVALID,
          JSON.stringify(role),
        );
      assert.deepEqual(await invitationHistory(db, acme.id), []);
      // The desktop's invite takes the organization, a login and a role, nothing else.
      assert.equal(
        (
          await one(
            db,
            "SELECT to_regprocedure('public.threatlint_invite(text, text, text)')::text AS f",
          )
        ).f,
        'threatlint_invite(text,text,text)',
      );
    });

    it('Scenario: Given pending invitations close to expiry when Alice, or Bob as another administrator, invites the same username again with another role then the old one is marked superseded and stays, and one new pending invitation carries the new role, inviter, creation time and expiry', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'administrator');
      await invite(db, ALICE, acme.id, 'octocat', 'viewer');
      await invite(db, ALICE, acme.id, 'zed', 'viewer');
      await db.query(
        `UPDATE threatlint_private.invitations
         SET created_at = now() - interval '6 days', expires_at = now() + interval '1 hour'
         WHERE org_id = $1`,
        [acme.id],
      );
      const old = await invitationsOf(db, acme.id);
      await invite(db, ALICE, acme.id, 'OctoCat', 'administrator');
      await invite(db, BOB, acme.id, 'ZED', 'analyst');
      const rows = await invitationsOf(db, acme.id);
      assert.deepEqual(
        rows.map(row => [row.login, row.role, row.invited_by, row.fresh, row.status]),
        [
          ['octocat', 'administrator', '1000001', true, 'pending'],
          ['zed', 'analyst', '1000002', true, 'pending'],
        ],
      );
      // Made anew: a sign-in older than the refresh does not bind it, and a removal older does not
      // block it (contract §8). The superseded ones stay.
      for (const row of rows)
        assert.ok(!old.some(before => before.id === row.id), `${row.login} is a new row`);
      for (const before of old) {
        const after = await invitationRow(db, before.id);
        assert.equal(after.status, 'superseded', before.login);
        assert.ok(after.status_at, before.login);
        assert.deepEqual(
          [after.login, after.role, after.invited_by],
          [before.login, before.role, before.invited_by],
          before.login,
        );
      }
      assert.equal((await invitationHistory(db, acme.id)).length, 4);
    });

    it('Scenario: Given Acme at its pending limit when Alice invites again it is refused limit until she revokes one, which is marked revoked by her and stays; revoking an unknown invitation, or one of another organization, is not_found, and analysts may not invite or revoke', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const globex = await organization(db, CAROL, 'Globex');
      await invite(db, CAROL, globex.id, 'zed');
      const [foreign] = await invitationsOf(db, globex.id);
      await configure(db, { pending_per_org: 2 });
      await invite(db, ALICE, acme.id, 'a1');
      await invite(db, ALICE, acme.id, 'a2');
      await assert.rejects(invite(db, ALICE, acme.id, 'a3'), LIMIT);
      const [first] = await invitationsOf(db, acme.id);
      await assert.rejects(invite(db, BOB, acme.id, 'a4'), FORBIDDEN);
      await assert.rejects(
        desk(db, BOB, 'revoke_invitation', { p_org: acme.id, p_invitation: first.id }),
        FORBIDDEN,
      );
      assert.equal(
        await desk(db, ALICE, 'revoke_invitation', { p_org: acme.id, p_invitation: first.id }),
        null,
      );
      const revoked = await invitationRow(db, first.id);
      assert.deepEqual(
        [revoked.login, revoked.status, revoked.status_by, Boolean(revoked.status_at)],
        ['a1', 'revoked', '1000001', true],
      );
      await invite(db, ALICE, acme.id, 'a3');
      assert.deepEqual(
        (await invitationsOf(db, acme.id)).map(row => row.login),
        ['a2', 'a3'],
      );
      await assert.rejects(
        desk(db, ALICE, 'revoke_invitation', { p_org: acme.id, p_invitation: first.id }),
        NOT_FOUND,
        'a revoked invitation is not open',
      );
      await assert.rejects(
        desk(db, ALICE, 'revoke_invitation', {
          p_org: acme.id,
          p_invitation: crypto.randomUUID(),
        }),
        NOT_FOUND,
      );
      await assert.rejects(
        desk(db, ALICE, 'revoke_invitation', { p_org: acme.id, p_invitation: foreign.id }),
        NOT_FOUND,
      );
      assert.equal((await invitationsOf(db, globex.id)).length, 1);
    });
  });

  describe('Rule: a sign-in binds the invitations it may, and only those (op_sync_person)', () => {
    it('Scenario: Given a username invitation made after octocat last signed in when he syncs then it does not bind, and after a fresh sign-in it binds an unaccepted github_login membership from that invitation, which is marked used and stays', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signInAgain(db, OCTOCAT, { at: await clock(db, '-1 hour') });
      await invite(db, ALICE, acme.id, 'OctoCat', 'analyst');
      assert.equal(entryOf(await signIn(db, OCTOCAT), acme.id), null, 'stale sign-in');
      const [invitation] = await invitationsOf(db, acme.id);
      assert.equal(invitation?.login, 'octocat');
      await signInAgain(db, OCTOCAT);
      const entry = entryOf(await signIn(db, OCTOCAT), acme.id);
      assert.ok(entry, 'fresh sign-in binds');
      assert.equal(entry.role, 'analyst');
      assert.equal(entry.accepted, false);
      const membership = await membershipOf(db, acme.id, OCTOCAT);
      assert.equal(membership.via, 'github_login');
      assert.equal(membership.invitation_id, invitation.id);
      assert.equal(membership.pinned_login, null);
      assert.equal(membership.accepted_at, null);
      // Its inviter is the invitation's (invited_by), not copied into added_by; answers name her.
      assert.equal(membership.added_by, null);
      assert.equal(number(entry.addedBy?.githubId), '1000001');
      assert.deepEqual(await invitationsOf(db, acme.id), []);
      const used = await invitationRow(db, invitation.id);
      assert.equal(used.status, 'used');
      assert.ok(used.status_at);
    });

    it('Scenario: Given invitations whose inviter was since demoted, removed or is unaccepted when octocat signs in then only the invitation of a current accepted administrator binds, and the skipped ones are recorded in events', async t => {
      const db = await project(t);
      await configure(db, { orgs_per_creator_per_day: 10 });
      const orgs = {};
      for (const name of ['Acme', 'Globex', 'Initech', 'Umbrella']) {
        orgs[name] = await organization(db, ALICE, name);
        await join(db, ALICE, orgs[name].id, BOB, 'administrator');
      }
      await signInAgain(db, OCTOCAT, { at: await clock(db, '-1 hour') });
      const invited = {};
      for (const [name, org] of Object.entries(orgs)) {
        await invite(db, BOB, org.id, 'octocat', 'analyst');
        invited[name] = (await invitationsOf(db, org.id))[0].id;
      }
      // Changed by hand, so that the invitations stay pending (set_role and remove would drop them).
      await db.query(
        `UPDATE threatlint_private.memberships SET role = 'analyst'
         WHERE org_id = $1 AND github_id = $2 AND ended_at IS NULL`,
        [orgs.Acme.id, BOB.githubId],
      );
      await db.query(
        `UPDATE threatlint_private.memberships
         SET ended_at = now(), ended_by = $3, end_reason = 'removed'
         WHERE org_id = $1 AND github_id = $2 AND ended_at IS NULL`,
        [orgs.Globex.id, BOB.githubId, ALICE.githubId],
      );
      await db.query(
        `UPDATE threatlint_private.memberships SET accepted_at = NULL
         WHERE org_id = $1 AND github_id = $2 AND ended_at IS NULL`,
        [orgs.Initech.id, BOB.githubId],
      );
      const since = await lastEvent(db);
      await signInAgain(db, OCTOCAT);
      const answer = await signIn(db, OCTOCAT);
      assert.deepEqual(
        answer.organizations.map(entry => entry.id),
        [orgs.Umbrella.id],
      );
      for (const name of ['Acme', 'Globex', 'Initech']) {
        assert.equal(await membershipOf(db, orgs[name].id, OCTOCAT), null, name);
        const recorded = await one(
          db,
          `SELECT count(*)::int AS n FROM threatlint_private.events
           WHERE id > $1 AND kind = 'invitation_skipped' AND org_id = $2
             AND invitation_id = $3::uuid AND reason IS NOT NULL`,
          [since, orgs[name].id, invited[name]],
        );
        assert.ok(recorded.n >= 1, `the skipped invitation of ${name} is recorded`);
        assert.equal((await invitationRow(db, invited[name])).status, 'pending', name);
      }
      assert.equal((await invitationRow(db, invited.Umbrella)).status, 'used');
    });

    it('Scenario: Given octocat was removed from Acme when his ended membership ended at or after an invitation then it does not bind, and an invitation made after the removal binds', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, OCTOCAT, 'analyst');
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: OCTOCAT.githubId });
      assert.equal((await endedOf(db, acme.id, OCTOCAT))?.end_reason, 'removed');
      /** A new username invitation for octocat (any earlier one revoked first). */
      const inviteAfresh = async () => {
        for (const row of await invitationsOf(db, acme.id))
          await desk(db, ALICE, 'revoke_invitation', { p_org: acme.id, p_invitation: row.id });
        await invite(db, ALICE, acme.id, 'octocat', 'viewer');
        const [row] = await invitationsOf(db, acme.id);
        assert.ok(row, 'the invitation');
        return row;
      };
      /**
       * octocat's removal, moved to the invitation's creation moved by interval (the membership
       * moved back an hour first, so that it still began before it ended).
       */
      const removedAt = (invitation, interval) =>
        db.query(
          `UPDATE threatlint_private.memberships m
           SET added_at = m.added_at - interval '1 hour',
             accepted_at = m.accepted_at - interval '1 hour',
             ended_at = i.created_at + $3::interval
           FROM threatlint_private.invitations i
           WHERE i.id = $1::uuid AND m.org_id = i.org_id AND m.github_id = $2
             AND m.end_reason = 'removed'`,
          [invitation.id, OCTOCAT.githubId, interval],
        );
      // Removed at the moment of the invitation, then after it (as if removed again while it waited).
      for (const interval of ['0 seconds', '1 minute']) {
        await removedAt(await inviteAfresh(), interval);
        await signInAgain(db, OCTOCAT);
        assert.equal(entryOf(await signIn(db, OCTOCAT), acme.id), null, interval);
        assert.equal(await membershipOf(db, acme.id, OCTOCAT), null, interval);
      }
      await removedAt(await inviteAfresh(), '-1 minute');
      await signInAgain(db, OCTOCAT);
      const entry = entryOf(await signIn(db, OCTOCAT), acme.id);
      assert.ok(entry, 'the invitation is newer than the removal');
      assert.equal(entry.role, 'viewer');
      assert.equal(entry.accepted, false);
    });

    it('Scenario: Given an expired invitation, and one of an organization deleted since, when octocat signs in then neither binds, and the expired one is still pending: expiry is read, not written', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await invite(db, ALICE, acme.id, 'octocat');
      await invite(db, ALICE, globex.id, 'octocat');
      // An invitation of 8 days ago, which expired a day ago (its expiry stays after its creation).
      await db.query(
        `UPDATE threatlint_private.invitations
         SET created_at = now() - interval '8 days', expires_at = now() - interval '1 day'
         WHERE org_id = $1`,
        [acme.id],
      );
      await desk(db, ALICE, 'delete_organization', { p_org: globex.id });
      await signInAgain(db, OCTOCAT);
      assert.deepEqual((await signIn(db, OCTOCAT)).organizations, []);
      assert.equal(await membershipOf(db, acme.id, OCTOCAT), null);
      assert.equal(await membershipOf(db, globex.id, OCTOCAT), null);
      assert.deepEqual(await invitationsOf(db, acme.id), [], 'the expired invitation is not open');
      assert.deepEqual(
        (await invitationHistory(db, acme.id)).map(row => [row.login, row.status]),
        [['octocat', 'pending']],
      );
    });

    it('Scenario: Given octocat held the login octocat and Dave takes it when Dave signs in then the login moves to Dave, the username invitation binds Dave, and octocat under his new login gets nothing', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, OCTOCAT);
      await signIn(db, DAVE);
      await invite(db, ALICE, acme.id, 'octocat', 'viewer');
      await signInAgain(db, DAVE, { login: 'octocat' });
      const dave = await signIn(db, DAVE);
      assert.equal(dave.person.login, 'octocat');
      assert.ok(entryOf(dave, acme.id), 'the invitation binds the current holder');
      assert.equal((await peopleRow(db, DAVE)).login, 'octocat');
      assert.equal((await peopleRow(db, OCTOCAT)).login, null, 'cleared on its old holder');
      await signInAgain(db, OCTOCAT, { login: 'octocat-old' });
      assert.equal(entryOf(await signIn(db, OCTOCAT), acme.id), null);
      assert.equal((await peopleRow(db, OCTOCAT)).login, 'octocat-old');
      assert.equal(await membershipOf(db, acme.id, OCTOCAT), null);
    });

    it('Scenario: Given the gateway syncs octocat with the current login from GitHub when login invitations wait then one made before his sign-in binds at once, one made after it binds only with a fresh sign-in, as github_login, and the gateway’s person has no Supabase user', async t => {
      const db = await project(t, []);
      await gatewaySync(db, ALICE);
      const acme = await gw(db, 'create_organization', {
        p_actor: ALICE.githubId,
        p_name: 'Acme',
        p_request: crypto.randomUUID(),
      });
      const globex = await gw(db, 'create_organization', {
        p_actor: ALICE.githubId,
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await gw(db, 'invite', {
        p_actor: ALICE.githubId,
        p_org: globex.id,
        p_login: 'octocat',
        p_role: 'analyst',
      });
      const first = await gatewaySync(db, OCTOCAT);
      assert.deepEqual(keys(first), SYNC_KEYS);
      assert.equal(number(first.person.githubId), '583231');
      assert.equal(first.person.login, 'octocat');
      assert.deepEqual(
        first.organizations.map(entry => entry.id),
        [globex.id],
      );
      const before = await clock(db, '-1 hour');
      await gw(db, 'invite', {
        p_actor: ALICE.githubId,
        p_org: acme.id,
        p_login: 'OctoCat',
        p_role: 'viewer',
      });
      const stale = await gatewaySync(db, OCTOCAT, { freshAt: before });
      assert.equal(entryOf(stale, acme.id), null, 'authenticated before the invitation');
      assert.equal((await invitationsOf(db, acme.id)).length, 1, 'it waits');
      const fresh = await gatewaySync(db, OCTOCAT);
      const entry = entryOf(fresh, acme.id);
      assert.ok(entry, 'a fresh sign-in binds');
      assert.equal(entry.role, 'viewer');
      assert.equal(entry.accepted, false);
      assert.equal((await membershipOf(db, acme.id, OCTOCAT)).via, 'github_login');
      assert.equal((await peopleRow(db, OCTOCAT)).user_id, null);
    });

    it('Scenario: Given Bob is an accepted viewer of Acme when an invitation for his login waits and he signs in again then his membership keeps its role and acceptance', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'viewer');
      await invite(db, ALICE, acme.id, 'bob', 'administrator');
      await signInAgain(db, BOB);
      const entry = entryOf(await signIn(db, BOB), acme.id);
      assert.equal(entry.role, 'viewer');
      assert.equal(entry.accepted, true);
      const membership = await membershipOf(db, acme.id, BOB);
      assert.equal(membership.role, 'viewer');
      assert.ok(membership.accepted_at);
    });

    it('Scenario: Given Alice removes Bob in a transaction still open when the gateway syncs Bob with the login of an older invitation then the sync does not wait, leaves Acme for a later sign-in and binds nothing, and once the removal is in (which revokes that invitation) a later sign-in binds nothing either', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      // Bob uses the web only (no Supabase user).
      await gatewaySync(db, BOB);
      await pin(db, ALICE, acme.id, BOB, 'viewer');
      await gw(db, 'accept_organization', { p_actor: BOB.githubId, p_org: acme.id });
      await invite(db, ALICE, acme.id, 'bob', 'analyst');
      const [older] = await invitationsOf(db, acme.id);
      const removal = await transaction(db, personRole(ALICE));
      const sync = await transaction(db, GATEWAY_ROLE);
      let outcome;
      try {
        const removed = await callIn(removal, 'threatlint_remove_member', {
          p_org: acme.id,
          p_github_id: BOB.githubId,
        });
        assert.ok(!removed.error, removed.error?.message);
        // The removal holds Acme, so the sign-in leaves Acme alone instead of waiting for it.
        outcome = await callIn(sync, 'threatlint_gw_sync_person', {
          p_actor: BOB.githubId,
          p_login: 'bob',
          p_name: BOB.name,
          p_fresh_at: await clock(db),
        });
        await sync.end(!outcome.error);
        await removal.end(true);
      } finally {
        await removal.end(false).catch(() => {});
        await sync.end(false).catch(() => {});
      }
      assert.ok(!outcome.error, outcome.error?.message);
      // It answers his membership as it still was (viewer), and bound nothing of the invitation.
      assert.equal(entryOf(outcome.value, acme.id)?.role, 'viewer');
      assert.equal(await membershipOf(db, acme.id, BOB), null);
      assert.equal((await endedOf(db, acme.id, BOB))?.end_reason, 'removed', 'the removal stays');
      assert.equal((await invitationRow(db, older.id)).status, 'revoked');
      const deferred = await one(
        db,
        `SELECT count(*)::int AS n FROM threatlint_private.events
         WHERE kind = 'invitation_deferred' AND actor = $1 AND org_id = $2`,
        [BOB.githubId, acme.id],
      );
      assert.equal(deferred.n, 1);
      // The invitation was made before the removal, so a later sign-in does not bind it either.
      assert.equal(entryOf(await gatewaySync(db, BOB), acme.id), null);
      assert.equal(await membershipOf(db, acme.id, BOB), null);
    });

    it('Scenario: Given Acme may have two members and Bob and Carol are invited when both sign in at once then one binds, the other leaves Acme for a later sign-in, which is skipped at the limit, and Acme has two members', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      await signIn(db, CAROL);
      await configure(db, { members_per_org: 2 });
      await invite(db, ALICE, acme.id, 'bob');
      await invite(db, ALICE, acme.id, 'carol');
      const carolInvitation = (await invitationsOf(db, acme.id)).find(row => row.login === 'carol');
      await signInAgain(db, BOB);
      await signInAgain(db, CAROL);
      const first = await transaction(db, personRole(BOB));
      const second = await transaction(db, personRole(CAROL));
      let outcomes;
      try {
        const bob = await callIn(first, 'threatlint_sync_me', {});
        assert.ok(!bob.error, bob.error?.message);
        // Bob's sync holds Acme: Carol's does not wait for it.
        const carol = await callIn(second, 'threatlint_sync_me', {});
        await second.end(!carol.error);
        await first.end(true);
        outcomes = [bob, carol];
      } finally {
        await first.end(false).catch(() => {});
        await second.end(false).catch(() => {});
      }
      assert.ok(entryOf(outcomes[0].value, acme.id), 'Bob is bound');
      assert.ok(!outcomes[1].error, outcomes[1].error?.message);
      assert.equal(entryOf(outcomes[1].value, acme.id), null);
      assert.equal(entryOf(await signIn(db, CAROL), acme.id), null, 'skipped at the limit');
      const skipped = await one(
        db,
        `SELECT reason, invitation_id::text AS invitation FROM threatlint_private.events
         WHERE kind = 'invitation_skipped' AND actor = $1 ORDER BY id DESC LIMIT 1`,
        [CAROL.githubId],
      );
      assert.ok(skipped?.reason, 'a reason code');
      assert.equal(skipped.invitation, carolInvitation.id);
      assert.equal((await invitationRow(db, carolInvitation.id)).status, 'pending');
      const { n } = await one(
        db,
        `SELECT count(*)::int AS n FROM threatlint_private.memberships
         WHERE org_id = $1 AND ended_at IS NULL`,
        [acme.id],
      );
      assert.equal(n, 2);
    });

    it('Scenario: Given octocat has an administrator invitation by login when Alice renews it as a viewer invitation while he signs in then his sign-in leaves Acme for a later one, the administrator invitation is superseded and stays, and the later sign-in binds the viewer role from the new one', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await invite(db, ALICE, acme.id, 'octocat', 'administrator');
      const [administrator] = await invitationsOf(db, acme.id);
      const renewal = await transaction(db, personRole(ALICE));
      const sync = await transaction(db, GATEWAY_ROLE);
      let outcome;
      try {
        const renewed = await callIn(renewal, 'threatlint_invite', {
          p_org: acme.id,
          p_login: 'octocat',
          p_role: 'viewer',
        });
        assert.ok(!renewed.error, renewed.error?.message);
        // The renewal holds Acme: the sign-in binds neither invitation, the administrator one included.
        outcome = await callIn(sync, 'threatlint_gw_sync_person', {
          p_actor: OCTOCAT.githubId,
          p_login: 'octocat',
          p_name: OCTOCAT.name,
          p_fresh_at: await clock(db),
        });
        await sync.end(!outcome.error);
        await renewal.end(true);
      } finally {
        await renewal.end(false).catch(() => {});
        await sync.end(false).catch(() => {});
      }
      assert.ok(!outcome.error, outcome.error?.message);
      assert.equal(entryOf(outcome.value, acme.id), null);
      assert.equal(outcome.value.retrySoon, true);
      assert.equal(await membershipOf(db, acme.id, OCTOCAT), null);
      const [viewer] = await invitationsOf(db, acme.id);
      assert.deepEqual([viewer?.role, viewer?.status], ['viewer', 'pending'], 'the renewal waits');
      assert.equal((await invitationRow(db, administrator.id)).status, 'superseded');
      await gatewaySync(db, OCTOCAT);
      const bound = await membershipOf(db, acme.id, OCTOCAT);
      assert.deepEqual([bound?.role, bound?.invitation_id], ['viewer', viewer.id]);
      assert.equal((await invitationRow(db, viewer.id)).status, 'used');
    });

    it('Scenario: Given octocat last signed in 90 days ago and Dave holds the login octocat since when octocat’s old session syncs then Dave keeps the login and octocat takes no invitation of it', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signInAgain(db, OCTOCAT, { at: await clock(db, '-90 days') });
      await signInAgain(db, DAVE, { login: 'octocat' });
      assert.equal((await signIn(db, DAVE)).person.login, 'octocat');
      await invite(db, ALICE, acme.id, 'octocat', 'viewer');
      await signInAgain(db, DAVE, { login: 'octocat' });

      const stale = await signIn(db, OCTOCAT);
      assert.equal(stale.person.login, null);
      assert.equal(entryOf(stale, acme.id), null);
      assert.equal((await peopleRow(db, DAVE)).login, 'octocat');
      assert.equal(entryOf(await signIn(db, DAVE), acme.id)?.role, 'viewer');
    });

    it('Scenario: Given Dave invited Bob to his own Evil and publishes there in a transaction still open when Bob signs in (desktop or gateway) then his sign-in neither waits nor fails: Acme binds, Evil waits for a later sign-in, which binds it, and Alice signs in meanwhile too', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      const evil = await organization(db, DAVE, 'Evil');
      await invite(db, DAVE, evil.id, 'bob', 'viewer');
      await invite(db, ALICE, acme.id, 'bob', 'viewer');
      await signInAgain(db, BOB);
      const published = report();
      await upload(db, DAVE, evil.id, published);
      const publishing = await transaction(db, personRole(DAVE));
      let desktop;
      let web;
      let alice;
      try {
        const answer = await callIn(
          publishing,
          'threatlint_publish_report',
          publishArguments(evil.id, published),
        );
        assert.equal(answer.value?.status, 'published', answer.error?.message);
        // The publish holds Evil's row (FOR SHARE) until it commits.
        desktop = await settle(signIn(db, BOB));
        web = await settle(gatewaySync(db, BOB));
        alice = await settle(signIn(db, ALICE));
        await publishing.end(true);
      } finally {
        await publishing.end(false).catch(() => {});
      }
      for (const outcome of [desktop, web, alice])
        assert.ok(!outcome.error, outcome.error?.message);
      assert.equal(entryOf(desktop.value, acme.id)?.role, 'viewer');
      assert.equal(entryOf(desktop.value, evil.id), null);
      assert.equal(entryOf(web.value, evil.id), null);
      assert.equal(await membershipOf(db, evil.id, BOB), null);
      assert.equal((await invitationsOf(db, evil.id)).length, 1, 'Evil’s invitation waits');
      const deferred = await all(
        db,
        `SELECT org_id FROM threatlint_private.events
         WHERE kind = 'invitation_deferred' AND actor = $1 ORDER BY id`,
        [BOB.githubId],
      );
      assert.deepEqual(
        deferred.map(row => row.org_id),
        [evil.id, evil.id],
      );
      assert.equal(entryOf(await signIn(db, BOB), evil.id)?.role, 'viewer');
    });

    it('Scenario: Given Dave invited Eve, never recorded, to his Evil and publishes there in a transaction still open when Eve signs in twice at once and Frank, also never recorded, signs in meanwhile then none of them waits: Eve is recorded without Evil, Frank is recorded, and Eve’s next sign-in binds Evil', async t => {
      const db = await project(t, [...EVERYONE, EVE, FRANK]);
      const evil = await organization(db, DAVE, 'Evil');
      await invite(db, DAVE, evil.id, 'eve', 'viewer');
      await signInAgain(db, EVE);
      const published = report();
      await upload(db, DAVE, evil.id, published);
      const publishing = await transaction(db, personRole(DAVE));
      // Two sign-ins of Eve's, each in a transaction committed as soon as it answers (a sign-in
      // records a new person under the budget's lock, held until it commits).
      const eves = [await transaction(db, personRole(EVE)), await transaction(db, personRole(EVE))];
      const states = [];
      const pending = [];
      let eveOutcomes;
      let frankOutcome;
      try {
        const answer = await callIn(
          publishing,
          'threatlint_publish_report',
          publishArguments(evil.id, published),
        );
        assert.equal(answer.value?.status, 'published', answer.error?.message);
        for (const eve of eves) {
          const call = callIn(eve, 'threatlint_sync_me', {});
          pending.push(call);
          const state = await waitsOrAnswers(db, eve.pid, call);
          states.push(state);
          if (state === 'answered') await eve.end(!(await call).error);
        }
        frankOutcome = await settle(signIn(db, FRANK));
        eveOutcomes = await Promise.all(pending);
        for (const [n, eve] of eves.entries()) await eve.end(!eveOutcomes[n].error);
        await publishing.end(true);
      } finally {
        for (const eve of eves) await eve.end(false).catch(() => {});
        await publishing.end(false).catch(() => {});
      }
      // Frank's sign-in never waits for Eve's to record him.
      assert.ok(!frankOutcome.error, frankOutcome.error?.message);
      assert.deepEqual(states, ['answered', 'answered'], 'Eve’s sign-ins do not wait for Evil');
      for (const outcome of eveOutcomes) {
        assert.ok(!outcome.error, outcome.error?.message);
        assert.equal(entryOf(outcome.value, evil.id), null);
      }
      assert.ok(await peopleRow(db, EVE));
      assert.ok(await peopleRow(db, FRANK));
      assert.equal(entryOf(await signIn(db, EVE), evil.id)?.role, 'viewer');
    });

    it('Scenario: Given Bob, an accepted viewer of Acme, also has an invitation there by his login when his sign-in holds Acme while it waits for that invitation and he opens Acme on the web meanwhile then the opening waits for the sign-in and both succeed, with no deadlock', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'viewer');
      await invite(db, ALICE, acme.id, 'bob', 'analyst');
      await signInAgain(db, BOB);
      // The project owner holds the invitation for a moment, so the sign-in waits there holding Acme.
      const release = await holdRows(
        db,
        'SELECT 1 FROM threatlint_private.invitations WHERE org_id = $1 FOR UPDATE',
        [acme.id],
      );
      const sync = await transaction(db, personRole(BOB));
      const opening = await transaction(db, GATEWAY_ROLE);
      let synced;
      let opened;
      try {
        const pendingSync = callIn(sync, 'threatlint_sync_me', {});
        assert.ok(await waitsForLock(db, sync.pid), 'the sign-in waits for the invitation');
        const pendingOpen = callIn(opening, 'threatlint_gw_open_organization', {
          p_actor: BOB.githubId,
          p_org: acme.id,
        });
        assert.ok(await waitsForLock(db, opening.pid), 'the opening waits');
        await release();
        synced = await pendingSync;
        await sync.end(!synced.error);
        opened = await pendingOpen;
        await opening.end(!opened.error);
      } finally {
        await release().catch(() => {});
        await sync.end(false).catch(() => {});
        await opening.end(false).catch(() => {});
      }
      assert.ok(!synced.error, synced.error?.message);
      assert.ok(!opened.error, opened.error?.message);
      assert.equal(opened.value.id, acme.id);
      assert.equal((await peopleRow(db, BOB)).last_org_id, acme.id);
      const member = await membershipOf(db, acme.id, BOB);
      assert.equal(member.role, 'viewer');
      assert.ok(member.opened_at);
    });

    it('Scenario: Given octocat’s session of 3 days ago syncs and waits for an invitation of his login when Dave, who took the login octocat on GitHub since, signs in now then Dave’s sign-in waits for the old one and keeps the login', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signInAgain(db, OCTOCAT, { at: await clock(db, '-3 days') });
      assert.equal((await signIn(db, OCTOCAT)).person.login, 'octocat');
      await invite(db, ALICE, acme.id, 'octocat', 'viewer');
      await db.query(
        `UPDATE threatlint_private.invitations SET created_at = now() - interval '5 days'
         WHERE org_id = $1`,
        [acme.id],
      );
      await signIn(db, DAVE);
      await signInAgain(db, DAVE, { login: 'octocat' });
      const release = await holdRows(
        db,
        'SELECT 1 FROM threatlint_private.invitations WHERE org_id = $1 FOR UPDATE',
        [acme.id],
      );
      const stale = await transaction(db, personRole(OCTOCAT));
      const fresh = await transaction(db, personRole(DAVE));
      let old;
      let now;
      try {
        const pendingOld = callIn(stale, 'threatlint_sync_me', {});
        assert.ok(await waitsForLock(db, stale.pid), 'the old session waits for its invitation');
        const pendingNow = callIn(fresh, 'threatlint_sync_me', {});
        if ((await waitsOrAnswers(db, fresh.pid, pendingNow)) === 'answered')
          await fresh.end(!(await pendingNow).error);
        await release();
        old = await pendingOld;
        await stale.end(!old.error);
        now = await pendingNow;
        await fresh.end(!now.error);
      } finally {
        await release().catch(() => {});
        await stale.end(false).catch(() => {});
        await fresh.end(false).catch(() => {});
      }
      assert.ok(!old.error, old.error?.message);
      assert.ok(!now.error, now.error?.message);
      assert.equal(now.value.person.login, 'octocat');
      assert.equal((await peopleRow(db, DAVE)).login, 'octocat');
      assert.equal((await peopleRow(db, OCTOCAT)).login, null);
      // The invitation still binds the old session: the login was his when its sync read it.
      assert.equal((await membershipOf(db, acme.id, OCTOCAT))?.role, 'viewer');
    });

    it('Scenario: Given 50 organizations of Dave invited Bob before Alice’s Acme did and Dave keeps all of them busy when Bob signs in then Acme still binds, each of Dave’s is left for a later sign-in with an event, the answer says retrySoon, and once they are free the next sign-in binds them and says retrySoon false', async t => {
      const db = await project(t);
      await signIn(db, BOB);
      const crowd = await crowdOf(db, DAVE, 50, 'bob');
      const acme = await organization(db, ALICE, 'Acme');
      await invite(db, ALICE, acme.id, 'bob', 'analyst');
      await signInAgain(db, BOB);
      const since = await lastEvent(db);
      // A publish in each of Dave's organizations, say, holds its row (FOR SHARE) meanwhile.
      const release = await holdRows(
        db,
        'SELECT 1 FROM threatlint_private.organizations WHERE created_by = $1 FOR SHARE',
        [DAVE.githubId],
      );
      let during;
      try {
        during = await settle(signIn(db, BOB));
      } finally {
        await release();
      }
      assert.ok(!during.error, during.error?.message);
      assert.deepEqual(
        during.value.organizations.map(entry => entry.id),
        [acme.id],
      );
      assert.equal(entryOf(during.value, acme.id).role, 'analyst');
      assert.equal(during.value.retrySoon, true);
      const deferred = await all(
        db,
        `SELECT org_id FROM threatlint_private.events
         WHERE id > $1 AND kind = 'invitation_deferred' AND actor = $2`,
        [since, BOB.githubId],
      );
      assert.deepEqual(deferred.map(row => row.org_id).sort(), [...crowd].sort());
      const after = await signIn(db, BOB);
      assert.equal(after.organizations.length, 51);
      assert.equal(after.retrySoon, false);
    });

    it('Scenario: Given 50 full organizations of Dave invited Bob before Alice’s Acme did when Bob signs in then Acme still binds, each of Dave’s invitations is skipped and recorded, and nothing is left for later', async t => {
      const db = await project(t);
      await signIn(db, BOB);
      await signIn(db, CAROL);
      const crowd = await crowdOf(db, DAVE, 50, 'bob', [CAROL]);
      const acme = await organization(db, ALICE, 'Acme');
      await invite(db, ALICE, acme.id, 'bob', 'analyst');
      // Dave and Carol are the two members each of Dave's organizations may have now.
      await configure(db, { members_per_org: 2 });
      await signInAgain(db, BOB);
      const since = await lastEvent(db);
      const answer = await signIn(db, BOB);
      assert.deepEqual(
        answer.organizations.map(entry => entry.id),
        [acme.id],
      );
      assert.equal(answer.retrySoon, false);
      const skipped = await all(
        db,
        `SELECT org_id, reason, invitation_id FROM threatlint_private.events
         WHERE id > $1 AND kind = 'invitation_skipped' AND actor = $2`,
        [since, BOB.githubId],
      );
      assert.deepEqual(skipped.map(row => row.org_id).sort(), [...crowd].sort());
      assert.ok(skipped.every(row => row.reason && row.invitation_id));
      // At the limit too, whatever the reason code: the same for each of the 50.
      assert.equal(new Set(skipped.map(row => row.reason)).size, 1);
      assert.equal((await invitationsOf(db, crowd[0])).length, 1, 'Dave’s invitations stay');
    });

    it('Scenario: Given Alice invited Bob to Acme when Acme’s row is held as he signs in on the desktop and on the web then neither answer names or binds Acme and both say retrySoon, and once it is free his next sign-in binds Acme and says retrySoon false', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      await invite(db, ALICE, acme.id, 'bob', 'viewer');
      await signInAgain(db, BOB);
      assert.equal((await gatewaySync(db, CAROL)).retrySoon, false, 'nothing to bind');
      const release = await holdRows(
        db,
        'SELECT 1 FROM threatlint_private.organizations WHERE id = $1 FOR UPDATE',
        [acme.id],
      );
      let desktop;
      let web;
      try {
        desktop = await settle(signIn(db, BOB));
        web = await settle(gatewaySync(db, BOB));
      } finally {
        await release();
      }
      for (const outcome of [desktop, web]) {
        assert.ok(!outcome.error, outcome.error?.message);
        assert.deepEqual(keys(outcome.value), SYNC_KEYS);
        assert.deepEqual(outcome.value.organizations, []);
        assert.equal(outcome.value.retrySoon, true);
        assert.ok(!JSON.stringify(outcome.value).includes(acme.id), 'Acme is not named');
      }
      assert.equal(await membershipOf(db, acme.id, BOB), null);
      const after = await signIn(db, BOB);
      assert.equal(entryOf(after, acme.id)?.role, 'viewer');
      assert.equal(after.retrySoon, false);
      assert.equal((await gatewaySync(db, BOB)).retrySoon, false);
    });

    it('Scenario: Given Bob and Carol are invited to Acme when they sign in at the same moment then the sign-in that finds Acme held by the other answers retrySoon without Acme, and its retry binds Acme', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      await signIn(db, CAROL);
      await invite(db, ALICE, acme.id, 'bob');
      await invite(db, ALICE, acme.id, 'carol');
      await signInAgain(db, BOB);
      await signInAgain(db, CAROL);
      const first = await transaction(db, personRole(BOB));
      const second = await transaction(db, personRole(CAROL));
      let bob;
      let carol;
      try {
        bob = await callIn(first, 'threatlint_sync_me', {});
        assert.ok(!bob.error, bob.error?.message);
        // Bob's sign-in holds Acme while it binds him: Carol's does not wait for it.
        carol = await callIn(second, 'threatlint_sync_me', {});
        await second.end(!carol.error);
        await first.end(true);
      } finally {
        await first.end(false).catch(() => {});
        await second.end(false).catch(() => {});
      }
      assert.ok(entryOf(bob.value, acme.id), 'Bob is bound');
      assert.equal(bob.value.retrySoon, false);
      assert.ok(!carol.error, carol.error?.message);
      assert.equal(entryOf(carol.value, acme.id), null);
      assert.equal(carol.value.retrySoon, true);
      const retry = await signIn(db, CAROL);
      assert.equal(entryOf(retry, acme.id)?.role, 'analyst');
      assert.equal(retry.retrySoon, false);
    });

    it('Scenario: Given Bob, Carol and Dave last opened Acme and one of them signs in with the login of another, who renamed on GitHub since, when Alice deletes Acme while the third one’s row is busy then neither the deletion nor the sign-in deadlocks: both go through', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      for (const person of [BOB, CAROL, DAVE]) await join(db, ALICE, acme.id, person, 'viewer');
      for (const person of [BOB, CAROL, DAVE])
        await desk(db, person, 'open_organization', { p_org: acme.id });
      // The rows in the order a scan meets them: the first signs in with the login of the last, and
      // the middle one is held, so that the deletion holds the first row while it waits.
      const rows = await all(
        db,
        `SELECT github_id::text AS id FROM threatlint_private.people
         WHERE last_org_id = $1 ORDER BY ctid`,
        [acme.id],
      );
      const byId = Object.fromEntries([BOB, CAROL, DAVE].map(p => [String(p.githubId), p]));
      const [first, busy, last] = rows.map(row => byId[row.id]);
      await signInAgain(db, last, { login: `${last.login}-old` });
      await signInAgain(db, first, { login: last.login });
      const release = await holdRows(
        db,
        'SELECT 1 FROM threatlint_private.people WHERE github_id = $1 FOR UPDATE',
        [busy.githubId],
      );
      const deletion = await transaction(db, personRole(ALICE));
      const sync = await transaction(db, personRole(first));
      let deleted;
      let synced;
      try {
        const pendingDelete = callIn(deletion, 'threatlint_delete_organization', {
          p_org: acme.id,
        });
        assert.ok(await waitsForLock(db, deletion.pid), 'the deletion waits for the busy row');
        const pendingSync = callIn(sync, 'threatlint_sync_me', {});
        assert.ok(await waitsForLock(db, sync.pid), 'the sign-in waits too');
        await release();
        deleted = await pendingDelete;
        await deletion.end(!deleted.error);
        synced = await pendingSync;
        await sync.end(!synced.error);
      } finally {
        await release().catch(() => {});
        await deletion.end(false).catch(() => {});
        await sync.end(false).catch(() => {});
      }
      assert.ok(!deleted.error, deleted.error?.message);
      assert.ok(!synced.error, synced.error?.message);
      assert.equal(synced.value.person.login, last.login);
      assert.ok((await organizationRow(db, acme.id)).deleted_at, 'Acme is deleted');
      assert.equal((await peopleRow(db, last)).login, null);
      assert.equal((await peopleRow(db, first)).last_org_id, null);
    });

    it('Scenario: Given Bob and Carol swapped their GitHub logins when both sign in at the same moment then neither sign-in deadlocks: each takes the other’s old login', async t => {
      const db = await project(t);
      await signIn(db, BOB);
      await signIn(db, CAROL);
      await signInAgain(db, BOB, { login: 'carol' });
      await signInAgain(db, CAROL, { login: 'bob' });
      // Bob's row is busy a moment (his opening of an organization, say), so both sign-ins meet there.
      const release = await holdRows(
        db,
        'SELECT 1 FROM threatlint_private.people WHERE github_id = $1 FOR UPDATE',
        [BOB.githubId],
      );
      const carols = await transaction(db, personRole(CAROL));
      const bobs = await transaction(db, personRole(BOB));
      /** The outcome of pending on request, its transaction ended as soon as it settles. */
      const ended = (request, pending) =>
        pending.then(async outcome => {
          await request.end(!outcome.error);
          return outcome;
        });
      let outcomes;
      try {
        const carol = ended(carols, callIn(carols, 'threatlint_sync_me', {}));
        assert.ok(await waitsForLock(db, carols.pid), 'Carol’s sign-in waits for Bob’s row');
        const bob = ended(bobs, callIn(bobs, 'threatlint_sync_me', {}));
        assert.ok(await waitsForLock(db, bobs.pid), 'Bob’s sign-in waits too');
        await release();
        outcomes = await Promise.all([carol, bob]);
      } finally {
        await release().catch(() => {});
        await carols.end(false).catch(() => {});
        await bobs.end(false).catch(() => {});
      }
      for (const outcome of outcomes) assert.ok(!outcome.error, outcome.error?.message);
      assert.equal(outcomes[0].value.person.login, 'bob');
      assert.equal(outcomes[1].value.person.login, 'carol');
      assert.equal((await peopleRow(db, BOB)).login, 'carol');
      assert.equal((await peopleRow(db, CAROL)).login, 'bob');
    });
  });

  describe('Rule: roles decide what a member may do', () => {
    it('Scenario: Given an administrator, an analyst and a viewer when they publish, upload, manage members and delete reports then writers publish, only the administrator manages, and the viewer deletes nobody else’s report', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'viewer');
      await invite(db, ALICE, acme.id, 'zed');
      const [pending] = await invitationsOf(db, acme.id);
      const fromAlice = report();
      const fromBob = report();
      assert.equal((await publish(db, ALICE, acme.id, fromAlice)).status, 'published');
      assert.equal((await publish(db, BOB, acme.id, fromBob)).status, 'published');
      await assert.rejects(upload(db, CAROL, acme.id, report()), DENIED);
      await assert.rejects(
        desk(db, CAROL, 'publish_report', publishArguments(acme.id, report())),
        FORBIDDEN,
      );
      assert.equal((await desk(db, CAROL, 'list_reports', { p_org: acme.id, p: {} })).total, 2);
      for (const member of [BOB, CAROL]) {
        const manage = [
          () => pin(db, member, acme.id, DAVE, 'viewer'),
          () => invite(db, member, acme.id, 'dave'),
          () => desk(db, member, 'revoke_invitation', { p_org: acme.id, p_invitation: pending.id }),
          () =>
            desk(db, member, 'set_role', {
              p_org: acme.id,
              p_github_id: ALICE.githubId,
              p_role: 'viewer',
            }),
          () => desk(db, member, 'remove_member', { p_org: acme.id, p_github_id: ALICE.githubId }),
          () => desk(db, member, 'delete_organization', { p_org: acme.id }),
        ];
        for (const attempt of manage) await assert.rejects(attempt, FORBIDDEN, member.login);
      }
      await assert.rejects(
        desk(db, CAROL, 'delete_report', { p_org: acme.id, p_id: fromBob.id }),
        FORBIDDEN,
      );
      const byBob = await desk(db, BOB, 'delete_report', { p_org: acme.id, p_id: fromAlice.id });
      assert.equal(byBob.id, fromAlice.id);
      const byAlice = await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: fromBob.id });
      assert.equal(byAlice.id, fromBob.id);
      assert.equal((await desk(db, CAROL, 'list_reports', { p_org: acme.id, p: {} })).total, 0);
    });

    it('Scenario: Given Bob published as an analyst when he is demoted to viewer then he publishes and deletes nothing, his own reports included, whatever id he names, and still reads them; another analyst deletes his', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'analyst');
      const own = report();
      await publish(db, BOB, acme.id, own);
      await desk(db, ALICE, 'set_role', {
        p_org: acme.id,
        p_github_id: BOB.githubId,
        p_role: 'viewer',
      });
      await assert.rejects(publish(db, BOB, acme.id, report(), { files: false }), FORBIDDEN);
      const remove = (person, id) =>
        desk(db, person, 'delete_report', { p_org: acme.id, p_id: id });
      for (const id of [own.id, report().id, 'not an id', null])
        await assert.rejects(remove(BOB, id), FORBIDDEN, String(id));
      const mine = async () => (await desk(db, BOB, 'my_versions', { p_org: acme.id }))[own.id];
      assert.equal(await mine(), own.version);
      assert.equal((await remove(CAROL, own.id)).id, own.id);
      assert.equal(await mine(), 'deleted');
      for (const id of [own.id, report().id, 'not an id', null])
        assert.equal(await remove(CAROL, id), null, String(id));
    });

    it("Scenario: Given Alice is Acme's only accepted administrator when she demotes herself or leaves it is refused last_admin, even with an administrator pinned but unaccepted; demoting another administrator marks that administrator's pending invitations in Acme only dropped, and they stay", async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      const setRole = (actor, person, role, orgId = acme.id) =>
        desk(db, actor, 'set_role', { p_org: orgId, p_github_id: person.githubId, p_role: role });
      await assert.rejects(setRole(ALICE, ALICE, 'analyst'), LAST_ADMIN);
      // Only accepted administrators count.
      await signIn(db, DAVE);
      await pin(db, ALICE, acme.id, DAVE, 'administrator');
      await assert.rejects(setRole(ALICE, ALICE, 'analyst'), LAST_ADMIN);
      await assert.rejects(desk(db, ALICE, 'leave_organization', { p_org: acme.id }), LAST_ADMIN);
      assert.equal((await membershipOf(db, acme.id, ALICE)).role, 'administrator');
      await join(db, ALICE, acme.id, BOB, 'administrator');
      await join(db, ALICE, globex.id, BOB, 'administrator');
      await invite(db, BOB, acme.id, 'zed');
      await invite(db, BOB, acme.id, 'xavier');
      await invite(db, BOB, globex.id, 'zed');
      await invite(db, ALICE, acme.id, 'yan');
      const bobs = (await invitationsOf(db, acme.id)).filter(row => row.invited_by === '1000002');
      assert.equal(bobs.length, 2);
      assert.equal(await setRole(ALICE, BOB, 'analyst'), null);
      assert.equal((await membershipOf(db, acme.id, BOB)).role, 'analyst');
      assert.deepEqual(
        (await invitationsOf(db, acme.id)).map(row => [row.login, row.invited_by]),
        [['yan', '1000001']],
      );
      for (const row of bobs)
        assert.equal((await invitationRow(db, row.id)).status, 'dropped', row.login);
      assert.equal((await invitationsOf(db, globex.id)).length, 1);
      await assert.rejects(setRole(ALICE, ALICE, 'viewer'), LAST_ADMIN);
      for (const role of ['owner', '', null])
        await assert.rejects(setRole(ALICE, BOB, role), INVALID, JSON.stringify(role));
      await assert.rejects(setRole(ALICE, CAROL, 'viewer'), NOT_FOUND);
      await setRole(ALICE, BOB, 'administrator');
      await setRole(ALICE, ALICE, 'viewer');
      assert.equal((await membershipOf(db, acme.id, ALICE)).role, 'viewer');
    });

    it('Scenario: Given Alice and Bob are the two administrators of Acme when each demotes themselves on two connections at once then one demotion is refused last_admin and Acme keeps an administrator', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'administrator');
      const first = await transaction(db, personRole(ALICE));
      const second = await transaction(db, personRole(BOB));
      const demoteSelf = (request, person) =>
        settle(
          request.client.query(
            `SELECT public.threatlint_set_role(p_org => $1::text, p_github_id => $2::bigint,
               p_role => 'analyst') AS result`,
            [acme.id, person.githubId],
          ),
        );
      let outcomes;
      try {
        const own = await demoteSelf(first, ALICE);
        assert.ok(!own.error, own.error?.message);
        const pending = demoteSelf(second, BOB);
        // Bob's demotion waits for Alice's lock on Acme, or runs and meets her commit.
        for (let tries = 0; tries < 40; tries++) {
          const { rows } = await db.query(
            'SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1',
            [second.pid],
          );
          if (rows[0]?.wait_event_type === 'Lock') break;
          await delay(25);
        }
        const committed = await settle(first.end(true));
        const two = await pending;
        const twoCommitted = two.error
          ? (await second.end(false), { error: two.error })
          : await settle(second.end(true));
        outcomes = [committed, twoCommitted];
      } finally {
        await first.end(false).catch(() => {});
        await second.end(false).catch(() => {});
      }
      assert.ok(!outcomes[0].error, outcomes[0].error?.message);
      assert.ok(outcomes[1].error, 'the second demotion is refused');
      LAST_ADMIN(outcomes[1].error);
      const admins = await one(
        db,
        `SELECT count(*)::int AS n FROM threatlint_private.memberships
         WHERE org_id = $1 AND role = 'administrator' AND ended_at IS NULL`,
        [acme.id],
      );
      assert.equal(admins.n, 1);
    });
  });

  describe('Rule: removal and leaving take effect at once and are remembered as ended memberships', () => {
    it('Scenario: Given Bob is an administrator of Acme with invitations and a pin of his own and an invitation of his login when Alice removes him then his membership ends removed by her and stays, his invitations are dropped, his pin ends dropped, the invitation of his login is revoked, and his next call is not_member', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      await pin(db, ALICE, acme.id, BOB, 'administrator', 'bob-old');
      await desk(db, BOB, 'accept_organization', { p_org: acme.id });
      await signIn(db, BOB);
      const before = await membershipOf(db, acme.id, BOB);
      await invite(db, BOB, acme.id, 'zed');
      await signIn(db, DAVE);
      await pin(db, BOB, acme.id, DAVE, 'viewer');
      await invite(db, ALICE, acme.id, 'bob');
      // The login Alice's lookup returned when she pinned him: the contract names only his login.
      await invite(db, ALICE, acme.id, 'bob-old');
      await invite(db, ALICE, acme.id, 'carol');
      const byLogin = Object.fromEntries(
        (await invitationsOf(db, acme.id)).map(row => [row.login, row]),
      );
      assert.equal(
        await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId }),
        null,
      );
      assert.equal(await membershipOf(db, acme.id, BOB), null);
      const removal = await endedOf(db, acme.id, BOB);
      assert.equal(removal.id, before.id, 'the membership itself ends');
      assert.deepEqual(ending(removal), { reason: 'removed', by: '1000001', at: true });
      assert.equal(removal.role, 'administrator', 'it stays as it was');
      assert.equal((await invitationRow(db, byLogin.zed.id)).status, 'dropped');
      assert.equal((await invitationRow(db, byLogin.bob.id)).status, 'revoked');
      assert.equal((await invitationRow(db, byLogin.carol.id)).status, 'pending');
      assert.equal(await membershipOf(db, acme.id, DAVE), null);
      assert.equal((await endedOf(db, acme.id, DAVE))?.end_reason, 'dropped');
      assert.deepEqual(
        (await invitationsOf(db, acme.id))
          .map(row => row.login)
          .filter(login => login !== 'bob-old'),
        ['carol'],
      );
      await assert.rejects(desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} }), NOT_MEMBER);
      await assert.rejects(
        desk(db, BOB, 'remove_member', { p_org: acme.id, p_github_id: ALICE.githubId }),
        NOT_MEMBER,
      );
      assert.equal(entryOf(await signIn(db, BOB), acme.id), null);
      await assert.rejects(
        desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId }),
        NOT_FOUND,
        'an ended membership is not found',
      );
      await assert.rejects(
        desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: ALICE.githubId }),
        LAST_ADMIN,
      );
      await assert.rejects(
        desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: DAVE.githubId }),
        NOT_FOUND,
      );
    });

    it('Scenario: Given Bob is a member of Acme when he leaves then his membership ends left by him and stays; leaving again is not_member, and the only administrator cannot leave', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      assert.equal(await desk(db, BOB, 'leave_organization', { p_org: acme.id }), null);
      assert.equal(await membershipOf(db, acme.id, BOB), null);
      assert.deepEqual(ending(await endedOf(db, acme.id, BOB)), {
        reason: 'left',
        by: String(BOB.githubId),
        at: true,
      });
      await assert.rejects(desk(db, BOB, 'leave_organization', { p_org: acme.id }), NOT_MEMBER);
      await signIn(db, CAROL);
      await assert.rejects(desk(db, CAROL, 'leave_organization', { p_org: acme.id }), NOT_MEMBER);
      await assert.rejects(desk(db, ALICE, 'leave_organization', { p_org: acme.id }), LAST_ADMIN);
      assert.ok(await membershipOf(db, acme.id, ALICE));
      assert.equal((await membershipsOf(db, acme.id, BOB)).length, 1);
    });

    it('Scenario: Given Alice invited the login Bob later took as an administrator before removing him when she pins him back as a viewer and he declines then that older invitation never binds him under that login, and is recorded as skipped; a newer one does', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await invite(db, ALICE, acme.id, 'bob-new', 'administrator');
      const [older] = await invitationsOf(db, acme.id);
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId });
      const removed = await endedOf(db, acme.id, BOB);
      assert.equal(removed.end_reason, 'removed');
      await pin(db, ALICE, acme.id, BOB, 'viewer');
      assert.deepEqual(await endedOf(db, acme.id, BOB), removed, 'a pin keeps the removal');
      await desk(db, BOB, 'decline_organization', { p_org: acme.id });
      const declined = await endedOf(db, acme.id, BOB);
      assert.deepEqual(ending(declined), {
        reason: 'declined',
        by: String(BOB.githubId),
        at: true,
      });
      assert.ok(declined.ended_at >= removed.ended_at);
      assert.equal((await membershipsOf(db, acme.id, BOB)).length, 2);

      const since = await lastEvent(db);
      await signInAgain(db, BOB, { login: 'bob-new' });
      assert.equal(entryOf(await signIn(db, BOB), acme.id), null);
      assert.equal(await membershipOf(db, acme.id, BOB), null);
      assert.deepEqual(
        (await invitationsOf(db, acme.id)).map(row => row.id),
        [older.id],
        'the older invitation is kept',
      );
      const skipped = await one(
        db,
        `SELECT reason, invitation_id::text AS invitation FROM threatlint_private.events
         WHERE id > $1 AND org_id = $2 AND kind = 'invitation_skipped' ORDER BY id DESC LIMIT 1`,
        [since, acme.id],
      );
      assert.equal(skipped?.invitation, older.id);
      assert.ok(skipped.reason, 'a reason code');

      await invite(db, ALICE, acme.id, 'bob-new', 'viewer');
      assert.equal((await invitationRow(db, older.id)).status, 'superseded');
      await signInAgain(db, BOB, { login: 'bob-new' });
      assert.equal(entryOf(await signIn(db, BOB), acme.id)?.role, 'viewer');
    });

    it('Scenario: Given an administrator invitation of Dave’s login made before Dave declined a pin when he signs in afresh then it does not bind', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, DAVE);
      await invite(db, ALICE, acme.id, 'dave', 'administrator');
      await pin(db, ALICE, acme.id, DAVE, 'viewer');
      await desk(db, DAVE, 'decline_organization', { p_org: acme.id });
      await signInAgain(db, DAVE);
      assert.equal(entryOf(await signIn(db, DAVE), acme.id), null);
      assert.equal(await membershipOf(db, acme.id, DAVE), null);
    });
  });

  describe('Rule: an administrator deletes an organization softly', () => {
    it('Scenario: Given Acme with reports when an analyst or viewer deletes it they are refused, and when Alice deletes it it is marked deleted, its reports are tombstoned and every call about it is not_member, while each uploader still sees and deletes their own files there', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'viewer');
      const published = report();
      await publish(db, ALICE, acme.id, published);
      const fromBob = report();
      await publish(db, BOB, acme.id, fromBob);
      const pending = report();
      await upload(db, BOB, acme.id, pending);
      for (const member of [BOB, CAROL])
        await assert.rejects(
          desk(db, member, 'delete_organization', { p_org: acme.id }),
          FORBIDDEN,
        );
      assert.equal(await desk(db, ALICE, 'delete_organization', { p_org: acme.id }), null);
      assert.ok((await organizationRow(db, acme.id)).deleted_at, 'deleted_at');
      const reports = await all(
        db,
        'SELECT deleted_at FROM public.threatlint_reports WHERE org_id = $1',
        [acme.id],
      );
      assert.equal(reports.length, 2);
      assert.ok(
        reports.every(row => row.deleted_at !== null),
        'every report is a tombstone',
      );
      // Their files are no longer published: each uploader sees only their own, and deletes them
      // (the files would otherwise count against the uploader's own caps for good).
      const own = new Map([
        [ALICE, [objectName(acme.id, published.id, published.version)]],
        [
          BOB,
          [
            objectName(acme.id, fromBob.id, fromBob.version),
            objectName(acme.id, pending.id, pending.version),
          ].sort(),
        ],
        [CAROL, []],
      ]);
      for (const member of [ALICE, BOB, CAROL]) {
        assert.equal(entryOf(await signIn(db, member), acme.id), null, member.login);
        for (const [name, args] of memberCalls(desktopCalls(acme.id, published.id)))
          await assert.rejects(desk(db, member, name, args), NOT_MEMBER, `${member.login} ${name}`);
        // None of their files there is more than an hour old, so stale_objects lists none yet.
        assert.deepEqual(
          await desk(db, member, 'stale_objects', { p_org: acme.id, p_limit: 10 }),
          [],
          member.login,
        );
        assert.equal(
          await gw(db, 'membership', { p_actor: member.githubId, p_org: acme.id }),
          null,
          member.login,
        );
        assert.deepEqual(await readable(db, member), own.get(member), member.login);
        for (const table of LIBRARY_TABLES)
          assert.equal(
            (await runAs(db, personRole(member), `SELECT * FROM public.${table}`)).rows.length,
            0,
            `${member.login} ${table}`,
          );
      }
      for (const member of [ALICE, BOB]) {
        const removed = await runAs(
          db,
          personRole(member),
          'DELETE FROM storage.objects WHERE bucket_id = $1 RETURNING name',
          [BUCKET],
        );
        assert.deepEqual(removed.rows.map(row => row.name).sort(), own.get(member), member.login);
      }
      assert.equal((await one(db, 'SELECT count(*)::int AS n FROM storage.objects')).n, 0);
      const record = await gw(db, 'organization', { p_id: acme.id });
      assert.equal(record.deleted, true);
    });
  });

  describe('Rule: every call names its organization and reaches only that one', () => {
    it('Scenario: Given Alice in Acme and Bob in Globex holding the same report id when Alice names Globex or an unknown organization then every RPC is not_member (stale_objects lists none of Bob’s files), and her tables and storage hold only Acme', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, CAROL, 'viewer');
      const globex = await organization(db, BOB, 'Globex');
      const shared = report();
      const inGlobex = await publish(db, BOB, globex.id, { ...shared, title: 'Globex review' });
      assert.equal(inGlobex.status, 'published');
      const inAcme = await publish(db, ALICE, acme.id, { ...shared, title: 'Acme review' });
      assert.equal(inAcme.status, 'published');
      const other = report();
      await publish(db, ALICE, acme.id, other);
      await upload(db, BOB, globex.id, report());
      await db.query(
        `UPDATE storage.objects SET created_at = created_at - interval '2 hours',
           updated_at = updated_at - interval '2 hours'`,
      );
      for (const orgId of [globex.id, NO_ORG, 'acme', '']) {
        for (const [name, args] of memberCalls(desktopCalls(orgId, shared.id)))
          await assert.rejects(desk(db, ALICE, name, args), NOT_MEMBER, `${orgId} ${name}`);
        // stale_objects needs no membership and lists only Alice's own files: none of Bob's.
        assert.deepEqual(
          await desk(db, ALICE, 'stale_objects', { p_org: orgId, p_limit: 1000 }),
          [],
          `${orgId} stale_objects`,
        );
      }
      const tables = {};
      for (const table of [
        'threatlint_reports',
        'threatlint_report_versions',
        'threatlint_findings',
      ])
        tables[table] = (
          await runAs(db, personRole(ALICE), `SELECT org_id FROM public.${table}`)
        ).rows;
      assert.equal(tables.threatlint_reports.length, 2);
      assert.equal(tables.threatlint_report_versions.length, 2);
      assert.equal(tables.threatlint_findings.length, 4);
      for (const rows of Object.values(tables))
        assert.ok(rows.every(row => row.org_id === acme.id));
      const names = await readable(db, ALICE);
      assert.equal(names.length, 2);
      assert.ok(
        names.every(name => name.startsWith(`${acme.id}/`)),
        names.join(', '),
      );
      const got = await desk(db, ALICE, 'get_report', { p_org: acme.id, p_id: shared.id });
      assert.equal(got.report.title, 'Acme review');
      assert.equal(
        (await desk(db, BOB, 'get_report', { p_org: globex.id, p_id: shared.id })).report.title,
        'Globex review',
      );
      assert.equal(await desk(db, CAROL, 'id_taken', { p_org: acme.id, p_id: shared.id }), true);
      assert.equal(await desk(db, CAROL, 'id_taken', { p_org: acme.id, p_id: report().id }), false);
      assert.deepEqual(await desk(db, BOB, 'my_versions', { p_org: globex.id }), {
        [shared.id]: shared.version,
      });
      assert.deepEqual(await desk(db, ALICE, 'my_versions', { p_org: acme.id }), {
        [shared.id]: shared.version,
        [other.id]: other.version,
      });
    });

    it('Scenario: Given Acme’s row is held by a change in progress when Dave, who was never a member, names Acme in any call then each refuses not_member at once, as for an organization nobody created', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, DAVE);
      const calls = [
        ...memberCalls(desktopCalls(acme.id)).map(([name, args]) => [
          name,
          () => desk(db, DAVE, name, args),
        ]),
        ...['accept_organization', 'decline_organization', 'open_organization', 'members'].map(
          name => [`gw_${name}`, () => gw(db, name, { p_actor: DAVE.githubId, p_org: acme.id })],
        ),
      ];
      for (const lock of ['FOR UPDATE', 'FOR SHARE']) {
        const release = await holdRows(
          db,
          `SELECT 1 FROM threatlint_private.organizations WHERE id = $1 ${lock}`,
          [acme.id],
        );
        const outcomes = [];
        try {
          for (const [name, run] of calls) {
            const started = Date.now();
            outcomes.push([name, await settle(run()), Date.now() - started]);
          }
        } finally {
          await release();
        }
        for (const [name, outcome, ms] of outcomes) {
          assert.ok(outcome.error, `${lock} ${name} is refused`);
          NOT_MEMBER(outcome.error);
          assert.ok(ms < 1500, `${lock} ${name} answers at once (${ms} ms)`);
        }
      }
    });
  });

  describe('Rule: the library is 0001’s, scoped to one organization and keyed by GitHub number', () => {
    it('Scenario: Given Alice uploads her files when she publishes with artifacts then the report records org_id, owner_github_id and its current version, the version’s row its texts, her Supabase user and when, each artifact is a row of threatlint_report_files with its sha256 and size, and a size that does not match the upload, a malformed digest, a missing artifact or a missing file is refused and writes no row', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report();
      const answer = await publish(db, ALICE, acme.id, published, {
        formats: ['md', 'pdf'],
        sizes: { md: 120, pdf: 3456 },
      });
      assert.equal(answer.status, 'published');
      assert.equal(answer.id, published.id);
      const row = await one(
        db,
        `SELECT org_id, owner_github_id::text AS owner, version, updated_at::text AS updated
         FROM public.threatlint_reports WHERE org_id = $1 AND id = $2`,
        [acme.id, published.id],
      );
      assert.deepEqual(
        { ...row, updated: undefined },
        { org_id: acme.id, owner: '1000001', version: published.version, updated: undefined },
      );
      const versionsOf = candidate =>
        all(
          db,
          `SELECT version, title, summary, label, source_label, workspace, agent_id, source_kind,
             created_at::text AS created, origin, uploader_id::text AS uploader,
             published_at::text AS published
           FROM public.threatlint_report_versions WHERE org_id = $1 AND report_id = $2`,
          [acme.id, candidate.id],
        );
      const [version, ...others] = await versionsOf(published);
      assert.deepEqual(others, []);
      assert.deepEqual(
        { ...version, published: undefined },
        {
          version: published.version,
          title: published.title,
          summary: published.summary,
          label: published.label,
          source_label: published.sourceLabel,
          workspace: published.workspace,
          agent_id: published.agentId,
          source_kind: published.sourceKind,
          created: String(published.createdAt),
          origin: ORIGIN,
          uploader: ALICE.userId,
          published: undefined,
        },
      );
      // Published once: when it first became current is when it was published.
      assert.equal(version.published, row.updated);
      const filesOf = candidate =>
        all(
          db,
          `SELECT version, format, sha256, size::text AS size FROM public.threatlint_report_files
           WHERE org_id = $1 AND report_id = $2 ORDER BY version, format`,
          [acme.id, candidate.id],
        );
      assert.deepEqual(await filesOf(published), [
        {
          version: published.version,
          format: 'md',
          sha256: sha256(`${published.id}/${published.version}/md`),
          size: '120',
        },
        {
          version: published.version,
          format: 'pdf',
          sha256: sha256(`${published.id}/${published.version}/pdf`),
          size: '3456',
        },
      ]);
      const findings = await all(
        db,
        'SELECT org_id, version FROM public.threatlint_findings WHERE report_id = $1',
        [published.id],
      );
      assert.deepEqual(findings, [
        { org_id: acme.id, version: published.version },
        { org_id: acme.id, version: published.version },
      ]);
      assert.equal(
        (
          await desk(
            db,
            ALICE,
            'publish_report',
            publishArguments(acme.id, published, {
              formats: ['md', 'pdf'],
              sizes: { md: 120, pdf: 3456 },
            }),
          )
        ).status,
        'unchanged',
      );

      const mismatched = report();
      await upload(db, ALICE, acme.id, mismatched, 'md', 100);
      const refusedWith = async (candidate, options, expected, what) => {
        await assert.rejects(
          desk(db, ALICE, 'publish_report', publishArguments(acme.id, candidate, options)),
          expected,
          what,
        );
        assert.equal(
          (
            await one(
              db,
              'SELECT count(*)::int AS n FROM public.threatlint_reports WHERE org_id = $1 AND id = $2',
              [acme.id, candidate.id],
            )
          ).n,
          0,
          what,
        );
        assert.deepEqual(await versionsOf(candidate), [], what);
        assert.deepEqual(await filesOf(candidate), [], what);
      };
      await refusedWith(
        mismatched,
        { sizes: { md: 101 } },
        ARTIFACT_MISSING,
        'a size that does not match',
      );
      await refusedWith(
        mismatched,
        { artifacts: { md: { sha256: 'xyz', size: 100 } } },
        INVALID_REPORT,
        'a malformed digest',
      );
      await refusedWith(
        mismatched,
        { artifacts: { md: { sha256: sha256('upper case').toUpperCase(), size: 100 } } },
        INVALID_REPORT,
        'an upper-case digest',
      );
      await refusedWith(mismatched, { artifacts: {} }, INVALID_REPORT, 'no artifact for md');
      const withPdf = report();
      await upload(db, ALICE, acme.id, withPdf, 'md', DEFAULT_SIZE);
      await refusedWith(
        withPdf,
        { formats: ['md', 'pdf'] },
        ARTIFACT_MISSING,
        'the declared PDF is not uploaded',
      );
      await refusedWith(report(), {}, ARTIFACT_MISSING, 'nothing uploaded');
    });

    it('Scenario: Given organization quotas (its own or the settings default) when Alice publishes past one then it is refused, and Bob in another organization is counted on his own', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await db.query('UPDATE threatlint_private.organizations SET report_quota = 1 WHERE id = $1', [
        acme.id,
      ]);
      await publish(db, ALICE, acme.id, report());
      await assert.rejects(
        publish(db, BOB, acme.id, report()),
        quota('scopeReports'),
        'Acme holds 1 report',
      );
      await db.query(
        'UPDATE threatlint_private.organizations SET report_quota = NULL, byte_quota = 1000 WHERE id = $1',
        [acme.id],
      );
      await assert.rejects(
        publish(db, BOB, acme.id, report(), { sizes: { md: 2000 } }),
        quota('scopeBytes'),
        'Acme holds 1000 bytes',
      );
      await configure(db, { org_report_quota: 1 });
      await publish(db, ALICE, globex.id, report());
      await assert.rejects(
        publish(db, ALICE, globex.id, report()),
        quota('scopeReports'),
        'the default quota of Globex',
      );
    });

    it('Scenario: Given person quotas across organizations when Alice has reports in Acme and Globex then her next report in either is refused, while Bob still publishes', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await configure(db, { person_report_quota: 2 });
      await publish(db, ALICE, acme.id, report());
      await publish(db, ALICE, globex.id, report());
      await assert.rejects(publish(db, ALICE, acme.id, report()), quota('ownerReports'), 'reports');
      assert.equal((await publish(db, BOB, acme.id, report())).status, 'published');
      await configure(db, { person_report_quota: 2000, person_byte_quota: 50000 });
      await publish(db, BOB, acme.id, report(), { sizes: { md: 20000 } });
      await assert.rejects(
        publish(db, BOB, acme.id, report(), { sizes: { md: 40000 } }),
        quota('ownerBytes'),
        'bytes',
      );
    });

    it('Scenario: Given Bob and Carol each published a report of 15000 bytes in Alice’s Acme under person quotas of 1 report and 20000 bytes when he leaves and she is removed then what they left counts toward no quota or upload cap of theirs, stays Acme’s, and cannot be deleted by them; an accepted return counts it again', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'analyst');
      await configure(db, { person_report_quota: 1, person_byte_quota: 20000 });
      const own = (person, name) =>
        desk(db, person, 'create_organization', { p_name: name, p_request: crypto.randomUUID() });
      const leaving = {
        Globex: [BOB, () => desk(db, BOB, 'leave_organization', { p_org: acme.id })],
        Hooli: [
          CAROL,
          () => desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: CAROL.githubId }),
        ],
      };
      for (const [name, [person, leaves]] of Object.entries(leaving)) {
        const left = report();
        await publish(db, person, acme.id, left, { sizes: { md: 15000 } });
        const { id } = await own(person, name);
        const next = report();
        await assert.rejects(publish(db, person, id, next), quota('ownerReports'), name);
        // Their files may take 20000 bytes and a sixteenth: 21250. Acme's 15000 count until they go.
        assert.equal((await upload(db, person, id, report(), 'md', 6160)).rowCount, 1);
        await assert.rejects(upload(db, person, id, report(), 'md', 1), DENIED);
        await leaves();
        assert.equal((await upload(db, person, id, report(), 'md', 15000)).rowCount, 1);
        await assert.rejects(upload(db, person, id, report(), 'md', 1), DENIED);
        assert.equal((await publish(db, person, id, next, { files: false })).status, 'published');
        // Pinned again, they have accepted nothing yet: it is still a report left behind.
        await pin(db, ALICE, acme.id, person, 'analyst');
        for (const refused of [NOT_ACCEPTED, NOT_MEMBER]) {
          for (const [call, args] of [
            ['delete_report', { p_id: left.id }],
            ['my_versions', {}],
          ])
            await assert.rejects(
              desk(db, person, call, { p_org: acme.id, ...args }),
              refused,
              `${person.login} ${call}`,
            );
          if (refused === NOT_ACCEPTED)
            await desk(db, person, 'decline_organization', { p_org: acme.id });
        }
        assert.equal(
          (await desk(db, ALICE, 'get_report', { p_org: acme.id, p_id: left.id })).report.id,
          left.id,
        );
      }
      // Bob comes back: what he had left is his to delete again, and counts.
      await configure(db, { person_report_quota: 2 });
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await assert.rejects(publish(db, BOB, acme.id, report(), { files: false }), ARTIFACT_MISSING);
      await db.query('UPDATE threatlint_private.settings SET person_byte_quota = 2147483648');
      await assert.rejects(publish(db, BOB, acme.id, report()), quota('ownerReports'));
    });

    it('Scenario: Given a person quota of 1 report and Bob’s own Acme with a report of his and one of Carol’s when he leaves it to Carol, and she deletes it, then his report counts toward his quota all along, Carol’s toward hers only while it is live, and a report he had deleted before counts for neither', async t => {
      const db = await project(t);
      const acme = await organization(db, BOB, 'Acme');
      await join(db, BOB, acme.id, CAROL, 'administrator');
      await configure(db, { person_report_quota: 1 });
      const dropped = report();
      await publish(db, CAROL, acme.id, dropped);
      await desk(db, CAROL, 'delete_report', { p_org: acme.id, p_id: dropped.id });
      await publish(db, BOB, acme.id, report());
      await publish(db, CAROL, acme.id, report());
      const elsewhere = {};
      for (const person of [BOB, CAROL])
        elsewhere[person.login] = (await organization(db, person, 'Globex')).id;
      const waiting = { bob: report(), carol: report() };
      for (const person of [BOB, CAROL])
        await upload(db, person, elsewhere[person.login], waiting[person.login]);
      const send = person =>
        publish(db, person, elsewhere[person.login], waiting[person.login], { files: false });
      for (const person of [BOB, CAROL]) await assert.rejects(send(person), quota('ownerReports'));
      await desk(db, BOB, 'leave_organization', { p_org: acme.id });
      await assert.rejects(send(BOB), quota('ownerReports'), 'he created it, so it stays his');
      await desk(db, CAROL, 'delete_organization', { p_org: acme.id });
      await assert.rejects(send(BOB), quota('ownerReports'), 'deleted, by whomever');
      assert.equal((await send(CAROL)).status, 'published');
      await configure(db, { person_report_quota: 2 });
      assert.equal((await send(BOB)).status, 'published');
    });

    it('Scenario: Given Acme is suspended by the owner when Alice publishes files she uploaded before, or uploads more, then she is refused suspended, and the gateway sees it suspended', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const waiting = report();
      await upload(db, ALICE, acme.id, waiting);
      await db.query(
        'UPDATE threatlint_private.organizations SET suspended_at = now() WHERE id = $1',
        [acme.id],
      );
      await assert.rejects(publish(db, ALICE, acme.id, waiting, { files: false }), SUSPENDED);
      await assert.rejects(upload(db, ALICE, acme.id, report()), DENIED);
      assert.equal(
        (await gw(db, 'membership', { p_actor: ALICE.githubId, p_org: acme.id })).suspended,
        true,
      );
      assert.equal((await gw(db, 'organization', { p_id: acme.id })).suspended, true);
    });

    it('Scenario: Given Alice’s report when Bob, an analyst, deletes it then it is a tombstone: gone from reads, deleted in her versions, and republishing it answers deleted; another member’s id in the same organization is refused', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const published = report();
      await publish(db, ALICE, acme.id, published, { formats: ['md', 'pdf'] });
      await assert.rejects(
        publish(db, BOB, acme.id, { ...published, version: nextVersion() }, { files: false }),
        OWNER_CONFLICT,
      );
      const deleted = await desk(db, BOB, 'delete_report', { p_org: acme.id, p_id: published.id });
      assert.deepEqual(
        { id: deleted.id, version: deleted.version },
        { id: published.id, version: published.version },
      );
      assert.equal(
        await desk(db, ALICE, 'get_report', { p_org: acme.id, p_id: published.id }),
        null,
      );
      assert.equal(
        (await desk(db, ALICE, 'my_versions', { p_org: acme.id }))[published.id],
        'deleted',
      );
      const again = { ...published, version: nextVersion() };
      assert.equal((await publish(db, ALICE, acme.id, again)).status, 'deleted');
      assert.equal(
        await desk(db, BOB, 'delete_report', { p_org: acme.id, p_id: published.id }),
        null,
      );
    });

    it('Scenario: Given reports of Alice and Bob in Acme and of Alice and Carol in Globex when Alice reads Acme then lists, findings, facets, get and her versions hold only Acme, and mine compares GitHub numbers', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await join(db, ALICE, globex.id, CAROL, 'analyst');
      const a1 = report({ title: 'Acme by Alice' });
      const b1 = report({ title: 'Acme by Bob' });
      const g1 = report({ title: 'Globex by Alice' });
      const c1 = report({ title: 'Globex by Carol' });
      await publish(db, ALICE, acme.id, a1);
      await publish(db, BOB, acme.id, b1);
      await publish(db, ALICE, globex.id, g1);
      await publish(db, CAROL, globex.id, c1);
      const list = await desk(db, ALICE, 'list_reports', { p_org: acme.id, p: {} });
      assert.equal(list.total, 2);
      assert.deepEqual(list.items.map(item => item.id).sort(), [a1.id, b1.id].sort());
      const mine = await desk(db, ALICE, 'list_reports', { p_org: acme.id, p: { mine: true } });
      assert.deepEqual(
        mine.items.map(item => item.id),
        [a1.id],
      );
      const findings = await desk(db, ALICE, 'list_findings', { p_org: acme.id, p: {} });
      assert.equal(findings.total, 4);
      assert.ok(findings.items.every(item => [a1.id, b1.id].includes(item.report_id)));
      const myFindings = await desk(db, ALICE, 'list_findings', {
        p_org: acme.id,
        p: { mine: true },
      });
      assert.equal(myFindings.total, 2);
      assert.ok(myFindings.items.every(item => item.report_id === a1.id));
      const facets = await desk(db, ALICE, 'facets', { p_org: acme.id });
      assert.deepEqual(keys(facets), ['findings', 'reports']);
      const sum = rows => rows.reduce((total, row) => total + Number(row.count), 0);
      assert.equal(sum(facets.reports), 2);
      assert.equal(sum(facets.reports.filter(row => row.mine)), 1);
      assert.equal(sum(facets.findings), 4);
      assert.equal(sum(facets.findings.filter(row => row.mine)), 2);
      assert.equal(
        (await desk(db, ALICE, 'get_report', { p_org: acme.id, p_id: a1.id })).report.id,
        a1.id,
      );
      assert.equal(await desk(db, ALICE, 'get_report', { p_org: acme.id, p_id: g1.id }), null);
      assert.deepEqual(await desk(db, ALICE, 'my_versions', { p_org: acme.id }), {
        [a1.id]: a1.version,
      });
      assert.deepEqual(await desk(db, ALICE, 'my_versions', { p_org: globex.id }), {
        [g1.id]: g1.version,
      });
      assert.equal(await desk(db, ALICE, 'id_taken', { p_org: acme.id, p_id: b1.id }), true);
      assert.equal(await desk(db, ALICE, 'id_taken', { p_org: acme.id, p_id: a1.id }), false);
      assert.equal(await desk(db, ALICE, 'id_taken', { p_org: acme.id, p_id: c1.id }), false);
      assert.equal(
        (await desk(db, BOB, 'list_reports', { p_org: acme.id, p: { mine: true } })).total,
        1,
      );
    });

    it('Scenario: Given Alice’s replaced, refused and current files in Acme and Globex and Bob’s in Acme, uploaded more than an hour ago, when Alice asks Acme for stale objects then she gets only her non-current Acme files', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      const kept = report();
      await publish(db, ALICE, acme.id, kept);
      const current = { ...kept, version: nextVersion() };
      await publish(db, ALICE, acme.id, current);
      const refused = report();
      await upload(db, ALICE, acme.id, refused);
      await upload(db, ALICE, globex.id, report());
      await upload(db, BOB, acme.id, report());
      await db.query(
        `UPDATE storage.objects SET created_at = created_at - interval '2 hours',
           updated_at = updated_at - interval '2 hours'`,
      );
      const stale = await desk(db, ALICE, 'stale_objects', { p_org: acme.id, p_limit: 100 });
      assert.deepEqual(
        [...stale].sort(),
        [
          objectName(acme.id, kept.id, kept.version),
          objectName(acme.id, refused.id, refused.version),
        ].sort(),
      );
    });

    it('Scenario: Given Bob’s, Carol’s and Alice’s files in Acme uploaded more than an hour ago when Bob is removed and later Acme is deleted then stale_objects still lists each uploader’s own files that are not published, and only theirs, which they then delete', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'analyst');
      const published = report();
      await publish(db, BOB, acme.id, published);
      const [bobs, carols, alices] = [report(), report(), report()];
      await upload(db, BOB, acme.id, bobs);
      await upload(db, CAROL, acme.id, carols);
      await upload(db, ALICE, acme.id, alices);
      await db.query(
        `UPDATE storage.objects SET created_at = created_at - interval '2 hours',
           updated_at = updated_at - interval '2 hours'`,
      );
      const stale = person => desk(db, person, 'stale_objects', { p_org: acme.id, p_limit: 100 });
      const name = file => objectName(acme.id, file.id, file.version);

      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId });
      // Removed, Bob still finds his pending file (not his published one, which stays published).
      assert.deepEqual(await stale(BOB), [name(bobs)]);
      assert.deepEqual(await stale(CAROL), [name(carols)]);
      assert.deepEqual(await stale(ALICE), [name(alices)]);
      const removed = await runAs(
        db,
        personRole(BOB),
        'DELETE FROM storage.objects WHERE bucket_id = $1 AND name = ANY($2) RETURNING name',
        [BUCKET, await stale(BOB)],
      );
      assert.deepEqual(
        removed.rows.map(row => row.name),
        [name(bobs)],
      );
      assert.deepEqual(await stale(BOB), []);

      // Acme deleted: its reports are tombstones, so Bob's once-published file is stale too.
      await desk(db, ALICE, 'delete_organization', { p_org: acme.id });
      assert.deepEqual(await stale(BOB), [name(published)]);
      assert.deepEqual(await stale(CAROL), [name(carols)]);
      assert.deepEqual(await stale(ALICE), [name(alices)]);
      for (const [person, file] of [
        [BOB, published],
        [CAROL, carols],
        [ALICE, alices],
      ]) {
        const gone = await runAs(
          db,
          personRole(person),
          'DELETE FROM storage.objects WHERE bucket_id = $1 AND name = ANY($2) RETURNING name',
          [BUCKET, await stale(person)],
        );
        assert.deepEqual(
          gone.rows.map(row => row.name),
          [name(file)],
          person.login,
        );
      }
      assert.equal((await one(db, 'SELECT count(*)::int AS n FROM storage.objects')).n, 0);
      // Someone who never uploaded there finds nothing, and a request without a session is refused.
      assert.deepEqual(await stale(DAVE), []);
      await assert.rejects(
        desk(db, ANON_ROLE, 'stale_objects', { p_org: acme.id, p_limit: 10 }),
        PERMISSION_DENIED,
      );
    });

    it('Scenario: Given Alice deleted a report of Acme when Bob, a viewer, reads the library tables through row level security then he does not see its tombstone, and Alice does, while neither reads its version’s texts, findings or files', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'viewer');
      const secret = report({ title: 'Payroll test: the admin password is in here' });
      const kept = report();
      await publish(db, ALICE, acme.id, secret);
      await publish(db, ALICE, acme.id, kept);
      await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: secret.id });
      const rows = async person =>
        (
          await runAs(
            db,
            personRole(person),
            'SELECT id, deleted_at IS NOT NULL AS deleted FROM public.threatlint_reports ORDER BY id',
          )
        ).rows;
      // Versions, findings and files are read only of a live report's current version (§5).
      for (const person of [ALICE, BOB]) {
        assert.deepEqual(
          (
            await runAs(
              db,
              personRole(person),
              'SELECT report_id, title FROM public.threatlint_report_versions',
            )
          ).rows,
          [{ report_id: kept.id, title: kept.title }],
          person.login,
        );
        for (const table of ['threatlint_findings', 'threatlint_report_files'])
          assert.deepEqual(
            [
              ...new Set(
                (
                  await runAs(db, personRole(person), `SELECT report_id FROM public.${table}`)
                ).rows.map(row => row.report_id),
              ),
            ],
            [kept.id],
            `${person.login} ${table}`,
          );
      }
      assert.deepEqual(
        (await rows(BOB)).map(row => row.id),
        [kept.id],
      );
      assert.deepEqual(
        new Map((await rows(ALICE)).map(row => [row.id, row.deleted])),
        new Map([
          [secret.id, true],
          [kept.id, false],
        ]),
      );
      assert.equal((await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} })).total, 1);
    });

    it('Scenario: Given a report whose artifact size and createdAt are written with a zero fraction (90.0) when Alice publishes it then it is published, and a size with another fraction is invalid', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report({ createdAt: 1700000000000 });
      await upload(db, ALICE, acme.id, published);
      const args = publishArguments(acme.id, published);
      const text = JSON.stringify(args.p_report);
      const zero = text
        .replace(`"size":${DEFAULT_SIZE}`, `"size":${DEFAULT_SIZE}.0`)
        .replace(/"(created_at|createdAt)":(\d+)/, '"$1":$2.0');
      assert.notEqual(zero, text);
      assert.match(zero, /"size":90\.0/);
      assert.match(zero, /"(created_at|createdAt)":\d+\.0/);
      const answer = await desk(db, ALICE, 'publish_report', { ...args, p_report: zero });
      assert.equal(answer.status, 'published');
      const other = report();
      await upload(db, ALICE, acme.id, other);
      const half = publishArguments(acme.id, other);
      await assert.rejects(
        desk(db, ALICE, 'publish_report', {
          ...half,
          p_report: JSON.stringify(half.p_report).replace(
            `"size":${DEFAULT_SIZE}`,
            `"size":${DEFAULT_SIZE}.5`,
          ),
        }),
        INVALID_REPORT,
      );
    });

    it('Scenario: Given 0003 applied before 0004 and reports of Acme stored under an agent’s current id, under its retired id and under another agent when Alice lists them then agent alone matches the id it names, agents [current, retired] lists both and replaces agent, and agents [] lists every report, as 0003’s list does', async t => {
      const db = await project(t, [ALICE]);
      await assertAgentFilters(db);
    });
  });

  describe('Rule: storage objects are named <org_id>/<report_id>/<version>/report.<format> and follow membership', () => {
    it('Scenario: Given pending, replaced, current and deleted files when members, an unaccepted member and a non-member read the bucket then members read current versions of live reports and their own files that are not current (pending, replaced or of a deleted report) only', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'viewer');
      await signIn(db, DAVE);
      await pin(db, ALICE, acme.id, DAVE, 'analyst');
      const pending = report();
      await upload(db, ALICE, acme.id, pending);
      const first = report();
      await publish(db, ALICE, acme.id, first);
      const second = { ...first, version: nextVersion() };
      await publish(db, ALICE, acme.id, second, { formats: ['md', 'pdf'] });
      const doomed = report();
      await publish(db, BOB, acme.id, doomed);
      await desk(db, BOB, 'delete_report', { p_org: acme.id, p_id: doomed.id });
      const bobsPending = report();
      await upload(db, BOB, acme.id, bobsPending);
      const currentFiles = [
        objectName(acme.id, second.id, second.version, 'md'),
        objectName(acme.id, second.id, second.version, 'pdf'),
      ];
      assert.deepEqual(await readable(db, CAROL), [...currentFiles].sort());
      const others = {
        [BOB.login]: [
          objectName(acme.id, pending.id, pending.version),
          objectName(acme.id, first.id, first.version),
        ],
        [ALICE.login]: [
          objectName(acme.id, bobsPending.id, bobsPending.version),
          objectName(acme.id, doomed.id, doomed.version),
        ],
      };
      // Their own files that are not current stay readable to them: a delete reaches only rows the
      // select policy shows, and their sweep deletes these.
      const own = {
        [BOB.login]: [
          objectName(acme.id, bobsPending.id, bobsPending.version),
          objectName(acme.id, doomed.id, doomed.version),
        ],
        [ALICE.login]: [
          objectName(acme.id, pending.id, pending.version),
          objectName(acme.id, first.id, first.version),
        ],
      };
      for (const person of [ALICE, BOB]) {
        const names = await readable(db, person);
        for (const name of [...currentFiles, ...own[person.login]])
          assert.ok(names.includes(name), `${person.login} reads ${name}`);
        for (const name of others[person.login])
          assert.ok(!names.includes(name), `${person.login} does not read ${name}`);
      }
      assert.deepEqual(await readable(db, DAVE), []);
      assert.deepEqual(await readable(db, OCTOCAT), []);
      assert.deepEqual((await runAs(db, ANON_ROLE, 'SELECT name FROM storage.objects')).rows, []);
    });

    it('Scenario: Given upload names and uploaders when files are uploaded then only an accepted administrator or analyst of the first segment’s organization uploads a well-formed name of a report id nobody else owns there, without custom metadata', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'viewer');
      await signIn(db, DAVE);
      await pin(db, ALICE, acme.id, DAVE, 'analyst');
      const globex = await organization(db, BOB, 'Globex');
      const version = nextVersion();
      const as = person => personRole(person);
      await uploadAs(db, as(ALICE), `${acme.id}/r1/${version}/report.md`);
      await uploadAs(db, as(BOB), `${acme.id}/r2/${version}/report.pdf`, {
        mimetype: MIME.pdf,
      });
      await uploadAs(db, as(ALICE), `${acme.id}/r3/${version}/report.docx`, {
        mimetype: MIME.docx,
      });
      for (const [what, person, name] of [
        ['a viewer', CAROL, `${acme.id}/r4/${version}/report.md`],
        ['an unaccepted analyst', DAVE, `${acme.id}/r4/${version}/report.md`],
        ['a non-member', OCTOCAT, `${acme.id}/r4/${version}/report.md`],
        ['an organization she is not in', ALICE, `${globex.id}/r4/${version}/report.md`],
        ['an unknown organization', ALICE, `${NO_ORG}/r4/${version}/report.md`],
        ['her user id as the folder', ALICE, `${ALICE.userId}/r4/${version}/report.md`],
        ['no version', ALICE, `${acme.id}/r4/report.md`],
        ['a short version', ALICE, `${acme.id}/r4/v1/report.md`],
        ['an upper-case version', ALICE, `${acme.id}/r4/${version.toUpperCase()}/report.md`],
        ['another file', ALICE, `${acme.id}/r4/${version}/report.exe`],
        ['a nested file', ALICE, `${acme.id}/r4/${version}/nested/report.md`],
        ['a parent segment', ALICE, `${acme.id}/../${globex.id}/${version}/report.md`],
        ['a leading slash', ALICE, `/${acme.id}/r4/${version}/report.md`],
        ['a trailing newline', ALICE, `${acme.id}/r4/${version}/report.md\n`],
      ])
        await assert.rejects(uploadAs(db, as(person), name), DENIED, what);
      await assert.rejects(
        uploadAs(db, as(ALICE), `${acme.id}/r5/${version}/report.md`, {
          userMetadata: { pad: 'x' },
        }),
        DENIED,
        'custom user_metadata',
      );
      // Report r1 published by Alice: its id is hers in Acme, not in Globex.
      const owned = report();
      await publish(db, ALICE, acme.id, owned);
      await assert.rejects(
        uploadAs(db, as(BOB), objectName(acme.id, owned.id, nextVersion())),
        DENIED,
        'an id Alice owns in Acme',
      );
      await uploadAs(db, as(BOB), objectName(globex.id, owned.id, nextVersion()));
      const { rows } = await db.query('SELECT name, owner_id FROM storage.objects ORDER BY name');
      for (const row of rows)
        assert.ok(
          [ALICE.userId, BOB.userId].includes(row.owner_id),
          `${row.name} owned by ${row.owner_id}`,
        );
    });

    it('Scenario: Given pending and current files when owners and others update, upsert or move them then only the owner changes her own pending file, never another’s, never a current version and never into an organization she is not in', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const initech = await organization(db, CAROL, 'Initech');
      const pending = report();
      await upload(db, ALICE, acme.id, pending);
      const pendingName = objectName(acme.id, pending.id, pending.version);
      const live = report();
      await publish(db, ALICE, acme.id, live);
      const currentName = objectName(acme.id, live.id, live.version);
      const before = async () =>
        (
          await db.query(
            'SELECT name, owner_id, metadata FROM storage.objects WHERE name = ANY($1) ORDER BY name',
            [[pendingName, currentName]],
          )
        ).rows;
      const setSize = (person, name, size) =>
        runAs(
          db,
          personRole(person),
          `UPDATE storage.objects SET metadata = jsonb_build_object('size', $2::int, 'mimetype', 'text/markdown')
           WHERE name = $1`,
          [name, size],
        );
      const rename = (person, from, to) =>
        runAs(db, personRole(person), 'UPDATE storage.objects SET name = $2 WHERE name = $1', [
          from,
          to,
        ]);
      assert.equal((await setSize(ALICE, pendingName, 95)).rowCount, 1);
      const snapshot = await before();
      await changesNothing(setSize(BOB, pendingName, 1), "Bob updates Alice's file");
      await changesNothing(
        uploadAs(db, personRole(BOB), pendingName, { size: 1, upsert: true }),
        "Bob upserts Alice's file",
      );
      await changesNothing(setSize(ALICE, currentName, 1), 'Alice updates a current version');
      await changesNothing(
        uploadAs(db, personRole(ALICE), currentName, { size: 1, upsert: true }),
        'Alice upserts a current version',
      );
      await changesNothing(
        rename(ALICE, currentName, objectName(acme.id, live.id, nextVersion())),
        'Alice moves a current version',
      );
      await changesNothing(
        rename(BOB, pendingName, objectName(acme.id, pending.id, nextVersion())),
        "Bob moves Alice's file",
      );
      for (const target of [
        objectName(initech.id, pending.id, pending.version),
        `${acme.id}/${pending.id}/${pending.version}/report.exe`,
        `${ALICE.userId}/${pending.id}/${pending.version}/report.md`,
      ])
        await changesNothing(rename(ALICE, pendingName, target), `Alice moves to ${target}`);
      assert.deepEqual(await before(), snapshot);
      const moved = objectName(acme.id, pending.id, nextVersion());
      assert.equal((await rename(ALICE, pendingName, moved)).rowCount, 1);
    });

    it('Scenario: Given own pending, replaced and current files and another member’s when members delete everything they can then each deletes only their own non-current files, and once removed still those (and only those)', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const pending = report();
      await upload(db, ALICE, acme.id, pending);
      const first = report();
      await publish(db, ALICE, acme.id, first);
      const second = { ...first, version: nextVersion() };
      await publish(db, ALICE, acme.id, second);
      const bobs = report();
      await upload(db, BOB, acme.id, bobs);
      const removeAll = person =>
        runAs(db, personRole(person), 'DELETE FROM storage.objects RETURNING name');
      const byAlice = await removeAll(ALICE);
      assert.deepEqual(
        byAlice.rows.map(row => row.name).sort(),
        [
          objectName(acme.id, pending.id, pending.version),
          objectName(acme.id, first.id, first.version),
        ].sort(),
      );
      const bobsLater = report();
      await upload(db, BOB, acme.id, bobsLater);
      const bobsLive = report();
      await publish(db, BOB, acme.id, bobsLive);
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId });
      // Removed, Bob still clears his own files that are not published (nobody else can, and they
      // count against his own caps), but not his published report's file.
      assert.deepEqual(
        (await removeAll(BOB)).rows.map(row => row.name).sort(),
        [
          objectName(acme.id, bobs.id, bobs.version),
          objectName(acme.id, bobsLater.id, bobsLater.version),
        ].sort(),
      );
      const left = (
        await db.query('SELECT name FROM storage.objects ORDER BY name COLLATE "C"')
      ).rows.map(row => row.name);
      assert.deepEqual(
        left,
        [
          objectName(acme.id, second.id, second.version),
          objectName(acme.id, bobsLive.id, bobsLive.version),
        ].sort(),
      );
    });

    it('Scenario: Given the project owner adds wide-open policies to storage.objects for another bucket when a removed member, a stranger and anon use the reports bucket then they still read and write nothing there, and the other bucket stays open', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await signIn(db, DAVE);
      const fromAlice = report();
      const fromBob = report();
      await publish(db, ALICE, acme.id, fromAlice);
      await publish(db, BOB, acme.id, fromBob);
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId });
      // As a Dashboard template does: no bucket filter, for every command.
      await db.query(`
        INSERT INTO storage.buckets (id, name) VALUES ('avatars', 'avatars');
        INSERT INTO storage.objects (bucket_id, name, owner_id) VALUES ('avatars', 'a.png', NULL);
        CREATE POLICY "signed-in users do anything" ON storage.objects FOR ALL TO authenticated
          USING (true) WITH CHECK (true);
        CREATE POLICY "anyone reads" ON storage.objects FOR SELECT TO anon USING (true);`);
      const published = [
        objectName(acme.id, fromAlice.id, fromAlice.version),
        objectName(acme.id, fromBob.id, fromBob.version),
      ].sort();
      assert.deepEqual(await readable(db, ALICE), ['a.png', ...published].sort());
      for (const person of [BOB, DAVE]) {
        assert.deepEqual(await readable(db, person), ['a.png'], person.login);
        await assert.rejects(upload(db, person, acme.id, report()), DENIED, person.login);
        for (const sql of [
          `UPDATE storage.objects SET metadata = '{"size": 1}' WHERE bucket_id = $1`,
          'DELETE FROM storage.objects WHERE bucket_id = $1',
        ])
          await changesNothing(runAs(db, personRole(person), sql, [BUCKET]), sql);
      }
      const { rows } = await runAs(
        db,
        ANON_ROLE,
        'SELECT name FROM storage.objects ORDER BY name COLLATE "C"',
      );
      assert.deepEqual(
        rows.map(row => row.name),
        ['a.png'],
      );
      assert.equal(
        (
          await one(db, 'SELECT count(*)::int AS n FROM storage.objects WHERE bucket_id = $1', [
            BUCKET,
          ])
        ).n,
        2,
      );
    });

    it('Scenario: Given 5000 objects of other organizations in the bucket when Bob, in no organization, and Alice, in Acme, read the bucket then the per-object helpers run only for their own organization’s objects', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      const own = report();
      await publish(db, ALICE, acme.id, own);
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
         SELECT $1, 'org_' || lpad(to_hex(g / 50), 32, '0') || '/r' || g || '/'
             || lpad(to_hex(g), 24, '0') || '/report.md',
           '00000000-0000-4000-8000-0000000000ff', '{"size": 90}', '{}'
         FROM generate_series(1, 5000) g`,
        [BUCKET],
      );
      for (const [person, expected] of [
        [BOB, 0],
        [ALICE, 1],
      ]) {
        const client = await db.pool.connect();
        try {
          await client.query('BEGIN');
          await client.query("SET LOCAL track_functions = 'all'");
          await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
            JSON.stringify(personRole(person).claims),
          ]);
          await client.query('SET LOCAL ROLE authenticated');
          const seen = await client.query(
            'SELECT count(*)::int AS n FROM storage.objects WHERE bucket_id = $1',
            [BUCKET],
          );
          await client.query('RESET ROLE');
          const calls = await client.query(
            `SELECT coalesce(pg_stat_get_xact_function_calls(
                 'threatlint_private.may_read_object(text)'::regprocedure), 0)
               + coalesce(pg_stat_get_xact_function_calls(
                 'threatlint_private.may_change_object(text)'::regprocedure), 0) AS n`,
          );
          assert.equal(seen.rows[0].n, expected, person.login);
          assert.ok(Number(calls.rows[0].n) <= 2 * expected, `${person.login}: ${calls.rows[0].n}`);
        } finally {
          await client.query('ROLLBACK').catch(() => {});
          client.release();
        }
      }
    });

    it('Scenario: Given Acme’s byte quota of 1600 when Bob fills it with files he never publishes and is removed then Carol and Alice still upload, and Bob deletes his files', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'analyst');
      await db.query(
        'UPDATE threatlint_private.organizations SET byte_quota = 1600 WHERE id = $1',
        [acme.id],
      );
      const bobs = [report(), report()];
      for (const pending of bobs) await upload(db, BOB, acme.id, pending, 'md', 900);
      await assert.rejects(upload(db, BOB, acme.id, report(), 'md', 900), DENIED);
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId });
      for (const person of [CAROL, ALICE])
        assert.equal((await upload(db, person, acme.id, report())).rowCount, 1, person.login);
      const removed = await runAs(
        db,
        personRole(BOB),
        'DELETE FROM storage.objects WHERE bucket_id = $1 RETURNING name',
        [BUCKET],
      );
      assert.deepEqual(
        removed.rows.map(row => row.name).sort(),
        bobs.map(pending => objectName(acme.id, pending.id, pending.version)).sort(),
      );
    });

    it('Scenario: Given a daily upload budget of 4000 bytes when Acme, on the default quotas, has taken 3000 then its uploads stop, and so do those of Initech, set to the defaults, and Hooli, whose byte quota the owner lowered (its report quota raised by one), while Globex and Umbrella, whose byte or report quota the owner raised and neither lowered, upload to the full budget', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await organization(db, BOB, 'Globex');
      const hooli = await organization(db, CAROL, 'Hooli');
      const initech = await organization(db, DAVE, 'Initech');
      const umbrella = await organization(db, OCTOCAT, 'Umbrella');
      const quotas = async (orgId, reportQuota, byteQuota) =>
        db.query(
          'UPDATE threatlint_private.organizations SET report_quota = $2, byte_quota = $3 WHERE id = $1',
          [orgId, reportQuota, byteQuota],
        );
      // The defaults are 200 reports and 500 MiB.
      await quotas(globex.id, null, GIB);
      await quotas(hooli.id, 201, 2000);
      await quotas(initech.id, 200, 500 * MIB);
      await quotas(umbrella.id, 1000, null);
      await configure(db, { daily_upload_bytes: 4000 });
      // Below the three quarters, Hooli uploads under its own lowered quota.
      assert.equal((await upload(db, CAROL, hooli.id, report(), 'md', 10)).rowCount, 1);
      for (let n = 0; n < 3; n++) await upload(db, ALICE, acme.id, report(), 'md', 1000);
      await assert.rejects(upload(db, ALICE, acme.id, report(), 'md', 10), DENIED);
      await assert.rejects(upload(db, CAROL, hooli.id, report(), 'md', 10), DENIED, 'one lowered');
      await assert.rejects(upload(db, DAVE, initech.id, report(), 'md', 10), DENIED, 'as default');
      assert.equal((await upload(db, BOB, globex.id, report(), 'md', 500)).rowCount, 1);
      assert.equal((await upload(db, OCTOCAT, umbrella.id, report(), 'md', 500)).rowCount, 1);
      await assert.rejects(upload(db, BOB, globex.id, report(), 'md', 10), DENIED);
      await assert.rejects(upload(db, OCTOCAT, umbrella.id, report(), 'md', 10), DENIED);
    });

    for (const change of ['replaces', 'deletes']) {
      it(`Scenario: Given Alice publishes in a transaction still open when she ${change} the published file meanwhile, or did so first, then the change is refused at once and changes nothing, or the publish waits and is refused`, async t => {
        const db = await project(t);
        const acme = await organization(db, ALICE, 'Acme');
        const sql =
          change === 'replaces'
            ? `UPDATE storage.objects SET metadata = '{"size": 5000, "mimetype": "text/markdown"}',
                 updated_at = now() WHERE bucket_id = $1 AND name = $2`
            : 'DELETE FROM storage.objects WHERE bucket_id = $1 AND name = $2';
        const stored = async name =>
          (
            await one(db, 'SELECT metadata ->> $2 AS size FROM storage.objects WHERE name = $1', [
              name,
              'size',
            ])
          )?.size ?? null;

        // The publish first: the change does not wait for it (Storage may hold the file's row, which
        // the publish waits for), it is refused at once, and the file is published as uploaded.
        const first = report();
        await upload(db, ALICE, acme.id, first);
        const name = objectName(acme.id, first.id, first.version);
        const publishing = await transaction(db, personRole(ALICE));
        const changing = await transaction(db, personRole(ALICE));
        let changed;
        let state;
        try {
          const answer = await callIn(
            publishing,
            'threatlint_publish_report',
            publishArguments(acme.id, first),
          );
          assert.equal(answer.value?.status, 'published', answer.error?.message);
          const pending = settle(changing.client.query(sql, [BUCKET, name]));
          state = await waitsOrAnswers(db, changing.pid, pending);
          // Should it wait, it goes on once the publish commits.
          if (state !== 'answered') await publishing.end(true);
          changed = await pending;
          await changing.end(!changed.error);
          await publishing.end(true);
        } finally {
          await publishing.end(false).catch(() => {});
          await changing.end(false).catch(() => {});
        }
        assert.equal(state, 'answered', 'the change does not wait for the publish');
        if (changed.error) DENIED(changed.error);
        else assert.equal(changed.value.rowCount, 0);
        assert.equal(await stored(name), String(DEFAULT_SIZE));
        // Published, the file never changes.
        await changesNothing(
          runAs(db, personRole(ALICE), sql, [BUCKET, name]),
          'a published file never changes',
        );
        assert.equal(await stored(name), String(DEFAULT_SIZE));

        // The change first: the publish waits for it, then finds the file changed or gone.
        const second = report();
        await upload(db, ALICE, acme.id, second);
        const other = objectName(acme.id, second.id, second.version);
        const before = await transaction(db, personRole(ALICE));
        let published;
        try {
          assert.equal((await before.client.query(sql, [BUCKET, other])).rowCount, 1);
          const pending = settle(publish(db, ALICE, acme.id, second, { files: false }));
          await delay(200);
          await before.end(true);
          published = await pending;
        } finally {
          await before.end(false).catch(() => {});
        }
        assert.ok(published.error, 'the publish is refused');
        ARTIFACT_MISSING(published.error);
      });
    }

    it('Scenario: Given Storage holds the row of Alice’s file for her upsert when her publish of that file waits for the row and the upsert then runs then the upsert is refused at once, with no deadlock, and the publish goes through with the file as uploaded', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report();
      await upload(db, ALICE, acme.id, published);
      const name = objectName(acme.id, published.id, published.version);
      // An upsert locks the existing row before its update policy runs. Here the row is locked first
      // (by the project owner, so no policy runs), and the transaction then acts as Alice, so the
      // publish surely waits for the row when the upsert's policy runs.
      const uploader = await db.pool.connect();
      const uploading = {
        client: uploader,
        ended: false,
        async end(commit) {
          if (this.ended) return;
          this.ended = true;
          try {
            await uploader.query(commit ? 'COMMIT' : 'ROLLBACK');
          } finally {
            uploader.release();
          }
        },
      };
      await uploader.query('BEGIN');
      const publishing = await transaction(db, personRole(ALICE));
      let upserted;
      let answer;
      try {
        const locked = await uploader.query(
          'SELECT name FROM storage.objects WHERE bucket_id = $1 AND name = $2 FOR UPDATE',
          [BUCKET, name],
        );
        assert.equal(locked.rowCount, 1);
        await uploader.query('SET LOCAL ROLE authenticated');
        await uploader.query("SELECT set_config('request.jwt.claims', $1, true)", [
          JSON.stringify(personRole(ALICE).claims),
        ]);
        const pending = callIn(
          publishing,
          'threatlint_publish_report',
          publishArguments(acme.id, published),
        );
        assert.ok(await waitsForLock(db, publishing.pid), 'the publish waits for the file’s row');
        upserted = await settle(
          uploading.client.query(
            `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
             VALUES ($1, $2, $3, '{"size": 5000, "mimetype": "text/markdown"}', '{}')
             ON CONFLICT (bucket_id, name) DO UPDATE SET metadata = excluded.metadata,
               updated_at = now()
             RETURNING id`,
            [BUCKET, name, ALICE.userId],
          ),
        );
        await uploading.end(false);
        answer = await pending;
        await publishing.end(!answer.error);
      } finally {
        await uploading.end(false).catch(() => {});
        await publishing.end(false).catch(() => {});
      }
      assert.ok(upserted.error, 'the upsert is refused');
      DENIED(upserted.error);
      assert.equal(answer.value?.status, 'published', answer.error?.message);
      const { size } = await one(
        db,
        "SELECT metadata ->> 'size' AS size FROM storage.objects WHERE bucket_id = $1 AND name = $2",
        [BUCKET, name],
      );
      assert.equal(size, String(DEFAULT_SIZE));
    });

    it('Scenario: Given Alice’s publish of a new version has checked its file and is not yet committed when she upserts that file then the upsert waits for the publish and is then refused (42501) as a published file, or goes ahead once the publish is rolled back, while her upsert of the current version’s file is refused at once', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      let current = report();
      await publish(db, ALICE, acme.id, current);
      /** Alice's upsert of name in a transaction of its own, settled and ended: { pid, pending }. */
      const upsert = async name => {
        const request = await transaction(db, personRole(ALICE));
        const pending = settle(
          request.client.query(
            `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
             VALUES ($1, $2, $3, '{"size": 5000, "mimetype": "text/markdown"}', '{}')
             ON CONFLICT (bucket_id, name) DO UPDATE SET metadata = excluded.metadata,
               updated_at = now()
             RETURNING id`,
            [BUCKET, name, ALICE.userId],
          ),
        ).then(async outcome => {
          await request.end(!outcome.error).catch(() => {});
          return outcome;
        });
        return { pid: request.pid, pending };
      };
      for (const commit of [true, false]) {
        const next = { ...current, version: nextVersion() };
        await upload(db, ALICE, acme.id, next);
        const name = objectName(acme.id, next.id, next.version);
        const publishing = await transaction(db, personRole(ALICE));
        let replaced;
        try {
          const answer = await callIn(
            publishing,
            'threatlint_publish_report',
            publishArguments(acme.id, next),
          );
          assert.equal(answer.value?.status, 'published', answer.error?.message);
          const other = await upsert(objectName(acme.id, current.id, current.version));
          assert.equal(await waitsOrAnswers(db, other.pid, other.pending), 'answered');
          DENIED((await other.pending).error ?? assert.fail('the current file was replaced'));
          const own = await upsert(name);
          assert.ok(await waitsForLock(db, own.pid), 'the upsert waits for the publish');
          await publishing.end(commit);
          replaced = await own.pending;
        } finally {
          await publishing.end(false).catch(() => {});
        }
        const { size } = await one(
          db,
          "SELECT metadata ->> 'size' AS size FROM storage.objects WHERE bucket_id = $1 AND name = $2",
          [BUCKET, name],
        );
        if (commit) {
          DENIED(replaced.error ?? assert.fail('the published file was replaced'));
          assert.equal(size, String(DEFAULT_SIZE));
          current = next;
        } else {
          assert.equal(replaced.error, undefined, replaced.error?.message);
          assert.equal(replaced.value.rowCount, 1);
          assert.equal(size, '5000');
        }
      }
    });
  });

  describe('Rule: the gateway calls its own wrappers with the verified GitHub number', () => {
    it('Scenario: Given the gateway’s role when it syncs, creates, adds, lists, accepts, opens, invites, revokes, sets roles, removes, leaves, declines and deletes then every gateway wrapper does what its desktop twin does', async t => {
      const db = await project(t, []);
      const synced = await gatewaySync(db, OCTOCAT);
      assert.equal(number(synced.person.githubId), '583231');
      for (const person of [BOB, CAROL, DAVE]) await gatewaySync(db, person);
      const actor = OCTOCAT.githubId;
      const acme = await gw(db, 'create_organization', {
        p_actor: actor,
        p_name: 'Acme',
        p_request: crypto.randomUUID(),
      });
      assert.deepEqual(keys(acme), ENTRY_KEYS);
      assert.equal(acme.role, 'administrator');
      assert.equal(acme.accepted, true);
      const add = (person, role) =>
        gw(db, 'add_member', {
          p_actor: actor,
          p_org: acme.id,
          p_github_id: person.githubId,
          p_login: person.login,
          p_name: person.name,
          p_role: role,
        });
      await add(BOB, 'analyst');
      let listing = await gw(db, 'members', { p_actor: actor, p_org: acme.id });
      assert.ok(listing.members.some(member => member.invitedAs === 'bob' && !member.accepted));
      assert.equal(
        (await gw(db, 'accept_organization', { p_actor: BOB.githubId, p_org: acme.id })).accepted,
        true,
      );
      assert.ok(
        (await gw(db, 'open_organization', { p_actor: BOB.githubId, p_org: acme.id })).opened,
      );
      assert.equal((await peopleRow(db, BOB)).last_org_id, acme.id);
      await gw(db, 'invite', {
        p_actor: actor,
        p_org: acme.id,
        p_login: 'Zed',
        p_role: 'viewer',
      });
      listing = await gw(db, 'members', { p_actor: actor, p_org: acme.id });
      assert.equal(listing.invitations.length, 1);
      assert.equal(listing.invitations[0].login, 'zed');
      await gw(db, 'revoke_invitation', {
        p_actor: actor,
        p_org: acme.id,
        p_invitation: listing.invitations[0].id,
      });
      assert.deepEqual(
        (await gw(db, 'members', { p_actor: actor, p_org: acme.id })).invitations,
        [],
      );
      assert.equal((await invitationRow(db, listing.invitations[0].id)).status, 'revoked');
      await gw(db, 'set_role', {
        p_actor: actor,
        p_org: acme.id,
        p_github_id: BOB.githubId,
        p_role: 'administrator',
      });
      assert.deepEqual(await gw(db, 'membership', { p_actor: BOB.githubId, p_org: acme.id }), {
        role: 'administrator',
        accepted: true,
        slug: 'acme',
        name: 'Acme',
        suspended: false,
      });
      await add(CAROL, 'viewer');
      await gw(db, 'accept_organization', { p_actor: CAROL.githubId, p_org: acme.id });
      await gw(db, 'leave_organization', { p_actor: CAROL.githubId, p_org: acme.id });
      assert.equal(await membershipOf(db, acme.id, CAROL), null);
      assert.deepEqual(ending(await endedOf(db, acme.id, CAROL)), {
        reason: 'left',
        by: String(CAROL.githubId),
        at: true,
      });
      await add(DAVE, 'viewer');
      await gw(db, 'decline_organization', { p_actor: DAVE.githubId, p_org: acme.id });
      assert.equal(await membershipOf(db, acme.id, DAVE), null);
      assert.deepEqual(ending(await endedOf(db, acme.id, DAVE)), {
        reason: 'declined',
        by: String(DAVE.githubId),
        at: true,
      });
      await gw(db, 'remove_member', {
        p_actor: BOB.githubId,
        p_org: acme.id,
        p_github_id: actor,
      });
      assert.equal(await gw(db, 'membership', { p_actor: actor, p_org: acme.id }), null);
      assert.equal((await endedOf(db, acme.id, OCTOCAT))?.end_reason, 'removed');
      await assert.rejects(gw(db, 'members', { p_actor: actor, p_org: acme.id }), NOT_MEMBER);
      await gw(db, 'delete_organization', { p_actor: BOB.githubId, p_org: acme.id });
      assert.equal((await gw(db, 'organization', { p_id: acme.id })).deleted, true);
      assert.equal(await gw(db, 'membership', { p_actor: BOB.githubId, p_org: acme.id }), null);
      for (const person of [OCTOCAT, BOB, CAROL, DAVE])
        assert.equal((await peopleRow(db, person)).user_id, null, person.login);
    });

    it('Scenario: Given Alice, an administrator of Acme, sent an emailed invitation from the gateway when the invited octocat accepts it and signs in with GitHub then the gateway adds his account on her behalf via email_invitation and accepts it as him; such a pin is found by number while unaccepted, goes with Alice when she is demoted, and once she is no longer an administrator the gateway’s add on her behalf is refused', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'administrator');
      // The gateway passes when the emailed invitation was made (0002's created_at): just now.
      const addFor = async (actor, person, role = 'analyst', via = 'email_invitation') =>
        gw(db, 'add_member', {
          p_actor: actor.githubId,
          p_org: acme.id,
          p_github_id: person.githubId,
          p_login: person.login,
          p_name: person.name,
          p_role: role,
          p_via: via,
          p_invited_at: await clock(db, '-1 second'),
        });
      await gatewaySync(db, OCTOCAT);
      const added = await addFor(ALICE, OCTOCAT);
      assert.equal(added === null || typeof added === 'object', true);
      const pinned = await membershipOf(db, acme.id, OCTOCAT);
      assert.deepEqual(
        {
          via: pinned.via,
          role: pinned.role,
          pinned: pinned.pinned_login,
          by: String(pinned.added_by),
          accepted: pinned.accepted_at,
          invitation: pinned.invitation_id,
        },
        {
          via: 'email_invitation',
          role: 'analyst',
          pinned: 'octocat',
          by: String(ALICE.githubId),
          accepted: null,
          invitation: null,
        },
      );
      const accepted = await gw(db, 'accept_organization', {
        p_actor: OCTOCAT.githubId,
        p_org: acme.id,
      });
      assert.deepEqual([accepted.accepted, accepted.role], [true, 'analyst']);
      const listing = await desk(db, ALICE, 'members', { p_org: acme.id });
      const octo = listing.members.find(member => number(member.githubId) === '583231');
      assert.deepEqual(
        [octo?.via, octo?.accepted, octo?.login],
        ['email_invitation', true, 'octocat'],
      );
      // The email address never reaches these tables.
      assert.equal(
        (
          await one(
            db,
            `SELECT count(*)::int AS n FROM threatlint_private.memberships m
             WHERE m.org_id = $1 AND to_jsonb(m)::text LIKE '%@%'`,
            [acme.id],
          )
        ).n,
        0,
      );
      // The default is a pin by account, and any other way is invalid.
      await signIn(db, DAVE);
      for (const via of ['email', 'github_login', 'creator', 'Email_Invitation', ''])
        await assert.rejects(addFor(ALICE, DAVE, 'viewer', via), INVALID, via);
      assert.equal(await membershipOf(db, acme.id, DAVE), null);
      await gw(db, 'add_member', {
        p_actor: ALICE.githubId,
        p_org: acme.id,
        p_github_id: DAVE.githubId,
        p_login: DAVE.login,
        p_name: DAVE.name,
        p_role: 'viewer',
      });
      assert.equal((await membershipOf(db, acme.id, DAVE)).via, 'github_account');

      // Carol's emailed invitation: pinned by number, so Alice may set its role before she accepts.
      await gatewaySync(db, CAROL);
      await addFor(ALICE, CAROL, 'viewer');
      assert.equal(
        await desk(db, ALICE, 'set_role', {
          p_org: acme.id,
          p_github_id: CAROL.githubId,
          p_role: 'analyst',
        }),
        null,
      );
      assert.equal((await membershipOf(db, acme.id, CAROL)).role, 'analyst');

      // Bob demotes Alice: her unaccepted grants end, and the gateway may no longer add for her.
      await desk(db, BOB, 'set_role', {
        p_org: acme.id,
        p_github_id: ALICE.githubId,
        p_role: 'analyst',
      });
      assert.equal(await membershipOf(db, acme.id, CAROL), null);
      assert.equal((await endedOf(db, acme.id, CAROL))?.end_reason, 'dropped');
      await assert.rejects(
        gw(db, 'accept_organization', { p_actor: CAROL.githubId, p_org: acme.id }),
        NOT_MEMBER,
      );
      await assert.rejects(addFor(ALICE, CAROL), FORBIDDEN, 'demoted');
      assert.equal(await membershipOf(db, acme.id, CAROL), null);
      // Removed, she has no current membership at all (§2).
      await desk(db, BOB, 'remove_member', { p_org: acme.id, p_github_id: ALICE.githubId });
      await assert.rejects(addFor(ALICE, CAROL), NOT_MEMBER, 'removed');
      assert.equal(await membershipOf(db, acme.id, CAROL), null);
      // Bob, a current administrator, may.
      await addFor(BOB, CAROL);
      assert.equal((await membershipOf(db, acme.id, CAROL)).via, 'email_invitation');
    });

    it('Scenario: Given every gateway wrapper when a person or anon calls one then PostgreSQL refuses it, as it refuses the desktop wrappers to anon and the gateway, and the private functions to every API role', async t => {
      const db = await project(t);
      const functions = await all(
        db,
        `SELECT n.nspname AS schema, p.proname AS name,
           array(SELECT format_type(a.type, NULL) FROM unnest(p.proargtypes) WITH ORDINALITY AS a(type, n)
                 ORDER BY a.n) AS types
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE (n.nspname = 'public' AND p.proname LIKE 'threatlint\\_%') OR n.nspname = 'threatlint_private'`,
      );
      const nulls = fn =>
        `SELECT ${fn.schema}.${fn.name}(${fn.types.map(type => `NULL::${type}`).join(', ')}) AS result`;
      const gateway = functions.filter(
        fn => fn.schema === 'public' && fn.name.startsWith('threatlint_gw_'),
      );
      assert.deepEqual(
        [...new Set(gateway.map(fn => fn.name))].sort(),
        Object.keys(GATEWAY).sort(),
      );
      for (const fn of gateway)
        for (const caller of [personRole(ALICE), ANON_ROLE])
          await assert.rejects(
            runAs(db, caller, nulls(fn)),
            PERMISSION_DENIED,
            `${caller.role} ${fn.name}`,
          );
      for (const fn of functions.filter(
        each => each.schema === 'public' && !each.name.startsWith('threatlint_gw_'),
      ))
        for (const caller of [ANON_ROLE, GATEWAY_ROLE])
          await assert.rejects(
            runAs(db, caller, nulls(fn)),
            PERMISSION_DENIED,
            `${caller.role} ${fn.name}`,
          );
      for (const fn of functions.filter(each => each.schema === 'threatlint_private'))
        for (const caller of [ANON_ROLE, personRole(ALICE), GATEWAY_ROLE])
          await assert.rejects(
            runAs(db, caller, nulls(fn)),
            PERMISSION_DENIED,
            `${caller.role} ${fn.name}`,
          );
    });

    it('Scenario: Given a stray grant of every public function to authenticated when PostgREST’s session user, which is not a member of threatlint_gateway, calls a gateway wrapper then the wrapper still refuses, while desktop wrappers answer it', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const { Pool } = require('pg');
      const role = `threatlint_test_authenticator_${crypto.randomBytes(4).toString('hex')}`;
      const password = crypto.randomBytes(18).toString('hex');
      await db.query(`CREATE ROLE ${role} LOGIN NOINHERIT PASSWORD '${password}'`);
      const url = new URL(DATABASE_URL);
      url.username = role;
      url.password = password;
      url.pathname = `/${db.name}`;
      const pool = new Pool({ connectionString: url.href, max: 1 });
      pool.on('error', () => {});
      try {
        await db.query(`GRANT anon, authenticated TO ${role}`);
        await db.query('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO authenticated');
        const client = await pool.connect();
        const asAuthenticator = async (sql, params = []) => {
          await client.query('BEGIN');
          try {
            await client.query('SET LOCAL ROLE authenticated');
            await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
              JSON.stringify(personRole(ALICE).claims),
            ]);
            return (await client.query(sql, params)).rows[0];
          } finally {
            await client.query('ROLLBACK');
          }
        };
        try {
          assert.equal((await asAuthenticator('SELECT session_user AS name')).name, role);
          for (const [sql, params] of [
            [
              'SELECT public.threatlint_gw_membership(p_actor => $1::bigint, p_org => $2::text)',
              [ALICE.githubId, acme.id],
            ],
            ['SELECT public.threatlint_gw_organization(p_id => $1::text)', [acme.id]],
            [
              'SELECT public.threatlint_gw_members(p_actor => $1::bigint, p_org => $2::text)',
              [ALICE.githubId, acme.id],
            ],
            [
              `SELECT public.threatlint_gw_sync_person(p_actor => $1::bigint, p_login => 'alice',
                 p_name => 'Alice', p_fresh_at => now())`,
              [ALICE.githubId],
            ],
          ])
            await assert.rejects(asAuthenticator(sql, params), FORBIDDEN, sql);
          const answer = (await asAuthenticator('SELECT public.threatlint_sync_me() AS result'))
            .result;
          assert.equal(number(answer.person.githubId), '1000001');
        } finally {
          client.release();
        }
      } finally {
        await pool.end();
        await db.query(`DROP ROLE IF EXISTS ${role}`);
      }
    });

    it('Scenario: Given Acme with an accepted and an unaccepted member when the gateway asks for memberships then each answers role, accepted, slug, name and suspended, and a non-member, an unknown or malformed organization or a deleted one answers null without raising', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await signIn(db, BOB);
      await pin(db, ALICE, acme.id, BOB, 'analyst');
      const membership = (person, orgId = acme.id) =>
        gw(db, 'membership', { p_actor: person.githubId ?? person, p_org: orgId });
      const alice = await membership(ALICE);
      assert.deepEqual(keys(alice), MEMBERSHIP_KEYS);
      assert.deepEqual(alice, {
        role: 'administrator',
        accepted: true,
        slug: 'acme',
        name: 'Acme',
        suspended: false,
      });
      assert.deepEqual(await membership(BOB), {
        role: 'analyst',
        accepted: false,
        slug: 'acme',
        name: 'Acme',
        suspended: false,
      });
      assert.equal(await membership(CAROL), null);
      assert.equal(await membership(9999999), null);
      for (const orgId of [NO_ORG, 'acme', '', null])
        assert.equal(await membership(ALICE, orgId), null, JSON.stringify(orgId));
      await desk(db, ALICE, 'delete_organization', { p_org: acme.id });
      assert.equal(await membership(ALICE), null);
    });

    it('Scenario: Given Acme when the gateway looks it up by id, by slug or by both then it answers id, slug, name, createdAt, suspended and deleted, and null for an unknown one or an id and slug of different organizations', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const byId = await gw(db, 'organization', { p_id: acme.id });
      assert.deepEqual(keys(byId), ORGANIZATION_KEYS);
      assert.deepEqual(
        { ...byId, createdAt: isDate(byId.createdAt) },
        {
          id: acme.id,
          slug: 'acme',
          name: 'Acme',
          createdAt: true,
          suspended: false,
          deleted: false,
        },
      );
      assert.deepEqual(await gw(db, 'organization', { p_slug: 'acme' }), byId);
      assert.deepEqual(await gw(db, 'organization', { p_id: acme.id, p_slug: 'acme' }), byId);
      assert.equal(await gw(db, 'organization', { p_id: NO_ORG }), null);
      assert.equal(await gw(db, 'organization', { p_slug: 'globex' }), null);
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      assert.equal(await gw(db, 'organization', { p_id: globex.id, p_slug: 'acme' }), null);
      assert.equal(await gw(db, 'organization', {}), null);
    });

    it('Scenario: Given every gateway wrapper that takes p_actor when p_actor is zero, negative or null then it is refused', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      for (const [name, args] of gatewayCalls(acme.id))
        for (const actor of [0, -1, null])
          await assert.rejects(
            gw(db, name, { p_actor: actor, ...args }),
            NOT_SIGNED_IN,
            `${name} ${actor}`,
          );
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.organizations')).n,
        1,
      );
    });

    it('Scenario: Given Carol joined Acme as an administrator through Alice’s emailed invitation and Bob removed her when the gateway adds her again from that same invitation then it is refused forbidden, as is an emailed add without the time it was made or with a time to come, and a pin by account with a time is invalid; an invitation made after the removal adds her', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'administrator');
      await gatewaySync(db, CAROL);
      const addCarol = (invitedAt, via = 'email_invitation') =>
        gw(db, 'add_member', {
          p_actor: ALICE.githubId,
          p_org: acme.id,
          p_github_id: CAROL.githubId,
          p_login: CAROL.login,
          p_name: CAROL.name,
          p_role: 'administrator',
          p_via: via,
          ...(invitedAt === undefined ? {} : { p_invited_at: invitedAt }),
        });
      const sent = await clock(db, '-1 minute');
      await addCarol(sent);
      await gw(db, 'accept_organization', { p_actor: CAROL.githubId, p_org: acme.id });
      await desk(db, BOB, 'remove_member', { p_org: acme.id, p_github_id: CAROL.githubId });
      await assert.rejects(addCarol(sent), FORBIDDEN, 'the same invitation again');
      await assert.rejects(addCarol(undefined), INVALID, 'without its time');
      await assert.rejects(addCarol(await clock(db, '1 hour')), INVALID, 'a time to come');
      await assert.rejects(addCarol(sent, 'github_account'), INVALID, 'a pin by account');
      assert.equal(await membershipOf(db, acme.id, CAROL), null);
      assert.equal((await membershipsOf(db, acme.id, CAROL)).length, 1);
      // A new invitation, made after she was removed.
      await addCarol(await clock(db));
      const accepted = await gw(db, 'accept_organization', {
        p_actor: CAROL.githubId,
        p_org: acme.id,
      });
      assert.deepEqual([accepted.accepted, accepted.role], [true, 'administrator']);
    });
  });

  describe('Rule: every operation is recorded in events', () => {
    it('Scenario: Given the life of an organization when each operation runs then each one that changes something writes an event naming its actor, in typed columns naming what it is about, and reads write none', async t => {
      const db = await project(t);
      let since = await lastEvent(db);
      const wrote = async (actor, what) => {
        const row = await one(
          db,
          'SELECT count(*)::int AS n FROM threatlint_private.events WHERE id > $1 AND actor = $2',
          [since, actor.githubId],
        );
        assert.ok(row.n >= 1, what);
        since = await lastEvent(db);
      };
      const acme = await organization(db, ALICE, 'Acme');
      await wrote(ALICE, 'create');
      await signIn(db, BOB);
      since = await lastEvent(db);
      await pin(db, ALICE, acme.id, BOB, 'analyst');
      await wrote(ALICE, 'add_member');
      await desk(db, BOB, 'accept_organization', { p_org: acme.id });
      await wrote(BOB, 'accept');
      await desk(db, BOB, 'open_organization', { p_org: acme.id });
      await wrote(BOB, 'open');
      const published = report();
      await publish(db, BOB, acme.id, published);
      await wrote(BOB, 'publish_report');
      for (const [name, args] of [
        ...libraryCalls(acme.id, published.id).filter(
          ([call]) => !['publish_report', 'delete_report'].includes(call),
        ),
        ['members', { p_org: acme.id }],
      ])
        await desk(db, BOB, name, args);
      await gw(db, 'members', { p_actor: BOB.githubId, p_org: acme.id });
      await gw(db, 'membership', { p_actor: BOB.githubId, p_org: acme.id });
      await gw(db, 'organization', { p_id: acme.id });
      assert.equal(
        (
          await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.events WHERE id > $1', [
            since,
          ])
        ).n,
        0,
        'reads write no event',
      );
      await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: published.id });
      await wrote(ALICE, 'delete_report');
      await invite(db, ALICE, acme.id, 'zed');
      await wrote(ALICE, 'invite');
      const [pending] = await invitationsOf(db, acme.id);
      await desk(db, ALICE, 'revoke_invitation', { p_org: acme.id, p_invitation: pending.id });
      await wrote(ALICE, 'revoke_invitation');
      await desk(db, ALICE, 'set_role', {
        p_org: acme.id,
        p_github_id: BOB.githubId,
        p_role: 'viewer',
      });
      await wrote(ALICE, 'set_role');
      await signIn(db, CAROL);
      await pin(db, ALICE, acme.id, CAROL, 'viewer');
      since = await lastEvent(db);
      await desk(db, CAROL, 'decline_organization', { p_org: acme.id });
      await wrote(CAROL, 'decline');
      await desk(db, BOB, 'leave_organization', { p_org: acme.id });
      await wrote(BOB, 'leave');
      await join(db, ALICE, acme.id, DAVE, 'viewer');
      const daves = await membershipOf(db, acme.id, DAVE);
      since = await lastEvent(db);
      const beforeRemoval = since;
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: DAVE.githubId });
      await wrote(ALICE, 'remove_member');
      const removal = await one(
        db,
        `SELECT count(*)::int AS n FROM threatlint_private.events
         WHERE id > $1 AND actor = $2 AND org_id = $3 AND subject_github_id = $4
           AND membership_id = $5::uuid`,
        [beforeRemoval, ALICE.githubId, acme.id, DAVE.githubId, daves.id],
      );
      assert.ok(removal.n >= 1, 'the removal names Dave and his membership');
      await invite(db, ALICE, acme.id, 'octocat');
      const [octocats] = await invitationsOf(db, acme.id);
      since = await lastEvent(db);
      await signInAgain(db, OCTOCAT);
      assert.ok(entryOf(await signIn(db, OCTOCAT), acme.id));
      const binding = await one(
        db,
        `SELECT count(*)::int AS n FROM threatlint_private.events
         WHERE id > $1 AND actor = $2 AND org_id = $3 AND invitation_id = $4::uuid`,
        [since, OCTOCAT.githubId, acme.id, octocats.id],
      );
      assert.ok(binding.n >= 1, 'the binding names the invitation it used');
      assert.equal((await invitationRow(db, octocats.id)).status, 'used');
      since = await lastEvent(db);
      await desk(db, ALICE, 'delete_organization', { p_org: acme.id });
      await wrote(ALICE, 'delete_organization');
    });
  });

  describe('Rule: a caller’s temporary schema never reaches the functions (search_path pg_catalog, pg_temp)', () => {
    it('Scenario: Given the gateway or a person makes a temporary domain named text or jsonb whose check is their own function when they call their wrappers in a new session then each answers as written and the check never runs as the owner', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const attempts = [
        {
          as: GATEWAY_ROLE,
          type: 'text',
          sql: `SELECT public.threatlint_gw_sync_person(p_actor => $1::bigint,
                  p_login => $2::pg_catalog.text, p_name => $3::pg_catalog.text,
                  p_fresh_at => now()) AS result`,
          params: [OCTOCAT.githubId, 'octocat', 'The Octocat'],
        },
        {
          as: GATEWAY_ROLE,
          type: 'jsonb',
          sql: `SELECT public.threatlint_gw_membership(p_actor => $1::bigint,
                  p_org => $2::pg_catalog.text) AS result`,
          params: [ALICE.githubId, acme.id],
        },
        {
          as: personRole(ALICE),
          type: 'text',
          sql: 'SELECT public.threatlint_sync_me() AS result',
          params: [],
        },
        {
          as: personRole(ALICE),
          type: 'jsonb',
          sql: 'SELECT public.threatlint_members(p_org => $1::pg_catalog.text) AS result',
          params: [acme.id],
        },
      ];
      for (const attempt of attempts) {
        // A new session compiles the PL/pgSQL functions anew, under the temporary schema made here.
        const client = await freshClient(db);
        try {
          await client.query('BEGIN');
          await client.query(`SET LOCAL ROLE ${attempt.as.role}`);
          if (attempt.as.claims)
            await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
              JSON.stringify(attempt.as.claims),
            ]);
          await client.query(
            `CREATE FUNCTION pg_temp.planted(pg_catalog.${attempt.type}) RETURNS boolean
             LANGUAGE plpgsql AS $planted$
             BEGIN
               PERFORM pg_catalog.set_config('threatlint.planted', current_user, true);
               RETURN true;
             END
             $planted$`,
          );
          await client.query(
            `CREATE DOMAIN pg_temp.${attempt.type} AS pg_catalog.${attempt.type}
             CHECK (pg_temp.planted(VALUE))`,
          );
          const outcome = await settle(client.query(attempt.sql, attempt.params));
          assert.ok(!outcome.error, `${attempt.type}: ${outcome.error?.message}`);
          assert.ok(outcome.value.rows[0].result, attempt.sql);
          const { rows } = await client.query(
            "SELECT current_setting('threatlint.planted', true) AS planted",
          );
          assert.ok(!rows[0].planted, `the ${attempt.type} check ran as ${rows[0].planted}`);
        } finally {
          await client.query('ROLLBACK').catch(() => {});
          await client.end();
        }
      }
    });
  });

  describe('Rule: nothing is deleted: a row ends with a status and a time and stays', () => {
    it('Scenario: Given rows in every table of 0004 and in the archives when the project owner deletes or truncates any of them in the SQL editor then each is refused hard_delete_refused and every row stays, and changing an event is refused append_only', async t => {
      const { db } = await archivedProject(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await invite(db, ALICE, acme.id, 'zed');
      await publish(db, BOB, acme.id, report(), { formats: ['md', 'pdf'] });
      const before = await rowCounts(db);
      for (const [table, n] of Object.entries(before)) assert.ok(n > 0, `${table} holds rows`);
      const superuser = await one(db, 'SELECT rolsuper FROM pg_roles WHERE rolname = current_user');
      assert.equal(superuser.rolsuper, true, 'the owner runs as a superuser here');
      for (const table of KEPT_TABLES) {
        await assert.rejects(db.query(`DELETE FROM ${table}`), HARD_DELETE_REFUSED, table);
        // CASCADE, so that a table other tables reference is not refused for that first.
        await assert.rejects(
          db.query(`TRUNCATE ${table} CASCADE`),
          HARD_DELETE_REFUSED,
          `truncate ${table}`,
        );
      }
      await assert.rejects(
        db.query("UPDATE threatlint_private.events SET reason = 'changed'"),
        APPEND_ONLY,
      );
      await assert.rejects(
        db.query(
          'UPDATE threatlint_private.events SET at = now() WHERE id = (SELECT max(id) FROM threatlint_private.events)',
        ),
        APPEND_ONLY,
        'one event',
      );
      // Other tables change in place: a status and a time.
      await db.query('UPDATE threatlint_private.settings SET members_per_org = members_per_org');
      assert.deepEqual(await rowCounts(db), before);
    });

    it('Scenario: Given Alice published version A of a report as Markdown and PDF and then version B when she publishes A again with another severity, another finding text, a finding more or fewer, fewer files or another file then each is refused library_invalid_report and A’s rows stay as they were; A exactly as it was publishes again with no row written, and the project owner’s update of a version, a finding or a file is refused append_only', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const a = report();
      await publish(db, ALICE, acme.id, a, { formats: ['md', 'pdf'] });
      const b = { ...a, version: nextVersion(), findings: [a.findings[0]] };
      await publish(db, ALICE, acme.id, b);
      const rowsOfA = async () => ({
        version: await rowsOf(
          db,
          `(SELECT * FROM public.threatlint_report_versions WHERE version = '${a.version}')`,
        ),
        findings: await rowsOf(
          db,
          `(SELECT * FROM public.threatlint_findings WHERE version = '${a.version}')`,
        ),
        files: await rowsOf(
          db,
          `(SELECT * FROM public.threatlint_report_files WHERE version = '${a.version}')`,
        ),
      });
      const kept = await rowsOfA();
      assert.equal(kept.version.length, 1);
      assert.equal(kept.findings.length, 2);
      assert.equal(kept.files.length, 2);
      const counts = await rowCounts(db);
      const [first, second] = a.findings;
      const others = {
        'another severity': [{ ...first, severity: 'CRITICAL' }, second],
        'another text': [{ ...first, body: `${first.body}\n\nChanged.` }, second],
        'a finding more': [first, second, { ...second, id: 'AR-003' }],
        'a finding fewer': [first],
      };
      // Its files are still in the bucket, so nothing is uploaded again.
      const again = (published, options = {}) =>
        publish(db, ALICE, acme.id, published, {
          formats: ['md', 'pdf'],
          files: false,
          ...options,
        });
      for (const [what, findings] of Object.entries(others))
        await assert.rejects(again({ ...a, findings }), INVALID_REPORT, what);
      await assert.rejects(again(a, { formats: ['md'] }), INVALID_REPORT, 'fewer files');
      const artifacts = publishArguments(acme.id, a, { formats: ['md', 'pdf'] }).p_report.artifacts;
      await assert.rejects(
        again(a, { artifacts: { ...artifacts, md: { ...artifacts.md, sha256: sha256('other') } } }),
        INVALID_REPORT,
        'another file',
      );
      assert.deepEqual(await rowsOfA(), kept);
      assert.deepEqual(await rowCounts(db), counts);
      assert.equal((await desk(db, ALICE, 'my_versions', { p_org: acme.id }))[a.id], b.version);

      assert.deepEqual(await again(a), {
        status: 'published',
        id: a.id,
        version: a.version,
        previous_version: b.version,
      });
      assert.deepEqual(await rowsOfA(), kept);
      const after = await rowCounts(db);
      assert.equal(
        after['threatlint_private.events'],
        counts['threatlint_private.events'] + 1,
        'only its event',
      );
      assert.deepEqual(
        { ...after, 'threatlint_private.events': 0 },
        { ...counts, 'threatlint_private.events': 0 },
      );
      for (const sql of [
        `UPDATE public.threatlint_report_versions SET title = 'rewritten' WHERE version = '${a.version}'`,
        "UPDATE public.threatlint_report_versions SET summary = ''",
        'UPDATE public.threatlint_report_versions SET published_at = published_at + 1',
        "UPDATE public.threatlint_findings SET body = 'rewritten'",
        `UPDATE public.threatlint_findings SET severity = 'INFO' WHERE version = '${a.version}'`,
        "UPDATE public.threatlint_report_files SET sha256 = repeat('0', 64)",
        'UPDATE public.threatlint_report_files SET size = size + 1',
      ])
        await assert.rejects(db.query(sql), APPEND_ONLY, sql);
      assert.deepEqual(await rowsOfA(), kept);
    });

    it('Scenario: Given Alice published version A of a report and then version B with other texts when she publishes A again then the answers carry A’s texts again, as A’s row still holds them, no version’s row changed, and only the report’s version and the time of its last publish moved', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'viewer');
      const a = report({
        title: 'Checkout review A',
        label: 'Label A',
        sourceLabel: 'Source A',
        workspace: 'workspace-a',
        summary: 'Summary of A.',
        quality: { status: 'needs-review', issues: ['A: one issue.'] },
        conversionNote: 'Note A',
        createdAt: 1_700_000_100_000,
      });
      const b = {
        ...a,
        version: nextVersion(),
        agentId: 'appsec-threat-modeler',
        title: 'Checkout review B',
        label: 'Label B',
        sourceKind: 'scan-import',
        sourceLabel: 'Source B',
        workspace: 'workspace-b',
        summary: 'Summary of B.',
        quality: { status: 'passed', issues: [] },
        conversionNote: 'Note B',
        createdAt: 1_700_000_200_000,
        local: null,
        upload: {
          target: 'servicenow',
          state: 'succeeded',
          records: [{ number: 'INC0010001', state: 'succeeded' }],
          message: 'Uploaded',
          finishedAt: 1_700_000_250_000,
        },
      };
      /** What a version says, as publishArguments sends it and the answers carry it (0001's keys). */
      const textsOf = published => {
        const sent = publishArguments(acme.id, published).p_report;
        return {
          origin: sent.origin,
          agent_id: sent.agentId,
          label: sent.label,
          title: sent.title,
          source_kind: sent.sourceKind,
          source_label: sent.sourceLabel,
          workspace: sent.workspace,
          created_at: sent.createdAt,
          summary: sent.summary,
          quality: sent.quality,
          conversion_note: sent.conversionNote,
          upload: sent.upload,
          local: sent.local,
        };
      };
      assert.notDeepEqual(textsOf(a), textsOf(b));
      const answered = async () => {
        const { report: got } = await desk(db, BOB, 'get_report', { p_org: acme.id, p_id: a.id });
        const listed = (await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} })).items[0];
        return {
          got: Object.fromEntries(Object.keys(textsOf(a)).map(key => [key, got[key]])),
          version: got.version,
          listed: [listed.title, listed.label, listed.agent_id, listed.workspace],
        };
      };
      const expected = published => ({
        got: textsOf(published),
        version: published.version,
        listed: [published.title, published.label, published.agentId, published.workspace],
      });
      await publish(db, ALICE, acme.id, a);
      assert.deepEqual(await answered(), expected(a));
      await publish(db, ALICE, acme.id, b);
      assert.deepEqual(await answered(), expected(b));

      const versionRows = () =>
        rowsOf(
          db,
          `(SELECT * FROM public.threatlint_report_versions
            WHERE org_id = '${acme.id}' AND report_id = '${a.id}')`,
        );
      const reportRow = async () =>
        (
          await one(
            db,
            `SELECT to_jsonb(r) AS row FROM public.threatlint_reports r
             WHERE org_id = $1 AND id = $2`,
            [acme.id, a.id],
          )
        ).row;
      const versionsBefore = await versionRows();
      assert.equal(versionsBefore.length, 2);
      const before = await reportRow();
      await delay(20);
      assert.deepEqual(await publish(db, ALICE, acme.id, a, { files: false }), {
        status: 'published',
        id: a.id,
        version: a.version,
        previous_version: b.version,
      });
      assert.deepEqual(await answered(), expected(a));
      assert.deepEqual(await versionRows(), versionsBefore, 'no version’s row changed');
      const after = await reportRow();
      assert.deepEqual(
        { ...after, version: null, updated_at: null },
        { ...before, version: null, updated_at: null },
      );
      assert.equal(after.version, a.version);
      assert.ok(Number(after.updated_at) > Number(before.updated_at), 'the last publish moved');
      // And B again, as it was, answers B's texts.
      await publish(db, ALICE, acme.id, b, { files: false });
      assert.deepEqual(await answered(), expected(b));
      assert.deepEqual(await versionRows(), versionsBefore);
    });

    it('Scenario: Given Alice published version A of a report and then version B when she publishes A again with any text other than A’s (title, summary, quality, upload, local, label, source label, workspace, agent, source kind, created_at or conversion note) then each is refused library_invalid_report and writes nothing, while A again from another installation (origin) or from another Supabase user of her GitHub account publishes, and A’s row keeps the origin and uploader of its first publish', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const a = report({ conversionNote: 'Converted from SARIF.' });
      await publish(db, ALICE, acme.id, a);
      const b = { ...a, version: nextVersion(), title: 'Checkout service review, second pass' };
      await publish(db, ALICE, acme.id, b);
      const rowsOfA = () =>
        rowsOf(
          db,
          `(SELECT * FROM public.threatlint_report_versions WHERE version = '${a.version}')`,
        );
      const kept = await rowsOfA();
      assert.equal(kept.length, 1);
      const counts = await rowCounts(db);
      const args = publishArguments(acme.id, a);
      const sent = args.p_report;
      const asA = (change, person = ALICE) =>
        desk(db, person, 'publish_report', { ...args, p_report: { ...sent, ...change } });
      const others = {
        title: { title: 'Checkout service review (edited)' },
        summary: { summary: `${sent.summary}\n\nEdited.` },
        quality: { quality: { ...sent.quality, status: 'passed' } },
        upload: {
          upload: { target: 'servicenow', state: 'succeeded', records: [], message: 'Uploaded' },
        },
        local: { local: { ...sent.local, timestamp: sent.local.timestamp + 1 } },
        'no local': { local: null },
        label: { label: 'Code review (edited)' },
        'source label': { sourceLabel: 'Another source' },
        workspace: { workspace: 'payments-service' },
        agent: { agentId: 'appsec-threat-modeler' },
        'source kind': { sourceKind: 'scan-import' },
        created_at: { createdAt: sent.createdAt + 1 },
        'conversion note': { conversionNote: 'Converted from JSON.' },
        'no conversion note': { conversionNote: '' },
      };
      for (const [what, change] of Object.entries(others))
        await assert.rejects(asA(change), INVALID_REPORT, what);
      assert.deepEqual(await rowsOfA(), kept);
      assert.deepEqual(await rowCounts(db), counts, 'nothing written, no event');
      assert.equal((await desk(db, ALICE, 'my_versions', { p_org: acme.id }))[a.id], b.version);

      // origin says where it was published first: another installation's A is still A.
      const elsewhere = 'aaaaaaaa-0000-4000-8000-0000000000b2';
      assert.deepEqual(await asA({ origin: elsewhere }), {
        status: 'published',
        id: a.id,
        version: a.version,
        previous_version: b.version,
      });
      assert.deepEqual(await rowsOfA(), kept, 'A keeps the origin of its first publish');
      await publish(db, ALICE, acme.id, b, { files: false });

      // Her GitHub account now signs in as another Supabase user. She removed A's replaced file
      // from the bucket, as the Workbench removes stale files, and uploads it again as that user.
      assert.equal(
        (
          await runAs(
            db,
            personRole(ALICE),
            'DELETE FROM storage.objects WHERE bucket_id = $1 AND name = $2',
            [BUCKET, objectName(acme.id, a.id, a.version)],
          )
        ).rowCount,
        1,
      );
      const again = githubPerson(8, ALICE.githubId, ALICE.login, ALICE.name);
      await db.query(
        `INSERT INTO auth.users (id, email, email_confirmed_at, last_sign_in_at, raw_app_meta_data,
           raw_user_meta_data)
         VALUES ($1, $2, now(), now(), '{"provider": "github", "providers": ["github"]}', '{}')`,
        [again.userId, 'alice+again@example.com'],
      );
      await db.query('UPDATE auth.identities SET user_id = $1 WHERE user_id = $2', [
        again.userId,
        ALICE.userId,
      ]);
      assert.equal(number((await signIn(db, again)).person.githubId), String(ALICE.githubId));
      await upload(db, again, acme.id, a);
      for (const [what, change] of Object.entries(others))
        await assert.rejects(asA(change, again), INVALID_REPORT, `another uploader: ${what}`);
      assert.deepEqual(await asA({}, again), {
        status: 'published',
        id: a.id,
        version: a.version,
        previous_version: b.version,
      });
      assert.deepEqual(await rowsOfA(), kept, 'A keeps the uploader of its first publish');
      const after = await rowCounts(db);
      for (const table of LIBRARY_TABLES.map(name => `public.${name}`))
        assert.equal(after[table], counts[table], `${table}: no row written`);
      assert.equal(
        (await desk(db, again, 'get_report', { p_org: acme.id, p_id: a.id })).report.title,
        a.title,
      );
    });

    it('Scenario: Given Alice published version A of a report under appsec-fp-reviewer before the agent was renamed and version B under appsec-findings-reviewer after, when her Workbench publishes A again as it now sends it, under appsec-findings-reviewer, with agents [appsec-findings-reviewer, appsec-fp-reviewer] in either order then it is accepted, the report points at A again, A’s row keeps the id it was first published with and the answers carry that stored id; without agents, with agents that is no array or misses either id (only its strings count), with a local record whose agentId is missing, another agent’s or no string, or with another text, it is refused library_invalid_report and writes nothing', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'viewer');
      const a = report({
        agentId: CURRENT_AGENT,
        local: {
          sessionId: 'bbbbbbbb-0000-4000-8000-000000000001',
          agentId: CURRENT_AGENT,
          timestamp: 1_700_000_000_000,
        },
      });
      const b = { ...a, version: nextVersion(), title: 'Checkout service review, second pass' };
      const aliases = [CURRENT_AGENT, RETIRED_AGENT];
      const send = (published, options) =>
        desk(db, ALICE, 'publish_report', publishedAs(acme.id, published, options));
      const agentsOf = version =>
        one(
          db,
          `SELECT agent_id, local ->> 'agentId' AS local
           FROM public.threatlint_report_versions
           WHERE org_id = $1 AND report_id = $2 AND version = $3`,
          [acme.id, a.id, version],
        );
      // A was published before the rename: its agent id and its local record's are the retired id.
      await upload(db, ALICE, acme.id, a);
      assert.equal((await send(a, { agentId: RETIRED_AGENT })).status, 'published');
      assert.deepEqual(await agentsOf(a.version), {
        agent_id: RETIRED_AGENT,
        local: RETIRED_AGENT,
      });
      // B, a new version published after the rename, stores the id it is sent with.
      await upload(db, ALICE, acme.id, b);
      assert.equal(
        (await send(b, { agentId: CURRENT_AGENT, agents: aliases })).status,
        'published',
      );
      assert.deepEqual(await agentsOf(b.version), {
        agent_id: CURRENT_AGENT,
        local: CURRENT_AGENT,
      });

      const rowsOfA = async () => ({
        version: await rowsOf(
          db,
          `(SELECT * FROM public.threatlint_report_versions WHERE version = '${a.version}')`,
        ),
        findings: await rowsOf(
          db,
          `(SELECT * FROM public.threatlint_findings WHERE version = '${a.version}')`,
        ),
        files: await rowsOf(
          db,
          `(SELECT * FROM public.threatlint_report_files WHERE version = '${a.version}')`,
        ),
      });
      const kept = await rowsOfA();
      const counts = await rowCounts(db);
      const current = async () => (await desk(db, ALICE, 'my_versions', { p_org: acme.id }))[a.id];
      // A's file is still in the bucket, so nothing is uploaded again.
      const refusedAs = {
        'no agents': [a, { agentId: CURRENT_AGENT }],
        'agents null': [a, { agentId: CURRENT_AGENT, agents: null }],
        'agents that is no array': [
          a,
          { agentId: CURRENT_AGENT, agents: `${CURRENT_AGENT},${RETIRED_AGENT}` },
        ],
        'agents []': [a, { agentId: CURRENT_AGENT, agents: [] }],
        'agents without the retired id': [a, { agentId: CURRENT_AGENT, agents: [CURRENT_AGENT] }],
        'agents without the current id': [a, { agentId: CURRENT_AGENT, agents: [RETIRED_AGENT] }],
        'agents of another agent': [
          a,
          { agentId: CURRENT_AGENT, agents: [CURRENT_AGENT, 'appsec-code-reviewer'] },
        ],
        'another agent': [a, { agentId: 'appsec-code-reviewer', agents: aliases }],
        'a local record of another agent': [
          a,
          { agentId: CURRENT_AGENT, localAgentId: 'appsec-code-reviewer', agents: aliases },
        ],
        'a local agentId that is not a string': [
          a,
          { agentId: CURRENT_AGENT, localAgentId: 7, agents: aliases },
        ],
        'a local agentId null': [
          a,
          { agentId: CURRENT_AGENT, localAgentId: null, agents: aliases },
        ],
        'agents whose retired id is not a string': [
          a,
          {
            agentId: CURRENT_AGENT,
            agents: [CURRENT_AGENT, [RETIRED_AGENT], { id: RETIRED_AGENT }],
          },
        ],
        'another title': [
          { ...a, title: 'Checkout service review (edited)' },
          { agentId: CURRENT_AGENT, agents: aliases },
        ],
      };
      for (const [what, [published, options]] of Object.entries(refusedAs))
        await assert.rejects(send(published, options), INVALID_REPORT, what);
      // A local record sent without the agentId A's has never matches it, also through agents.
      const withoutLocalAgent = publishedAs(acme.id, a, {
        agentId: CURRENT_AGENT,
        agents: aliases,
      });
      delete withoutLocalAgent.p_report.local.agentId;
      await assert.rejects(
        desk(db, ALICE, 'publish_report', withoutLocalAgent),
        INVALID_REPORT,
        'a local record without agentId',
      );
      assert.deepEqual(await rowsOfA(), kept);
      assert.deepEqual(await rowCounts(db), counts, 'nothing written, no event');
      assert.equal(await current(), b.version);

      /** What Bob reads of the report: its version, and the agent ids the answers carry. */
      const answered = async () => {
        const { report: got } = await desk(db, BOB, 'get_report', { p_org: acme.id, p_id: a.id });
        const list = await desk(db, BOB, 'list_reports', {
          p_org: acme.id,
          p: { agents: aliases },
        });
        assert.equal(list.total, 1);
        return {
          version: got.version,
          agent: got.agent_id,
          local: got.local?.agentId,
          listed: list.items[0].agent_id,
        };
      };
      const accepted = (published, previous) => ({
        status: 'published',
        id: a.id,
        version: published.version,
        previous_version: previous.version,
      });
      // Only the strings of agents count: other elements are passed over.
      for (const agents of [
        aliases,
        [...aliases].reverse(),
        [7, CURRENT_AGENT, null, { id: 'appsec-code-reviewer' }, RETIRED_AGENT],
      ]) {
        assert.deepEqual(
          await send(a, { agentId: CURRENT_AGENT, agents }),
          accepted(a, b),
          JSON.stringify(agents),
        );
        assert.equal(await current(), a.version, 'the report points at A again');
        assert.deepEqual(await rowsOfA(), kept, 'A’s rows keep the id it was first published with');
        assert.deepEqual(await answered(), {
          version: a.version,
          agent: RETIRED_AGENT,
          local: RETIRED_AGENT,
          listed: RETIRED_AGENT,
        });
        // B again, exactly as it was: no agents needed.
        assert.deepEqual(await send(b, { agentId: CURRENT_AGENT }), accepted(b, a));
        assert.deepEqual(await answered(), {
          version: b.version,
          agent: CURRENT_AGENT,
          local: CURRENT_AGENT,
          listed: CURRENT_AGENT,
        });
      }
      // The agent id and the local record's are each compared on their own.
      assert.deepEqual(
        await send(a, { agentId: RETIRED_AGENT, localAgentId: CURRENT_AGENT, agents: aliases }),
        accepted(a, b),
      );
      assert.deepEqual(await rowsOfA(), kept);
      const after = await rowCounts(db);
      for (const table of LIBRARY_TABLES.map(name => `public.${name}`))
        assert.equal(after[table], counts[table], `${table}: no row written`);
    });

    it('Scenario: Given rows in every table of 0004 and in the archives when the project owner turns session_replication_role to replica, as a restore or replication tool does, and deletes, truncates or changes kept rows or demotes Acme’s last administrator then each is still refused and every row stays', async t => {
      const { db } = await archivedProject(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await invite(db, ALICE, acme.id, 'zed');
      await publish(db, BOB, acme.id, report(), { formats: ['md', 'pdf'] });
      const before = await rowCounts(db);
      const asReplica = sql => inReplica(db, sql);
      for (const table of KEPT_TABLES) {
        await assert.rejects(asReplica(`DELETE FROM ${table}`), HARD_DELETE_REFUSED, table);
        await assert.rejects(
          asReplica(`TRUNCATE ${table} CASCADE`),
          HARD_DELETE_REFUSED,
          `truncate ${table}`,
        );
      }
      for (const table of [
        'threatlint_private.events',
        'public.threatlint_report_versions',
        'public.threatlint_findings',
        'public.threatlint_report_files',
      ])
        await assert.rejects(asReplica(`UPDATE ${table} SET org_id = org_id`), APPEND_ONLY, table);
      const texts = await rowsOf(db, 'public.threatlint_report_versions');
      await assert.rejects(
        asReplica("UPDATE public.threatlint_report_versions SET title = 'Changed', summary = ''"),
        APPEND_ONLY,
        'a version’s texts',
      );
      assert.deepEqual(await rowsOf(db, 'public.threatlint_report_versions'), texts);
      await assert.rejects(
        asReplica(
          `UPDATE threatlint_private.memberships SET role = 'viewer'
           WHERE org_id = '${acme.id}' AND github_id = ${ALICE.githubId}`,
        ),
        LAST_ADMIN,
      );
      assert.equal((await membershipOf(db, acme.id, ALICE)).role, 'administrator');
      assert.deepEqual(await rowCounts(db), before);
    });

    it('Scenario: Given Alice published a report in two versions in Acme and Bob one when her Supabase user is deleted then the deletion succeeds, her person, membership, report and versions stay, with user_id and every version of hers with uploader_id set null and nothing else of a version changed, Bob’s version keeps his, and no row of 0004 is deleted', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const published = report();
      await publish(db, ALICE, acme.id, published);
      await publish(db, ALICE, acme.id, { ...published, version: nextVersion() });
      const bobs = report();
      await publish(db, BOB, acme.id, bobs);
      const versions = id =>
        all(
          db,
          `SELECT uploader_id::text AS uploader, (to_jsonb(v) - 'uploader_id')::text AS rest
           FROM public.threatlint_report_versions v
           WHERE org_id = $1 AND report_id = $2 ORDER BY version`,
          [acme.id, id],
        );
      const kept = await versions(published.id);
      assert.deepEqual(
        kept.map(row => row.uploader),
        [ALICE.userId, ALICE.userId],
      );
      const his = await versions(bobs.id);
      assert.deepEqual(
        his.map(row => row.uploader),
        [BOB.userId],
      );
      const reportBefore = await rowsOf(db, 'public.threatlint_reports');
      const before = await rowCounts(db);
      assert.equal(
        (await db.query('DELETE FROM auth.users WHERE id = $1', [ALICE.userId])).rowCount,
        1,
      );
      assert.deepEqual(await rowCounts(db), before);
      assert.equal((await peopleRow(db, ALICE)).user_id, null);
      assert.deepEqual(
        await versions(published.id),
        kept.map(row => ({ ...row, uploader: null })),
      );
      assert.deepEqual(await versions(bobs.id), his);
      assert.deepEqual(await rowsOf(db, 'public.threatlint_reports'), reportBefore);
      assert.ok(await membershipOf(db, acme.id, ALICE));
      assert.equal((await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} })).total, 2);
      assert.equal(
        (await desk(db, BOB, 'get_report', { p_org: acme.id, p_id: published.id })).report.title,
        published.title,
      );
    });

    it('Scenario: Given Alice published a version in Acme when the project owner sets its uploader_id null while her Supabase user exists, or sets it to another user, then each is refused append_only, also with session_replication_role = replica; once her user row is gone with the key’s action not run (removed under replica) uploader_id null with another column changed, or another user, is still refused append_only, also under replica, while uploader_id null alone, the update the key makes, is let through and changes nothing else', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report({ conversionNote: 'Converted from SARIF.' });
      await publish(db, ALICE, acme.id, published);
      const where = `WHERE org_id = '${acme.id}' AND report_id = '${published.id}'`;
      const row = async () =>
        (
          await one(
            db,
            `SELECT to_jsonb(v) AS row FROM public.threatlint_report_versions v ${where}`,
          )
        ).row;
      const kept = await row();
      assert.equal(kept.uploader_id, ALICE.userId);
      const set = 'UPDATE public.threatlint_report_versions SET';
      /** Each of statements is refused append_only, as the owner runs it and under replica. */
      const refused = async (statements, what) => {
        for (const sql of statements) {
          await assert.rejects(db.query(sql), APPEND_ONLY, `${what}: ${sql}`);
          await assert.rejects(inReplica(db, sql), APPEND_ONLY, `${what}, replica: ${sql}`);
        }
        assert.deepEqual(await row(), kept, what);
      };
      await refused(
        [
          `${set} uploader_id = NULL ${where}`,
          `${set} uploader_id = '${BOB.userId}' ${where}`,
          `${set} uploader_id = NULL, title = 'Changed' ${where}`,
        ],
        'while her user exists',
      );

      // Under replica a foreign key's action does not run: her user row goes, the version still names
      // her, and no other row of 0004 changes.
      const counts = await rowCounts(db);
      await inReplica(db, `DELETE FROM auth.users WHERE id = '${ALICE.userId}'`);
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM auth.users WHERE id = $1', [ALICE.userId]))
          .n,
        0,
      );
      assert.deepEqual(await row(), kept, 'the key’s action did not run');
      await refused(
        [
          `${set} uploader_id = NULL, title = 'Changed' ${where}`,
          `${set} uploader_id = NULL, summary = '' ${where}`,
          `${set} uploader_id = NULL, conversion_note = '' ${where}`,
          `${set} uploader_id = NULL, local = NULL ${where}`,
          `${set} uploader_id = NULL, published_at = published_at + 1 ${where}`,
          `${set} uploader_id = '${BOB.userId}' ${where}`,
        ],
        'once her user is gone',
      );
      assert.equal((await db.query(`${set} uploader_id = NULL ${where}`)).rowCount, 1);
      assert.deepEqual(await row(), { ...kept, uploader_id: null });
      assert.deepEqual(await rowCounts(db), counts);
      // A null uploader stays null: setting it again to a user is a change of what was recorded.
      await assert.rejects(db.query(`${set} uploader_id = '${BOB.userId}' ${where}`), APPEND_ONLY);
      assert.deepEqual(await row(), { ...kept, uploader_id: null });
    });

    it('Scenario: Given Alice’s user row is gone with the key’s action not run when the project owner sets her version’s uploader_id null together with a number of its local or quality record written in another form of the same value (1700000000000 as 1700000000000.000, 1 as 1.0) then it is refused append_only, also under replica, and the version’s text stays as it was published', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report();
      await upload(db, ALICE, acme.id, published);
      const args = publishArguments(acme.id, published);
      args.p_report.quality = { status: 'ok', issues: [], score: 1 };
      assert.equal((await desk(db, ALICE, 'publish_report', args)).status, 'published');
      const where = `WHERE org_id = '${acme.id}' AND report_id = '${published.id}'`;
      const text = async () =>
        (
          await one(
            db,
            `SELECT to_jsonb(v)::text AS row FROM public.threatlint_report_versions v ${where}`,
          )
        ).row;
      const kept = await text();
      assert.match(kept, /"timestamp": 1700000000000[,}]/);
      assert.match(kept, /"score": 1[,}]/);
      await inReplica(db, `DELETE FROM auth.users WHERE id = '${ALICE.userId}'`);
      const set = 'UPDATE public.threatlint_report_versions SET uploader_id = NULL,';
      for (const sql of [
        `${set} local = jsonb_set(local, '{timestamp}', '1700000000000.000') ${where}`,
        `${set} quality = jsonb_set(quality, '{score}', '1.0') ${where}`,
      ]) {
        await assert.rejects(db.query(sql), APPEND_ONLY, sql);
        await assert.rejects(inReplica(db, sql), APPEND_ONLY, `replica: ${sql}`);
        assert.equal(await text(), kept, sql);
      }
    });
  });

  describe('Rule: the library tables are in third normal form, and the answers keep 0001’s shapes', () => {
    it('Scenario: Given 0004 when the library and private tables are read then a report holds no count, copy or text of its versions and no published_at (its earliest version’s), a version no count or copy of its report, the finding ranks are gone, severity_rank and finding_id_key are immutable functions, and no table of 0004’s own holds JSON', async t => {
      const db = await project(t, []);
      const columnsOf = async table =>
        (
          await all(
            db,
            `SELECT attname, format_type(atttypid, atttypmod) AS type FROM pg_attribute
             WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped`,
            [table],
          )
        ).map(row => [row.attname, row.type]);
      const reports = (await columnsOf('public.threatlint_reports')).map(([name]) => name);
      for (const removed of [
        'formats',
        'has_pdf',
        'has_docx',
        'finding_count',
        'severity_counts',
        'bytes',
        'artifacts',
        'owner_id',
        // What a version says is its row's, and published_at is its earliest version's (§5).
        'published_at',
        'uploader_id',
        'origin',
        'agent_id',
        'label',
        'title',
        'source_kind',
        'source_label',
        'workspace',
        'created_at',
        'summary',
        'quality',
        'conversion_note',
        'upload',
        'local',
      ])
        assert.ok(!reports.includes(removed), `threatlint_reports.${removed}`);
      // A version's owner, counts, files and tombstone are its report's or other rows'.
      const versions = (await columnsOf('public.threatlint_report_versions')).map(([name]) => name);
      for (const removed of [
        'owner_id',
        'owner_github_id',
        'formats',
        'has_pdf',
        'has_docx',
        'finding_count',
        'severity_counts',
        'bytes',
        'artifacts',
        'updated_at',
        'deleted_at',
        'deleted_by',
      ])
        assert.ok(!versions.includes(removed), `threatlint_report_versions.${removed}`);
      // A finding's owner and time are its report's (§5): not copied into its row.
      const findings = (await columnsOf('public.threatlint_findings')).map(([name]) => name);
      for (const removed of ['severity_rank', 'id_key', 'owner_id', 'created_at'])
        assert.ok(!findings.includes(removed), `threatlint_findings.${removed}`);
      const files = (await columnsOf('public.threatlint_report_files')).map(([name]) => name);
      for (const column of ['org_id', 'report_id', 'version', 'format', 'sha256', 'size'])
        assert.ok(files.includes(column), `threatlint_report_files.${column}`);
      for (const signature of [
        'threatlint_private.severity_rank(text)',
        'threatlint_private.finding_id_key(text)',
      ])
        assert.equal(
          (
            await one(db, 'SELECT provolatile FROM pg_proc WHERE oid = to_regprocedure($1)', [
              signature,
            ])
          )?.provolatile,
          'i',
          `${signature} is immutable`,
        );
      for (const table of ORGANIZATION_TABLES)
        for (const [name, type] of await columnsOf(`threatlint_private.${table}`))
          assert.ok(!/^jsonb?$/.test(type), `threatlint_private.${table}.${name} is ${type}`);
    });

    it('Scenario: Given Alice published a report with a HIGH and a LOW finding as Markdown and PDF when she republishes it with one CRITICAL finding as Markdown only then the answers carry formats, finding count and severity counts of the current version only, computed from rows, while the earlier version’s row, findings and files stay as rows that members never read', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'viewer');
      const first = report();
      assert.equal(
        (await publish(db, ALICE, acme.id, first, { formats: ['md', 'pdf'] })).status,
        'published',
      );
      const shapes = async () => {
        const got = await desk(db, BOB, 'get_report', { p_org: acme.id, p_id: first.id });
        const listed = (await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} })).items.find(
          item => item.id === first.id,
        );
        return {
          got: {
            version: got.report.version,
            finding_count: got.report.finding_count,
            severity_counts: got.report.severity_counts,
            has_pdf: got.report.has_pdf,
            has_docx: got.report.has_docx,
            formats: got.report.formats,
            findings: got.findings.map(finding => finding.finding_id),
          },
          listed: {
            version: listed.version,
            finding_count: listed.finding_count,
            severity_counts: listed.severity_counts,
            has_pdf: listed.has_pdf,
            has_docx: listed.has_docx,
          },
          findings: (await desk(db, BOB, 'list_findings', { p_org: acme.id, p: {} })).total,
        };
      };
      assert.deepEqual(await shapes(), {
        got: {
          version: first.version,
          finding_count: 2,
          severity_counts: { ...NO_SEVERITIES, HIGH: 1, LOW: 1 },
          has_pdf: true,
          has_docx: false,
          formats: { md: true, pdf: true, docx: false },
          findings: ['AR-001', 'AR-002'],
        },
        listed: {
          version: first.version,
          finding_count: 2,
          severity_counts: { ...NO_SEVERITIES, HIGH: 1, LOW: 1 },
          has_pdf: true,
          has_docx: false,
        },
        findings: 2,
      });

      const second = {
        ...first,
        version: nextVersion(),
        findings: [{ ...first.findings[0], severity: 'CRITICAL' }],
      };
      // 0001's answer: published, with the version it replaced.
      assert.deepEqual(await publish(db, ALICE, acme.id, second), {
        status: 'published',
        id: first.id,
        version: second.version,
        previous_version: first.version,
      });
      assert.deepEqual(await shapes(), {
        got: {
          version: second.version,
          finding_count: 1,
          severity_counts: { ...NO_SEVERITIES, CRITICAL: 1 },
          has_pdf: false,
          has_docx: false,
          formats: { md: true, pdf: false, docx: false },
          findings: ['AR-001'],
        },
        listed: {
          version: second.version,
          finding_count: 1,
          severity_counts: { ...NO_SEVERITIES, CRITICAL: 1 },
          has_pdf: false,
          has_docx: false,
        },
        findings: 1,
      });
      // The earlier version stays as rows.
      assert.deepEqual(
        (
          await all(
            db,
            `SELECT version FROM public.threatlint_report_versions
             WHERE org_id = $1 AND report_id = $2`,
            [acme.id, first.id],
          )
        )
          .map(row => row.version)
          .sort(),
        [first.version, second.version].sort(),
      );
      const kept = await all(
        db,
        `SELECT version, count(*)::int AS n FROM public.threatlint_findings
         WHERE org_id = $1 AND report_id = $2 GROUP BY version ORDER BY version`,
        [acme.id, first.id],
      );
      assert.deepEqual(Object.fromEntries(kept.map(row => [row.version, row.n])), {
        [first.version]: 2,
        [second.version]: 1,
      });
      const files = await all(
        db,
        `SELECT version, format FROM public.threatlint_report_files
         WHERE org_id = $1 AND report_id = $2 ORDER BY version, format`,
        [acme.id, first.id],
      );
      assert.deepEqual(
        files
          .map(row => `${row.version === first.version ? 'first' : 'second'}.${row.format}`)
          .sort(),
        ['first.md', 'first.pdf', 'second.md'],
      );
      // Members read the current version's rows only, also through row level security.
      for (const person of [ALICE, BOB]) {
        const read = async table =>
          (
            await runAs(
              db,
              personRole(person),
              `SELECT version FROM public.${table} WHERE report_id = $1`,
              [first.id],
            )
          ).rows.map(row => row.version);
        assert.deepEqual(await read('threatlint_report_versions'), [second.version], person.login);
        assert.deepEqual(await read('threatlint_findings'), [second.version], person.login);
        assert.deepEqual(await read('threatlint_report_files'), [second.version], person.login);
      }
      assert.equal(
        (await desk(db, ALICE, 'my_versions', { p_org: acme.id }))[first.id],
        second.version,
      );
    });

    it('Scenario: Given Alice published a report as Markdown and PDF whose finding holds 36000 bytes under a person byte quota of 40000 when she republishes it as Markdown with short findings then only the current version’s bytes count toward her quota, computed from rows, and deleting it answers the current version’s formats while both versions’ findings and files stay as rows', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      await configure(db, { person_byte_quota: 40000 });
      const first = report();
      const long = { ...first, findings: [{ ...first.findings[0], body: 'x'.repeat(36000) }] };
      assert.equal(
        (await publish(db, ALICE, acme.id, long, { formats: ['md', 'pdf'] })).status,
        'published',
      );
      // A report of some 7 KB more would take her past 40000 bytes while the long version is current.
      const other = report();
      const next = { ...other, findings: [{ ...other.findings[0], body: 'y'.repeat(6000) }] };
      await assert.rejects(publish(db, ALICE, acme.id, next), quota('ownerBytes'));

      const second = { ...first, version: nextVersion() };
      assert.deepEqual(await publish(db, ALICE, acme.id, second), {
        status: 'published',
        id: first.id,
        version: second.version,
        previous_version: first.version,
      });
      // The long version's finding stays as a row and no longer counts.
      assert.equal((await publish(db, ALICE, acme.id, next, { files: false })).status, 'published');

      // Deleting answers the files of the current version (to remove from the bucket) and keeps
      // every version's findings and files as rows.
      const deleted = await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: first.id });
      assert.deepEqual(deleted, {
        id: first.id,
        version: second.version,
        formats: { md: true, pdf: false, docx: false },
      });
      const findings = await all(
        db,
        `SELECT version, count(*)::int AS n FROM public.threatlint_findings
         WHERE org_id = $1 AND report_id = $2 GROUP BY version`,
        [acme.id, first.id],
      );
      assert.deepEqual(Object.fromEntries(findings.map(row => [row.version, row.n])), {
        [first.version]: 1,
        [second.version]: 2,
      });
      const files = await all(
        db,
        `SELECT version, format FROM public.threatlint_report_files
         WHERE org_id = $1 AND report_id = $2`,
        [acme.id, first.id],
      );
      assert.deepEqual(
        files
          .map(row => `${row.version === first.version ? 'first' : 'second'}.${row.format}`)
          .sort(),
        ['first.md', 'first.pdf', 'second.md'],
      );
    });

    it('Scenario: Given Alice published version A of a report, then B, then A again when Bob reads Acme and Alice deletes it then get, list, findings and facets answer with 0001’s keys and the current version’s texts, published_at is A’s first publish while updated_at is the last publish, and the deletion answers 0001’s shape and keeps updated_at', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'viewer');
      const a = report();
      await publish(db, ALICE, acme.id, a, { formats: ['md', 'pdf'] });
      await delay(20);
      const b = { ...a, version: nextVersion(), title: 'Checkout service review, second pass' };
      await publish(db, ALICE, acme.id, b);
      const publishedAt = async version =>
        Number(
          (
            await one(
              db,
              `SELECT published_at::text AS at FROM public.threatlint_report_versions
               WHERE org_id = $1 AND report_id = $2 AND version = $3`,
              [acme.id, a.id, version],
            )
          ).at,
        );
      const updatedAt = async () =>
        Number(
          (
            await one(
              db,
              `SELECT updated_at::text AS at FROM public.threatlint_reports
               WHERE org_id = $1 AND id = $2`,
              [acme.id, a.id],
            )
          ).at,
        );
      const first = await publishedAt(a.version);
      const last = await publishedAt(b.version);
      assert.ok(last > first, 'B was published after A');
      assert.equal(await updatedAt(), last, 'B became current when it was published');
      const has = (value, expected, what) =>
        assert.deepEqual(
          expected.filter(key => !Object.hasOwn(value, key)),
          [],
          `${what} carries 0001’s keys`,
        );
      /** What Bob reads of the report: its answers' keys checked, its times and texts. */
      const read = async () => {
        const got = await desk(db, BOB, 'get_report', { p_org: acme.id, p_id: a.id });
        assert.deepEqual(keys(got), ['findings', 'report']);
        has(got.report, LIBRARY_ANSWER_KEYS.report, 'get_report.report');
        for (const finding of got.findings)
          has(finding, LIBRARY_ANSWER_KEYS.finding, 'get_report.findings[]');
        const list = await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} });
        assert.deepEqual(keys(list), ['items', 'total']);
        has(list.items[0], LIBRARY_ANSWER_KEYS.listed, 'list_reports.items[]');
        const findings = await desk(db, BOB, 'list_findings', { p_org: acme.id, p: {} });
        assert.deepEqual(keys(findings), ['items', 'total']);
        for (const item of findings.items)
          has(item, LIBRARY_ANSWER_KEYS.listedFinding, 'list_findings.items[]');
        const facets = await desk(db, BOB, 'facets', { p_org: acme.id });
        assert.deepEqual(keys(facets), ['findings', 'reports']);
        for (const row of facets.reports)
          has(row, LIBRARY_ANSWER_KEYS.reportFacet, 'facets.reports');
        for (const row of facets.findings)
          has(row, LIBRARY_ANSWER_KEYS.findingFacet, 'facets.findings');
        return {
          version: got.report.version,
          published: Number(got.report.published_at),
          updated: Number(got.report.updated_at),
          titles: [got.report.title, list.items[0].title, findings.items[0].report_title],
          formats: got.report.formats,
          reports: list.total,
          findings: findings.total,
          facets: facets.reports.reduce((total, row) => total + Number(row.count), 0),
        };
      };
      assert.deepEqual(await read(), {
        version: b.version,
        published: first,
        updated: last,
        titles: [b.title, b.title, b.title],
        formats: { md: true, pdf: false, docx: false },
        reports: 1,
        findings: 2,
        facets: 1,
      });
      assert.deepEqual(await desk(db, ALICE, 'my_versions', { p_org: acme.id }), {
        [a.id]: b.version,
      });

      // A again: its first publish is still the report's, and the last publish moves.
      await delay(20);
      await publish(db, ALICE, acme.id, a, { formats: ['md', 'pdf'], files: false });
      const current = await updatedAt();
      assert.ok(current > last, 'the last publish moved');
      assert.deepEqual(await read(), {
        version: a.version,
        published: first,
        updated: current,
        titles: [a.title, a.title, a.title],
        formats: { md: true, pdf: true, docx: false },
        reports: 1,
        findings: 2,
        facets: 1,
      });

      // Deleting answers the files of the current version and keeps the time of its last publish.
      await delay(20);
      assert.deepEqual(await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: a.id }), {
        id: a.id,
        version: a.version,
        formats: { md: true, pdf: true, docx: false },
      });
      assert.equal(await updatedAt(), current);
      assert.deepEqual(await desk(db, ALICE, 'my_versions', { p_org: acme.id }), {
        [a.id]: 'deleted',
      });
      assert.equal(await desk(db, BOB, 'get_report', { p_org: acme.id, p_id: a.id }), null);
      assert.deepEqual(await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} }), {
        total: 0,
        items: [],
      });
      assert.equal((await desk(db, BOB, 'list_findings', { p_org: acme.id, p: {} })).total, 0);
      assert.deepEqual(await desk(db, BOB, 'facets', { p_org: acme.id }), {
        reports: [],
        findings: [],
      });
    });

    it('Scenario: Given Bob accepted Acme and opened it when he opens it again then his membership keeps when he first opened it, and each open is an event', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const openedAt = async () =>
        (
          await one(
            db,
            `SELECT opened_at::text AS at FROM threatlint_private.memberships
             WHERE org_id = $1 AND github_id = $2 AND ended_at IS NULL`,
            [acme.id, BOB.githubId],
          )
        ).at;
      await desk(db, BOB, 'open_organization', { p_org: acme.id });
      const first = await openedAt();
      assert.ok(first, 'opened_at');
      await delay(20);
      await desk(db, BOB, 'open_organization', { p_org: acme.id });
      assert.equal(await openedAt(), first);
      assert.equal(
        (
          await one(
            db,
            `SELECT count(*)::int AS n FROM threatlint_private.events
             WHERE kind = 'organization_opened' AND org_id = $1 AND actor = $2`,
            [acme.id, BOB.githubId],
          )
        ).n,
        2,
      );
    });

    it('Scenario: Given octocat was bound in Acme by Alice’s invitation when his membership and the answers are read then the membership names the invitation and no adder of its own, the answers name Alice as the invitation’s inviter, and the project owner cannot point a membership of Acme at an invitation of Globex', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await organization(db, BOB, 'Globex');
      await invite(db, ALICE, acme.id, 'octocat', 'viewer');
      await invite(db, BOB, globex.id, 'dave', 'viewer');
      const [elsewhere] = await invitationsOf(db, globex.id);
      await signInAgain(db, OCTOCAT);
      const entry = entryOf(await signIn(db, OCTOCAT), acme.id);
      assert.equal(number(entry?.addedBy?.githubId), String(ALICE.githubId));
      const bound = await membershipOf(db, acme.id, OCTOCAT);
      assert.deepEqual([bound.via, bound.added_by], ['github_login', null]);
      assert.equal(
        (await invitationRow(db, bound.invitation_id)).invited_by,
        String(ALICE.githubId),
      );
      // Unaccepted, he is listed by the login the administrator chose (§6).
      const listed = (await desk(db, ALICE, 'members', { p_org: acme.id })).members.find(
        member => member.login === 'octocat',
      );
      assert.equal(number(listed?.addedBy?.githubId), String(ALICE.githubId));
      await signIn(db, DAVE);
      await assert.rejects(
        db.query(
          `INSERT INTO threatlint_private.memberships (org_id, github_id, role, via, invitation_id)
           VALUES ($1, $2, 'viewer', 'github_login', $3::uuid)`,
          [acme.id, DAVE.githubId, elsewhere.id],
        ),
        error => error.code === '23503',
      );
      assert.equal(await membershipOf(db, acme.id, DAVE), null);
    });

    it('Scenario: Given a person byte quota of exactly the Markdown file’s size plus the report’s text bytes as library-model.cjs reportTextBytes counts them when Alice publishes that report then it is published, and under a quota one byte less it is refused ownerBytes', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report();
      const bytes = DEFAULT_SIZE + model.reportTextBytes(model.normalizePublishedReport(published));
      await configure(db, { person_byte_quota: bytes - 1 });
      await assert.rejects(publish(db, ALICE, acme.id, published), quota('ownerBytes'));
      await configure(db, { person_byte_quota: bytes });
      assert.equal(
        (await publish(db, ALICE, acme.id, published, { files: false })).status,
        'published',
      );
    });
  });

  describe('Rule: a report is its organization’s, whoever published it, and what a person keeps is bounded', () => {
    it('Scenario: Given Bob and Carol published in Acme when he leaves and she is removed and pinned again then neither lists nor deletes what they published there, as for Dave, never a member; the reports stay Acme’s, and once it is deleted all are not_member', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'analyst');
      const [his, gone, hers] = [report(), report(), report()];
      await publish(db, BOB, acme.id, his);
      await publish(db, BOB, acme.id, gone);
      await publish(db, CAROL, acme.id, hers);
      await desk(db, BOB, 'delete_report', { p_org: acme.id, p_id: gone.id });
      assert.deepEqual(await desk(db, BOB, 'my_versions', { p_org: acme.id }), {
        [his.id]: his.version,
        [gone.id]: 'deleted',
      });
      await desk(db, BOB, 'leave_organization', { p_org: acme.id });
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: CAROL.githubId });
      await pin(db, ALICE, acme.id, CAROL, 'analyst');
      await signIn(db, DAVE);
      const refusals = async expected => {
        for (const [person, refused] of expected)
          for (const [name, args] of memberCalls(libraryCalls(acme.id, his.id)))
            await assert.rejects(desk(db, person, name, args), refused, `${person.login} ${name}`);
      };
      const counts = await rowCounts(db);
      await refusals([
        [BOB, NOT_MEMBER],
        [CAROL, NOT_ACCEPTED],
        [DAVE, NOT_MEMBER],
      ]);
      assert.deepEqual(await rowCounts(db), counts, 'no refusal is recorded');
      const list = await desk(db, ALICE, 'list_reports', { p_org: acme.id, p: {} });
      assert.deepEqual(list.items.map(item => item.id).sort(), [his.id, hers.id].sort());
      assert.equal(
        (await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: his.id })).id,
        his.id,
      );
      await desk(db, ALICE, 'delete_organization', { p_org: acme.id });
      await refusals([
        [BOB, NOT_MEMBER],
        [CAROL, NOT_MEMBER],
        [DAVE, NOT_MEMBER],
      ]);
    });

    it('Scenario: Given a person report quota of 1 when Alice has published and deleted ten reports across Acme and Globex then her next report is refused ownerRows, as her deleted reports count toward ten times the quota, until the quota is raised', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await configure(db, { person_report_quota: 1 });
      for (let n = 0; n < 10; n++) {
        const orgId = n % 2 ? globex.id : acme.id;
        const published = report();
        assert.equal((await publish(db, ALICE, orgId, published)).status, 'published', `${n}`);
        await desk(db, ALICE, 'delete_report', { p_org: orgId, p_id: published.id });
      }
      assert.equal(
        (
          await one(
            db,
            `SELECT count(*)::int AS n FROM public.threatlint_reports
             WHERE owner_github_id = $1 AND deleted_at IS NOT NULL`,
            [ALICE.githubId],
          )
        ).n,
        10,
      );
      const next = report();
      await assert.rejects(
        publish(db, ALICE, acme.id, next),
        quotaExplained('ownerRows', '`person_report_quota`'),
      );
      await assert.rejects(
        publish(db, ALICE, globex.id, report()),
        quota('ownerRows'),
        'in every organization',
      );
      await configure(db, { person_report_quota: 2 });
      assert.equal((await publish(db, ALICE, acme.id, next, { files: false })).status, 'published');
    });

    it('Scenario: Given the project owner set person_history_rows, the findings and file rows one person may keep of every version (1000000 unless changed, never negative), to 9 when Alice publishes versions of a report with two findings and a file then the fourth is refused ownerRows and writes nothing until the owner raises it to 12, and a report she deleted still counts toward it in another organization until it is raised again', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      assert.equal(
        (await one(db, 'SELECT person_history_rows::text AS n FROM threatlint_private.settings')).n,
        '1000000',
      );
      await assert.rejects(
        configure(db, { person_history_rows: -1 }),
        error => error.code === '23514',
      );
      await configure(db, { person_history_rows: 9 });
      const base = report();
      assert.equal(base.findings.length, 2);
      for (let n = 0; n < 3; n++)
        assert.equal(
          (await publish(db, ALICE, acme.id, { ...base, version: nextVersion() })).status,
          'published',
          `${3 * (n + 1)} rows`,
        );
      const counts = await rowCounts(db);
      const fourth = { ...base, version: nextVersion() };
      const rows = error => {
        quotaExplained('ownerRows', '`person_history_rows`')(error);
        assert.match(error.message, /findings and files of yours/);
        return true;
      };
      await assert.rejects(publish(db, ALICE, acme.id, fourth), rows);
      assert.deepEqual(await rowCounts(db), counts, 'nothing written');
      await configure(db, { person_history_rows: 12 });
      assert.equal(
        (await publish(db, ALICE, acme.id, fourth, { files: false })).status,
        'published',
      );
      await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: base.id });
      const other = report();
      await assert.rejects(publish(db, ALICE, globex.id, other), rows);
      await configure(db, { person_history_rows: 15 });
      assert.equal(
        (await publish(db, ALICE, globex.id, other, { files: false })).status,
        'published',
      );
    });

    it('Scenario: Given Alice published a report in two versions when she deletes it then only its tombstone (deleted_at, deleted_by) changes: every version’s texts, findings and files stay as they were published, and so does the time of its last publish', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const first = report({ conversionNote: 'Converted from SARIF.' });
      await publish(db, ALICE, acme.id, first, { formats: ['md', 'pdf'] });
      const second = { ...first, version: nextVersion(), title: 'Checkout service review, again' };
      await publish(db, ALICE, acme.id, second);
      const rowsOfReport = table =>
        rowsOf(
          db,
          `(SELECT * FROM public.${table} WHERE org_id = '${acme.id}' AND report_id = '${first.id}')`,
        );
      const kept = async () => ({
        report: (
          await one(
            db,
            `SELECT to_jsonb(r) - 'deleted_at' - 'deleted_by' AS row FROM public.threatlint_reports r
             WHERE org_id = $1 AND id = $2`,
            [acme.id, first.id],
          )
        ).row,
        versions: await rowsOfReport('threatlint_report_versions'),
        findings: await rowsOfReport('threatlint_findings'),
        files: await rowsOfReport('threatlint_report_files'),
      });
      const published = await kept();
      assert.deepEqual(
        [published.versions.length, published.findings.length, published.files.length],
        [2, 4, 3],
      );
      const counts = await rowCounts(db);
      await delay(20);
      await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: first.id });
      assert.deepEqual(await kept(), published);
      assert.deepEqual(
        await one(
          db,
          `SELECT deleted_at IS NOT NULL AS deleted, deleted_by::text AS by
           FROM public.threatlint_reports WHERE org_id = $1 AND id = $2`,
          [acme.id, first.id],
        ),
        { deleted: true, by: String(ALICE.githubId) },
      );
      const after = await rowCounts(db);
      for (const table of LIBRARY_TABLES.map(name => `public.${name}`))
        assert.equal(after[table], counts[table], `${table}: no row added`);
    });

    it('Scenario: Given a person byte quota of 20000 when Alice publishes version after version of one report whose finding holds 19000 bytes of text that does not compress then the eleventh is refused ownerRows, as every version’s texts and findings count toward ten times the quota at their stored size, while a version without findings, whose texts still fit, and an earlier version exactly as it was still publish; with Acme’s own byte quota of 20000 its next such version is refused scopeRows, and Globex takes one', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await configure(db, { person_byte_quota: 20000 });
      const base = report();
      const large = () => ({
        ...base,
        version: nextVersion(),
        findings: [{ ...base.findings[0], body: noise(19000) }],
      });
      const versions = [];
      for (let n = 0; n < 10; n++) {
        const published = large();
        assert.equal((await publish(db, ALICE, acme.id, published)).status, 'published', `${n}`);
        versions.push(published);
      }
      // Each version's texts and finding take about 19600 bytes as stored: ten fit the 200000, and
      // an eleventh would take them past.
      const kept = await storedBytes(db, { owner: ALICE });
      assert.ok(kept <= 200000 && kept > 190000, `${kept}`);
      const eleventh = large();
      assert.ok(kept + (await storedBytesOf(db, ALICE, acme.id, eleventh)) > 200000);
      await assert.rejects(publish(db, ALICE, acme.id, eleventh), quota('ownerRows'));
      // A version without findings adds its texts, which still fit.
      const empty = { ...base, version: nextVersion(), findings: [] };
      assert.ok(kept + (await storedBytesOf(db, ALICE, acme.id, empty)) <= 200000);
      assert.equal((await publish(db, ALICE, acme.id, empty)).status, 'published');
      assert.equal(
        (await publish(db, ALICE, acme.id, versions[0], { files: false })).status,
        'published',
        'an earlier version adds no rows',
      );

      await configure(db, { person_byte_quota: 2 * GIB });
      await db.query(
        'UPDATE threatlint_private.organizations SET byte_quota = 20000 WHERE id = $1',
        [acme.id],
      );
      await assert.rejects(publish(db, ALICE, acme.id, large()), quota('scopeRows'));
      assert.equal(
        (await publish(db, ALICE, globex.id, { ...large(), id: report().id })).status,
        'published',
      );
    });

    it('Scenario: Given a person byte quota of 2000 when Alice publishes versions without findings, of a report in Acme she then deletes and of one in Globex, whose texts as stored (every text and jsonb column of the versions, at pg_column_size) take up to exactly ten times the quota then the version that reaches it is published, one byte more is refused ownerRows and writes nothing, any new version after it is refused in either organization, and an earlier version exactly as it was still publishes, as its texts counted when it was first published', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      // Ten times the quota: 20000 bytes of the texts of every version of hers, live or deleted, in
      // every organization, as stored. A current version (its texts and its 90-byte file, as
      // library-model.cjs counts them) fits the quota itself.
      await configure(db, { person_byte_quota: 2000 });
      const deleted = report();
      for (let n = 0; n < 5; n++)
        assert.equal(
          (
            await publish(
              db,
              ALICE,
              acme.id,
              await versionOfStoredBytes(db, ALICE, acme.id, deleted, 1800),
            )
          ).status,
          'published',
          `Acme ${n}`,
        );
      await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: deleted.id });
      const live = report();
      const earlier = [];
      for (let n = 0; n < 5; n++) {
        const version = await versionOfStoredBytes(db, ALICE, globex.id, live, 1800);
        assert.equal(
          (await publish(db, ALICE, globex.id, version)).status,
          'published',
          `Globex ${n}`,
        );
        earlier.push(version);
      }
      assert.equal(
        (
          await publish(
            db,
            ALICE,
            globex.id,
            await versionOfStoredBytes(db, ALICE, globex.id, live, 1000),
          )
        ).status,
        'published',
      );
      // 19000 bytes are kept: 1001 more would take them to 20001.
      assert.equal(await storedBytes(db, { owner: ALICE }), 19000);
      const counts = await rowCounts(db);
      await assert.rejects(
        publish(db, ALICE, globex.id, await versionOfStoredBytes(db, ALICE, globex.id, live, 1001)),
        quotaExplained('ownerRows', '`person_byte_quota`', '[Deleted reports]'),
      );
      assert.deepEqual(await rowCounts(db), counts, 'nothing written');
      const last = await versionOfStoredBytes(db, ALICE, globex.id, live, 1000);
      assert.equal((await publish(db, ALICE, globex.id, last)).status, 'published', '20000 bytes');
      // What her versions keep, as stored, is exactly the bound.
      assert.equal(await storedBytes(db, { owner: ALICE }), 20000);

      // Any new version is refused now, of that report or of a new one in either organization.
      const atTheBound = await rowCounts(db);
      const refused = [
        [globex.id, { ...live, version: nextVersion(), findings: [], summary: '' }],
        [acme.id, { ...report(), findings: [] }],
        [globex.id, report()],
      ];
      for (const [orgId, published] of refused)
        await assert.rejects(publish(db, ALICE, orgId, published), quota('ownerRows'), orgId);
      assert.deepEqual(await rowCounts(db), atTheBound, 'nothing written');
      // An earlier version, and the last again, add nothing.
      for (const published of [earlier[0], last])
        assert.equal(
          (await publish(db, ALICE, globex.id, published, { files: false })).status,
          'published',
          'an earlier version adds nothing',
        );

      // The README's fixes: the project owner raises person_byte_quota, which raises the bound, or
      // redacts her deleted report in Acme, which frees what its versions keep.
      await configure(db, { person_byte_quota: 2100 });
      assert.equal(
        (await publish(db, ALICE, globex.id, refused[0][1], { files: false })).status,
        'published',
        'person_byte_quota raised',
      );
      await configure(db, { person_byte_quota: 2000 });
      const next = { ...live, version: nextVersion(), findings: [], summary: '' };
      await assert.rejects(publish(db, ALICE, globex.id, next), quota('ownerRows'));
      await redactAsReadme(db, acme.id, deleted.id);
      assert.ok((await storedBytes(db, { owner: ALICE })) < 19000, 'the redaction frees bytes');
      assert.equal(
        (await publish(db, ALICE, globex.id, next, { files: false })).status,
        'published',
        'the deleted report redacted',
      );
    });

    it('Scenario: Given Acme’s own byte quota of 2000 when Bob, Carol, Dave, octocat and Eve, who each then delete their report, and Alice publish versions without findings there whose texts take 19500 of the 20000 bytes ten times the quota allows, as stored, none of them past the 4000 one member may keep, then Alice’s version of 1000 bytes more is refused scopeRows for the organization and writes nothing, while an earlier version exactly as it was still publishes, and Globex takes that version as a report of its own', async t => {
      const others = [BOB, CAROL, DAVE, OCTOCAT, EVE];
      const db = await project(t, [ALICE, ...others]);
      const acme = await organization(db, ALICE, 'Acme');
      for (const person of others) await join(db, ALICE, acme.id, person, 'analyst');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await db.query(
        'UPDATE threatlint_private.organizations SET byte_quota = 2000 WHERE id = $1',
        [acme.id],
      );
      // Every version there counts, also those of other people's deleted reports.
      const deleted = [];
      for (const person of others) {
        const theirs = report();
        deleted.push(theirs.id);
        for (let n = 0; n < 2; n++)
          assert.equal(
            (
              await publish(
                db,
                person,
                acme.id,
                await versionOfStoredBytes(db, person, acme.id, theirs, 1800),
              )
            ).status,
            'published',
            `${person.login} ${n}`,
          );
        await desk(db, person, 'delete_report', { p_org: acme.id, p_id: theirs.id });
      }
      const alices = report();
      const earlier = [];
      for (let n = 0; n < 2; n++) {
        const version = await versionOfStoredBytes(db, ALICE, acme.id, alices, 750);
        assert.equal(
          (await publish(db, ALICE, acme.id, version)).status,
          'published',
          `Alice ${n}`,
        );
        earlier.push(version);
      }
      // 19500 bytes are kept, 1500 of them Alice's: 1000 more pass the organization's bound only.
      assert.equal(await storedBytes(db, { orgId: acme.id }), 19500);
      const counts = await rowCounts(db);
      const past = await versionOfStoredBytes(db, ALICE, acme.id, alices, 1000);
      await assert.rejects(publish(db, ALICE, acme.id, past), error => {
        quotaExplained('scopeRows', '`byte_quota`', '[Deleted reports]')(error);
        assert.match(error.message, /of this organization's reports/);
        return true;
      });
      assert.deepEqual(await rowCounts(db), counts, 'nothing written');
      assert.equal(
        (await publish(db, ALICE, acme.id, earlier[0], { files: false })).status,
        'published',
        'an earlier version adds nothing',
      );
      assert.equal(
        (await publish(db, ALICE, globex.id, { ...past, id: report().id })).status,
        'published',
        'Globex counts its own',
      );
      // The README's fix: the project owner redacts a deleted report there, which frees what its
      // versions keep.
      await redactAsReadme(db, acme.id, deleted[0]);
      assert.ok((await storedBytes(db, { orgId: acme.id })) < 19500, 'the redaction frees bytes');
      assert.equal(
        (await publish(db, ALICE, acme.id, past, { files: false })).status,
        'published',
        'a deleted report redacted',
      );
    });

    it('Scenario: Given Acme’s own byte quota of 10000, so its versions’ texts may take 100000 bytes as stored, when Bob publishes versions without findings there until he is refused then his versions there may take 20000, a fifth, and no more: one more, also in a new report, is refused scopeRows and writes nothing, while Alice and Carol still publish new reports and versions there, also once Bob’s report is deleted and he is removed', async t => {
      const db = await project(t, [ALICE, BOB, CAROL]);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'analyst');
      await db.query(
        'UPDATE threatlint_private.organizations SET byte_quota = 10000 WHERE id = $1',
        [acme.id],
      );
      const share = error => {
        quotaExplained('scopeRows', '`byte_quota`', '[Deleted reports]')(error);
        assert.match(error.message, /of your reports in this organization/);
        return true;
      };
      const of4000 = async (person, base) => versionOfStoredBytes(db, person, acme.id, base, 4000);
      const bobs = report();
      for (let n = 0; n < 5; n++)
        assert.equal(
          (await publish(db, BOB, acme.id, await of4000(BOB, bobs))).status,
          'published',
          `Bob ${n}`,
        );
      assert.equal(await storedBytes(db, { owner: BOB, orgId: acme.id }), 20000);
      const counts = await rowCounts(db);
      await assert.rejects(publish(db, BOB, acme.id, await of4000(BOB, bobs)), share);
      await assert.rejects(publish(db, BOB, acme.id, { ...report(), findings: [] }), share);
      assert.deepEqual(await rowCounts(db), counts, 'nothing written');
      // The README's fix: the project owner raises Acme's byte quota, and his share with it.
      const raised = await of4000(BOB, bobs);
      await assert.rejects(publish(db, BOB, acme.id, raised), share);
      const byteQuota = value =>
        db.query('UPDATE threatlint_private.organizations SET byte_quota = $1 WHERE id = $2', [
          value,
          acme.id,
        ]);
      await byteQuota(12000);
      assert.equal(
        (await publish(db, BOB, acme.id, raised, { files: false })).status,
        'published',
        'byte_quota raised',
      );
      await byteQuota(10000);

      // Bob's versions hold a fifth of what Acme keeps: the others still publish.
      const alices = report();
      for (let n = 0; n < 2; n++)
        assert.equal(
          (await publish(db, ALICE, acme.id, await of4000(ALICE, alices))).status,
          'published',
          `Alice ${n}`,
        );
      await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: bobs.id });
      await desk(db, ALICE, 'remove_member', { p_org: acme.id, p_github_id: BOB.githubId });
      const carols = report();
      for (let n = 0; n < 2; n++)
        assert.equal(
          (await publish(db, CAROL, acme.id, await of4000(CAROL, carols))).status,
          'published',
          `Carol ${n}`,
        );
    });

    it('Scenario: Given Acme’s own byte quota of 1 MiB when Alice publishes ten versions of a report whose quality notes take about 600 KB as text but compress to a few kilobytes as stored then each is published, as what every version keeps is measured at its stored size, and her versions there take what pg_column_size of every text and jsonb column of the versions says, far under the 2 MiB one member may keep there', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      await db.query('UPDATE threatlint_private.organizations SET byte_quota = $1 WHERE id = $2', [
        MIB,
        acme.id,
      ]);
      const base = report({
        findings: [],
        quality: {
          status: 'needs-review',
          issues: Array.from({ length: 200 }, () => '€'.repeat(1000)),
        },
      });
      const asText = Number(
        (
          await one(db, 'SELECT octet_length($1::jsonb::text) AS bytes', [
            JSON.stringify(model.normalizePublishedReport(base).quality),
          ])
        ).bytes,
      );
      assert.ok(asText > 600000, `${asText}`);
      for (let n = 0; n < 10; n++)
        assert.equal(
          (await publish(db, ALICE, acme.id, { ...base, version: nextVersion() })).status,
          'published',
          `${n}: ${n + 1} versions take ${n + 1} times ${asText} bytes as text`,
        );
      const kept = await storedBytes(db, { owner: ALICE, orgId: acme.id });
      assert.ok(kept < 100000, `${kept}`);
    });

    it('Scenario: Given Bob, an accepted analyst of Acme, owns a live report there when he deletes it while Alice’s removal of him, or his removal and a pin of him again, is not yet committed then his delete waits for her and, once she commits, is refused, and the report stays', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      for (const pinnedAgain of [false, true]) {
        const what = pinnedAgain ? 'removed and pinned again' : 'removed';
        await join(db, ALICE, acme.id, BOB, 'analyst');
        const published = report();
        await publish(db, BOB, acme.id, published);
        const removing = await transaction(db, personRole(ALICE));
        const deleting = await transaction(db, personRole(BOB));
        let answer;
        try {
          const removed = await callIn(removing, 'threatlint_remove_member', {
            p_org: acme.id,
            p_github_id: BOB.githubId,
          });
          assert.equal(removed.error, undefined, removed.error?.message);
          if (pinnedAgain) {
            const pinned = await callIn(removing, 'threatlint_add_member', {
              p_org: acme.id,
              p_github_id: BOB.githubId,
              p_login: BOB.login,
              p_name: BOB.name,
              p_role: 'analyst',
            });
            assert.equal(pinned.error, undefined, pinned.error?.message);
          }
          const pending = callIn(deleting, 'threatlint_delete_report', {
            p_org: acme.id,
            p_id: published.id,
          });
          assert.ok(await waitsForLock(db, deleting.pid), `${what}: the delete waits for Alice`);
          await removing.end(true);
          answer = await pending;
          await deleting.end(!answer.error);
        } finally {
          await removing.end(false).catch(() => {});
          await deleting.end(false).catch(() => {});
        }
        assert.ok(answer.error, what);
        (pinnedAgain ? NOT_ACCEPTED : NOT_MEMBER)(answer.error);
        const left = await desk(db, ALICE, 'get_report', { p_org: acme.id, p_id: published.id });
        assert.equal(left.report.version, published.version, what);
      }
    });

    it('Scenario: Given Alice’s invitation in Acme holds Acme’s row and is not yet committed when Bob publishes a new version there, and then one in Globex, then his first publish takes his publish lock and waits for Acme’s row, his second waits for that lock before it locks Globex’s row, so Alice’s invitation in Globex does not wait, his change of a file is refused at once, and once Alice commits both publishes go through: the publish lock comes before the organization’s row, and nothing waits in a cycle', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await desk(db, ALICE, 'create_organization', {
        p_name: 'Globex',
        p_request: crypto.randomUUID(),
      });
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, globex.id, BOB, 'analyst');
      const first = report();
      const second = report();
      await upload(db, BOB, acme.id, first);
      await upload(db, BOB, globex.id, second);
      const secondFile = objectName(globex.id, second.id, second.version);
      const locks = async (pid, granted) =>
        (
          await all(
            db,
            'SELECT DISTINCT locktype FROM pg_locks WHERE pid = $1 AND granted = $2 ORDER BY 1',
            [pid, granted],
          )
        ).map(row => row.locktype);
      const inviting = await transaction(db, personRole(ALICE));
      const publishing = await transaction(db, personRole(BOB));
      const publishingToo = await transaction(db, personRole(BOB));
      const elsewhere = await transaction(db, personRole(ALICE));
      let answers;
      try {
        const invited = await callIn(inviting, 'threatlint_invite', {
          p_org: acme.id,
          p_login: 'acme-newcomer',
          p_role: 'viewer',
        });
        assert.equal(invited.error, undefined, invited.error?.message);
        const pending = callIn(
          publishing,
          'threatlint_publish_report',
          publishArguments(acme.id, first),
        );
        assert.ok(await waitsForLock(db, publishing.pid), 'his first publish waits for Acme’s row');
        assert.ok((await locks(publishing.pid, true)).includes('advisory'), 'his publish lock');
        assert.ok(!(await locks(publishing.pid, false)).includes('advisory'));
        const pendingToo = callIn(
          publishingToo,
          'threatlint_publish_report',
          publishArguments(globex.id, second),
        );
        assert.ok(await waitsForLock(db, publishingToo.pid), 'his second publish waits');
        assert.deepEqual(await locks(publishingToo.pid, false), ['advisory'], 'for his lock');
        // Globex's row is not held by his second publish: Alice's invitation there answers at once.
        const there = callIn(elsewhere, 'threatlint_invite', {
          p_org: globex.id,
          p_login: 'globex-newcomer',
          p_role: 'viewer',
        });
        assert.equal(await waitsOrAnswers(db, elsewhere.pid, there), 'answered');
        assert.equal((await there).error, undefined);
        await elsewhere.end(true);
        // A change of his file only tries his publish lock, and is refused at once.
        const deleted = await runAs(
          db,
          personRole(BOB),
          'DELETE FROM storage.objects WHERE bucket_id = $1 AND name = $2',
          [BUCKET, secondFile],
        );
        assert.equal(deleted.rowCount, 0, 'his file is not deleted while he publishes');
        await inviting.end(true);
        const answer = await pending;
        await publishing.end(!answer.error);
        const answerToo = await pendingToo;
        await publishingToo.end(!answerToo.error);
        answers = [answer, answerToo];
      } finally {
        for (const request of [inviting, publishing, publishingToo, elsewhere])
          await request.end(false).catch(() => {});
      }
      for (const answer of answers)
        assert.equal(answer.value?.status, 'published', answer.error?.message);
      assert.deepEqual(
        (
          await all(
            db,
            `SELECT r.org_id, r.version FROM public.threatlint_reports r
             WHERE r.owner_github_id = $1 ORDER BY r.org_id = $2 DESC`,
            [BOB.githubId, acme.id],
          )
        ).map(row => [row.org_id, row.version]),
        [
          [acme.id, first.version],
          [globex.id, second.version],
        ],
      );
      assert.equal(
        (
          await one(db, 'SELECT count(*)::int AS n FROM storage.objects WHERE name = $1', [
            secondFile,
          ])
        ).n,
        1,
      );
    });
  });

  describe('Rule: a member sees that something changed, and what the metrics count, without an event', () => {
    const GROUPS = ['decisions', 'library', 'members', 'settings', 'team', 'trackers', 'work'];
    const state = (db, person, orgId) => desk(db, person, 'organization_state', { p_org: orgId });
    /** The answers of a desktop read and of its gateway twin, which must be the same. */
    async function both(db, person, name, args) {
      const answer = await desk(db, person, name, args);
      assert.deepEqual(await gw(db, name, { p_actor: person.githubId, ...args }), answer, name);
      return answer;
    }

    it('Scenario: Given Acme with a viewer when the owner names a minimum version, suspends Acme, or an administrator changes a role then the state, and the sync answer’s entry, say so to every member, and no event is written', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'viewer');
      const before = await lastEvent(db);
      const first = await both(db, BOB, 'organization_state', { p_org: acme.id });
      assert.deepEqual(first, {
        role: 'viewer',
        suspended: false,
        name: 'Acme',
        minimumClient: null,
        // Bob was added and accepted.
        changes: { ...Object.fromEntries(GROUPS.map(name => [name, 0])), members: 2 },
      });
      await configure(db, { minimum_client: '1.4.0' });
      await db.query('UPDATE threatlint_private.organizations SET suspended_at = now()');
      const changed = { ...first, suspended: true, minimumClient: '1.4.0' };
      assert.deepEqual(await both(db, BOB, 'organization_state', { p_org: acme.id }), changed);
      assert.equal((await state(db, ALICE, acme.id)).role, 'administrator');
      assert.equal(await lastEvent(db), before, 'a read writes no event');
      const synced = await signIn(db, BOB);
      assert.equal(synced.minimumClient, '1.4.0');
      assert.equal(entryOf(synced, acme.id).suspended, true);
      await desk(db, ALICE, 'set_role', {
        p_org: acme.id,
        p_github_id: BOB.githubId,
        p_role: 'analyst',
      });
      const last = await state(db, BOB, acme.id);
      assert.deepEqual([last.role, last.changes.members], ['analyst', 3]);
    });

    it('Scenario: Given Acme and Globex when reports are published, sent again, changed back, refused and deleted then the library number of that organization alone grows by one for each change, and for nothing else', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await organization(db, ALICE, 'Globex');
      const library = async orgId => (await state(db, ALICE, orgId)).changes.library;
      const first = report();
      const second = { ...first, version: nextVersion() };
      const send = published => publish(db, ALICE, acme.id, published, { files: false });
      for (const published of [first, second]) await upload(db, ALICE, acme.id, published);
      const remove = () => desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: first.id });
      for (const [what, act, number] of [
        ['published', () => send(first), 1],
        ['sent again', () => send(first), 1],
        ['a new version', () => send(second), 2],
        ['changed back', () => send(first), 3],
        ['refused', () => settle(send(report())), 3],
        ['deleted', remove, 4],
        ['deleted already', remove, 4],
        ['sent after that', () => send(second), 4],
      ]) {
        await act();
        assert.equal(await library(acme.id), number, what);
      }
      assert.equal(await library(globex.id), 0);
      const { changes } = await state(db, ALICE, acme.id);
      assert.deepEqual(keys(changes), GROUPS);
      assert.equal(changes.work, 0);
    });

    it('Scenario: Given Alice’s publish to Acme that is not committed yet when Bob publishes there and she commits, or rolls back, then a member never reads a number before its change is there, and each committed change counts once', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      let expected = 0;
      for (const commits of [true, false]) {
        const [hers, his] = [report(), report()];
        await upload(db, ALICE, acme.id, hers);
        await upload(db, BOB, acme.id, his);
        const [one1, two] = [
          await transaction(db, personRole(ALICE)),
          await transaction(db, personRole(BOB)),
        ];
        try {
          const published = await callIn(
            one1,
            'threatlint_publish_report',
            publishArguments(acme.id, hers),
          );
          assert.equal(published.error, undefined, published.error?.message);
          const pending = callIn(two, 'threatlint_publish_report', publishArguments(acme.id, his));
          assert.ok(await waitsForLock(db, two.pid), 'the last step of the second one waits');
          const seen = await state(db, BOB, acme.id);
          assert.equal(seen.changes.library, expected, 'nothing is committed');
          await one1.end(commits);
          assert.equal((await pending).error, undefined);
          await two.end(true);
        } finally {
          await one1.end(false).catch(() => {});
          await two.end(false).catch(() => {});
        }
        expected += commits ? 2 : 1;
        assert.equal((await state(db, BOB, acme.id)).changes.library, expected);
      }
    });

    it('Scenario: Given reports of two people, an earlier version and a deleted one when a viewer reads what the metrics count then every live report is there with its current version’s facts, and no text, evidence or owner', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const globex = await organization(db, ALICE, 'Globex');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await join(db, ALICE, acme.id, CAROL, 'viewer');
      const [base] = report().findings;
      const old = report({ id: 'a-1' });
      const current = {
        ...old,
        version: nextVersion(),
        sourceKind: 'runtime-scan',
        findings: [
          { ...base, id: 'F-1', evidence: ['src/a.js:3'], severity: 'HIGH', cwe: 'CWE-89' },
          { ...base, id: 'F-2', evidence: [], disposition: 'FALSE POSITIVE' },
          { ...base, id: 'F-3', evidence: [''] },
        ],
      };
      const empty = report({ id: 'b-1', sourceKind: 'security-scan', findings: [] });
      const gone = report({ id: 'c-1' });
      for (const [person, published] of [
        [BOB, old],
        [BOB, current],
        [ALICE, empty],
        [ALICE, gone],
      ])
        await publish(db, person, acme.id, published);
      await publish(db, ALICE, globex.id, report());
      await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: gone.id });
      const list = await both(db, CAROL, 'metric_reports', { p_org: acme.id });
      const listed = published => ({
        id: published.id,
        version: published.version,
        agent_id: published.agentId,
        label: published.label,
        source_kind: published.sourceKind,
        workspace: published.workspace,
        created_at: published.createdAt,
      });
      assert.deepEqual(list, { change: 5, reports: [listed(current), listed(empty)], next: null });
      const asked = [empty, old, current, gone, report(), current].map(({ id, version }) => ({
        id,
        version,
      }));
      const facts = await both(db, CAROL, 'metric_facts', { p_org: acme.id, p_reports: asked });
      const fact = (finding, evidence) => {
        const [kept] = model.normalizePublishedReport({ ...old, findings: [finding] }).findings;
        return {
          finding_id: kept.id,
          title: kept.title,
          severity: kept.severity,
          confidence: kept.confidence,
          disposition: kept.disposition,
          rule: kept.rule,
          cwe: kept.cwe,
          fingerprint: kept.fingerprint,
          has_evidence: evidence,
        };
      };
      const kept = (
        await desk(db, CAROL, 'get_report', { p_org: acme.id, p_id: current.id })
      ).findings.map(finding => finding.evidence.length > 0);
      assert.deepEqual(kept.slice(0, 2), [true, false]);
      assert.deepEqual(facts, {
        reports: [
          { id: 'b-1', version: empty.version, findings: [] },
          {
            id: 'a-1',
            version: current.version,
            findings: current.findings.map((finding, n) => fact(finding, kept[n])),
          },
        ],
        left: [],
      });
    });

    it('Scenario: Given 5001 reports when a member reads their pages then the first has 5000 and names the next, and facts stop before the report that would pass 5000 findings', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const version = 'a'.repeat(24);
      const seeded = await transaction(db, { role: 'postgres' });
      await seeded.client.query(
        `INSERT INTO public.threatlint_reports (org_id, id, owner_github_id, version, updated_at)
         SELECT $1, 'r' || n, $2, $3, 1 FROM generate_series(1, 5001) n`,
        [acme.id, ALICE.githubId, version],
      );
      await seeded.client.query(
        `INSERT INTO public.threatlint_report_versions (org_id, report_id, version, origin, agent_id,
           title, created_at, published_at)
         SELECT $1, 'r' || n, $2, $3, 'appsec-code-reviewer', 'Report', 1, 1
         FROM generate_series(1, 5001) n`,
        [acme.id, version, ORIGIN],
      );
      await seeded.client.query(
        `INSERT INTO public.threatlint_findings (org_id, report_id, version, position, finding_id)
         SELECT $1, r.id, $2, n, 'F-' || n
         FROM (VALUES ('r1', 3000), ('r2', 1999), ('r3', 2), ('r4', 1)) AS r(id, count),
           generate_series(0, r.count - 1) n`,
        [acme.id, version],
      );
      await seeded.end(true);
      const page = p_after => desk(db, ALICE, 'metric_reports', { p_org: acme.id, p_after });
      const first = await page(null);
      const second = await page(first.next);
      assert.deepEqual([first.reports.length, second.reports.length], [5000, 1]);
      assert.equal(first.next, first.reports.at(-1).id);
      assert.equal(second.next, null);
      const ids = [...first.reports, ...second.reports].map(({ id }) => id);
      assert.deepEqual(ids, [...ids].sort(), 'by id, in byte order');
      assert.equal(new Set(ids).size, 5001);
      assert.deepEqual(await page('zzz'), { change: 0, reports: [], next: null });

      const facts = async (...names) => {
        const answer = await desk(db, ALICE, 'metric_facts', {
          p_org: acme.id,
          p_reports: names.map(id => ({ id, version })),
        });
        return [answer.reports.map(({ id, findings }) => [id, findings.length]), answer.left];
      };
      assert.deepEqual(await facts('r1', 'r2', 'r3', 'r4'), [
        [
          ['r1', 3000],
          ['r2', 1999],
        ],
        ['r3', 'r4'],
      ]);
      assert.deepEqual(await facts('r1', 'r2', 'r4'), [
        [
          ['r1', 3000],
          ['r2', 1999],
          ['r4', 1],
        ],
        [],
      ]);
      for (const asked of [
        [],
        {},
        '"r1"',
        null,
        [null],
        ['r1'],
        [{ id: 'r1' }],
        [{ id: 1, version }],
        Array(5001).fill({ id: 'r1', version }),
      ])
        await assert.rejects(
          desk(db, ALICE, 'metric_facts', { p_org: acme.id, p_reports: asked }),
          INVALID,
          JSON.stringify(asked)?.slice(0, 40),
        );
    });
  });

  describe('Rule: the upload caps read counts, which follow every change of the bucket', () => {
    /** Both tables as they are, and as a count of the bucket would write them. */
    const counted = db =>
      one(
        db,
        `SELECT
           (SELECT jsonb_agg(jsonb_build_array(owner_id, org_id, objects, bytes) ORDER BY owner_id, org_id)
            FROM threatlint_private.upload_totals WHERE objects <> 0 OR bytes <> 0) AS totals,
           (SELECT jsonb_agg(jsonb_build_array(hour, shard, bytes) ORDER BY hour, shard)
            FROM threatlint_private.upload_hours
            WHERE bytes <> 0 AND hour > now() - interval '2 days') AS hours`,
      );
    const counts = db =>
      one(
        db,
        `WITH o AS (SELECT owner_id, split_part(name, '/', 1) AS org_id,
             (metadata ->> 'size')::numeric AS size,
             date_trunc('hour', greatest(created_at, updated_at), 'UTC') AS hour,
             hashtext(coalesce(owner_id, '')) & 15 AS shard
           FROM storage.objects WHERE bucket_id = $1 AND name LIKE 'org\\_%/report.%')
         SELECT
           (SELECT jsonb_agg(jsonb_build_array(owner_id, org_id, n, size) ORDER BY owner_id, org_id)
            FROM (SELECT owner_id, org_id, count(*) AS n, sum(size) AS size FROM o
              WHERE owner_id IS NOT NULL GROUP BY 1, 2) x) AS totals,
           (SELECT jsonb_agg(jsonb_build_array(hour, shard, size) ORDER BY hour, shard)
            FROM (SELECT hour, shard, sum(size) AS size FROM o
              WHERE hour > now() - interval '2 days' GROUP BY 1, 2) x) AS hours`,
        [BUCKET],
      );
    const assertCounted = async (db, what) =>
      assert.deepEqual(await counted(db), await counts(db), what);

    it('Scenario: Given files of Alice, Bob and the gateway when files are added, replaced, moved, aged, deleted or rolled back, also many in one statement and in another bucket, then the counts are always those of the bucket', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      const [a, b] = [report(), report()];
      await upload(db, ALICE, acme.id, a);
      await upload(db, BOB, acme.id, b, 'pdf', 5000);
      await assertCounted(db, 'added');
      assert.equal((await counted(db)).totals.length, 2);
      await upload(db, ALICE, acme.id, a, 'md', 70, { upsert: true });
      await assertCounted(db, 'replaced');
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         SELECT $1, 'org_seeded' || n % 3 || '/r' || n || '/' || lpad(n::text, 24, '0') || '/report.md',
           CASE WHEN n % 2 = 0 THEN $2 END, jsonb_build_object('size', n)
         FROM generate_series(1, 50) n`,
        [BUCKET, BOB.userId],
      );
      await db.query("INSERT INTO storage.buckets (id, name) VALUES ('other', 'other')");
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         VALUES ('other', $1, $2, '{"size": 9}'), ($3, 'not-a-report.md', $2, '{"size": 9}')`,
        [objectName(acme.id, a.id, a.version), ALICE.userId, BUCKET],
      );
      await assertCounted(db, 'many at once, other names and another bucket');
      await db.query(
        `UPDATE storage.objects SET owner_id = $1, metadata = '{"size": 11}',
           name = replace(name, 'org_seeded1/', 'org_seeded2/')
         WHERE name LIKE 'org\\_seeded1/%'`,
        [ALICE.userId],
      );
      await assertCounted(db, 'moved, given to another and resized');
      await db.query(
        `UPDATE storage.objects SET created_at = created_at - interval '5 hours',
           updated_at = updated_at - interval '5 hours' WHERE name LIKE 'org\\_seeded2/%'`,
      );
      await assertCounted(db, 'aged');
      const request = await transaction(db, personRole(BOB));
      await request.client.query('DELETE FROM storage.objects WHERE owner_id = $1', [BOB.userId]);
      await request.end(false);
      await assertCounted(db, 'rolled back');
      await db.query("DELETE FROM storage.objects WHERE name LIKE 'org\\_seeded%'");
      await assertCounted(db, 'deleted');
      await db.query('DELETE FROM storage.objects');
      await assertCounted(db, 'empty');
    });

    it('Scenario: Given files that came or went with the triggers off when the owner counts again, or applies 0004 again, then the counts are those of the bucket, and a second time writes nothing', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const kept = report();
      const lost = report();
      for (const published of [kept, lost]) await upload(db, ALICE, acme.id, published);
      const disturb = () =>
        inReplica(
          db,
          `DELETE FROM storage.objects WHERE name LIKE '%/${lost.id}/%';
           INSERT INTO storage.objects (bucket_id, name, owner_id, metadata) VALUES
             ('${BUCKET}', '${objectName(acme.id, report().id, nextVersion())}', '${BOB.userId}', '{"size": 7}')`,
        );
      for (const again of [
        () => db.query('SELECT threatlint_private.recount_uploads()'),
        () => db.migrate('0004'),
      ]) {
        await disturb();
        assert.notDeepEqual(await counted(db), await counts(db));
        await again();
        await assertCounted(db);
        const rows = () =>
          all(db, 'SELECT xmin::text, * FROM threatlint_private.upload_totals ORDER BY 2, 3');
        const written = await rows();
        await again();
        assert.deepEqual(await rows(), written, 'nothing to correct');
      }
    });

    it('Scenario: Given many files of the caller and of others when the caller’s upload is judged then no file of the bucket is read, and at the caller’s cap only those of organizations they left', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');
      await db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata)
         SELECT $1, $2 || '/s' || n || '/' || lpad(n::text, 24, '0') || '/report.md',
           ($3::text[])[1 + n % 2], '{"size": 1}' FROM generate_series(1, 1000) n`,
        [BUCKET, acme.id, [BOB.userId, ALICE.userId]],
      );
      await db.query('UPDATE threatlint_private.organizations SET report_quota = 5000');
      /** may_upload_object's answer for Bob, and the rows of storage.objects it read. */
      const judged = async () => {
        const client = await freshClient(db);
        try {
          await client.query('BEGIN');
          await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
            JSON.stringify(personRole(BOB).claims),
          ]);
          const { rows } = await client.query(
            'SELECT threatlint_private.may_upload_object($1) AS may',
            [objectName(acme.id, report().id, nextVersion())],
          );
          const read = await client.query(
            `SELECT seq_scan + coalesce(idx_scan, 0) AS scans
             FROM pg_stat_xact_user_tables WHERE relid = 'storage.objects'::regclass`,
          );
          return [rows[0].may, Number(read.rows[0].scans)];
        } finally {
          await client.end();
        }
      };
      assert.deepEqual(await judged(), [true, 0]);
      await configure(db, { person_report_quota: 100 });
      assert.equal((await judged())[0], false);
    });

    it('Scenario: Given a role that has the rights Supabase leaves the migration’s role on storage.objects, and does not own it, when it makes these triggers twice then it may, and may not make an index', async t => {
      const db = await project(t);
      const role = `threatlint_test_${crypto.randomBytes(4).toString('hex')}`;
      await db.query(`CREATE ROLE ${role} NOLOGIN BYPASSRLS`);
      const client = await freshClient(db);
      try {
        await db.query(`GRANT USAGE ON SCHEMA storage, threatlint_private TO ${role}`);
        await db.query(`GRANT ALL ON storage.objects TO ${role}`);
        await db.query(`GRANT EXECUTE ON FUNCTION threatlint_private.count_uploads() TO ${role}`);
        const triggers = statements(migrationSql('0004')).filter(sql =>
          /create or replace trigger threatlint_uploads_/.test(sql),
        );
        assert.equal(triggers.length, 3);
        await client.query('BEGIN');
        for (const name of ['added', 'changed', 'removed'])
          await client.query(`DROP TRIGGER threatlint_uploads_${name} ON storage.objects`);
        await client.query(`SET LOCAL ROLE ${role}`);
        for (const sql of [...triggers, ...triggers]) await client.query(sql);
        await client.query('LOCK TABLE storage.objects IN SHARE ROW EXCLUSIVE MODE');
        await assert.rejects(
          client.query('CREATE INDEX ON storage.objects (owner_id)'),
          /must be owner of table objects/,
        );
        await client.query('ROLLBACK');
      } finally {
        await client.end();
        await db.query(`DROP OWNED BY ${role}`);
        await db.query(`DROP ROLE ${role}`);
      }
    });
  });

  describe('Rule: a project that took an earlier 0004 ends as a fresh one, and 0005 ends 0004', () => {
    it('Scenario: Given a project as the first 0004 left it, with a report and a file, when 0004 is applied then its catalog is a fresh project’s, its rows stay, its file is counted, and applied again it changes nothing', async t => {
      const fresh = await catalog(await project(t, []));
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const kept = report();
      await publish(db, ALICE, acme.id, kept);
      const owner = await freshClient(db);
      try {
        await owner.query(`
          SET session_replication_role = replica;
          DROP TRIGGER threatlint_uploads_added ON storage.objects;
          DROP TRIGGER threatlint_uploads_changed ON storage.objects;
          DROP TRIGGER threatlint_uploads_removed ON storage.objects;
          DROP FUNCTION threatlint_private.count_uploads(), threatlint_private.recount_uploads(),
            threatlint_private.record_change(text, text), threatlint_private.cannot_delete_in(bigint, text),
            threatlint_private.created_orgs(bigint),
            threatlint_private.op_organization_state(bigint, text),
            threatlint_private.op_metric_reports(bigint, text, text),
            threatlint_private.op_metric_facts(bigint, text, jsonb),
            public.threatlint_organization_state(text),
            public.threatlint_metric_reports(text, text), public.threatlint_metric_facts(text, jsonb),
            public.threatlint_gw_organization_state(bigint, text),
            public.threatlint_gw_metric_reports(bigint, text, text),
            public.threatlint_gw_metric_facts(bigint, text, jsonb);
          DROP TABLE threatlint_private.organization_changes, threatlint_private.upload_totals,
            threatlint_private.upload_hours;
          ALTER TABLE threatlint_private.settings DROP COLUMN minimum_client;
          ALTER TABLE public.threatlint_report_versions
            DROP CONSTRAINT threatlint_report_versions_source_kind_check,
            ADD CONSTRAINT threatlint_report_versions_source_kind_check CHECK (source_kind IN
              ('agent-review', 'scan-import', 'scanner-review', 'mcp-client-review', 'other'));`);
      } finally {
        await owner.end();
      }
      assert.notDeepEqual(await catalog(db), fresh);
      const before = await contents(db);
      await db.migrate('0004');
      assert.deepEqual(await catalog(db), fresh);
      const after = await contents(db);
      for (const [table, rows] of Object.entries(before))
        if (table !== 'threatlint_private.settings')
          assert.deepEqual(after[table], rows, `${table} is as it was`);
      const [totals] = after['threatlint_private.upload_totals'];
      assert.deepEqual([totals.org_id, totals.objects, totals.bytes], [acme.id, 1, DEFAULT_SIZE]);
      const scan = report({ sourceKind: 'runtime-scan' });
      assert.equal((await publish(db, ALICE, acme.id, scan)).status, 'published');
      const used = await contents(db);
      await db.migrate('0004');
      assert.deepEqual(await contents(db), used);
      assert.deepEqual(await catalog(db), fresh);
    });

    it('Scenario: Given 0005 is recorded when 0004 is applied again then its first statement refuses, naming 0005, and nothing changes', async t => {
      const db = await project(t, []);
      await db.query("INSERT INTO threatlint_private.schema_version (version) VALUES ('0005')");
      const before = [await catalog(db), await contents(db)];
      const refused = error => /migration 0005, which builds on 0004/.test(error.message);
      const [first] = statements(migrationSql('0004'));
      await assert.rejects(db.query(first), refused, 'its first statement');
      await assert.rejects(db.migrate('0004'), refused, 'in one transaction');
      assert.deepEqual([await catalog(db), await contents(db)], before);
    });
  });

  describe('Rule: the API roles reach exactly their wrappers (the closing assertions of 0004)', () => {
    it('Scenario: Given a member when she writes the library or private tables directly then every insert, update and delete is refused before any trigger, as is reading the archives', async t => {
      const db = await project(t);
      const acme = await organization(db, ALICE, 'Acme');
      const published = report();
      await publish(db, ALICE, acme.id, published);
      for (const sql of [
        `INSERT INTO public.threatlint_reports (org_id, id) VALUES ('${acme.id}', 'planted')`,
        `UPDATE public.threatlint_reports SET version = '${'0'.repeat(24)}'`,
        'UPDATE public.threatlint_reports SET deleted_at = NULL',
        'DELETE FROM public.threatlint_reports',
        `INSERT INTO public.threatlint_report_versions (org_id, report_id, version)
         VALUES ('${acme.id}', '${published.id}', '${'0'.repeat(24)}')`,
        `UPDATE public.threatlint_report_versions SET title = 'Changed'`,
        'DELETE FROM public.threatlint_report_versions',
        'DELETE FROM public.threatlint_findings',
        `UPDATE public.threatlint_findings SET title = 'Changed'`,
        'DELETE FROM public.threatlint_report_files',
        'UPDATE public.threatlint_report_files SET size = 1',
        `UPDATE threatlint_private.memberships SET role = 'administrator'`,
        'UPDATE threatlint_private.memberships SET ended_at = now()',
        `INSERT INTO threatlint_private.settings (id) VALUES (false)`,
        'DELETE FROM threatlint_private.memberships',
        `UPDATE threatlint_private.events SET reason = 'changed'`,
        'SELECT * FROM threatlint_private.archive_0001_reports',
      ])
        for (const caller of [personRole(ALICE), ANON_ROLE, GATEWAY_ROLE])
          await assert.rejects(runAs(db, caller, sql), DENIED, `${caller.role}: ${sql}`);
      assert.deepEqual(
        await all(
          db,
          `SELECT r.version, v.title FROM public.threatlint_reports r
             JOIN public.threatlint_report_versions v
               ON v.org_id = r.org_id AND v.report_id = r.id AND v.version = r.version
           WHERE r.id = $1`,
          [published.id],
        ),
        [{ version: published.version, title: published.title }],
      );
    });

    it('Scenario: Given 0004 applied twice when the grants are read then anon executes nothing, authenticated exactly the desktop wrappers and policy helpers, the gateway exactly its wrappers, service_role exactly 0002’s gateway functions, no API role uses threatlint_private or writes a threatlint table, every table of 0004 has both no-delete triggers, no foreign key cascades, and each wrapper takes the contract’s named arguments', async t => {
      const db = await project(t, []);
      await assertGrants(db);
      const rows = await all(
        db,
        `SELECT p.proname AS name, coalesce(p.proargnames[1:p.pronargs], '{}') AS args
         FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.proname LIKE 'threatlint\\_%'
           AND p.proname NOT LIKE 'threatlint\\_gateway\\_%'`,
      );
      const named = Object.fromEntries(rows.map(row => [row.name, row.args]));
      assert.equal(rows.length, Object.keys(named).length, 'one function per name');
      assert.deepEqual(named, { ...DESKTOP, ...GATEWAY });
    });

    it('Scenario: Given a role holding UPDATE with grant option on the findings table granted authenticated UPDATE of one column when 0004 is applied again then its closing assertions fail, changing nothing, and pass once that grant is revoked', async t => {
      const db = await project(t, []);
      const grantor = `threatlint_test_grantor_${crypto.randomBytes(4).toString('hex')}`;
      await db.query(`CREATE ROLE ${grantor} NOLOGIN`);
      /** sql run as the grantor role, in one transaction of its own. */
      const asGrantor = async sql => {
        const client = await db.pool.connect();
        try {
          await client.query('BEGIN');
          await client.query(`SET LOCAL ROLE ${grantor}`);
          await client.query(sql);
          await client.query('COMMIT');
        } catch (error) {
          await client.query('ROLLBACK').catch(() => {});
          throw error;
        } finally {
          client.release();
        }
      };
      try {
        await db.query(
          `GRANT UPDATE ON public.threatlint_findings TO ${grantor} WITH GRANT OPTION`,
        );
        await asGrantor('GRANT UPDATE (title) ON public.threatlint_findings TO authenticated');
        const granted = () =>
          one(
            db,
            `SELECT has_any_column_privilege('authenticated', 'public.threatlint_findings', 'UPDATE')
               AS granted`,
          );
        assert.deepEqual(await granted(), { granted: true });
        await assert.rejects(db.migrate('0004'), /Verification failed/);
        assert.deepEqual(await granted(), { granted: true }, 'the revokes are undone with it');
        await asGrantor('REVOKE UPDATE (title) ON public.threatlint_findings FROM authenticated');
        await db.migrate('0004');
        await assertGrants(db);
      } finally {
        // The role is the cluster's: its grants go first, also when the scenario failed midway.
        await asGrantor(
          'REVOKE UPDATE (title) ON public.threatlint_findings FROM authenticated',
        ).catch(() => {});
        await db.query(`REVOKE ALL ON public.threatlint_findings FROM ${grantor} CASCADE`);
        await db.query(`DROP OWNED BY ${grantor}`);
        await db.query(`DROP ROLE ${grantor}`);
      }
    });
  });
});

// ── The owner's README (deploy/supabase/README.md, section 8) ────────────────

const README = path.join(__dirname, '..', '..', 'deploy', 'supabase', 'README.md');

/**
 * The SQL statements of the owner's README section 8 in its ```sql block that contains marker, as
 * the owner runs them: comments dropped, split at semicolons.
 */
function readmeStatements(marker) {
  const heading = '8. Organizations (migration 0004)';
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

/** The README's redaction of deleted report reportId of orgId, run as the project owner runs it. */
async function redactAsReadme(db, orgId, reportId) {
  const statements = readmeStatements('disable trigger').map(statement =>
    statement.replaceAll('<org_id>', orgId).replaceAll('<report id>', reportId),
  );
  const client = await db.pool.connect();
  try {
    for (const statement of statements) await client.query(statement);
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

/** Every ```sql block of the README's section 8, each as its text. */
function readmeBlocks() {
  const heading = '8. Organizations (migration 0004)';
  const section = fs
    .readFileSync(README, 'utf8')
    .split(/^## /m)
    .find(part => part.startsWith(heading));
  assert.ok(section, `README section ${heading}`);
  return [...section.matchAll(/```sql\n([\s\S]*?)```/g)].map(match => match[1]);
}

/**
 * The rows of the README's Troubleshooting table ({ shows, fix }) whose message, a quoted text in
 * its first column with … for the words that vary, is in message.
 */
function troubleshootingRows(message) {
  const section = fs
    .readFileSync(README, 'utf8')
    .split(/^## /m)
    .find(part => part.startsWith('Troubleshooting'));
  assert.ok(section, 'README Troubleshooting');
  const shown = quoted => {
    let at = 0;
    return quoted
      .split('…')
      .map(part => part.trim())
      .filter(Boolean)
      .every(part => {
        const found = message.indexOf(part, at);
        at = found + part.length;
        return found !== -1;
      });
  };
  return section
    .split('\n')
    .filter(line => /^\| .* \| .* \|$/.test(line) && !line.startsWith('| A member sees'))
    .map(line => {
      const [shows, ...fix] = line.slice(2, -2).split(' | ');
      return { shows, fix: fix.join(' | ') };
    })
    .filter(row => [...row.shows.matchAll(/"([^"]+)"/g)].some(([, quoted]) => shown(quoted)));
}

/**
 * A library_quota_exceeded:<name> refusal that exactly one row of the README's Troubleshooting
 * table explains, whose fix names each of fixes (what frees that bound).
 */
const quotaExplained =
  (name, ...fixes) =>
  error => {
    quota(name)(error);
    const rows = troubleshootingRows(error.message);
    assert.equal(rows.length, 1, `one Troubleshooting row explains: ${error.message}`);
    for (const fix of fixes) assert.ok(rows[0].fix.includes(fix), `${fix} in: ${rows[0].fix}`);
    return true;
  };

describe(
  'Feature: the project owner applies 0004 and manages organizations as the README says',
  { skip: SKIP },
  () => {
    it('Scenario: Given 0001 holding a member, a report with findings and an object in the bucket, 0002 and 0003, when the owner applies 0004 as the README says then nothing needs emptying first: the library is archived, the README’s check answers 0004, applied again (0002 too) it still does, 0001 and 0003 refuse to run again, and section 8 counts step 0’s sign-up and provider rows among what describes the replaced library and names the GitHub provider 0004 needs', async t => {
      const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003'] });
      const seed = await seedLibrary(db);
      // The README has no SQL that empties anything of the library or the organizations.
      for (const block of readmeBlocks())
        assert.doesNotMatch(
          block,
          /^\s*(delete\s+from|truncate(\s+table)?)\s+(only\s+)?(public|threatlint_private|storage)\./im,
          block,
        );
      await db.migrate('0004');
      for (const table of ARCHIVE_TABLES)
        assert.ok(
          (await one(db, `SELECT count(*)::int AS n FROM threatlint_private.${table}`)).n > 0,
          table,
        );
      assert.equal(
        (await one(db, 'SELECT name FROM storage.objects WHERE bucket_id = $1', [BUCKET])).name,
        seed.name,
        'the file stays',
      );
      const [check, ...rest] = readmeStatements('threatlint_private.schema_version');
      assert.deepEqual(rest, []);
      const { rows } = await db.query(check);
      assert.deepEqual(
        rows.map(row => row.version),
        ['0004'],
      );
      assert.ok(rows[0].applied_at, 'applied_at');
      // Applied again, it changes nothing and the check still answers 0004; so does 0002 again.
      const before = await contents(db);
      await db.migrate('0004');
      await db.migrate('0002');
      assert.deepEqual(await contents(db), before);
      assert.deepEqual(
        (await db.query(check)).rows.map(row => row.version),
        ['0004'],
      );
      await assert.rejects(db.migrate('0001'), reappliedOver0004('0001'));
      await assert.rejects(db.migrate('0003'), reappliedOver0004('0003'));
      assert.deepEqual(await contents(db), before);
      await assertGrants(db);

      // Section 8 names the parts of this page that describe the library 0004 replaces, step 0's
      // sign-in rows among them, and says what 0004 needs instead.
      const section = fs
        .readFileSync(README, 'utf8')
        .split(/^## /m)
        .find(part => part.startsWith('8. '));
      assert.match(section, /step 0's \*\*Sign-ups\*\* and \*\*Providers\*\* rows/);
      assert.match(section, /GitHub provider/);
    });

    it('Scenario: Given 0004 and Acme when the owner runs the README’s SQL for the gateway’s login, a setting, Acme’s quotas, suspending it and the events as postgres then each takes effect: the gateway may log in, the setting changes, Acme shows its quotas, a publish to it is refused suspended while members still read, and the events answer the latest first in typed columns', async t => {
      const db = await project(t, [ALICE, BOB]);
      const acme = await organization(db, ALICE, 'Acme');
      assert.equal(acme.slug, 'acme');
      await join(db, ALICE, acme.id, BOB, 'analyst');

      // The gateway's role is the cluster's, shared with other suites: its login is tried and undone.
      const [login, ...others] = readmeStatements('alter role threatlint_gateway');
      assert.deepEqual(others, []);
      const client = await freshClient(db);
      try {
        await client.query('BEGIN');
        await client.query(login);
        const { rows } = await client.query(
          "SELECT rolcanlogin, rolconnlimit FROM pg_roles WHERE rolname = 'threatlint_gateway'",
        );
        assert.deepEqual(rows[0], { rolcanlogin: true, rolconnlimit: 20 });
      } finally {
        await client.query('ROLLBACK').catch(() => {});
        await client.end();
      }

      // What the owner changes in the SQL editor is not recorded (only the functions record events).
      const unrecorded = await lastEvent(db);
      const settings = readmeStatements('update threatlint_private.settings');
      assert.equal(settings.length, 1);
      await db.query(settings[0]);
      assert.equal(
        (await one(db, 'SELECT members_per_org FROM threatlint_private.settings')).members_per_org,
        1000,
      );

      const [quotas, ...rest] = readmeStatements('report_quota = 1000');
      const [suspension, ...more] = readmeStatements('set suspended_at = now()');
      assert.deepEqual([...rest, ...more], []);
      await db.query(quotas);
      assert.equal(
        await lastEvent(db),
        unrecorded,
        'the owner’s settings and quotas are no events',
      );
      let row = await organizationRow(db, acme.id);
      assert.deepEqual(
        { reports: row.report_quota, bytes: String(row.byte_quota), suspended: row.suspended_at },
        { reports: 1000, bytes: String(5 * GIB), suspended: null },
      );
      assert.equal((await publish(db, BOB, acme.id, report())).status, 'published');
      await db.query(suspension);
      row = await organizationRow(db, acme.id);
      assert.ok(row.suspended_at, 'suspended_at');
      const refused = report();
      await assert.rejects(upload(db, BOB, acme.id, refused), DENIED);
      await assert.rejects(publish(db, ALICE, acme.id, refused, { files: false }), SUSPENDED);
      assert.equal((await desk(db, BOB, 'list_reports', { p_org: acme.id, p: {} })).total, 1);
      assert.equal(
        (await gw(db, 'membership', { p_actor: ALICE.githubId, p_org: acme.id })).suspended,
        true,
      );

      const section = fs
        .readFileSync(README, 'utf8')
        .split(/^## /m)
        .find(part => part.startsWith('8. '));
      assert.match(
        section,
        /recorded in `threatlint_private\.events`[^.]*; changes you make in the SQL editor[^.]* are not/,
        'the README says what events record',
      );
      const [events, ...none] = readmeStatements('from threatlint_private.events');
      assert.deepEqual(none, []);
      const recorded = (await db.query(events)).rows;
      assert.ok(recorded.length > 0 && recorded.length <= 50, `${recorded.length} events`);
      assert.deepEqual(keys(recorded[0]), [
        'actor',
        'at',
        'kind',
        'org_id',
        'reason',
        'role',
        'subject_github_id',
      ]);
      const times = recorded.map(event => new Date(event.at).getTime());
      assert.deepEqual(
        times,
        [...times].sort((a, b) => b - a),
        'the latest first',
      );
      assert.ok(
        recorded.some(event => event.kind === 'organization_created' && event.org_id === acme.id),
      );
      assert.ok(
        recorded.some(
          event =>
            event.org_id === acme.id && number(event.subject_github_id) === String(BOB.githubId),
        ),
        'an event about Bob names him',
      );
    });

    it('Scenario: Given a member of the 0001 library who signed in by email and then linked GitHub to that account when they sign in after 0004 then the library refuses them not_signed_in, and once the owner runs the README’s statement removing the other sign-in methods of accounts that have GitHub they sign in as their GitHub account, while an account with no GitHub keeps its own', async t => {
      const { db, seed } = await archivedProject(t, []);
      const member = { userId: seed.userId };
      await addIdentity(db, seed.userId, {
        provider: 'email',
        providerId: seed.userId,
        identityData: { sub: seed.userId, email: 'alice@example.com', email_verified: true },
      });
      await addIdentity(db, seed.userId, {
        provider: 'github',
        providerId: 1000009,
        identityData: {
          sub: '1000009',
          preferred_username: 'alice-gh',
          user_name: 'alice-gh',
          full_name: 'Alice Example',
          email: 'alice@example.com',
          email_verified: true,
        },
      });
      const other = await bareUser(db);
      await addIdentity(db, other.userId, {
        provider: 'email',
        providerId: other.userId,
        identityData: { sub: other.userId, email: 'bob@example.com', email_verified: true },
      });
      await assert.rejects(desk(db, member, 'sync_me'), NOT_SIGNED_IN);
      const [statement, ...rest] = readmeStatements('from auth.identities');
      assert.deepEqual(rest, []);
      await db.query(statement);
      assert.equal(number((await desk(db, member, 'sync_me')).person.githubId), '1000009');
      const providers = await all(
        db,
        'SELECT user_id::text AS user, provider FROM auth.identities ORDER BY 1, 2',
      );
      assert.deepEqual(
        providers.filter(row => [seed.userId, other.userId].includes(row.user)),
        [
          { user: seed.userId, provider: 'github' },
          { user: other.userId, provider: 'email' },
        ].sort((a, b) => a.user.localeCompare(b.user)),
      );
    });

    it('Scenario: Given Alice deleted a report she published in two versions when the owner runs the README’s redaction for it then the texts of each of its versions and findings are gone while every row and key stays, nothing else changes (a live report, the tombstone, the files, the events), and the triggers of versions and findings fire always again and refuse changes', async t => {
      const db = await project(t, [ALICE]);
      const acme = await organization(db, ALICE, 'Acme');
      const first = report({
        conversionNote: 'Converted from SARIF.',
        upload: {
          target: 'servicenow',
          state: 'succeeded',
          records: [{ number: 'INC0010001', state: 'succeeded' }],
          message: 'Uploaded to INC0010001',
        },
      });
      await publish(db, ALICE, acme.id, first);
      await publish(db, ALICE, acme.id, { ...first, version: nextVersion() });
      const live = report();
      await publish(db, ALICE, acme.id, live);
      await desk(db, ALICE, 'delete_report', { p_org: acme.id, p_id: first.id });
      // What each version of a report says, and its findings' texts.
      const texts = id =>
        all(
          db,
          `SELECT v.version,
             concat_ws(' | ', v.title, v.label, v.source_label, v.workspace, v.summary,
               v.conversion_note, v.quality::text, v.upload::text, v.local::text) AS says,
             (SELECT array_agg(f.title || f.body || f.evidence::text || f.rule || f.fingerprint
                ORDER BY f.position)
              FROM public.threatlint_findings f
              WHERE f.org_id = v.org_id AND f.report_id = v.report_id AND f.version = v.version)
               AS findings
           FROM public.threatlint_report_versions v
           WHERE v.org_id = $1 AND v.report_id = $2 ORDER BY v.version`,
          [acme.id, id],
        );
      // The fixture's texts: title, label and source label, workspace, summary, quality, conversion
      // note, upload and local reference.
      const SAID = [
        'Checkout service review',
        'Code review',
        'checkout-service',
        'Executive summary',
        'AR-002: severity',
        'Converted from SARIF',
        'INC0010001',
        'bbbbbbbb-0000-4000-8000-000000000001',
      ];
      const kept = await texts(first.id);
      assert.equal(kept.length, 2);
      for (const version of kept) {
        for (const said of SAID) assert.ok(version.says.includes(said), `${said} is kept`);
        assert.equal(version.findings.length, 2);
        assert.ok(version.findings.every(text => text.includes('Body of AR-')));
      }
      const triggers = () =>
        all(
          db,
          `SELECT tgrelid::regclass::text AS table, tgname AS name, tgenabled AS enabled
           FROM pg_trigger
           WHERE tgrelid IN ('public.threatlint_report_versions'::regclass,
               'public.threatlint_findings'::regclass)
             AND NOT tgisinternal
           ORDER BY 1, 2`,
        );
      const enabled = await triggers();
      assert.ok(
        enabled.length >= 2 && enabled.every(trigger => trigger.enabled === 'A'),
        JSON.stringify(enabled),
      );
      const before = await contents(db);

      const statements = readmeStatements('disable trigger').map(statement =>
        statement.replaceAll('<org_id>', acme.id).replaceAll('<report id>', first.id),
      );
      const client = await db.pool.connect();
      try {
        for (const statement of statements) await client.query(statement);
      } finally {
        await client.query('ROLLBACK').catch(() => {});
        client.release();
      }

      const redacted = await texts(first.id);
      assert.deepEqual(
        redacted.map(version => version.version),
        kept.map(version => version.version),
      );
      for (const version of redacted) {
        for (const said of SAID)
          assert.ok(!version.says.includes(said), `${said} is gone: ${version.says}`);
        assert.equal(version.findings.length, 2);
        assert.ok(
          version.findings.every(text => !text.includes('AR-')),
          version.findings.join(),
        );
      }
      // Only the deleted report's versions and findings changed, and each keeps its key; its
      // tombstone, its files, the live report, the events (the SQL editor writes none) stay.
      const after = await contents(db);
      const redactedTables = ['threatlint_report_versions', 'threatlint_findings'];
      for (const table of redactedTables) assert.ok(before[table], table);
      const ofDeleted = row => row.org_id === acme.id && row.report_id === first.id;
      const key = row => JSON.stringify([row.version, row.position ?? null]);
      for (const table of Object.keys(before)) {
        if (!redactedTables.includes(table)) {
          assert.deepEqual(after[table], before[table], table);
          continue;
        }
        assert.deepEqual(
          after[table].filter(row => !ofDeleted(row)),
          before[table].filter(row => !ofDeleted(row)),
          `${table}: other reports`,
        );
        assert.deepEqual(
          after[table].filter(ofDeleted).map(key).sort(),
          before[table].filter(ofDeleted).map(key).sort(),
          `${table}: the deleted report's rows stay`,
        );
      }
      assert.deepEqual(await triggers(), enabled, 'the triggers fire always again');
      for (const sql of [
        "UPDATE public.threatlint_findings SET body = ''",
        "UPDATE public.threatlint_report_versions SET summary = ''",
      ])
        await assert.rejects(db.query(sql), APPEND_ONLY, sql);
    });
  },
);
