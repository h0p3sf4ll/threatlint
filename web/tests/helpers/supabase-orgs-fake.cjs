'use strict';

/**
 * A 0004 project in memory, for the Workbench's organization tests: people, organizations,
 * memberships and login invitations behind the real HTTP server of helpers/supabase-auth-stub.cjs
 * (its sign-in, clock, stub.calls, stub.failures and stub.hold are used as they are). No test
 * reaches a real project.
 *
 * It copies deploy/supabase/migrations/0004_threatlint_organizations.sql, with those of its functions
 * that 0008_threatlint_github_access.sql replaces: each function below names the SQL function it
 * follows and keeps the order of its checks, its codes, SQLSTATEs, texts, events and answer keys.
 * Change the two together. What PostgREST adds is copied too:
 *
 *   refusals     { code: SQLSTATE, message: '<code>: <text>', details: null, hint: null }: 403 for
 *                42501 (not_signed_in, not_member, not_accepted, forbidden), 400 for P0001, 500 for
 *                55P03 (an organization held by another transaction, see busy)
 *   arguments    an unknown, missing or misspelled argument, or an unknown function, is 404 PGRST202;
 *                a value its type refuses is 400 22P02 or 22003, before the function runs
 *   answers      200 with the JSON; 204 without a body for a function that returns void; GitHub
 *                numbers are JSON numbers; times are PostgreSQL's (2026-12-02T09:00:00.123456+00:00)
 *
 * It answers threatlint_sync_me, create_, accept_, decline_, open_, leave_ and delete_organization,
 * members, add_member, invite, revoke_invitation, set_role, remove_member, organization_state and
 * id_taken (false: the fake keeps no reports), and the functions of 0005 and 0009 (connections,
 * settings and the organization's model: helpers/supabase-orgs-data-fake.cjs), 0006 (its decisions:
 * helpers/supabase-orgs-decisions-fake.cjs) and 0008 (access through a GitHub organization:
 * helpers/supabase-orgs-github-fake.cjs). Those of 0008 for the Edge Function (threatlint_svc_*) are
 * asked with the project's secret key and no token, through stub.fetchImpl. A well-formed call of another
 * library function is left to the next stub.extend handler, or to the stub's 404, but not one about an
 * organization where the caller's membership is paused: that is not_member. 0001's threatlint_members
 * table is archived: 404 PGRST205.
 *
 * stub.syncMe keeps its meaning. '0004' (the default) is this project; 'missing' is the project
 * before the migration (the organization functions are PGRST202 and the stub answers for 0001), so a
 * test migrates it by setting '0004'; 'two_identities', 'limit' and 'down' answer sync_me only. A
 * project at 0007 is one with project.githubAccess = false (an option too): the functions of 0008 are
 * PGRST202, and the answers lack its keys.
 *
 * Not copied: waits (a busy organization refuses at once, not after 3 s), the gateway's functions,
 * and stub.syncPerson (the person answered is the one recorded here).
 */
const crypto = require('node:crypto');
const { startSupabaseAuthStub, githubIdentity, ALICE_GITHUB } = require('./supabase-auth-stub.cjs');
const {
  organizationData,
  DATA_FUNCTIONS,
  MODEL_FUNCTIONS,
} = require('./supabase-orgs-data-fake.cjs');
const { organizationDecisions, DECISION_FUNCTIONS } = require('./supabase-orgs-decisions-fake.cjs');
const {
  organizationGithub,
  GITHUB_FUNCTIONS,
  SERVICE_FUNCTIONS,
  GITHUB_EVENTS,
  AUTOMATIC,
  SECRET_KEY,
} = require('./supabase-orgs-github-fake.cjs');

const RPC_PATH = '/rest/v1/rpc/';
const LOGIN = /^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$/;
const ORG_ID = /^org_[A-Za-z0-9]{1,128}$/;
const HIDDEN =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/;
const ROLES = Object.freeze(['administrator', 'analyst', 'viewer']);
const RESERVED_SLUGS = new Set([
  ...['admin', 'api', 'app', 'assets', 'auth', 'c', 'login', 'logout', 'management', 'new'],
  ...['settings', 'static', 'www'],
]);
/** Times are whole microseconds since 1970, as PostgreSQL keeps them. */
const SECOND = 1_000_000;
const HOUR = 3600 * SECOND;
const DAY = 24 * HOUR;
const MAX_BIGINT = 9223372036854775807n;

/** The limits of threatlint_private.settings that these functions read, with their defaults. */
const SETTINGS = Object.freeze({
  orgs_per_creator: 10,
  orgs_per_creator_per_day: 3,
  members_per_org: 500,
  pending_per_org: 200,
  adds_per_org_per_hour: 100,
  daily_new_orgs: 500,
  daily_new_people: 5000,
  organizations_enabled: true,
  minimum_client: null,
});
/** The groups of organization_changes. */
const CHANGE_GROUPS = ['library', 'members', 'decisions', 'trackers', 'settings', 'team', 'work'];
/** The events that also add one to the number of 'members'. */
const MEMBER_EVENTS = new Set([
  'membership_bound',
  'invitation_used',
  'membership_accepted',
  'membership_declined',
  'member_left',
  'member_added',
  'invitation_created',
  'invitation_superseded',
  'invitation_revoked',
  'membership_revoked',
  'role_set',
  'member_removed',
  'invitation_dropped',
  'membership_dropped',
  ...GITHUB_EVENTS,
]);

/** The desktop functions this fake answers: their named arguments and types ('?': with a default). */
const FUNCTIONS = Object.freeze({
  threatlint_sync_me: {},
  threatlint_create_organization: { p_name: 'text', p_request: 'uuid' },
  threatlint_accept_organization: { p_org: 'text' },
  threatlint_decline_organization: { p_org: 'text' },
  threatlint_open_organization: { p_org: 'text' },
  threatlint_leave_organization: { p_org: 'text' },
  threatlint_delete_organization: { p_org: 'text' },
  threatlint_members: { p_org: 'text' },
  threatlint_add_member: {
    p_org: 'text',
    p_github_id: 'bigint',
    p_login: 'text',
    p_name: 'text',
    p_role: 'text',
  },
  threatlint_invite: { p_org: 'text', p_login: 'text', p_role: 'text' },
  threatlint_revoke_invitation: { p_org: 'text', p_invitation: 'uuid' },
  threatlint_set_role: { p_org: 'text', p_github_id: 'bigint', p_role: 'text' },
  threatlint_remove_member: { p_org: 'text', p_github_id: 'bigint' },
  threatlint_id_taken: { p_org: 'text', p_id: 'text' },
  threatlint_organization_state: { p_org: 'text' },
  ...DATA_FUNCTIONS,
  ...MODEL_FUNCTIONS,
  ...DECISION_FUNCTIONS,
  ...GITHUB_FUNCTIONS,
  ...SERVICE_FUNCTIONS,
});
/** Who asks with the project's secret key, in the place of an account. */
const SERVICE_ROLE = Object.freeze({ role: 'service_role' });

/** 0004's other library functions: only their argument names are checked here. */
const LIBRARY_FUNCTIONS = Object.freeze({
  threatlint_publish_report: { required: ['p_org', 'p_report', 'p_findings'], optional: [] },
  threatlint_delete_report: { required: ['p_org', 'p_id'], optional: [] },
  threatlint_my_versions: { required: ['p_org'], optional: [] },
  threatlint_list_reports: { required: ['p_org'], optional: ['p'] },
  threatlint_list_findings: { required: ['p_org'], optional: ['p'] },
  threatlint_facets: { required: ['p_org'], optional: [] },
  threatlint_get_report: { required: ['p_org', 'p_id'], optional: [] },
  threatlint_stale_objects: { required: ['p_org'], optional: ['p_limit'] },
  threatlint_metric_reports: { required: ['p_org'], optional: ['p_after'] },
  threatlint_metric_facts: { required: ['p_org', 'p_reports'], optional: [] },
});

/** More GitHub accounts, beside the stub's OCTOCAT and ALICE_GITHUB. */
const BOB_GITHUB = Object.freeze({
  githubId: '1000002',
  login: 'bob-acme',
  name: 'Bob',
  email: 'bob@example.com',
  userId: '22222222-2222-4222-8222-222222222222',
});
const CAROL_GITHUB = Object.freeze({
  githubId: '1000003',
  login: 'carol-beta',
  name: 'Carol',
  email: 'carol@example.com',
  userId: '44444444-4444-4444-8444-444444444444',
});

/** A PostgreSQL error, as PostgREST answers it. */
class SqlError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
/** threatlint_private.deny: 42501. */
const deny = (code, text) => {
  throw new SqlError(403, '42501', `${code}: ${text}`);
};
/** threatlint_private.refuse: P0001. */
const refuse = (code, text) => {
  throw new SqlError(400, 'P0001', `${code}: ${text}`);
};
const lockTimeout = () => {
  throw new SqlError(500, '55P03', 'canceling statement due to lock timeout');
};
const NOT_MEMBER = ['not_member', 'you are not a member of this organization'];
const NOT_SIGNED_IN = ['not_signed_in', 'sign in to Threatlint with GitHub'];

const restError = (status, code, message, { details = null, hint = null } = {}) => ({
  status,
  body: { code, message, details, hint },
});

/** PostgREST's answer when no function has this name and these argument names. */
function noFunction(name, keys) {
  const listed = [...keys].sort().join(', ');
  const searched = listed
    ? ` with parameter${keys.length > 1 ? 's' : ''} ${listed}`
    : ' without parameters';
  return restError(
    404,
    'PGRST202',
    `Could not find the function public.${name}${listed ? `(${listed})` : ' without parameters'} in the schema cache`,
    {
      details: `Searched for the function public.${name}${searched} or with a single unnamed json/jsonb parameter, but no matches were found in the schema cache.`,
    },
  );
}

/** btrim: spaces only, as PostgreSQL's default. */
const btrim = text => text.replace(/^ +| +$/g, '');
const lengthOf = text => [...text].length;
const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** A JSON value as an argument of a PostgreSQL type (json_to_record): null, a string, or refused. */
function cast(value, type) {
  if (value === null) return null;
  const text = typeof value === 'object' ? JSON.stringify(value) : String(value);
  const bad = () => {
    throw new SqlError(400, '22P02', `invalid input syntax for type ${type}: "${text}"`);
  };
  if (type === 'jsonb') return structuredClone(value);
  if (type === 'integer') {
    if (!/^\s*[+-]?[0-9]+\s*$/.test(text)) bad();
    if (Number(text) !== (Number(text) | 0))
      throw new SqlError(400, '22003', `value "${text}" is out of range for type integer`);
    return Number(text);
  }
  if (type === 'bigint') {
    if (!/^\s*[+-]?[0-9]+\s*$/.test(text)) bad();
    const number = BigInt(text.trim().replace(/^\+/, ''));
    if (number > MAX_BIGINT || number < -MAX_BIGINT - 1n)
      throw new SqlError(400, '22003', `value "${text}" is out of range for type bigint`);
    return String(number);
  }
  if (type === 'boolean') {
    if (!/^(true|false)$/.test(text)) bad();
    return text === 'true';
  }
  if (type === 'timestamptz') {
    if (!/^\d{4}-\d\d-\d\dT[\d:]{8}(\.\d{1,6})?(Z|[+-]\d\d:\d\d)$/.test(text) || !Date.parse(text))
      throw new SqlError(
        400,
        '22007',
        `invalid input syntax for type timestamp with time zone: "${text}"`,
      );
    return microsOf(text);
  }
  if (type === 'uuid') {
    const hex = text.replace(/^\{(.*)\}$/, '$1').replace(/-/g, '');
    if (!/^[0-9a-fA-F]{32}$/.test(hex)) bad();
    return hex.toLowerCase().replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
  }
  return text;
}

/** A timestamptz as jsonb writes it (UTC, the fraction without trailing zeros). */
function timestamp(micros) {
  const seconds = new Date(Math.floor(micros / 1000)).toISOString().slice(0, 19);
  const fraction = String(micros % SECOND)
    .padStart(6, '0')
    .replace(/0+$/, '');
  return `${seconds}${fraction ? `.${fraction}` : ''}+00:00`;
}

/** The microseconds of a timestamp() text. */
const microsOf = text =>
  Math.floor(Date.parse(text) / 1000) * SECOND +
  Number((/\.(\d+)/.exec(text)?.[1] ?? '').padEnd(6, '0'));

/** threatlint_private.clean_text */
function cleanText(value, max) {
  const shown = [...btrim((value ?? '').replace(new RegExp(HIDDEN.source, 'g'), ''))];
  return btrim(shown.slice(0, max).join('')) || null;
}
/** threatlint_private.person_name: the name to store, or null. */
function personName(value) {
  const name = cleanText(value, 255);
  return name && !name.normalize('NFKC').includes('@') ? name : null;
}

/**
 * The GitHub claims of a stub account (caller_github_id and caller_github_claims): null unless its
 * only identity is a GitHub one with a numeric id.
 */
function claimsOf(account) {
  const identities = account.identities || [githubIdentity(account)];
  const [identity] = identities;
  if (identities.length !== 1 || identity.provider !== 'github') return null;
  const id = String(identity.id);
  if (!/^[1-9][0-9]{0,18}$/.test(id) || BigInt(id) > MAX_BIGINT) return null;
  const data = identity.identity_data || {};
  return {
    githubId: id,
    login: (data.preferred_username ?? data.user_name ?? null)?.toLowerCase() ?? null,
    name: data.full_name ?? data.name ?? null,
  };
}

/** The name of a function's calls in stub.calls, stub.failures and stub.hold. */
const callName = name => (name === 'threatlint_sync_me' ? 'sync_me' : `POST ${RPC_PATH}${name}`);

/**
 * Starts the stub (options are startSupabaseAuthStub's, settings: some of SETTINGS, and githubAccess:
 * false for a project without 0008) and the project behind it; t.after closes both. A person is a stub account ({ githubId, login, name,
 * email, userId }); an organization is what project.organization answered, or its id.
 *
 *   project.stub                    the stub: browse, calls, failures, hold, now, fetchImpl, env, …
 *   project.settings                the limits, which a test may change (SETTINGS)
 *   project.events                  the audit trail: rows with the columns of the events table, written
 *                                   by calls only, never by the helpers below
 *   project.people, .organizations, .memberships, .invitations   the rows (Maps by id)
 *   project.changes                 organization_changes: a Map of an organization's id to its numbers
 *                                   ({ library: 3 }); recordChange(id, group) adds one, as a function
 *                                   of 0004 does when it changes something
 *   project.heldReports(id)         whether the organization ever held a report (false here; the
 *                                   library fake answers it)
 *
 *   project.signIn(person)          a new GitHub sign-in on another device: moves the person's fresh_at,
 *                                   as stub.browse does, and answers an access token
 *   project.call(person, name, args)   a function called on another device: { status, body }. It has
 *                                   its full effect and events, and is not in stub.calls
 *   project.callAsService(name, args)   the same as service_role, as the Edge Function calls
 *   project.time(ago)               now, or ago ms before it, as the project writes a time
 *   project.loseAnswer(name, { times, status })   the next HTTP calls of this function take effect,
 *                                   and answer status (504) instead of their result
 *
 * The helpers change rows as the project owner would, without events or limits. One that would leave
 * a live organization without an accepted administrator throws.
 *
 *   project.organization({ name, slug, id, by, createdAt })   { id, slug, name }; by (Alice) is its
 *                                   accepted administrator. created_by is null: it counts for no creator
 *   project.member(org, person, role, { accepted, opened, addedBy, automatic })   adds an accepted
 *                                   analyst, or changes the current membership; opened also sets
 *                                   last_org_id; automatic adds them through the organization's link,
 *                                   confirmed by GitHub now. Answers the person's organization entry
 *   project.invitation(org, login, role, { by, createdAt, expiresAt })   a login invitation; its id
 *   project.end(org, person, reason)   ends the membership (removed), as remove_member or leave does
 *   project.suspend(org, on), project.remove(org)   suspends or releases; soft delete
 *   project.github.link(org, { id, login, installation, app, role, by })   links the organization to a
 *                                   GitHub organization (acme-corp), by its administrator: the link's id
 *   project.github.answered(org, person, member)   GitHub just said whether the person is a member; it
 *                                   only changes what is known of them
 *   project.github.age(ms)          what is known of GitHub is ms older: an hour pauses memberships
 *   project.github.links, .checks, .scans   the rows (Maps)
 *   project.busy(org, held)         another transaction holds the organization: a sync leaves it for
 *                                   later (retrySoon) and a change of a member's answers 55P03
 */
async function startOrganizationsProject(
  t,
  { settings = {}, githubAccess = true, ...options } = {},
) {
  const stub = await startSupabaseAuthStub(t, options);
  const people = new Map();
  const organizations = new Map();
  const memberships = new Map();
  const invitations = new Map();
  const events = [];
  const changes = new Map();
  const held = new Set();
  const freshAt = new Map();
  const lost = new Map();
  const project = {
    stub,
    settings: { ...SETTINGS, ...settings },
    githubAccess,
    people,
    organizations,
    memberships,
    invitations,
    events,
    changes,
    recordChange(orgId, group) {
      const numbers = changes.get(orgId) ?? {};
      changes.set(orgId, { ...numbers, [group]: (numbers[group] ?? 0) + 1 });
    },
    heldReports: () => false,
  };

  let last = 0;
  /** now(): the stub's clock in microseconds, always later than the one before. */
  function tick() {
    last = Math.max(last + 1, Math.floor(stub.now()) * 1000);
    return last;
  }
  /** now() for what only reads: no time passes by it. */
  const clock = () => Math.max(last, Math.floor(stub.now()) * 1000);
  const startedAt = tick();
  const micros = (ms, fallback) => (ms === undefined ? fallback : Math.floor(ms) * 1000);

  // Supabase Auth rewrites the identity (updated_at) when GitHub has answered, which is when the stub
  // mints a code. A token refresh does not.
  const mint = stub.mint;
  stub.mint = request => {
    freshAt.set(String((request.user || stub.user).githubId), tick());
    return mint(request);
  };

  // ── Helpers of the SQL ──

  const rowsOf = (map, test) => [...map.values()].filter(test);
  const numberOf = githubId => (githubId === null ? null : Number(githubId));
  const isLive = orgId => organizations.has(orgId) && organizations.get(orgId).deleted_at === null;
  const current = (orgId, githubId) =>
    rowsOf(
      memberships,
      row => row.org_id === orgId && row.github_id === githubId && row.ended_at === null,
    )[0] || null;
  const currentOf = orgId =>
    rowsOf(memberships, row => row.org_id === orgId && row.ended_at === null);
  const isAdministrator = (orgId, githubId) =>
    currentOf(orgId).some(
      row => row.github_id === githubId && row.role === 'administrator' && row.accepted_at !== null,
    );
  const otherAdministrator = (orgId, githubId) =>
    currentOf(orgId).some(
      row => row.github_id !== githubId && isLastingAdministrator(orgId, row.github_id),
    );
  /** Whose grant a membership is: a pin's added_by, or its invitation's inviter. */
  const grantedBy = row => row.added_by ?? invitations.get(row.invitation_id)?.invited_by ?? null;
  const isOpen = (row, now) => row.status === 'pending' && row.expires_at > now;

  /** log_event: columns are snake_case, as in the events table; absent ones are null. */
  function logEvent({ actor, now }, orgId, kind, columns = {}) {
    events.push({
      id: events.length + 1,
      at: timestamp(now),
      actor: numberOf(actor),
      org_id: orgId,
      kind,
      subject_github_id: null,
      membership_id: null,
      invitation_id: null,
      report_id: null,
      role: null,
      reason: null,
      count: null,
      integration_id: null,
      ...columns,
    });
    if (MEMBER_EVENTS.has(kind)) project.recordChange(orgId, 'members');
  }

  /** member_role: lock is true where the SQL waits for the organization's row. */
  function memberRole(actor, orgId, { lock = false, accepted = true } = {}) {
    const row = isLive(orgId) ? current(orgId, actor) : null;
    if (!row || !isConfirmed(row)) deny(...NOT_MEMBER);
    if (lock && held.has(orgId)) lockTimeout();
    if (accepted && row.accepted_at === null)
      deny('not_accepted', 'accept the invitation to this organization first');
    return row.role;
  }

  function requireAdministrator(actor, orgId) {
    if (memberRole(actor, orgId, { lock: true }) !== 'administrator')
      deny('forbidden', 'only an administrator of this organization can do this');
  }

  /** What 0008 adds to an answer; a project without it has no such keys. */
  const since0008 = keys => (project.githubAccess ? keys : {});

  const personRef = githubId =>
    githubId === null
      ? null
      : { githubId: Number(githubId), login: people.get(githubId)?.login ?? null };

  /** org_entry */
  function orgEntry(actor, orgId) {
    const row = isLive(orgId) ? current(orgId, actor) : null;
    if (!row || !isConfirmed(row)) return null;
    const organization = organizations.get(orgId);
    return {
      id: organization.id,
      slug: organization.slug,
      name: organization.name,
      role: row.role,
      accepted: row.accepted_at !== null,
      opened: row.opened_at !== null,
      suspended: organization.suspended_at !== null,
      addedBy: personRef(grantedBy(row)),
      addedAt: timestamp(row.added_at),
      createdAt: timestamp(organization.created_at),
      ...since0008({ via: row.via, lasting: !isAutomatic(row) }),
    };
  }

  /** member_json */
  function memberJson(row, administrator) {
    const accepted = row.accepted_at !== null;
    const person = people.get(row.github_id);
    const chosen = invitations.get(row.invitation_id)?.login ?? row.pinned_login;
    return {
      githubId: accepted ? Number(row.github_id) : null,
      login: accepted ? (person?.login ?? null) : chosen,
      name: accepted ? (person?.display_name ?? null) : null,
      role: row.role,
      via: row.via,
      invitedAs: accepted ? null : chosen,
      invitation: administrator && !accepted ? row.invitation_id : null,
      addedBy: personRef(grantedBy(row)),
      addedAt: timestamp(row.added_at),
      accepted,
      ...since0008({ paused: administrator ? !isConfirmed(row) : null }),
    };
  }

  /** invitation_json */
  const invitationJson = row => ({
    id: row.id,
    login: row.login,
    role: row.role,
    invitedBy: personRef(row.invited_by),
    createdAt: timestamp(row.created_at),
    expiresAt: timestamp(row.expires_at),
  });

  /** recent_adds */
  const recentAdds = (orgId, now) =>
    events.filter(
      event =>
        event.org_id === orgId &&
        ['member_added', 'invitation_created'].includes(event.kind) &&
        Date.parse(event.at) * 1000 > now - HOUR,
    ).length;

  const createdBy = (actor, test) =>
    rowsOf(organizations, row => row.created_by === actor && test(row)).length;

  /** created_orgs */
  const createdOrgs = actor =>
    createdBy(actor, row => row.deleted_at === null || project.heldReports(row.id));

  /** can_create */
  const canCreate = (actor, now) =>
    project.settings.organizations_enabled &&
    createdOrgs(actor) < project.settings.orgs_per_creator &&
    createdBy(actor, row => row.created_at > now - DAY) < project.settings.orgs_per_creator_per_day;

  /** new_slug */
  function newSlug(name) {
    let base = name
      .toLowerCase()
      .normalize('NFKD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48)
      .replace(/-+$/, '');
    if (base.length < 2) base = base ? `org-${base}` : 'org';
    const taken = new Set(rowsOf(organizations, () => true).map(row => row.slug));
    for (let n = 1; ; n++) {
      const slug = n === 1 ? base : `${base.slice(0, 48 - `-${n}`.length).replace(/-+$/, '')}-${n}`;
      if (!RESERVED_SLUGS.has(slug) && !taken.has(slug)) return slug;
    }
  }

  function endMembership(row, by, reason, now) {
    Object.assign(row, { ended_at: now, ended_by: by, end_reason: reason });
  }
  function endInvitation(row, by, status, now) {
    Object.assign(row, { status, status_at: now, status_by: by });
  }
  function forgetLast(orgId, githubId) {
    const person = people.get(githubId);
    if (person?.last_org_id === orgId) person.last_org_id = null;
  }

  /** drop_grants_of; log is left out by the helpers, which write no events. */
  function dropGrantsOf({ actor, now }, orgId, githubId, reason, log = () => {}) {
    for (const row of invitations.values()) {
      if (row.org_id !== orgId || row.invited_by !== githubId || row.status !== 'pending') continue;
      endInvitation(row, actor, 'dropped', now);
      log('invitation_dropped', {
        subject_github_id: Number(githubId),
        invitation_id: row.id,
        role: row.role,
        reason,
      });
    }
    for (const row of currentOf(orgId)) {
      if (row.accepted_at !== null || row.github_id === githubId || grantedBy(row) !== githubId)
        continue;
      endMembership(row, actor, 'dropped', now);
      log('membership_dropped', {
        subject_github_id: Number(row.github_id),
        membership_id: row.id,
        invitation_id: row.invitation_id,
        role: row.role,
        reason,
      });
    }
  }

  function insertPerson(githubId, columns) {
    people.set(githubId, {
      github_id: githubId,
      user_id: null,
      login: null,
      display_name: null,
      login_seen_at: null,
      last_org_id: null,
      ...columns,
    });
    return people.get(githubId);
  }

  function insertOrganization(columns) {
    const row = {
      id: `org_${crypto.randomUUID().replace(/-/g, '')}`,
      created_by: null,
      creation_request: null,
      suspended_at: null,
      deleted_at: null,
      deleted_by: null,
      ...columns,
    };
    organizations.set(row.id, row);
    return row;
  }

  function insertMembership(columns) {
    const row = {
      id: crypto.randomUUID(),
      invitation_id: null,
      pinned_login: null,
      added_by: null,
      accepted_at: null,
      opened_at: null,
      ended_at: null,
      ended_by: null,
      end_reason: null,
      ...columns,
    };
    memberships.set(row.id, row);
    return row;
  }

  function insertInvitation(columns) {
    const row = {
      id: crypto.randomUUID(),
      status: 'pending',
      status_at: null,
      status_by: null,
      ...columns,
    };
    invitations.set(row.id, row);
    return row;
  }

  /**
   * register_person. Every caller calls it before it writes anything: the SQL may write first, as
   * its refusal rolls the whole call back.
   */
  function registerPerson({ actor, now }) {
    if (people.has(actor)) return;
    if (
      rowsOf(people, row => row.created_at > now - DAY).length >= project.settings.daily_new_people
    )
      refuse('limit', 'Threatlint takes no more new people today; try again tomorrow');
    insertPerson(actor, { created_at: now });
  }

  const github = organizationGithub(project, {
    ...{ deny, refuse, lockTimeout, memberRole, requireAdministrator, current, currentOf },
    ...{ bindingRefusal, registerPerson, checkRole, isOpen, insertMembership, endMembership },
    ...{ dropGrantsOf, forgetLast, logEvent, personRef, timestamp, clock },
    notSignedIn: () => deny(...NOT_SIGNED_IN),
    isBusy: orgId => held.has(orgId),
  });
  const { isAutomatic, isConfirmed, isLastingAdministrator } = github;

  function checkLogin(login) {
    const value = login === null ? null : btrim(login).toLowerCase();
    if (value === null || !LOGIN.test(value)) refuse('invalid', 'that is not a GitHub username');
    return value;
  }
  function checkRole(role) {
    if (!ROLES.includes(role)) refuse('invalid', 'the role is administrator, analyst or viewer');
  }
  function checkRecentAdds(orgId, now) {
    const most = project.settings.adds_per_org_per_hour;
    if (recentAdds(orgId, now) >= most)
      refuse('limit', `this organization added ${most} people in the last hour; try again later`);
  }

  // ── The functions (op_*): context is { actor, now, claims, account } ──

  /** binding_refusal */
  function bindingRefusal(actor, invitation) {
    const orgId = invitation.org_id;
    if (!isAdministrator(orgId, invitation.invited_by)) return 'inviter_not_administrator';
    const ended = rowsOf(
      memberships,
      row =>
        row.org_id === orgId &&
        row.github_id === actor &&
        ['removed', 'left', 'declined'].includes(row.end_reason) &&
        row.ended_at >= invitation.created_at,
    );
    if (ended.length) return 'ended_after_invitation';
    if (!current(orgId, actor) && currentOf(orgId).length >= project.settings.members_per_org)
      return 'organization_full';
    return null;
  }

  /** op_sync_person, with sync_answer */
  function syncPerson(context) {
    const { actor, now, claims, account } = context;
    const fresh = freshAt.get(actor) ?? startedAt;
    let login = claims.login === null ? null : btrim(claims.login);
    if (login !== null && !LOGIN.test(login)) login = null;
    // 1. Whether this sign-in's login is current.
    const known = people.get(actor);
    if (
      login !== null &&
      ((known && known.login !== login && known.login_seen_at > fresh) ||
        rowsOf(
          people,
          row => row.login === login && row.github_id !== actor && row.login_seen_at > fresh,
        ).length)
    )
      login = null;
    registerPerson(context);

    // 2. The organizations it may bind into, at most 50 of them locked.
    const byAge = (a, b) => a.created_at - b.created_at || compare(a.id, b.id);
    const matching = rowsOf(
      invitations,
      row =>
        login !== null &&
        row.login === login &&
        isOpen(row, now) &&
        row.created_at <= fresh &&
        isLive(row.org_id),
    ).sort(byAge);
    const skip = (row, reason) =>
      logEvent(context, row.org_id, 'invitation_skipped', {
        invitation_id: row.id,
        role: row.role,
        reason,
      });
    const able = new Set(
      matching.filter(row => !bindingRefusal(actor, row)).map(row => row.org_id),
    );
    for (const row of matching.filter(row => !able.has(row.org_id)).slice(0, 50))
      skip(row, bindingRefusal(actor, row));
    const candidates = [...able].sort(compare);
    const locked = candidates.filter(id => !held.has(id)).slice(0, 50);
    const deferred = candidates.filter(id => !locked.includes(id));
    for (const orgId of deferred.slice(0, 50))
      logEvent(context, orgId, 'invitation_deferred', {
        reason:
          locked.length === 50 && orgId > locked[49] ? 'past_sync_limit' : 'organization_busy',
      });
    const kept = [];
    for (const row of matching.filter(row => locked.includes(row.org_id))) {
      const reason = bindingRefusal(actor, row);
      if (reason) skip(row, reason);
      else kept.push(row);
    }

    // 3. One membership per organization, with the least-privileged role; 4. the invitations are used.
    const privilege = row => ROLES.length - ROLES.indexOf(row.role);
    for (const orgId of locked) {
      const there = kept.filter(row => row.org_id === orgId);
      if (!there.length) continue;
      const [chosen] = [...there].sort((a, b) => privilege(a) - privilege(b) || byAge(a, b));
      let membership = null;
      // An invitation of someone else makes an automatic member a lasting one, who is in already.
      const automatic =
        chosen.invited_by !== actor && isAutomatic(current(orgId, actor))
          ? current(orgId, actor)
          : null;
      if (automatic) github.endMemberships(context, orgId, null, [actor]);
      if (!current(orgId, actor)) {
        membership = insertMembership({
          org_id: orgId,
          github_id: actor,
          role: chosen.role,
          via: 'github_login',
          invitation_id: chosen.id,
          added_at: now,
          accepted_at: automatic ? now : null,
          opened_at: automatic?.opened_at ?? null,
        });
        logEvent(context, orgId, 'membership_bound', {
          subject_github_id: Number(chosen.invited_by),
          membership_id: membership.id,
          invitation_id: chosen.id,
          role: chosen.role,
        });
      }
      for (const row of there) {
        endInvitation(row, actor, 'used', now);
        logEvent(context, orgId, 'invitation_used', {
          membership_id: membership?.id ?? null,
          invitation_id: row.id,
          role: row.role,
        });
      }
    }

    // 4. The person.
    for (const row of people.values()) {
      if (row.github_id === actor) continue;
      if (login !== null && row.login === login) row.login = null;
      if (row.user_id === account.userId) row.user_id = null;
    }
    const person = people.get(actor);
    person.user_id = account.userId;
    person.display_name = personName(claims.name) ?? person.display_name;
    if (login !== null) {
      person.login = login;
      person.login_seen_at = Math.max(person.login_seen_at ?? fresh, fresh);
    }
    logEvent(context, null, 'person_synced', { reason: 'desktop', count: deferred.length });

    const byName = (a, b) =>
      compare(a.name.toLowerCase(), b.name.toLowerCase()) || compare(a.id, b.id);
    const mine = rowsOf(
      memberships,
      row => row.github_id === actor && row.ended_at === null && isLive(row.org_id),
    );
    const organizationsOf = rows => rows.map(row => organizations.get(row.org_id)).sort(byName);
    const last = isLive(person.last_org_id) ? current(person.last_org_id, actor) : null;
    const keepsLast = last !== null && last.accepted_at !== null && isConfirmed(last);
    return {
      person: { githubId: Number(actor), login: person.login, name: person.display_name },
      organizations: organizationsOf(mine.filter(isConfirmed)).map(row => orgEntry(actor, row.id)),
      ...since0008({
        paused: organizationsOf(mine.filter(row => !isConfirmed(row) && !github.isOver(row))).map(
          ({ id, name }) => ({ id, name }),
        ),
      }),
      canCreate: canCreate(actor, now),
      lastOrgId: keepsLast ? person.last_org_id : null,
      minimumClient: project.settings.minimum_client,
      retrySoon: deferred.length > 0,
    };
  }

  /** op_create_organization */
  function createOrganization(context, { p_name: name, p_request: request }) {
    const { actor, now } = context;
    const limits = project.settings;
    if (request === null) refuse('invalid', 'the request id is missing');
    const [existing] = rowsOf(
      organizations,
      row => row.created_by === actor && row.creation_request === request,
    );
    if (existing) return orgEntry(actor, existing.id) || deny(...NOT_MEMBER);
    const trimmed = name === null ? '' : btrim(name);
    if (!trimmed || lengthOf(trimmed) > 80 || HIDDEN.test(trimmed))
      refuse(
        'invalid',
        'an organization name is 1 to 80 characters on one line, without hidden characters',
      );
    if (!limits.organizations_enabled)
      refuse('limit', 'new organizations cannot be created at the moment');
    if (createdOrgs(actor) >= limits.orgs_per_creator)
      refuse(
        'limit',
        `you already created ${limits.orgs_per_creator} organizations, the most one person may have (deleted ones that held reports count)`,
      );
    if (createdBy(actor, row => row.created_at > now - DAY) >= limits.orgs_per_creator_per_day)
      refuse(
        'limit',
        `you created ${limits.orgs_per_creator_per_day} organizations in the last day; try again tomorrow`,
      );
    if (rowsOf(organizations, row => row.created_at > now - DAY).length >= limits.daily_new_orgs)
      refuse('limit', 'Threatlint takes no more new organizations today; try again tomorrow');
    registerPerson(context);
    const organization = insertOrganization({
      slug: newSlug(trimmed),
      name: trimmed,
      created_by: actor,
      creation_request: request,
      created_at: now,
    });
    const membership = insertMembership({
      org_id: organization.id,
      github_id: actor,
      role: 'administrator',
      via: 'creator',
      added_at: now,
      accepted_at: now,
    });
    logEvent(context, organization.id, 'organization_created', {
      subject_github_id: Number(actor),
      membership_id: membership.id,
      role: 'administrator',
    });
    return orgEntry(actor, organization.id);
  }

  /** The event columns of the actor's own membership. */
  const ownColumns = (actor, row) => ({
    subject_github_id: Number(actor),
    membership_id: row.id,
    role: row.role,
  });

  /** op_accept_organization */
  function acceptOrganization(context, { p_org: orgId }) {
    const { actor, now } = context;
    memberRole(actor, orgId, { lock: true, accepted: false });
    const row = current(orgId, actor);
    if (row.accepted_at === null && !isAdministrator(orgId, grantedBy(row)))
      deny(
        'forbidden',
        'the administrator who added you no longer is one; ask an administrator to add you again',
      );
    registerPerson(context);
    if (row.accepted_at === null) {
      row.accepted_at = now;
      logEvent(context, orgId, 'membership_accepted', ownColumns(actor, row));
    }
    return orgEntry(actor, orgId);
  }

  /** op_decline_organization */
  function declineOrganization(context, { p_org: orgId }) {
    const { actor, now } = context;
    memberRole(actor, orgId, { lock: true, accepted: false });
    const row = current(orgId, actor);
    if (row.accepted_at !== null)
      refuse('conflict', 'you accepted this organization already; leave it instead');
    endMembership(row, actor, 'declined', now);
    logEvent(context, orgId, 'membership_declined', ownColumns(actor, row));
  }

  /** op_open_organization */
  function openOrganization(context, { p_org: orgId }) {
    const { actor, now } = context;
    memberRole(actor, orgId, { lock: true });
    registerPerson(context);
    const row = current(orgId, actor);
    row.opened_at ??= now;
    people.get(actor).last_org_id = orgId;
    logEvent(context, orgId, 'organization_opened', { membership_id: row.id });
    return orgEntry(actor, orgId);
  }

  /** op_leave_organization */
  function leaveOrganization(context, { p_org: orgId }) {
    const { actor, now } = context;
    memberRole(actor, orgId, { lock: true, accepted: false });
    if (isLastingAdministrator(orgId, actor) && !otherAdministrator(orgId, actor))
      refuse(
        'last_admin',
        'you are the only administrator: make someone else an administrator first, or delete the organization',
      );
    const row = current(orgId, actor);
    endMembership(row, actor, 'left', now);
    logEvent(context, orgId, 'member_left', ownColumns(actor, row));
    dropGrantsOf(context, orgId, actor, 'left', (kind, columns) =>
      logEvent(context, orgId, kind, columns),
    );
    forgetLast(orgId, actor);
  }

  /** op_delete_organization (the fake keeps no reports: count is 0) */
  function deleteOrganization(context, { p_org: orgId }) {
    const { actor, now } = context;
    github.requireLastingAdministrator(actor, orgId);
    Object.assign(organizations.get(orgId), { deleted_at: now, deleted_by: actor });
    github.endOrganizationLink(context, orgId);
    project.endOrganizationSecrets(context, orgId);
    for (const githubId of people.keys()) forgetLast(orgId, githubId);
    logEvent(context, orgId, 'organization_deleted', { count: 0 });
  }

  /** op_members */
  function listMembers({ actor, now }, { p_org: orgId }) {
    const administrator = memberRole(actor, orgId) === 'administrator';
    const answer = {
      members: currentOf(orgId)
        .sort((a, b) => a.added_at - b.added_at || compare(a.id, b.id))
        .map(row => memberJson(row, administrator)),
    };
    if (administrator)
      answer.invitations = rowsOf(invitations, row => row.org_id === orgId && isOpen(row, now))
        .sort((a, b) => a.created_at - b.created_at || compare(a.id, b.id))
        .map(invitationJson);
    return answer;
  }

  /** op_add_member, as the desktop wrapper calls it (via github_account) */
  function addMember(context, args) {
    const { actor, now } = context;
    const { p_org: orgId, p_github_id: githubId, p_role: role } = args;
    requireAdministrator(actor, orgId);
    if (githubId === null || BigInt(githubId) <= 0n)
      refuse('invalid', 'the GitHub account number is missing');
    const login = checkLogin(args.p_login);
    checkRole(role);
    github.requireRoleGrant(actor, orgId, role);
    const existing = current(orgId, githubId);
    // Someone else's automatic membership becomes a lasting one, in the place they have already.
    const automatic = githubId !== actor && isAutomatic(existing) ? existing : null;
    const most = project.settings.members_per_org;
    if (currentOf(orgId).filter(row => row !== automatic).length >= most)
      refuse('limit', `this organization has ${most} members, the most it may have`);
    checkRecentAdds(orgId, now);
    if (existing && !automatic) refuse('conflict', `@${login} is a member already`);
    if (automatic) github.endMemberships(context, orgId, null, [githubId]);
    const row = insertMembership({
      org_id: orgId,
      github_id: githubId,
      role,
      via: 'github_account',
      pinned_login: login,
      added_by: actor,
      added_at: now,
      accepted_at: automatic ? now : null,
      opened_at: automatic?.opened_at ?? null,
    });
    logEvent(context, orgId, 'member_added', {
      subject_github_id: Number(githubId),
      membership_id: row.id,
      role,
      reason: 'github_account',
    });
    if (automatic) return memberJson(row, true);
    return {
      githubId: Number(githubId),
      login,
      name: personName(args.p_name),
      role,
      via: 'github_account',
      invitedAs: login,
      invitation: null,
      addedBy: personRef(actor),
      addedAt: timestamp(now),
      accepted: false,
      ...since0008({ paused: false }),
    };
  }

  /** op_invite */
  function invite(context, { p_org: orgId, p_login: typed, p_role: role }) {
    const { actor, now } = context;
    requireAdministrator(actor, orgId);
    const login = checkLogin(typed);
    checkRole(role);
    github.requireRoleGrant(actor, orgId, role);
    const [existing] = rowsOf(
      invitations,
      row => row.org_id === orgId && row.login === login && row.status === 'pending',
    );
    const open = rowsOf(
      invitations,
      row => row.org_id === orgId && isOpen(row, now) && row !== existing,
    );
    const most = project.settings.pending_per_org;
    if (open.length >= most)
      refuse('limit', `this organization has ${most} pending invitations, the most it may have`);
    checkRecentAdds(orgId, now);
    if (existing) {
      endInvitation(existing, actor, 'superseded', now);
      logEvent(context, orgId, 'invitation_superseded', { invitation_id: existing.id });
    }
    const row = insertInvitation({
      org_id: orgId,
      login,
      role,
      invited_by: actor,
      created_at: now,
      expires_at: now + 7 * DAY,
    });
    logEvent(context, orgId, 'invitation_created', { invitation_id: row.id, role });
    return invitationJson(row);
  }

  /** op_revoke_invitation */
  function revokeInvitation(context, { p_org: orgId, p_invitation: id }) {
    const { actor, now } = context;
    requireAdministrator(actor, orgId);
    const invitation = invitations.get(id);
    if (invitation?.org_id === orgId && isOpen(invitation, now)) {
      endInvitation(invitation, actor, 'revoked', now);
      logEvent(context, orgId, 'invitation_revoked', { invitation_id: id, role: invitation.role });
      return;
    }
    const bound =
      id !== null &&
      currentOf(orgId).find(row => row.invitation_id === id && row.accepted_at === null);
    if (!bound) refuse('not_found', 'this organization has no such invitation');
    endMembership(bound, actor, 'revoked', now);
    logEvent(context, orgId, 'membership_revoked', {
      subject_github_id: Number(bound.github_id),
      membership_id: bound.id,
      invitation_id: id,
      role: bound.role,
    });
  }

  /** A member named by GitHub number: never a binding that is not accepted yet. */
  function namedMember(orgId, githubId) {
    const row = current(orgId, githubId);
    if (!row || (row.accepted_at === null && row.via === 'github_login'))
      refuse('not_found', 'this organization has no such member');
    return row;
  }
  function keepAnotherAdministrator(orgId, row) {
    if (isLastingAdministrator(orgId, row.github_id) && !otherAdministrator(orgId, row.github_id))
      refuse(
        'last_admin',
        'this is the only administrator: make someone else an administrator first',
      );
  }

  /** op_set_role */
  function setRole(context, { p_org: orgId, p_github_id: githubId, p_role: role }) {
    const { actor, now } = context;
    requireAdministrator(actor, orgId);
    checkRole(role);
    const row = namedMember(orgId, githubId);
    if (!isAutomatic(row)) github.requireRoleGrant(actor, orgId, role);
    if (role !== 'administrator') keepAnotherAdministrator(orgId, row);
    const previous = row.role;
    row.role = role;
    if (row.accepted_at === null) Object.assign(row, { added_by: actor, added_at: now });
    logEvent(context, orgId, 'role_set', {
      subject_github_id: Number(githubId),
      membership_id: row.id,
      role,
      reason: previous,
    });
    if (previous === 'administrator' && role !== 'administrator')
      dropGrantsOf(context, orgId, githubId, 'demoted', (kind, columns) =>
        logEvent(context, orgId, kind, columns),
      );
  }

  /** op_remove_member */
  function removeMember(context, { p_org: orgId, p_github_id: githubId }) {
    const { actor, now } = context;
    requireAdministrator(actor, orgId);
    const row = namedMember(orgId, githubId);
    keepAnotherAdministrator(orgId, row);
    const logins = [people.get(githubId)?.login, row.pinned_login].concat(
      invitations.get(row.invitation_id)?.login,
    );
    endMembership(row, actor, 'removed', now);
    logEvent(context, orgId, 'member_removed', {
      subject_github_id: Number(githubId),
      membership_id: row.id,
      role: row.role,
    });
    dropGrantsOf(context, orgId, githubId, 'removed', (kind, columns) =>
      logEvent(context, orgId, kind, columns),
    );
    for (const invitation of invitations.values()) {
      if (invitation.org_id !== orgId || !isOpen(invitation, now)) continue;
      if (!logins.includes(invitation.login)) continue;
      endInvitation(invitation, actor, 'revoked', now);
      logEvent(context, orgId, 'invitation_revoked', {
        subject_github_id: Number(githubId),
        invitation_id: invitation.id,
        role: invitation.role,
        reason: 'member_removed',
      });
    }
    forgetLast(orgId, githubId);
  }

  /** op_id_taken: a read, which writes no event. The fake keeps no reports. */
  function idTaken({ actor }, { p_org: orgId }) {
    memberRole(actor, orgId);
    return false;
  }

  /** op_organization_state */
  function organizationState({ actor }, { p_org: orgId }) {
    const role = memberRole(actor, orgId);
    const { name, suspended_at: suspendedAt } = organizations.get(orgId);
    return {
      role,
      suspended: suspendedAt !== null,
      name,
      minimumClient: project.settings.minimum_client,
      changes: Object.fromEntries(
        CHANGE_GROUPS.map(group => [group, changes.get(orgId)?.[group] ?? 0]),
      ),
    };
  }

  const OPERATIONS = {
    threatlint_sync_me: syncPerson,
    threatlint_create_organization: createOrganization,
    threatlint_accept_organization: acceptOrganization,
    threatlint_decline_organization: declineOrganization,
    threatlint_open_organization: openOrganization,
    threatlint_leave_organization: leaveOrganization,
    threatlint_delete_organization: deleteOrganization,
    threatlint_members: listMembers,
    threatlint_add_member: addMember,
    threatlint_invite: invite,
    threatlint_revoke_invitation: revokeInvitation,
    threatlint_set_role: setRole,
    threatlint_remove_member: removeMember,
    threatlint_id_taken: idTaken,
    threatlint_organization_state: organizationState,
    ...organizationData(project, {
      deny,
      refuse,
      memberRole,
      requireAdministrator,
      logEvent,
      personRef,
      cleanText,
      timestamp,
      micros: event => microsOf(event.at),
    }),
    ...organizationDecisions(project, { deny, refuse, memberRole, personRef, timestamp }),
    ...github.operations,
  };

  // ── PostgREST ──

  /** Whether the caller's membership in this organization does not count now. */
  function isPaused(account, orgId) {
    const claims = claimsOf(account);
    const row = claims && isLive(orgId) ? current(orgId, claims.githubId) : null;
    return row !== null && !isConfirmed(row);
  }

  /** One call as PostgREST answers it: { status, body }; null for a library function of 0004. */
  function perform(account, name, body) {
    const keys = Object.keys(body);
    const isService = Object.hasOwn(SERVICE_FUNCTIONS, name);
    if (Object.hasOwn(LIBRARY_FUNCTIONS, name)) {
      const { required, optional } = LIBRARY_FUNCTIONS[name];
      const fits =
        required.every(key => keys.includes(key)) &&
        keys.every(key => required.includes(key) || optional.includes(key));
      if (!fits) return noFunction(name, keys);
      // The first check of each of them but this one, which needs no membership.
      return name !== 'threatlint_stale_objects' && isPaused(account, body.p_org)
        ? restError(403, '42501', NOT_MEMBER.join(': '))
        : null;
    }
    const is0008 = isService || Object.hasOwn(GITHUB_FUNCTIONS, name);
    const types =
      Object.hasOwn(FUNCTIONS, name) && (project.githubAccess || !is0008) ? FUNCTIONS[name] : null;
    if (
      !types ||
      (project.organizationModels === null && Object.hasOwn(MODEL_FUNCTIONS, name)) ||
      !Object.keys(types).every(key => keys.includes(key) || types[key].endsWith('?')) ||
      !keys.every(key => Object.hasOwn(types, key))
    )
      return noFunction(name, keys);
    if (isService !== (account === SERVICE_ROLE))
      return restError(403, '42501', `permission denied for function ${name}`);
    try {
      const args = Object.fromEntries(
        keys.map(key => [key, cast(body[key], types[key].replace('?', ''))]),
      );
      const claims = isService ? null : claimsOf(account);
      if (!isService && !claims) deny(...NOT_SIGNED_IN);
      const context = { actor: claims?.githubId ?? null, now: tick(), claims, account };
      const answer = OPERATIONS[name](context, args);
      return answer === undefined ? { status: 204, body: null } : { status: 200, body: answer };
    } catch (error) {
      if (!(error instanceof SqlError)) throw error;
      return restError(error.status, error.code, error.message);
    }
  }

  /** perform, and then what project.loseAnswer says of its answer. */
  function reply(account, name, body) {
    const answer = perform(account, name, body);
    const losing = lost.get(name);
    if (!answer || !losing?.times) return answer;
    losing.times--;
    return { status: losing.status, body: { message: 'upstream request timeout' } };
  }

  stub.extend((call, account) => {
    const before = stub.syncMe === 'missing';
    if (call.name === 'members')
      return before
        ? null
        : restError(
            404,
            'PGRST205',
            "Could not find the table 'public.threatlint_members' in the schema cache",
          );
    if (call.method !== 'POST' || !call.path.startsWith(RPC_PATH)) return null;
    if (!account) return restError(401, 'PGRST301', 'JWT expired');
    const name = call.path.slice(RPC_PATH.length);
    const body = call.body ?? {};
    if (typeof body !== 'object' || Array.isArray(body))
      return restError(400, 'PGRST102', 'Empty or invalid json');
    if (name === 'threatlint_sync_me' && stub.syncMe !== '0004') return null;
    if (before)
      return Object.hasOwn(body, 'p_org') ||
        ['threatlint_create_organization', 'threatlint_github_caller'].includes(name)
        ? noFunction(name, Object.keys(body))
        : null;
    return reply(account, name, body);
  });

  // The stub knows the publishable key only, so a request with the secret one is answered here.
  const { fetchImpl } = stub;
  stub.fetchImpl = async (input, init = {}) => {
    const headers = new Headers(init.headers);
    const { pathname } = new URL(String(input));
    if (
      headers.get('apikey') !== SECRET_KEY ||
      headers.has('authorization') ||
      !pathname.startsWith(RPC_PATH)
    )
      return fetchImpl(input, init);
    const rpc = pathname.slice(RPC_PATH.length);
    const name = callName(rpc);
    const body = JSON.parse(init.body);
    const call = { name, method: init.method, path: pathname, query: {}, body };
    stub.calls.push({ ...call, headers: Object.fromEntries(headers) });
    if (Object.hasOwn(stub.holds, name)) await stub.holds[name].gate;
    const answer =
      stub.failures[name]?.(call) ||
      (stub.syncMe === 'missing' ? null : reply(SERVICE_ROLE, rpc, body)) ||
      noFunction(rpc, Object.keys(body));
    return answer.status === 204
      ? new Response(null, { status: 204 })
      : Response.json(answer.body, { status: answer.status });
  };

  // ── For tests ──

  project.signIn = person => {
    freshAt.set(String(person.githubId), tick());
    const token = `orgs-access-${crypto.randomUUID()}`;
    stub.tokens.set(token, person);
    return token;
  };

  project.call = (person, name, args = {}) => {
    const answer = perform(person, name, args);
    if (!answer) throw new TypeError(`${name} is not a function of this fake`);
    return answer;
  };
  project.callAsService = (name, args) => perform(SERVICE_ROLE, name, args);
  project.time = (ago = 0) => timestamp(tick() - ago * 1000);

  project.loseAnswer = (name, { times = 1, status = 504 } = {}) => {
    if (!Object.hasOwn(FUNCTIONS, name)) throw new TypeError(`unknown function ${name}`);
    lost.set(name, { times, status });
  };

  /** The row of an organization a helper was given. */
  function rowOf(org) {
    const row = organizations.get(typeof org === 'string' ? org : org?.id);
    if (!row) throw new TypeError('unknown organization');
    return row;
  }
  const administratorOf = orgId =>
    currentOf(orgId).find(row => isLastingAdministrator(orgId, row.github_id))?.github_id;
  /** A person who signed in before this test began (a people row two days old). */
  function record(person) {
    const githubId = String(person.githubId);
    if (!people.has(githubId))
      insertPerson(githubId, {
        user_id: person.userId ?? null,
        login: person.login,
        display_name: personName(person.name),
        login_seen_at: startedAt - 2 * DAY,
        created_at: startedAt - 2 * DAY,
      });
    return people.get(githubId);
  }
  function keepAdministrators(orgId, githubId, what) {
    if (isLastingAdministrator(orgId, githubId) && !otherAdministrator(orgId, githubId))
      throw new Error(`${what} would leave the organization without an administrator`);
  }
  function helperRole(role) {
    if (!ROLES.includes(role)) throw new TypeError(`unknown role ${role}`);
  }

  project.organization = ({ name = 'Acme', slug, id, by = ALICE_GITHUB, createdAt } = {}) => {
    if (id !== undefined && (!ORG_ID.test(id) || organizations.has(id)))
      throw new TypeError(`${id} is not a new organization id`);
    const created = micros(createdAt, startedAt - 2 * DAY);
    const row = insertOrganization({
      ...(id === undefined ? {} : { id }),
      slug: slug ?? newSlug(name),
      name,
      created_at: created,
    });
    record(by);
    insertMembership({
      org_id: row.id,
      github_id: String(by.githubId),
      role: 'administrator',
      via: 'creator',
      added_at: created,
      accepted_at: created,
    });
    return Object.freeze({ id: row.id, slug: row.slug, name: row.name });
  };

  project.member = (
    org,
    person,
    role = 'analyst',
    { accepted = true, opened = false, addedBy, automatic = false } = {},
  ) => {
    const orgId = rowOf(org).id;
    const githubId = String(person.githubId);
    helperRole(role);
    if (opened && !accepted) throw new TypeError('only an accepted member opens an organization');
    const now = tick();
    let row = current(orgId, githubId);
    if (row) {
      if (!accepted && row.accepted_at !== null)
        throw new TypeError('an accepted membership does not become unaccepted: end it first');
      if (role !== 'administrator') keepAdministrators(orgId, githubId, 'this role');
      row.role = role;
    } else if (automatic) {
      github.answered(orgId, person);
      row = insertMembership({
        ...{ org_id: orgId, github_id: githubId, role, via: AUTOMATIC, added_at: now },
      });
    } else
      row = insertMembership({
        org_id: orgId,
        github_id: githubId,
        role,
        via: 'github_account',
        pinned_login: person.login,
        added_by: addedBy ? String(addedBy.githubId) : administratorOf(orgId),
        added_at: now,
      });
    if (accepted) {
      row.accepted_at ??= now;
      record(person);
    }
    if (opened) {
      row.opened_at ??= now;
      people.get(githubId).last_org_id = orgId;
    }
    return orgEntry(githubId, orgId);
  };

  project.invitation = (org, login, role = 'viewer', { by, createdAt, expiresAt } = {}) => {
    const orgId = rowOf(org).id;
    helperRole(role);
    const created = micros(createdAt, tick());
    for (const row of invitations.values())
      if (row.org_id === orgId && row.login === login && row.status === 'pending')
        endInvitation(row, administratorOf(orgId), 'superseded', created);
    return insertInvitation({
      org_id: orgId,
      login,
      role,
      invited_by: by ? String(by.githubId) : administratorOf(orgId),
      created_at: created,
      expires_at: micros(expiresAt, created + 7 * DAY),
    }).id;
  };

  project.end = (org, person, reason = 'removed') => {
    const orgId = rowOf(org).id;
    const githubId = String(person.githubId);
    const row = current(orgId, githubId);
    if (!row) throw new TypeError('this person has no current membership there');
    if (!['removed', 'left', 'declined', 'revoked', 'dropped'].includes(reason))
      throw new TypeError(`unknown reason ${reason}`);
    if (row.accepted_at !== null && !['removed', 'left'].includes(reason))
      throw new TypeError(`an accepted membership does not end ${reason}`);
    keepAdministrators(orgId, githubId, 'this');
    const own = reason === 'left' || reason === 'declined';
    const context = { actor: own ? githubId : administratorOf(orgId), now: tick() };
    endMembership(row, context.actor, reason, context.now);
    dropGrantsOf(context, orgId, githubId, reason);
    forgetLast(orgId, githubId);
  };

  project.github = {
    ...github.rows,
    link(org, { by, ...more } = {}) {
      const orgId = rowOf(org).id;
      return github.link(orgId, by ? String(by.githubId) : administratorOf(orgId), more);
    },
    answered: (org, person, member) => github.answered(rowOf(org).id, person, member),
    age: github.age,
    isConfirmed: github.isConfirmed,
  };

  project.suspend = (org, on = true) => {
    rowOf(org).suspended_at = on ? tick() : null;
  };

  project.remove = org => {
    const row = rowOf(org);
    const context = { actor: administratorOf(row.id), now: tick() };
    Object.assign(row, { deleted_at: context.now, deleted_by: context.actor });
    github.endOrganizationLink(context, row.id);
    project.endOrganizationSecrets(context, row.id);
    for (const githubId of people.keys()) forgetLast(row.id, githubId);
  };

  project.busy = (org, on = true) => {
    const { id } = rowOf(org);
    if (on) held.add(id);
    else held.delete(id);
  };

  return project;
}

module.exports = {
  startOrganizationsProject,
  callName,
  SETTINGS,
  BOB_GITHUB,
  CAROL_GITHUB,
};
