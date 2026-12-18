'use strict';

/**
 * Records the web gateway's organizations, their members and invitations in the team library's
 * Supabase project (deploy/supabase/migrations/0002_threatlint_history_encryption_directory.sql):
 * who belongs to which organization, with which role, and since when. Nothing is ever removed
 * there: a removal or a role change ends a membership, a new name or email keeps the old one, and
 * an invitation keeps every status it had. The project encrypts names and email addresses itself;
 * the gateway sends them over TLS and never holds the key.
 *
 * Off unless THREATLINT_SUPABASE_SECRET_KEY is set (supabase-users.cjs supabaseUsersConfig, the
 * same two settings). Only that key may call the threatlint_directory_* functions. Every call is
 * idempotent, so a caller retries a failed one with the same input.
 */
const { SECRET_KEY, EMAIL } = require('./supabase-users.cjs');

const NAME_LENGTH = 80;
const EMAIL_LENGTH = 254;
// C0 and C1 controls, and DEL.
const CONTROLS = /[\x00-\x1f\x7f-\x9f]/g;
// A refusal's code is the prefix of the function's own message; the text after it is never copied.
const REFUSAL = /^(directory_[a-z_]+):/;
// The answers each function may give.
const ANSWERS = Object.freeze({
  record_organization: new Set(['created', 'existing']),
  record_member: new Set(['created', 'existing', 'updated']),
  remove_member: new Set(['removed', 'absent']),
  sync_members: new Set(['synced']),
  record_invitation: new Set(['recorded', 'unchanged']),
});
const COUNTS = ['created', 'updated', 'removed', 'existing'];
// A reason that means the project cannot record anything now, so a backfill stops early.
const UNREACHABLE = new Set(['timeout', 'network', 'not_migrated']);

function failure(reason) {
  return Object.assign(new Error(`The Supabase directory did not record it (${reason})`), {
    code: 'supabase_directory_failed',
    reason,
  });
}

/**
 * A display name as the directory keeps it: controls become spaces, the text is trimmed, made
 * well formed and cut to max code points. Undefined when nothing is left, so the key is omitted.
 */
function contact(value, max) {
  if (typeof value !== 'string') return undefined;
  const text = Array.from(value.replace(CONTROLS, ' ').trim().toWellFormed())
    .slice(0, max)
    .join('');
  return text || undefined;
}

/**
 * An email address sent trimmed when it is well formed, at most 254 characters and passes EMAIL,
 * else undefined. The project lowercases it for its blind index; the gateway never does.
 */
function address(value) {
  if (typeof value !== 'string') return undefined;
  const text = value.trim();
  return text.length <= EMAIL_LENGTH &&
    text.isWellFormed() &&
    !/[\x80-\x9f]/.test(text) &&
    EMAIL.test(text)
    ? text
    : undefined;
}

/** { issuer, subject, email?, display_name? } of a person; the project validates the identity. */
function person(value) {
  const email = address(value?.email),
    displayName = contact(value?.displayName, NAME_LENGTH);
  return {
    issuer: value?.issuer,
    subject: value?.subject,
    ...(email ? { email } : {}),
    ...(displayName ? { display_name: displayName } : {}),
  };
}

/** { issuer, subject } of whoever acted, or undefined when the gateway does not know them. */
function actor(value) {
  return typeof value?.issuer === 'string' &&
    value.issuer &&
    typeof value.subject === 'string' &&
    value.subject
    ? { issuer: value.issuer, subject: value.subject }
    : undefined;
}

/** { id, slug, name } of a company ({ slug, name, organizationId }). */
function organizationOf(company) {
  return { id: company?.organizationId, slug: company?.slug, name: company?.name };
}

/** An epoch-millisecond time, or undefined. */
function time(value) {
  return Number.isFinite(value) ? value : undefined;
}

/** p without its undefined keys, so JSON leaves them out and the project sees them as absent. */
function defined(p) {
  return Object.fromEntries(Object.entries(p).filter(([, value]) => value !== undefined));
}

/**
 * recordOrganization, recordMember, removeMember, syncMembers and recordInvitation each call one
 * threatlint_directory_* function and resolve its answer. They throw a supabase_directory_failed
 * error whose reason is timeout, network, not_migrated (the project has no 0002), refused:<code>,
 * HTTP <status> or bad_answer; its message never holds a value that was sent. backfill(companies)
 * records every organization the gateway knows, once per slug and name. fetchImpl is the only way
 * out to the network.
 */
function createSupabaseDirectory({
  url,
  key,
  fetchImpl = globalThis.fetch,
  timeoutMs = 5000,
  syncTimeoutMs = 30_000,
  signal,
}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('The Supabase directory needs fetch');
  const headers = { apikey: key, 'Content-Type': 'application/json', Accept: 'application/json' };
  // A legacy service_role JWT also goes in Authorization. A secret key is no JWT, and Supabase
  // refuses one there, so it travels in apikey alone.
  if (!SECRET_KEY.test(key)) headers.Authorization = `Bearer ${key}`;

  async function call(name, p, ms = timeoutMs) {
    let response;
    try {
      response = await fetchImpl(`${url}/rest/v1/rpc/threatlint_directory_${name}`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ p }),
        redirect: 'error',
        signal: AbortSignal.any([AbortSignal.timeout(ms), ...(signal ? [signal] : [])]),
      });
    } catch (error) {
      throw failure(error?.name === 'TimeoutError' ? 'timeout' : 'network');
    }
    let body;
    try {
      body = await response.json();
    } catch (error) {
      if (error?.name === 'TimeoutError') throw failure('timeout');
      if (response.ok) throw failure('bad_answer');
      throw failure(`HTTP ${response.status}`);
    }
    if (!response.ok) {
      if (response.status === 404 && body?.code === 'PGRST202') throw failure('not_migrated');
      const refusal = body?.code === 'P0001' ? REFUSAL.exec(String(body.message || '')) : null;
      throw failure(refusal ? `refused:${refusal[1]}` : `HTTP ${response.status}`);
    }
    if (!body || typeof body !== 'object' || !ANSWERS[name].has(body.status))
      throw failure('bad_answer');
    return body;
  }

  /** 'created' or 'existing'. source is 'created' (POST /auth/organizations) or 'registered'. */
  async function recordOrganization({ organizationId, slug, name, source, creator }) {
    const p = defined({
      id: organizationId,
      slug,
      name,
      source,
      creator: creator ? person(creator) : undefined,
    });
    return (await call('record_organization', p)).status;
  }

  /** 'created', 'existing' or 'updated' (a new role ends the old membership and starts one). */
  async function recordMember({ organization, member, role, by }) {
    const p = defined({
      organization: organizationOf(organization),
      member: person(member),
      role,
      by: actor(by),
    });
    return (await call('record_member', p)).status;
  }

  /** 'removed', or 'absent' when the member had no live membership there. */
  async function removeMember({ organizationId, member, by }) {
    const p = defined({
      organization_id: organizationId,
      member: { issuer: member?.issuer, subject: member?.subject },
      by: actor(by),
    });
    return (await call('remove_member', p)).status;
  }

  /**
   * { created, updated, removed, existing }. members is the organization's whole list as it was
   * read at listedAt (epoch ms); a membership not on it that started earlier is ended.
   */
  async function syncMembers({ organization, members, listedAt, by }) {
    const p = defined({
      organization: organizationOf(organization),
      members: (Array.isArray(members) ? members : []).map(member => ({
        ...person(member),
        role: member?.role,
      })),
      listed_at: time(listedAt),
      by: actor(by),
    });
    const answer = await call('sync_members', p, syncTimeoutMs);
    if (!COUNTS.every(name => Number.isSafeInteger(answer[name]) && answer[name] >= 0))
      throw failure('bad_answer');
    return Object.fromEntries(COUNTS.map(name => [name, answer[name]]));
  }

  /** 'recorded', or 'unchanged' when the invitation's latest status and expiry are the same. */
  async function recordInvitation({
    id,
    organization,
    email,
    role,
    invitedBy,
    status,
    expiresAt,
    actor: by,
  }) {
    const p = defined({
      id,
      organization: organizationOf(organization),
      email: address(email),
      role,
      invited_by: person(invitedBy),
      status,
      expires_at: time(expiresAt),
      actor: actor(by),
    });
    return (await call('record_invitation', p)).status;
  }

  // organizationId -> JSON([slug, name]) of the last record that succeeded.
  const recorded = new Map();
  let running = null;
  async function run(companies, log) {
    let done = 0,
      failed = 0,
      reason = null,
      stopped = false;
    for (const { slug } of companies.list()) {
      const company = companies.get(slug);
      if (!company) continue;
      const signature = JSON.stringify([company.slug, company.name]);
      if (recorded.get(company.organizationId) === signature) continue;
      // The project cannot record any of the rest now; they are counted and tried within the hour.
      if (stopped) {
        failed += 1;
        continue;
      }
      try {
        await recordOrganization({
          organizationId: company.organizationId,
          slug: company.slug,
          name: company.name,
          source: 'registered',
        });
        recorded.set(company.organizationId, signature);
        done += 1;
      } catch (error) {
        reason ??= error?.reason || 'error';
        stopped = UNREACHABLE.has(error?.reason);
        failed += 1;
      }
    }
    if (reason === 'not_migrated')
      log(
        "Supabase directory: the team library's project has not applied deploy/supabase/migrations/0002_threatlint_history_encryption_directory.sql. Organization creation and member adds answer 503 until it is applied.",
      );
    else if (failed)
      log(
        `Supabase directory: ${failed} organization(s) are not recorded yet (${reason}); tried again within the hour.`,
      );
    return { recorded: done, failed };
  }

  /**
   * Records each organization of companies (createCompanies) as registered, in sequence, skipping
   * those already recorded with the same slug and name; a rename is recorded again. A failure is
   * logged once per run, with no names. A call while a run is in progress shares that run.
   */
  function backfill(companies, { log = message => console.error(message) } = {}) {
    running ??= run(companies, log).finally(() => {
      running = null;
    });
    return running;
  }

  return Object.freeze({
    recordOrganization,
    recordMember,
    removeMember,
    syncMembers,
    recordInvitation,
    backfill,
  });
}

module.exports = { createSupabaseDirectory };
