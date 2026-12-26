'use strict';

/**
 * Access through a GitHub organization, of a project with migration 0008, in memory: a part of
 * helpers/supabase-orgs-fake.cjs, whose people, organizations, memberships and events it uses. No test
 * reaches a real project.
 *
 * It copies deploy/supabase/migrations/0008_threatlint_github_access.sql: each function below names the
 * SQL function it follows and keeps the order of its checks, its codes, texts, events and answer keys.
 * Change the two together; helpers/organizations-conformance.cjs runs both. The functions of 0004 that
 * 0008 replaces are in supabase-orgs-fake.cjs. Not copied: waits (a busy organization refuses at once).
 *
 * startGithubAccess(project) puts the real Edge Function threatlint-github, with GitHub in memory
 * (github-app-stub.cjs), in front of the project:
 *
 *   github            GitHub: .organization, .member, .answers, .calls, … as the stub's header says
 *   link(org, { by, login, role, members, joined })   a GitHub organization (acme-corp) that org is
 *                     linked to, by its administrator, who owns it. joined are its members who are in
 *                     org through it already, members those who are not. No event, no try to connect
 *   ask(person, body) the function asked by person from another computer: { status, body }
 *   served            the bodies of the requests that arrived at fetchImpl for the function
 *   fetchImpl         the project's fetch, with the function
 */
const crypto = require('node:crypto');

/** The project's secret key, with which a request without a token runs as service_role. */
const SECRET_KEY = 'sb_secret_example';
const FUNCTION_PATH = '/functions/v1/threatlint-github';
/** Times are whole microseconds, as in supabase-orgs-fake.cjs. */
const SECOND = 1_000_000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** The settings 0008 adds, with their defaults. */
const GITHUB_SETTINGS = Object.freeze({
  github_links_per_project: 200,
  github_links_per_person: 3,
  daily_new_github_links: 20,
});
/** The desktop functions of 0008: their named arguments and types; '?' marks one with a default. */
const GITHUB_FUNCTIONS = Object.freeze({
  threatlint_github_link: { p_org: 'text' },
  threatlint_set_github_role: { p_org: 'text', p_role: 'text' },
  threatlint_unlink_github: { p_org: 'text' },
  threatlint_github_caller: { p_org: 'text?' },
});
/** Those of the Edge Function, for service_role alone. */
const SERVICE_FUNCTIONS = Object.freeze({
  threatlint_svc_github_candidates: { p_actor: 'bigint', p_scope: 'text' },
  threatlint_svc_github_scanned: { p_actor: 'bigint', p_position: 'uuid', p_done: 'boolean' },
  threatlint_svc_github_record: {
    p_link: 'uuid',
    p_app: 'bigint',
    p_as_of: 'timestamptz',
    p_installation: 'jsonb',
    p_checks: 'jsonb',
  },
  threatlint_svc_github_connect: {
    p_actor: 'bigint',
    p_org: 'text',
    p_app: 'bigint',
    p_installation: 'bigint',
    p_github_org: 'bigint',
    p_login: 'text',
    p_role: 'text',
  },
});
/** The events of 0008, which add one to the number of 'members'. */
const GITHUB_EVENTS = Object.freeze([
  ...['github_linked', 'github_unlinked', 'github_link_suspended', 'github_link_resumed'],
  ...['github_role_set', 'member_joined', 'member_left_github'],
]);
const AUTOMATIC = 'github_organization';
const GITHUB_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const GITHUB_LOGIN = /^(?=.{1,39}$)[A-Za-z0-9][A-Za-z0-9-]*(?:_[A-Za-z0-9]+)?$/;
const MAX_BIGINT = 9223372036854775807n;
/** The links in one batch of a pass, and the other people of a link in one call. */
const BATCH = 25;
const OTHERS = 20;
const NOT_LASTING =
  'you are an administrator through GitHub: only an administrator who was added to';
const TAKEN = 'this GitHub organization is connected to another Threatlint organization';

const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
/** GitHub numbers are texts here; they sort as numbers. */
const byNumber = (a, b) => a.length - b.length || compare(a, b);
const isPositive = number => number !== null && BigInt(number) > 0n;
/** greatest() and least() leave a null out. */
const greatest = (...values) =>
  values.filter(value => value !== null).reduce((a, b) => (a > b ? a : b), null);
const typeOf = value =>
  value === undefined || value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;

/** sent_checks: [{ githubId, member, login }] by person */
function sentChecks(checks, refuse) {
  if (!Array.isArray(checks) || checks.length > 50)
    refuse('invalid', 'the answers are a list of at most 50');
  const sent = new Map();
  for (const check of checks) {
    const number = isObject(check) ? check.githubId : null;
    const id = typeof number === 'number' ? String(number) : '';
    if (!/^[1-9][0-9]{0,18}$/.test(id) || BigInt(id) > MAX_BIGINT || sent.has(id))
      refuse('invalid', 'an answer names one GitHub account, once');
    const { member, login = null } = check;
    if (
      !(member === null || typeof member === 'boolean') ||
      !['string', 'null'].includes(typeOf(login)) ||
      (login !== null && !GITHUB_LOGIN.test(login)) ||
      (member && login === null)
    )
      refuse('invalid', 'an answer says whether the account is a member');
    sent.set(id, { githubId: id, member, login: login?.toLowerCase() ?? null });
  }
  return [...sent.values()].sort((a, b) => byNumber(a.githubId, b.githubId));
}

/** The operations of 0008 on a fake project; tools are the helpers of 0004's SQL that it has. */
function organizationGithub(project, tools) {
  const { deny, refuse, notSignedIn, lockTimeout, memberRole, requireAdministrator } = tools;
  const { current, currentOf, bindingRefusal, registerPerson, checkRole, isOpen, isBusy } = tools;
  const { insertMembership, endMembership, dropGrantsOf, forgetLast, logEvent } = tools;
  const { personRef, timestamp, clock } = tools;
  const links = new Map();
  const checks = new Map();
  const scans = new Map();
  for (const [name, value] of Object.entries(GITHUB_SETTINGS)) project.settings[name] ??= value;

  // ── Helpers ──

  const liveLinks = () => [...links.values()].filter(link => link.ended_at === null);
  const linkOf = orgId => liveLinks().find(link => link.org_id === orgId) ?? null;
  const checkOf = (link, githubId) => checks.get(`${link.id}|${githubId}`) ?? null;
  /** The person's row, made without an answer when there is none. */
  function rowFor(link, githubId) {
    const key = `${link.id}|${githubId}`;
    if (!checks.has(key))
      checks.set(key, {
        ...{ link_id: link.id, github_id: githubId, is_member: null, checked_at: null },
        ...{ unanswered_at: null, asked_at: null },
      });
    return checks.get(key);
  }
  const isAutomatic = row => row?.via === AUTOMATIC;
  const automaticIn = orgId => currentOf(orgId).filter(isAutomatic);

  /** is_confirmed, of a current membership */
  function isConfirmed(row) {
    if (!isAutomatic(row)) return true;
    const link = linkOf(row.org_id);
    const check = link && link.suspended_at === null ? checkOf(link, row.github_id) : null;
    if (!check?.is_member) return false;
    const now = clock();
    return (
      check.checked_at > now - HOUR ||
      (check.checked_at > now - DAY &&
        check.unanswered_at > now - HOUR &&
        check.unanswered_at > check.checked_at)
    );
  }
  /** Whether GitHub's last answer about the member is a no (sync_answer). */
  function isOver(row) {
    const link = linkOf(row.org_id);
    return Boolean(link) && checkOf(link, row.github_id)?.is_member === false;
  }

  /** is_lasting_administrator */
  function isLastingAdministrator(orgId, githubId) {
    const row = current(orgId, githubId);
    return row?.role === 'administrator' && row.accepted_at !== null && !isAutomatic(row);
  }
  /** require_lasting_administrator */
  function requireLastingAdministrator(actor, orgId) {
    requireAdministrator(actor, orgId);
    if (!isLastingAdministrator(orgId, actor))
      deny('forbidden', `${NOT_LASTING} this organization directly can do this`);
  }
  /** require_role_grant */
  function requireRoleGrant(actor, orgId, role) {
    if (role === 'administrator' && !isLastingAdministrator(orgId, actor))
      deny(
        'forbidden',
        `${NOT_LASTING} this organization directly can make someone an administrator`,
      );
  }

  /** may_join_through_github */
  const mayJoin = (orgId, githubId) =>
    ![...project.memberships.values()].some(
      row =>
        row.org_id === orgId &&
        row.github_id === githubId &&
        (row.ended_at === null || ['removed', 'left', 'declined'].includes(row.end_reason)),
    );

  /** end_github_memberships: of everybody, or of people; context.actor is null when nobody did it */
  function endMemberships({ actor, now }, orgId, reason, people = null) {
    const ending = automaticIn(orgId)
      .filter(row => people === null || people.includes(row.github_id))
      .sort((a, b) => byNumber(a.github_id, b.github_id));
    for (const row of ending) {
      const { github_id: githubId } = row;
      endMembership(row, null, 'github', now);
      logEvent({ actor, now }, orgId, 'member_left_github', {
        subject_github_id: Number(githubId),
        membership_id: row.id,
        role: row.role,
        reason,
      });
      const dropping = { actor: actor ?? githubId, now };
      dropGrantsOf(dropping, orgId, githubId, 'left_github', (kind, columns) =>
        logEvent(dropping, orgId, kind, columns),
      );
      if (reason !== null) forgetLast(orgId, githubId);
    }
    return ending.map(row => row.github_id);
  }
  /** end_github_link */
  function endLink(context, link, reason) {
    Object.assign(link, { ended_at: context.now, ended_by: context.actor, end_reason: reason });
    logEvent(context, link.org_id, 'github_unlinked', { reason });
    return endMemberships(context, link.org_id, reason);
  }
  /** end_organization_link, the trigger on a deleted organization */
  function endOrganizationLink(context, orgId) {
    const link = linkOf(orgId);
    if (link) endLink(context, link, 'organization_deleted');
  }

  function insertLink(columns) {
    const link = {
      id: crypto.randomUUID(),
      ...{ suspended_at: null, refused_since: null },
      ...{ ended_at: null, ended_by: null, end_reason: null },
      ...columns,
    };
    links.set(link.id, link);
    return link;
  }

  // ── The link, for the desktop ──

  /** op_github_link */
  function readLink({ actor }, { p_org: orgId }) {
    const role = memberRole(actor, orgId);
    const link = linkOf(orgId);
    const refusedSince = role === 'administrator' ? (link?.refused_since ?? null) : null;
    return {
      link: link && {
        githubOrganization: { id: Number(link.github_org_id), login: link.login },
        defaultRole: link.default_role,
        linkedBy: personRef(link.linked_by),
        linkedAt: timestamp(link.linked_at),
        suspended: link.suspended_at !== null,
        refusedSince: refusedSince === null ? null : timestamp(refusedSince),
      },
      mayChange: isLastingAdministrator(orgId, actor),
    };
  }

  /** require_github_link */
  function requireLink(actor, orgId) {
    requireLastingAdministrator(actor, orgId);
    return (
      linkOf(orgId) ??
      refuse('not_found', 'this organization is not connected to a GitHub organization')
    );
  }

  /** op_set_github_role */
  function setGithubRole(context, { p_org: orgId, p_role: role }) {
    const link = requireLink(context.actor, orgId);
    checkRole(role);
    if (role !== link.default_role) {
      const reason = link.default_role;
      link.default_role = role;
      logEvent(context, orgId, 'github_role_set', { role, reason });
    }
    return readLink(context, { p_org: orgId });
  }

  /** op_unlink_github */
  function unlink(context, { p_org: orgId }) {
    endLink(context, requireLink(context.actor, orgId), 'disconnected');
    return readLink(context, { p_org: orgId });
  }

  /** require_linkable */
  function requireLinkable(actor, orgId) {
    requireLastingAdministrator(actor, orgId);
    if (project.organizations.get(orgId).suspended_at !== null)
      refuse('suspended', 'this organization is suspended');
    if (linkOf(orgId))
      refuse(
        'conflict',
        'this organization is connected to a GitHub organization already; disconnect that one first',
      );
  }

  const scanOf = githubId =>
    scans.get(githubId) ?? {
      ...{ github_id: githubId, started_at: null, scanned_at: null, position: null },
      ...{ handed_at: null, handed_position: null, moved_at: null },
      ...{ connect_at: null, connect_hour_at: null, connect_count: 0 },
    };

  /** op_github_caller */
  function caller({ actor, now }, { p_org: orgId = null }) {
    if (orgId !== null) {
      requireLinkable(actor, orgId);
      const scan = scanOf(actor);
      const sameHour = scan.connect_hour_at !== null && scan.connect_hour_at > now - HOUR;
      if (
        (scan.connect_at !== null && scan.connect_at > now - 5 * SECOND) ||
        (sameHour && scan.connect_count >= 10)
      )
        refuse(
          'limit',
          'you tried to connect a GitHub organization too often; wait a few seconds, or an hour after 10 tries',
        );
      scans.set(actor, {
        ...scan,
        connect_at: now,
        connect_hour_at: sameHour ? scan.connect_hour_at : now,
        connect_count: sameHour ? scan.connect_count + 1 : 1,
      });
    }
    return { githubId: Number(actor) };
  }

  // ── For the Edge Function ──

  /** check_actor */
  function checkActor(actor) {
    if (!isPositive(actor)) notSignedIn();
  }

  /** claim_github_people */
  function claimPeople(now, link, actor, automatic) {
    const unclaimed = check => check.asked_at === null || check.asked_at <= now - 5 * MINUTE;
    const own = automatic ? checkOf(link, actor) : null;
    const actorIsDue =
      own &&
      unclaimed(own) &&
      (own.checked_at === null || own.checked_at < now - 5 * MINUTE || !own.is_member);
    const seen = check => greatest(check.checked_at, check.unanswered_at, check.asked_at) ?? 0;
    const isNo = check => check.is_member === false;
    const others = automaticIn(link.org_id)
      .filter(row => row.github_id !== actor)
      .map(row => rowFor(link, row.github_id))
      .filter(check => unclaimed(check) && (isNo(check) || seen(check) < now - 10 * MINUTE))
      .sort(
        (a, b) =>
          isNo(b) - isNo(a) || seen(a) - seen(b) || byNumber(String(a.github_id), b.github_id),
      )
      .slice(0, OTHERS);
    const claimed = [...(actorIsDue ? [own] : []), ...others];
    for (const check of claimed) check.asked_at = now;
    return [
      ...(actorIsDue ? [actor] : []),
      ...others.map(check => check.github_id).sort(byNumber),
    ].map(Number);
  }

  /** op_github_candidates */
  function candidates({ now }, { p_actor: actor, p_scope: scope }) {
    checkActor(actor);
    if (!['all', 'mine'].includes(scope)) refuse('invalid', 'the scope is all or mine');
    const byId = (a, b) => compare(a.id, b.id);
    let throttled = false;
    let more = false;
    let batch = [];
    if (scope === 'all') {
      const scan = { ...scanOf(actor) };
      const unfinished = scan.started_at !== null && scan.started_at > (scan.scanned_at ?? 0);
      if (unfinished) {
        const reported = scan.moved_at !== null && scan.moved_at >= scan.handed_at;
        throttled = now < scan.handed_at + (reported ? 2 : 15) * SECOND;
      } else
        throttled =
          scan.scanned_at !== null &&
          scan.scanned_at > now - 5 * MINUTE &&
          !liveLinks().some(link => link.linked_at > scan.started_at);
      if (throttled) more = unfinished;
      else {
        if (!unfinished) Object.assign(scan, { started_at: now, position: null });
        const next = liveLinks()
          .filter(link => scan.position === null || link.id > scan.position)
          .filter(link => mayJoin(link.org_id, actor))
          .sort(byId);
        more = next.length > BATCH;
        batch = next.slice(0, BATCH);
        scan.handed_at = now;
        scan.handed_position = batch.at(-1)?.id ?? null;
        if (!batch.length) scan.scanned_at = now;
      }
      scans.set(actor, scan);
    }

    const handedOut = (link, people) => ({
      id: link.id,
      appId: Number(link.app_id),
      installationId: Number(link.installation_id),
      githubOrgId: Number(link.github_org_id),
      people,
    });
    const mine = liveLinks()
      .map(link => ({ link, row: current(link.org_id, actor) }))
      .filter(({ row }) => row && row.accepted_at !== null)
      .sort((a, b) => byId(a.link, b.link));
    for (const { link } of mine)
      for (const row of automaticIn(link.org_id)) rowFor(link, row.github_id);
    const asked = mine
      .map(({ link, row }) => ({ link, people: claimPeople(now, link, actor, isAutomatic(row)) }))
      .filter(
        ({ link, people }) =>
          people.length > 0 || link.suspended_at !== null || link.looked_at < now - 5 * MINUTE,
      );
    return {
      asOf: timestamp(now),
      throttled,
      more,
      position: batch.at(-1)?.id ?? null,
      links: [
        ...asked.map(({ link, people }) => handedOut(link, people)),
        ...batch.map(link => ({ ...handedOut(link, [Number(actor)]), join: true })),
      ],
    };
  }

  /** op_github_scanned */
  function scanned({ now }, { p_actor: actor, p_position: reached, p_done: done }) {
    checkActor(actor);
    const scan = scans.get(actor);
    if (
      !scan ||
      reached === null ||
      scan.handed_position === null ||
      scan.started_at <= (scan.scanned_at ?? 0)
    )
      return;
    const upTo = reached < scan.handed_position ? reached : scan.handed_position;
    scan.position = greatest(upTo, scan.position);
    scan.moved_at = now;
    const left = liveLinks().some(link => link.id > scan.position && mayJoin(link.org_id, actor));
    if (done && !left) scan.scanned_at = now;
  }

  /** github_answer_counts */
  const answerCounts = (link, asOf, state) =>
    link.ended_at === null &&
    (asOf >= greatest(link.looked_at, link.suspended_at) ||
      (link.suspended_at === null && (state ?? 'active') === 'active'));

  /** github_answer_changes */
  function answerChanges(link, asOf, state, sent) {
    if (state === 'gone') return true;
    if (state === 'suspended')
      return (
        link.suspended_at === null ||
        link.suspended_at > link.looked_at ||
        automaticIn(link.org_id).length > 0
      );
    if (state !== 'active') return false;
    return (
      link.suspended_at !== null ||
      sent.some(({ githubId, member }) => {
        if ((checkOf(link, githubId)?.checked_at ?? 0) > asOf) return false;
        if (member) return mayJoin(link.org_id, githubId);
        return member === false && isAutomatic(current(link.org_id, githubId));
      })
    );
  }

  /** join_github_member: null, or why not */
  function join(now, link, { githubId, login }, asOf) {
    const { org_id: orgId } = link;
    const invited = [...project.invitations.values()].some(
      row =>
        row.org_id === orgId &&
        row.login === login &&
        isOpen(row, now) &&
        bindingRefusal(githubId, row) === null,
    );
    if (invited) return 'invited';
    if (currentOf(orgId).length >= project.settings.members_per_org) return 'full';
    // Before anything is written, as a refusal undoes what the SQL wrote of this person.
    try {
      registerPerson({ actor: githubId, now });
    } catch (error) {
      if (!error.message.startsWith('limit:')) throw error;
      return 'limit';
    }
    const lastSet = project.events.findLast(event => {
      const row = event.kind === 'role_set' && project.memberships.get(event.membership_id);
      return row && row.org_id === orgId && row.github_id === githubId && isAutomatic(row);
    });
    const row = insertMembership({
      org_id: orgId,
      github_id: githubId,
      role: lastSet?.role ?? link.default_role,
      via: AUTOMATIC,
      added_at: now,
      accepted_at: now,
    });
    Object.assign(rowFor(link, githubId), { is_member: true, checked_at: asOf });
    logEvent({ actor: githubId, now }, orgId, 'member_joined', {
      subject_github_id: Number(githubId),
      membership_id: row.id,
      role: row.role,
    });
    return null;
  }

  /** The installation as op_github_record takes it: { state, login, refused }, state null when unknown. */
  function sentInstallation(installation) {
    if (installation === null) return { state: null, login: null, refused: false };
    const {
      state = null,
      login = null,
      refused = null,
    } = isObject(installation) ? installation : {};
    if (
      !(state === null
        ? login === null && refused === true
        : ['active', 'suspended', 'gone'].includes(state)) ||
      !['string', 'null'].includes(typeOf(login)) ||
      (login !== null && !GITHUB_NAME.test(login)) ||
      !['boolean', 'null'].includes(typeOf(refused))
    )
      refuse(
        'invalid',
        'the installation is active, suspended or gone, or refused without a state',
      );
    return { state, login, refused: refused === true };
  }

  /** op_github_record */
  function record({ now }, args) {
    const { p_as_of: asOf } = args;
    let sent = sentChecks(args.p_checks, refuse);
    if (asOf === null || asOf > now || asOf < now - 10 * MINUTE)
      refuse('invalid', 'these answers are not of the last 10 minutes');
    const installation = sentInstallation(args.p_installation);
    let { state } = installation;
    if (state === null && sent.some(({ member }) => member !== null))
      refuse('invalid', 'an answer about a person needs the installation');
    const link = links.get(args.p_link) ?? refuse('not_found', 'there is no such link');
    if (link.app_id !== args.p_app) {
      state = null;
      installation.refused = false;
      sent = [];
    }

    const { org_id: orgId } = link;
    const said = { joined: [], ended: [], refused: [], busy: false };
    if (!answerCounts(link, asOf, state)) {
      // A no from before a suspension is kept.
      if (link.ended_at === null && state === 'active')
        for (const { githubId, member } of sent) {
          const check = member === false ? checkOf(link, githubId) : null;
          if (check && (check.checked_at ?? 0) <= asOf)
            Object.assign(check, { is_member: false, checked_at: asOf });
        }
      return said;
    }
    const context = { actor: null, now };
    const held = answerChanges(link, asOf, state, sent) && !isBusy(orgId);
    said.busy = !held && answerChanges(link, asOf, state, sent);
    const before = { ...link };
    if (said.busy && ['suspended', 'gone'].includes(state)) {
      // Later than looked_at until the memberships are ended, and the time of the newest such answer.
      if (link.suspended_at === null || link.suspended_at > link.looked_at)
        link.suspended_at = greatest(link.suspended_at, asOf);
      link.refused_since = null;
      return said;
    }
    if (state === 'gone') {
      said.ended = endLink(context, link, 'uninstalled').map(Number);
      return said;
    }
    if (state === 'suspended') {
      link.suspended_at ??= asOf;
      Object.assign(link, {
        ...{ looked_at: asOf, refused_since: null },
        login: installation.login ?? link.login,
      });
      if (held) {
        if (before.suspended_at === null || before.suspended_at > before.looked_at)
          logEvent(context, orgId, 'github_link_suspended');
        said.ended = endMemberships(context, orgId, 'suspended').map(Number);
      }
      return said;
    }

    if (state === 'active' && !said.busy && asOf >= link.looked_at) {
      const answered = sent.some(({ member }) => member !== null);
      Object.assign(link, {
        ...{ suspended_at: null, looked_at: asOf, login: installation.login ?? link.login },
        refused_since: installation.refused
          ? (link.refused_since ?? asOf)
          : answered
            ? null
            : link.refused_since,
      });
      // A suspension that was not recorded in full had no event either.
      if (before.suspended_at !== null && before.suspended_at <= before.looked_at)
        logEvent(context, orgId, 'github_link_resumed');
    } else if (state === null && installation.refused) {
      if (link.suspended_at === null && asOf >= link.looked_at) link.refused_since ??= asOf;
    }
    const late = new Set();
    const leavers = [];
    for (const { githubId, member } of sent) {
      const automatic = isAutomatic(current(orgId, githubId));
      const check = automatic ? rowFor(link, githubId) : checkOf(link, githubId);
      if (!check) continue;
      if ((check.checked_at ?? 0) > asOf) {
        // Something newer is known of them.
        late.add(githubId);
        continue;
      }
      if (member === null) check.unanswered_at = greatest(check.unanswered_at, asOf);
      else Object.assign(check, { is_member: member, checked_at: asOf });
      // Answered, and still to be ended: handed out again at once.
      if (said.busy && member === false) check.asked_at = null;
      if (member === false && automatic) leavers.push(githubId);
    }
    if (!held) return said;
    if (leavers.length)
      said.ended = endMemberships(context, orgId, 'not_a_member', leavers).map(Number);
    for (const each of sent) {
      if (!each.member || late.has(each.githubId) || !mayJoin(orgId, each.githubId)) continue;
      const reason = join(now, link, each, asOf);
      if (reason === null) said.joined.push(Number(each.githubId));
      else said.refused.push({ githubId: Number(each.githubId), reason });
    }
    return said;
  }

  /** op_github_connect */
  function connect(context, args) {
    const { p_actor: actor, p_org: orgId, p_app: app, p_installation: installation } = args;
    const { p_github_org: githubOrg, p_login: login, p_role: role } = args;
    const { now } = context;
    checkActor(actor);
    if (
      ![app, installation, githubOrg].every(isPositive) ||
      login === null ||
      !GITHUB_NAME.test(login)
    )
      refuse('invalid', 'the GitHub organization is missing');
    checkRole(role);
    memberRole(actor, orgId);
    const holder = liveLinks().find(link => link.github_org_id === githubOrg) ?? null;
    const replaced = holder?.app_id === app && holder.installation_id !== installation;
    if (isBusy(orgId) || (replaced && isBusy(holder.org_id))) lockTimeout();
    requireLinkable(actor, orgId);
    if (holder && holder.app_id !== app) refuse('conflict', TAKEN);
    if (holder && !replaced)
      refuse(
        'conflict',
        `${TAKEN}; one of its owners can end that by uninstalling the Threatlint app on GitHub and installing it again`,
      );

    // The limits come before the end of the replaced link here, as a refusal undoes that in the SQL.
    const live = liveLinks().filter(link => link !== holder);
    const limits = project.settings;
    if (live.filter(link => link.linked_by === actor).length >= limits.github_links_per_person)
      refuse(
        'limit',
        'you have the most connections to GitHub organizations that one person may; disconnect one first',
      );
    if (live.length >= limits.github_links_per_project)
      refuse('limit', 'Threatlint takes no more connections to GitHub organizations at the moment');
    const today = [...links.values()].filter(link => link.linked_at > now - DAY);
    if (today.length >= limits.daily_new_github_links)
      refuse(
        'limit',
        'Threatlint takes no more connections to GitHub organizations today; try again tomorrow',
      );
    const own = today.filter(link => link.linked_by === actor).length;
    if (own * 3 >= limits.daily_new_github_links)
      refuse(
        'limit',
        'you made the most connections to GitHub organizations that one person may in a day; try again tomorrow',
      );
    if (holder) endLink({ actor: null, now }, holder, 'uninstalled');
    insertLink({
      ...{ org_id: orgId, github_org_id: githubOrg, app_id: app, installation_id: installation },
      ...{ login, default_role: role, linked_by: actor, linked_at: now, looked_at: now },
    });
    logEvent({ actor, now }, orgId, 'github_linked', { role });
    return readLink({ actor }, { p_org: orgId });
  }

  // ── For tests: rows changed as the project owner would, without events ──

  /** Everything known of GitHub and of who asked becomes ms older, as if that time had passed. */
  function age(ms) {
    for (const row of [...links.values(), ...checks.values(), ...scans.values()])
      for (const [name, value] of Object.entries(row))
        if (/_(at|since)$/.test(name) && !name.startsWith('ended') && value !== null)
          row[name] = value - ms * 1000;
  }

  /** GitHub just said whether the person is a member: only their row, no join and no end. */
  function answered(orgId, person, member = true) {
    const link = linkOf(orgId);
    if (!link) throw new TypeError('this organization has no link');
    Object.assign(rowFor(link, String(person.githubId)), {
      is_member: member,
      checked_at: clock(),
    });
  }

  /** Links an organization, by its administrator `by`: the id of the link. */
  function link(orgId, by, { id = 9001, login = 'acme-corp', installation = 7001, ...more } = {}) {
    if (linkOf(orgId)) throw new TypeError('this organization has a link');
    const { app = 424242, role = 'administrator' } = more;
    const now = clock();
    return insertLink({
      ...{ org_id: orgId, github_org_id: String(id), app_id: String(app), login },
      ...{ installation_id: String(installation), default_role: role, linked_by: by },
      ...{ linked_at: now, looked_at: now },
    }).id;
  }

  return {
    rows: { links, checks, scans },
    ...{ linkOf, link, answered, age },
    ...{ isAutomatic, isConfirmed, isOver, isLastingAdministrator },
    ...{ requireLastingAdministrator, requireRoleGrant, endMemberships, endOrganizationLink },
    operations: {
      threatlint_github_link: readLink,
      threatlint_set_github_role: setGithubRole,
      threatlint_unlink_github: unlink,
      threatlint_github_caller: caller,
      threatlint_svc_github_candidates: candidates,
      threatlint_svc_github_scanned: scanned,
      threatlint_svc_github_record: record,
      threatlint_svc_github_connect: connect,
    },
  };
}

/**
 * The real Edge Function in front of any project with 0008 and this secret key, over a GitHub in
 * memory: { github, app, handle, ask(token, body) }. now is the project's clock.
 */
async function githubFunction({ url, key, fetchImpl, now }) {
  // Loaded here, as it makes a key: most tests of organizations need no GitHub.
  const {
    APP_ID,
    createClock,
    createGithub,
    githubAccessService,
  } = require('./github-app-stub.cjs');
  const clock = { ...createClock(), now };
  const github = createGithub({ clock });
  const handle = await githubAccessService(
    (target, init) => (String(target).startsWith(url) ? fetchImpl : github.fetchImpl)(target, init),
    { now, timers: clock.timers, secretKeys: JSON.stringify({ default: SECRET_KEY }) },
  );
  async function ask(token, body) {
    const answer = await handle(
      new Request(`${url}${FUNCTION_PATH}`, {
        method: 'POST',
        headers: { apikey: key, Authorization: `Bearer ${token}` },
        body: JSON.stringify(body),
      }),
    );
    return { status: answer.status, body: await answer.json() };
  }
  return { github, app: APP_ID, handle, ask };
}

async function startGithubAccess(project) {
  const { stub } = project;
  const { fetchImpl: toProject, url, key } = stub;
  const access = await githubFunction({ url, key, fetchImpl: toProject, now: () => stub.now() });
  const { github, app, handle } = access;
  const served = [];
  return {
    ...{ github, served },
    ask(person, body) {
      const token = `github-access-${crypto.randomUUID()}`;
      stub.tokens.set(token, person);
      return access.ask(token, body);
    },
    link(org, { by, login = 'acme-corp', role = 'administrator', members = [], joined = [] } = {}) {
      const corp = github.organization({ login });
      const { id, installation } = corp;
      const link = project.github.link(org, { by, id, installation, app, login, role });
      const { linked_by: githubId } = project.github.links.get(link);
      const owner = { githubId, login: project.people.get(githubId).login };
      github.member(corp, owner, { role: 'admin' });
      for (const person of [...members, ...joined]) github.member(corp, person);
      for (const person of joined) project.member(org, person, role, { automatic: true });
      return corp;
    },
    async fetchImpl(target, init) {
      if (new URL(String(target)).pathname !== FUNCTION_PATH) return toProject(target, init);
      served.push(JSON.parse(init.body));
      return handle(new Request(target, init));
    },
  };
}

module.exports = {
  organizationGithub,
  githubFunction,
  startGithubAccess,
  ...{ GITHUB_FUNCTIONS, SERVICE_FUNCTIONS, GITHUB_SETTINGS, GITHUB_EVENTS, AUTOMATIC },
  SECRET_KEY,
};
