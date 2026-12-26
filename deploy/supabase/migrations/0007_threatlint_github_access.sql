-- Access through a GitHub organization, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 13): the members of a GitHub organization that
-- installed the project's Threatlint GitHub App get into the one organization linked to it, without an
-- invitation, and lose that access when they leave the GitHub organization.
--
-- Apply it as the project's postgres role, after 0006 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: tables, columns and indexes are created only when missing, a check is
-- replaced only when it lacks what this migration needs, functions are replaced, triggers are dropped
-- and created again, and the grants are applied again. The owner's limits in
-- threatlint_private.settings stay as they are. 0005 and 0006 can still be applied again after it.
--
-- A membership of this kind is automatic (via 'github_organization'); every other one is lasting. An
-- automatic membership counts only while GitHub confirms it (is_confirmed): without a confirmation it
-- is paused, and it ends when GitHub says that the person is no member, when the App is suspended or
-- uninstalled, and with the link or the organization. A lasting membership, accepted or not, is
-- changed by none of this. An automatic administrator has every right of one but three: deleting the
-- organization, the link itself, and making a lasting administrator. So an organization always keeps
-- an administrator who does not depend on GitHub, and nobody becomes one through GitHub.
--
-- The database never asks GitHub. The Edge Function threatlint-github does, and records the answers
-- through public.threatlint_svc_* (EXECUTE for service_role alone, and refused in any other session).
-- The rest follows 0004 to 0006: a person is their GitHub number; every rule is written once as
-- threatlint_private.op_*(p_actor bigint, ...), with a wrapper public.threatlint_* for the desktop
-- (EXECUTE for authenticated); no API role reads a table; nothing is deleted; a refusal is raised as
-- '<code>: <text>' with 0004's codes. The web gateway has no entrance to the link, but its twins of
-- 0004's operations follow the same rules, as those are in op_*.
--
-- Locks are taken in one order: the organization's row (two: by id), the lock 'threatlint_github_link'
-- (a new link only), the link's row, github_checks by person, memberships, people by person, and 0004's
-- lock for new people last. A call that finds only under the link's row that it needs the
-- organization's does not take it any more: it says that it was busy.
--
-- What it creates, all in threatlint_private: github_links, github_checks, github_scans. It adds three
-- columns to settings (limits), more kinds of events, one kind of membership with its own end reason,
-- and one trigger to organizations. It replaces those functions of 0004 whose rules change, as 0004 is
-- not applied again after 0005; a comment above each says what differs.

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0006')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0006_threatlint_organization_decisions.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
  -- The checks below need these tables for themselves. They are taken in the order in which requests
  -- take them, and the wait is short: while the project is busy this fails and nothing was changed.
  perform set_config('lock_timeout', '5s', true);
  lock table threatlint_private.organizations, threatlint_private.memberships,
    threatlint_private.events in access exclusive mode;
end
$$;

-- ── Tables ───────────────────────────────────────────────────────────────────

-- The limits of this migration, beside those of 0004 to 0006: the live links of the project and of the
-- person who made them, and the links made in a day.
alter table threatlint_private.settings
  add column if not exists github_links_per_project integer not null default 200
    check (github_links_per_project >= 0),
  add column if not exists github_links_per_person integer not null default 3
    check (github_links_per_person >= 0),
  add column if not exists daily_new_github_links integer not null default 20
    check (daily_new_github_links >= 0);

-- An automatic membership is accepted when it is made and is nobody's grant. When it ends because of
-- GitHub or the link (end_reason 'github'), no person ended it (ended_by null); who disconnected is in
-- the link and the events. The list of events is 0005's, which sets it again whenever it is applied.
do $$
declare
  v_check record;
begin
  for v_check in
    select k.relation, k.conname, k.definition
    from (values
      ('threatlint_private.memberships', 'memberships_via_check', 'github_organization',
        $c$check (via in (
          'creator', 'github_account', 'github_login', 'email_invitation', 'github_organization'
        ))$c$),
      ('threatlint_private.memberships', 'memberships_end_reason_check', 'github',
        $c$check (end_reason in ('removed', 'left', 'declined', 'revoked', 'dropped', 'github'))$c$),
      ('threatlint_private.memberships', 'memberships_end_check', 'github',
        $c$check (
          (ended_at is null) = (end_reason is null)
          and (ended_by is null) = (ended_at is null or end_reason = 'github')
          and (end_reason not in ('declined', 'revoked', 'dropped') or accepted_at is null)
          and (end_reason <> 'github' or (via = 'github_organization' and accepted_at is not null))
        )$c$),
      ('threatlint_private.memberships', 'memberships_kind_check', 'github_organization',
        $c$check (
          (via = 'github_login') = (invitation_id is not null)
          and (via in ('github_account', 'email_invitation')) = (pinned_login is not null)
          and (via in ('github_account', 'email_invitation')) = (added_by is not null)
          and (via <> 'github_organization' or accepted_at is not null)
        )$c$),
      ('threatlint_private.events', 'events_kind_check', 'member_left_github',
        $c$check (kind in (
          'person_synced', 'membership_bound', 'invitation_used', 'invitation_skipped',
          'invitation_deferred', 'organization_created', 'membership_accepted', 'membership_declined',
          'organization_opened', 'member_left', 'organization_deleted', 'member_added',
          'invitation_created', 'invitation_superseded', 'invitation_revoked', 'membership_revoked',
          'role_set', 'member_removed', 'invitation_dropped', 'membership_dropped', 'report_published',
          'report_deleted',
          'integration_saved', 'integration_default_set', 'integration_default_cleared',
          'integration_removed', 'integration_secret_set', 'integration_secret_ended', 'credential_used',
          'setting_set',
          'github_linked', 'github_unlinked', 'github_link_suspended', 'github_link_resumed',
          'github_role_set', 'member_joined', 'member_left_github'
        ))$c$)
    ) as k(relation, conname, needs, definition)
      left join pg_constraint c on c.conrelid = k.relation::regclass and c.conname = k.conname
    where strpos(coalesce(pg_get_constraintdef(c.oid), ''), quote_literal(k.needs)) = 0
  loop
    execute format('alter table %s drop constraint if exists %I, add constraint %I %s',
      v_check.relation, v_check.conname, v_check.conname, v_check.definition);
  end loop;
end
$$;
-- The role an administrator set for a person, looked up when they join again.
create index if not exists events_role_set_idx
  on threatlint_private.events (membership_id) where kind = 'role_set';

-- The GitHub organization that an organization is linked to: one row per link, live or ended. Both are
-- in at most one live link. The installation is the App's in the GitHub organization, so it also says
-- which App and which GitHub organization it is; both are kept because GitHub no longer answers for an
-- installation that is gone, and because github_org_id is what must be free. login is the GitHub
-- organization's name as GitHub last gave it, to show; it decides nothing.
create table if not exists threatlint_private.github_links (
  id uuid primary key default gen_random_uuid(),
  org_id text not null references threatlint_private.organizations (id),
  github_org_id bigint not null check (github_org_id > 0),
  app_id bigint not null check (app_id > 0),
  installation_id bigint not null check (installation_id > 0),
  login text not null check (login ~ '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$'),
  -- What someone who joins gets, unless an administrator set a role for them before.
  default_role text not null check (default_role in ('administrator', 'analyst', 'viewer')),
  linked_by bigint not null check (linked_by > 0),
  linked_at timestamptz not null default now(),
  -- The time of the newest answer about the installation that counted: an older one changes nothing.
  looked_at timestamptz not null,
  -- Since when the App is suspended on GitHub. Later than looked_at: access ended at once, and the
  -- memberships are still to be ended, as the organization was busy.
  suspended_at timestamptz,
  -- Since when GitHub does not let the App read the members.
  refused_since timestamptz,
  ended_at timestamptz,
  -- The GitHub number of who disconnected it, or deleted the organization (null when the project owner
  -- did not say who); nobody for one that was uninstalled.
  ended_by bigint,
  end_reason text check (end_reason in ('disconnected', 'uninstalled', 'organization_deleted')),
  constraint github_links_end_check check (
    (ended_at is null) = (end_reason is null)
    and (ended_at is not null or ended_by is null)
    and (end_reason <> 'disconnected' or ended_by is not null)
    and (end_reason <> 'uninstalled' or ended_by is null)
  )
);
create unique index if not exists github_links_github_org_key
  on threatlint_private.github_links (github_org_id) where ended_at is null;
create unique index if not exists github_links_org_key
  on threatlint_private.github_links (org_id) where ended_at is null;
create index if not exists github_links_linked_idx on threatlint_private.github_links (linked_at);

-- What GitHub last said about a person of a link: only of those who are or were automatic members
-- through it. The times are those of the question, not of the recording. Both null: never answered.
create table if not exists threatlint_private.github_checks (
  link_id uuid not null references threatlint_private.github_links (id),
  github_id bigint not null check (github_id > 0),
  is_member boolean,
  checked_at timestamptz,
  -- When GitHub was last asked about them and gave no answer. A check that was cut short leaves nothing.
  unanswered_at timestamptz,
  -- When they were last handed out to be asked about.
  asked_at timestamptz,
  primary key (link_id, github_id),
  constraint github_checks_answer_check check ((is_member is null) = (checked_at is null))
);

-- How far a person's look at all links has come, and their tries to connect: what keeps one person from
-- using up the requests of the App. No foreign key to people: both come before the first sync.
create table if not exists threatlint_private.github_scans (
  github_id bigint primary key check (github_id > 0),
  -- The pass over all links: when it began, and when one was last finished. Unfinished: began later.
  started_at timestamptz,
  scanned_at timestamptz,
  -- The last link of the unfinished pass that was really asked about.
  position uuid,
  -- The batch handed out last: when, its last link, and when it was reported as asked about.
  handed_at timestamptz,
  handed_position uuid,
  moved_at timestamptz,
  -- The last try to connect, and the tries in the hour that began with connect_hour_at.
  connect_at timestamptz,
  connect_hour_at timestamptz,
  connect_count integer not null default 0 check (connect_count >= 0)
);

-- ── No deletes ───────────────────────────────────────────────────────────────

-- As in 0004: row level security on (no policy: only the functions below read these tables), and
-- triggers that refuse DELETE and TRUNCATE. Each fires always.
do $$
declare
  v_table text;
begin
  foreach v_table in array array['github_links', 'github_checks', 'github_scans'] loop
    execute format('alter table threatlint_private.%I enable row level security', v_table);
    execute format('drop trigger if exists %I on threatlint_private.%I',
      v_table || '_no_delete', v_table);
    execute format(
      'create trigger %I before delete on threatlint_private.%I for each row execute function threatlint_private.no_delete()',
      v_table || '_no_delete', v_table
    );
    execute format('alter table threatlint_private.%I enable always trigger %I',
      v_table, v_table || '_no_delete');
    execute format('drop trigger if exists %I on threatlint_private.%I',
      v_table || '_no_truncate', v_table);
    execute format(
      'create trigger %I before truncate on threatlint_private.%I for each statement execute function threatlint_private.no_delete()',
      v_table || '_no_truncate', v_table
    );
    execute format('alter table threatlint_private.%I enable always trigger %I',
      v_table, v_table || '_no_truncate');
  end loop;
end
$$;

-- ── Helpers ──────────────────────────────────────────────────────────────────

-- Refuses unless the request runs as service_role, the project's secret key, also with a stray grant.
-- PostgREST sets the role of each request, and a security definer function does not change that
-- setting. Neither session_user's memberships nor current_user would do: PostgREST's session user is
-- authenticator, a member of service_role whoever asks, and current_user is this function's owner.
create or replace function threatlint_private.svc_session()
returns void
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if current_setting('role', true) is distinct from 'service_role'
      and session_user <> 'service_role' then
    perform threatlint_private.deny('forbidden', 'only the Threatlint service may call this');
  end if;
end
$$;

-- Whether a current membership of this kind (p_via) counts now: a lasting one always, an automatic one
-- while the organization's live link is not suspended and GitHub's last answer says that the person is
-- a member. An answer is good for an hour, and for 24 hours while GitHub is asked and does not answer.
create or replace function threatlint_private.is_confirmed(
  p_org text,
  p_github_id bigint,
  p_via text
)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce(p_via <> 'github_organization', false) or exists (
    select 1
    from threatlint_private.github_links l
      join threatlint_private.github_checks c on c.link_id = l.id and c.github_id = p_github_id
    where l.org_id = p_org and l.ended_at is null and l.suspended_at is null
      and c.is_member
      and (
        c.checked_at > now() - interval '1 hour'
        or (
          c.checked_at > now() - interval '24 hours'
          and c.unanswered_at > now() - interval '1 hour'
          and c.unanswered_at > c.checked_at
        )
      )
  )
$$;

-- Whether p_github_id is a current accepted administrator of p_org who does not depend on GitHub.
create or replace function threatlint_private.is_lasting_administrator(
  p_org text,
  p_github_id bigint
)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null
      and m.role = 'administrator' and m.accepted_at is not null and m.via <> 'github_organization'
  )
$$;

-- require_administrator, for what an automatic administrator may not do: deleting the organization and
-- everything about its link.
create or replace function threatlint_private.require_lasting_administrator(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.require_administrator(p_actor, p_org);
  if not threatlint_private.is_lasting_administrator(p_org, p_actor) then
    perform threatlint_private.deny('forbidden',
      'you are an administrator through GitHub: only an administrator who was added to this organization directly can do this');
  end if;
end
$$;

-- Refuses an automatic administrator who gives someone the role administrator for good: a second
-- account would keep what their own loses when they leave GitHub. The caller holds the organization's
-- row and has checked that the actor is an administrator.
create or replace function threatlint_private.require_role_grant(
  p_actor bigint,
  p_org text,
  p_role text
)
returns void
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if p_role = 'administrator'
      and not threatlint_private.is_lasting_administrator(p_org, p_actor) then
    perform threatlint_private.deny('forbidden',
      'you are an administrator through GitHub: only an administrator who was added to this organization directly can make someone an administrator');
  end if;
end
$$;

-- Whether p_github_id may join p_org through its link: they have no current membership there, and none,
-- automatic or lasting, ever ended because they were removed, left or declined. Later rows do not
-- change that: only an administrator brings such a person back, with a lasting membership.
create or replace function threatlint_private.may_join_through_github(
  p_org text,
  p_github_id bigint
)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select not exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id
      and (m.ended_at is null or m.end_reason in ('removed', 'left', 'declined'))
  )
$$;

-- Ends current automatic memberships of p_org, the only way GitHub or the link ends one: all of them,
-- or those of p_people. p_reason says why, for the events: not_a_member, disconnected, uninstalled,
-- suspended or organization_deleted; null when a lasting membership takes its place, and then the
-- person goes on with the organization they opened last. What each had granted is dropped, by p_actor
-- when a person did this, else by the one whose membership ends, as for somebody who leaves. Answers
-- whose memberships ended. The caller holds the organization's row (FOR UPDATE).
create or replace function threatlint_private.end_github_memberships(
  p_org text,
  p_reason text,
  p_actor bigint default null,
  p_people bigint[] default null
)
returns bigint[]
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_row record;
  v_ended bigint[] := array[]::bigint[];
begin
  for v_row in
    select m.id, m.github_id, m.role from threatlint_private.memberships m
    where m.org_id = p_org and m.ended_at is null and m.via = 'github_organization'
      and (p_people is null or m.github_id = any (p_people))
    order by m.github_id
  loop
    update threatlint_private.memberships m
      set ended_at = now(), end_reason = 'github'
      where m.id = v_row.id;
    perform threatlint_private.log_event(
      p_actor, p_org, 'member_left_github', p_subject => v_row.github_id, p_membership => v_row.id,
      p_role => v_row.role, p_reason => p_reason
    );
    perform threatlint_private.drop_grants_of(
      coalesce(p_actor, v_row.github_id), p_org, v_row.github_id, 'left_github'
    );
    v_ended := v_ended || v_row.github_id;
  end loop;
  if p_reason is not null then
    perform 1 from threatlint_private.people p
      where p.github_id = any (v_ended) and p.last_org_id = p_org
      order by p.github_id
      for update;
    update threatlint_private.people p set last_org_id = null
      where p.github_id = any (v_ended) and p.last_org_id = p_org;
  end if;
  return v_ended;
end
$$;

-- Ends the live link p_link of p_org (disconnected, uninstalled or organization_deleted) and every
-- automatic membership there; answers whose. The caller holds the organization's row (FOR UPDATE).
create or replace function threatlint_private.end_github_link(
  p_link uuid,
  p_org text,
  p_reason text,
  p_actor bigint
)
returns bigint[]
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  update threatlint_private.github_links l
    set ended_at = now(), ended_by = p_actor, end_reason = p_reason
    where l.id = p_link and l.ended_at is null;
  if not found then
    return array[]::bigint[];
  end if;
  perform threatlint_private.log_event(p_actor, p_org, 'github_unlinked', p_reason => p_reason);
  return threatlint_private.end_github_memberships(p_org, p_reason, p_actor);
end
$$;

-- A deleted organization keeps no link: its GitHub organization is free for another one, whoever
-- deleted it, the project owner by hand included.
create or replace function threatlint_private.end_organization_link()
returns trigger
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.end_github_link(l.id, new.id, 'organization_deleted', new.deleted_by)
    from threatlint_private.github_links l
    where l.org_id = new.id and l.ended_at is null;
  return null;
end
$$;
drop trigger if exists organizations_end_github_link on threatlint_private.organizations;
create trigger organizations_end_github_link
  after update of deleted_at on threatlint_private.organizations
  for each row when (old.deleted_at is null and new.deleted_at is not null)
  execute function threatlint_private.end_organization_link();
alter table threatlint_private.organizations
  enable always trigger organizations_end_github_link;

-- ── The functions of 0004 whose rules change ─────────────────────────────────
--
-- Each is 0004's with its signature, settings and grants, and does the same where no organization is
-- linked. 0004 has the full comment; what is said here is what differs.

-- Differs from 0004: the events of a link and of automatic memberships move the organization's
-- number of 'members' too. Each is written while the organization's row is held (FOR UPDATE), as the
-- others.
create or replace function threatlint_private.log_event(
  p_actor bigint,
  p_org text,
  p_kind text,
  p_subject bigint default null,
  p_membership uuid default null,
  p_invitation uuid default null,
  p_report text default null,
  p_role text default null,
  p_reason text default null,
  p_count integer default null
)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  insert into threatlint_private.events (
    actor, org_id, kind, subject_github_id, membership_id, invitation_id, report_id, role, reason,
    count
  )
  values (
    p_actor, p_org, p_kind, p_subject, p_membership, p_invitation, p_report, p_role, p_reason,
    p_count
  );
  select threatlint_private.record_change(p_org, 'members')
  where p_kind in (
    'membership_bound', 'invitation_used', 'membership_accepted', 'membership_declined',
    'member_left', 'member_added', 'invitation_created', 'invitation_superseded',
    'invitation_revoked', 'membership_revoked', 'role_set', 'member_removed', 'invitation_dropped',
    'membership_dropped',
    'github_linked', 'github_unlinked', 'github_link_suspended', 'github_link_resumed',
    'github_role_set', 'member_joined', 'member_left_github'
  )
$$;


-- Differs from 0004: an automatic membership counts only while it is confirmed, so someone who is
-- paused may not delete reports there now.
create or replace function threatlint_private.cannot_delete_in(p_actor bigint, p_org text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select not exists (
    select 1 from threatlint_private.organizations o
    where o.id = p_org and o.created_by = p_actor
  ) and not exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
      and m.accepted_at is not null and m.role in ('administrator', 'analyst')
      and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
  )
$$;


-- Differs from 0004: an automatic membership counts only while it is confirmed, before the lock and
-- under it. Without a confirmation the caller is refused as a stranger is, not_member and at once.
create or replace function threatlint_private.member_role(
  p_actor bigint,
  p_org text,
  p_lock text default null,
  p_accepted boolean default true
)
returns text
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_role text;
  v_accepted boolean;
begin
  select m.role, m.accepted_at is not null into v_role, v_accepted
    from threatlint_private.memberships m
      join threatlint_private.organizations o on o.id = m.org_id
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
      and o.deleted_at is null
      and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via);
  if found and p_lock is not null then
    perform set_config('lock_timeout', '3s', true);
    if p_lock = 'update' then
      perform 1 from threatlint_private.organizations o
        where o.id = p_org and o.deleted_at is null for update;
    else
      perform 1 from threatlint_private.organizations o
        where o.id = p_org and o.deleted_at is null for share;
    end if;
    select m.role, m.accepted_at is not null into v_role, v_accepted
      from threatlint_private.memberships m
        join threatlint_private.organizations o on o.id = m.org_id
      where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
        and o.deleted_at is null
        and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via);
  end if;
  if not found then
    perform threatlint_private.deny('not_member', 'you are not a member of this organization');
  end if;
  if p_accepted and not v_accepted then
    perform threatlint_private.deny(
      'not_accepted', 'accept the invitation to this organization first'
    );
  end if;
  return v_role;
end
$$;


-- Differs from 0004: only a lasting administrator counts, one who does not depend on GitHub.
create or replace function threatlint_private.other_administrator(p_org text, p_github_id bigint)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id <> p_github_id and m.ended_at is null
      and m.role = 'administrator' and m.accepted_at is not null and m.via <> 'github_organization'
  )
$$;


-- Differs from 0004: the entry also says how the membership was made (via) and whether it is
-- lasting, that is, not automatic; an automatic one that is not confirmed has no entry (null).
create or replace function threatlint_private.org_entry(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'id', o.id,
    'slug', o.slug,
    'name', o.name,
    'role', m.role,
    'accepted', m.accepted_at is not null,
    'opened', m.opened_at is not null,
    'suspended', o.suspended_at is not null,
    'addedBy', threatlint_private.person_ref(coalesce(m.added_by, i.invited_by)),
    'addedAt', m.added_at,
    'createdAt', o.created_at,
    'via', m.via,
    'lasting', m.via <> 'github_organization'
  )
  from threatlint_private.memberships m
    join threatlint_private.organizations o on o.id = m.org_id
    left join threatlint_private.invitations i on i.id = m.invitation_id
  where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null and o.deleted_at is null
    and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
$$;


-- Differs from 0004: paused says, to administrators only, that GitHub does not confirm this
-- automatic membership now, so the person has no access; others get null.
create or replace function threatlint_private.member_json(p_membership uuid, p_administrator boolean)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'githubId', case when m.accepted_at is not null then m.github_id end,
    'login', case when m.accepted_at is not null then p.login else coalesce(i.login, m.pinned_login) end,
    'name', case when m.accepted_at is not null then p.display_name end,
    'role', m.role,
    'via', m.via,
    'invitedAs', case when m.accepted_at is null then coalesce(i.login, m.pinned_login) end,
    'invitation', case when p_administrator and m.accepted_at is null then m.invitation_id end,
    'addedBy', threatlint_private.person_ref(coalesce(m.added_by, i.invited_by)),
    'addedAt', m.added_at,
    'accepted', m.accepted_at is not null,
    'paused', case when p_administrator
      then not threatlint_private.is_confirmed(m.org_id, m.github_id, m.via) end
  )
  from threatlint_private.memberships m
    left join threatlint_private.people p on p.github_id = m.github_id
    left join threatlint_private.invitations i on i.id = m.invitation_id
  where m.id = p_membership
$$;


-- Differs from 0004: organizations and lastOrgId leave out an automatic membership that is not
-- confirmed, and paused names those organizations, [{id, name}], so a client can tell a pause from
-- an end. One where GitHub's last answer was that the person is no member is in neither: that
-- membership is over, and only its row has still to be ended.
create or replace function threatlint_private.sync_answer(p_actor bigint)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'person', jsonb_build_object('githubId', p_actor, 'login', p.login, 'name', p.display_name),
    'organizations', coalesce((
      select jsonb_agg(threatlint_private.org_entry(p_actor, o.id) order by lower(o.name), o.id)
      from threatlint_private.memberships m
        join threatlint_private.organizations o on o.id = m.org_id
      where m.github_id = p_actor and m.ended_at is null and o.deleted_at is null
        and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
    ), '[]'::jsonb),
    'paused', coalesce((
      select jsonb_agg(jsonb_build_object('id', o.id, 'name', o.name) order by lower(o.name), o.id)
      from threatlint_private.memberships m
        join threatlint_private.organizations o on o.id = m.org_id
      where m.github_id = p_actor and m.ended_at is null and o.deleted_at is null
        and not threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
        and not exists (
          select 1
          from threatlint_private.github_links l
            join threatlint_private.github_checks c on c.link_id = l.id and c.github_id = p_actor
          where l.org_id = m.org_id and l.ended_at is null and not c.is_member
        )
    ), '[]'::jsonb),
    'canCreate', threatlint_private.can_create(p_actor),
    'lastOrgId', case when exists (
      select 1 from threatlint_private.memberships m
        join threatlint_private.organizations o on o.id = m.org_id
      where m.org_id = p.last_org_id and m.github_id = p_actor and m.ended_at is null
        and m.accepted_at is not null and o.deleted_at is null
        and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
    ) then p.last_org_id end,
    'minimumClient', (select s.minimum_client from threatlint_private.settings s where s.id)
  )
  from (select 1) one
    left join threatlint_private.people p on p.github_id = p_actor
$$;


-- Differs from 0004: it guards the lasting administrators alone, so an automatic one may always go,
-- and the last lasting one never.
create or replace function threatlint_private.keep_an_administrator()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if old.role = 'administrator' and old.accepted_at is not null and old.ended_at is null
      and old.via <> 'github_organization'
      and (tg_op = 'DELETE' or new.role <> 'administrator' or new.accepted_at is null
        or new.ended_at is not null or new.org_id <> old.org_id
        or new.via = 'github_organization')
      and exists (
        select 1 from threatlint_private.organizations o
        where o.id = old.org_id and o.deleted_at is null
      )
      and not exists (
        select 1 from threatlint_private.memberships m
        where m.org_id = old.org_id and m.ended_at is null and m.role = 'administrator'
          and m.accepted_at is not null and m.via <> 'github_organization'
      ) then
    raise exception using errcode = 'P0001',
      message = 'last_admin: an organization keeps at least one administrator';
  end if;
  return null;
end
$$;


-- Differs from 0004: an automatic membership counts only while it is confirmed.
create or replace function threatlint_private.my_org_ids()
returns setof text
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select m.org_id
  from threatlint_private.memberships m
    join threatlint_private.organizations o on o.id = m.org_id
  where m.github_id = threatlint_private.caller_github_id()
    and m.ended_at is null and m.accepted_at is not null and o.deleted_at is null
    and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
$$;


-- Differs from 0004: an automatic membership counts only while it is confirmed.
create or replace function threatlint_private.accepted_in(p_parts text[])
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select p_parts is not null and exists (
    select 1 from threatlint_private.memberships m
      join threatlint_private.organizations o on o.id = m.org_id
    where m.org_id = p_parts[1] and m.github_id = threatlint_private.caller_github_id()
      and m.ended_at is null and m.accepted_at is not null and o.deleted_at is null
      and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
  )
$$;


-- Differs from 0004: an automatic membership counts only while it is confirmed.
create or replace function threatlint_private.may_upload_object(p_name text)
returns boolean
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_actor bigint := threatlint_private.caller_github_id();
  v_uid uuid := auth.uid();
  v_parts text[] := threatlint_private.object_parts(p_name);
  v_settings threatlint_private.settings;
  v_org threatlint_private.organizations%rowtype;
  v_reports bigint;
  v_quota numeric;
  v_objects bigint;
  v_bytes numeric;
  v_most bigint;
  v_most_bytes numeric;
  v_here bigint;
  v_here_bytes numeric;
  v_files bigint;
  v_published numeric;
  v_daily numeric;
begin
  if v_actor is null or v_uid is null or v_parts is null then
    return false;
  end if;
  select * into v_settings from threatlint_private.settings s where s.id;
  if not found then
    return false;
  end if;
  select * into v_org from threatlint_private.organizations o
    where o.id = v_parts[1] and o.deleted_at is null;
  if not found or v_org.suspended_at is not null then
    return false;
  end if;
  if not exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = v_parts[1] and m.github_id = v_actor and m.ended_at is null
      and m.accepted_at is not null and m.role in ('administrator', 'analyst')
      and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
  ) then
    return false;
  end if;
  if exists (
    select 1 from public.threatlint_reports r
    where r.org_id = v_parts[1] and r.id = v_parts[2] and r.owner_github_id <> v_actor
  ) then
    return false;
  end if;

  select coalesce(sum(t.objects), 0), coalesce(sum(t.bytes), 0),
      coalesce(sum(t.objects) filter (where t.org_id = v_parts[1]), 0),
      coalesce(sum(t.bytes) filter (where t.org_id = v_parts[1]), 0)
    into v_objects, v_bytes, v_here, v_here_bytes
    from threatlint_private.upload_totals t
    where t.owner_id = v_uid::text;
  v_most := 3 * v_settings.person_report_quota::bigint + 100;
  v_most_bytes := v_settings.person_byte_quota + floor(v_settings.person_byte_quota / 16.0);
  if v_objects >= v_most or v_bytes >= v_most_bytes then
    -- Only now, as few people come this far: without what they published where they may not delete it.
    select v_objects - count(*), v_bytes - coalesce(sum(threatlint_private.object_size(o.metadata)), 0)
      into v_objects, v_bytes
      from public.threatlint_reports r
        join public.threatlint_report_files f
          on f.org_id = r.org_id and f.report_id = r.id and f.version = r.version
        join storage.objects o
          on o.bucket_id = 'threatlint-reports'
            and o.name = f.org_id || '/' || f.report_id || '/' || f.version || '/report.' || f.format
      where r.owner_github_id = v_actor and r.deleted_at is null and o.owner_id = v_uid::text
        and threatlint_private.cannot_delete_in(v_actor, r.org_id);
    if v_objects >= v_most or v_bytes >= v_most_bytes then
      return false;
    end if;
  end if;

  v_reports := coalesce(v_org.report_quota, v_settings.org_report_quota);
  v_quota := coalesce(v_org.byte_quota, v_settings.org_byte_quota);
  select count(*), coalesce(sum(f.size), 0)
    into v_files, v_published
    from public.threatlint_reports r
      join public.threatlint_report_files f
        on f.org_id = r.org_id and f.report_id = r.id and f.version = r.version
    where r.org_id = v_parts[1] and r.deleted_at is null and r.owner_github_id <> v_actor;
  if v_files + v_here >= 3 * v_reports + 100
      or v_published + v_here_bytes >= v_quota + floor(v_quota / 16) then
    return false;
  end if;

  v_daily := case when (v_quota > v_settings.org_byte_quota
        or v_reports > v_settings.org_report_quota)
      and v_quota >= v_settings.org_byte_quota and v_reports >= v_settings.org_report_quota
    then v_settings.daily_upload_bytes
    else v_settings.daily_upload_bytes - floor(v_settings.daily_upload_bytes / 4.0) end;
  select coalesce(sum(h.bytes), 0) into v_bytes
    from threatlint_private.upload_hours h
    where h.hour >= date_trunc('hour', now() - interval '1 day', 'UTC');
  return v_bytes < v_daily;
end
$$;


-- Differs from 0004 in step 3: where the person's current membership is automatic, the invitation
-- makes them a lasting member. The automatic membership ends (what they had granted is dropped) and
-- the new one is accepted already, as they were in; it keeps when they first opened the
-- organization. An invitation they made themselves does not: it is used, as for any member. The rest
-- of the sync's rules are those above op_sync_person in 0004.
create or replace function threatlint_private.op_sync_person(
  p_actor bigint,
  p_user_id uuid,
  p_login text,
  p_name text,
  p_fresh_at timestamptz
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_settings threatlint_private.settings;
  v_login text := lower(btrim(p_login));
  -- No name when it holds an at sign (person_name).
  v_name text := threatlint_private.person_name(p_name);
  v_fresh timestamptz := coalesce(p_fresh_at, '-infinity'::timestamptz);
  v_person threatlint_private.people%rowtype;
  v_orgs text[];
  v_locked text[];
  v_deferred text[] := array[]::text[];
  v_org text;
  v_invitation record;
  v_reason text;
  v_kept uuid[] := array[]::uuid[];
  v_membership uuid;
  v_automatic threatlint_private.memberships%rowtype;
  v_replaces boolean;
  v_used record;
begin
  perform threatlint_private.check_actor(p_actor);
  v_settings := threatlint_private.settings_row();
  if v_login is null or v_login !~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$' then
    v_login := null;
  end if;
  perform set_config('lock_timeout', '3s', true);

  -- 1. Whether this sign-in's login is current, checked under the login's lock.
  if v_login is not null then
    perform pg_advisory_xact_lock(hashtext('threatlint_login'), hashtext(v_login));
  end if;
  select * into v_person from threatlint_private.people p where p.github_id = p_actor;
  if v_login is not null and (
    (v_person.login is distinct from v_login and v_person.login_seen_at > v_fresh)
    or exists (
      select 1 from threatlint_private.people p
      where p.login = v_login and p.github_id <> p_actor and p.login_seen_at > v_fresh
    )
  ) then
    v_login := null;
  end if;

  -- 2. The organizations this sign-in may bind into, read without a lock, then at most 50 of them
  -- locked. An organization another transaction holds, or past the 50, is left for a later sign-in.
  select coalesce(array_agg(distinct i.org_id), array[]::text[]) into v_orgs
    from threatlint_private.invitations i
      join threatlint_private.organizations o on o.id = i.org_id
    where i.login = v_login
      and i.status = 'pending' and i.expires_at > now()
      and i.created_at <= p_fresh_at
      and o.deleted_at is null
      and threatlint_private.binding_refusal(p_actor, i.org_id, i.invited_by, i.created_at) is null;
  for v_invitation in
    select d.id, d.org_id, d.role, d.reason
    from (
      select i.id, i.org_id, i.role, i.created_at,
        threatlint_private.binding_refusal(p_actor, i.org_id, i.invited_by, i.created_at) as reason
      from threatlint_private.invitations i
        join threatlint_private.organizations o on o.id = i.org_id
      where i.login = v_login
        and i.status = 'pending' and i.expires_at > now()
        and i.created_at <= p_fresh_at
        and o.deleted_at is null
        and i.org_id <> all (v_orgs)
    ) d
    where d.reason is not null
    order by d.created_at, d.id
    limit 50
  loop
    perform threatlint_private.log_event(
      p_actor, v_invitation.org_id, 'invitation_skipped', p_invitation => v_invitation.id,
      p_role => v_invitation.role, p_reason => v_invitation.reason
    );
  end loop;
  -- The limit applies to the rows locked: a row another transaction holds is skipped and not counted.
  select coalesce(array_agg(l.id order by l.id), array[]::text[]) into v_locked
    from (
      select o.id
      from threatlint_private.organizations o
      where o.id = any (v_orgs) and o.deleted_at is null
      order by o.id
      limit 50
      for update skip locked
    ) l;
  for v_org in
    select o.id from threatlint_private.organizations o
    where o.id = any (v_orgs) and o.id <> all (v_locked) and o.deleted_at is null
    order by o.id
  loop
    v_deferred := v_deferred || v_org;
    if cardinality(v_deferred) <= 50 then
      perform threatlint_private.log_event(
        p_actor, v_org, 'invitation_deferred',
        p_reason => case when cardinality(v_locked) = 50 and v_org > v_locked[50]
          then 'past_sync_limit' else 'organization_busy' end
      );
    end if;
  end loop;
  for v_invitation in
    select i.id, i.org_id, i.role, i.invited_by, i.created_at
    from threatlint_private.invitations i
      join threatlint_private.organizations o on o.id = i.org_id
    where i.org_id = any (v_locked)
      and i.login = v_login
      and i.status = 'pending' and i.expires_at > now()
      and i.created_at <= p_fresh_at
      and o.deleted_at is null
    order by i.created_at, i.id
    for update of i
  loop
    v_reason := threatlint_private.binding_refusal(
      p_actor, v_invitation.org_id, v_invitation.invited_by, v_invitation.created_at
    );
    if v_reason is not null then
      perform threatlint_private.log_event(
        p_actor, v_invitation.org_id, 'invitation_skipped', p_invitation => v_invitation.id,
        p_role => v_invitation.role, p_reason => v_reason
      );
    else
      v_kept := v_kept || v_invitation.id;
    end if;
  end loop;

  -- 3. One membership per organization where the person has none, with the least-privileged role;
  -- 4. the invitations it matched there are used (also where the person is a member already, whose
  -- role stays as it is).
  for v_invitation in
    select distinct on (i.org_id) i.id, i.org_id, i.role, i.invited_by
    from threatlint_private.invitations i
    where i.id = any (v_kept)
    order by i.org_id,
      case i.role when 'viewer' then 0 when 'analyst' then 1 else 2 end, i.created_at, i.id
  loop
    v_membership := null;
    select * into v_automatic from threatlint_private.memberships m
      where m.org_id = v_invitation.org_id and m.github_id = p_actor and m.ended_at is null
        and m.via = 'github_organization' and v_invitation.invited_by <> p_actor;
    v_replaces := found;
    if v_replaces then
      perform threatlint_private.end_github_memberships(
        v_invitation.org_id, null, p_actor, array[p_actor]
      );
    end if;
    if not exists (
      select 1 from threatlint_private.memberships m
      where m.org_id = v_invitation.org_id and m.github_id = p_actor and m.ended_at is null
    ) then
      if not v_replaces and (
        select count(*) from threatlint_private.memberships m
        where m.org_id = v_invitation.org_id and m.ended_at is null
      ) >= v_settings.members_per_org then
        perform threatlint_private.log_event(
          p_actor, v_invitation.org_id, 'invitation_skipped', p_invitation => v_invitation.id,
          p_role => v_invitation.role, p_reason => 'organization_full'
        );
        continue;
      end if;
      -- Its inviter is the invitation's (invited_by), not copied into added_by.
      insert into threatlint_private.memberships (
        org_id, github_id, role, via, invitation_id, added_at, accepted_at, opened_at
      ) values (
        v_invitation.org_id, p_actor, v_invitation.role, 'github_login', v_invitation.id, now(),
        case when v_replaces then now() end, v_automatic.opened_at
      )
      on conflict (org_id, github_id) where ended_at is null do nothing
      returning id into v_membership;
      if v_membership is not null then
        perform threatlint_private.log_event(
          p_actor, v_invitation.org_id, 'membership_bound', p_subject => v_invitation.invited_by,
          p_membership => v_membership, p_invitation => v_invitation.id, p_role => v_invitation.role
        );
      end if;
    end if;
    for v_used in
      update threatlint_private.invitations i
      set status = 'used', status_at = now(), status_by = p_actor
      where i.id = any (v_kept) and i.org_id = v_invitation.org_id
      returning i.id, i.role
    loop
      perform threatlint_private.log_event(
        p_actor, v_invitation.org_id, 'invitation_used', p_membership => v_membership,
        p_invitation => v_used.id, p_role => v_used.role
      );
    end loop;
  end loop;

  -- 4. The person is recorded and updated (after the organizations' locks, as every membership
  -- change takes them in that order). The people rows written here (the person's, the login's stale
  -- holder's, the Supabase user's former one's) are locked first, in github_id order. The new-person
  -- lock comes last.
  perform 1 from threatlint_private.people p
    where p.github_id = p_actor
      or (v_login is not null and p.login = v_login)
      or (p_user_id is not null and p.user_id = p_user_id)
    order by p.github_id
    for update;
  if v_login is not null then
    update threatlint_private.people p set login = null
      where p.login = v_login and p.github_id <> p_actor;
  end if;
  if p_user_id is not null then
    update threatlint_private.people p set user_id = null
      where p.user_id = p_user_id and p.github_id <> p_actor;
  end if;
  perform threatlint_private.register_person(p_actor);
  -- The person's own record of another login seen after p_fresh_at (another session's sync that
  -- committed since step 1) is kept, as step 1 would have kept it.
  update threatlint_private.people p set
      user_id = coalesce(p_user_id, p.user_id),
      login = case when v_login is null
          or (p.login is distinct from v_login and p.login_seen_at > v_fresh)
        then p.login else v_login end,
      display_name = coalesce(v_name, p.display_name),
      login_seen_at = case when v_login is null
          or (p.login is distinct from v_login and p.login_seen_at > v_fresh)
        then p.login_seen_at else greatest(p.login_seen_at, p_fresh_at) end
    where p.github_id = p_actor;
  -- reason: the client (desktop or gateway); count: the organizations left for a later sign-in.
  perform threatlint_private.log_event(
    p_actor, null, 'person_synced',
    p_reason => case when p_user_id is null then 'gateway' else 'desktop' end,
    p_count => cardinality(v_deferred)
  );
  return threatlint_private.sync_answer(p_actor)
    || jsonb_build_object('retrySoon', cardinality(v_deferred) > 0);
end
$$;


-- Differs from 0004: only the last lasting administrator is refused last_admin; an automatic one may
-- always leave.
create or replace function threatlint_private.op_leave_organization(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_membership uuid;
  v_role text;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org, 'update', false);
  if threatlint_private.is_lasting_administrator(p_org, p_actor)
      and not threatlint_private.other_administrator(p_org, p_actor) then
    perform threatlint_private.refuse('last_admin',
      'you are the only administrator: make someone else an administrator first, or delete the organization');
  end if;
  update threatlint_private.memberships m
    set ended_at = now(), ended_by = p_actor, end_reason = 'left'
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
    returning m.id, m.role into v_membership, v_role;
  perform threatlint_private.log_event(
    p_actor, p_org, 'member_left', p_subject => p_actor, p_membership => v_membership,
    p_role => v_role
  );
  perform threatlint_private.drop_grants_of(p_actor, p_org, p_actor, 'left');
  update threatlint_private.people p set last_org_id = null
    where p.github_id = p_actor and p.last_org_id = p_org;
end
$$;


-- Differs from 0004: an automatic administrator is refused (forbidden). The organization's trigger
-- ends the link and the automatic memberships; the people rows are locked before that, as it writes
-- some of them.
create or replace function threatlint_private.op_delete_organization(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_reports integer;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_lasting_administrator(p_actor, p_org);
  -- In github_id order, as the sync locks the ones it writes: an update alone would lock them in the
  -- order it meets them.
  perform 1 from threatlint_private.people p
    where p.last_org_id = p_org
    order by p.github_id
    for update;
  update public.threatlint_reports r set deleted_at = v_now, deleted_by = p_actor
    where r.org_id = p_org and r.deleted_at is null;
  get diagnostics v_reports = row_count;
  update threatlint_private.organizations o set deleted_at = now(), deleted_by = p_actor
    where o.id = p_org;
  update threatlint_private.people p set last_org_id = null where p.last_org_id = p_org;
  perform threatlint_private.log_event(p_actor, p_org, 'organization_deleted', p_count => v_reports);
end
$$;


-- Differs from 0004: an automatic administrator adds no administrator (forbidden). An account whose
-- current membership is automatic is no conflict: that membership ends (what they had granted is
-- dropped) and the new one, with the role chosen here, is accepted already, as they were in; it
-- keeps when they first opened the organization. They have a place already, so they do not count
-- toward members_per_org. Nobody makes their own membership lasting (conflict): it would outlast the
-- one that allows it.
create or replace function threatlint_private.op_add_member(
  p_actor bigint,
  p_org text,
  p_github_id bigint,
  p_login text,
  p_name text,
  p_role text,
  p_via text default 'github_account',
  p_invited_at timestamptz default null
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_settings threatlint_private.settings;
  v_login text := lower(btrim(p_login));
  v_name text := threatlint_private.person_name(p_name);
  v_added_at timestamptz := now();
  v_membership uuid;
  v_automatic threatlint_private.memberships%rowtype;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_administrator(p_actor, p_org);
  if p_github_id is null or p_github_id <= 0 then
    perform threatlint_private.refuse('invalid', 'the GitHub account number is missing');
  end if;
  if v_login is null or v_login !~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$' then
    perform threatlint_private.refuse('invalid', 'that is not a GitHub username');
  end if;
  if p_role is null or p_role not in ('administrator', 'analyst', 'viewer') then
    perform threatlint_private.refuse('invalid', 'the role is administrator, analyst or viewer');
  end if;
  perform threatlint_private.require_role_grant(p_actor, p_org, p_role);
  if p_via is null or p_via not in ('github_account', 'email_invitation') then
    perform threatlint_private.refuse('invalid', 'a member is added by github_account or email_invitation');
  end if;
  if (p_via = 'email_invitation') <> (p_invited_at is not null) or p_invited_at > now() then
    perform threatlint_private.refuse('invalid',
      'an emailed invitation needs the time it was made (p_invited_at), and nothing else takes one');
  end if;
  v_settings := threatlint_private.settings_row();
  select * into v_automatic from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null
      and m.via = 'github_organization' and m.github_id <> p_actor;
  if (select count(*) from threatlint_private.memberships m
      where m.org_id = p_org and m.ended_at is null
        and m.id is distinct from v_automatic.id) >= v_settings.members_per_org then
    perform threatlint_private.refuse('limit',
      'this organization has ' || v_settings.members_per_org || ' members, the most it may have');
  end if;
  if threatlint_private.recent_adds(p_org) >= v_settings.adds_per_org_per_hour then
    perform threatlint_private.refuse('limit',
      'this organization added ' || v_settings.adds_per_org_per_hour
        || ' people in the last hour; try again later');
  end if;
  if exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null
      and m.id is distinct from v_automatic.id
  ) then
    perform threatlint_private.refuse('conflict', '@' || v_login || ' is a member already');
  end if;
  if p_via = 'email_invitation' and exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id
      and m.end_reason in ('removed', 'left', 'declined') and m.ended_at >= p_invited_at
  ) then
    perform threatlint_private.deny('forbidden',
      '@' || v_login || ' left, declined or was removed after this invitation was sent; send a new one');
  end if;
  if v_automatic.id is not null then
    perform threatlint_private.end_github_memberships(p_org, null, p_actor, array[p_github_id]);
  end if;
  insert into threatlint_private.memberships (
    org_id, github_id, role, via, pinned_login, added_by, added_at, accepted_at, opened_at
  ) values (
    p_org, p_github_id, p_role, p_via, v_login, p_actor, v_added_at,
    case when v_automatic.id is not null then v_added_at end, v_automatic.opened_at
  )
  returning id into v_membership;
  perform threatlint_private.log_event(
    p_actor, p_org, 'member_added', p_subject => p_github_id, p_membership => v_membership,
    p_role => p_role, p_reason => p_via
  );
  if v_automatic.id is not null then
    return threatlint_private.member_json(v_membership, true);
  end if;
  return jsonb_build_object(
    'githubId', p_github_id,
    'login', v_login,
    'name', v_name,
    'role', p_role,
    'via', p_via,
    'invitedAs', v_login,
    'invitation', null,
    'addedBy', threatlint_private.person_ref(p_actor),
    'addedAt', v_added_at,
    'accepted', false,
    'paused', false
  );
end
$$;


-- Differs from 0004: an automatic administrator invites no administrator (forbidden).
create or replace function threatlint_private.op_invite(
  p_actor bigint,
  p_org text,
  p_login text,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_settings threatlint_private.settings;
  v_login text := lower(btrim(p_login));
  v_existing uuid;
  v_id uuid;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_administrator(p_actor, p_org);
  if v_login is null or v_login !~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$' then
    perform threatlint_private.refuse('invalid', 'that is not a GitHub username');
  end if;
  if p_role is null or p_role not in ('administrator', 'analyst', 'viewer') then
    perform threatlint_private.refuse('invalid', 'the role is administrator, analyst or viewer');
  end if;
  perform threatlint_private.require_role_grant(p_actor, p_org, p_role);
  v_settings := threatlint_private.settings_row();
  select i.id into v_existing from threatlint_private.invitations i
    where i.org_id = p_org and i.login = v_login and i.status = 'pending';
  if (select count(*) from threatlint_private.invitations i
      where i.org_id = p_org and i.status = 'pending' and i.expires_at > now()
        and i.id is distinct from v_existing)
      >= v_settings.pending_per_org then
    perform threatlint_private.refuse('limit',
      'this organization has ' || v_settings.pending_per_org
        || ' pending invitations, the most it may have');
  end if;
  if threatlint_private.recent_adds(p_org) >= v_settings.adds_per_org_per_hour then
    perform threatlint_private.refuse('limit',
      'this organization added ' || v_settings.adds_per_org_per_hour
        || ' people in the last hour; try again later');
  end if;
  if v_existing is not null then
    update threatlint_private.invitations i
      set status = 'superseded', status_at = now(), status_by = p_actor
      where i.id = v_existing;
    perform threatlint_private.log_event(
      p_actor, p_org, 'invitation_superseded', p_invitation => v_existing
    );
  end if;
  insert into threatlint_private.invitations (
    org_id, login, role, invited_by, created_at, expires_at
  ) values (p_org, v_login, p_role, p_actor, now(), now() + interval '7 days')
  returning id into v_id;
  perform threatlint_private.log_event(
    p_actor, p_org, 'invitation_created', p_invitation => v_id, p_role => p_role
  );
  return threatlint_private.invitation_json(v_id);
end
$$;


-- Differs from 0004: an automatic administrator makes no lasting member an administrator
-- (forbidden), but sets any role of an automatic one, whose role lasts beyond a new join
-- (join_github_member). Only the last lasting administrator is refused last_admin.
create or replace function threatlint_private.op_set_role(
  p_actor bigint,
  p_org text,
  p_github_id bigint,
  p_role text
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_member threatlint_private.memberships%rowtype;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_administrator(p_actor, p_org);
  if p_role is null or p_role not in ('administrator', 'analyst', 'viewer') then
    perform threatlint_private.refuse('invalid', 'the role is administrator, analyst or viewer');
  end if;
  select * into v_member from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null
      and (m.accepted_at is not null or m.via in ('creator', 'github_account', 'email_invitation'));
  if not found then
    perform threatlint_private.refuse('not_found', 'this organization has no such member');
  end if;
  if v_member.via <> 'github_organization' then
    perform threatlint_private.require_role_grant(p_actor, p_org, p_role);
  end if;
  if v_member.role = 'administrator' and v_member.accepted_at is not null
      and v_member.via <> 'github_organization'
      and p_role <> 'administrator'
      and not threatlint_private.other_administrator(p_org, p_github_id) then
    perform threatlint_private.refuse('last_admin',
      'this is the only administrator: make someone else an administrator first');
  end if;
  update threatlint_private.memberships m set
      role = p_role,
      added_by = case when m.accepted_at is null then p_actor else m.added_by end,
      added_at = case when m.accepted_at is null then now() else m.added_at end
    where m.id = v_member.id;
  -- reason: the previous role.
  perform threatlint_private.log_event(
    p_actor, p_org, 'role_set', p_subject => p_github_id, p_membership => v_member.id,
    p_role => p_role, p_reason => v_member.role
  );
  if v_member.role = 'administrator' and p_role <> 'administrator' then
    perform threatlint_private.drop_grants_of(p_actor, p_org, p_github_id, 'demoted');
  end if;
end
$$;


-- Differs from 0004: only the last lasting administrator is refused last_admin.
create or replace function threatlint_private.op_remove_member(
  p_actor bigint,
  p_org text,
  p_github_id bigint
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_member threatlint_private.memberships%rowtype;
  v_logins text[];
  v_row record;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_administrator(p_actor, p_org);
  select * into v_member from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null
      and (m.accepted_at is not null or m.via in ('creator', 'github_account', 'email_invitation'));
  if not found then
    perform threatlint_private.refuse('not_found', 'this organization has no such member');
  end if;
  if v_member.role = 'administrator' and v_member.accepted_at is not null
      and v_member.via <> 'github_organization'
      and not threatlint_private.other_administrator(p_org, p_github_id) then
    perform threatlint_private.refuse('last_admin',
      'this is the only administrator: make someone else an administrator first');
  end if;
  select array_remove(array[
      (select p.login from threatlint_private.people p where p.github_id = p_github_id),
      v_member.pinned_login,
      (select i.login from threatlint_private.invitations i where i.id = v_member.invitation_id)
    ], null)
    into v_logins;
  update threatlint_private.memberships m
    set ended_at = now(), ended_by = p_actor, end_reason = 'removed'
    where m.id = v_member.id;
  perform threatlint_private.log_event(
    p_actor, p_org, 'member_removed', p_subject => p_github_id, p_membership => v_member.id,
    p_role => v_member.role
  );
  perform threatlint_private.drop_grants_of(p_actor, p_org, p_github_id, 'removed');
  for v_row in
    update threatlint_private.invitations i
    set status = 'revoked', status_at = now(), status_by = p_actor
    where i.org_id = p_org and i.login = any (v_logins) and i.status = 'pending'
      and i.expires_at > now()
    returning i.id, i.role
  loop
    perform threatlint_private.log_event(
      p_actor, p_org, 'invitation_revoked', p_subject => p_github_id, p_invitation => v_row.id,
      p_role => v_row.role, p_reason => 'member_removed'
    );
  end loop;
  update threatlint_private.people p set last_org_id = null
    where p.github_id = p_github_id and p.last_org_id = p_org;
end
$$;


-- Differs from 0004: null also for an automatic membership that is not confirmed.
create or replace function threatlint_private.op_membership(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'role', m.role,
    'accepted', m.accepted_at is not null,
    'slug', o.slug,
    'name', o.name,
    'suspended', o.suspended_at is not null
  )
  from threatlint_private.memberships m
    join threatlint_private.organizations o on o.id = m.org_id
  where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
    and o.deleted_at is null
    and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
$$;


-- ── Operations: the link, for the desktop ────────────────────────────────────

-- The live link of p_org, for every accepted member: {link, mayChange}. link is null without one, else
-- {githubOrganization: {id, login}, defaultRole, linkedBy, linkedAt, suspended, refusedSince};
-- refusedSince says, to administrators only, since when GitHub does not let the App read the members.
-- mayChange: the caller is a lasting administrator.
create or replace function threatlint_private.op_github_link(p_actor bigint, p_org text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_role text;
begin
  perform threatlint_private.check_actor(p_actor);
  v_role := threatlint_private.member_role(p_actor, p_org);
  return jsonb_build_object(
    'link', (
      select jsonb_build_object(
        'githubOrganization', jsonb_build_object('id', l.github_org_id, 'login', l.login),
        'defaultRole', l.default_role,
        'linkedBy', threatlint_private.person_ref(l.linked_by),
        'linkedAt', l.linked_at,
        'suspended', l.suspended_at is not null,
        'refusedSince', case when v_role = 'administrator' then l.refused_since end
      )
      from threatlint_private.github_links l
      where l.org_id = p_org and l.ended_at is null
    ),
    'mayChange', threatlint_private.is_lasting_administrator(p_org, p_actor)
  );
end
$$;

-- The live link of p_org for a change of it: a lasting administrator, with the organization's row and
-- then the link's locked FOR UPDATE; not_found without a link.
create or replace function threatlint_private.require_github_link(p_actor bigint, p_org text)
returns threatlint_private.github_links
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_link threatlint_private.github_links;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_lasting_administrator(p_actor, p_org);
  select * into v_link from threatlint_private.github_links l
    where l.org_id = p_org and l.ended_at is null
    for update;
  if not found then
    perform threatlint_private.refuse(
      'not_found', 'this organization is not connected to a GitHub organization'
    );
  end if;
  return v_link;
end
$$;

-- Sets the role of those who join from now on; who is a member already keeps theirs.
create or replace function threatlint_private.op_set_github_role(
  p_actor bigint,
  p_org text,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_link threatlint_private.github_links;
begin
  v_link := threatlint_private.require_github_link(p_actor, p_org);
  if p_role is null or p_role not in ('administrator', 'analyst', 'viewer') then
    perform threatlint_private.refuse('invalid', 'the role is administrator, analyst or viewer');
  end if;
  if p_role <> v_link.default_role then
    update threatlint_private.github_links l set default_role = p_role where l.id = v_link.id;
    -- reason: the previous role.
    perform threatlint_private.log_event(
      p_actor, p_org, 'github_role_set', p_role => p_role, p_reason => v_link.default_role
    );
  end if;
  return threatlint_private.op_github_link(p_actor, p_org);
end
$$;

-- Ends the link and every automatic membership there.
create or replace function threatlint_private.op_unlink_github(p_actor bigint, p_org text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_link threatlint_private.github_links;
begin
  v_link := threatlint_private.require_github_link(p_actor, p_org);
  perform threatlint_private.end_github_link(v_link.id, p_org, 'disconnected', p_actor);
  return threatlint_private.op_github_link(p_actor, p_org);
end
$$;

-- Who may link p_org: a lasting administrator, with the organization's row locked FOR UPDATE; not
-- while it is suspended (suspended), nor while it has a live link (conflict).
create or replace function threatlint_private.require_linkable(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.require_lasting_administrator(p_actor, p_org);
  perform threatlint_private.require_not_suspended(p_org);
  if exists (
    select 1 from threatlint_private.github_links l
    where l.org_id = p_org and l.ended_at is null
  ) then
    perform threatlint_private.refuse('conflict',
      'this organization is connected to a GitHub organization already; disconnect that one first');
  end if;
end
$$;

-- Who calls, for the Edge Function: {githubId}. With p_org it is a try to connect that organization,
-- which costs requests to GitHub: only for someone who may link it, one in 5 seconds and 10 in an hour
-- for each person, the hour beginning with the first try. Taken here alone, so op_github_connect,
-- moments later, does not refuse its own try.
create or replace function threatlint_private.op_github_caller(p_actor bigint, p_org text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  if p_org is not null then
    perform threatlint_private.require_linkable(p_actor, p_org);
    insert into threatlint_private.github_scans as s (
      github_id, connect_at, connect_hour_at, connect_count
    ) values (p_actor, now(), now(), 1)
    on conflict (github_id) do update set
      connect_at = now(),
      connect_hour_at = case when s.connect_hour_at > now() - interval '1 hour'
        then s.connect_hour_at else now() end,
      connect_count = case when s.connect_hour_at > now() - interval '1 hour'
        then s.connect_count + 1 else 1 end
      where (s.connect_at is null or s.connect_at <= now() - interval '5 seconds')
        and (s.connect_hour_at is null or s.connect_hour_at <= now() - interval '1 hour'
          or s.connect_count < 10);
    if not found then
      perform threatlint_private.refuse('limit',
        'you tried to connect a GitHub organization too often; wait a few seconds, or an hour after 10 tries');
    end if;
  end if;
  return jsonb_build_object('githubId', p_actor);
end
$$;

-- ── Operations: for the Edge Function ────────────────────────────────────────

-- Hands out the people of p_link to ask GitHub about, for a member p_actor, and claims them
-- (asked_at), so nobody is handed out twice within 5 minutes: the actor when their membership is
-- automatic (p_automatic) and their last answer is older than 5 minutes, missing or a no; and up to 20
-- other automatic members, first those GitHub said no about, whose membership is still to be ended,
-- then those not looked at for the longest time, at least 10 minutes. So whoever is online keeps the
-- list right for everyone. It never waits: a row another call holds is being asked about there.
create or replace function threatlint_private.claim_github_people(
  p_link uuid,
  p_org text,
  p_actor bigint,
  p_automatic boolean
)
returns bigint[]
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_actor bigint[] := array[]::bigint[];
  v_others bigint[];
begin
  if p_automatic then
    update threatlint_private.github_checks c set asked_at = now()
      from (
        select d.github_id from threatlint_private.github_checks d
        where d.link_id = p_link and d.github_id = p_actor
          and (d.asked_at is null or d.asked_at <= now() - interval '5 minutes')
          and (d.checked_at is null or d.checked_at < now() - interval '5 minutes' or not d.is_member)
        for update skip locked
      ) due
      where c.link_id = p_link and c.github_id = due.github_id;
    if found then
      v_actor := array[p_actor];
    end if;
  end if;
  with due as (
    select d.github_id
    from threatlint_private.github_checks d
      join threatlint_private.memberships m on m.org_id = p_org and m.github_id = d.github_id
        and m.ended_at is null and m.via = 'github_organization'
    where d.link_id = p_link and d.github_id <> p_actor
      and (d.asked_at is null or d.asked_at <= now() - interval '5 minutes')
      and (d.is_member is false
        or coalesce(greatest(d.checked_at, d.unanswered_at, d.asked_at), '-infinity')
          < now() - interval '10 minutes')
    order by d.is_member is false desc,
      coalesce(greatest(d.checked_at, d.unanswered_at, d.asked_at), '-infinity'), d.github_id
    limit 20
    for update of d skip locked
  ), claimed as (
    update threatlint_private.github_checks c set asked_at = now()
      from due where c.link_id = p_link and c.github_id = due.github_id
      returning c.github_id
  )
  select coalesce(array_agg(c.github_id order by c.github_id), array[]::bigint[]) into v_others
    from claimed c;
  return v_actor || v_others;
end
$$;

-- What the Edge Function is to ask GitHub about, for a signed-in person: {asOf, throttled, more,
-- position, links: [{id, appId, installationId, githubOrgId, people: [githubId], join}]}. asOf goes back
-- with the answers.
-- p_scope 'mine': the links of the organizations where the actor is an accepted member, paused ones
-- included, with the people due there (claim_github_people); a link with nobody due only when the App
-- is suspended there or its installation was not looked at for 5 minutes.
-- p_scope 'all': also the links through which the actor may join, with the actor alone and join: true,
-- so that the service asks for those who are members already first. They come in id order, 25 a call,
-- as a pass that goes on from call to call: position is the last one handed out, null without any, and
-- more says that the pass is not finished. Who asked about a batch says so (op_github_scanned); then
-- the pass goes on 2 seconds after the batch was handed out, else that batch is handed out again after
-- 15 seconds. The next pass may begin 5 minutes after the last was finished, or at once when a link was
-- made since that one began. When it is too early: throttled, and only 'mine'.
create or replace function threatlint_private.op_github_candidates(p_actor bigint, p_scope text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_scan threatlint_private.github_scans;
  v_unfinished boolean;
  v_throttled boolean := false;
  v_more boolean := false;
  v_batch uuid[] := array[]::uuid[];
  v_links jsonb := '[]'::jsonb;
  v_link record;
  v_people bigint[];
begin
  perform threatlint_private.check_actor(p_actor);
  if p_scope is null or p_scope not in ('all', 'mine') then
    perform threatlint_private.refuse('invalid', 'the scope is all or mine');
  end if;
  perform set_config('lock_timeout', '3s', true);

  if p_scope = 'all' then
    insert into threatlint_private.github_scans (github_id) values (p_actor)
      on conflict (github_id) do nothing;
    select * into v_scan from threatlint_private.github_scans s
      where s.github_id = p_actor for update;
    v_unfinished := v_scan.started_at is not null
      and v_scan.started_at > coalesce(v_scan.scanned_at, '-infinity');
    if v_unfinished then
      v_throttled := now() < v_scan.handed_at + case when v_scan.moved_at >= v_scan.handed_at
        then interval '2 seconds' else interval '15 seconds' end;
    else
      v_throttled := coalesce(v_scan.scanned_at > now() - interval '5 minutes', false)
        and not exists (
          select 1 from threatlint_private.github_links l
          where l.ended_at is null and l.linked_at > v_scan.started_at
        );
    end if;
    if v_throttled then
      v_more := v_unfinished;
    else
      if not v_unfinished then
        v_scan.started_at := now();
        v_scan.position := null;
      end if;
      v_batch := array(
        select l.id from threatlint_private.github_links l
        where l.ended_at is null and (v_scan.position is null or l.id > v_scan.position)
          and threatlint_private.may_join_through_github(l.org_id, p_actor)
        order by l.id
        limit 26
      );
      v_more := cardinality(v_batch) = 26;
      v_batch := v_batch[1:25];
      -- With nothing left to ask about, the pass is finished here.
      update threatlint_private.github_scans s set
          started_at = v_scan.started_at,
          position = v_scan.position,
          handed_at = now(),
          handed_position = v_batch[cardinality(v_batch)],
          scanned_at = case when cardinality(v_batch) = 0 then now() else s.scanned_at end
        where s.github_id = p_actor;
    end if;
  end if;

  -- An automatic membership made by other means than op_github_record has no row to claim yet.
  insert into threatlint_private.github_checks (link_id, github_id)
    select l.id, m.github_id
    from threatlint_private.memberships a
      join threatlint_private.github_links l on l.org_id = a.org_id and l.ended_at is null
      join threatlint_private.memberships m on m.org_id = a.org_id and m.ended_at is null
        and m.via = 'github_organization'
    where a.github_id = p_actor and a.ended_at is null and a.accepted_at is not null
      and not exists (
        select 1 from threatlint_private.github_checks c
        where c.link_id = l.id and c.github_id = m.github_id
      )
    order by l.id, m.github_id
  on conflict (link_id, github_id) do nothing;
  for v_link in
    select l.*, a.via = 'github_organization' as automatic
    from threatlint_private.memberships a
      join threatlint_private.github_links l on l.org_id = a.org_id and l.ended_at is null
    where a.github_id = p_actor and a.ended_at is null and a.accepted_at is not null
    order by l.id
  loop
    v_people := threatlint_private.claim_github_people(
      v_link.id, v_link.org_id, p_actor, v_link.automatic
    );
    if cardinality(v_people) > 0 or v_link.suspended_at is not null
        or v_link.looked_at < now() - interval '5 minutes' then
      v_links := v_links || jsonb_build_object(
        'id', v_link.id, 'appId', v_link.app_id, 'installationId', v_link.installation_id,
        'githubOrgId', v_link.github_org_id, 'people', to_jsonb(v_people)
      );
    end if;
  end loop;

  return jsonb_build_object(
    'asOf', now(),
    'throttled', v_throttled,
    'more', v_more,
    'position', v_batch[cardinality(v_batch)],
    'links', v_links || coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', l.id, 'appId', l.app_id, 'installationId', l.installation_id,
        'githubOrgId', l.github_org_id, 'people', jsonb_build_array(p_actor), 'join', true
      ) order by l.id)
      from threatlint_private.github_links l
      where l.id = any (v_batch)
    ), '[]'::jsonb)
  );
end
$$;

-- The batch handed out last was really asked about, up to the link p_position: the pass goes on after
-- it, or is finished with p_done. It never goes past what was handed out, and is not finished while
-- links are left. Without an unfinished pass it changes nothing.
create or replace function threatlint_private.op_github_scanned(
  p_actor bigint,
  p_position uuid,
  p_done boolean
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_scan threatlint_private.github_scans;
  v_position uuid;
begin
  perform threatlint_private.check_actor(p_actor);
  perform set_config('lock_timeout', '3s', true);
  select * into v_scan from threatlint_private.github_scans s
    where s.github_id = p_actor for update;
  if not found or p_position is null or v_scan.handed_position is null
      or v_scan.started_at <= coalesce(v_scan.scanned_at, '-infinity') then
    return;
  end if;
  v_position := greatest(least(p_position, v_scan.handed_position), v_scan.position);
  update threatlint_private.github_scans s set
      position = v_position,
      moved_at = now(),
      scanned_at = case when p_done and not exists (
        select 1 from threatlint_private.github_links l
        where l.ended_at is null and l.id > v_position
          and threatlint_private.may_join_through_github(l.org_id, p_actor)
      ) then now() else s.scanned_at end
    where s.github_id = p_actor;
end
$$;

-- What GitHub answered about people, as the service sent it, in one form: [{github_id, member, login}]
-- by person. member null: GitHub was asked and gave no usable answer. Refuses anything else.
create or replace function threatlint_private.sent_checks(p_checks jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_check jsonb;
  v_id text;
  v_checks jsonb := '{}'::jsonb;
begin
  if jsonb_typeof(p_checks) is distinct from 'array' or jsonb_array_length(p_checks) > 50 then
    perform threatlint_private.refuse('invalid', 'the answers are a list of at most 50');
  end if;
  for v_check in select a.value from jsonb_array_elements(p_checks) a loop
    v_id := case when jsonb_typeof(v_check -> 'githubId') = 'number' then v_check ->> 'githubId' end;
    if v_id is null or v_id !~ '^[1-9][0-9]{0,18}$' or v_id::numeric > 9223372036854775807
        or v_checks ? v_id then
      perform threatlint_private.refuse('invalid', 'an answer names one GitHub account, once');
    end if;
    if coalesce(jsonb_typeof(v_check -> 'member'), '') not in ('boolean', 'null')
        or coalesce(jsonb_typeof(v_check -> 'login'), 'null') not in ('string', 'null')
        or (v_check ->> 'login')
          !~ '^(?=.{1,39}$)[A-Za-z0-9][A-Za-z0-9-]*(?:_[A-Za-z0-9]+)?$'
        -- Whether an invitation is open for someone who may join depends on their login.
        or ((v_check ->> 'member')::boolean and (v_check ->> 'login') is null) then
      perform threatlint_private.refuse('invalid', 'an answer says whether the account is a member');
    end if;
    v_checks := v_checks || jsonb_build_object(v_id, jsonb_build_object(
      'github_id', v_check -> 'githubId', 'member', v_check -> 'member',
      'login', lower(v_check ->> 'login')
    ));
  end loop;
  return coalesce(
    (select jsonb_agg(c.value order by c.key::bigint) from jsonb_each(v_checks) c), '[]'::jsonb
  );
end
$$;

-- Whether an answer read at p_as_of about a link counts at all. What is said of the installation counts
-- only when nothing newer is known of it: looked_at, or a suspension that was recorded while the
-- organization was busy (greatest() leaves a null out). What is said of people has its own time for each
-- of them (github_checks.checked_at), so an older answer still counts for them while the App is active
-- there: somebody else's later check, recorded first, does not take it away.
create or replace function threatlint_private.github_answer_counts(
  p_link threatlint_private.github_links,
  p_as_of timestamptz,
  p_state text
)
returns boolean
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select p_link.ended_at is null and (
    p_as_of >= greatest(p_link.looked_at, p_link.suspended_at)
    or (p_link.suspended_at is null and coalesce(p_state, 'active') = 'active')
  )
$$;

-- Whether these answers (sent_checks) about a live link, read at p_as_of, change more than
-- confirmations: the link's state, a join or an end. That needs the organization's row.
create or replace function threatlint_private.github_answer_changes(
  p_link threatlint_private.github_links,
  p_as_of timestamptz,
  p_state text,
  p_checks jsonb
)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case p_state
    when 'gone' then true
    when 'suspended' then p_link.suspended_at is null or p_link.suspended_at > p_link.looked_at
      or exists (
        select 1 from threatlint_private.memberships m
        where m.org_id = p_link.org_id and m.ended_at is null and m.via = 'github_organization'
      )
    when 'active' then p_link.suspended_at is not null or exists (
      select 1
      from jsonb_to_recordset(p_checks) as a(github_id bigint, member boolean)
        left join threatlint_private.github_checks c
          on c.link_id = p_link.id and c.github_id = a.github_id
      where (c.checked_at is null or c.checked_at <= p_as_of)
        and case when a.member
          then threatlint_private.may_join_through_github(p_link.org_id, a.github_id)
          else a.member is false and exists (
            select 1 from threatlint_private.memberships m
            where m.org_id = p_link.org_id and m.github_id = a.github_id and m.ended_at is null
              and m.via = 'github_organization'
          ) end
    )
    else false
  end
$$;

-- One person joins the organization of p_link, as GitHub said at p_as_of that they are a member:
-- null, or why not: 'invited' (an open invitation there can bind them, and the sync binds it: they
-- accept or decline as always) or 'full' (members_per_org). The role is the one an administrator last
-- set for an automatic membership of theirs there, else the link's. Raises limit once the day's budget
-- of new people is spent (register_person, last). The caller holds the organization's row and the
-- link's, and has checked that they may join (may_join_through_github).
create or replace function threatlint_private.join_github_member(
  p_link threatlint_private.github_links,
  p_github_id bigint,
  p_login text,
  p_as_of timestamptz
)
returns text
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_membership uuid;
  v_role text;
begin
  if exists (
    select 1 from threatlint_private.invitations i
    where i.org_id = p_link.org_id and i.login = p_login
      and i.status = 'pending' and i.expires_at > now()
      and threatlint_private.binding_refusal(
        p_github_id, i.org_id, i.invited_by, i.created_at
      ) is null
  ) then
    return 'invited';
  end if;
  if (select count(*) from threatlint_private.memberships m
      where m.org_id = p_link.org_id and m.ended_at is null)
      >= (threatlint_private.settings_row()).members_per_org then
    return 'full';
  end if;
  select e.role into v_role
    from threatlint_private.memberships m
      join threatlint_private.events e on e.membership_id = m.id and e.kind = 'role_set'
    where m.org_id = p_link.org_id and m.github_id = p_github_id and m.via = 'github_organization'
    order by e.id desc
    limit 1;
  insert into threatlint_private.memberships (org_id, github_id, role, via, accepted_at)
    values (
      p_link.org_id, p_github_id, coalesce(v_role, p_link.default_role), 'github_organization', now()
    )
    returning id, role into v_membership, v_role;
  insert into threatlint_private.github_checks as c (link_id, github_id, is_member, checked_at)
    values (p_link.id, p_github_id, true, p_as_of)
    on conflict (link_id, github_id) do update set is_member = true, checked_at = p_as_of;
  perform threatlint_private.log_event(
    p_github_id, p_link.org_id, 'member_joined', p_subject => p_github_id,
    p_membership => v_membership, p_role => v_role
  );
  perform threatlint_private.register_person(p_github_id);
  return null;
end
$$;

-- Records what GitHub answered about one link at p_as_of (op_github_candidates' asOf): {joined: [id],
-- ended: [id], refused: [{githubId, reason}], busy}.
--   p_app           the App that asked. Another one than the link's cannot see its installation, so
--                   its answers change nothing
--   p_installation  {state, login, refused}: 'active', 'suspended' (ends the automatic memberships) or
--                   'gone' (ends the link too); login is the GitHub organization's name now, and
--                   refused says that GitHub did not let the App read the members. The state is null
--                   when it is not known, with refused, or p_installation is null: then p_checks holds
--                   only questions without an answer, and a refusal is noted while the link is not
--                   suspended, as GitHub refuses a suspended App too
--   p_checks        [{githubId, member, login}], at most 50: true confirms, or joins who may join; false
--                   ends an automatic membership; null notes that GitHub was asked and did not answer
-- An answer about a link that has ended changes nothing. One older than the newest about the
-- installation changes nothing of the link, and counts for people only while the App is active there
-- (github_answer_counts). Only a no from before a suspension is kept, so that whom it names does not
-- have the access again once the App is resumed. One older than the last about a person changes nothing
-- of theirs. A lasting membership is never touched. What only confirms does not take the organization's
-- row. When that row is needed and another transaction holds it for 3 seconds, the answers are still
-- kept, so a no and a suspension take the access away at once, and busy says that the memberships are
-- to be ended, or joined, by the next call. A limit refuses the one person only.
create or replace function threatlint_private.op_github_record(
  p_link uuid,
  p_app bigint,
  p_as_of timestamptz,
  p_installation jsonb,
  p_checks jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_link threatlint_private.github_links;
  v_state text := p_installation ->> 'state';
  v_login text := p_installation ->> 'login';
  v_refused_reading boolean;
  v_checks jsonb := threatlint_private.sent_checks(p_checks);
  v_check record;
  v_held boolean := false;
  v_busy boolean := false;
  v_late bigint[] := array[]::bigint[];
  v_leavers bigint[] := array[]::bigint[];
  v_reason text;
  v_joined bigint[] := array[]::bigint[];
  v_ended bigint[] := array[]::bigint[];
  v_refused jsonb := '[]'::jsonb;
begin
  if p_as_of is null or p_as_of > now() or p_as_of < now() - interval '10 minutes' then
    perform threatlint_private.refuse('invalid', 'these answers are not of the last 10 minutes');
  end if;
  if coalesce(jsonb_typeof(p_installation), 'null') <> 'null' and (
      v_state not in ('active', 'suspended', 'gone')
      or (v_state is null
        and (v_login is not null or p_installation -> 'refused' is distinct from 'true'::jsonb))
      or coalesce(jsonb_typeof(p_installation -> 'login'), 'null') not in ('string', 'null')
      or v_login !~ '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$'
      or coalesce(jsonb_typeof(p_installation -> 'refused'), 'null') not in ('boolean', 'null')) then
    perform threatlint_private.refuse('invalid',
      'the installation is active, suspended or gone, or refused without a state');
  end if;
  if v_state is null and exists (
    select 1 from jsonb_to_recordset(v_checks) as a(member boolean) where a.member is not null
  ) then
    perform threatlint_private.refuse('invalid', 'an answer about a person needs the installation');
  end if;
  v_refused_reading := coalesce((p_installation ->> 'refused')::boolean, false);

  select * into v_link from threatlint_private.github_links l where l.id = p_link;
  if not found then
    perform threatlint_private.refuse('not_found', 'there is no such link');
  end if;
  if v_link.app_id is distinct from p_app then
    v_state := null;
    v_refused_reading := false;
    v_checks := '[]'::jsonb;
  end if;

  -- The organization's row first, when the answers seem to need it, else never.
  perform set_config('lock_timeout', '3s', true);
  if threatlint_private.github_answer_counts(v_link, p_as_of, v_state)
      and threatlint_private.github_answer_changes(v_link, p_as_of, v_state, v_checks) then
    begin
      perform 1 from threatlint_private.organizations o where o.id = v_link.org_id for update;
      v_held := true;
    exception
      when lock_not_available then null;
    end;
  end if;
  select * into v_link from threatlint_private.github_links l where l.id = p_link for update;
  if threatlint_private.github_answer_counts(v_link, p_as_of, v_state) then
    v_busy := not v_held
      and threatlint_private.github_answer_changes(v_link, p_as_of, v_state, v_checks);

    if v_busy and v_state in ('suspended', 'gone') then
      -- Later than looked_at until the memberships are ended, and the time of the newest such answer,
      -- so that none from before it counts. It also explains a refusal to read the members.
      update threatlint_private.github_links l
        set suspended_at = case when l.suspended_at <= l.looked_at then l.suspended_at
              else greatest(l.suspended_at, p_as_of) end,
          refused_since = null
        where l.id = v_link.id;
    elsif v_state = 'gone' then
      v_ended := threatlint_private.end_github_link(v_link.id, v_link.org_id, 'uninstalled', null);
    elsif v_state = 'suspended' then
      update threatlint_private.github_links l
        set suspended_at = coalesce(l.suspended_at, p_as_of), looked_at = p_as_of,
          refused_since = null, login = coalesce(v_login, l.login)
        where l.id = v_link.id;
      if v_held then
        if v_link.suspended_at is null or v_link.suspended_at > v_link.looked_at then
          perform threatlint_private.log_event(null, v_link.org_id, 'github_link_suspended');
        end if;
        v_ended := threatlint_private.end_github_memberships(v_link.org_id, 'suspended');
      end if;
    else
      if v_state = 'active' and not v_busy and p_as_of >= v_link.looked_at then
        update threatlint_private.github_links l set
            suspended_at = null,
            looked_at = p_as_of,
            login = coalesce(v_login, l.login),
            refused_since = case
              when v_refused_reading then coalesce(l.refused_since, p_as_of)
              when exists (
                select 1 from jsonb_to_recordset(v_checks) as a(member boolean)
                where a.member is not null
              ) then null
              else l.refused_since end
          where l.id = v_link.id;
        -- A suspension that was not recorded in full had no event either.
        if v_link.suspended_at <= v_link.looked_at then
          perform threatlint_private.log_event(null, v_link.org_id, 'github_link_resumed');
        end if;
      elsif v_state is null and v_refused_reading then
        update threatlint_private.github_links l
          set refused_since = coalesce(l.refused_since, p_as_of)
          where l.id = v_link.id and l.suspended_at is null and p_as_of >= l.looked_at;
      end if;

      for v_check in
        select a.github_id, a.member, c.github_id is not null as known, m.via
        from jsonb_to_recordset(v_checks) as a(github_id bigint, member boolean)
          left join threatlint_private.github_checks c
            on c.link_id = v_link.id and c.github_id = a.github_id
          left join threatlint_private.memberships m
            on m.org_id = v_link.org_id and m.github_id = a.github_id and m.ended_at is null
        order by a.github_id
      loop
        if v_check.via = 'github_organization' then
          insert into threatlint_private.github_checks (link_id, github_id)
            values (v_link.id, v_check.github_id)
            on conflict (link_id, github_id) do nothing;
        end if;
        update threatlint_private.github_checks c set
            is_member = coalesce(v_check.member, c.is_member),
            checked_at = case when v_check.member is null then c.checked_at else p_as_of end,
            unanswered_at = case when v_check.member is null
              then greatest(c.unanswered_at, p_as_of) else c.unanswered_at end,
            -- Answered, and still to be ended: handed out again at once.
            asked_at = case when v_busy and v_check.member is false then null else c.asked_at end
          where c.link_id = v_link.id and c.github_id = v_check.github_id
            and (c.checked_at is null or c.checked_at <= p_as_of);
        if not found and (v_check.known or v_check.via = 'github_organization') then
          -- Something newer is known of them.
          v_late := v_late || v_check.github_id;
        elsif v_check.member is false and v_check.via = 'github_organization' then
          v_leavers := v_leavers || v_check.github_id;
        end if;
      end loop;

      if v_held and not v_busy then
        if cardinality(v_leavers) > 0 then
          v_ended := threatlint_private.end_github_memberships(
            v_link.org_id, 'not_a_member', null, v_leavers
          );
        end if;
        for v_check in
          select a.github_id, a.login
          from jsonb_to_recordset(v_checks) as a(github_id bigint, member boolean, login text)
          where a.member and a.github_id <> all (v_late)
            and threatlint_private.may_join_through_github(v_link.org_id, a.github_id)
          order by a.github_id
        loop
          begin
            v_reason := threatlint_private.join_github_member(
              v_link, v_check.github_id, v_check.login, p_as_of
            );
            if v_reason is null then
              v_joined := v_joined || v_check.github_id;
            end if;
          exception
            when lock_not_available then
              v_reason := null;
              v_busy := true;
            when raise_exception then
              if sqlerrm not like 'limit:%' then
                raise;
              end if;
              v_reason := 'limit';
          end;
          if v_reason is not null then
            v_refused := v_refused
              || jsonb_build_object('githubId', v_check.github_id, 'reason', v_reason);
          end if;
        end loop;
      end if;
    end if;
  elsif v_link.ended_at is null and v_state = 'active' then
    update threatlint_private.github_checks c set is_member = false, checked_at = p_as_of
      from jsonb_to_recordset(v_checks) as a(github_id bigint, member boolean)
      where a.member is false and c.link_id = v_link.id and c.github_id = a.github_id
        and (c.checked_at is null or c.checked_at <= p_as_of);
  end if;
  return jsonb_build_object(
    'joined', to_jsonb(v_joined), 'ended', to_jsonb(v_ended), 'refused', v_refused, 'busy', v_busy
  );
end
$$;

-- Links p_org to a GitHub organization, once GitHub has said that the App is installed there
-- (p_installation) and that the actor is one of its owners: the answer of op_github_link. Who may link
-- is checked again under the lock; op_github_caller has counted the try. A GitHub organization that has
-- a live link is refused (conflict), without the name of the other organization. But GitHub has one
-- installation of an App in an account: when that link names another one of this App, its installation
-- is gone, so that link ends here (uninstalled) with its automatic memberships. That is how the owners
-- of a GitHub organization take it back from someone who has left them.
create or replace function threatlint_private.op_github_connect(
  p_actor bigint,
  p_org text,
  p_app bigint,
  p_installation bigint,
  p_github_org bigint,
  p_login text,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_settings threatlint_private.settings;
  v_replaced text;
  v_held threatlint_private.github_links;
  v_taken constant text := 'this GitHub organization is connected to another Threatlint organization; one of its owners can end that by uninstalling the Threatlint app on GitHub and installing it again';
begin
  perform threatlint_private.check_actor(p_actor);
  if p_app is null or p_app <= 0 or p_installation is null or p_installation <= 0
      or p_github_org is null or p_github_org <= 0
      or p_login is null or p_login !~ '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$' then
    perform threatlint_private.refuse('invalid', 'the GitHub organization is missing');
  end if;
  if p_role is null or p_role not in ('administrator', 'analyst', 'viewer') then
    perform threatlint_private.refuse('invalid', 'the role is administrator, analyst or viewer');
  end if;
  -- A stranger is refused before any wait. Then both organizations' rows, in id order.
  perform threatlint_private.member_role(p_actor, p_org);
  select l.org_id into v_replaced from threatlint_private.github_links l
    where l.github_org_id = p_github_org and l.ended_at is null
      and l.app_id = p_app and l.installation_id <> p_installation;
  perform set_config('lock_timeout', '3s', true);
  perform 1 from threatlint_private.organizations o
    where o.id in (p_org, v_replaced)
    order by o.id
    for update;
  perform threatlint_private.require_linkable(p_actor, p_org);
  -- One new link at a time, so the limits are exact and of two for one GitHub organization the second
  -- finds the first.
  perform pg_advisory_xact_lock(hashtext('threatlint_github_link'));
  select * into v_held from threatlint_private.github_links l
    where l.github_org_id = p_github_org and l.ended_at is null
    for update;
  if found then
    if v_held.app_id <> p_app then
      perform threatlint_private.refuse('conflict',
        'this GitHub organization is connected to another Threatlint organization');
    end if;
    if v_held.installation_id = p_installation or v_held.org_id is distinct from v_replaced then
      perform threatlint_private.refuse('conflict', v_taken);
    end if;
    perform threatlint_private.end_github_link(v_held.id, v_held.org_id, 'uninstalled', null);
  end if;

  v_settings := threatlint_private.settings_row();
  if (select count(*) from threatlint_private.github_links l
      where l.ended_at is null and l.linked_by = p_actor) >= v_settings.github_links_per_person then
    perform threatlint_private.refuse('limit',
      'you have the most connections to GitHub organizations that one person may; disconnect one first');
  end if;
  if (select count(*) from threatlint_private.github_links l where l.ended_at is null)
      >= v_settings.github_links_per_project then
    perform threatlint_private.refuse(
      'limit', 'Threatlint takes no more connections to GitHub organizations at the moment'
    );
  end if;
  if (select count(*) from threatlint_private.github_links l
      where l.linked_at > now() - interval '1 day') >= v_settings.daily_new_github_links then
    perform threatlint_private.refuse(
      'limit', 'Threatlint takes no more connections to GitHub organizations today; try again tomorrow'
    );
  end if;
  -- Ended links count too, or one person could use up the day of everybody by disconnecting again.
  if (select count(*) from threatlint_private.github_links l
      where l.linked_by = p_actor and l.linked_at > now() - interval '1 day') * 3
      >= v_settings.daily_new_github_links then
    perform threatlint_private.refuse('limit',
      'you made the most connections to GitHub organizations that one person may in a day; try again tomorrow');
  end if;
  begin
    insert into threatlint_private.github_links (
      org_id, github_org_id, app_id, installation_id, login, default_role, linked_by, looked_at
    ) values (p_org, p_github_org, p_app, p_installation, p_login, p_role, p_actor, now());
  exception
    when unique_violation then
      perform threatlint_private.refuse('conflict', v_taken);
  end;
  perform threatlint_private.log_event(p_actor, p_org, 'github_linked', p_role => p_role);
  return threatlint_private.op_github_link(p_actor, p_org);
end
$$;

-- ── Desktop wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_github_link(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_github_link(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_set_github_role(p_org text, p_role text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_set_github_role(threatlint_private.desktop_actor(), p_org, p_role)
$$;

create or replace function public.threatlint_unlink_github(p_org text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_unlink_github(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_github_caller(p_org text default null)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_github_caller(threatlint_private.desktop_actor(), p_org)
$$;

-- ── Service wrappers (public.threatlint_svc_*, EXECUTE for service_role) ─────

-- For the Edge Function threatlint-github, which calls with the project's secret key. p_actor is the
-- GitHub number that threatlint_github_caller answered for the caller's own sign-in, never one from a
-- request. svc_session refuses every other session first.

create or replace function public.threatlint_svc_github_candidates(p_actor bigint, p_scope text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.svc_session();
  return threatlint_private.op_github_candidates(p_actor, p_scope);
end
$$;

create or replace function public.threatlint_svc_github_scanned(
  p_actor bigint,
  p_position uuid,
  p_done boolean
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.svc_session();
  perform threatlint_private.op_github_scanned(p_actor, p_position, p_done);
end
$$;

create or replace function public.threatlint_svc_github_record(
  p_link uuid,
  p_app bigint,
  p_as_of timestamptz,
  p_installation jsonb,
  p_checks jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.svc_session();
  return threatlint_private.op_github_record(p_link, p_app, p_as_of, p_installation, p_checks);
end
$$;

create or replace function public.threatlint_svc_github_connect(
  p_actor bigint,
  p_org text,
  p_app bigint,
  p_installation bigint,
  p_github_org bigint,
  p_login text,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.svc_session();
  return threatlint_private.op_github_connect(
    p_actor, p_org, p_app, p_installation, p_github_org, p_login, p_role
  );
end
$$;

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new table and function to the API roles and to PUBLIC, so what
-- this migration made is revoked here and then granted explicitly. The grants of 0004 to 0006 stay as
-- they are, those of the replaced functions included.

do $$
declare
  v_roles text := 'public, anon, authenticated, service_role, threatlint_gateway';
  v_name text;
begin
  for v_name in
    select p.oid::regprocedure::text from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace and p.proname in (
        'svc_session', 'is_confirmed', 'is_lasting_administrator', 'require_lasting_administrator',
        'require_role_grant', 'may_join_through_github', 'end_github_memberships', 'end_github_link',
        'end_organization_link', 'require_github_link', 'require_linkable', 'claim_github_people',
        'sent_checks', 'github_answer_counts', 'github_answer_changes', 'join_github_member',
        'op_github_link', 'op_set_github_role', 'op_unlink_github', 'op_github_caller',
        'op_github_candidates', 'op_github_scanned', 'op_github_record', 'op_github_connect'
      ))
      or (p.pronamespace = 'public'::regnamespace
        and p.proname ~ '^threatlint_(github_(link|caller)|set_github_role|unlink_github|svc_github_(candidates|scanned|record|connect))$')
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  foreach v_name in array array['github_links', 'github_checks', 'github_scans'] loop
    execute format('revoke all on table threatlint_private.%I from %s', v_name, v_roles);
  end loop;
end
$$;

grant execute on function public.threatlint_github_link(text),
  public.threatlint_set_github_role(text, text),
  public.threatlint_unlink_github(text),
  public.threatlint_github_caller(text)
  to authenticated;

-- Never to authenticated: whoever may record an answer makes themselves a member anywhere.
grant execute on function public.threatlint_svc_github_candidates(bigint, text),
  public.threatlint_svc_github_scanned(bigint, uuid, boolean),
  public.threatlint_svc_github_record(uuid, bigint, timestamptz, jsonb, jsonb),
  public.threatlint_svc_github_connect(bigint, text, bigint, bigint, bigint, text, text)
  to service_role;

insert into threatlint_private.schema_version (version) values ('0007')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0006 assert of their own functions and
-- tables also holds with those of this migration: who may execute what, no grant on a private table,
-- security definer with a fixed search_path, the triggers, and no foreign key that cascades.

do $$
declare
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array[
    'threatlint_private.github_links', 'threatlint_private.github_checks',
    'threatlint_private.github_scans'
  ]::regclass[];
  -- Every function of threatlint_private that an API role may execute is one of 0004's policy
  -- helpers; of the public ones, the desktop's are authenticated's, and the gateway's and the
  -- service's their own.
  v_helpers oid[] := array[
    'threatlint_private.caller_github_id()'::regprocedure,
    'threatlint_private.my_org_ids()'::regprocedure,
    'threatlint_private.may_read_object(text)'::regprocedure,
    'threatlint_private.may_upload_object(text)'::regprocedure,
    'threatlint_private.may_change_object(text)'::regprocedure,
    'threatlint_private.is_pending_object(text)'::regprocedure
  ]::oid[];
begin
  foreach v_role in array array['anon', 'authenticated', 'service_role', 'threatlint_gateway'] loop
    if has_schema_privilege(v_role, 'threatlint_private', 'USAGE') then
      raise exception 'Verification failed: % has USAGE on the schema threatlint_private', v_role;
    end if;
    select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
      into v_bad
      from pg_proc p
      where ((p.pronamespace = 'threatlint_private'::regnamespace)
          or (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_%'
            and p.proname <> 'threatlint_before_user_created'
            and p.proname not like 'threatlint\_gateway\_%'))
        and has_function_privilege(v_role, p.oid, 'EXECUTE') <> (case
          when v_role = 'authenticated' then p.oid = any (v_helpers)
            or (p.pronamespace = 'public'::regnamespace
              and p.proname not like 'threatlint\_gw\_%' and p.proname not like 'threatlint\_svc\_%')
          when v_role = 'threatlint_gateway'
            then p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gw\_%'
          when v_role = 'service_role'
            then p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_svc\_%'
          else false
        end);
    if v_bad is not null then
      raise exception 'Verification failed: % must execute exactly its own functions; these differ: %', v_role, v_bad;
    end if;
    select string_agg(t::text, ', ' order by t::text) into v_bad from unnest(v_tables) t
      where has_table_privilege(
          v_role, t, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
        or has_any_column_privilege(v_role, t, 'SELECT, INSERT, UPDATE, REFERENCES');
    if v_bad is not null then
      raise exception 'Verification failed: % holds a grant on %', v_role, v_bad;
    end if;
  end loop;

  select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
    into v_bad
    from pg_proc p
    where ((p.pronamespace = 'threatlint_private'::regnamespace
          and p.proname not like 'gateway\_%' and p.proname <> 'refuse_hard_delete')
        or (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_%'
          and p.proname not like 'threatlint\_gateway\_%'
          and p.proname <> 'threatlint_before_user_created'))
      and not (p.prosecdef
        and 'search_path=pg_catalog, pg_temp' = any (coalesce(p.proconfig, array[]::text[]))
        and p.proowner = (select r.oid from pg_roles r where r.rolname = current_user));
  if v_bad is not null then
    raise exception 'Verification failed: these functions are not security definer with search_path pg_catalog, pg_temp owned by %: %', current_user, v_bad;
  end if;

  -- (pg_trigger.tgtype: 1 row, 2 before, 8 delete, 32 truncate; tgenabled 'A': always.)
  select string_agg(t::text, ', ' order by t::text)
    into v_bad
    from unnest(v_tables) t
    where not (select c.relrowsecurity from pg_class c where c.oid = t)
      or exists (
        select 1 from unnest(array[1 | 2 | 8, 2 | 32]) as wanted(bits)
        where not exists (
          select 1 from pg_trigger g
          where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
            and g.tgtype::integer & wanted.bits = wanted.bits
        )
      );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack row level security or a trigger refusing DELETE and TRUNCATE that fires always: %', v_bad;
  end if;
  if not exists (
    select 1 from pg_trigger g
    where g.tgrelid = 'threatlint_private.organizations'::regclass
      and g.tgfoid = 'threatlint_private.end_organization_link()'::regprocedure
      and g.tgenabled = 'A'
  ) then
    raise exception 'Verification failed: threatlint_private.organizations lacks its trigger that ends the link of a deleted organization';
  end if;

  select string_agg(format('%s on %s', c.conname, c.conrelid::regclass), ', ' order by c.conname)
    into v_bad
    from pg_constraint c
    where c.contype = 'f' and c.conrelid = any (v_tables)
      and (c.confdeltype not in ('a', 'r') or c.confupdtype not in ('a', 'r'));
  if v_bad is not null then
    raise exception 'Verification failed: these foreign keys change rows: %', v_bad;
  end if;

  if exists (
    select 1 from pg_publication_tables t
    where t.pubname = 'supabase_realtime' and t.schemaname = 'threatlint_private'
  ) then
    raise exception 'Verification failed: a table of threatlint_private is in the supabase_realtime publication';
  end if;
end
$$;
