-- The web gateway's organizations and member invitations, in the same Supabase project as the
-- shared report library (deploy/supabase/README.md). Apply 0001_threatlint_shared_library.sql first.
--
-- Apply it as the project's postgres role: in the Dashboard SQL editor, or with the Supabase MCP
-- apply_migration. It can be applied again: tables and indexes are created only when missing,
-- functions are replaced, every trigger is dropped and created again, and the grants are applied
-- again.
--
-- What it creates:
--
-- * public.threatlint_organizations: one row per Auth0 organization the gateway created or
--   discovered, keyed by the sign-in issuer and the Auth0 organization ID.
-- * public.threatlint_invitations: one row per email invitation, with its current status.
-- * public.threatlint_invitation_tokens: one row per invitation link sent. Only the SHA-256 hash of
--   a link's token is kept; the expiry is the link's own.
-- * public.threatlint_invitation_claims: the accounts that opened a link and wait for (or got) an
--   administrator's decision, as the administrator was shown them.
-- * public.threatlint_invitation_events: the append-only history of each invitation.
-- * The RPCs the gateway calls with the project's secret key (public.threatlint_gateway_*), and
--   helpers in the schema threatlint_private.
--
-- Only the gateway reaches these tables: every right on them is revoked from the API roles anon and
-- authenticated and from service_role (the role of the secret key), so even the secret key cannot
-- read or write a table through the Data API. Every read and write is a security definer RPC that
-- only service_role may execute. Nothing is ever deleted: no foreign key cascades, no function
-- deletes, and a trigger refuses DELETE and TRUNCATE on every table, also in the SQL editor. An
-- invitation that ends keeps its row with a status (and deleted_at when it was withdrawn).
--
-- People's email addresses and names are encrypted by the gateway (AES-256-GCM, its
-- THREATLINT_SUPABASE_ENCRYPTION_KEY) before they reach the project: the *_ciphertext columns hold
-- 'v1:<key id>:<base64 of iv, tag and ciphertext>', and email_index an HMAC-SHA256 of the email under
-- a key derived from the same secret, so equal addresses can be found without decrypting them. The
-- project never holds that key. Auth0 subjects (github|123) and the Auth0 organization ID and slug
-- stay readable: Auth0 holds them in clear, and the gateway compares them.
--
-- A refusal is raised as SQLSTATE P0001 with the message '<code>: <text>' (threatlint_private.refuse).
-- Times are epoch milliseconds, as in 0001.

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
begin
  if to_regprocedure('threatlint_private.refuse(text,text)') is null then
    raise exception 'Apply 0001_threatlint_shared_library.sql first: this migration uses its threatlint_private schema';
  end if;
  if not exists (select 1 from pg_roles where rolname = 'anon')
      or not exists (select 1 from pg_roles where rolname = 'authenticated')
      or not exists (select 1 from pg_roles where rolname = 'service_role') then
    raise exception 'This migration needs the Supabase roles anon, authenticated and service_role';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
end
$$;

-- ── Tables ───────────────────────────────────────────────────────────────────

create table if not exists public.threatlint_organizations (
  id uuid primary key default gen_random_uuid(),
  -- The Auth0 tenant that signs members in: https://<tenant domain>/
  issuer text not null check (issuer ~ '^https://[A-Za-z0-9.-]{1,253}/$'),
  auth0_organization_id text not null check (auth0_organization_id ~ '^org_[A-Za-z0-9]{1,128}$'),
  -- The gateway's workspace slug (companies.cjs).
  slug text not null check (slug ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$'),
  name_ciphertext text not null check (
    name_ciphertext ~ '^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$' and char_length(name_ciphertext) <= 2048
  ),
  created_at bigint not null check (created_at between 0 and 253402300799999),
  updated_at bigint not null check (updated_at between 0 and 253402300799999),
  deleted_at bigint check (deleted_at is null or deleted_at >= created_at),
  constraint threatlint_organizations_auth0_key unique (issuer, auth0_organization_id)
);

create table if not exists public.threatlint_invitations (
  -- The gateway's random UUID.
  id uuid primary key,
  organization_id uuid not null references public.threatlint_organizations (id),
  email_ciphertext text not null check (
    email_ciphertext ~ '^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$' and char_length(email_ciphertext) <= 2048
  ),
  email_index text not null check (email_index ~ '^[0-9a-f]{64}$'),
  -- rbac.cjs ROLES.
  role text not null check (role in ('administrator', 'analyst', 'viewer')),
  invited_by_subject text not null check (
    char_length(invited_by_subject) between 3 and 256
    and position('|' in invited_by_subject) > 1 and invited_by_subject !~ '[[:cntrl:]]'
  ),
  invited_by_name_ciphertext text not null check (
    invited_by_name_ciphertext ~ '^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$'
    and char_length(invited_by_name_ciphertext) <= 2048
  ),
  -- pending and awaiting_approval are open; expired is set by the first write after the link's
  -- expiry (reads compute it); withdrawn is an invitation whose email could not be sent.
  status text not null default 'pending' check (status in (
    'pending', 'awaiting_approval', 'accepted', 'revoked', 'declined', 'expired', 'withdrawn'
  )),
  accepted_by_subject text check (
    accepted_by_subject is null or (
      char_length(accepted_by_subject) between 3 and 256
      and position('|' in accepted_by_subject) > 1 and accepted_by_subject !~ '[[:cntrl:]]'
    )
  ),
  created_at bigint not null check (created_at between 0 and 253402300799999),
  status_at bigint not null check (status_at between 0 and 253402300799999),
  deleted_at bigint check (deleted_at is null or deleted_at >= created_at),
  constraint threatlint_invitations_accepted_check check (
    (status = 'accepted') = (accepted_by_subject is not null)
  ),
  constraint threatlint_invitations_withdrawn_check check (
    (status = 'withdrawn') = (deleted_at is not null)
  )
);
-- One open invitation per email address and organization.
create unique index if not exists threatlint_invitations_open_email_key
  on public.threatlint_invitations (organization_id, email_index)
  where status in ('pending', 'awaiting_approval');
create index if not exists threatlint_invitations_org_status_idx
  on public.threatlint_invitations (organization_id, status, created_at desc);

-- One row per link sent. A resend supersedes the active link; replaces names the link a resend
-- superseded, so a resend whose email failed gives that link back.
create table if not exists public.threatlint_invitation_tokens (
  id uuid primary key,
  invitation_id uuid not null references public.threatlint_invitations (id),
  token_hash text not null check (token_hash ~ '^[0-9a-f]{64}$'),
  status text not null check (status in ('active', 'superseded', 'withdrawn', 'used')),
  replaces uuid references public.threatlint_invitation_tokens (id),
  created_at bigint not null check (created_at between 0 and 253402300799999),
  expires_at bigint not null check (expires_at between 0 and 253402300799999),
  status_at bigint not null check (status_at between 0 and 253402300799999),
  deleted_at bigint check (deleted_at is null or deleted_at >= created_at),
  constraint threatlint_invitation_tokens_hash_key unique (token_hash),
  constraint threatlint_invitation_tokens_expiry_check check (expires_at > created_at),
  constraint threatlint_invitation_tokens_withdrawn_check check (
    (status = 'withdrawn') = (deleted_at is not null)
  )
);
create unique index if not exists threatlint_invitation_tokens_active_key
  on public.threatlint_invitation_tokens (invitation_id) where status = 'active';
create index if not exists threatlint_invitation_tokens_invitation_idx
  on public.threatlint_invitation_tokens (invitation_id, created_at desc);
create index if not exists threatlint_invitation_tokens_sent_idx
  on public.threatlint_invitation_tokens (created_at) where status <> 'withdrawn';

create table if not exists public.threatlint_invitation_claims (
  id uuid primary key,
  invitation_id uuid not null references public.threatlint_invitations (id),
  claimant_subject text not null check (
    char_length(claimant_subject) between 3 and 256
    and position('|' in claimant_subject) > 1 and claimant_subject !~ '[[:cntrl:]]'
  ),
  -- null: the account gave no email.
  claimant_email_ciphertext text check (
    claimant_email_ciphertext is null or (
      claimant_email_ciphertext ~ '^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$'
      and char_length(claimant_email_ciphertext) <= 2048
    )
  ),
  claimant_email_verified boolean not null,
  claimant_name_ciphertext text not null check (
    claimant_name_ciphertext ~ '^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$'
    and char_length(claimant_name_ciphertext) <= 2048
  ),
  status text not null check (status in ('held', 'superseded', 'approved', 'declined')),
  claimed_at bigint not null check (claimed_at between 0 and 253402300799999),
  decided_at bigint check (decided_at is null or decided_at >= claimed_at),
  decided_by_subject text check (
    decided_by_subject is null or (
      char_length(decided_by_subject) between 3 and 256
      and position('|' in decided_by_subject) > 1 and decided_by_subject !~ '[[:cntrl:]]'
    )
  ),
  constraint threatlint_invitation_claims_decided_check check (
    (status in ('approved', 'declined')) = (decided_by_subject is not null)
    and (decided_by_subject is null) = (decided_at is null)
  )
);
create unique index if not exists threatlint_invitation_claims_held_key
  on public.threatlint_invitation_claims (invitation_id) where status = 'held';

-- Append-only: a trigger refuses UPDATE, DELETE and TRUNCATE.
create table if not exists public.threatlint_invitation_events (
  id bigint generated always as identity primary key,
  invitation_id uuid not null references public.threatlint_invitations (id),
  event text not null check (event in (
    'created', 'resent', 'claimed', 'approved', 'declined', 'accepted', 'revoked', 'expired',
    'withdrawn'
  )),
  actor_subject text check (
    actor_subject is null or (
      char_length(actor_subject) between 3 and 256
      and position('|' in actor_subject) > 1 and actor_subject !~ '[[:cntrl:]]'
    )
  ),
  token_id uuid references public.threatlint_invitation_tokens (id),
  claim_id uuid references public.threatlint_invitation_claims (id),
  at bigint not null check (at between 0 and 253402300799999)
);
create index if not exists threatlint_invitation_events_invitation_idx
  on public.threatlint_invitation_events (invitation_id, at);

-- ── No hard deletes ──────────────────────────────────────────────────────────

-- Refuses DELETE and TRUNCATE on every gateway table, and UPDATE of the history, also for the
-- project owner in the SQL editor. A row ends with a status or deleted_at instead.
create or replace function threatlint_private.refuse_hard_delete()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if tg_op = 'UPDATE' then
    raise exception using errcode = 'P0001',
      message = 'append_only: ' || tg_table_name || ' rows are never changed';
  end if;
  raise exception using errcode = 'P0001',
    message = 'hard_delete_refused: ' || tg_table_name
      || ' rows are never deleted; set a status or deleted_at instead';
end
$$;

do $$
declare
  v_table text;
begin
  foreach v_table in array array[
    'threatlint_organizations', 'threatlint_invitations', 'threatlint_invitation_tokens',
    'threatlint_invitation_claims', 'threatlint_invitation_events'
  ] loop
    execute format('drop trigger if exists %I on public.%I', v_table || '_no_delete', v_table);
    execute format(
      'create trigger %I before delete on public.%I for each row execute function threatlint_private.refuse_hard_delete()',
      v_table || '_no_delete', v_table
    );
    execute format('drop trigger if exists %I on public.%I', v_table || '_no_truncate', v_table);
    execute format(
      'create trigger %I before truncate on public.%I for each statement execute function threatlint_private.refuse_hard_delete()',
      v_table || '_no_truncate', v_table
    );
  end loop;
end
$$;

drop trigger if exists threatlint_invitation_events_append_only on public.threatlint_invitation_events;
create trigger threatlint_invitation_events_append_only
  before update on public.threatlint_invitation_events
  for each row execute function threatlint_private.refuse_hard_delete();

-- ── Private helpers ──────────────────────────────────────────────────────────

-- Serializes the writes of one organization across gateway replicas, until the transaction ends. A
-- wait past 3 s stops with 55P03, which the gateway answers as "try again in a few seconds".
create or replace function threatlint_private.gateway_lock(p_org uuid)
returns void
language plpgsql
set search_path = ''
as $$
begin
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtextextended('threatlint_invitations:' || p_org::text, 0));
end
$$;

-- Upserts the organization {organizationId, slug, nameCiphertext} of issuer p_issuer and answers its
-- id. A soft-deleted organization stays deleted.
create or replace function threatlint_private.gateway_organization(
  p_issuer text,
  p_org jsonb,
  p_at bigint
)
returns uuid
language plpgsql
set search_path = ''
as $$
declare
  v_id uuid;
begin
  if p_org is null or jsonb_typeof(p_org) <> 'object' then
    perform threatlint_private.refuse('gateway_invalid_input', 'An organization is required');
  end if;
  insert into public.threatlint_organizations as o
      (issuer, auth0_organization_id, slug, name_ciphertext, created_at, updated_at)
    values (p_issuer, p_org ->> 'organizationId', p_org ->> 'slug', p_org ->> 'nameCiphertext',
      p_at, p_at)
    on conflict (issuer, auth0_organization_id) do update
      set slug = excluded.slug,
          name_ciphertext = excluded.name_ciphertext,
          updated_at = greatest(o.updated_at, excluded.updated_at)
    returning o.id into v_id;
  return v_id;
end
$$;

-- The id of a live organization, or null.
create or replace function threatlint_private.gateway_organization_id(
  p_issuer text,
  p_organization text
)
returns uuid
language sql
stable
set search_path = ''
as $$
  select o.id from public.threatlint_organizations o
  where o.issuer = p_issuer and o.auth0_organization_id = p_organization and o.deleted_at is null
$$;

-- Records as expired every open invitation of the organization whose active link expired.
create or replace function threatlint_private.gateway_expire(p_org uuid, p_at bigint)
returns void
language plpgsql
set search_path = ''
as $$
begin
  with due as (
    update public.threatlint_invitations i set status = 'expired', status_at = p_at
    where i.organization_id = p_org
      and i.status in ('pending', 'awaiting_approval')
      and exists (
        select 1 from public.threatlint_invitation_tokens k
        where k.invitation_id = i.id and k.status = 'active' and k.expires_at <= p_at
      )
    returning i.id
  )
  insert into public.threatlint_invitation_events (invitation_id, event, at)
  select due.id, 'expired', p_at from due;
end
$$;

-- Refuses 'invitation_email_budget:<seconds to wait>' when the organization sent p_max invitation
-- emails (links not withdrawn) in the 24 hours before p_at.
create or replace function threatlint_private.gateway_email_budget(
  p_org uuid,
  p_at bigint,
  p_max integer
)
returns void
language plpgsql
set search_path = ''
as $$
declare
  v_sent bigint[];
  v_count integer;
begin
  select coalesce(array_agg(k.created_at order by k.created_at), array[]::bigint[]) into v_sent
    from public.threatlint_invitation_tokens k
    join public.threatlint_invitations i on i.id = k.invitation_id
    where i.organization_id = p_org and k.status <> 'withdrawn' and k.created_at > p_at - 86400000;
  v_count := coalesce(array_length(v_sent, 1), 0);
  if p_max is null or v_count >= p_max then
    perform threatlint_private.refuse(
      'invitation_email_budget:' || least(3600, greatest(1, ceil(
        (coalesce(v_sent[v_count - coalesce(p_max, 0) + 1], p_at) + 86400000 - p_at) / 1000.0
      )))::integer,
      'The organization sent its invitation emails for the last 24 hours'
    );
  end if;
end
$$;

-- One invitation as the gateway reads it: its row with ciphertexts, the Auth0 organization ID, its
-- current link (the active one, else the newest that was sent) and the claim waiting for approval.
create or replace function threatlint_private.gateway_invitation_json(p_id uuid)
returns jsonb
language sql
stable
set search_path = ''
as $$
  select jsonb_build_object(
    'id', i.id,
    'organizationId', o.auth0_organization_id,
    'emailCiphertext', i.email_ciphertext,
    'role', i.role,
    'invitedBySubject', i.invited_by_subject,
    'invitedByNameCiphertext', i.invited_by_name_ciphertext,
    'status', i.status,
    'acceptedBySubject', i.accepted_by_subject,
    'createdAt', i.created_at,
    'statusAt', i.status_at,
    'tokenId', k.id,
    'tokenStatus', k.status,
    'expiresAt', k.expires_at,
    'claim', case when c.id is null then null else jsonb_build_object(
      'id', c.id,
      'subject', c.claimant_subject,
      'emailCiphertext', c.claimant_email_ciphertext,
      'emailVerified', c.claimant_email_verified,
      'nameCiphertext', c.claimant_name_ciphertext,
      'claimedAt', c.claimed_at
    ) end
  )
  from public.threatlint_invitations i
  join public.threatlint_organizations o on o.id = i.organization_id
  left join lateral (
    select t.id, t.status, t.expires_at from public.threatlint_invitation_tokens t
    where t.invitation_id = i.id and t.status <> 'withdrawn'
    order by (t.status = 'active') desc, t.created_at desc, t.id
    limit 1
  ) k on true
  left join public.threatlint_invitation_claims c
    on c.invitation_id = i.id and c.status = 'held'
  where i.id = p_id
$$;

-- The open invitation p_id of the organization whose link has not expired, locked for update; null
-- when there is none.
create or replace function threatlint_private.gateway_open_invitation(
  p_org uuid,
  p_id uuid,
  p_at bigint
)
returns public.threatlint_invitations
language plpgsql
set search_path = ''
as $$
declare
  v_row public.threatlint_invitations%rowtype;
begin
  select i.* into v_row from public.threatlint_invitations i
    where i.id = p_id and i.organization_id = p_org
      and i.status in ('pending', 'awaiting_approval')
      and exists (
        select 1 from public.threatlint_invitation_tokens k
        where k.invitation_id = i.id and k.status = 'active' and k.expires_at > p_at
      )
    for update;
  if not found then
    return null;
  end if;
  return v_row;
end
$$;

-- ── Gateway RPCs ─────────────────────────────────────────────────────────────
--
-- Each takes one jsonb argument p and answers jsonb. The table checks validate what is written; a
-- value that does not fit a column is refused by PostgreSQL itself (SQLSTATE 22xxx or 23xxx).

-- Saves {issuer, at, organizations: [{organizationId, slug, nameCiphertext}]} (at most 1000).
create or replace function public.threatlint_gateway_save_organizations(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_org jsonb;
begin
  if coalesce(jsonb_typeof(p -> 'organizations'), '') <> 'array'
      or jsonb_array_length(p -> 'organizations') > 1000 then
    perform threatlint_private.refuse(
      'gateway_invalid_input', 'organizations must be a list of at most 1000'
    );
  end if;
  for v_org in select value from jsonb_array_elements(p -> 'organizations') loop
    perform threatlint_private.gateway_organization(p ->> 'issuer', v_org, (p ->> 'at')::bigint);
  end loop;
  return jsonb_build_object('saved', jsonb_array_length(p -> 'organizations'));
end
$$;

-- Creates an invitation and its first link: {issuer, at, organization: {organizationId, slug,
-- nameCiphertext}, id, emailCiphertext, emailIndex, emailIndexes: [the email's index under every
-- key], role, invitedBySubject, invitedByNameCiphertext, token: {id, hash, createdAt, expiresAt},
-- limits: {maxOpen, maxEmailsPerDay}}. Refuses invitation_exists, invitation_limit or
-- invitation_email_budget:<seconds>.
create or replace function public.threatlint_gateway_create_invitation(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_at bigint := (p ->> 'at')::bigint;
  v_id uuid := (p ->> 'id')::uuid;
  v_token_id uuid := (p #>> '{token,id}')::uuid;
  v_org uuid;
begin
  v_org := threatlint_private.gateway_organization(p ->> 'issuer', p -> 'organization', v_at);
  perform threatlint_private.gateway_lock(v_org);
  perform threatlint_private.gateway_expire(v_org, v_at);
  if exists (
    select 1 from public.threatlint_invitations i
    where i.organization_id = v_org and i.status in ('pending', 'awaiting_approval')
      and i.email_index in (
        select jsonb_array_elements_text(coalesce(p -> 'emailIndexes', '[]'::jsonb))
        union all select p ->> 'emailIndex'
      )
  ) then
    perform threatlint_private.refuse(
      'invitation_exists', 'An invitation to this email address is already pending'
    );
  end if;
  if (
    select count(*) from public.threatlint_invitations i
    where i.organization_id = v_org and i.status in ('pending', 'awaiting_approval')
  ) >= coalesce((p #>> '{limits,maxOpen}')::integer, 0) then
    perform threatlint_private.refuse('invitation_limit', 'The organization has too many pending invitations');
  end if;
  perform threatlint_private.gateway_email_budget(
    v_org, v_at, (p #>> '{limits,maxEmailsPerDay}')::integer
  );
  insert into public.threatlint_invitations (id, organization_id, email_ciphertext, email_index,
      role, invited_by_subject, invited_by_name_ciphertext, status, created_at, status_at)
    values (v_id, v_org, p ->> 'emailCiphertext', p ->> 'emailIndex', p ->> 'role',
      p ->> 'invitedBySubject', p ->> 'invitedByNameCiphertext', 'pending', v_at, v_at);
  insert into public.threatlint_invitation_tokens (id, invitation_id, token_hash, status,
      created_at, expires_at, status_at)
    values (v_token_id, v_id, p #>> '{token,hash}', 'active', (p #>> '{token,createdAt}')::bigint,
      (p #>> '{token,expiresAt}')::bigint, v_at);
  insert into public.threatlint_invitation_events (invitation_id, event, actor_subject, token_id, at)
    values (v_id, 'created', p ->> 'invitedBySubject', v_token_id, v_at);
  return threatlint_private.gateway_invitation_json(v_id);
end
$$;

-- Withdraws {id, tokenId, at}: an invitation whose first email could not be sent. Only while it is
-- still pending with that link active; otherwise nothing changes and the answer is null.
create or replace function public.threatlint_gateway_withdraw_invitation(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_at bigint := (p ->> 'at')::bigint;
  v_id uuid := (p ->> 'id')::uuid;
  v_token_id uuid := (p ->> 'tokenId')::uuid;
begin
  perform set_config('lock_timeout', '3s', true);
  perform 1 from public.threatlint_invitations i
    where i.id = v_id and i.status = 'pending' for update;
  if not found or not exists (
    select 1 from public.threatlint_invitation_tokens k
    where k.id = v_token_id and k.invitation_id = v_id and k.status = 'active'
  ) then
    return null;
  end if;
  update public.threatlint_invitation_tokens
    set status = 'withdrawn', status_at = v_at, deleted_at = v_at where id = v_token_id;
  update public.threatlint_invitations
    set status = 'withdrawn', status_at = v_at, deleted_at = v_at where id = v_id;
  insert into public.threatlint_invitation_events (invitation_id, event, token_id, at)
    values (v_id, 'withdrawn', v_token_id, v_at);
  return threatlint_private.gateway_invitation_json(v_id);
end
$$;

-- Sends a pending invitation again with a new link: {issuer, organizationId, id, actorSubject,
-- token: {id, hash, createdAt, expiresAt}, limits: {maxEmailsPerDay}, at}. The active link is
-- superseded. Refuses invitation_not_found, invitation_not_pending or invitation_email_budget.
create or replace function public.threatlint_gateway_resend_invitation(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_at bigint := (p ->> 'at')::bigint;
  v_id uuid := (p ->> 'id')::uuid;
  v_token_id uuid := (p #>> '{token,id}')::uuid;
  v_org uuid := threatlint_private.gateway_organization_id(p ->> 'issuer', p ->> 'organizationId');
  v_row public.threatlint_invitations%rowtype;
  v_previous uuid;
begin
  if v_org is null then
    perform threatlint_private.refuse('invitation_not_found', 'Invitation not found');
  end if;
  perform threatlint_private.gateway_lock(v_org);
  perform threatlint_private.gateway_expire(v_org, v_at);
  v_row := threatlint_private.gateway_open_invitation(v_org, v_id, v_at);
  if v_row.id is null then
    perform threatlint_private.refuse('invitation_not_found', 'Invitation not found');
  end if;
  if v_row.status <> 'pending' then
    perform threatlint_private.refuse('invitation_not_pending', 'Only a pending invitation can be resent');
  end if;
  perform threatlint_private.gateway_email_budget(
    v_org, v_at, (p #>> '{limits,maxEmailsPerDay}')::integer
  );
  update public.threatlint_invitation_tokens k set status = 'superseded', status_at = v_at
    where k.invitation_id = v_id and k.status = 'active'
    returning k.id into v_previous;
  insert into public.threatlint_invitation_tokens (id, invitation_id, token_hash, status, replaces,
      created_at, expires_at, status_at)
    values (v_token_id, v_id, p #>> '{token,hash}', 'active', v_previous,
      (p #>> '{token,createdAt}')::bigint, (p #>> '{token,expiresAt}')::bigint, v_at);
  insert into public.threatlint_invitation_events (invitation_id, event, actor_subject, token_id, at)
    values (v_id, 'resent', p ->> 'actorSubject', v_token_id, v_at);
  return threatlint_private.gateway_invitation_json(v_id);
end
$$;

-- Gives back the link a resend superseded, when the resend's email could not be sent: {id, tokenId,
-- at}. Only while tokenId is still the active link of a pending invitation; otherwise null.
create or replace function public.threatlint_gateway_restore_token(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_at bigint := (p ->> 'at')::bigint;
  v_id uuid := (p ->> 'id')::uuid;
  v_token public.threatlint_invitation_tokens%rowtype;
begin
  perform set_config('lock_timeout', '3s', true);
  perform 1 from public.threatlint_invitations i
    where i.id = v_id and i.status = 'pending' for update;
  if not found then
    return null;
  end if;
  select k.* into v_token from public.threatlint_invitation_tokens k
    where k.id = (p ->> 'tokenId')::uuid and k.invitation_id = v_id and k.status = 'active';
  if not found or v_token.replaces is null then
    return null;
  end if;
  update public.threatlint_invitation_tokens
    set status = 'withdrawn', status_at = v_at, deleted_at = v_at where id = v_token.id;
  update public.threatlint_invitation_tokens
    set status = 'active', status_at = v_at
    where id = v_token.replaces and status = 'superseded';
  insert into public.threatlint_invitation_events (invitation_id, event, token_id, at)
    values (v_id, 'withdrawn', v_token.id, v_at);
  return threatlint_private.gateway_invitation_json(v_id);
end
$$;

-- The open invitations of {issuer, organizationId, at} whose link has not expired, newest first.
create or replace function public.threatlint_gateway_list_invitations(p jsonb)
returns jsonb
language sql
stable
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
  select coalesce(
    jsonb_agg(threatlint_private.gateway_invitation_json(i.id) order by i.created_at desc, i.id),
    '[]'::jsonb
  )
  from public.threatlint_invitations i
  join public.threatlint_organizations o on o.id = i.organization_id
  where o.issuer = p ->> 'issuer' and o.auth0_organization_id = p ->> 'organizationId'
    and o.deleted_at is null
    and i.status in ('pending', 'awaiting_approval')
    and exists (
      select 1 from public.threatlint_invitation_tokens k
      where k.invitation_id = i.id and k.status = 'active'
        and k.expires_at > (p ->> 'at')::bigint
    )
$$;

-- One open invitation {issuer, organizationId, id, at} whose link has not expired, or null.
create or replace function public.threatlint_gateway_get_invitation(p jsonb)
returns jsonb
language sql
stable
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
  select threatlint_private.gateway_invitation_json(i.id)
  from public.threatlint_invitations i
  join public.threatlint_organizations o on o.id = i.organization_id
  where i.id = (p ->> 'id')::uuid
    and o.issuer = p ->> 'issuer' and o.auth0_organization_id = p ->> 'organizationId'
    and o.deleted_at is null
    and i.status in ('pending', 'awaiting_approval')
    and exists (
      select 1 from public.threatlint_invitation_tokens k
      where k.invitation_id = i.id and k.status = 'active'
        and k.expires_at > (p ->> 'at')::bigint
    )
$$;

-- The invitation of the link whose token hash is {tokenHash} for {issuer}, at {at}:
-- {invitation, tokenStatus, expired}, or null for an unknown link.
create or replace function public.threatlint_gateway_find_token(p jsonb)
returns jsonb
language sql
stable
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
  select jsonb_build_object(
    'invitation', threatlint_private.gateway_invitation_json(k.invitation_id),
    'tokenStatus', k.status,
    'expired', k.expires_at <= (p ->> 'at')::bigint
  )
  from public.threatlint_invitation_tokens k
  join public.threatlint_invitations i on i.id = k.invitation_id
  join public.threatlint_organizations o on o.id = i.organization_id
  where k.token_hash = p ->> 'tokenHash' and o.issuer = p ->> 'issuer' and o.deleted_at is null
$$;

-- Revokes an open invitation {issuer, organizationId, id, actorSubject, at}: its link stops
-- working. Refuses invitation_not_found.
create or replace function public.threatlint_gateway_revoke_invitation(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_at bigint := (p ->> 'at')::bigint;
  v_id uuid := (p ->> 'id')::uuid;
  v_org uuid := threatlint_private.gateway_organization_id(p ->> 'issuer', p ->> 'organizationId');
  v_row public.threatlint_invitations%rowtype;
begin
  if v_org is null then
    perform threatlint_private.refuse('invitation_not_found', 'Invitation not found');
  end if;
  perform threatlint_private.gateway_lock(v_org);
  perform threatlint_private.gateway_expire(v_org, v_at);
  v_row := threatlint_private.gateway_open_invitation(v_org, v_id, v_at);
  if v_row.id is null then
    perform threatlint_private.refuse('invitation_not_found', 'Invitation not found');
  end if;
  update public.threatlint_invitation_tokens set status = 'superseded', status_at = v_at
    where invitation_id = v_id and status = 'active';
  update public.threatlint_invitation_claims set status = 'superseded'
    where invitation_id = v_id and status = 'held';
  update public.threatlint_invitations set status = 'revoked', status_at = v_at where id = v_id;
  insert into public.threatlint_invitation_events (invitation_id, event, actor_subject, at)
    values (v_id, 'revoked', p ->> 'actorSubject', v_at);
  return threatlint_private.gateway_invitation_json(v_id);
end
$$;

-- Holds the claim of an account that opened the link {tokenHash} of invitation {id} for an
-- administrator's decision: {issuer, id, tokenHash, at, claim: {id, subject, emailCiphertext,
-- emailVerified, nameCiphertext}}. A claim already held is superseded. Refuses invitation_invalid
-- when the link is not the active, unexpired link of an open invitation.
create or replace function public.threatlint_gateway_hold_claim(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_at bigint := (p ->> 'at')::bigint;
  v_id uuid := (p ->> 'id')::uuid;
  v_claim_id uuid := (p #>> '{claim,id}')::uuid;
begin
  perform set_config('lock_timeout', '3s', true);
  perform 1 from public.threatlint_invitations i
    join public.threatlint_organizations o on o.id = i.organization_id
    where i.id = v_id and o.issuer = p ->> 'issuer'
      and i.status in ('pending', 'awaiting_approval')
    for update of i;
  if not found or not exists (
    select 1 from public.threatlint_invitation_tokens k
    where k.invitation_id = v_id and k.token_hash = p ->> 'tokenHash' and k.status = 'active'
      and k.expires_at > v_at
  ) then
    perform threatlint_private.refuse('invitation_invalid', 'This invitation is no longer valid');
  end if;
  update public.threatlint_invitation_claims set status = 'superseded'
    where invitation_id = v_id and status = 'held';
  insert into public.threatlint_invitation_claims (id, invitation_id, claimant_subject,
      claimant_email_ciphertext, claimant_email_verified, claimant_name_ciphertext, status,
      claimed_at)
    values (v_claim_id, v_id, p #>> '{claim,subject}', p #>> '{claim,emailCiphertext}',
      (p #>> '{claim,emailVerified}')::boolean, p #>> '{claim,nameCiphertext}', 'held', v_at);
  update public.threatlint_invitations set status = 'awaiting_approval', status_at = v_at
    where id = v_id;
  insert into public.threatlint_invitation_events (invitation_id, event, actor_subject, claim_id, at)
    values (v_id, 'claimed', p #>> '{claim,subject}', v_claim_id, v_at);
  return threatlint_private.gateway_invitation_json(v_id);
end
$$;

-- Declines the held claim of {subject} on invitation {issuer, organizationId, id} by {actorSubject}
-- at {at}: the invitation ends. Refuses invitation_not_found, claim_not_held or claim_changed.
create or replace function public.threatlint_gateway_decline_claim(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_at bigint := (p ->> 'at')::bigint;
  v_id uuid := (p ->> 'id')::uuid;
  v_org uuid := threatlint_private.gateway_organization_id(p ->> 'issuer', p ->> 'organizationId');
  v_row public.threatlint_invitations%rowtype;
  v_claim public.threatlint_invitation_claims%rowtype;
begin
  if v_org is null then
    perform threatlint_private.refuse('invitation_not_found', 'Invitation not found');
  end if;
  perform threatlint_private.gateway_lock(v_org);
  perform threatlint_private.gateway_expire(v_org, v_at);
  v_row := threatlint_private.gateway_open_invitation(v_org, v_id, v_at);
  if v_row.id is null then
    perform threatlint_private.refuse('invitation_not_found', 'Invitation not found');
  end if;
  select c.* into v_claim from public.threatlint_invitation_claims c
    where c.invitation_id = v_id and c.status = 'held' for update;
  if v_row.status <> 'awaiting_approval' or not found then
    perform threatlint_private.refuse('claim_not_held', 'This invitation is not waiting for approval');
  end if;
  if v_claim.claimant_subject <> p ->> 'subject' then
    perform threatlint_private.refuse('claim_changed', 'The account waiting for approval changed');
  end if;
  update public.threatlint_invitation_claims
    set status = 'declined', decided_at = v_at, decided_by_subject = p ->> 'actorSubject'
    where id = v_claim.id;
  update public.threatlint_invitation_tokens set status = 'superseded', status_at = v_at
    where invitation_id = v_id and status = 'active';
  update public.threatlint_invitations set status = 'declined', status_at = v_at where id = v_id;
  insert into public.threatlint_invitation_events (invitation_id, event, actor_subject, claim_id, at)
    values (v_id, 'declined', p ->> 'actorSubject', v_claim.id, v_at);
  return threatlint_private.gateway_invitation_json(v_id);
end
$$;

-- Records invitation {issuer, id} as accepted by {memberSubject} at {at}, once the gateway saved the
-- member's role and Auth0 made them a member. With {approvedBySubject}, the held claim must be the
-- member's (claim_not_held, claim_changed) and is approved; without, a held claim is superseded. An
-- invitation the same subject already accepted is answered as it is (a retry); any other that is
-- not open is refused with invitation_invalid.
create or replace function public.threatlint_gateway_accept_invitation(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_at bigint := (p ->> 'at')::bigint;
  v_id uuid := (p ->> 'id')::uuid;
  v_member text := p ->> 'memberSubject';
  v_approver text := p ->> 'approvedBySubject';
  v_row public.threatlint_invitations%rowtype;
  v_claim public.threatlint_invitation_claims%rowtype;
  v_token uuid;
begin
  perform set_config('lock_timeout', '3s', true);
  select i.* into v_row from public.threatlint_invitations i
    join public.threatlint_organizations o on o.id = i.organization_id
    where i.id = v_id and o.issuer = p ->> 'issuer'
    for update of i;
  if not found then
    perform threatlint_private.refuse('invitation_invalid', 'This invitation is no longer valid');
  end if;
  if v_row.status = 'accepted' then
    if v_row.accepted_by_subject = v_member then
      return threatlint_private.gateway_invitation_json(v_id);
    end if;
    perform threatlint_private.refuse('invitation_invalid', 'This invitation is no longer valid');
  end if;
  if v_row.status not in ('pending', 'awaiting_approval', 'expired') then
    perform threatlint_private.refuse('invitation_invalid', 'This invitation is no longer valid');
  end if;
  select c.* into v_claim from public.threatlint_invitation_claims c
    where c.invitation_id = v_id and c.status = 'held' for update;
  if v_approver is not null then
    if v_claim.id is null then
      perform threatlint_private.refuse('claim_not_held', 'This invitation is not waiting for approval');
    end if;
    if v_claim.claimant_subject <> v_member then
      perform threatlint_private.refuse('claim_changed', 'The account waiting for approval changed');
    end if;
    update public.threatlint_invitation_claims
      set status = 'approved', decided_at = v_at, decided_by_subject = v_approver
      where id = v_claim.id;
    insert into public.threatlint_invitation_events (invitation_id, event, actor_subject, claim_id, at)
      values (v_id, 'approved', v_approver, v_claim.id, v_at);
  elsif v_claim.id is not null then
    update public.threatlint_invitation_claims set status = 'superseded' where id = v_claim.id;
  end if;
  update public.threatlint_invitation_tokens k set status = 'used', status_at = v_at
    where k.invitation_id = v_id and k.status = 'active'
    returning k.id into v_token;
  update public.threatlint_invitations
    set status = 'accepted', accepted_by_subject = v_member, status_at = v_at
    where id = v_id;
  insert into public.threatlint_invitation_events (invitation_id, event, actor_subject, token_id, at)
    values (v_id, 'accepted', v_member, v_token, v_at);
  return threatlint_private.gateway_invitation_json(v_id);
end
$$;

-- Imports invitations the gateway kept in its own document store before this project held them:
-- {issuer, at, invitations: [{id, organizationId, emailCiphertext, emailIndex, role,
-- invitedBySubject, invitedByNameCiphertext, status, acceptedBySubject, createdAt, statusAt,
-- deletedAt, tokens: [...], claims: [...], events: [...]}]} (at most 500). The organizations must be
-- saved first. An invitation already here (the same id) is left as it is, with its links, claims and
-- history, so the import can run again. An open one whose address the organization has invited again
-- since (another open invitation here) is imported revoked, its link superseded, so it is kept and
-- never blocks the newer one. Answers {imported: <new invitations>, revoked: [<their ids>]}.
create or replace function public.threatlint_gateway_import_invitations(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_item jsonb;
  v_org uuid;
  v_new uuid;
  v_at bigint := (p ->> 'at')::bigint;
  v_clash boolean;
  v_revoked jsonb := '[]'::jsonb;
  v_count integer := 0;
begin
  if coalesce(jsonb_typeof(p -> 'invitations'), '') <> 'array'
      or jsonb_array_length(p -> 'invitations') > 500 then
    perform threatlint_private.refuse(
      'gateway_invalid_input', 'invitations must be a list of at most 500'
    );
  end if;
  for v_item in select value from jsonb_array_elements(p -> 'invitations') loop
    v_org := threatlint_private.gateway_organization_id(p ->> 'issuer', v_item ->> 'organizationId');
    if v_org is null then
      perform threatlint_private.refuse('gateway_invalid_input', 'Save the organizations first');
    end if;
    v_new := null;
    v_clash := v_item ->> 'status' in ('pending', 'awaiting_approval') and exists (
      select 1 from public.threatlint_invitations i
      where i.organization_id = v_org and i.email_index = v_item ->> 'emailIndex'
        and i.status in ('pending', 'awaiting_approval') and i.id <> (v_item ->> 'id')::uuid
    );
    insert into public.threatlint_invitations (id, organization_id, email_ciphertext, email_index,
        role, invited_by_subject, invited_by_name_ciphertext, status, accepted_by_subject,
        created_at, status_at, deleted_at)
      values ((v_item ->> 'id')::uuid, v_org, v_item ->> 'emailCiphertext', v_item ->> 'emailIndex',
        v_item ->> 'role', v_item ->> 'invitedBySubject', v_item ->> 'invitedByNameCiphertext',
        case when v_clash then 'revoked' else v_item ->> 'status' end,
        v_item ->> 'acceptedBySubject', (v_item ->> 'createdAt')::bigint,
        case when v_clash then greatest(v_at, (v_item ->> 'statusAt')::bigint)
          else (v_item ->> 'statusAt')::bigint end,
        (v_item ->> 'deletedAt')::bigint)
      on conflict (id) do nothing
      returning id into v_new;
    continue when v_new is null;
    v_count := v_count + 1;
    insert into public.threatlint_invitation_tokens (id, invitation_id, token_hash, status, replaces,
        created_at, expires_at, status_at, deleted_at)
      select t.id, v_new, t."tokenHash",
        case when v_clash and t.status = 'active' then 'superseded' else t.status end,
        t.replaces, t."createdAt", t."expiresAt",
        case when v_clash and t.status = 'active' then greatest(v_at, t."statusAt")
          else t."statusAt" end,
        t."deletedAt"
      from jsonb_to_recordset(coalesce(v_item -> 'tokens', '[]'::jsonb)) as t(
        id uuid, "tokenHash" text, status text, replaces uuid, "createdAt" bigint,
        "expiresAt" bigint, "statusAt" bigint, "deletedAt" bigint
      )
      order by t."createdAt"
      on conflict do nothing;
    insert into public.threatlint_invitation_claims (id, invitation_id, claimant_subject,
        claimant_email_ciphertext, claimant_email_verified, claimant_name_ciphertext, status,
        claimed_at, decided_at, decided_by_subject)
      select c.id, v_new, c."claimantSubject", c."claimantEmailCiphertext",
        c."claimantEmailVerified", c."claimantNameCiphertext",
        case when v_clash and c.status = 'held' then 'superseded' else c.status end, c."claimedAt",
        c."decidedAt", c."decidedBySubject"
      from jsonb_to_recordset(coalesce(v_item -> 'claims', '[]'::jsonb)) as c(
        id uuid, "claimantSubject" text, "claimantEmailCiphertext" text,
        "claimantEmailVerified" boolean, "claimantNameCiphertext" text, status text,
        "claimedAt" bigint, "decidedAt" bigint, "decidedBySubject" text
      )
      on conflict do nothing;
    insert into public.threatlint_invitation_events (invitation_id, event, actor_subject, token_id,
        claim_id, at)
      select v_new, e.event, e."actorSubject", e."tokenId", e."claimId", e.at
      from jsonb_to_recordset(coalesce(v_item -> 'events', '[]'::jsonb)) as e(
        event text, "actorSubject" text, "tokenId" uuid, "claimId" uuid, at bigint
      )
      order by e.at;
    if v_clash then
      insert into public.threatlint_invitation_events (invitation_id, event, at)
        values (v_new, 'revoked', greatest(v_at, (v_item ->> 'statusAt')::bigint));
      v_revoked := v_revoked || to_jsonb(v_new);
    end if;
  end loop;
  return jsonb_build_object('imported', v_count, 'revoked', v_revoked);
end
$$;

-- At most {limit} (1 to 500) rows whose encrypted columns are not all under key {keyId}, for the
-- gateway to seal again after a key rotation: {organizations: [...], invitations: [...],
-- claims: [...]} with their ciphertexts.
create or replace function public.threatlint_gateway_rekey_page(p jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_kid text := p ->> 'keyId';
  v_limit integer := least(greatest(coalesce((p ->> 'limit')::integer, 500), 1), 500);
  v_prefix text;
begin
  if v_kid is null or v_kid !~ '^[0-9a-f]{8}$' then
    perform threatlint_private.refuse('gateway_invalid_input', 'keyId is required');
  end if;
  v_prefix := 'v1:' || v_kid || ':';
  return jsonb_build_object(
    'organizations', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'id', o.id, 'organizationId', o.auth0_organization_id, 'nameCiphertext', o.name_ciphertext
      )), '[]'::jsonb)
      from (select * from public.threatlint_organizations x
        where not starts_with(x.name_ciphertext, v_prefix) order by x.id limit v_limit) o
    ),
    'invitations', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'id', i.id, 'emailCiphertext', i.email_ciphertext,
        'invitedByNameCiphertext', i.invited_by_name_ciphertext
      )), '[]'::jsonb)
      from (select * from public.threatlint_invitations x
        where not starts_with(x.email_ciphertext, v_prefix)
          or not starts_with(x.invited_by_name_ciphertext, v_prefix)
        order by x.id limit v_limit) i
    ),
    'claims', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'id', c.id, 'emailCiphertext', c.claimant_email_ciphertext,
        'nameCiphertext', c.claimant_name_ciphertext
      )), '[]'::jsonb)
      from (select * from public.threatlint_invitation_claims x
        where not starts_with(x.claimant_name_ciphertext, v_prefix)
          or not starts_with(coalesce(x.claimant_email_ciphertext, v_prefix), v_prefix)
        order by x.id limit v_limit) c
    )
  );
end
$$;

-- Saves what the gateway sealed again: {organizations: [{id, nameCiphertext}], invitations: [{id,
-- emailCiphertext, emailIndex, invitedByNameCiphertext}], claims: [{id, emailCiphertext,
-- nameCiphertext}]}. Answers {updated: <rows>}.
create or replace function public.threatlint_gateway_rekey_save(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '10s'
as $$
declare
  v_count integer := 0;
  v_rows integer;
begin
  update public.threatlint_organizations o set name_ciphertext = x."nameCiphertext"
    from jsonb_to_recordset(coalesce(p -> 'organizations', '[]'::jsonb))
      as x(id uuid, "nameCiphertext" text)
    where o.id = x.id;
  get diagnostics v_rows = row_count;
  v_count := v_count + v_rows;
  update public.threatlint_invitations i set email_ciphertext = x."emailCiphertext",
      email_index = x."emailIndex", invited_by_name_ciphertext = x."invitedByNameCiphertext"
    from jsonb_to_recordset(coalesce(p -> 'invitations', '[]'::jsonb))
      as x(id uuid, "emailCiphertext" text, "emailIndex" text, "invitedByNameCiphertext" text)
    where i.id = x.id;
  get diagnostics v_rows = row_count;
  v_count := v_count + v_rows;
  update public.threatlint_invitation_claims c set claimant_email_ciphertext = x."emailCiphertext",
      claimant_name_ciphertext = x."nameCiphertext"
    from jsonb_to_recordset(coalesce(p -> 'claims', '[]'::jsonb))
      as x(id uuid, "emailCiphertext" text, "nameCiphertext" text)
    where c.id = x.id;
  get diagnostics v_rows = row_count;
  v_count := v_count + v_rows;
  return jsonb_build_object('updated', v_count);
end
$$;

-- ── Row level security and grants ────────────────────────────────────────────

alter table public.threatlint_organizations enable row level security;
alter table public.threatlint_invitations enable row level security;
alter table public.threatlint_invitation_tokens enable row level security;
alter table public.threatlint_invitation_claims enable row level security;
alter table public.threatlint_invitation_events enable row level security;

-- Supabase's default privileges give anon, authenticated and service_role every right on a new
-- public table: take them all back. No policy exists, so row level security also refuses every
-- row to a role that is not the owner; service_role bypasses row level security, which is why its
-- table rights are revoked as well. The gateway reads and writes only through the RPCs below.
revoke all on table public.threatlint_organizations, public.threatlint_invitations,
  public.threatlint_invitation_tokens, public.threatlint_invitation_claims,
  public.threatlint_invitation_events
  from public, anon, authenticated, service_role;
revoke all on sequence public.threatlint_invitation_events_id_seq
  from public, anon, authenticated, service_role;

revoke execute on function threatlint_private.refuse_hard_delete(),
  threatlint_private.gateway_lock(uuid),
  threatlint_private.gateway_organization(text, jsonb, bigint),
  threatlint_private.gateway_organization_id(text, text),
  threatlint_private.gateway_expire(uuid, bigint),
  threatlint_private.gateway_email_budget(uuid, bigint, integer),
  threatlint_private.gateway_invitation_json(uuid),
  threatlint_private.gateway_open_invitation(uuid, uuid, bigint)
  from public, anon, authenticated, service_role;

revoke execute on function public.threatlint_gateway_save_organizations(jsonb),
  public.threatlint_gateway_create_invitation(jsonb),
  public.threatlint_gateway_withdraw_invitation(jsonb),
  public.threatlint_gateway_resend_invitation(jsonb),
  public.threatlint_gateway_restore_token(jsonb),
  public.threatlint_gateway_list_invitations(jsonb),
  public.threatlint_gateway_get_invitation(jsonb),
  public.threatlint_gateway_find_token(jsonb),
  public.threatlint_gateway_revoke_invitation(jsonb),
  public.threatlint_gateway_hold_claim(jsonb),
  public.threatlint_gateway_decline_claim(jsonb),
  public.threatlint_gateway_accept_invitation(jsonb),
  public.threatlint_gateway_import_invitations(jsonb),
  public.threatlint_gateway_rekey_page(jsonb),
  public.threatlint_gateway_rekey_save(jsonb)
  from public, anon, authenticated;
grant execute on function public.threatlint_gateway_save_organizations(jsonb),
  public.threatlint_gateway_create_invitation(jsonb),
  public.threatlint_gateway_withdraw_invitation(jsonb),
  public.threatlint_gateway_resend_invitation(jsonb),
  public.threatlint_gateway_restore_token(jsonb),
  public.threatlint_gateway_list_invitations(jsonb),
  public.threatlint_gateway_get_invitation(jsonb),
  public.threatlint_gateway_find_token(jsonb),
  public.threatlint_gateway_revoke_invitation(jsonb),
  public.threatlint_gateway_hold_claim(jsonb),
  public.threatlint_gateway_decline_claim(jsonb),
  public.threatlint_gateway_accept_invitation(jsonb),
  public.threatlint_gateway_import_invitations(jsonb),
  public.threatlint_gateway_rekey_page(jsonb),
  public.threatlint_gateway_rekey_save(jsonb)
  to service_role;
