-- Organizations for the shared report library, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md).
--
-- A person is their GitHub account number. Each organization has members with a role
-- (administrator, analyst or viewer) and its own report library. The desktop Workbench calls the
-- RPCs with the person's own Supabase session, and the web gateway calls its own wrappers through
-- its own Postgres role; both reach the same rules.
--
-- Apply it as the project's postgres role, after 0001, 0002 and 0003 (0003 is not required: it only
-- replaced 0001's report list, which this migration drops, and the report list here takes its
-- agents): in the Dashboard SQL editor, or with the Supabase MCP apply_migration (each runs it as one
-- transaction). With psql, run it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: tables and indexes are created only when missing, functions are
-- replaced, every trigger and policy is dropped and created again, the grants are applied again,
-- and the storage bucket is set back to private with its limits. A project that took an earlier text
-- of this migration gets what that one lacks (columns, checks, tables), so it ends as a fresh one.
-- Once migration 0005 is recorded, this one refuses to run: it would take away what 0005 granted.
--
-- The first application replaces 0001's library and keeps its rows: it moves 0001's three tables
-- into threatlint_private as archive_0001_members, archive_0001_reports and archive_0001_findings
-- (rows unchanged; row level security on, no grants, no deletes), leaves 0001's files in the bucket
-- (no policy reaches them and no cap counts them), takes those tables out of the supabase_realtime
-- publication when the project owner added them to it (a publication of every table, or of every
-- table of schema public, is refused before any change), drops 0001's storage policies,
-- RPCs and helpers, and records '0004' in threatlint_private.schema_version (after which 0001 and 0003 refuse to be
-- applied again). Organizations start empty: nothing of 0001 is carried into them. Every application
-- drops 0001's storage policies, RPCs and helpers again, so a run of 0001 that went on past its own
-- refusal (psql without ON_ERROR_STOP) leaves nothing of 0001's rules behind once 0004 is applied
-- again; a table such a run created again is left as it is. 0002 (the web gateway's invitation
-- directory) is left as it is, its tables, functions, triggers and grants, and can be applied again
-- after this.
--
-- Nothing is deleted. No function here deletes a row of a table this migration creates, no foreign
-- key cascades, and a trigger refuses DELETE and TRUNCATE on every one of them, also for the project
-- owner in the SQL editor and with session_replication_role = replica (hard_delete_refused); the
-- audit trail (events) and what every published version says, its texts, findings and files, also
-- refuse UPDATE (append_only), all but the one update deleting a Supabase user makes: the uploader_id
-- of that user's versions set null (no_delete). A membership ends with ended_at and a reason, an
-- invitation with a status, an organization or a report with deleted_at, and the row stays. Files in
-- Storage are not rows of these tables: replaced and unpublished files are still removed from the
-- bucket, as Storage counts them.
--
-- The tables are in third normal form: no column holds a list that other rows or rules read, and no
-- column holds what other columns or rows already determine. A report row says whose it is, which
-- version is current and whether it is deleted; what a version says is a row of
-- threatlint_report_versions. A report's first publish time is its earliest version's, and its
-- formats, finding count, severity counts and bytes are computed when read, from the texts, files
-- (threatlint_report_files) and findings of its current version; a finding's severity rank and sort
-- key are immutable functions, indexed as expressions. One exception, on purpose: upload_totals and
-- upload_hours count the bucket's objects, which storage.objects determines too. That table belongs to
-- Supabase, which allows policies and triggers on it and no index, and without an index every upload
-- would read every file of the project. Triggers keep the counts in the transaction that changes the
-- objects, and threatlint_private.recount_uploads() sets them right again.
--
-- No email address is stored. Administrators add people by GitHub account or invite them by GitHub
-- login. Invitations by email address are the web gateway's (0002 keeps them encrypted); when the
-- invited person signs in with GitHub, the gateway adds that account here (threatlint_gw_add_member
-- with p_via 'email_invitation' and the time the invitation was made). A person's GitHub name that
-- holds an at sign, as an email address or a handle, is not stored either.
--
-- What it creates:
--
-- * threatlint_private: organizations, people, memberships, invitations, events, settings,
--   schema_version, organization_changes (a number for each group of an organization's data, which
--   grows with every change, so a client asks again only for what changed), upload_totals and
--   upload_hours (what the bucket holds and took, for the upload caps). No API role has USAGE on the schema; every table has row level security on and
--   no grants.
-- * public.threatlint_reports, public.threatlint_report_versions, public.threatlint_report_files
--   and public.threatlint_findings: every organization's library, its reports keyed by (org_id, id)
--   and their versions by (org_id, report_id, version). Members read their organizations' rows
--   through row level security; every write is an RPC.
-- * The private bucket threatlint-reports, named <org_id>/<report id>/<version>/report.<md|pdf|docx>.
-- * Every rule once, as threatlint_private.op_*(p_actor bigint, ...), and two thin wrapper families:
--   public.threatlint_* for the desktop (EXECUTE for authenticated; the actor is the caller's GitHub
--   number, read from auth.identities) and public.threatlint_gw_* for the web gateway (EXECUTE for the
--   role threatlint_gateway only; the actor is the verified GitHub number the gateway passes).
--
-- A refusal is raised with the message '<code>: <text>'. SQLSTATE 42501: not_signed_in, not_member,
-- not_accepted, forbidden. SQLSTATE P0001: invalid, not_found, conflict, limit, last_admin, suspended,
-- the triggers' hard_delete_refused and append_only, and the library refusals kept from 0001
-- (library_invalid_report, library_artifact_missing, library_owner_conflict,
-- library_quota_exceeded:<quota>).

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_schemas text;
begin
  -- 0005 builds on this migration and grants functions of its own, which the grants below revoke.
  if to_regclass('threatlint_private.schema_version') is not null then
    if exists (select 1 from threatlint_private.schema_version v where v.version = '0005') then
      raise exception 'This project has migration 0005, which builds on 0004: 0004 is not applied again after it. Nothing was changed';
    end if;
  end if;
  if to_regclass('storage.objects') is null or to_regclass('storage.buckets') is null
      or to_regprocedure('auth.uid()') is null or to_regprocedure('auth.jwt()') is null then
    raise exception 'This migration needs a Supabase project: the auth and storage schemas are missing';
  end if;
  if to_regclass('auth.identities') is null then
    raise exception 'This migration needs a Supabase project: auth.identities is missing';
  end if;
  if not exists (select 1 from pg_roles where rolname = 'anon')
      or not exists (select 1 from pg_roles where rolname = 'authenticated')
      or not exists (select 1 from pg_roles where rolname = 'service_role') then
    raise exception 'This migration needs the Supabase roles anon, authenticated and service_role';
  end if;
  -- The security definer helpers read storage.objects and auth.identities, whose row level security
  -- only the project's postgres role (or a superuser) bypasses.
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
  if to_regclass('public.threatlint_invitations') is null then
    raise exception 'Apply 0001_threatlint_shared_library.sql and 0002_threatlint_gateway_directory.sql first: public.threatlint_invitations of 0002 is missing';
  end if;
  -- None of this library's tables may be in Realtime's supabase_realtime publication (the closing
  -- verification asserts it). Tables the project owner added one by one need nothing: the first
  -- application takes 0001's out (below), and this migration adds none. A publication FOR ALL TABLES,
  -- or FOR TABLES IN SCHEMA public or threatlint_private, would publish every table of this library
  -- and of 0002, and no table can be taken out of it, so it is refused here, before any change.
  if exists (select 1 from pg_publication p where p.pubname = 'supabase_realtime' and p.puballtables) then
    raise exception 'The supabase_realtime publication (Realtime) is FOR ALL TABLES, so it would publish this library''s tables: create it again for the tables you stream only (drop publication supabase_realtime; create publication supabase_realtime; then alter publication supabase_realtime add table <table> for each of them) and apply this migration again';
  end if;
  if to_regclass('pg_catalog.pg_publication_namespace') is not null then
    select string_agg(quote_ident(n.nspname), ', ' order by n.nspname) into v_schemas
      from pg_publication p
        join pg_publication_namespace s on s.pnpubid = p.oid
        join pg_namespace n on n.oid = s.pnnspid
      where p.pubname = 'supabase_realtime' and n.nspname in ('public', 'threatlint_private');
    if v_schemas is not null then
      raise exception 'The supabase_realtime publication (Realtime) publishes every table of schema % (FOR TABLES IN SCHEMA), so it would publish this library''s tables: take the schema out of it (alter publication supabase_realtime drop tables in schema %), add back each table you stream (alter publication supabase_realtime add table <table>) and apply this migration again', v_schemas, v_schemas;
    end if;
  end if;
end
$$;

create schema if not exists threatlint_private;
-- No API role needs the schema: the policies reach their helpers by OID (they need only EXECUTE,
-- granted below), and every function that names threatlint_private is security definer, so it runs
-- as the owner.
revoke all on schema threatlint_private from public, anon, authenticated, service_role;

-- The web gateway's own role. The project owner gives it LOGIN and a password later
-- (deploy/supabase/README.md); it can execute the gateway wrappers and nothing else.
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'threatlint_gateway') then
    create role threatlint_gateway nologin;
  end if;
exception
  when duplicate_object or unique_violation then null;
end
$$;

-- ── Replacing 0001 ───────────────────────────────────────────────────────────

do $$
declare
  v_first boolean := true;
  v_table text;
  v_archive text;
  v_key record;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    execute 'select not exists (select 1 from threatlint_private.schema_version where version = ''0004'')'
      into v_first;
  end if;

  -- Every application: 0001's storage policies first (they name 0001's helpers), then its RPCs, the
  -- policies of its tables (they name is_member) and its helpers. After the first application these
  -- are only there when a run of 0001 went on past its own refusal: two of its table policies share
  -- their names with this migration's own (created again below), and a members table it created
  -- again is left as it is, without its policy, so no one reads it.
  drop policy if exists "threatlint: members read reports" on storage.objects;
  drop policy if exists "threatlint: members upload own reports" on storage.objects;
  drop policy if exists "threatlint: members replace own reports" on storage.objects;
  drop policy if exists "threatlint: members delete own reports" on storage.objects;
  drop function if exists public.threatlint_publish_report(jsonb, jsonb);
  drop function if exists public.threatlint_delete_report(text);
  drop function if exists public.threatlint_my_versions();
  drop function if exists public.threatlint_id_taken(text);
  drop function if exists public.threatlint_list_reports(jsonb);
  drop function if exists public.threatlint_list_findings(jsonb);
  drop function if exists public.threatlint_facets();
  drop function if exists public.threatlint_get_report(text);
  drop function if exists public.threatlint_stale_objects(integer);
  if to_regclass('public.threatlint_members') is not null then
    drop policy if exists threatlint_members_select on public.threatlint_members;
  end if;
  if to_regclass('public.threatlint_reports') is not null then
    drop policy if exists threatlint_reports_select on public.threatlint_reports;
  end if;
  if to_regclass('public.threatlint_findings') is not null then
    drop policy if exists threatlint_findings_select on public.threatlint_findings;
  end if;
  drop function if exists threatlint_private.is_member();
  drop function if exists threatlint_private.may_upload(text);

  -- The first application keeps 0001's library: its three tables move into threatlint_private as
  -- archive_0001_members, archive_0001_reports and archive_0001_findings, rows unchanged. Row level
  -- security, the grants and the no-delete triggers are set below with this migration's own tables.
  -- A table the project owner turned Realtime on for (added to the supabase_realtime publication one
  -- by one; 0001 did not refuse it) leaves the publication first, so nothing streams the archives'
  -- rows. A publication of every table, or of every table of a schema, is refused above.
  if v_first then
    foreach v_table in array array['threatlint_members', 'threatlint_reports', 'threatlint_findings'] loop
      v_archive := 'archive_0001_' || substr(v_table, char_length('threatlint_') + 1);
      if to_regclass('public.' || v_table) is not null then
        if exists (
          select 1 from pg_publication_rel r
            join pg_publication p on p.oid = r.prpubid
          where p.pubname = 'supabase_realtime'
            and r.prrelid = to_regclass('public.' || quote_ident(v_table))
        ) then
          execute format('alter publication supabase_realtime drop table public.%I', v_table);
        end if;
        execute format('alter table public.%I set schema threatlint_private', v_table);
        execute format('alter table threatlint_private.%I rename to %I', v_table, v_archive);
      end if;
    end loop;
  end if;

  -- An archive keeps the user ids it holds but references no live user: Auth deleting a user must not
  -- reach rows that are never deleted. Its own foreign keys (a finding to its report) stay, without
  -- cascades.
  for v_key in
    select c.conname, c.conrelid::regclass::text as relation, c.confrelid,
      pg_get_constraintdef(c.oid) as definition
    from pg_constraint c
      join pg_class t on t.oid = c.conrelid
    where c.contype = 'f'
      and t.relnamespace = 'threatlint_private'::regnamespace
      and t.relname in ('archive_0001_members', 'archive_0001_reports', 'archive_0001_findings')
      and (c.confrelid = 'auth.users'::regclass or c.confdeltype = 'c' or c.confupdtype = 'c')
    order by c.conrelid, c.conname
  loop
    execute format('alter table %s drop constraint %I', v_key.relation, v_key.conname);
    if v_key.confrelid <> 'auth.users'::regclass then
      execute format('alter table %s add constraint %I %s', v_key.relation, v_key.conname,
        regexp_replace(v_key.definition, ' ON (DELETE|UPDATE) CASCADE', '', 'g'));
    end if;
  end loop;
end
$$;

-- ── Helpers without tables ───────────────────────────────────────────────────
--
-- Every function here is security definer with search_path pg_catalog, pg_temp, so it runs as the
-- migration's role and names every other object with its schema. pg_temp is named last on purpose:
-- with an empty search_path PostgreSQL still searches the session's temporary schema first for type
-- and table names, so a caller could shadow text or jsonb with a temporary domain whose check runs
-- the caller's code as the owner. The closing verification asserts this setting on every function
-- of this migration.

-- Refuses DELETE and TRUNCATE on every table of this migration (hard_delete_refused), and UPDATE of
-- the audit trail and of what the published versions say, their texts, findings and files
-- (append_only), also for the project owner in the SQL editor: a row ends with a status or an end
-- time instead. One update of a version passes: its uploader_id set null, and nothing else changed,
-- once that Supabase user is gone, which is what the column's foreign key does when Auth deletes the
-- user (on delete set null); while the user exists, it is refused too. The rows are compared as text,
-- not as jsonb: jsonb equality takes 1 and 1.0 for the same number, while the text keeps the form
-- each was published in. 0002 has its own trigger function for its tables
-- (threatlint_private.refuse_hard_delete); each migration keeps to its own.
create or replace function threatlint_private.no_delete()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if tg_op = 'UPDATE' then
    if tg_table_schema = 'public' and tg_table_name = 'threatlint_report_versions'
        and (to_jsonb(old) ->> 'uploader_id') is not null
        and to_jsonb(new)::text = (to_jsonb(old) || jsonb_build_object('uploader_id', null))::text
        and not exists (
          select 1 from auth.users u where u.id = (to_jsonb(old) ->> 'uploader_id')::uuid
        ) then
      return new;
    end if;
    raise exception using errcode = 'P0001',
      message = 'append_only: ' || tg_table_name || ' rows are never changed';
  end if;
  raise exception using errcode = 'P0001',
    message = 'hard_delete_refused: ' || tg_table_name
      || ' rows are never deleted; they end with a status or an end time instead';
end
$$;

-- Raises the refusal '<p_code>: <p_text>' (SQLSTATE P0001). 0001's signature and behaviour, which
-- 0002's functions rely on.
create or replace function threatlint_private.refuse(p_code text, p_text text)
returns void
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  raise exception using errcode = 'P0001', message = p_code || ': ' || p_text;
end
$$;

-- Raises the refusal '<p_code>: <p_text>' with SQLSTATE 42501 (not_signed_in, not_member,
-- not_accepted, forbidden), which PostgREST answers with 401 or 403.
create or replace function threatlint_private.deny(p_code text, p_text text)
returns void
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  raise exception using errcode = '42501', message = p_code || ': ' || p_text;
end
$$;

-- The text of a JSON value: '' when it is missing or null, the string when it is one of at most
-- p_max characters; otherwise (or when p_required and it is empty) a library_invalid_report refusal.
create or replace function threatlint_private.text_field(
  p_value jsonb,
  p_max integer,
  p_what text,
  p_required boolean default false
)
returns text
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_text text := '';
begin
  if p_value is not null and jsonb_typeof(p_value) <> 'null' then
    if jsonb_typeof(p_value) <> 'string' then
      perform threatlint_private.refuse('library_invalid_report', p_what || ' is not text');
    end if;
    v_text := p_value #>> '{}';
  end if;
  if char_length(v_text) > p_max then
    perform threatlint_private.refuse(
      'library_invalid_report', p_what || ' is longer than ' || p_max || ' characters'
    );
  end if;
  if p_required and v_text = '' then
    perform threatlint_private.refuse('library_invalid_report', p_what || ' is missing');
  end if;
  return v_text;
end
$$;

-- The rank of a finding's severity in the library's order: CRITICAL 0, HIGH 1, MEDIUM 2, LOW 3,
-- INFO 4, UNSPECIFIED 5. Computed when read (0001 stored it as severity_rank); the findings' order
-- index is on it.
create or replace function threatlint_private.severity_rank(p_severity text)
returns smallint
language sql
immutable
strict
security definer
set search_path = pg_catalog, pg_temp
as $$
  select (array_position(
    array['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED']::text[], p_severity
  ) - 1)::smallint
$$;

-- library-model.cjs findingIdKey: every run of digits becomes its length (two digits) and its value
-- without leading zeros, so FP-2 sorts before FP-10 in byte order (compared COLLATE "C"). Computed
-- when read (0001 stored it as id_key); the findings' order index is on it.
create or replace function threatlint_private.finding_id_key(p_id text)
returns text
language sql
immutable
strict
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce(string_agg(
    case when m.part[1] ~ '^[0-9]'
      then case when char_length(d.digits) < 10 then '0' else '' end
        || char_length(d.digits)::text || d.digits
      else m.part[1]
    end, '' order by m.ord), '')
  from regexp_matches(p_id, '[0-9]+|[^0-9]+', 'g') with ordinality as m(part, ord)
  cross join lateral (select regexp_replace(m.part[1], '^0+(?=[0-9])', '') as digits) d
$$;

-- A byte count for a message, as library-model.cjs sizeText: 2 GiB, 1.5 MiB, 300 bytes.
create or replace function threatlint_private.size_text(p_bytes numeric)
returns text
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case
    when p_bytes >= 1073741824 then trim_scale(round(p_bytes / 1073741824, 1))::text || ' GiB'
    when p_bytes >= 1048576 then trim_scale(round(p_bytes / 1048576, 1))::text || ' MiB'
    when p_bytes >= 1024 then trim_scale(round(p_bytes / 1024, 1))::text || ' KiB'
    else p_bytes::text || ' bytes'
  end
$$;

-- A name to show: control, bidi and invisible format characters removed, trimmed, at most p_max
-- characters; null when nothing is left.
create or replace function threatlint_private.clean_text(p_value text, p_max integer)
returns text
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select nullif(btrim(left(btrim(regexp_replace(
    coalesce(p_value, ''),
    '[[:cntrl:]\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]',
    '', 'g'
  )), p_max)), '')
$$;

-- A person's display name as stored and shown (clean_text, at most 255 characters), or null when it
-- holds an at sign: some people put their email address in their GitHub name, and no email address
-- is stored. Any at sign counts, also a character whose NFKC form holds one (the full-width and the
-- small at sign, U+FF20 and U+FE6B), whatever stands around it, so no address gets through with
-- spaces or other full stops; a name with a handle in it ("Jane (@jane.doe)") is not stored either,
-- and the login is shown instead. people.display_name's check refuses such a name too.
create or replace function threatlint_private.person_name(p_value text)
returns text
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case when strpos(normalize(v.name, nfkc), '@') = 0 then v.name end
  from (select threatlint_private.clean_text(p_value, 255) as name) v
$$;

-- The parts of a bucket object name <org_id>/<report id>/<version>/report.<md|pdf|docx>:
-- {org_id, report id, version, format}, or null for any other name (0001's <user id>/... names
-- included). The policies call it for every row they test, so the pattern has no bounded repeats
-- ({1,128} costs a millisecond a name); the lengths (an org_id of at most 128 characters after org_,
-- a report id of at most 128, a version of 24) are compared afterwards.
create or replace function threatlint_private.object_parts(p_name text)
returns text[]
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case
    when char_length(r.m[1]) <= 132 and char_length(r.m[2]) <= 128 and char_length(r.m[3]) = 24
      then r.m
  end
  from (
    select regexp_match(
      p_name, '^(org_[A-Za-z0-9]+)/([A-Za-z0-9][A-Za-z0-9_-]*)/([0-9a-f]+)/report\.(md|pdf|docx)$'
    ) as m
  ) r
$$;

-- The size of a bucket object from its metadata (Storage writes {"size": <bytes>, ...}): 0 unless it
-- is a whole number of at most 15 digits.
create or replace function threatlint_private.object_size(p_metadata jsonb)
returns bigint
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case
    when char_length(p_metadata ->> 'size') between 1 and 15 and (p_metadata ->> 'size') !~ '[^0-9]'
      then (p_metadata ->> 'size')::bigint
    else 0
  end
$$;

-- Refuses an actor that is not a GitHub number.
create or replace function threatlint_private.check_actor(p_actor bigint)
returns void
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if p_actor is null or p_actor <= 0 then
    perform threatlint_private.deny('not_signed_in', 'sign in to Threatlint with GitHub');
  end if;
end
$$;

-- ── Tables (threatlint_private) ──────────────────────────────────────────────

create table if not exists threatlint_private.schema_version (
  version text primary key,
  applied_at timestamptz not null default now()
);

-- One row of limits and flags, which the project owner may edit (SQL editor). Applying the migration
-- again keeps the owner's values.
create table if not exists threatlint_private.settings (
  id boolean primary key default true constraint settings_one_row check (id),
  org_report_quota integer not null default 200 check (org_report_quota >= 0),
  org_byte_quota bigint not null default 524288000 check (org_byte_quota >= 0),
  person_report_quota integer not null default 2000 check (person_report_quota >= 0),
  person_byte_quota bigint not null default 2147483648 check (person_byte_quota >= 0),
  -- The findings and file rows one person may keep of every version, live and deleted (ownerRows).
  person_history_rows bigint not null default 1000000 check (person_history_rows >= 0),
  orgs_per_creator integer not null default 10 check (orgs_per_creator >= 0),
  orgs_per_creator_per_day integer not null default 3 check (orgs_per_creator_per_day >= 0),
  members_per_org integer not null default 500 check (members_per_org >= 0),
  pending_per_org integer not null default 200 check (pending_per_org >= 0),
  adds_per_org_per_hour integer not null default 100 check (adds_per_org_per_hour >= 0),
  daily_new_orgs integer not null default 500 check (daily_new_orgs >= 0),
  daily_new_people integer not null default 5000 check (daily_new_people >= 0),
  daily_upload_bytes bigint not null default 21474836480 check (daily_upload_bytes >= 0),
  organizations_enabled boolean not null default true,
  -- The oldest desktop version (such as 1.4.0) that may open organizations; null: any. Clients read
  -- it (minimumClient) and ask the person to update; the database refuses nothing by it.
  minimum_client text constraint settings_minimum_client_check check (
    minimum_client ~ '^[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}$'
  )
);
-- For a project that took this migration before it had the column.
alter table threatlint_private.settings add column if not exists minimum_client text
  constraint settings_minimum_client_check check (
    minimum_client ~ '^[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}$'
  );
insert into threatlint_private.settings (id) values (true) on conflict (id) do nothing;

create table if not exists threatlint_private.organizations (
  -- New ones are 'org_' and 32 lower-case hex digits; the project owner may seed others.
  id text primary key check (id ~ '^org_[A-Za-z0-9]{1,128}$'),
  -- Generated once from the name (threatlint_private.new_slug), in the web gateway's grammar.
  slug text not null constraint organizations_slug_key unique constraint organizations_slug_check check (
    char_length(slug) between 2 and 48
    and slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
    and slug not in (
      'admin', 'api', 'app', 'assets', 'auth', 'c', 'login', 'logout', 'management', 'new',
      'settings', 'static', 'www'
    )
  ),
  -- Shown to every member: one trimmed line without control, bidi or invisible format characters.
  name text not null constraint organizations_name_check check (
    char_length(name) between 1 and 80
    and name = btrim(name)
    and name !~ '[[:cntrl:]\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]'
  ),
  created_by bigint check (created_by > 0),
  -- The client's id of the create request: the same request answers the same organization.
  creation_request uuid,
  created_at timestamptz not null default now(),
  suspended_at timestamptz,
  -- A deleted organization keeps its row (and its members, invitations and tombstoned reports).
  deleted_at timestamptz,
  -- The GitHub number of the administrator who deleted it.
  deleted_by bigint,
  -- Null: the defaults in settings (org_report_quota, org_byte_quota).
  report_quota integer check (report_quota >= 0),
  byte_quota bigint check (byte_quota >= 0),
  constraint organizations_creation_request_key unique (created_by, creation_request)
);
create index if not exists organizations_created_idx
  on threatlint_private.organizations (created_at);

-- No email column, and no at sign in the name (person_name).
create table if not exists threatlint_private.people (
  github_id bigint primary key check (github_id > 0),
  user_id uuid constraint people_user_id_key unique references auth.users (id) on delete set null,
  login text check (login is null or login ~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$'),
  display_name text check (
    display_name is null or (
      char_length(display_name) between 1 and 255
      and display_name = btrim(display_name)
      and display_name !~ '[[:cntrl:]\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]'
      and strpos(normalize(display_name, nfkc), '@') = 0
    )
  ),
  login_seen_at timestamptz,
  -- The organization the person opened last (op_open_organization); the sync answers it only while
  -- it is an accepted membership of a live organization.
  last_org_id text references threatlint_private.organizations (id),
  -- For the daily budget of new people.
  created_at timestamptz not null default now()
);
-- A login belongs to one person at a time: the sync moves it when people rename.
create unique index if not exists people_login_key
  on threatlint_private.people (login) where login is not null;
create index if not exists people_created_idx on threatlint_private.people (created_at);

-- Login invitations. An invitation is open while it is pending and expires_at is in the future:
-- expiry is read, not written, so an expired invitation keeps 'pending' and every rule treats it as
-- closed. Inviting the same login again marks the pending one 'superseded' and adds a new row; a
-- binding marks it 'used', revoking 'revoked', and its inviter losing the administrator role
-- 'dropped'.
create table if not exists threatlint_private.invitations (
  id uuid primary key default gen_random_uuid(),
  org_id text not null references threatlint_private.organizations (id),
  login text not null check (login ~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$'),
  role text not null check (role in ('administrator', 'analyst', 'viewer')),
  invited_by bigint not null,
  created_at timestamptz not null default now(),
  -- Set when made (7 days), not derived when read: a later change of the lifetime keeps the expiry
  -- each invitation was made with (contract §1, the expiry it was made with).
  expires_at timestamptz not null,
  status text not null default 'pending'
    check (status in ('pending', 'used', 'revoked', 'superseded', 'dropped')),
  -- When and by whom (a GitHub number) the invitation ended; both null while it is pending, when
  -- created_at says when it was made.
  status_at timestamptz,
  status_by bigint,
  constraint invitations_ended_check check (
    (status = 'pending') = (status_at is null) and (status = 'pending') = (status_by is null)
  ),
  -- A binding's membership names its invitation with its organization (memberships_invitation_fkey).
  constraint invitations_id_org_key unique (id, org_id)
);
-- At most one pending invitation of a login in an organization.
create unique index if not exists invitations_pending_key
  on threatlint_private.invitations (org_id, login) where status = 'pending';
create index if not exists invitations_login_idx
  on threatlint_private.invitations (login) where status = 'pending';
create index if not exists invitations_org_idx
  on threatlint_private.invitations (org_id, status, created_at);

-- One row per membership, current or ended. A person has at most one current membership (ended_at
-- null) in an organization; one pinned or bound again gets a new row, and the ended one stays.
create table if not exists threatlint_private.memberships (
  id uuid primary key default gen_random_uuid(),
  org_id text not null references threatlint_private.organizations (id),
  github_id bigint not null check (github_id > 0),
  role text not null check (role in ('administrator', 'analyst', 'viewer')),
  via text not null check (via in ('creator', 'github_account', 'github_login', 'email_invitation')),
  -- The login invitation a binding (via github_login) came from, of the same organization: until the
  -- person accepts, administrators reach the membership by this id (threatlint_revoke_invitation),
  -- never by the bound GitHub number. What the administrator typed for it is that invitation's login,
  -- and whose grant it is that invitation's inviter; neither is copied here.
  invitation_id uuid,
  -- For a pin (via github_account or email_invitation): the login the administrator's lookup
  -- returned when they added the account, shown until the person accepts.
  pinned_login text check (pinned_login is null or pinned_login ~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$'),
  -- Whose grant a pin is: the administrator who made it, or who last set its role before it was
  -- accepted. Null for a creator and for a binding (its invitation's invited_by).
  added_by bigint,
  added_at timestamptz not null default now(),
  accepted_at timestamptz,
  -- When the person first opened the organization (each open is an event).
  opened_at timestamptz,
  ended_at timestamptz,
  -- The GitHub number of who ended it: the person (left, declined) or an administrator.
  ended_by bigint,
  end_reason text check (end_reason in ('removed', 'left', 'declined', 'revoked', 'dropped')),
  constraint memberships_end_check check (
    (ended_at is null) = (ended_by is null) and (ended_at is null) = (end_reason is null)
    -- Declined, revoked and dropped end a membership not accepted yet.
    and (end_reason not in ('declined', 'revoked', 'dropped') or accepted_at is null)
  ),
  constraint memberships_kind_check check (
    (via = 'github_login') = (invitation_id is not null)
    and (via in ('github_account', 'email_invitation')) = (pinned_login is not null)
    and (via in ('github_account', 'email_invitation')) = (added_by is not null)
  ),
  constraint memberships_invitation_fkey foreign key (invitation_id, org_id)
    references threatlint_private.invitations (id, org_id)
);

-- A project that took this migration before company-managed GitHub accounts were accepted (their
-- usernames end in an underscore and a short code) keeps its old checks, since create table if not
-- exists leaves a table as it is: replace those that still refuse the underscore.
do $$
declare
  v_check record;
begin
  for v_check in
    select c.conrelid::regclass::text as relation, c.conname, k.definition
    from (values
      ('threatlint_private.people', 'people_login_check',
        $c$check (login is null or login ~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$')$c$),
      ('threatlint_private.invitations', 'invitations_login_check',
        $c$check (login ~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$')$c$),
      ('threatlint_private.memberships', 'memberships_pinned_login_check',
        $c$check (pinned_login is null or pinned_login ~ '^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$')$c$)
    ) as k(relation, conname, definition)
      join pg_constraint c on c.conrelid = k.relation::regclass and c.conname = k.conname
    where strpos(pg_get_constraintdef(c.oid), '_[a-z0-9]+') = 0
  loop
    execute format('alter table %s drop constraint %I, add constraint %I %s',
      v_check.relation, v_check.conname, v_check.conname, v_check.definition);
  end loop;
end
$$;

create unique index if not exists memberships_current_key
  on threatlint_private.memberships (org_id, github_id) where ended_at is null;
create index if not exists memberships_person_idx
  on threatlint_private.memberships (github_id, org_id);
create index if not exists memberships_invitation_idx
  on threatlint_private.memberships (invitation_id) where invitation_id is not null;

-- The audit trail, append-only. The kind says what happened, and the typed columns what it is about.
-- No foreign key: writing an event never waits for the row it names (a sign-in records an
-- organization it leaves for later, which another transaction holds).
create table if not exists threatlint_private.events (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  actor bigint,
  org_id text,
  kind text not null constraint events_kind_check check (kind in (
    'person_synced', 'membership_bound', 'invitation_used', 'invitation_skipped',
    'invitation_deferred', 'organization_created', 'membership_accepted', 'membership_declined',
    'organization_opened', 'member_left', 'organization_deleted', 'member_added',
    'invitation_created', 'invitation_superseded', 'invitation_revoked', 'membership_revoked',
    'role_set', 'member_removed', 'invitation_dropped', 'membership_dropped', 'report_published',
    'report_deleted'
  )),
  -- The person it is about (the member added, removed or whose role was set; whose grant was dropped).
  subject_github_id bigint,
  membership_id uuid,
  invitation_id uuid,
  report_id text,
  role text,
  -- A short code: why an invitation was skipped or deferred, why a grant was dropped, a member's
  -- previous role, how a person was added or synced.
  reason text check (reason is null or char_length(reason) <= 64),
  count integer
);
create index if not exists events_org_at_idx on threatlint_private.events (org_id, at);
create index if not exists events_kind_at_idx on threatlint_private.events (kind, at);

-- A number for each group of an organization's data. Every function that changes such data adds one,
-- as the last step of its transaction (record_change), and op_organization_state answers them, so a
-- client reads again only what changed. An event's id would not do: it is given when the event is
-- written and not when it is committed, so a client could miss a change that commits late. No row:
-- nothing of that group changed yet (0). This migration writes 'library' and 'members' (log_event);
-- 0005 writes the others.
create table if not exists threatlint_private.organization_changes (
  org_id text not null references threatlint_private.organizations (id),
  change_group text not null check (
    change_group in ('library', 'members', 'decisions', 'trackers', 'settings', 'team', 'work')
  ),
  number bigint not null check (number > 0),
  primary key (org_id, change_group)
);

-- What the bucket threatlint-reports holds, by uploader (storage.objects.owner_id) and organization,
-- and the bytes it took by hour, for the caps of may_upload_object. count_uploads (a trigger on
-- storage.objects, below) keeps both. Only well-formed names count (object_parts). upload_totals has
-- no row for files without an uploader (the web gateway's); upload_hours counts those too, by the
-- hour an object was created or last replaced in, and takes an object that is replaced or removed out
-- of its hour. An hour is 16 rows (shard, from the uploader), so uploads of different people seldom
-- wait for each other. Neither has a check on its counts: a row that only takes away is proposed
-- with a negative count before it is added to the one that is there.
create table if not exists threatlint_private.upload_totals (
  owner_id text not null,
  org_id text not null,
  objects bigint not null,
  bytes numeric not null,
  primary key (owner_id, org_id)
);
create table if not exists threatlint_private.upload_hours (
  hour timestamptz not null,
  shard smallint not null check (shard between 0 and 15),
  bytes numeric not null,
  primary key (hour, shard)
);

-- ── Library tables (public) ──────────────────────────────────────────────────

-- One row per report: whose it is (owner_github_id, a GitHub number), which version is current, when
-- it became current (updated_at: the last publish) and whether it is deleted. What a version says is
-- a row of threatlint_report_versions, and what other rows determine is not stored: its first publish
-- time is its earliest version's, its formats and files are rows of threatlint_report_files, its
-- finding count and severity counts those of its findings, its bytes those of its texts, findings and
-- files. A deleted report keeps its row as a tombstone (deleted_at), so it is never published again;
-- its versions stay as they were published.
create table if not exists public.threatlint_reports (
  org_id text not null,
  id text not null check (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$'),
  owner_github_id bigint not null check (owner_github_id > 0),
  -- The current version: the local library's manifest version, 24 hex digits, part of every object
  -- name. Its texts, files and findings are those of this version (threatlint_reports_version_fkey,
  -- below, as the version's row comes after the report's).
  version text not null check (version ~ '^[0-9a-f]{24}$'),
  -- Epoch milliseconds of the last publish.
  updated_at bigint not null,
  deleted_at bigint,
  -- The GitHub number of who deleted it.
  deleted_by bigint,
  constraint threatlint_reports_pkey primary key (org_id, id),
  constraint threatlint_reports_org_fkey foreign key (org_id)
    references threatlint_private.organizations (id)
);
create index if not exists threatlint_reports_owner_idx
  on public.threatlint_reports (owner_github_id);

-- One row per published version of a report: what that version says, 0001's report columns with
-- 0001's checks, and who published it first, where and when (uploader_id, the Supabase user that
-- uploaded its files, null for a gateway publish; origin, the Workbench installation; published_at).
-- A republish adds the new version's row and keeps the earlier ones, which never change (append_only,
-- below): a version published again must say exactly what it said (op_publish_report).
create table if not exists public.threatlint_report_versions (
  org_id text not null,
  report_id text not null,
  version text not null check (version ~ '^[0-9a-f]{24}$'),
  -- The Workbench installation that first published this version (a random UUID of that installation).
  origin text not null check (
    origin ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  ),
  agent_id text not null check (agent_id ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
  label text not null default '' check (char_length(label) <= 200),
  title text not null check (char_length(title) between 1 and 500),
  source_kind text not null default 'other' check (
    source_kind in (
      'agent-review', 'scan-import', 'scanner-review', 'mcp-client-review', 'runtime-scan',
      'security-scan', 'other'
    )
  ),
  source_label text not null default '' check (char_length(source_label) <= 200),
  workspace text not null default '' check (char_length(workspace) <= 200),
  -- Epoch milliseconds; the publish refuses a time more than a day ahead.
  created_at bigint not null check (created_at between 0 and 253402300799999),
  summary text not null default '' check (char_length(summary) <= 8000),
  -- The byte limits of quality, upload and evidence (as jsonb text) hold the most library-model.cjs
  -- keeps at 3 bytes a character (its text has no control characters, which jsonb would escape):
  -- 200 quality issues of 1000 characters and a note, an upload's 8000 characters of links,
  -- messages and warnings, 50 evidence entries of 500 characters.
  quality jsonb not null default '{}'::jsonb constraint threatlint_report_versions_quality_check check (
    jsonb_typeof(quality) = 'object' and octet_length(quality::text) <= 1048576
  ),
  conversion_note text not null default '' check (char_length(conversion_note) <= 2000),
  upload jsonb constraint threatlint_report_versions_upload_check check (
    upload is null or (jsonb_typeof(upload) = 'object' and octet_length(upload::text) <= 65536)
  ),
  local jsonb check (
    local is null or (jsonb_typeof(local) = 'object' and octet_length(local::text) <= 1024)
  ),
  uploader_id uuid references auth.users (id) on delete set null,
  -- Epoch milliseconds of this version's first publish.
  published_at bigint not null,
  constraint threatlint_report_versions_pkey primary key (org_id, report_id, version),
  -- A version belongs to a report of its own organization.
  constraint threatlint_report_versions_report_fkey foreign key (org_id, report_id)
    references public.threatlint_reports (org_id, id)
);
-- A project that took this migration before results of runtime and security scans were reports keeps
-- its old check: replace one that does not name them.
do $$
begin
  if exists (
    select 1 from pg_constraint c
    where c.conrelid = 'public.threatlint_report_versions'::regclass
      and c.conname = 'threatlint_report_versions_source_kind_check'
      and strpos(pg_get_constraintdef(c.oid), 'runtime-scan') = 0
  ) then
    alter table public.threatlint_report_versions
      drop constraint threatlint_report_versions_source_kind_check,
      add constraint threatlint_report_versions_source_kind_check check (
        source_kind in (
          'agent-review', 'scan-import', 'scanner-review', 'mcp-client-review', 'runtime-scan',
          'security-scan', 'other'
        )
      );
  end if;
end
$$;
create index if not exists threatlint_report_versions_created_idx
  on public.threatlint_report_versions (org_id, created_at desc, report_id);
create index if not exists threatlint_report_versions_uploader_idx
  on public.threatlint_report_versions (uploader_id) where uploader_id is not null;

-- A report's current version is one of its versions. The report row comes first (the version's row
-- names it), so this is checked at the end of the transaction that publishes. A transaction that
-- sets this key, or all constraints, immediate (set constraints all immediate) cannot publish a new
-- report in it: the report row is then checked before its version's row is written (23503).
-- PostgREST runs each call in a transaction of its own that sets no such mode, so only a direct
-- connection, such as the gateway's own, could do that.
do $$
begin
  if not exists (
    select 1 from pg_constraint c
    where c.conrelid = 'public.threatlint_reports'::regclass
      and c.conname = 'threatlint_reports_version_fkey'
  ) then
    alter table public.threatlint_reports add constraint threatlint_reports_version_fkey
      foreign key (org_id, id, version)
      references public.threatlint_report_versions (org_id, report_id, version)
      deferrable initially deferred;
  end if;
end
$$;

-- One row per file of a published version: its sha256 and size, which must match the uploaded
-- object's metadata.size at publish. Files of earlier versions stay as rows, and no row changes
-- (append_only, below).
create table if not exists public.threatlint_report_files (
  org_id text not null,
  report_id text not null,
  version text not null check (version ~ '^[0-9a-f]{24}$'),
  format text not null check (format in ('md', 'pdf', 'docx')),
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  size bigint not null check (size between 0 and 33554432),
  constraint threatlint_report_files_pkey primary key (org_id, report_id, version, format),
  constraint threatlint_report_files_version_fkey foreign key (org_id, report_id, version)
    references public.threatlint_report_versions (org_id, report_id, version)
);

-- One row per finding of a published version: a report's findings are those of its current version,
-- and a republish adds the new version's rows and keeps the earlier ones, which never change
-- (append_only, below). The severity rank and the natural sort key of the finding id are computed
-- (threatlint_private.severity_rank and finding_id_key), and the order index is on them; the time a
-- finding is shown with is its version's.
create table if not exists public.threatlint_findings (
  org_id text not null,
  report_id text not null,
  version text not null check (version ~ '^[0-9a-f]{24}$'),
  position integer not null check (position between 0 and 4999),
  finding_id text not null check (char_length(finding_id) between 1 and 64),
  title text not null default '' check (char_length(title) <= 500),
  severity text not null default 'UNSPECIFIED' check (
    severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED')
  ),
  confidence text not null default 'UNSPECIFIED' check (
    confidence in ('CONFIRMED', 'PLAUSIBLE', 'THEORETICAL', 'UNSPECIFIED')
  ),
  disposition text not null default '' check (char_length(disposition) <= 40),
  unverified boolean not null default false,
  rule text not null default '' check (char_length(rule) <= 300),
  cwe text not null default '' check (char_length(cwe) <= 300),
  scanner text not null default '' check (char_length(scanner) <= 300),
  location text check (location is null or char_length(location) <= 500),
  fingerprint text not null default '' check (char_length(fingerprint) <= 64),
  body text not null default '' check (char_length(body) <= 200000),
  evidence jsonb not null default '[]'::jsonb constraint threatlint_findings_evidence_check check (
    jsonb_typeof(evidence) = 'array' and octet_length(evidence::text) <= 131072
  ),
  located boolean not null default false,
  constraint threatlint_findings_pkey primary key (org_id, report_id, version, position),
  -- A finding belongs to a version of a report of its own organization.
  constraint threatlint_findings_version_fkey foreign key (org_id, report_id, version)
    references public.threatlint_report_versions (org_id, report_id, version)
);
create index if not exists threatlint_findings_order_idx
  on public.threatlint_findings (
    org_id, threatlint_private.severity_rank(severity),
    threatlint_private.finding_id_key(finding_id) collate "C"
  );
create index if not exists threatlint_findings_report_idx
  on public.threatlint_findings (org_id, report_id, version, finding_id);

-- ── No deletes ───────────────────────────────────────────────────────────────

-- Every table of this migration, and 0001's archived tables: row level security on (no policy here:
-- the library's select policies come below), and triggers refusing DELETE (each row) and TRUNCATE
-- (each statement). The audit trail, and what every published version says, its texts, findings and
-- files, also refuse UPDATE: a version published again must be exactly what it was
-- (op_publish_report). Each trigger fires always, also with session_replication_role = replica, which
-- a restore or a seed script sets and which skips every trigger left at the default.
do $$
declare
  v_table text;
  v_name text;
begin
  foreach v_table in array array[
    'threatlint_private.schema_version', 'threatlint_private.settings',
    'threatlint_private.organizations', 'threatlint_private.people',
    'threatlint_private.invitations', 'threatlint_private.memberships',
    'threatlint_private.events', 'threatlint_private.organization_changes',
    'threatlint_private.upload_totals', 'threatlint_private.upload_hours',
    'public.threatlint_reports', 'public.threatlint_report_versions',
    'public.threatlint_report_files', 'public.threatlint_findings',
    'threatlint_private.archive_0001_members', 'threatlint_private.archive_0001_reports',
    'threatlint_private.archive_0001_findings'
  ] loop
    if to_regclass(v_table) is not null then
      v_name := split_part(v_table, '.', 2);
      execute format('alter table %s enable row level security', v_table);
      execute format('drop trigger if exists %I on %s', v_name || '_no_delete', v_table);
      execute format(
        'create trigger %I before delete on %s for each row execute function threatlint_private.no_delete()',
        v_name || '_no_delete', v_table
      );
      execute format('alter table %s enable always trigger %I', v_table, v_name || '_no_delete');
      execute format('drop trigger if exists %I on %s', v_name || '_no_truncate', v_table);
      execute format(
        'create trigger %I before truncate on %s for each statement execute function threatlint_private.no_delete()',
        v_name || '_no_truncate', v_table
      );
      execute format('alter table %s enable always trigger %I', v_table, v_name || '_no_truncate');
    end if;
  end loop;
  foreach v_table in array array[
    'threatlint_private.events', 'public.threatlint_report_versions', 'public.threatlint_findings',
    'public.threatlint_report_files'
  ] loop
    v_name := split_part(v_table, '.', 2);
    execute format('drop trigger if exists %I on %s', v_name || '_append_only', v_table);
    execute format(
      'create trigger %I before update on %s for each row execute function threatlint_private.no_delete()',
      v_name || '_append_only', v_table
    );
    execute format('alter table %s enable always trigger %I', v_table, v_name || '_append_only');
  end loop;
end
$$;

-- ── Small helpers with tables ────────────────────────────────────────────────

-- The settings row; refused (limit) when it is missing, so no limit is silently lifted.
create or replace function threatlint_private.settings_row()
returns threatlint_private.settings
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_row threatlint_private.settings;
begin
  select * into v_row from threatlint_private.settings s where s.id;
  if not found then
    perform threatlint_private.refuse(
      'limit', 'the limits in threatlint_private.settings are missing; apply migration 0004 again'
    );
  end if;
  return v_row;
end
$$;

-- Adds one to the number of a group of p_org's data (organization_changes). The last step of a
-- function that changes such data: the row stays locked to the end of its transaction.
create or replace function threatlint_private.record_change(p_org text, p_group text)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  insert into threatlint_private.organization_changes as c (org_id, change_group, number)
  values (p_org, p_group, 1)
  on conflict (org_id, change_group) do update set number = c.number + 1
$$;

-- Writes one event of the audit trail: what happened (p_kind) and the typed columns of what it is
-- about. An event that changes the list of p_org's members and invitations also adds one to its
-- number of 'members': whoever changes that list holds the organization's row (FOR UPDATE), so no
-- two ever wait for each other's number.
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
    'membership_dropped'
  )
$$;

-- ── Identity ─────────────────────────────────────────────────────────────────

-- The caller's GitHub account number: null unless the request is a real (non-anonymous) signed-in
-- user with exactly one auth.identities row, a GitHub one with a numeric provider_id. Two identities
-- can only come from Supabase linking accounts that share a verified email: that fails closed.
-- user_metadata is never read (people can edit it).
create or replace function threatlint_private.caller_github_id()
returns bigint
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case
    when auth.jwt() ->> 'role' = 'authenticated'
      and coalesce(auth.jwt() ->> 'is_anonymous', '') <> 'true'
      and auth.uid() is not null
    then (
      select min(i.provider_id)::bigint
      from auth.identities i
      where i.user_id = auth.uid()
      having count(*) = 1
        and bool_and(
          i.provider = 'github'
          and i.provider_id ~ '^[1-9][0-9]{0,18}$'
          and (char_length(i.provider_id) < 19
            or i.provider_id collate "C" <= '9223372036854775807')
        )
    )
  end
$$;

-- What the caller's GitHub identity says, from the same row: the login (lower case), the name and
-- the time GitHub last answered for it (fresh_at). Supabase Auth rewrites identity_data from GitHub at
-- every sign-in with GitHub, in a statement that also moves updated_at, while the identity's
-- last_sign_in_at keeps the time of its first sign-in, so fresh_at is updated_at. A token refresh
-- moves neither. It reads no email. No row when caller_github_id() is null.
create or replace function threatlint_private.caller_github_claims()
returns table (github_id bigint, login text, display_name text, fresh_at timestamptz)
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.caller_github_id(),
    lower(coalesce(i.identity_data ->> 'preferred_username', i.identity_data ->> 'user_name')),
    coalesce(i.identity_data ->> 'full_name', i.identity_data ->> 'name'),
    i.updated_at
  from auth.identities i
  where threatlint_private.caller_github_id() is not null
    and i.user_id = auth.uid()
    and i.provider = 'github'
$$;

-- The actor of a desktop wrapper: the caller's GitHub number, or not_signed_in.
create or replace function threatlint_private.desktop_actor()
returns bigint
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_actor bigint := threatlint_private.caller_github_id();
begin
  if v_actor is null then
    perform threatlint_private.deny('not_signed_in', 'sign in to Threatlint with GitHub');
  end if;
  return v_actor;
end
$$;

-- Refuses unless the session belongs to the gateway's role. PostgREST's session user is
-- authenticator, which is no member of threatlint_gateway, so a stray grant still opens nothing.
-- (0002's own helpers are named gateway_*; this migration's are gw_*.)
create or replace function threatlint_private.gw_session()
returns void
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if not pg_has_role(session_user, 'threatlint_gateway', 'member') then
    perform threatlint_private.deny('forbidden', 'only the Threatlint web gateway may call this');
  end if;
end
$$;

-- The actor of a gateway wrapper: the verified GitHub number the gateway passes.
create or replace function threatlint_private.gw_actor(p_actor bigint)
returns bigint
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.gw_session();
  perform threatlint_private.check_actor(p_actor);
  return p_actor;
end
$$;

-- ── Membership helpers ───────────────────────────────────────────────────────
--
-- A member is a current membership (ended_at null) throughout.

-- Whether p_org is an organization that someone else created and in which the actor may not delete
-- reports: they left it, were removed or are a viewer now. What a person published there is that
-- organization's, so it does not count toward their own quotas (op_publish_report) and upload cap
-- (may_upload_object). What they published in an organization they created always counts: else a
-- person could fill one, leave it to a second account and begin again.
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
  )
$$;

-- The actor's role in organization p_org. p_lock 'update' or 'share' locks the organization row (a
-- wait ends after 3 s with 55P03, retried later) and reads the membership again under the lock.
-- Refuses not_member when there is no current membership, the organization is deleted or there is
-- no such organization (indistinguishable on purpose), and not_accepted for a membership not yet
-- accepted unless p_accepted is false. The membership is first read without a lock, and a caller
-- without one is refused at once: only members wait for an organization's row, so how long a refusal
-- takes never tells a stranger that an organization exists and is busy.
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
      and o.deleted_at is null;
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
        and o.deleted_at is null;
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

-- A current accepted administrator of p_org, with the organization row locked FOR UPDATE; else
-- forbidden.
create or replace function threatlint_private.require_administrator(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if threatlint_private.member_role(p_actor, p_org, 'update') <> 'administrator' then
    perform threatlint_private.deny(
      'forbidden', 'only an administrator of this organization can do this'
    );
  end if;
end
$$;

-- Whether p_github_id is a current accepted administrator of p_org.
create or replace function threatlint_private.is_administrator(p_org text, p_github_id bigint)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null
      and m.role = 'administrator' and m.accepted_at is not null
  )
$$;

-- Whether p_org has a current accepted administrator other than p_github_id.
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
      and m.role = 'administrator' and m.accepted_at is not null
  )
$$;

-- {githubId, login} of a person, or null.
create or replace function threatlint_private.person_ref(p_github_id bigint)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case when p_github_id is not null then jsonb_build_object(
    'githubId', p_github_id,
    'login', (select p.login from threatlint_private.people p where p.github_id = p_github_id)
  ) end
$$;

-- The organization entry of the actor's current membership in p_org (not deleted), or null:
-- {id, slug, name, role, accepted, opened, suspended, addedBy, addedAt, createdAt}. addedBy is
-- whoever added the membership: a pin's added_by, or the inviter of the invitation a binding came from.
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
    'createdAt', o.created_at
  )
  from threatlint_private.memberships m
    join threatlint_private.organizations o on o.id = m.org_id
    left join threatlint_private.invitations i on i.id = m.invitation_id
  where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null and o.deleted_at is null
$$;

-- A row of the members list. Before acceptance the account stays hidden (githubId and name are
-- null) and login is what the administrator chose: the login of the invitation a binding came from,
-- or a pin's pinned_login; invitedAs is the same value (null once accepted, as pinned_login is shown
-- only until then). The id of the invitation an unaccepted binding came from (invitation), by which
-- administrators revoke it, is shown to administrators only. addedBy is as in org_entry.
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
    'accepted', m.accepted_at is not null
  )
  from threatlint_private.memberships m
    left join threatlint_private.people p on p.github_id = m.github_id
    left join threatlint_private.invitations i on i.id = m.invitation_id
  where m.id = p_membership
$$;

-- A row of the invitations list: {id, login, role, invitedBy, createdAt, expiresAt}.
create or replace function threatlint_private.invitation_json(p_id uuid)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'id', i.id,
    'login', i.login,
    'role', i.role,
    'invitedBy', threatlint_private.person_ref(i.invited_by),
    'createdAt', i.created_at,
    'expiresAt', i.expires_at
  )
  from threatlint_private.invitations i
  where i.id = p_id
$$;

-- Memberships added and invitations made in p_org in the last hour (adds_per_org_per_hour).
create or replace function threatlint_private.recent_adds(p_org text)
returns bigint
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select count(*)
  from threatlint_private.events e
  where e.org_id = p_org and e.kind in ('member_added', 'invitation_created')
    and e.at > now() - interval '1 hour'
$$;

-- The organizations of the actor that count toward orgs_per_creator: those they created that are live
-- or that ever held a report. A deleted one keeps its reports' rows, so without it one person could
-- fill an organization, delete it and begin again without end.
create or replace function threatlint_private.created_orgs(p_actor bigint)
returns bigint
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select count(*)
  from threatlint_private.organizations o
  where o.created_by = p_actor and (
    o.deleted_at is null
    or exists (select 1 from public.threatlint_reports r where r.org_id = o.id)
  )
$$;

-- Whether the actor may create an organization now: organizations are enabled and the creator limits
-- (created_orgs, and new ones in the last day) are not reached.
create or replace function threatlint_private.can_create(p_actor bigint)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce((
    select s.organizations_enabled
      and threatlint_private.created_orgs(p_actor) < s.orgs_per_creator
      and (select count(*) from threatlint_private.organizations o
        where o.created_by = p_actor and o.created_at > now() - interval '1 day')
        < s.orgs_per_creator_per_day
    from threatlint_private.settings s
    where s.id
  ), false)
$$;

-- The sync answer without retrySoon, which op_sync_person adds: {person: {githubId, login, name},
-- organizations: [entry], canCreate, lastOrgId, minimumClient}. lastOrgId is kept only while it is a
-- current accepted membership of a live organization.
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
    ), '[]'::jsonb),
    'canCreate', threatlint_private.can_create(p_actor),
    'lastOrgId', case when exists (
      select 1 from threatlint_private.memberships m
        join threatlint_private.organizations o on o.id = m.org_id
      where m.org_id = p.last_org_id and m.github_id = p_actor and m.ended_at is null
        and m.accepted_at is not null and o.deleted_at is null
    ) then p.last_org_id end,
    'minimumClient', (select s.minimum_client from threatlint_private.settings s where s.id)
  )
  from (select 1) one
    left join threatlint_private.people p on p.github_id = p_actor
$$;

-- A new organization's slug: the name lower-cased, accents dropped, every other run of characters
-- a hyphen, at most 48 characters ('org' when too little is left). A taken or reserved slug gets
-- -2, -3, ... (a deleted organization keeps its slug). The caller holds the creation lock, so two
-- creates never pick the same one.
create or replace function threatlint_private.new_slug(p_name text)
returns text
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_base text;
  v_slug text;
  v_n integer := 1;
begin
  v_base := regexp_replace(normalize(lower(coalesce(p_name, '')), nfkd), '[̀-ͯ]', '', 'g');
  v_base := btrim(regexp_replace(v_base, '[^a-z0-9]+', '-', 'g'), '-');
  v_base := rtrim(left(v_base, 48), '-');
  if char_length(v_base) < 2 then
    v_base := rtrim(left('org' || case when v_base <> '' then '-' || v_base else '' end, 48), '-');
  end if;
  loop
    v_slug := case when v_n = 1 then v_base
      else rtrim(left(v_base, 48 - char_length('-' || v_n)), '-') || '-' || v_n end;
    exit when v_slug not in (
        'admin', 'api', 'app', 'assets', 'auth', 'c', 'login', 'logout', 'management', 'new',
        'settings', 'static', 'www'
      )
      and not exists (select 1 from threatlint_private.organizations o where o.slug = v_slug);
    v_n := v_n + 1;
  end loop;
  return v_slug;
end
$$;

-- What an administrator who is demoted, removed or leaves (p_github_id) had granted in p_org and
-- nobody has taken up yet: marks the invitations they made there that are still pending 'dropped',
-- and ends the current memberships they granted there that are not accepted (pins, and bindings of
-- their invitations) with 'dropped', so none of these can still be accepted or bind. One event for
-- each (p_reason says why: demoted, removed or left). The caller holds the organization row (FOR
-- UPDATE).
create or replace function threatlint_private.drop_grants_of(
  p_actor bigint,
  p_org text,
  p_github_id bigint,
  p_reason text
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_row record;
begin
  for v_row in
    update threatlint_private.invitations i
    set status = 'dropped', status_at = now(), status_by = p_actor
    where i.org_id = p_org and i.invited_by = p_github_id and i.status = 'pending'
    returning i.id, i.role
  loop
    perform threatlint_private.log_event(
      p_actor, p_org, 'invitation_dropped', p_subject => p_github_id, p_invitation => v_row.id,
      p_role => v_row.role, p_reason => p_reason
    );
  end loop;
  for v_row in
    update threatlint_private.memberships m
    set ended_at = now(), ended_by = p_actor, end_reason = 'dropped'
    where m.org_id = p_org and m.accepted_at is null and m.ended_at is null
      and m.github_id <> p_github_id
      and coalesce(m.added_by, (
        select i.invited_by from threatlint_private.invitations i where i.id = m.invitation_id
      )) = p_github_id
    returning m.id, m.github_id, m.role, m.invitation_id
  loop
    perform threatlint_private.log_event(
      p_actor, p_org, 'membership_dropped', p_subject => v_row.github_id, p_membership => v_row.id,
      p_invitation => v_row.invitation_id, p_role => v_row.role, p_reason => p_reason
    );
  end loop;
end
$$;

-- The backstop of "an organization always keeps an accepted administrator": checked at commit, for
-- a change that took one away from a live organization. The operations below lock the organization
-- row and refuse first; this catches anything else (the owner's own SQL included).
create or replace function threatlint_private.keep_an_administrator()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if old.role = 'administrator' and old.accepted_at is not null and old.ended_at is null
      and (tg_op = 'DELETE' or new.role <> 'administrator' or new.accepted_at is null
        or new.ended_at is not null or new.org_id <> old.org_id)
      and exists (
        select 1 from threatlint_private.organizations o
        where o.id = old.org_id and o.deleted_at is null
      )
      and not exists (
        select 1 from threatlint_private.memberships m
        where m.org_id = old.org_id and m.ended_at is null and m.role = 'administrator'
          and m.accepted_at is not null
      ) then
    raise exception using errcode = 'P0001',
      message = 'last_admin: an organization keeps at least one administrator';
  end if;
  return null;
end
$$;

drop trigger if exists memberships_keep_an_administrator on threatlint_private.memberships;
create constraint trigger memberships_keep_an_administrator
  after update or delete on threatlint_private.memberships
  deferrable initially deferred
  for each row execute function threatlint_private.keep_an_administrator();
-- Also with session_replication_role = replica, as the no-delete triggers.
alter table threatlint_private.memberships
  enable always trigger memberships_keep_an_administrator;

-- ── Policy helpers (EXECUTE for authenticated) ───────────────────────────────

-- The organizations where the caller has a current accepted membership and that are not deleted.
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
$$;

-- Whether the object of these parts (object_parts) is a published file: a file of the current
-- version of a live report of its organization (threatlint_report_files).
create or replace function threatlint_private.is_published_object(p_parts text[])
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select p_parts is not null and exists (
    select 1
    from public.threatlint_reports r
      join public.threatlint_report_files f
        on f.org_id = r.org_id and f.report_id = r.id and f.version = r.version
    where r.org_id = p_parts[1] and r.id = p_parts[2] and r.version = p_parts[3]
      and r.deleted_at is null and f.format = p_parts[4]
  )
$$;

-- Whether the caller has a current accepted membership in the organization of these parts.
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
  )
$$;

-- Whether the caller may read object p_name: an accepted member of its organization (segment 1),
-- and the object is a published file there, or the caller's own upload (owner_id = auth.uid()).
-- The select policy also tests the caller's own row directly (owner_id with is_pending_object), as
-- a row being inserted is not yet there for this lookup.
create or replace function threatlint_private.may_read_object(p_name text)
returns boolean
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_parts text[] := threatlint_private.object_parts(p_name);
begin
  if v_parts is null or not threatlint_private.accepted_in(v_parts) then
    return false;
  end if;
  return threatlint_private.is_published_object(v_parts)
    or exists (
      select 1 from storage.objects o
      where o.bucket_id = 'threatlint-reports' and o.name = p_name
        and o.owner_id = auth.uid()::text
    );
end
$$;

-- Whether the caller may write object p_name: a current accepted administrator or analyst of its
-- organization (segment 1), which is not suspended, for a report id no other person owns there,
-- within three caps, which count only well-formed names (object_parts; 0001's <user id>/... objects
-- left in the bucket count for nothing):
-- * the caller's own objects in the bucket (by owner_id): fewer than 3 per report of
--   person_report_quota plus 100, and smaller than person_byte_quota and a sixteenth (the publish's
--   minor-update headroom). The published files of organizations that someone else created and in
--   which the caller may not delete reports (cannot_delete_in) do not count;
-- * the organization: the live reports of other people (the files of their current versions, in
--   threatlint_report_files: their count and sizes) and the caller's own objects under its prefix,
--   likewise under the organization's quotas. Other people's pending or replaced files do not
--   count, so no member (and no one removed since) can fill the organization's cap with files the
--   others cannot see or delete;
-- * the bytes the bucket took in the last day (objects created or replaced since, and still there),
--   under daily_upload_bytes; an organization stops at three quarters of it unless the owner raised
--   one of its quotas above the settings default and lowered neither below it, so organizations
--   the owner trusts keep a quarter that the others cannot use (a quota the owner lowered, to
--   throttle an organization, keeps it in the three quarters whatever the other one is). It compares
--   with the defaults as they are now: lowering a default below a quota the owner set makes that
--   quota a raised one. This measures stored bytes, not traffic: a file uploaded and deleted again
--   counts no more. The day is counted in whole hours, the one that began it included, so it is up
--   to an hour longer.
-- What the caller holds and what the bucket took are read from upload_totals and upload_hours, so an
-- upload costs the same however many files the project or the caller has. The caps count replaced and
-- refused versions too until the stale-object sweep removes them, and are approximate: concurrent
-- uploads are each checked against the same snapshot. The policies also refuse custom metadata.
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

-- Keeps upload_totals and upload_hours: what a statement on storage.objects added to the bucket and
-- took from it (a replacement does both), in that statement's transaction, whoever runs it. The
-- counts of hours further back than the caps look are left alone. The rows are written in one order,
-- so two statements never wait for each other. The caps of may_upload_object need no trigger to
-- refuse anything: this one never refuses.
create or replace function threatlint_private.count_uploads()
returns trigger
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_changed text := '(select threatlint_private.object_parts(x.name) as parts, x.owner_id, x.sign,
      x.sign * threatlint_private.object_size(x.metadata) as bytes,
      date_trunc(''hour'', greatest(x.created_at, x.updated_at), ''UTC'') as hour
    from (' || case tg_op
      when 'INSERT' then 'select n.*, 1 as sign from new_rows n'
      when 'DELETE' then 'select o.*, -1 as sign from old_rows o'
      else 'select n.*, 1 as sign from new_rows n union all select o.*, -1 from old_rows o'
    end || ') x where x.bucket_id = ''threatlint-reports'') c where c.parts is not null';
begin
  execute 'insert into threatlint_private.upload_totals as t (owner_id, org_id, objects, bytes)
    select c.owner_id, c.parts[1], sum(c.sign), sum(c.bytes) from ' || v_changed || '
      and c.owner_id is not null
    group by 1, 2 having sum(c.sign) <> 0 or sum(c.bytes) <> 0 order by 1, 2
    on conflict (owner_id, org_id) do update
      set objects = t.objects + excluded.objects, bytes = t.bytes + excluded.bytes';
  execute 'insert into threatlint_private.upload_hours as h (hour, shard, bytes)
    select c.hour, hashtext(coalesce(c.owner_id, '''')) & 15, sum(c.bytes) from ' || v_changed || '
      and c.hour > now() - interval ''2 days''
    group by 1, 2 having sum(c.bytes) <> 0 order by 1, 2
    on conflict (hour, shard) do update set bytes = h.bytes + excluded.bytes';
  return null;
end
$$;

-- Counts the bucket again and corrects upload_totals and upload_hours where they differ. Uploads wait
-- meanwhile. The migration runs it, for the objects that are there before its triggers. The project
-- owner runs it (select threatlint_private.recount_uploads()) after changing storage.objects with the
-- triggers off, such as a restore with session_replication_role = replica: a table of Supabase's
-- cannot have a trigger that fires then too.
create or replace function threatlint_private.recount_uploads()
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_since timestamptz := date_trunc('hour', now() - interval '2 days', 'UTC');
begin
  lock table storage.objects in share row exclusive mode;
  insert into threatlint_private.upload_totals as t (owner_id, org_id, objects, bytes)
    select owner_id, org_id, coalesce(c.objects, 0), coalesce(c.bytes, 0)
    from (
      select o.owner_id, (threatlint_private.object_parts(o.name))[1] as org_id,
        count(*) as objects, sum(threatlint_private.object_size(o.metadata)) as bytes
      from storage.objects o
      where o.bucket_id = 'threatlint-reports' and o.owner_id is not null
        and threatlint_private.object_parts(o.name) is not null
      group by 1, 2
    ) c
      full join threatlint_private.upload_totals k using (owner_id, org_id)
    where (k.objects, k.bytes) is distinct from (coalesce(c.objects, 0), coalesce(c.bytes, 0))
    on conflict (owner_id, org_id) do update
      set objects = excluded.objects, bytes = excluded.bytes;
  insert into threatlint_private.upload_hours as h (hour, shard, bytes)
    select hour, shard, coalesce(c.bytes, 0)
    from (
      select date_trunc('hour', greatest(o.created_at, o.updated_at), 'UTC') as hour,
        (hashtext(coalesce(o.owner_id, '')) & 15)::smallint as shard,
        sum(threatlint_private.object_size(o.metadata)) as bytes
      from storage.objects o
      where o.bucket_id = 'threatlint-reports' and threatlint_private.object_parts(o.name) is not null
        and greatest(o.created_at, o.updated_at) >= v_since
      group by 1, 2
    ) c
      full join (
        select * from threatlint_private.upload_hours u where u.hour >= v_since
      ) k using (hour, shard)
    where k.bytes is distinct from coalesce(c.bytes, 0)
    on conflict (hour, shard) do update set bytes = excluded.bytes;
end
$$;

-- Whether object p_name is pending: a well-formed name that is not a published file. The select
-- policy shows the caller's own pending files with it (owner_id = auth.uid() in the policy), also
-- once removed or once the organization is deleted, so they can be listed and deleted. A read takes
-- no lock.
create or replace function threatlint_private.is_pending_object(p_name text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.object_parts(p_name) is not null
    and not threatlint_private.is_published_object(threatlint_private.object_parts(p_name))
$$;

-- Whether the caller may replace or delete object p_name (with owner_id = auth.uid() in the
-- policies, and may_upload_object for what a replacement writes): a well-formed name that is not a
-- published file, so published files never change. No membership is needed: an uploader removed
-- from the organization, or whose organization was deleted, still deletes their own files there
-- that are not published (a replacement still needs may_upload_object).
-- It first tries the caller's publish lock in share mode (op_publish_report holds it exclusively) and
-- answers false while a publish of the caller is in progress: the change is refused at once (an
-- upsert with 42501, an update or delete changes nothing) and tried again later. One case waits
-- first: an upsert of a file the publish has already checked. The publish holds that object's row
-- (FOR SHARE) to its end, and an upsert locks the existing row before this policy runs, so the
-- upsert waits until the publish ends; then it is refused (42501) as a published file, or goes ahead
-- if the publish was refused and rolled back. It never deadlocks, as the publish never waits for
-- the upsert. Otherwise it holds the lock to the end and tests the report as committed (a volatile
-- function reads with a new snapshot), and a publish waits for the change before it checks the
-- files. It never waits itself: Storage may lock the object row before this policy runs (an upsert
-- does), and a publish holds the lock while it waits for that row, so a wait here would be a
-- deadlock. A row lock alone would not do: a change that waited for one goes ahead without testing
-- the row again.
create or replace function threatlint_private.may_change_object(p_name text)
returns boolean
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_parts text[] := threatlint_private.object_parts(p_name);
begin
  -- A caller without a GitHub number (null: no lock to try) has no publish to wait for.
  if v_parts is null or pg_try_advisory_xact_lock_shared(
    hashtext('threatlint_publish'), hashtext(threatlint_private.caller_github_id()::text)
  ) is false then
    return false;
  end if;
  return not threatlint_private.is_published_object(v_parts);
end
$$;

-- ── People and organizations (op_*) ──────────────────────────────────────────
--
-- Each operation is one rule, called by its desktop and its gateway wrapper with the actor's GitHub
-- number, and writes at least one event. Membership changes lock the organization row first (FOR
-- UPDATE). Nothing is deleted: a membership ends with ended_at, ended_by and end_reason, and an
-- invitation with a status.

-- Records a person (a people row) the first time they act, within the project's daily budget of new
-- people (daily_new_people): limit once it is spent. New people are recorded one at a time, so the
-- budget is exact. Every operation through which a person can first act calls it: the sync, creating
-- an organization, accepting one and opening one. Its lock is held to the end of the transaction, so
-- each calls it last, after its organization locks and anything else it may wait for: one new person
-- whose call waits never holds up every other new person, and the lock order is the same everywhere
-- (an organization, then this lock).
create or replace function threatlint_private.register_person(p_actor bigint)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_settings threatlint_private.settings;
begin
  if exists (select 1 from threatlint_private.people p where p.github_id = p_actor) then
    return;
  end if;
  v_settings := threatlint_private.settings_row();
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtext('threatlint_new_person'));
  if exists (select 1 from threatlint_private.people p where p.github_id = p_actor) then
    return;
  end if;
  if (select count(*) from threatlint_private.people p
      where p.created_at > now() - interval '1 day') >= v_settings.daily_new_people then
    perform threatlint_private.refuse(
      'limit', 'Threatlint takes no more new people today; try again tomorrow'
    );
  end if;
  insert into threatlint_private.people (github_id) values (p_actor)
  on conflict (github_id) do nothing;
end
$$;

-- Why an invitation of p_org, made by p_invited_by at p_created_at, cannot bind p_actor now, as a
-- short code for events, or null when it can: its inviter is no longer a current accepted
-- administrator there (inviter_not_administrator), a membership of the person there ended removed,
-- left or declined at or after the moment it was made (ended_after_invitation), or the organization
-- has the most current members it may have (members_per_org) and the person is not one of them
-- (organization_full).
create or replace function threatlint_private.binding_refusal(
  p_actor bigint,
  p_org text,
  p_invited_by bigint,
  p_created_at timestamptz
)
returns text
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case
    when not threatlint_private.is_administrator(p_org, p_invited_by)
      then 'inviter_not_administrator'
    when exists (
      select 1 from threatlint_private.memberships m
      where m.org_id = p_org and m.github_id = p_actor
        and m.end_reason in ('removed', 'left', 'declined') and m.ended_at >= p_created_at
    ) then 'ended_after_invitation'
    when not exists (
      select 1 from threatlint_private.memberships m
      where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
    ) and (
      select count(*) from threatlint_private.memberships m
      where m.org_id = p_org and m.ended_at is null
    ) >= (select s.members_per_org from threatlint_private.settings s where s.id)
      then 'organization_full'
  end
$$;

-- The sign-in sync: records the person and binds the login invitations they may take (one
-- transaction). It never waits for an organization, so no one can hold up a sign-in by keeping one
-- busy.
-- 1. Whether the login p_login is current. It moves here only when this sign-in (p_fresh_at) is no
--    older than when its current holder was seen with it (people rename, and an old session's
--    sign-in must not take a login back), nor older than this person's own record of another login;
--    otherwise this sign-in neither takes it nor binds by it. Syncs that claim the same login take
--    its lock in turn, so each checks what the one before it wrote.
-- 2. Finds the live organizations with an open invitation of the login (pending, unexpired), made no
--    later than p_fresh_at, that can bind as things stand (binding_refusal), and locks at most 50 of
--    them in id order, FOR UPDATE SKIP LOCKED, as every membership change locks the organization
--    first, so a binding runs wholly before or after a removal, a demotion or another binding. The 50
--    count only organizations locked: one that another transaction holds (a publish, a membership
--    change, another sync) is skipped and takes no other's place, and an invitation that cannot bind
--    takes none either (its skip is recorded in events, at most 50 a sign-in). An organization
--    skipped, or past the 50, is left for a later sign-in: none of its invitations is read, bound or
--    used, an invitation_deferred event is written (for the first 50) and the answer says
--    retrySoon. Then locks the matching invitations of the locked organizations and checks each
--    again under the lock: one that cannot bind now is skipped and recorded in events.
-- 3. Creates one unaccepted membership per organization where the person has no current one (the
--    least-privileged role of the invitations this sign-in matched there), unless the organization
--    is full. Ended memberships stay: an invitation made before one ended removed, left or declined
--    never binds later.
-- 4. Marks the used invitations 'used', locks the people rows it writes in github_id order (as
--    op_delete_organization does, so two such writers never wait for each other in a cycle), records
--    the person (register_person, last: its lock is held to the end), updates them and answers the
--    sync answer with retrySoon.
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
    if not exists (
      select 1 from threatlint_private.memberships m
      where m.org_id = v_invitation.org_id and m.github_id = p_actor and m.ended_at is null
    ) then
      if (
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
        org_id, github_id, role, via, invitation_id, added_at, accepted_at
      ) values (
        v_invitation.org_id, p_actor, v_invitation.role, 'github_login', v_invitation.id, now(), null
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

-- Creates an organization with the actor as its accepted administrator and answers its entry. The
-- same p_request answers the same organization. Refuses invalid for a bad name, and limit when
-- organizations are turned off, a creator or daily limit is reached, or the actor is new and the
-- daily budget of new people is spent (register_person).
create or replace function threatlint_private.op_create_organization(
  p_actor bigint,
  p_name text,
  p_request uuid
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_settings threatlint_private.settings;
  v_name text := btrim(p_name);
  v_existing text;
  v_id text;
  v_slug text;
  v_entry jsonb;
  v_membership uuid;
begin
  perform threatlint_private.check_actor(p_actor);
  if p_request is null then
    perform threatlint_private.refuse('invalid', 'the request id is missing');
  end if;

  -- A repeated request answers its organization (checked again under the lock below).
  select o.id into v_existing from threatlint_private.organizations o
    where o.created_by = p_actor and o.creation_request = p_request;
  if not found then
    if v_name is null or char_length(v_name) not between 1 and 80
        or v_name ~ '[[:cntrl:]\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]' then
      perform threatlint_private.refuse(
        'invalid', 'an organization name is 1 to 80 characters on one line, without hidden characters'
      );
    end if;
    -- One creation at a time, so the limits are exact and two tries of one request make one
    -- organization.
    perform set_config('lock_timeout', '3s', true);
    perform pg_advisory_xact_lock(hashtext('threatlint_create_organization'));
    select o.id into v_existing from threatlint_private.organizations o
      where o.created_by = p_actor and o.creation_request = p_request;
  end if;
  if v_existing is not null then
    v_entry := threatlint_private.org_entry(p_actor, v_existing);
    if v_entry is null then
      perform threatlint_private.deny('not_member', 'you are not a member of this organization');
    end if;
    return v_entry;
  end if;

  v_settings := threatlint_private.settings_row();
  if not v_settings.organizations_enabled then
    perform threatlint_private.refuse('limit', 'new organizations cannot be created at the moment');
  end if;
  if threatlint_private.created_orgs(p_actor) >= v_settings.orgs_per_creator then
    perform threatlint_private.refuse('limit',
      'you already created ' || v_settings.orgs_per_creator
        || ' organizations, the most one person may have (deleted ones that held reports count)');
  end if;
  if (select count(*) from threatlint_private.organizations o
      where o.created_by = p_actor and o.created_at > now() - interval '1 day')
      >= v_settings.orgs_per_creator_per_day then
    perform threatlint_private.refuse('limit',
      'you created ' || v_settings.orgs_per_creator_per_day
        || ' organizations in the last day; try again tomorrow');
  end if;
  if (select count(*) from threatlint_private.organizations o
      where o.created_at > now() - interval '1 day') >= v_settings.daily_new_orgs then
    perform threatlint_private.refuse(
      'limit', 'Threatlint takes no more new organizations today; try again tomorrow'
    );
  end if;
  perform threatlint_private.register_person(p_actor);

  v_id := 'org_' || replace(gen_random_uuid()::text, '-', '');
  v_slug := threatlint_private.new_slug(v_name);
  insert into threatlint_private.organizations (id, slug, name, created_by, creation_request)
  values (v_id, v_slug, v_name, p_actor, p_request);
  insert into threatlint_private.memberships (
    org_id, github_id, role, via, added_by, added_at, accepted_at
  ) values (v_id, p_actor, 'administrator', 'creator', null, now(), now())
  returning id into v_membership;
  perform threatlint_private.log_event(
    p_actor, v_id, 'organization_created', p_subject => p_actor, p_membership => v_membership,
    p_role => 'administrator'
  );
  return threatlint_private.org_entry(p_actor, v_id);
end
$$;

-- The invited person accepts: sets accepted_at (once) and answers the entry. A membership made by
-- someone who is no longer a current accepted administrator there is refused (forbidden), as a
-- binding skips such an inviter's invitation: demoting, removing or the leaving of an administrator
-- ends the unaccepted memberships they granted (dropped), so this catches only what was changed by
-- other means. A person pinned by number may accept without a sync first, so they are recorded here
-- (register_person: limit once the day's budget of new people is spent).
create or replace function threatlint_private.op_accept_organization(p_actor bigint, p_org text)
returns jsonb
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
  if exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
      and m.accepted_at is null
      -- Whose grant it is: a pin's added_by, or the inviter of a binding's invitation.
      and not threatlint_private.is_administrator(p_org, coalesce(m.added_by, (
        select i.invited_by from threatlint_private.invitations i where i.id = m.invitation_id
      )))
  ) then
    perform threatlint_private.deny('forbidden',
      'the administrator who added you no longer is one; ask an administrator to add you again');
  end if;
  perform threatlint_private.register_person(p_actor);
  update threatlint_private.memberships m set accepted_at = now()
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
      and m.accepted_at is null
    returning m.id, m.role into v_membership, v_role;
  if v_membership is not null then
    perform threatlint_private.log_event(
      p_actor, p_org, 'membership_accepted', p_subject => p_actor, p_membership => v_membership,
      p_role => v_role
    );
  end if;
  return threatlint_private.org_entry(p_actor, p_org);
end
$$;

-- The invited person declines: ends the unaccepted membership (declined, by the person), so an
-- invitation made before the decline never binds later; a newer invitation, or a pin, adds them
-- again with a new membership. An accepted membership is left with op_leave_organization.
create or replace function threatlint_private.op_decline_organization(p_actor bigint, p_org text)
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
  if exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
      and m.accepted_at is not null
  ) then
    perform threatlint_private.refuse(
      'conflict', 'you accepted this organization already; leave it instead'
    );
  end if;
  update threatlint_private.memberships m
    set ended_at = now(), ended_by = p_actor, end_reason = 'declined'
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
    returning m.id, m.role into v_membership, v_role;
  perform threatlint_private.log_event(
    p_actor, p_org, 'membership_declined', p_subject => p_actor, p_membership => v_membership,
    p_role => v_role
  );
end
$$;

-- An accepted member opens the organization: sets opened_at the first time (each open is an event)
-- and people.last_org_id, and answers the entry.
-- The organization row is held first (FOR SHARE), as every operation takes the organization before
-- the memberships and people rows it writes: people.last_org_id's foreign key takes the row too, and
-- taking it last would cross a sync that holds it and writes these rows.
create or replace function threatlint_private.op_open_organization(p_actor bigint, p_org text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_membership uuid;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org, 'share');
  perform threatlint_private.register_person(p_actor);
  update threatlint_private.memberships m set opened_at = coalesce(m.opened_at, now())
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
    returning m.id into v_membership;
  update threatlint_private.people p set last_org_id = p_org where p.github_id = p_actor;
  perform threatlint_private.log_event(
    p_actor, p_org, 'organization_opened', p_membership => v_membership
  );
  return threatlint_private.org_entry(p_actor, p_org);
end
$$;

-- A member leaves (accepted or not): refuses last_admin for the last current accepted
-- administrator, ends the membership (left, by the person), marks the invitations the member made
-- there that are still pending 'dropped' and ends the memberships they granted there that are not
-- accepted yet ('dropped', drop_grants_of).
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
  if threatlint_private.is_administrator(p_org, p_actor)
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

-- An administrator deletes the organization: deleted_at and deleted_by are set and its live reports
-- become tombstones (as op_delete_report makes them: only deleted_at and deleted_by change, and every
-- version's texts, findings and file rows stay). Its memberships and invitations stay as they are,
-- and every call about it answers not_member from then on.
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
  perform threatlint_private.require_administrator(p_actor, p_org);
  update public.threatlint_reports r set deleted_at = v_now, deleted_by = p_actor
    where r.org_id = p_org and r.deleted_at is null;
  get diagnostics v_reports = row_count;
  update threatlint_private.organizations o set deleted_at = now(), deleted_by = p_actor
    where o.id = p_org;
  -- The people rows are locked in github_id order first, as the sync locks the ones it writes: an
  -- update alone would lock them in the order it meets them.
  perform 1 from threatlint_private.people p
    where p.last_org_id = p_org
    order by p.github_id
    for update;
  update threatlint_private.people p set last_org_id = null where p.last_org_id = p_org;
  perform threatlint_private.log_event(p_actor, p_org, 'organization_deleted', p_count => v_reports);
end
$$;

-- ── Members and invitations (op_*) ───────────────────────────────────────────

-- {members: [member_json], invitations: [invitation_json]} for a current accepted member: the
-- current memberships, and for an administrator only the open invitations (pending and unexpired).
create or replace function threatlint_private.op_members(p_actor bigint, p_org text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_role text;
  v_answer jsonb;
begin
  perform threatlint_private.check_actor(p_actor);
  v_role := threatlint_private.member_role(p_actor, p_org);
  select jsonb_build_object('members', coalesce(jsonb_agg(
      threatlint_private.member_json(m.id, v_role = 'administrator')
      order by m.added_at, m.id
    ), '[]'::jsonb))
    into v_answer
    from threatlint_private.memberships m
    where m.org_id = p_org and m.ended_at is null;
  if v_role = 'administrator' then
    v_answer := v_answer || jsonb_build_object('invitations', coalesce((
      select jsonb_agg(threatlint_private.invitation_json(i.id) order by i.created_at, i.id)
      from threatlint_private.invitations i
      where i.org_id = p_org and i.status = 'pending' and i.expires_at > now()
    ), '[]'::jsonb));
  end if;
  return v_answer;
end
$$;

-- An administrator pins a GitHub account (looked up on GitHub by the app, p_login being the login
-- the lookup returned; p_name is not stored) as an unaccepted member: via github_account, or via
-- email_invitation when the web gateway adds the account an emailed invitation (0002) brought, on
-- behalf of the administrator who sent it, with the time that invitation was made (p_invited_at,
-- required for it and only for it). Ended memberships of that person stay. As for a login invitation
-- (binding_refusal), an emailed invitation made at or before a membership of the person there ended
-- removed, left or declined is refused (forbidden): removing someone also ends the emailed
-- invitations sent to them before, which this database cannot reach (0002 keeps them). Counts toward
-- adds_per_org_per_hour and members_per_org, which are checked first, so a refusal at a limit tells
-- nothing about who is a member; then refuses conflict for a current member. Answers the member row,
-- with the account the administrator pinned.
-- The signatures before p_invited_at, so a project that applied an earlier 0004 keeps one of each.
drop function if exists public.threatlint_gw_add_member(bigint, text, bigint, text, text, text, text);
drop function if exists threatlint_private.op_add_member(bigint, text, bigint, text, text, text, text);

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
  if p_via is null or p_via not in ('github_account', 'email_invitation') then
    perform threatlint_private.refuse('invalid', 'a member is added by github_account or email_invitation');
  end if;
  if (p_via = 'email_invitation') <> (p_invited_at is not null) or p_invited_at > now() then
    perform threatlint_private.refuse('invalid',
      'an emailed invitation needs the time it was made (p_invited_at), and nothing else takes one');
  end if;
  v_settings := threatlint_private.settings_row();
  if (select count(*) from threatlint_private.memberships m
      where m.org_id = p_org and m.ended_at is null) >= v_settings.members_per_org then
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
  insert into threatlint_private.memberships (
    org_id, github_id, role, via, pinned_login, added_by, added_at, accepted_at
  ) values (p_org, p_github_id, p_role, p_via, v_login, p_actor, v_added_at, null)
  returning id into v_membership;
  perform threatlint_private.log_event(
    p_actor, p_org, 'member_added', p_subject => p_github_id, p_membership => v_membership,
    p_role => p_role, p_reason => p_via
  );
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
    'accepted', false
  );
end
$$;

-- An administrator invites a GitHub username: open (pending) for 7 days, "not pinned". Inviting a
-- login that has a pending invitation (open or expired) marks it superseded and makes a new one:
-- role, inviter, made now, expiry from now. Counts toward pending_per_org (open invitations; the one
-- it supersedes is not counted) and adds_per_org_per_hour. Answers invitation_json.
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

-- An administrator revokes an open invitation (marked revoked), or else a membership bound from one
-- (by that invitation's id, shown in the members list) that is not accepted yet (ended revoked);
-- not_found when the organization has neither.
create or replace function threatlint_private.op_revoke_invitation(
  p_actor bigint,
  p_org text,
  p_invitation uuid
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_row record;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_administrator(p_actor, p_org);
  update threatlint_private.invitations i
    set status = 'revoked', status_at = now(), status_by = p_actor
    where i.org_id = p_org and i.id = p_invitation and i.status = 'pending'
      and i.expires_at > now()
    returning i.id, i.role into v_row;
  if found then
    perform threatlint_private.log_event(
      p_actor, p_org, 'invitation_revoked', p_invitation => v_row.id, p_role => v_row.role
    );
    return;
  end if;
  update threatlint_private.memberships m
    set ended_at = now(), ended_by = p_actor, end_reason = 'revoked'
    where m.org_id = p_org and m.invitation_id = p_invitation and m.via = 'github_login'
      and m.accepted_at is null and m.ended_at is null
    returning m.id, m.github_id, m.role into v_row;
  if not found then
    perform threatlint_private.refuse('not_found', 'this organization has no such invitation');
  end if;
  perform threatlint_private.log_event(
    p_actor, p_org, 'membership_revoked', p_subject => v_row.github_id, p_membership => v_row.id,
    p_invitation => p_invitation, p_role => v_row.role
  );
end
$$;

-- An administrator sets a member's role, named by GitHub number: a current membership that is
-- accepted, a creator's or a pin (github_account, email_invitation). A membership bound from a login
-- invitation and not accepted yet answers not_found, as a non-member does (it is revoked by its
-- invitation's id instead), so the two ways of addressing a member stay apart. Refuses last_admin
-- when that would leave no current accepted administrator. Demoting an administrator marks their
-- pending invitations there dropped and ends the unaccepted memberships they granted there
-- (drop_grants_of). A pin not accepted yet becomes the grant of the administrator who set its role
-- (added_by and added_at), so it ends when they are demoted, removed or leave, as their own pins do.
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
  if v_member.role = 'administrator' and v_member.accepted_at is not null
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

-- An administrator removes a member (accepted or not), named by GitHub number as op_set_role names
-- one (a binding not accepted yet answers not_found; it is revoked by its invitation's id). Refuses
-- last_admin and ends the membership (removed). Marks the invitations the member made there that are
-- still pending dropped and ends the unaccepted memberships they granted there (drop_grants_of), and
-- marks revoked the open invitations there of their login: the login recorded for them, and the one
-- the administrator chose for this membership (its pinned_login, or its invitation's login).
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

-- The gateway's membership check: {role, accepted, slug, name, suspended} of the actor's current
-- membership in a live organization, else null (never a refusal for a non-member).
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
$$;

-- The gateway's organization lookup by id or slug (both given: both must match):
-- {id, slug, name, createdAt, suspended, deleted}, or null.
create or replace function threatlint_private.op_organization(p_id text, p_slug text)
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
    'createdAt', o.created_at,
    'suspended', o.suspended_at is not null,
    'deleted', o.deleted_at is not null
  )
  from threatlint_private.organizations o
  where (p_id is not null or p_slug is not null)
    and (p_id is null or o.id = p_id)
    and (p_slug is null or o.slug = p_slug)
$$;

-- ── The library (op_*) ───────────────────────────────────────────────────────
--
-- 0001's RPCs, per organization. Each first requires a current accepted membership in a live
-- organization, except op_stale_objects, which lists only the caller's own files.
-- The wrappers set statement_timeout = '25s': PostgREST 12 and later (as Supabase runs it) apply a
-- function's statement_timeout to the request's transaction before calling it. Waits for a lock are
-- bounded separately (lock_timeout 3 s), so a cancelled statement (57014) is the function's own work
-- running long, never a queue.
--
-- A report's texts are those of its current version (threatlint_report_versions), and what 0001
-- stored as columns is computed when read, from that version: its finding count and severity counts
-- from its findings, its formats, has_pdf, has_docx and artifacts from its files, its bytes from its
-- texts, findings and files, and its first publish time from its earliest version.

-- The finding count, severity counts ({CRITICAL: n, HIGH: n, MEDIUM: n, LOW: n, INFO: n,
-- UNSPECIFIED: n}, as 0001 stored them), formats ({md, pdf, docx} flags), has_pdf, has_docx and
-- artifacts ({<format>: {sha256, size}}) of version p_version of report p_id of p_org.
create or replace function threatlint_private.version_summary(
  p_org text,
  p_id text,
  p_version text
)
returns table (
  finding_count integer,
  severity_counts jsonb,
  formats jsonb,
  has_pdf boolean,
  has_docx boolean,
  artifacts jsonb
)
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select f.finding_count, f.severity_counts,
    jsonb_build_object('md', d.has_md, 'pdf', d.has_pdf, 'docx', d.has_docx),
    d.has_pdf, d.has_docx, d.artifacts
  from (
    select count(*)::integer as finding_count,
      jsonb_build_object(
        'CRITICAL', count(*) filter (where x.severity = 'CRITICAL'),
        'HIGH', count(*) filter (where x.severity = 'HIGH'),
        'MEDIUM', count(*) filter (where x.severity = 'MEDIUM'),
        'LOW', count(*) filter (where x.severity = 'LOW'),
        'INFO', count(*) filter (where x.severity = 'INFO'),
        'UNSPECIFIED', count(*) filter (where x.severity = 'UNSPECIFIED')
      ) as severity_counts
    from public.threatlint_findings x
    where x.org_id = p_org and x.report_id = p_id and x.version = p_version
  ) f
  cross join (
    select coalesce(bool_or(y.format = 'md'), false) as has_md,
      coalesce(bool_or(y.format = 'pdf'), false) as has_pdf,
      coalesce(bool_or(y.format = 'docx'), false) as has_docx,
      coalesce(
        jsonb_object_agg(y.format, jsonb_build_object('sha256', y.sha256, 'size', y.size))
          filter (where y.format is not null),
        '{}'::jsonb
      ) as artifacts
    from public.threatlint_report_files y
    where y.org_id = p_org and y.report_id = p_id and y.version = p_version
  ) d
$$;

-- The finding count and the bytes of report p_id of p_org as it is now (its current version): what
-- the byte and finding quotas count. Its bytes are those library-model.cjs reportCost counts, as the
-- web gateway's own library (report-library-pg.cjs USAGE_QUERY) does: its files' sizes, and the
-- UTF-8 bytes of its title, label, source label, workspace, summary, conversion note, quality and
-- upload (the current version's texts), and of each finding's id, title, disposition, rule, CWE,
-- scanner, location, fingerprint, body and evidence (jsonb as text). octet_length reads the size of a
-- text without fetching it.
create or replace function threatlint_private.report_totals(p_org text, p_id text)
returns table (finding_count bigint, bytes numeric)
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select f.finding_count,
    octet_length(v.title) + octet_length(v.label) + octet_length(v.source_label)
      + octet_length(v.workspace) + octet_length(v.summary) + octet_length(v.conversion_note)
      + octet_length(v.quality::text) + coalesce(octet_length(v.upload::text), 0)
      + f.bytes + d.bytes
  from public.threatlint_reports r
    join public.threatlint_report_versions v
      on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
    cross join lateral (
      select count(*) as finding_count, coalesce(sum(
        octet_length(x.finding_id) + octet_length(x.title) + octet_length(x.disposition)
          + octet_length(x.rule) + octet_length(x.cwe) + octet_length(x.scanner)
          + coalesce(octet_length(x.location), 0) + octet_length(x.fingerprint)
          + octet_length(x.body) + octet_length(x.evidence::text)
      ), 0) as bytes
      from public.threatlint_findings x
      where x.org_id = r.org_id and x.report_id = r.id and x.version = r.version
    ) f
    cross join lateral (
      select coalesce(sum(y.size), 0) as bytes
      from public.threatlint_report_files y
      where y.org_id = r.org_id and y.report_id = r.id and y.version = r.version
    ) d
  where r.org_id = p_org and r.id = p_id
$$;

-- The findings of p_findings (an array of finding objects in position order) as the rows of a
-- version: position, then the columns of threatlint_findings, each field checked as text_field checks
-- it (library_invalid_report). op_publish_report writes them, or compares them with the rows of a
-- version published before.
create or replace function threatlint_private.submitted_findings(p_findings jsonb)
returns table (
  "position" integer,
  finding_id text,
  title text,
  severity text,
  confidence text,
  disposition text,
  unverified boolean,
  rule text,
  cwe text,
  scanner text,
  location text,
  fingerprint text,
  body text,
  evidence jsonb,
  located boolean
)
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select (e.ord - 1)::integer,
    threatlint_private.text_field(e.f -> 'id', 64, 'finding ' || (e.ord - 1) || ' id', true),
    threatlint_private.text_field(e.f -> 'title', 500, 'finding ' || (e.ord - 1) || ' title'),
    coalesce(nullif(e.f ->> 'severity', ''), 'UNSPECIFIED'),
    coalesce(nullif(e.f ->> 'confidence', ''), 'UNSPECIFIED'),
    threatlint_private.text_field(
      e.f -> 'disposition', 40, 'finding ' || (e.ord - 1) || ' disposition'
    ),
    coalesce((e.f ->> 'unverified')::boolean, false),
    threatlint_private.text_field(e.f -> 'rule', 300, 'finding ' || (e.ord - 1) || ' rule'),
    threatlint_private.text_field(e.f -> 'cwe', 300, 'finding ' || (e.ord - 1) || ' cwe'),
    threatlint_private.text_field(e.f -> 'scanner', 300, 'finding ' || (e.ord - 1) || ' scanner'),
    nullif(threatlint_private.text_field(
      e.f -> 'location', 500, 'finding ' || (e.ord - 1) || ' location'
    ), ''),
    threatlint_private.text_field(
      e.f -> 'fingerprint', 64, 'finding ' || (e.ord - 1) || ' fingerprint'
    ),
    threatlint_private.text_field(e.f -> 'body', 200000, 'finding ' || (e.ord - 1) || ' body'),
    coalesce(nullif(e.f -> 'evidence', 'null'::jsonb), '[]'::jsonb),
    coalesce((e.f ->> 'located')::boolean, false)
  from jsonb_array_elements(p_findings) with ordinality as e(f, ord)
$$;

-- Whether the agent id a version was published with (p_stored: its agent_id, or the agentId of its
-- local record, as jsonb) and the one a publish of that version again sends (p_sent) name the same
-- agent: they are equal, or both are strings listed in p_agents, the agent's current and retired ids
-- the publish sends (the strings of p_report.agents; null when it sends none, which leaves the
-- comparison exact). The Workbench hashes a version's agent id as its first retired id, so after an
-- agent is renamed it sends the same version under the new id; the stored version keeps its own.
create or replace function threatlint_private.same_agent(
  p_stored jsonb,
  p_sent jsonb,
  p_agents text[]
)
returns boolean
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select p_stored is not distinct from p_sent
    or coalesce(
      jsonb_typeof(p_stored) = 'string' and jsonb_typeof(p_sent) = 'string'
        and (p_stored #>> '{}') = any (p_agents) and (p_sent #>> '{}') = any (p_agents),
      false
    )
$$;

-- Publishes one report version of the actor in p_org: p_report holds the report columns (snake_case
-- column names; the camelCase keys of library-model.cjs normalizePublishedReport are accepted too)
-- with id, version, origin, formats {md, pdf, docx} and artifacts {<format>: {sha256, size}} for each
-- declared file; p_findings is the array of its findings in position order. Every declared file must
-- already be in the bucket, uploaded by p_uploader (owner_id; null for one without a Supabase user),
-- at <org_id>/<id>/<version>/report.<format>, with the size artifacts declares. The version's texts
-- are recorded in threatlint_report_versions (with the uploader, the origin and the time of this
-- first publish), its files in threatlint_report_files and its findings under the version, and the
-- report points at it (version, updated_at); the rows of earlier versions stay and never change. A
-- version published before (a report changed back) keeps its rows, which must then be exactly this
-- publish's texts (all but origin, uploader and publish time, which say who published it first,
-- where and when), files and findings, and the report only points at it again; any other content is
-- refused (library_invalid_report: publish it as a new version), so no publish rewrites an earlier
-- version. Its agent id, and the agentId of its local record, also match through the agent's ids the
-- publish lists in p_report.agents (an array of the agent's current and retired ids, not stored): a
-- stored id and a sent id that are both listed name the same agent (same_agent). Needs an
-- administrator or analyst of an organization that is not suspended. Answers
-- {status: 'published', id, version, previous_version}, {status: 'unchanged', id, version} for the
-- version the library holds, or {status: 'deleted', id} for a deleted report.
create or replace function threatlint_private.op_publish_report(
  p_actor bigint,
  p_uploader uuid,
  p_org text,
  p_report jsonb,
  p_findings jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  -- The findings one person may keep across their organizations, and one organization may keep.
  c_owner_findings constant bigint := 100000;
  c_owner_remedy constant text := 'Delete reports you no longer need from the Report library. '
    || 'Those of organizations you created and deleted keep counting.';
  c_scope_findings constant bigint := 500000;
  v_settings threatlint_private.settings;
  v_org threatlint_private.organizations%rowtype;
  v_role text;
  v_owner_quota bigint;
  v_owner_rows_quota bigint;
  v_owner_finding_rows_quota bigint;
  v_owner_bytes_quota numeric;
  v_scope_quota bigint;
  v_scope_bytes_quota numeric;
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_id text;
  v_version text;
  v_origin text;
  v_formats jsonb;
  v_pdf boolean;
  v_docx boolean;
  v_value jsonb;
  v_created_at bigint;
  v_agent_id text;
  v_label text;
  v_title text;
  v_source_kind text;
  v_source_label text;
  v_workspace text;
  v_summary text;
  v_conversion_note text;
  v_quality jsonb;
  v_upload jsonb;
  v_local jsonb;
  v_agents text[];
  v_count integer;
  v_bad record;
  v_existing public.threatlint_reports%rowtype;
  v_held boolean := false;
  v_declared text[];
  v_artifacts jsonb;
  v_entry jsonb;
  v_format text;
  v_what text;
  v_size bigint;
  v_sizes bigint[] := array[]::bigint[];
  v_old_findings bigint := 0;
  v_old_bytes numeric := 0;
  v_bytes numeric;
  v_republished boolean;
  v_owner_reports bigint;
  v_owner_rows bigint;
  v_owner_finding_rows bigint;
  v_owner_file_rows bigint;
  v_owner_history_bytes numeric;
  v_owner_version_bytes numeric;
  v_scope_history_bytes numeric;
  v_scope_version_bytes numeric;
  v_share_history_bytes numeric;
  v_share_version_bytes numeric;
  v_new_bytes numeric;
  v_owner_bytes numeric;
  v_owner_findings bigint;
  v_scope_reports bigint;
  v_scope_bytes numeric;
  v_scope_findings bigint;
  v_minor boolean;
  v_grows boolean;
  v_adds boolean;
  v_slack_owner numeric := 0;
  v_slack_scope numeric := 0;
  v_rows integer;
  v_constraint text;
  v_message text;
begin
  perform threatlint_private.check_actor(p_actor);
  -- First without a lock, as member_role: a caller with no current membership of the organization is
  -- refused at once, so only its members wait for the locks below.
  if not exists (
    select 1 from threatlint_private.memberships m
      join threatlint_private.organizations o on o.id = m.org_id
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
      and o.deleted_at is null
  ) then
    perform threatlint_private.deny('not_member', 'you are not a member of this organization');
  end if;

  -- One publish at a time per person (across their organizations), so the person's own quotas below
  -- (and the bounds on what their versions keep) are exact. An organization's quotas are approximate:
  -- publishes of different people run side by side, and each counts without the other's report. A
  -- wait for a lock (this person's other publish, the organization's row while a membership change
  -- holds it, or the row of an id another person is writing) ends after 3 s with SQLSTATE 55P03,
  -- which the Workbench retries on a later pass. This lock is taken before the organization's row,
  -- and nothing that holds an organization's row waits for it (a publish takes it first, and
  -- may_change_object only tries it), so the two never wait for each other in a cycle.
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtext('threatlint_publish'), hashtext(p_actor::text));

  -- What every version of the person keeps before this publish, for the bounds below: their finding
  -- and file rows, and the stored size of the texts of their versions and findings, in every
  -- organization and in this one (their share). Measured here, under the publish lock, so exactly,
  -- and before the organization's row is locked, so a membership change never waits for it. Each row
  -- is measured once (grouped by organization), at its stored size (pg_column_size, which reads the
  -- size of a text or jsonb value without fetching or converting it).
  select count(*) into v_owner_file_rows
    from public.threatlint_reports r
      join public.threatlint_report_files y on y.org_id = r.org_id and y.report_id = r.id
    where r.owner_github_id = p_actor;
  select coalesce(sum(s.n), 0), coalesce(sum(s.bytes), 0),
      coalesce(sum(s.bytes) filter (where s.here), 0)
    into v_owner_finding_rows, v_owner_history_bytes, v_share_history_bytes
    from (
      select r.org_id = p_org as here, count(*) as n,
          sum(pg_column_size(f.org_id) + pg_column_size(f.report_id) + pg_column_size(f.version)
            + pg_column_size(f.finding_id) + pg_column_size(f.title) + pg_column_size(f.severity)
            + pg_column_size(f.confidence) + pg_column_size(f.disposition) + pg_column_size(f.rule)
            + pg_column_size(f.cwe) + pg_column_size(f.scanner)
            + coalesce(pg_column_size(f.location), 0) + pg_column_size(f.fingerprint)
            + pg_column_size(f.body) + pg_column_size(f.evidence)) as bytes
        from public.threatlint_reports r
          join public.threatlint_findings f on f.org_id = r.org_id and f.report_id = r.id
        where r.owner_github_id = p_actor
        group by 1
    ) s;
  select coalesce(sum(s.bytes), 0), coalesce(sum(s.bytes) filter (where s.here), 0)
    into v_owner_version_bytes, v_share_version_bytes
    from (
      select r.org_id = p_org as here,
          sum(pg_column_size(v.org_id) + pg_column_size(v.report_id) + pg_column_size(v.version)
            + pg_column_size(v.origin) + pg_column_size(v.agent_id) + pg_column_size(v.label)
            + pg_column_size(v.title) + pg_column_size(v.source_kind)
            + pg_column_size(v.source_label) + pg_column_size(v.workspace)
            + pg_column_size(v.summary) + pg_column_size(v.quality)
            + pg_column_size(v.conversion_note) + coalesce(pg_column_size(v.upload), 0)
            + coalesce(pg_column_size(v.local), 0)) as bytes
        from public.threatlint_reports r
          join public.threatlint_report_versions v on v.org_id = r.org_id and v.report_id = r.id
        where r.owner_github_id = p_actor
        group by 1
    ) s;

  -- The organization row is held (FOR SHARE) to the end: a membership change waits for this publish,
  -- and a publish after the change sees it. A sign-in does not wait: it leaves the organization's
  -- invitations for a later sign-in (op_sync_person).
  v_role := threatlint_private.member_role(p_actor, p_org, 'share');
  if v_role not in ('administrator', 'analyst') then
    perform threatlint_private.deny('forbidden', 'a viewer cannot publish to this organization');
  end if;
  select * into v_org from threatlint_private.organizations o where o.id = p_org;
  if v_org.suspended_at is not null then
    perform threatlint_private.refuse(
      'suspended', 'this organization is suspended: nothing can be published to it'
    );
  end if;
  v_settings := threatlint_private.settings_row();
  v_owner_quota := v_settings.person_report_quota;
  -- The rows one person may have, live and deleted, of every version: nothing they publish is ever
  -- deleted, and tombstones and earlier versions count against no other quota (the bounds below the
  -- quotas).
  v_owner_rows_quota := 10 * v_owner_quota;
  v_owner_finding_rows_quota := v_settings.person_history_rows;
  v_owner_bytes_quota := v_settings.person_byte_quota;
  v_scope_quota := coalesce(v_org.report_quota, v_settings.org_report_quota);
  v_scope_bytes_quota := coalesce(v_org.byte_quota, v_settings.org_byte_quota);

  -- The shape: a report object and at most 5000 finding objects.
  if p_report is null or jsonb_typeof(p_report) <> 'object' then
    perform threatlint_private.refuse('library_invalid_report', 'the report is not an object');
  end if;
  if p_findings is null or jsonb_typeof(p_findings) <> 'array' then
    perform threatlint_private.refuse('library_invalid_report', 'the findings are not a list');
  end if;
  v_count := jsonb_array_length(p_findings);
  if v_count > 5000 then
    perform threatlint_private.refuse(
      'library_invalid_report',
      'the report has ' || v_count || ' findings; the library accepts at most 5000'
    );
  end if;
  v_id := threatlint_private.text_field(p_report -> 'id', 128, 'id', true);
  if v_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$' then
    perform threatlint_private.refuse('library_invalid_report', 'the report id is malformed');
  end if;
  v_version := threatlint_private.text_field(p_report -> 'version', 24, 'version', true);
  if v_version !~ '^[0-9a-f]{24}$' then
    perform threatlint_private.refuse(
      'library_invalid_report', 'the version is not 24 hexadecimal digits'
    );
  end if;
  v_origin := threatlint_private.text_field(p_report -> 'origin', 36, 'origin', true);
  if v_origin !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then
    perform threatlint_private.refuse('library_invalid_report', 'the origin is not a UUID');
  end if;
  v_formats := coalesce(nullif(p_report -> 'formats', 'null'::jsonb), '{"md": true}'::jsonb);
  if jsonb_typeof(v_formats) <> 'object' or exists (
    select 1 from jsonb_each(v_formats) e
    where e.key not in ('md', 'pdf', 'docx') or jsonb_typeof(e.value) <> 'boolean'
  ) then
    perform threatlint_private.refuse(
      'library_invalid_report', 'formats is not an object of md, pdf and docx flags'
    );
  end if;
  if v_formats -> 'md' = 'false'::jsonb then
    perform threatlint_private.refuse('library_invalid_report', 'the Markdown file is required');
  end if;
  v_pdf := coalesce((v_formats ->> 'pdf')::boolean, false);
  v_docx := coalesce((v_formats ->> 'docx')::boolean, false);
  v_agent_id := threatlint_private.text_field(
    coalesce(p_report -> 'agent_id', p_report -> 'agentId'), 80, 'agent_id', true
  );
  if v_agent_id !~ '^[a-z0-9][a-z0-9-]{0,79}$' then
    perform threatlint_private.refuse('library_invalid_report', 'agent_id is malformed');
  end if;
  v_label := threatlint_private.text_field(p_report -> 'label', 200, 'label');
  v_title := threatlint_private.text_field(p_report -> 'title', 500, 'title', true);
  v_source_kind := coalesce(nullif(threatlint_private.text_field(
    coalesce(p_report -> 'source_kind', p_report -> 'sourceKind'), 40, 'source_kind'
  ), ''), 'other');
  if v_source_kind not in (
    'agent-review', 'scan-import', 'scanner-review', 'mcp-client-review', 'runtime-scan',
    'security-scan', 'other'
  ) then
    perform threatlint_private.refuse('library_invalid_report', 'source_kind is unknown');
  end if;
  v_source_label := threatlint_private.text_field(
    coalesce(p_report -> 'source_label', p_report -> 'sourceLabel'), 200, 'source_label'
  );
  v_workspace := threatlint_private.text_field(p_report -> 'workspace', 200, 'workspace');
  v_summary := threatlint_private.text_field(p_report -> 'summary', 8000, 'summary');
  v_conversion_note := threatlint_private.text_field(
    coalesce(p_report -> 'conversion_note', p_report -> 'conversionNote'), 2000, 'conversion_note'
  );
  v_value := coalesce(p_report -> 'created_at', p_report -> 'createdAt');
  if jsonb_typeof(v_value) is distinct from 'number'
      or (v_value #>> '{}')::numeric <> trunc((v_value #>> '{}')::numeric)
      or (v_value #>> '{}')::numeric < 0
      or (v_value #>> '{}')::numeric > v_now + 86400000 then
    perform threatlint_private.refuse(
      'library_invalid_report', 'created_at is not a time in epoch milliseconds'
    );
  end if;
  -- Through numeric: a JSON number such as 1700000000000.0 is a whole number too.
  v_created_at := (v_value #>> '{}')::numeric::bigint;
  v_quality := coalesce(
    nullif(p_report -> 'quality', 'null'::jsonb), '{"status": "unknown", "issues": []}'::jsonb
  );
  v_upload := nullif(p_report -> 'upload', 'null'::jsonb);
  v_local := nullif(p_report -> 'local', 'null'::jsonb);
  if jsonb_typeof(v_quality) <> 'object'
      or coalesce(jsonb_typeof(v_upload), 'object') <> 'object'
      or coalesce(jsonb_typeof(v_local), 'object') <> 'object' then
    perform threatlint_private.refuse(
      'library_invalid_report', 'quality, upload or local is not an object'
    );
  end if;
  -- The agent's current and retired ids (as list_reports takes them), which only the comparison with
  -- a version published before reads; not stored. Absent or not an array, that comparison is exact.
  if jsonb_typeof(p_report -> 'agents') = 'array' then
    v_agents := array(
      select e #>> '{}' from jsonb_array_elements(p_report -> 'agents') e
      where jsonb_typeof(e) = 'string'
    );
  end if;
  select e.ord, case
      when jsonb_typeof(e.f) <> 'object' then 'is not an object'
      when coalesce(e.f ->> 'severity', '') not in
        ('', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED') then 'has an unknown severity'
      when coalesce(e.f ->> 'confidence', '') not in
        ('', 'CONFIRMED', 'PLAUSIBLE', 'THEORETICAL', 'UNSPECIFIED') then 'has an unknown confidence'
      when coalesce(jsonb_typeof(e.f -> 'unverified'), 'null') not in ('boolean', 'null')
        or coalesce(jsonb_typeof(e.f -> 'located'), 'null') not in ('boolean', 'null')
        then 'has a flag that is not true or false'
      when coalesce(jsonb_typeof(e.f -> 'evidence'), 'null') not in ('array', 'null')
        then 'has evidence that is not a list'
    end as reason
    into v_bad
    from jsonb_array_elements(p_findings) with ordinality as e(f, ord)
    where jsonb_typeof(e.f) <> 'object'
      or coalesce(e.f ->> 'severity', '') not in
        ('', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED')
      or coalesce(e.f ->> 'confidence', '') not in
        ('', 'CONFIRMED', 'PLAUSIBLE', 'THEORETICAL', 'UNSPECIFIED')
      or coalesce(jsonb_typeof(e.f -> 'unverified'), 'null') not in ('boolean', 'null')
      or coalesce(jsonb_typeof(e.f -> 'located'), 'null') not in ('boolean', 'null')
      or coalesce(jsonb_typeof(e.f -> 'evidence'), 'null') not in ('array', 'null')
    order by e.ord
    limit 1;
  if found then
    perform threatlint_private.refuse(
      'library_invalid_report', 'finding ' || (v_bad.ord - 1) || ' ' || v_bad.reason
    );
  end if;

  -- The artifacts: exactly the declared files, each {sha256: 64 lower-case hex digits, size: the
  -- bytes, at most the bucket's 32 MiB}.
  v_declared := array['md']
    || case when v_pdf then array['pdf'] else array[]::text[] end
    || case when v_docx then array['docx'] else array[]::text[] end;
  v_artifacts := p_report -> 'artifacts';
  if v_artifacts is null or jsonb_typeof(v_artifacts) <> 'object' then
    perform threatlint_private.refuse(
      'library_invalid_report', 'artifacts is not an object of each file''s sha256 and size'
    );
  end if;
  if exists (select 1 from jsonb_object_keys(v_artifacts) k where k <> all (v_declared))
      or exists (select 1 from unnest(v_declared) f where not v_artifacts ? f) then
    perform threatlint_private.refuse(
      'library_invalid_report', 'artifacts does not name exactly the files formats declares'
    );
  end if;
  foreach v_format in array v_declared loop
    v_entry := v_artifacts -> v_format;
    if jsonb_typeof(v_entry) <> 'object'
        or exists (select 1 from jsonb_object_keys(v_entry) k where k not in ('sha256', 'size'))
        or jsonb_typeof(v_entry -> 'sha256') is distinct from 'string'
        or (v_entry ->> 'sha256') !~ '^[0-9a-f]{64}$'
        or jsonb_typeof(v_entry -> 'size') is distinct from 'number'
        or (v_entry ->> 'size')::numeric <> trunc((v_entry ->> 'size')::numeric)
        or (v_entry ->> 'size')::numeric not between 0 and 33554432 then
      perform threatlint_private.refuse(
        'library_invalid_report',
        'the artifacts entry of ' || v_format || ' is not {sha256: 64 hexadecimal digits, size: bytes}'
      );
    end if;
  end loop;

  -- The report's row, when the library holds it, is held (FOR UPDATE) to the end.
  select * into v_existing from public.threatlint_reports r
    where r.org_id = p_org and r.id = v_id for update;
  if found then
    if v_existing.owner_github_id <> p_actor then
      perform threatlint_private.refuse(
        'library_owner_conflict',
        'Report ' || v_id || ' belongs to another member of this organization; it was not replaced'
      );
    end if;
    if v_existing.deleted_at is not null then
      return jsonb_build_object('status', 'deleted', 'id', v_id);
    end if;
    if v_existing.version = v_version then
      return jsonb_build_object('status', 'unchanged', 'id', v_id, 'version', v_version);
    end if;
    v_held := true;
    select t.finding_count, t.bytes into v_old_findings, v_old_bytes
      from threatlint_private.report_totals(p_org, v_id) t;
  end if;

  -- The files, uploaded by the caller for this version, with the sizes artifacts declares; their
  -- sizes count against the quotas. The publish lock above also refuses the uploader's own upserts
  -- and deletes until this publish ends (may_change_object tries it in share mode), and each file
  -- is held (FOR SHARE) to the end against any other writer.
  foreach v_format in array v_declared loop
    v_what := case v_format when 'md' then 'Markdown' when 'pdf' then 'PDF' else 'Word' end;
    select case
        when char_length(o.metadata ->> 'size') between 1 and 15
          and (o.metadata ->> 'size') !~ '[^0-9]'
          then (o.metadata ->> 'size')::bigint
      end
      into v_size
      from storage.objects o
      where o.bucket_id = 'threatlint-reports'
        and o.name = p_org || '/' || v_id || '/' || v_version || '/report.' || v_format
        and o.owner_id is not distinct from p_uploader::text
      for share of o;
    if not found then
      perform threatlint_private.refuse(
        'library_artifact_missing',
        'the ' || v_what || ' file of report ' || v_id || ' version ' || v_version
          || ' is not in storage'
      );
    end if;
    if v_size is distinct from (v_artifacts -> v_format ->> 'size')::numeric::bigint then
      perform threatlint_private.refuse(
        'library_artifact_missing',
        'the ' || v_what || ' file of report ' || v_id || ' version ' || v_version
          || ' in storage is not the ' || (v_artifacts -> v_format ->> 'size')
          || ' bytes the report declares; upload it again'
      );
    end if;
    v_sizes := v_sizes || v_size;
  end loop;

  -- A version published before (a report changed back to it) has its row, files and findings
  -- already. They never change (append_only): this publish's must then be exactly those, and none is
  -- written again.
  v_republished := exists (
    select 1 from public.threatlint_report_versions v
    where v.org_id = p_org and v.report_id = v_id and v.version = v_version
  );
  -- The report rows the person owns, live and deleted, before this publish (for the bound below).
  select count(*) into v_owner_rows from public.threatlint_reports r
    where r.owner_github_id = p_actor;

  -- The version is written, then measured, and the quotas checked: a refusal undoes it all. The
  -- report row comes first (the version's row names it), pointing at the version, whose row follows
  -- in this transaction (threatlint_reports_version_fkey is checked at its end).
  begin
    insert into public.threatlint_reports as r (org_id, id, owner_github_id, version, updated_at)
    values (p_org, v_id, p_actor, v_version, v_now)
    on conflict (org_id, id) do update set version = excluded.version, updated_at = excluded.updated_at
    where r.owner_github_id = p_actor and r.deleted_at is null;
    get diagnostics v_rows = row_count;
    if v_rows = 0 then
      perform threatlint_private.refuse(
        'library_owner_conflict',
        'Report ' || v_id || ' belongs to another member of this organization; it was not replaced'
      );
    end if;

    if v_republished then
      -- Compared column by column, by format and by position, both ways: a text, file or finding
      -- more, fewer or different is refused, so no publish rewrites what an earlier version said. The
      -- version's origin, uploader and publish time say who published it first, where and when, and
      -- are not compared. Its agent id, and its local record's agentId, match when equal or when both
      -- are ids of the agent this publish lists (same_agent); the stored ones stay as they are.
      if exists (
        select 1 from public.threatlint_report_versions v
        where v.org_id = p_org and v.report_id = v_id and v.version = v_version
          and ((v.label, v.title, v.source_kind, v.source_label, v.workspace, v.created_at,
                v.summary, v.quality, v.conversion_note, v.upload, v.local - 'agentId')
              is distinct from (v_label, v_title, v_source_kind, v_source_label, v_workspace,
                v_created_at, v_summary, v_quality, v_conversion_note, v_upload,
                v_local - 'agentId')
            or not threatlint_private.same_agent(
              to_jsonb(v.agent_id), to_jsonb(v_agent_id), v_agents
            )
            or not threatlint_private.same_agent(
              v.local -> 'agentId', v_local -> 'agentId', v_agents
            ))
      ) or exists (
        select 1
        from (
          select y.format, y.sha256, y.size from public.threatlint_report_files y
          where y.org_id = p_org and y.report_id = v_id and y.version = v_version
        ) k
          full join (
            select d.format, v_artifacts -> d.format ->> 'sha256' as sha256, d.size
            from unnest(v_declared, v_sizes) as d(format, size)
          ) n on n.format = k.format
        where (k.format, k.sha256, k.size) is distinct from (n.format, n.sha256, n.size)
      ) or exists (
        select 1
        from (
          select * from public.threatlint_findings f
          where f.org_id = p_org and f.report_id = v_id and f.version = v_version
        ) k
          full join threatlint_private.submitted_findings(p_findings) n on n.position = k.position
        where (k.position, k.finding_id, k.title, k.severity, k.confidence, k.disposition,
            k.unverified, k.rule, k.cwe, k.scanner, k.location, k.fingerprint, k.body, k.evidence,
            k.located)
          is distinct from (n.position, n.finding_id, n.title, n.severity, n.confidence,
            n.disposition, n.unverified, n.rule, n.cwe, n.scanner, n.location, n.fingerprint,
            n.body, n.evidence, n.located)
      ) then
        perform threatlint_private.refuse('library_invalid_report',
          'version ' || v_version || ' of report ' || v_id || ' was published before with other '
            || 'texts, files or findings; publish it as a new version');
      end if;
    else
      insert into public.threatlint_report_versions (
        org_id, report_id, version, origin, agent_id, label, title, source_kind, source_label,
        workspace, created_at, summary, quality, conversion_note, upload, local, uploader_id,
        published_at
      ) values (
        p_org, v_id, v_version, v_origin, v_agent_id, v_label, v_title, v_source_kind,
        v_source_label, v_workspace, v_created_at, v_summary, v_quality, v_conversion_note, v_upload,
        v_local, p_uploader, v_now
      );

      insert into public.threatlint_report_files (org_id, report_id, version, format, sha256, size)
      select p_org, v_id, v_version, d.format, v_artifacts -> d.format ->> 'sha256', d.size
        from unnest(v_declared, v_sizes) as d(format, size);

      insert into public.threatlint_findings (
        org_id, report_id, version, position, finding_id, title, severity, confidence, disposition,
        unverified, rule, cwe, scanner, location, fingerprint, body, evidence, located
      )
      select p_org, v_id, v_version, n.position, n.finding_id, n.title, n.severity, n.confidence,
          n.disposition, n.unverified, n.rule, n.cwe, n.scanner, n.location, n.fingerprint, n.body,
          n.evidence, n.located
        from threatlint_private.submitted_findings(p_findings) n;
    end if;
  exception
    when check_violation or not_null_violation or data_exception then
      get stacked diagnostics v_constraint = constraint_name, v_message = message_text;
      perform threatlint_private.refuse(
        'library_invalid_report',
        case v_constraint
          when 'threatlint_findings_evidence_check' then
            'the evidence of one of its findings is larger than the shared library accepts (128 KiB)'
          when 'threatlint_report_versions_quality_check' then
            'its quality notes are larger than the shared library accepts (1 MiB)'
          when 'threatlint_report_versions_upload_check' then
            'its upload record is larger than the shared library accepts (64 KiB)'
          else coalesce('it breaks the library rule ' || nullif(v_constraint, ''), v_message)
        end
      );
  end;

  -- library-model.cjs quotaRefusal: a count quota applies only to a report the library does not
  -- hold yet, the byte and finding quotas only to growth, and a minor update (no new findings, at
  -- most 64 KiB more) may use a sixteenth of a byte quota as headroom. The quotas count current
  -- versions. The person's quotas count their live reports ("owner") in every organization but those
  -- someone else created in which they may not delete reports (cannot_delete_in), and their reports
  -- that went with an organization they created when it was deleted: they were live then, so deleting
  -- it frees nothing. (op_delete_organization gives them its own time.) The organization's quotas count its
  -- live reports ("scope").
  select t.bytes into v_bytes from threatlint_private.report_totals(p_org, v_id) t;
  select count(*), coalesce(sum(t.bytes), 0), coalesce(sum(t.finding_count), 0)
    into v_owner_reports, v_owner_bytes, v_owner_findings
    from public.threatlint_reports r
      join threatlint_private.organizations o on o.id = r.org_id
      cross join lateral threatlint_private.report_totals(r.org_id, r.id) t
    where r.owner_github_id = p_actor and not (r.org_id = p_org and r.id = v_id)
      and case when r.deleted_at is null
        then not threatlint_private.cannot_delete_in(p_actor, r.org_id)
        else o.created_by = p_actor
          and r.deleted_at = (extract(epoch from o.deleted_at) * 1000)::bigint
      end;
  select count(*), coalesce(sum(t.bytes), 0), coalesce(sum(t.finding_count), 0)
    into v_scope_reports, v_scope_bytes, v_scope_findings
    from public.threatlint_reports r
      cross join lateral threatlint_private.report_totals(r.org_id, r.id) t
    where r.org_id = p_org and r.deleted_at is null and r.id <> v_id;
  v_minor := v_held and v_count <= v_old_findings and v_bytes - v_old_bytes <= 65536;
  if v_minor then
    v_slack_owner := floor(v_owner_bytes_quota / 16);
    v_slack_scope := floor(v_scope_bytes_quota / 16);
  end if;
  v_grows := not v_held or v_bytes > v_old_bytes;
  v_adds := not v_held or v_count > v_old_findings;
  if not v_held and v_owner_reports + 1 > v_owner_quota then
    perform threatlint_private.refuse('library_quota_exceeded:ownerReports',
      'Not published: you already keep ' || v_owner_reports
        || ' reports across your organizations, the most one person may keep. '
        || c_owner_remedy);
  end if;
  -- The bound on the rows the person owns, live and deleted, of every version.
  if not v_held and v_owner_rows + 1 > v_owner_rows_quota then
    perform threatlint_private.refuse('library_quota_exceeded:ownerRows',
      'Not published: the library already keeps ' || v_owner_rows || ' reports of yours, '
        || 'counting deleted ones, the most one person may have. Deleted reports count because the '
        || 'library keeps them so they are never published again.');
  end if;
  if not v_held and v_scope_reports + 1 > v_scope_quota then
    perform threatlint_private.refuse('library_quota_exceeded:scopeReports',
      'Not published: this organization already holds ' || v_scope_reports
        || ' reports, the most it keeps. Ask members to delete reports they no longer need.');
  end if;
  if v_grows and v_owner_bytes + v_bytes > v_owner_bytes_quota + v_slack_owner then
    perform threatlint_private.refuse('library_quota_exceeded:ownerBytes',
      'Not published: its files and findings (' || threatlint_private.size_text(v_bytes)
        || ') would take your reports past the ' || threatlint_private.size_text(v_owner_bytes_quota)
        || ' one person may keep. ' || c_owner_remedy);
  end if;
  if v_grows and v_scope_bytes + v_bytes > v_scope_bytes_quota + v_slack_scope then
    perform threatlint_private.refuse('library_quota_exceeded:scopeBytes',
      'Not published: its files and findings (' || threatlint_private.size_text(v_bytes)
        || ') would take this organization past the '
        || threatlint_private.size_text(v_scope_bytes_quota)
        || ' it keeps. Ask members to delete reports they no longer need.');
  end if;
  if v_adds and v_owner_findings + v_count > c_owner_findings then
    perform threatlint_private.refuse('library_quota_exceeded:ownerFindings',
      'Not published: its ' || v_count || ' findings would take your reports past the '
        || c_owner_findings || ' findings one person may keep. '
        || c_owner_remedy);
  end if;
  if v_adds and v_scope_findings + v_count > c_scope_findings then
    perform threatlint_private.refuse('library_quota_exceeded:scopeFindings',
      'Not published: its ' || v_count || ' findings would take this organization past the '
        || c_scope_findings || ' findings it keeps. Ask members to delete reports they no longer need.');
  end if;

  -- The quotas above count current versions; what every version keeps has bounds of its own, as
  -- nothing published is ever deleted and an earlier version's rows count toward no quota above.
  -- A version not published before adds its row, its texts and its file and finding rows, with or
  -- without findings: the person's finding and file rows of every version, live and deleted, now
  -- this version's too, stay within person_history_rows (settings; ownerRows), and the texts of
  -- every version and of its findings within ten times the person's byte quota (ownerRows), exactly,
  -- under the person's publish lock. The texts of every version of the organization's reports and
  -- of their findings stay within ten times its byte quota (scopeRows), approximately, as its other
  -- quotas; and one person's share of it, the texts of every version of their reports there, live
  -- and deleted, and of their findings, within twice its byte quota (a fifth; scopeRows too),
  -- exactly, under their publish lock. Nothing frees either (a deleted report's versions stay, and so
  -- do a removed member's), so the share keeps any one member from taking what the organization
  -- keeps and stopping every other member publishing there. A version published before adds
  -- nothing: it was counted when it was first published.
  -- These bounds measure what is stored: every text and jsonb column of each version's row and of
  -- its findings' rows at its stored size (pg_column_size, compressed or not), so a publish never
  -- reads or converts every version's texts. The person's earlier versions were measured before the
  -- organization's row was locked (above), this version is measured here, and the organization's
  -- versions, this one included, last, once the person's bounds pass. The quotas above measure the
  -- current version as library-model.cjs does (report_totals).
  if not v_republished then
    if v_owner_finding_rows + v_count + v_owner_file_rows + cardinality(v_declared)
        > v_owner_finding_rows_quota then
      perform threatlint_private.refuse('library_quota_exceeded:ownerRows',
        'Not published: the library would keep '
          || (v_owner_finding_rows + v_count + v_owner_file_rows + cardinality(v_declared))
          || ' findings and files of yours, counting those of earlier versions and of reports you '
          || 'deleted, past the most one person may have, as the library keeps every version it was '
          || 'given.');
    end if;
    select coalesce(sum(pg_column_size(f.org_id) + pg_column_size(f.report_id)
          + pg_column_size(f.version) + pg_column_size(f.finding_id) + pg_column_size(f.title)
          + pg_column_size(f.severity) + pg_column_size(f.confidence)
          + pg_column_size(f.disposition) + pg_column_size(f.rule) + pg_column_size(f.cwe)
          + pg_column_size(f.scanner) + coalesce(pg_column_size(f.location), 0)
          + pg_column_size(f.fingerprint) + pg_column_size(f.body) + pg_column_size(f.evidence)), 0)
      into v_new_bytes
      from public.threatlint_findings f
      where f.org_id = p_org and f.report_id = v_id and f.version = v_version;
    select v_new_bytes + pg_column_size(v.org_id) + pg_column_size(v.report_id)
        + pg_column_size(v.version) + pg_column_size(v.origin) + pg_column_size(v.agent_id)
        + pg_column_size(v.label) + pg_column_size(v.title) + pg_column_size(v.source_kind)
        + pg_column_size(v.source_label) + pg_column_size(v.workspace)
        + pg_column_size(v.summary) + pg_column_size(v.quality)
        + pg_column_size(v.conversion_note) + coalesce(pg_column_size(v.upload), 0)
        + coalesce(pg_column_size(v.local), 0)
      into v_new_bytes
      from public.threatlint_report_versions v
      where v.org_id = p_org and v.report_id = v_id and v.version = v_version;
    v_owner_history_bytes := v_owner_history_bytes + v_owner_version_bytes + v_new_bytes;
    if v_owner_history_bytes > 10 * v_owner_bytes_quota then
      perform threatlint_private.refuse('library_quota_exceeded:ownerRows',
        'Not published: the texts and findings of every version of your reports, deleted ones '
          || 'included, would take ' || threatlint_private.size_text(v_owner_history_bytes)
          || ', past the ' || threatlint_private.size_text(10 * v_owner_bytes_quota)
          || ' one person may keep, as the library keeps every version it was given.');
    end if;
    v_share_history_bytes := v_share_history_bytes + v_share_version_bytes + v_new_bytes;
    if v_share_history_bytes > 2 * v_scope_bytes_quota then
      perform threatlint_private.refuse('library_quota_exceeded:scopeRows',
        'Not published: the texts and findings of every version of your reports in this '
          || 'organization, deleted ones included, would take '
          || threatlint_private.size_text(v_share_history_bytes) || ', past the '
          || threatlint_private.size_text(2 * v_scope_bytes_quota)
          || ' one member may keep there (a fifth of what it keeps), as the library keeps every '
          || 'version it was given.');
    end if;
    select coalesce(sum(pg_column_size(f.org_id) + pg_column_size(f.report_id)
          + pg_column_size(f.version) + pg_column_size(f.finding_id) + pg_column_size(f.title)
          + pg_column_size(f.severity) + pg_column_size(f.confidence)
          + pg_column_size(f.disposition) + pg_column_size(f.rule) + pg_column_size(f.cwe)
          + pg_column_size(f.scanner) + coalesce(pg_column_size(f.location), 0)
          + pg_column_size(f.fingerprint) + pg_column_size(f.body) + pg_column_size(f.evidence)), 0)
      into v_scope_history_bytes
      from public.threatlint_findings f
      where f.org_id = p_org;
    select coalesce(sum(pg_column_size(v.org_id) + pg_column_size(v.report_id)
          + pg_column_size(v.version) + pg_column_size(v.origin) + pg_column_size(v.agent_id)
          + pg_column_size(v.label) + pg_column_size(v.title) + pg_column_size(v.source_kind)
          + pg_column_size(v.source_label) + pg_column_size(v.workspace)
          + pg_column_size(v.summary) + pg_column_size(v.quality)
          + pg_column_size(v.conversion_note) + coalesce(pg_column_size(v.upload), 0)
          + coalesce(pg_column_size(v.local), 0)), 0)
      into v_scope_version_bytes
      from public.threatlint_report_versions v
      where v.org_id = p_org;
    v_scope_history_bytes := v_scope_history_bytes + v_scope_version_bytes;
    if v_scope_history_bytes > 10 * v_scope_bytes_quota then
      perform threatlint_private.refuse('library_quota_exceeded:scopeRows',
        'Not published: the texts and findings of every version of this organization''s reports, '
          || 'deleted ones included, would take ' || threatlint_private.size_text(v_scope_history_bytes)
          || ', past the ' || threatlint_private.size_text(10 * v_scope_bytes_quota)
          || ' it may keep, as the library keeps every version it was given.');
    end if;
  end if;

  perform threatlint_private.log_event(
    p_actor, p_org, 'report_published', p_report => v_id, p_count => v_count
  );
  perform threatlint_private.record_change(p_org, 'library');
  return jsonb_build_object(
    'status', 'published',
    'id', v_id,
    'version', v_version,
    'previous_version', case when v_held then v_existing.version end
  );
end
$$;

-- Deletes report p_id of p_org: the row stays as a tombstone (deleted_at, deleted_by), so no
-- Workbench publishes it again, and nothing else changes: every version's texts, findings and file
-- rows stay as they were published, and so does the time of its last publish (updated_at), as nothing
-- is deleted. (0001 cleared the label, source label, workspace and agent, and removed the findings,
-- summary and other texts.) A deleted report is answered only as a deleted id. The project owner may
-- redact a deleted report's texts (deploy/supabase/README.md, section 8). A report belongs to its
-- organization, so any administrator or analyst there deletes it, whoever published it, and a viewer
-- deletes none, their own included (forbidden); so does nobody who left or was removed (not_member).
-- Answers {id, version, formats} (the files to remove from the bucket), or null for a report that is
-- missing or already deleted.
create or replace function threatlint_private.op_delete_report(p_actor bigint, p_org text, p_id text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_row public.threatlint_reports%rowtype;
begin
  perform threatlint_private.check_actor(p_actor);
  if threatlint_private.member_role(p_actor, p_org, 'share') not in ('administrator', 'analyst') then
    perform threatlint_private.deny(
      'forbidden', 'only an administrator or an analyst of this organization can delete a report'
    );
  end if;
  if p_id is null or p_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$' then
    return null;
  end if;
  -- The owner's publish of it in progress is waited for, 3 s at most (member_role set lock_timeout).
  select * into v_row from public.threatlint_reports r
    where r.org_id = p_org and r.id = p_id for update;
  if not found or v_row.deleted_at is not null then
    return null;
  end if;
  update public.threatlint_reports r set deleted_at = v_now, deleted_by = p_actor
    where r.org_id = p_org and r.id = p_id;
  perform threatlint_private.log_event(
    p_actor, p_org, 'report_deleted', p_subject => v_row.owner_github_id, p_report => p_id
  );
  perform threatlint_private.record_change(p_org, 'library');
  return jsonb_build_object(
    'id', p_id,
    'version', v_row.version,
    'formats', (select s.formats from threatlint_private.version_summary(p_org, p_id, v_row.version) s)
  );
end
$$;

-- {"<report id>": "<version>" | "deleted"} for every report of the actor in p_org.
create or replace function threatlint_private.op_my_versions(p_actor bigint, p_org text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    select coalesce(
      jsonb_object_agg(r.id, case when r.deleted_at is null then r.version else 'deleted' end),
      '{}'::jsonb
    )
    from public.threatlint_reports r
    where r.org_id = p_org and r.owner_github_id = p_actor
  );
end
$$;

-- Whether another person holds report p_id in p_org, live or deleted. Storage refuses an upload
-- under such an id (may_upload_object counts deleted reports too), so the Workbench asks this to
-- tell another person's id from its own storage cap. Report ids are random UUIDs: the answer tells
-- a member nothing about anyone's reports.
create or replace function threatlint_private.op_id_taken(p_actor bigint, p_org text, p_id text)
returns boolean
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return exists (
    select 1 from public.threatlint_reports r
    where r.org_id = p_org and r.id = p_id and r.owner_github_id <> p_actor
  );
end
$$;

-- The report list of p_org: p = {q, source, agent, agents, mine, limit, offset} as 0003 takes it,
-- filtered and ordered as report-library-pg.cjs list() (newest first, then id), over the current
-- versions of its live reports. Answers {total, items: [row]}; owner_id is the owner's GitHub number
-- (as owner_github_id), owner_name their name or @login.
create or replace function threatlint_private.op_list_reports(p_actor bigint, p_org text, p jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    with args as (
      select lower(coalesce(p ->> 'q', '')) as q,
        coalesce(p ->> 'source', '') as source,
        -- agents (as 0003 has it) lists every stored id of one agent: its current id and its retired
        -- ids. A caller that sends only agent matches that id alone.
        case when jsonb_typeof(p -> 'agents') = 'array'
          then array(select jsonb_array_elements_text(p -> 'agents'))
          else array_remove(array[coalesce(p ->> 'agent', '')], '')
        end as agents,
        coalesce((p ->> 'mine')::boolean, false) as mine,
        least(greatest(coalesce((p ->> 'limit')::numeric, 50), 1), 200)::integer as lim,
        least(greatest(coalesce((p ->> 'offset')::numeric, 0), 0), 1000000)::integer as off
    ), matched as (
      select r.org_id, r.id, r.owner_github_id, r.version, v.origin, v.agent_id, v.label, v.title,
        v.source_kind, v.source_label, v.workspace, v.created_at, v.quality, v.upload, v.local
      from public.threatlint_reports r
        join public.threatlint_report_versions v
          on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
        cross join args a
      where r.org_id = p_org
        and r.deleted_at is null
        and (not a.mine or r.owner_github_id = p_actor)
        and (a.source = '' or v.source_kind = a.source)
        and (cardinality(a.agents) = 0 or v.agent_id = any(a.agents))
        and (a.q = ''
          or strpos(lower(v.title), a.q) > 0
          or strpos(lower(v.label), a.q) > 0
          or strpos(lower(v.workspace), a.q) > 0
          or strpos(lower(v.source_label), a.q) > 0)
    ), page as (
      select m.*
      from matched m
      order by m.created_at desc, m.id collate "C"
      limit (select lim from args) offset (select off from args)
    )
    select jsonb_build_object(
      'total', (select count(*) from matched),
      'items', coalesce((
        select jsonb_agg(jsonb_build_object(
          'id', g.id,
          'owner_id', g.owner_github_id,
          'owner_github_id', g.owner_github_id,
          'owner_login', pe.login,
          'owner_name', coalesce(pe.display_name, '@' || pe.login, ''),
          'origin', g.origin,
          'agent_id', g.agent_id,
          'label', g.label,
          'title', g.title,
          'source_kind', g.source_kind,
          'source_label', g.source_label,
          'workspace', g.workspace,
          'created_at', g.created_at,
          'finding_count', s.finding_count,
          'severity_counts', s.severity_counts,
          'upload', g.upload,
          'local', g.local,
          'quality_status', g.quality ->> 'status',
          'quality_issue_count', jsonb_array_length(case when jsonb_typeof(g.quality -> 'issues') = 'array'
            then g.quality -> 'issues' else '[]'::jsonb end),
          'has_pdf', s.has_pdf,
          'has_docx', s.has_docx,
          'version', g.version,
          'artifacts', s.artifacts
        ) order by g.created_at desc, g.id collate "C")
        from page g
          cross join lateral threatlint_private.version_summary(g.org_id, g.id, g.version) s
          left join threatlint_private.people pe on pe.github_id = g.owner_github_id
      ), '[]'::jsonb)
    )
  );
end
$$;

-- The findings list of p_org: p = {q, severity, disposition, source, report, mine, limit, offset},
-- filtered and ordered as report-library-pg.cjs findings() (severity, newest report, natural finding
-- id), over the current versions of its live reports. Answers {total, items: [row]}; rows carry no
-- body or evidence.
create or replace function threatlint_private.op_list_findings(p_actor bigint, p_org text, p jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    with args as (
      select lower(coalesce(p ->> 'q', '')) as q,
        coalesce(p ->> 'severity', '') as severity,
        coalesce(p ->> 'disposition', '') as disposition,
        coalesce(p ->> 'source', '') as source,
        coalesce(p ->> 'report', '') as report,
        coalesce((p ->> 'mine')::boolean, false) as mine,
        least(greatest(coalesce((p ->> 'limit')::numeric, 50), 1), 200)::integer as lim,
        least(greatest(coalesce((p ->> 'offset')::numeric, 0), 0), 1000000)::integer as off
    ), matched as (
      select f.report_id, f.position, f.finding_id, f.title, f.severity,
        threatlint_private.severity_rank(f.severity) as severity_rank,
        f.confidence, f.disposition, f.unverified, f.rule, f.cwe, f.scanner, f.location,
        f.fingerprint, threatlint_private.finding_id_key(f.finding_id) as id_key,
        v.title as report_title, v.source_kind, v.source_label, v.created_at,
        r.owner_github_id, v.local, v.origin
      from public.threatlint_findings f
        join public.threatlint_reports r
          on r.org_id = f.org_id and r.id = f.report_id and r.version = f.version
        join public.threatlint_report_versions v
          on v.org_id = f.org_id and v.report_id = f.report_id and v.version = f.version
        cross join args a
      where f.org_id = p_org
        and r.deleted_at is null
        and (not a.mine or r.owner_github_id = p_actor)
        and (a.source = '' or v.source_kind = a.source)
        and (a.report = '' or f.report_id = a.report)
        and (a.severity = '' or f.severity = a.severity)
        and case
          when a.disposition = '' then true
          when a.disposition = 'UNVERIFIED' then f.unverified and f.disposition = 'TRUE POSITIVE'
          when a.disposition = 'NONE' then f.disposition = ''
          else f.disposition = a.disposition
        end
        and (a.q = ''
          or strpos(lower(f.finding_id), a.q) > 0
          or strpos(lower(f.title), a.q) > 0
          or strpos(lower(f.rule), a.q) > 0
          or strpos(lower(coalesce(f.location, '')), a.q) > 0
          or strpos(lower(v.title), a.q) > 0)
    ), page as (
      select m.*
      from matched m
      order by m.severity_rank, m.created_at desc, m.id_key collate "C",
        m.finding_id collate "C", m.report_id collate "C", m.position
      limit (select lim from args) offset (select off from args)
    )
    select jsonb_build_object(
      'total', (select count(*) from matched),
      'items', coalesce((
        select jsonb_agg(jsonb_build_object(
          'report_id', g.report_id,
          'position', g.position,
          'finding_id', g.finding_id,
          'title', g.title,
          'severity', g.severity,
          'confidence', g.confidence,
          'disposition', g.disposition,
          'unverified', g.unverified,
          'rule', g.rule,
          'cwe', g.cwe,
          'scanner', g.scanner,
          'location', g.location,
          'fingerprint', g.fingerprint,
          'id', g.report_id,
          'report_title', g.report_title,
          'source_kind', g.source_kind,
          'source_label', g.source_label,
          'created_at', g.created_at,
          'owner_id', g.owner_github_id,
          'owner_github_id', g.owner_github_id,
          'owner_login', pe.login,
          'owner_name', coalesce(pe.display_name, '@' || pe.login, ''),
          'local', g.local,
          'origin', g.origin
        ) order by g.severity_rank, g.created_at desc, g.id_key collate "C",
          g.finding_id collate "C", g.report_id collate "C", g.position)
        from page g left join threatlint_private.people pe on pe.github_id = g.owner_github_id
      ), '[]'::jsonb)
    )
  );
end
$$;

-- The grouped counts of p_org that report-library-pg.cjs facets() reads, for library-model.cjs
-- emptyFacets, addReportFacet and addFindingFacet: {reports: [{source_kind, mine, count}],
-- findings: [{severity, disposition, unverified, mine, count}]}, over the current versions of its
-- live reports.
create or replace function threatlint_private.op_facets(p_actor bigint, p_org text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return jsonb_build_object(
    'reports', coalesce((
      select jsonb_agg(jsonb_build_object(
        'source_kind', g.source_kind, 'mine', g.mine, 'count', g.count
      ) order by g.source_kind, g.mine)
      from (
        select v.source_kind, coalesce(r.owner_github_id = p_actor, false) as mine, count(*) as count
        from public.threatlint_reports r
          join public.threatlint_report_versions v
            on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
        where r.org_id = p_org and r.deleted_at is null
        group by 1, 2
      ) g
    ), '[]'::jsonb),
    'findings', coalesce((
      select jsonb_agg(jsonb_build_object(
        'severity', g.severity, 'disposition', g.disposition, 'unverified', g.unverified,
        'mine', g.mine, 'count', g.count
      ) order by g.severity, g.disposition, g.unverified, g.mine)
      from (
        select f.severity, f.disposition, f.unverified,
          coalesce(r.owner_github_id = p_actor, false) as mine, count(*) as count
        from public.threatlint_findings f
          join public.threatlint_reports r
            on r.org_id = f.org_id and r.id = f.report_id and r.version = f.version
        where f.org_id = p_org and r.deleted_at is null
        group by 1, 2, 3, 4
      ) g
    ), '[]'::jsonb)
  );
end
$$;

-- One live report of p_org: {report: row, findings: [row in position order]} of its current
-- version, or null. The report row carries artifacts, which every download checks; its published_at
-- is its first publish (its earliest version's), and updated_at its last.
create or replace function threatlint_private.op_get_report(p_actor bigint, p_org text, p_id text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    select jsonb_build_object(
      'report', jsonb_build_object(
        'id', r.id,
        'owner_id', r.owner_github_id,
        'owner_github_id', r.owner_github_id,
        'owner_login', pe.login,
        'owner_name', coalesce(pe.display_name, '@' || pe.login, ''),
        'origin', v.origin,
        'agent_id', v.agent_id,
        'label', v.label,
        'title', v.title,
        'source_kind', v.source_kind,
        'source_label', v.source_label,
        'workspace', v.workspace,
        'created_at', v.created_at,
        'finding_count', s.finding_count,
        'severity_counts', s.severity_counts,
        'upload', v.upload,
        'local', v.local,
        'quality', v.quality,
        'quality_status', v.quality ->> 'status',
        'quality_issue_count', jsonb_array_length(case when jsonb_typeof(v.quality -> 'issues') = 'array'
          then v.quality -> 'issues' else '[]'::jsonb end),
        'summary', v.summary,
        'conversion_note', v.conversion_note,
        'has_pdf', s.has_pdf,
        'has_docx', s.has_docx,
        'formats', s.formats,
        'version', r.version,
        'artifacts', s.artifacts,
        'published_at', (
          select min(w.published_at) from public.threatlint_report_versions w
          where w.org_id = r.org_id and w.report_id = r.id
        ),
        'updated_at', r.updated_at
      ),
      'findings', coalesce((
        select jsonb_agg(jsonb_build_object(
          'position', f.position,
          'finding_id', f.finding_id,
          'title', f.title,
          'severity', f.severity,
          'confidence', f.confidence,
          'disposition', f.disposition,
          'unverified', f.unverified,
          'rule', f.rule,
          'cwe', f.cwe,
          'scanner', f.scanner,
          'location', f.location,
          'fingerprint', f.fingerprint,
          'body', f.body,
          'evidence', f.evidence,
          'located', f.located
        ) order by f.position)
        from public.threatlint_findings f
        where f.org_id = r.org_id and f.report_id = r.id and f.version = r.version
      ), '[]'::jsonb)
    )
    from public.threatlint_reports r
      join public.threatlint_report_versions v
        on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
      cross join lateral threatlint_private.version_summary(r.org_id, r.id, r.version) s
      left join threatlint_private.people pe on pe.github_id = r.owner_github_id
    where r.org_id = p_org and r.id = p_id and r.deleted_at is null
  );
end
$$;

-- The names of p_uploader's objects under p_org/ that are no published file (a deleted report, a
-- replaced version, an upload whose publish was refused), uploaded or re-uploaded more than an hour
-- ago so no publish in progress loses its files: at most p_limit (1 to 1000) names, as a list. A
-- re-upload (x-upsert) keeps created_at and moves updated_at, so both are compared.
-- No membership is needed, as the storage policies let an uploader see and delete their own files
-- that are not published: an uploader removed from p_org, or whose organization was deleted, finds
-- their files there too. Only p_uploader's own objects are listed (none without one).
create or replace function threatlint_private.op_stale_objects(
  p_actor bigint,
  p_uploader uuid,
  p_org text,
  p_limit integer
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_names jsonb;
begin
  perform threatlint_private.check_actor(p_actor);
  select coalesce(jsonb_agg(s.name order by s.name collate "C"), '[]'::jsonb) into v_names
  from (
    select o.name
    from storage.objects o
    where o.bucket_id = 'threatlint-reports'
      and starts_with(o.name, p_org || '/')
      and o.owner_id = p_uploader::text
      and greatest(o.created_at, o.updated_at) < now() - interval '1 hour'
      and threatlint_private.object_parts(o.name) is not null
      and not threatlint_private.is_published_object(threatlint_private.object_parts(o.name))
    order by o.name collate "C"
    limit least(greatest(coalesce(p_limit, 1000), 1), 1000)
  ) s;
  return v_names;
end
$$;

-- What a client asks every minute, and before it sends work it kept: {role, suspended, name,
-- minimumClient, changes: {library, members, decisions, trackers, settings, team, work}} for a
-- current accepted member. A number that grew says that group changed (organization_changes). Writes nothing.
create or replace function threatlint_private.op_organization_state(p_actor bigint, p_org text)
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
  return (
    select jsonb_build_object(
      'role', v_role,
      'suspended', o.suspended_at is not null,
      'name', o.name,
      'minimumClient', (select s.minimum_client from threatlint_private.settings s where s.id),
      'changes', (
        select jsonb_object_agg(g.name, coalesce(c.number, 0))
        from unnest(array[
            'library', 'members', 'decisions', 'trackers', 'settings', 'team', 'work'
          ]) as g(name)
          left join threatlint_private.organization_changes c
            on c.org_id = p_org and c.change_group = g.name
      )
    )
    from threatlint_private.organizations o
    where o.id = p_org
  );
end
$$;

-- What the metrics count reports by: {change, reports: [{id, version, agent_id, label, source_kind,
-- workspace, created_at}], next}, the live reports of p_org by id, 5000 a page. next is the id to
-- pass as p_after for the next page, null on the last one. change is the organization's 'library'
-- number: a client that reads several pages starts again when it differs between them.
create or replace function threatlint_private.op_metric_reports(
  p_actor bigint,
  p_org text,
  p_after text
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_page constant integer := 5000;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    select jsonb_build_object(
      'change', coalesce((
        select c.number from threatlint_private.organization_changes c
        where c.org_id = p_org and c.change_group = 'library'
      ), 0),
      'reports', coalesce(jsonb_agg(jsonb_build_object(
        'id', x.id, 'version', x.version, 'agent_id', x.agent_id, 'label', x.label,
        'source_kind', x.source_kind, 'workspace', x.workspace, 'created_at', x.created_at
      ) order by x.n) filter (where x.n <= c_page), '[]'::jsonb),
      'next', case when count(*) > c_page then max(x.id) filter (where x.n = c_page) end
    )
    from (
      select r.id, r.version, v.agent_id, v.label, v.source_kind, v.workspace, v.created_at,
        row_number() over (order by r.id collate "C") as n
      from public.threatlint_reports r
        join public.threatlint_report_versions v
          on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
      where r.org_id = p_org and r.deleted_at is null
        and (p_after is null or r.id collate "C" > p_after)
      order by r.id collate "C"
      limit c_page + 1
    ) x
  );
end
$$;

-- What the metrics count of the findings of versions p_reports = [{id, version}] (1 to 5000 of them,
-- as op_metric_reports names them): {reports: [{id, version, findings: [{finding_id, title, severity,
-- confidence, disposition, rule, cwe, fingerprint, has_evidence}]}], left: [id]}. Whole reports, in
-- the order asked for, until the next one would take the answer past 5000 findings; left names that
-- one and the rest, to ask for again. A version that is no longer the current one of a live report
-- is in neither. No finding's text, and no evidence: has_evidence tests the stored size of the list
-- (an empty one takes 8 bytes at most), which reads no evidence.
create or replace function threatlint_private.op_metric_facts(
  p_actor bigint,
  p_org text,
  p_reports jsonb
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_findings constant bigint := 5000;
  v_total bigint := 0;
  v_count bigint;
  v_full boolean := false;
  v_taken text[] := array[]::text[];
  v_left text[] := array[]::text[];
  v_row record;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  if jsonb_typeof(p_reports) is distinct from 'array'
      or jsonb_array_length(p_reports) not between 1 and 5000
      or exists (
        select 1 from jsonb_array_elements(p_reports) e
        where jsonb_typeof(e) <> 'object' or jsonb_typeof(e -> 'id') is distinct from 'string'
          or jsonb_typeof(e -> 'version') is distinct from 'string'
      ) then
    perform threatlint_private.refuse(
      'invalid', 'name the reports as a list of 1 to 5000 {id, version}'
    );
  end if;
  for v_row in
    select r.id, r.version
      from (
        select e ->> 'id' as id, e ->> 'version' as version, min(x.n) as n
        from jsonb_array_elements(p_reports) with ordinality as x(e, n)
        group by 1, 2
      ) a
        join public.threatlint_reports r
          on r.org_id = p_org and r.id = a.id and r.version = a.version and r.deleted_at is null
      order by a.n
  loop
    if not v_full then
      select count(*) into v_count from public.threatlint_findings f
        where f.org_id = p_org and f.report_id = v_row.id and f.version = v_row.version;
      v_full := v_total + v_count > c_findings;
    end if;
    if v_full then
      v_left := v_left || v_row.id;
    else
      v_total := v_total + v_count;
      v_taken := v_taken || v_row.id;
    end if;
  end loop;
  return jsonb_build_object(
    'reports', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'id', r.id, 'version', r.version, 'findings', f.findings
      ) order by t.n), '[]'::jsonb)
      from unnest(v_taken) with ordinality as t(id, n)
        join public.threatlint_reports r on r.org_id = p_org and r.id = t.id
        cross join lateral (
          select coalesce(jsonb_agg(jsonb_build_object(
            'finding_id', x.finding_id, 'title', x.title, 'severity', x.severity,
            'confidence', x.confidence, 'disposition', x.disposition, 'rule', x.rule, 'cwe', x.cwe,
            'fingerprint', x.fingerprint, 'has_evidence', pg_column_size(x.evidence) > 8
          ) order by x.position), '[]'::jsonb) as findings
          from public.threatlint_findings x
          where x.org_id = p_org and x.report_id = r.id and x.version = r.version
        ) f
    ),
    'left', to_jsonb(v_left)
  );
end
$$;

-- ── Desktop RPCs (public.threatlint_*, EXECUTE for authenticated) ────────────
--
-- The actor is the caller's GitHub number (threatlint_private.desktop_actor: not_signed_in without
-- one). Arguments are named, as PostgREST calls them.

-- Runs op_sync_person with the caller's GitHub claims and answers the sync answer.
create or replace function public.threatlint_sync_me()
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
declare
  v_claims record;
begin
  select * into v_claims from threatlint_private.caller_github_claims() c limit 1;
  if not found or v_claims.github_id is null then
    perform threatlint_private.deny('not_signed_in', 'sign in to Threatlint with GitHub');
  end if;
  return threatlint_private.op_sync_person(
    v_claims.github_id, auth.uid(), v_claims.login, v_claims.display_name, v_claims.fresh_at
  );
end
$$;

create or replace function public.threatlint_create_organization(p_name text, p_request uuid)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_create_organization(
    threatlint_private.desktop_actor(), p_name, p_request
  )
$$;

create or replace function public.threatlint_accept_organization(p_org text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_accept_organization(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_decline_organization(p_org text)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_decline_organization(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_open_organization(p_org text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_open_organization(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_leave_organization(p_org text)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_leave_organization(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_delete_organization(p_org text)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_delete_organization(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_members(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_members(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_add_member(
  p_org text,
  p_github_id bigint,
  p_login text,
  p_name text,
  p_role text
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_add_member(
    threatlint_private.desktop_actor(), p_org, p_github_id, p_login, p_name, p_role,
    'github_account'
  )
$$;

create or replace function public.threatlint_invite(p_org text, p_login text, p_role text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_invite(threatlint_private.desktop_actor(), p_org, p_login, p_role)
$$;

create or replace function public.threatlint_revoke_invitation(p_org text, p_invitation uuid)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_revoke_invitation(
    threatlint_private.desktop_actor(), p_org, p_invitation
  )
$$;

create or replace function public.threatlint_set_role(p_org text, p_github_id bigint, p_role text)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_set_role(
    threatlint_private.desktop_actor(), p_org, p_github_id, p_role
  )
$$;

create or replace function public.threatlint_remove_member(p_org text, p_github_id bigint)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_remove_member(threatlint_private.desktop_actor(), p_org, p_github_id)
$$;

create or replace function public.threatlint_publish_report(
  p_org text,
  p_report jsonb,
  p_findings jsonb
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_publish_report(
    threatlint_private.desktop_actor(), auth.uid(), p_org, p_report, p_findings
  )
$$;

create or replace function public.threatlint_delete_report(p_org text, p_id text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_delete_report(threatlint_private.desktop_actor(), p_org, p_id)
$$;

create or replace function public.threatlint_my_versions(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_my_versions(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_id_taken(p_org text, p_id text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_id_taken(threatlint_private.desktop_actor(), p_org, p_id)
$$;

create or replace function public.threatlint_list_reports(p_org text, p jsonb default '{}'::jsonb)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_list_reports(threatlint_private.desktop_actor(), p_org, p)
$$;

create or replace function public.threatlint_list_findings(p_org text, p jsonb default '{}'::jsonb)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_list_findings(threatlint_private.desktop_actor(), p_org, p)
$$;

create or replace function public.threatlint_facets(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_facets(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_get_report(p_org text, p_id text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_get_report(threatlint_private.desktop_actor(), p_org, p_id)
$$;

create or replace function public.threatlint_stale_objects(p_org text, p_limit integer default 1000)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_stale_objects(
    threatlint_private.desktop_actor(), auth.uid(), p_org, p_limit
  )
$$;

create or replace function public.threatlint_organization_state(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_organization_state(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_metric_reports(p_org text, p_after text default null)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_metric_reports(threatlint_private.desktop_actor(), p_org, p_after)
$$;

create or replace function public.threatlint_metric_facts(p_org text, p_reports jsonb)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_metric_facts(threatlint_private.desktop_actor(), p_org, p_reports)
$$;

-- ── Gateway RPCs (public.threatlint_gw_*, EXECUTE for threatlint_gateway) ────
--
-- The actor is the verified GitHub number the gateway passes (threatlint_private.gw_actor:
-- forbidden unless the session user is a member of threatlint_gateway, not_signed_in for a number
-- that is not positive). Each does exactly what its desktop twin does.

-- The gateway passes the current login from GitHub's API, and the time the person last signed in
-- with GitHub as p_fresh_at. No email.
create or replace function public.threatlint_gw_sync_person(
  p_actor bigint,
  p_login text,
  p_name text,
  p_fresh_at timestamptz
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_sync_person(
    threatlint_private.gw_actor(p_actor), null, p_login, p_name, p_fresh_at
  )
$$;

create or replace function public.threatlint_gw_create_organization(
  p_actor bigint,
  p_name text,
  p_request uuid
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_create_organization(
    threatlint_private.gw_actor(p_actor), p_name, p_request
  )
$$;

create or replace function public.threatlint_gw_accept_organization(p_actor bigint, p_org text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_accept_organization(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_decline_organization(p_actor bigint, p_org text)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_decline_organization(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_open_organization(p_actor bigint, p_org text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_open_organization(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_leave_organization(p_actor bigint, p_org text)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_leave_organization(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_delete_organization(p_actor bigint, p_org text)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_delete_organization(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_members(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_members(threatlint_private.gw_actor(p_actor), p_org)
$$;

-- p_via 'email_invitation' with p_invited_at, the time the emailed invitation was made (0002's
-- threatlint_invitations.created_at), when the person accepted its link and signed in with GitHub.
create or replace function public.threatlint_gw_add_member(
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
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_add_member(
    threatlint_private.gw_actor(p_actor), p_org, p_github_id, p_login, p_name, p_role, p_via,
    p_invited_at
  )
$$;

create or replace function public.threatlint_gw_invite(
  p_actor bigint,
  p_org text,
  p_login text,
  p_role text
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_invite(threatlint_private.gw_actor(p_actor), p_org, p_login, p_role)
$$;

create or replace function public.threatlint_gw_revoke_invitation(
  p_actor bigint,
  p_org text,
  p_invitation uuid
)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_revoke_invitation(
    threatlint_private.gw_actor(p_actor), p_org, p_invitation
  )
$$;

create or replace function public.threatlint_gw_set_role(
  p_actor bigint,
  p_org text,
  p_github_id bigint,
  p_role text
)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_set_role(
    threatlint_private.gw_actor(p_actor), p_org, p_github_id, p_role
  )
$$;

create or replace function public.threatlint_gw_remove_member(
  p_actor bigint,
  p_org text,
  p_github_id bigint
)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_remove_member(
    threatlint_private.gw_actor(p_actor), p_org, p_github_id
  )
$$;

-- {role, accepted, slug, name, suspended} for a live organization, else null; never a refusal for a
-- non-member.
create or replace function public.threatlint_gw_membership(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_membership(threatlint_private.gw_actor(p_actor), p_org)
$$;

-- {id, slug, name, createdAt, suspended, deleted} by id or slug, else null: the gateway's read-through
-- lookup of organizations.
create or replace function public.threatlint_gw_organization(
  p_id text default null,
  p_slug text default null
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.gw_session();
  return threatlint_private.op_organization(p_id, p_slug);
end
$$;

create or replace function public.threatlint_gw_organization_state(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_organization_state(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_metric_reports(
  p_actor bigint,
  p_org text,
  p_after text default null
)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_metric_reports(threatlint_private.gw_actor(p_actor), p_org, p_after)
$$;

create or replace function public.threatlint_gw_metric_facts(
  p_actor bigint,
  p_org text,
  p_reports jsonb
)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_metric_facts(threatlint_private.gw_actor(p_actor), p_org, p_reports)
$$;

-- ── Row level security of the library tables ─────────────────────────────────

alter table public.threatlint_reports enable row level security;
alter table public.threatlint_report_versions enable row level security;
alter table public.threatlint_report_files enable row level security;
alter table public.threatlint_findings enable row level security;

-- Members read their organizations' rows (reads normally go through the RPCs), and a deleted report
-- (a tombstone: its id, owner, current version and times) only when it is their own, as in 0001.
-- Versions, files and findings are read only of a live report's current version.
drop policy if exists threatlint_reports_select on public.threatlint_reports;
create policy threatlint_reports_select on public.threatlint_reports
  for select to authenticated
  using (
    org_id in (select threatlint_private.my_org_ids())
    and (deleted_at is null or owner_github_id = (select threatlint_private.caller_github_id()))
  );

drop policy if exists threatlint_report_versions_select on public.threatlint_report_versions;
create policy threatlint_report_versions_select on public.threatlint_report_versions
  for select to authenticated
  using (
    org_id in (select threatlint_private.my_org_ids())
    and exists (
      select 1 from public.threatlint_reports r
      where r.org_id = threatlint_report_versions.org_id
        and r.id = threatlint_report_versions.report_id
        and r.version = threatlint_report_versions.version and r.deleted_at is null
    )
  );

drop policy if exists threatlint_report_files_select on public.threatlint_report_files;
create policy threatlint_report_files_select on public.threatlint_report_files
  for select to authenticated
  using (
    org_id in (select threatlint_private.my_org_ids())
    and exists (
      select 1 from public.threatlint_reports r
      where r.org_id = threatlint_report_files.org_id and r.id = threatlint_report_files.report_id
        and r.version = threatlint_report_files.version and r.deleted_at is null
    )
  );

drop policy if exists threatlint_findings_select on public.threatlint_findings;
create policy threatlint_findings_select on public.threatlint_findings
  for select to authenticated
  using (
    org_id in (select threatlint_private.my_org_ids())
    and exists (
      select 1 from public.threatlint_reports r
      where r.org_id = threatlint_findings.org_id and r.id = threatlint_findings.report_id
        and r.version = threatlint_findings.version and r.deleted_at is null
    )
  );

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase grants every new public table and function to anon, authenticated and service_role, and
-- PostgreSQL grants EXECUTE on every new function to PUBLIC. So every grant on this migration's
-- tables, sequences and functions is revoked here, and then granted explicitly. 0002's objects keep
-- their own grants: its tables (public.threatlint_organizations, threatlint_invitations and the
-- others its trigger function threatlint_private.refuse_hard_delete guards) and its functions
-- (public.threatlint_gateway_*, which service_role executes, and threatlint_private.gateway_* and
-- refuse_hard_delete). So does the project owner's optional Before User Created hook,
-- public.threatlint_before_user_created (deploy/supabase/README.md, step 6), which Supabase Auth
-- calls. A public.threatlint_members that a run of 0001 past its own refusal created again loses its
-- grants too: nothing reads it.

do $$
declare
  v_roles text := 'public, anon, authenticated, service_role, threatlint_gateway';
  v_name text;
begin
  for v_name in
    select format('%I.%I(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid))
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where (n.nspname = 'threatlint_private'
        and p.proname not like 'gateway\_%' and p.proname <> 'refuse_hard_delete')
      or (n.nspname = 'public' and p.proname like 'threatlint\_%'
        and p.proname not like 'threatlint\_gateway\_%'
        and p.proname <> 'threatlint_before_user_created')
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  for v_name in
    select format('%I.%I', n.nspname, c.relname)
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('r', 'p', 'v', 'm', 'f')
      and (n.nspname = 'threatlint_private'
        or (n.nspname = 'public' and c.relname like 'threatlint\_%'))
      and not exists (
        select 1 from pg_trigger t
        where t.tgrelid = c.oid
          and t.tgfoid = to_regprocedure('threatlint_private.refuse_hard_delete()')
      )
  loop
    execute format('revoke all on table %s from %s', v_name, v_roles);
  end loop;
  for v_name in
    select format('%I.%I', n.nspname, c.relname)
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind = 'S' and n.nspname = 'threatlint_private'
  loop
    execute format('revoke all on sequence %s from %s', v_name, v_roles);
  end loop;
  execute format('revoke all on schema threatlint_private from %s', v_roles);
end
$$;

grant usage on schema public to threatlint_gateway;

grant select on table public.threatlint_reports, public.threatlint_report_versions,
  public.threatlint_report_files, public.threatlint_findings to authenticated;

-- Postgres checks EXECUTE for a function a policy calls, as the role of the request.
grant execute on function threatlint_private.caller_github_id(),
  threatlint_private.my_org_ids(),
  threatlint_private.may_read_object(text),
  threatlint_private.may_upload_object(text),
  threatlint_private.may_change_object(text),
  threatlint_private.is_pending_object(text)
  to authenticated;

grant execute on function public.threatlint_sync_me(),
  public.threatlint_create_organization(text, uuid),
  public.threatlint_accept_organization(text),
  public.threatlint_decline_organization(text),
  public.threatlint_open_organization(text),
  public.threatlint_leave_organization(text),
  public.threatlint_delete_organization(text),
  public.threatlint_members(text),
  public.threatlint_add_member(text, bigint, text, text, text),
  public.threatlint_invite(text, text, text),
  public.threatlint_revoke_invitation(text, uuid),
  public.threatlint_set_role(text, bigint, text),
  public.threatlint_remove_member(text, bigint),
  public.threatlint_publish_report(text, jsonb, jsonb),
  public.threatlint_delete_report(text, text),
  public.threatlint_my_versions(text),
  public.threatlint_id_taken(text, text),
  public.threatlint_list_reports(text, jsonb),
  public.threatlint_list_findings(text, jsonb),
  public.threatlint_facets(text),
  public.threatlint_get_report(text, text),
  public.threatlint_stale_objects(text, integer),
  public.threatlint_organization_state(text),
  public.threatlint_metric_reports(text, text),
  public.threatlint_metric_facts(text, jsonb)
  to authenticated;

grant execute on function public.threatlint_gw_sync_person(bigint, text, text, timestamptz),
  public.threatlint_gw_create_organization(bigint, text, uuid),
  public.threatlint_gw_accept_organization(bigint, text),
  public.threatlint_gw_decline_organization(bigint, text),
  public.threatlint_gw_open_organization(bigint, text),
  public.threatlint_gw_leave_organization(bigint, text),
  public.threatlint_gw_delete_organization(bigint, text),
  public.threatlint_gw_members(bigint, text),
  public.threatlint_gw_add_member(bigint, text, bigint, text, text, text, text, timestamptz),
  public.threatlint_gw_invite(bigint, text, text, text),
  public.threatlint_gw_revoke_invitation(bigint, text, uuid),
  public.threatlint_gw_set_role(bigint, text, bigint, text),
  public.threatlint_gw_remove_member(bigint, text, bigint),
  public.threatlint_gw_membership(bigint, text),
  public.threatlint_gw_organization(text, text),
  public.threatlint_gw_organization_state(bigint, text),
  public.threatlint_gw_metric_reports(bigint, text, text),
  public.threatlint_gw_metric_facts(bigint, text, jsonb)
  to threatlint_gateway;

-- ── Storage ──────────────────────────────────────────────────────────────────

-- Private, at most 32 MiB a file (library-model.cjs maxArtifactBytes), the three report formats
-- only. Applying the migration again sets these back if they were changed.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('threatlint-reports', 'threatlint-reports', false, 33554432, array[
  'text/markdown',
  'application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
])
on conflict (id) do update
  set public = false,
      file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

-- Four permissive policies (to authenticated) grant what this migration allows in the bucket, and four
-- restrictive ones with the same conditions keep them authoritative: PostgreSQL ORs permissive
-- policies, so another policy of the project without a bucket filter (a common "own files" policy,
-- say) would otherwise reopen the bucket to removed members or let uploads skip the caps. A
-- restrictive policy for anon keeps the bucket closed to requests without a session. (anon has no
-- EXECUTE on the helpers, so its policy names none.) The closing verification asserts that these
-- nine are the only policies on storage.objects that name the bucket.
--
-- * Read: an accepted member reads the published files of their organization, and their own uploads
--   there; anyone signed in reads their own files that are not published (pending, replaced, of a
--   deleted report, or of an organization they left or that was deleted), so they can delete them.
--   The organization test comes first and is evaluated once per statement (my_org_ids), so a scan of
--   the bucket costs a membership lookup per object only in the caller's own organizations. The
--   own-file branch (is_pending_object, which takes no lock) tests the caller's own row itself: a
--   row being inserted (or upserted) with RETURNING is checked against this policy before it is in
--   the table.
-- * Upload: may_upload_object, with owner_id the caller. Storage keeps custom metadata of an object
--   (the x-metadata header, up to 1 MiB) in storage.objects.user_metadata, which no byte cap counts,
--   so where Storage has that column an object must carry none: null, or the {} Storage writes when
--   an upload sends none (Threatlint never does).
-- * Replace (update, upsert or move): the caller's own file that is not published, into a name
--   may_upload_object allows; refused while a publish of the caller is in progress
--   (may_change_object).
-- * Delete: the caller's own file that is not published, likewise. Files of people without a
--   session (gateway uploads) are left to the gateway's sweep.
do $$
declare
  v_bucket text := '''threatlint-reports''';
  v_read text := '(split_part(name, ''/'', 1) in (select threatlint_private.my_org_ids())
        and threatlint_private.may_read_object(name))
      or (owner_id = (select auth.uid())::text and threatlint_private.is_pending_object(name))';
  v_upload text := 'owner_id = (select auth.uid())::text and threatlint_private.may_upload_object(name)';
  v_change text := 'owner_id = (select auth.uid())::text and threatlint_private.may_change_object(name)';
begin
  if exists (
    select 1 from pg_attribute a
    where a.attrelid = 'storage.objects'::regclass and a.attname = 'user_metadata'
      and a.attnum > 0 and not a.attisdropped
  ) then
    v_upload := v_upload || ' and coalesce(user_metadata, ''{}''::jsonb) = ''{}''::jsonb';
  end if;

  drop policy if exists "threatlint: members read organization reports" on storage.objects;
  execute format('create policy "threatlint: members read organization reports" on storage.objects
    for select to authenticated
    using (bucket_id = %1$s and (%2$s))', v_bucket, v_read);
  drop policy if exists "threatlint: writers upload organization reports" on storage.objects;
  execute format('create policy "threatlint: writers upload organization reports" on storage.objects
    for insert to authenticated
    with check (bucket_id = %1$s and %2$s)', v_bucket, v_upload);
  drop policy if exists "threatlint: uploaders replace pending reports" on storage.objects;
  execute format('create policy "threatlint: uploaders replace pending reports" on storage.objects
    for update to authenticated
    using (bucket_id = %1$s and %2$s)
    with check (bucket_id = %1$s and %3$s)', v_bucket, v_change, v_upload);
  drop policy if exists "threatlint: uploaders delete pending reports" on storage.objects;
  execute format('create policy "threatlint: uploaders delete pending reports" on storage.objects
    for delete to authenticated
    using (bucket_id = %1$s and %2$s)', v_bucket, v_change);

  drop policy if exists "threatlint: only these rules read reports" on storage.objects;
  execute format('create policy "threatlint: only these rules read reports" on storage.objects
    as restrictive for select to authenticated
    using (bucket_id is distinct from %1$s or (%2$s))', v_bucket, v_read);
  drop policy if exists "threatlint: only these rules upload reports" on storage.objects;
  execute format('create policy "threatlint: only these rules upload reports" on storage.objects
    as restrictive for insert to authenticated
    with check (bucket_id is distinct from %1$s or (%2$s))', v_bucket, v_upload);
  drop policy if exists "threatlint: only these rules replace reports" on storage.objects;
  execute format('create policy "threatlint: only these rules replace reports" on storage.objects
    as restrictive for update to authenticated
    using (bucket_id is distinct from %1$s or (%2$s))
    with check (bucket_id is distinct from %1$s or (%3$s))', v_bucket, v_change, v_upload);
  drop policy if exists "threatlint: only these rules delete reports" on storage.objects;
  execute format('create policy "threatlint: only these rules delete reports" on storage.objects
    as restrictive for delete to authenticated
    using (bucket_id is distinct from %1$s or (%2$s))', v_bucket, v_change);
  drop policy if exists "threatlint: anon never reaches reports" on storage.objects;
  execute format('create policy "threatlint: anon never reaches reports" on storage.objects
    as restrictive for all to anon
    using (bucket_id is distinct from %1$s)
    with check (bucket_id is distinct from %1$s)', v_bucket);
end
$$;

-- What keeps the counts of the upload caps (count_uploads). A trigger here is Supabase's to allow and
-- an index is not. Creating them holds back other writes of the table until this migration ends, so
-- the count that follows misses nothing.
create or replace trigger threatlint_uploads_added after insert on storage.objects
  referencing new table as new_rows
  for each statement execute function threatlint_private.count_uploads();
create or replace trigger threatlint_uploads_changed after update on storage.objects
  referencing old table as old_rows new table as new_rows
  for each statement execute function threatlint_private.count_uploads();
create or replace trigger threatlint_uploads_removed after delete on storage.objects
  referencing old table as old_rows
  for each statement execute function threatlint_private.count_uploads();
select threatlint_private.recount_uploads();

insert into threatlint_private.schema_version (version) values ('0004')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless the grants, the functions' settings, the no-delete
-- triggers, the foreign keys and the bucket's policies are exactly as above. 0002's functions keep
-- their own settings (search_path '', and its private helpers are not security definer), so the
-- settings are asserted of this migration's functions only: those of threatlint_private other than
-- 0002's gateway_* and refuse_hard_delete, and the public threatlint_* ones other than 0002's
-- threatlint_gateway_* and the owner's hook threatlint_before_user_created (README step 6), which
-- the grant assertions leave out too.

do $$
declare
  v_api text[] := array['anon', 'authenticated', 'service_role', 'threatlint_gateway'];
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array[
    'threatlint_private.schema_version', 'threatlint_private.settings',
    'threatlint_private.organizations', 'threatlint_private.people',
    'threatlint_private.invitations', 'threatlint_private.memberships',
    'threatlint_private.events', 'threatlint_private.organization_changes',
    'threatlint_private.upload_totals', 'threatlint_private.upload_hours',
    'public.threatlint_reports', 'public.threatlint_report_versions',
    'public.threatlint_report_files', 'public.threatlint_findings'
  ]::regclass[];
  v_authenticated oid[] := array[
    'public.threatlint_sync_me()'::regprocedure,
    'public.threatlint_create_organization(text, uuid)'::regprocedure,
    'public.threatlint_accept_organization(text)'::regprocedure,
    'public.threatlint_decline_organization(text)'::regprocedure,
    'public.threatlint_open_organization(text)'::regprocedure,
    'public.threatlint_leave_organization(text)'::regprocedure,
    'public.threatlint_delete_organization(text)'::regprocedure,
    'public.threatlint_members(text)'::regprocedure,
    'public.threatlint_add_member(text, bigint, text, text, text)'::regprocedure,
    'public.threatlint_invite(text, text, text)'::regprocedure,
    'public.threatlint_revoke_invitation(text, uuid)'::regprocedure,
    'public.threatlint_set_role(text, bigint, text)'::regprocedure,
    'public.threatlint_remove_member(text, bigint)'::regprocedure,
    'public.threatlint_publish_report(text, jsonb, jsonb)'::regprocedure,
    'public.threatlint_delete_report(text, text)'::regprocedure,
    'public.threatlint_my_versions(text)'::regprocedure,
    'public.threatlint_id_taken(text, text)'::regprocedure,
    'public.threatlint_list_reports(text, jsonb)'::regprocedure,
    'public.threatlint_list_findings(text, jsonb)'::regprocedure,
    'public.threatlint_facets(text)'::regprocedure,
    'public.threatlint_get_report(text, text)'::regprocedure,
    'public.threatlint_stale_objects(text, integer)'::regprocedure,
    'public.threatlint_organization_state(text)'::regprocedure,
    'public.threatlint_metric_reports(text, text)'::regprocedure,
    'public.threatlint_metric_facts(text, jsonb)'::regprocedure,
    'threatlint_private.caller_github_id()'::regprocedure,
    'threatlint_private.my_org_ids()'::regprocedure,
    'threatlint_private.may_read_object(text)'::regprocedure,
    'threatlint_private.may_upload_object(text)'::regprocedure,
    'threatlint_private.may_change_object(text)'::regprocedure,
    'threatlint_private.is_pending_object(text)'::regprocedure
  ]::oid[];
  v_gateway oid[] := array[
    'public.threatlint_gw_sync_person(bigint, text, text, timestamptz)'::regprocedure,
    'public.threatlint_gw_create_organization(bigint, text, uuid)'::regprocedure,
    'public.threatlint_gw_accept_organization(bigint, text)'::regprocedure,
    'public.threatlint_gw_decline_organization(bigint, text)'::regprocedure,
    'public.threatlint_gw_open_organization(bigint, text)'::regprocedure,
    'public.threatlint_gw_leave_organization(bigint, text)'::regprocedure,
    'public.threatlint_gw_delete_organization(bigint, text)'::regprocedure,
    'public.threatlint_gw_members(bigint, text)'::regprocedure,
    'public.threatlint_gw_add_member(bigint, text, bigint, text, text, text, text, timestamptz)'::regprocedure,
    'public.threatlint_gw_invite(bigint, text, text, text)'::regprocedure,
    'public.threatlint_gw_revoke_invitation(bigint, text, uuid)'::regprocedure,
    'public.threatlint_gw_set_role(bigint, text, bigint, text)'::regprocedure,
    'public.threatlint_gw_remove_member(bigint, text, bigint)'::regprocedure,
    'public.threatlint_gw_membership(bigint, text)'::regprocedure,
    'public.threatlint_gw_organization(text, text)'::regprocedure,
    'public.threatlint_gw_organization_state(bigint, text)'::regprocedure,
    'public.threatlint_gw_metric_reports(bigint, text, text)'::regprocedure,
    'public.threatlint_gw_metric_facts(bigint, text, jsonb)'::regprocedure
  ]::oid[];
begin
  -- The archives are there once 0001's tables were moved (always, as 0002 needs 0001).
  v_tables := v_tables || array(
    select c.oid::regclass from pg_class c
    where c.relnamespace = 'threatlint_private'::regnamespace and c.relkind = 'r'
      and c.relname in ('archive_0001_members', 'archive_0001_reports', 'archive_0001_findings')
  );

  foreach v_role in array v_api loop
    if has_schema_privilege(v_role, 'threatlint_private', 'USAGE') then
      raise exception 'Verification failed: % has USAGE on the schema threatlint_private', v_role;
    end if;
  end loop;

  select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
    into v_bad
    from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace
        or (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_%'
          and p.proname <> 'threatlint_before_user_created'))
      and has_function_privilege('anon', p.oid, 'EXECUTE');
  if v_bad is not null then
    raise exception 'Verification failed: anon can execute %', v_bad;
  end if;

  select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
    into v_bad
    from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace
        or (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_%'
          and p.proname <> 'threatlint_before_user_created'))
      and has_function_privilege('authenticated', p.oid, 'EXECUTE') <> (p.oid = any (v_authenticated));
  if v_bad is not null then
    raise exception 'Verification failed: authenticated must execute exactly the desktop RPCs and the policy helpers; these differ: %', v_bad;
  end if;

  select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
    into v_bad
    from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace
        or (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_%'
          and p.proname <> 'threatlint_before_user_created'))
      and has_function_privilege('threatlint_gateway', p.oid, 'EXECUTE') <> (p.oid = any (v_gateway));
  if v_bad is not null then
    raise exception 'Verification failed: threatlint_gateway must execute exactly the gateway RPCs; these differ: %', v_bad;
  end if;

  -- service_role (the project's secret key) executes 0002's RPCs and nothing of this migration.
  select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
    into v_bad
    from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace
        or (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_%'
          and p.proname <> 'threatlint_before_user_created'))
      and has_function_privilege('service_role', p.oid, 'EXECUTE')
        <> (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gateway\_%');
  if v_bad is not null then
    raise exception 'Verification failed: service_role must execute exactly 0002''s threatlint_gateway_* RPCs; these differ: %', v_bad;
  end if;

  foreach v_role in array v_api loop
    select string_agg(c.oid::regclass::text, ', ' order by c.oid::regclass::text)
      into v_bad
      from pg_class c
      where c.relkind in ('r', 'p', 'v', 'm', 'f')
        and (
          (c.relnamespace = 'public'::regnamespace and c.relname like 'threatlint\_%'
            and (has_table_privilege(
                v_role, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
              )
              or has_any_column_privilege(v_role, c.oid, 'INSERT, UPDATE, REFERENCES')))
          or (c.relnamespace = 'threatlint_private'::regnamespace
            and (has_table_privilege(
                v_role, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
              )
              or has_any_column_privilege(v_role, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
        );
    -- A column grant counts too. The revokes above remove what the migration's role granted; a grant
    -- another role made (one holding a grant option) stays and fails here, naming the table.
    if v_bad is not null then
      raise exception 'Verification failed: % holds a write grant on a threatlint table, or a grant on a table of threatlint_private (a column grant included; revoke it as the role that granted it): %', v_role, v_bad;
    end if;
    select string_agg(c.oid::regclass::text, ', ' order by c.oid::regclass::text)
      into v_bad
      from pg_class c
      where (c.relnamespace = 'threatlint_private'::regnamespace
          or (c.relnamespace = 'public'::regnamespace and c.relname like 'threatlint\_%'))
        -- has_sequence_privilege raises for any other relation, so it is reached only for one.
        and case when c.relkind = 'S'
          then has_sequence_privilege(v_role, c.oid, 'USAGE, SELECT, UPDATE') else false end;
    if v_bad is not null then
      raise exception 'Verification failed: % holds a grant on the sequence %', v_role, v_bad;
    end if;
  end loop;

  -- Every function of this migration is security definer with search_path pg_catalog, pg_temp:
  -- with an empty search_path the session's temporary schema is searched first for type names, so a
  -- caller could shadow a type with a temporary domain whose check runs their code as the owner.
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

  -- Every table of this migration, and the archives: row level security on, and a trigger refusing
  -- DELETE (before, each row) and one refusing TRUNCATE (before, each statement); the audit trail and
  -- what the published versions say, their texts, findings and files, also refuse UPDATE. Each fires
  -- always (tgenabled 'A'), also with session_replication_role = replica, as does the
  -- last-administrator backstop.
  -- (pg_trigger.tgtype: 1 row, 2 before, 4 insert, 8 delete, 16 update, 32 truncate.)
  select string_agg(t::text, ', ' order by t::text)
    into v_bad
    from unnest(v_tables) t
    where not (select c.relrowsecurity from pg_class c where c.oid = t)
      or not exists (
        select 1 from pg_trigger g
        where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
          and g.tgtype::integer & (1 | 2 | 8) = (1 | 2 | 8)
      )
      or not exists (
        select 1 from pg_trigger g
        where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
          and g.tgtype::integer & (2 | 32) = (2 | 32)
      );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack row level security or a trigger refusing DELETE and TRUNCATE that fires always: %', v_bad;
  end if;
  select string_agg(t::text, ', ' order by t::text)
    into v_bad
    from unnest(array[
      'threatlint_private.events', 'public.threatlint_report_versions', 'public.threatlint_findings',
      'public.threatlint_report_files'
    ]::regclass[]) t
    where not exists (
      select 1 from pg_trigger g
      where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
        and g.tgtype::integer & (1 | 2 | 16) = (1 | 2 | 16)
    );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack their trigger refusing UPDATE that fires always: %', v_bad;
  end if;
  if not exists (
    select 1 from pg_trigger g
    where g.tgrelid = 'threatlint_private.memberships'::regclass
      and g.tgfoid = 'threatlint_private.keep_an_administrator()'::regprocedure
      and g.tgenabled = 'A'
  ) then
    raise exception 'Verification failed: threatlint_private.memberships lacks its last-administrator trigger that fires always';
  end if;

  -- The counts of the upload caps are kept by three triggers on storage.objects.
  if (select count(*) from pg_trigger g
      where g.tgrelid = 'storage.objects'::regclass and g.tgenabled <> 'D'
        and g.tgfoid = 'threatlint_private.count_uploads()'::regprocedure) <> 3 then
    raise exception 'Verification failed: storage.objects lacks a trigger that counts uploads';
  end if;

  -- No foreign key of these tables cascades (a delete or an update of the row it names).
  select string_agg(format('%s on %s', c.conname, c.conrelid::regclass), ', ' order by c.conname)
    into v_bad
    from pg_constraint c
    where c.contype = 'f' and c.conrelid = any (v_tables)
      and (c.confdeltype = 'c' or c.confupdtype = 'c');
  if v_bad is not null then
    raise exception 'Verification failed: these foreign keys cascade: %', v_bad;
  end if;

  -- The storage policies that name the bucket are exactly this migration's nine (four of them and
  -- the anon one restrictive), so no other policy reopens it.
  select string_agg(format('%s (%s)', p.policyname, p.permissive), ', ' order by p.policyname)
    into v_bad
    from pg_policies p
    where p.schemaname = 'storage' and p.tablename = 'objects'
      and (strpos(coalesce(p.qual, ''), 'threatlint-reports') > 0
        or strpos(coalesce(p.with_check, ''), 'threatlint-reports') > 0)
      and (p.policyname, p.permissive) not in (
        ('threatlint: members read organization reports', 'PERMISSIVE'),
        ('threatlint: writers upload organization reports', 'PERMISSIVE'),
        ('threatlint: uploaders replace pending reports', 'PERMISSIVE'),
        ('threatlint: uploaders delete pending reports', 'PERMISSIVE'),
        ('threatlint: only these rules read reports', 'RESTRICTIVE'),
        ('threatlint: only these rules upload reports', 'RESTRICTIVE'),
        ('threatlint: only these rules replace reports', 'RESTRICTIVE'),
        ('threatlint: only these rules delete reports', 'RESTRICTIVE'),
        ('threatlint: anon never reaches reports', 'RESTRICTIVE')
      );
  if v_bad is not null then
    raise exception 'Verification failed: other storage policies name the bucket threatlint-reports: %', v_bad;
  end if;
  if (select count(*) from pg_policies p
      where p.schemaname = 'storage' and p.tablename = 'objects' and p.permissive = 'RESTRICTIVE'
        and p.policyname in (
          'threatlint: only these rules read reports', 'threatlint: only these rules upload reports',
          'threatlint: only these rules replace reports', 'threatlint: only these rules delete reports',
          'threatlint: anon never reaches reports'
        )) <> 5 then
    raise exception 'Verification failed: the restrictive storage policies of threatlint-reports are missing';
  end if;

  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    select string_agg(format('%I.%I', t.schemaname, t.tablename), ', ')
      into v_bad
      from pg_publication_tables t
      where t.pubname = 'supabase_realtime'
        and (t.schemaname = 'threatlint_private'
          or (t.schemaname = 'public' and t.tablename like 'threatlint\_%'));
    if v_bad is not null then
      raise exception 'Verification failed: % is in the supabase_realtime publication', v_bad;
    end if;
  end if;
end
$$;
