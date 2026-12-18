-- History, encryption, soft delete and the gateway directory for the shared report library of
-- signed-in desktop Workbenches, in a Supabase project (deploy/supabase/README.md). Apply it after
-- 0001_threatlint_shared_library.sql.
--
-- Apply it as the project's postgres role: in the Dashboard SQL editor, or with the Supabase MCP
-- apply_migration (name threatlint_history_encryption_directory). Apply it as one transaction: the
-- SQL editor and apply_migration run a script as one; with psql use
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>, also for large libraries.
--
-- It can be applied again: tables and indexes are created only when missing, the conversions of
-- 0001's tables run once, functions and views are replaced, every trigger and policy is dropped and
-- created again, the grants are applied again, and the storage bucket is set back to private with its
-- limits. Applied again, it never creates a key over encrypted data.
--
-- What it changes:
--
-- * History: a report keeps every version it was published with (threatlint_report_versions), every
--   publish (threatlint_report_publications), and their findings and quality issues. A member keeps
--   every name they had (threatlint_member_name_history).
-- * Encryption: member names, report text and finding text are encrypted in the database with a key
--   in Supabase Vault (threatlint_data_key); look-alike names are found with a keyed hash
--   (threatlint_index_key). Report files in Storage are not encrypted.
-- * Soft delete: nothing is deleted. A deleted report, an older version and a removed member are kept
--   and hidden; every threatlint table refuses DELETE and TRUNCATE. Members read only through the
--   library's functions, which check membership and hide what is deleted or replaced.
-- * Archive: files no live version uses move to the bucket's archive/ folder, which no member reads,
--   instead of being deleted. Files are never overwritten.
-- * Directory: the web gateway records its organizations, their members and invitations here
--   (threatlint_directory_* functions, for the secret key only), with every earlier name, email,
--   role and status kept.
--
-- It deletes no data. The plaintext columns it replaces are dropped only after their encrypted
-- copies are written, and the tables are rewritten so the old values leave the live files. Backups,
-- point-in-time recovery and WAL from before it still hold them until they expire.
--
-- Once it is applied, applying 0001 again changes nothing: 0001's guard makes that run read-only.
--
-- A refusal is raised as SQLSTATE P0001 with the message '<code>: <text>'; a caller who is not a
-- member gets SQLSTATE 42501 'not_member: ...'; a missing or wrong Vault key is SQLSTATE 55000
-- 'library_key_missing: ...' or 'library_key_wrong: ...'.

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
begin
  if to_regclass('storage.objects') is null or to_regprocedure('auth.uid()') is null then
    raise exception 'This migration needs a Supabase project: the auth and storage schemas are missing';
  end if;
  if to_regclass('public.threatlint_reports') is null then
    raise exception 'Apply 0001_threatlint_shared_library.sql first';
  end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role') then
    raise exception 'This migration needs the Supabase API role service_role';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
  if to_regclass('vault.decrypted_secrets') is null
      or to_regprocedure('vault.create_secret(text, text, text, uuid)') is null then
    raise exception 'This migration needs Supabase Vault: enable the supabase_vault extension (Database → Extensions)';
  end if;
  if to_regnamespace('extensions') is null then
    raise exception 'This migration needs the extensions schema of a Supabase project';
  end if;
end
$$;

create extension if not exists pgcrypto with schema extensions;
do $$
begin
  if (
    select n.nspname from pg_extension e join pg_namespace n on n.oid = e.extnamespace
    where e.extname = 'pgcrypto'
  ) is distinct from 'extensions' then
    raise exception 'pgcrypto is installed in another schema; this migration calls extensions.pgp_sym_encrypt';
  end if;
end
$$;

-- No API role needs the private schema, now including service_role (0001's note on USAGE).
revoke all on schema threatlint_private from public, anon, authenticated, service_role;

-- A wait for a table this migration changes ends after 10 s; the data steps themselves may run long.
select set_config('lock_timeout', '10s', true), set_config('statement_timeout', '0', true);

-- ── Keys ─────────────────────────────────────────────────────────────────────
--
-- Two Vault secrets of 32 random bytes (base64): threatlint_data_key encrypts (pgcrypto
-- pgp_sym_encrypt: AES-256 with an integrity check, no compression, a salted SHA-256 S2K, as the
-- passphrase is already a random 256-bit key), threatlint_index_key keys the HMAC-SHA-256 lookups
-- of encrypted values. No person sees or types them. Only data_key() and index_key() read them.

-- One row, written when this migration first creates or adopts the keys. A key that does not open it,
-- or a missing key while it exists, stops every function that needs the key.
create table if not exists threatlint_private.key_check (
  id boolean primary key default true check (id),
  -- seal('threatlint key check', data key)
  sealed bytea not null,
  -- blind('check', 'threatlint key check', index key)
  blind bytea not null
);

-- p_plain encrypted with p_key: a sealed value. Null stays null.
create or replace function threatlint_private.seal(p_plain text, p_key text)
returns bytea
language sql
volatile
strict
set search_path = ''
as $$
  select extensions.pgp_sym_encrypt(
    p_plain, p_key, 'cipher-algo=aes256, compress-algo=0, s2k-mode=1, s2k-digest-algo=sha256'
  )
$$;

-- The text of a sealed value. A wrong key or a changed value raises.
create or replace function threatlint_private.unseal(p_sealed bytea, p_key text)
returns text
language sql
stable
strict
set search_path = ''
as $$
  select extensions.pgp_sym_decrypt(p_sealed, p_key)
$$;

-- The blind index of p_value for p_purpose: equal values give equal bytes, and without the index key
-- nothing about the value can be learned or guessed from them.
create or replace function threatlint_private.blind(p_purpose text, p_value text, p_key text)
returns bytea
language sql
immutable
strict
set search_path = ''
as $$
  select extensions.hmac(p_purpose || ':' || p_value, p_key, 'sha256')
$$;

-- The data key from Vault, checked against key_check.
create or replace function threatlint_private.data_key()
returns text
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_key text;
  v_check bytea;
begin
  select s.decrypted_secret into v_key from vault.decrypted_secrets s
    where s.name = 'threatlint_data_key';
  if v_key is null then
    raise exception using errcode = '55000', message = 'library_key_missing: the library''s '
      || 'encryption key threatlint_data_key is not in Vault; restore it (deploy/supabase/README.md, step 7)';
  end if;
  select k.sealed into v_check from threatlint_private.key_check k;
  if v_check is not null then
    begin
      if extensions.pgp_sym_decrypt(v_check, v_key) is distinct from 'threatlint key check' then
        raise exception 'mismatch';
      end if;
    exception when others then
      raise exception using errcode = '55000', message = 'library_key_wrong: threatlint_data_key '
        || 'in Vault is not the key this library was sealed with; restore it (deploy/supabase/README.md, step 7)';
    end;
  end if;
  return v_key;
end
$$;

-- The index key from Vault, checked against key_check.
create or replace function threatlint_private.index_key()
returns text
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_key text;
  v_check bytea;
begin
  select s.decrypted_secret into v_key from vault.decrypted_secrets s
    where s.name = 'threatlint_index_key';
  if v_key is null then
    raise exception using errcode = '55000', message = 'library_key_missing: the library''s '
      || 'lookup key threatlint_index_key is not in Vault; restore it (deploy/supabase/README.md, step 7)';
  end if;
  select k.blind into v_check from threatlint_private.key_check k;
  if v_check is not null
      and v_check is distinct from threatlint_private.blind('check', 'threatlint key check', v_key) then
    raise exception using errcode = '55000', message = 'library_key_wrong: threatlint_index_key '
      || 'in Vault is not the key this library was sealed with; restore it (deploy/supabase/README.md, step 7)';
  end if;
  return v_key;
end
$$;

-- Creates a missing key only while nothing is sealed yet. Keys the owner restored before the first
-- run (a move to another project) are adopted, and the check row is written with them.
do $$
declare
  v_data text := (
    select s.decrypted_secret from vault.decrypted_secrets s where s.name = 'threatlint_data_key'
  );
  v_index text := (
    select s.decrypted_secret from vault.decrypted_secrets s where s.name = 'threatlint_index_key'
  );
begin
  if exists (select 1 from threatlint_private.key_check) then
    -- Data is sealed already: never create a key over it. A missing or wrong key stops the migration.
    if v_data is null or v_index is null then
      raise exception using message = 'library_key_missing: this library is sealed with Vault keys '
        || 'that are missing. Restore threatlint_data_key and threatlint_index_key '
        || '(deploy/supabase/README.md, step 7, Keys), then apply this migration again';
    end if;
    perform threatlint_private.data_key(), threatlint_private.index_key();
    return;
  end if;
  if v_data is null then
    perform vault.create_secret(
      encode(extensions.gen_random_bytes(32), 'base64'), 'threatlint_data_key',
      'Threatlint team library: encrypts names, email addresses and report text. Deleting it makes them unreadable.'
    );
  end if;
  if v_index is null then
    perform vault.create_secret(
      encode(extensions.gen_random_bytes(32), 'base64'), 'threatlint_index_key',
      'Threatlint team library: keys the lookups of encrypted names and email addresses. Deleting it breaks them.'
    );
  end if;
  insert into threatlint_private.key_check (sealed, blind) values (
    threatlint_private.seal('threatlint key check', threatlint_private.data_key()),
    threatlint_private.blind('check', 'threatlint key check', threatlint_private.index_key())
  );
end
$$;

-- ── Helpers that name no column of this migration ────────────────────────────

-- p_name when it is a member display name: one trimmed line of 1 to 80 characters without control,
-- bidi or invisible format characters (0001's CHECK, now that the name is sealed, with the C1
-- controls U+0080 to U+009F named explicitly: the members of [[:cntrl:]] depend on the database's
-- locale). Otherwise a library_invalid_member refusal.
create or replace function threatlint_private.valid_display_name(p_name text)
returns text
language plpgsql
stable
set search_path = ''
as $$
begin
  if p_name is null
      or char_length(p_name) not between 1 and 80
      or p_name <> btrim(p_name)
      or p_name ~ '[[:cntrl:]\u0080-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]' then
    perform threatlint_private.refuse('library_invalid_member',
      'a display name is one line of 1 to 80 characters, without spaces at either end and without '
        || 'control, bidi or invisible characters');
  end if;
  return p_name;
end
$$;

-- The order of a severity, most severe first (0001's severity_rank column).
create or replace function threatlint_private.severity_rank(p_severity text)
returns integer
language sql
immutable
strict
set search_path = ''
as $$
  select array_position(
    array['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED']::text[], p_severity
  ) - 1
$$;

-- The archive name of the object p_object under the move plan p_id: archive/<plan id>/<object name>.
create or replace function threatlint_private.archive_name(p_id bigint, p_object text)
returns text
language sql
immutable
strict
set search_path = ''
as $$
  select 'archive/' || p_id::text || '/' || p_object
$$;

-- The trigger that refuses every DELETE and TRUNCATE of a threatlint table.
create or replace function threatlint_private.refuse_delete()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception using errcode = '42501',
    message = 'library_no_delete: the library keeps every row of ' || tg_table_name
      || '; set deleted_at (or purged_at) instead';
end
$$;

-- ── 0001 policies that read columns this migration moves ─────────────────────
--
-- Members now read only through the functions. 0001's storage read policy, which reads
-- threatlint_reports.version, is dropped by the reports conversion right before it drops that column,
-- and created again below: dropping a policy locks storage.objects until commit, so every Storage
-- request of the project would otherwise wait out the whole data conversion.

drop policy if exists threatlint_members_select on public.threatlint_members;
drop policy if exists threatlint_reports_select on public.threatlint_reports;
drop policy if exists threatlint_findings_select on public.threatlint_findings;

-- ── New tables ───────────────────────────────────────────────────────────────
--
-- Library times are epoch milliseconds (bigint), as in 0001; member and directory times are
-- timestamptz. A sealed column is bytea holding threatlint_private.seal(text, data key); its length
-- and pattern rules are checked by the function that writes it. Every foreign key is ON DELETE
-- RESTRICT.

-- One row per distinct content of a report: (report_id, version) determines it, as the version is the
-- SHA-256 of everything the library shows. Findings and quality issues belong to a version.
create table if not exists public.threatlint_report_versions (
  id bigint generated always as identity primary key,
  report_id text not null,
  version text not null check (version ~ '^[0-9a-f]{24}$'),
  agent_id text not null check (agent_id ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
  label text not null default '' check (char_length(label) <= 200),
  title text not null check (char_length(title) between 1 and 500),
  source_kind text not null default 'other' check (
    source_kind in ('agent-review', 'scan-import', 'scanner-review', 'mcp-client-review', 'other')
  ),
  -- Sealed text, at most 200 characters.
  source_label bytea not null,
  -- Sealed text, at most 200 characters.
  workspace bytea not null,
  created_at bigint not null check (created_at between 0 and 253402300799999),
  -- Sealed text, at most 8000 characters.
  summary bytea not null,
  quality_status text not null default 'unknown' check (char_length(quality_status) between 1 and 40),
  -- Sealed text ('' when none), at most 2000 characters.
  quality_note bytea not null,
  -- Sealed text, at most 2000 characters.
  conversion_note bytea not null,
  -- Sealed jsonb text (an object of at most 64 KiB), or null.
  upload bytea,
  -- Sealed jsonb text (an object of at most 1 KiB), or null.
  local bytea,
  has_pdf boolean not null default false,
  has_docx boolean not null default false,
  constraint threatlint_report_versions_report_fkey foreign key (report_id)
    references public.threatlint_reports (id) on delete restrict,
  constraint threatlint_report_versions_version_key unique (report_id, version)
);

-- One row per publish: which version, from which installation, what it counted, and when.
create table if not exists public.threatlint_report_publications (
  -- By default: the publish of a new report allocates it before it inserts the report.
  id bigint generated by default as identity primary key,
  version_id bigint not null,
  -- The publishing Workbench installation (lowercase UUID).
  origin text not null check (
    origin ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  ),
  -- What this publish counted against the byte quotas: its files plus its report and finding JSON,
  -- measured then (the files may be archived later).
  bytes bigint not null default 0 check (bytes >= 0),
  published_at bigint not null,
  constraint threatlint_report_publications_version_fkey foreign key (version_id)
    references public.threatlint_report_versions (id) on delete restrict
);
create index if not exists threatlint_report_publications_version_idx
  on public.threatlint_report_publications (version_id);
create index if not exists threatlint_report_publications_published_idx
  on public.threatlint_report_publications (published_at);

-- A version's quality issues, in order (0001's quality.issues).
create table if not exists public.threatlint_quality_issues (
  version_id bigint not null,
  -- threatlint_publish_report accepts at most 200.
  position integer not null check (position >= 0),
  -- Sealed text, at most 1000 characters.
  detail bytea not null,
  constraint threatlint_quality_issues_pkey primary key (version_id, position),
  constraint threatlint_quality_issues_version_fkey foreign key (version_id)
    references public.threatlint_report_versions (id) on delete restrict
);

-- The gateway directory: written only by the threatlint_directory_* functions.

-- A person as the gateway's identity provider knows them. Earlier contact values are in
-- threatlint_identity_history.
create table if not exists public.threatlint_identities (
  id bigint generated always as identity primary key,
  -- The identity provider's issuer, as the gateway records it (https://<tenant>/).
  issuer text not null check (char_length(issuer) between 1 and 300 and issuer !~ '[[:cntrl:]]'),
  -- Sealed (an enterprise subject can embed an email address).
  subject bytea not null,
  -- blind('subject', subject, index key)
  subject_key bytea not null,
  -- Sealed, at most 254 characters, or null when unknown.
  email bytea,
  -- blind('email', lower(btrim(email)), index key)
  email_key bytea,
  -- Sealed, at most 80 characters, or null when unknown.
  display_name bytea,
  first_seen_at timestamptz not null default now(),
  constraint threatlint_identities_subject_key unique (issuer, subject_key),
  constraint threatlint_identities_email_check check ((email is null) = (email_key is null))
);
create index if not exists threatlint_identities_email_idx
  on public.threatlint_identities (email_key);

-- Contact values an identity had before the gateway recorded new ones.
create table if not exists public.threatlint_identity_history (
  identity_id bigint not null,
  position integer not null check (position >= 0),
  -- Sealed, or null.
  email bytea,
  -- Sealed, or null.
  display_name bytea,
  replaced_at timestamptz not null,
  constraint threatlint_identity_history_pkey primary key (identity_id, position),
  constraint threatlint_identity_history_identity_fkey foreign key (identity_id)
    references public.threatlint_identities (id) on delete restrict
);

create table if not exists public.threatlint_organizations (
  -- The Auth0 organization id.
  id text primary key check (id ~ '^org_[A-Za-z0-9]{1,128}$'),
  -- Sealed (created slugs start with the name). Not unique: the Auth0 id is the key.
  slug bytea not null,
  -- Sealed, 1 to 120 characters.
  name bytea not null,
  -- How the directory first learned of it: created (POST /auth/organizations) or registered
  -- (seeded, discovered, or created before this migration: the gateway's backfill).
  source text not null check (source in ('created', 'registered')),
  recorded_at timestamptz not null default now()
);

-- Slugs and names an organization had before the gateway recorded new ones.
create table if not exists public.threatlint_organization_history (
  organization_id text not null,
  position integer not null check (position >= 0),
  -- Sealed.
  slug bytea not null,
  -- Sealed.
  name bytea not null,
  replaced_at timestamptz not null,
  constraint threatlint_organization_history_pkey primary key (organization_id, position),
  constraint threatlint_organization_history_organization_fkey foreign key (organization_id)
    references public.threatlint_organizations (id) on delete restrict
);

-- One row per membership period: a role change or a removal ends it (deleted_at).
create table if not exists public.threatlint_organization_members (
  id bigint generated always as identity primary key,
  organization_id text not null,
  identity_id bigint not null,
  -- rbac.cjs ROLES
  role text not null check (role in ('administrator', 'analyst', 'viewer')),
  added_at timestamptz not null default now(),
  added_by bigint,
  deleted_at timestamptz,
  deleted_by bigint,
  constraint threatlint_organization_members_organization_fkey foreign key (organization_id)
    references public.threatlint_organizations (id) on delete restrict,
  constraint threatlint_organization_members_identity_fkey foreign key (identity_id)
    references public.threatlint_identities (id) on delete restrict,
  constraint threatlint_organization_members_added_by_fkey foreign key (added_by)
    references public.threatlint_identities (id) on delete restrict,
  constraint threatlint_organization_members_deleted_by_fkey foreign key (deleted_by)
    references public.threatlint_identities (id) on delete restrict,
  constraint threatlint_organization_members_deleted_check check (
    deleted_by is null or deleted_at is not null
  )
);
create unique index if not exists threatlint_organization_members_live_key
  on public.threatlint_organization_members (organization_id, identity_id)
  where deleted_at is null;
create index if not exists threatlint_organization_members_identity_idx
  on public.threatlint_organization_members (identity_id);

-- An invitation's facts that never change; its status history is threatlint_invitation_events.
create table if not exists public.threatlint_invitations (
  -- The gateway's id.
  id text primary key check (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'),
  organization_id text not null,
  -- Sealed, at most 254 characters.
  email bytea not null,
  -- blind('email', lower(btrim(email)), index key)
  email_key bytea not null,
  role text not null check (role in ('administrator', 'analyst', 'viewer')),
  invited_by bigint not null,
  constraint threatlint_invitations_organization_fkey foreign key (organization_id)
    references public.threatlint_organizations (id) on delete restrict,
  constraint threatlint_invitations_invited_by_fkey foreign key (invited_by)
    references public.threatlint_identities (id) on delete restrict
);
create index if not exists threatlint_invitations_email_idx
  on public.threatlint_invitations (organization_id, email_key);

-- Every status an invitation had, in order; its status is the latest event's.
create table if not exists public.threatlint_invitation_events (
  invitation_id text not null,
  position integer not null check (position >= 0),
  status text not null check (status in (
    'pending', 'awaiting_approval', 'accepted', 'declined', 'expired', 'revoked', 'send_failed'
  )),
  -- When an open invitation expires: required while pending (each send or resend is a pending
  -- event), allowed while awaiting approval, absent otherwise.
  expires_at timestamptz,
  recorded_at timestamptz not null default now(),
  actor_id bigint,
  constraint threatlint_invitation_events_pkey primary key (invitation_id, position),
  constraint threatlint_invitation_events_invitation_fkey foreign key (invitation_id)
    references public.threatlint_invitations (id) on delete restrict,
  constraint threatlint_invitation_events_actor_fkey foreign key (actor_id)
    references public.threatlint_identities (id) on delete restrict,
  constraint threatlint_invitation_events_expiry_check check (
    case status
      when 'pending' then expires_at is not null
      when 'awaiting_approval' then true
      else expires_at is null
    end
  )
);

-- A planned move of one of a member's objects into the archive (threatlint_archive_plan). The owner
-- and the archive name, archive_name(id, object_name), follow from the row; the move is done when the
-- archive object exists. Rows are never changed.
create table if not exists threatlint_private.archive_moves (
  id bigint generated always as identity primary key,
  -- storage.objects.id of the source, which a move keeps.
  object_id uuid not null,
  object_name text not null check (object_name ~
    '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[A-Za-z0-9][A-Za-z0-9_-]{0,127}/[0-9a-f]{24}/report\.(md|pdf|docx)$'),
  planned_at timestamptz not null default now()
);
create index if not exists archive_moves_object_idx
  on threatlint_private.archive_moves (object_id, planned_at desc);

-- 0001 stored quality as free JSON. A report's quality that the split columns do not rebuild exactly
-- is kept here whole, sealed.
create table if not exists threatlint_private.legacy_report_quality (
  version_id bigint primary key
    references public.threatlint_report_versions (id) on delete restrict,
  quality bytea not null
);

-- 0001 rows whose deleted_by differs from the owner (0001 never writes one; hand-edited data).
create table if not exists threatlint_private.legacy_report_deleters (
  report_id text primary key references public.threatlint_reports (id) on delete restrict,
  deleted_by uuid not null
);

-- ── Members: one row per membership period, the name sealed ──────────────────
--
-- Converts 0001's threatlint_members (user_id primary key, plain display_name and email) once:
-- id (identity, the new key), user_id, display_name (sealed), display_name_key (its blind index:
-- blind('member-name', lower(normalize(name, NFKC)), index key)), added_at, deleted_at (when the
-- project owner ended the membership; null while it is live). The email column goes: the functions
-- read auth.users. Every 0001 email is kept, sealed, in threatlint_private.legacy_member_emails.

do $$
declare
  v_key text := threatlint_private.data_key();
  v_index text := threatlint_private.index_key();
begin
  if not exists (
    select 1 from pg_attribute a
    where a.attrelid = 'public.threatlint_members'::regclass and a.attname = 'email'
      and a.attnum > 0 and not a.attisdropped
  ) then
    return;
  end if;
  alter table public.threatlint_members
    add column id bigint generated always as identity,
    add column display_name_sealed bytea,
    add column display_name_key bytea,
    add column deleted_at timestamptz;
  alter table public.threatlint_members drop constraint threatlint_members_pkey;
  alter table public.threatlint_members
    alter column user_id set not null,
    add constraint threatlint_members_pkey primary key (id);
  update public.threatlint_members m set
    display_name_sealed = threatlint_private.seal(m.display_name, v_key),
    display_name_key = threatlint_private.blind(
      'member-name', lower(normalize(m.display_name, NFKC)), v_index
    );
  create table if not exists threatlint_private.legacy_member_emails (
    member_id bigint primary key references public.threatlint_members (id) on delete restrict,
    email bytea not null
  );
  insert into threatlint_private.legacy_member_emails (member_id, email)
  select m.id, threatlint_private.seal(m.email, v_key) from public.threatlint_members m
  on conflict (member_id) do nothing;
  drop index if exists public.threatlint_members_display_name_key;
  -- Drops threatlint_members_display_name_check and threatlint_members_email_check with them.
  alter table public.threatlint_members drop column display_name, drop column email;
  alter table public.threatlint_members rename column display_name_sealed to display_name;
  alter table public.threatlint_members
    alter column display_name set not null,
    alter column display_name_key set not null;
  -- DROP COLUMN leaves the old values in the table's pages; the rewrite takes them out of the live
  -- files.
  execute 'cluster public.threatlint_members using threatlint_members_pkey';
end
$$;

create unique index if not exists threatlint_members_user_key
  on public.threatlint_members (user_id) where deleted_at is null;
-- No two live members whose names look alike after compatibility folding (Alice, ALICE, fullwidth
-- Alice): 0001's index, now over the blind index.
create unique index if not exists threatlint_members_display_name_key
  on public.threatlint_members (display_name_key) where deleted_at is null;

-- ── Reports: identity, versions and publications ─────────────────────────────
--
-- Converts 0001's threatlint_reports and threatlint_findings once. Each 0001 row, live or deleted,
-- becomes its report's one version and one publication; the report row keeps id, owner_id,
-- published_at (for a report published before this migration the only record of its first publish),
-- deleted_at and current_publication_id (the publication members see). Findings hang off the
-- version: version_id, position, their plain columns, and location, fingerprint, body and evidence
-- sealed; id_key becomes a stored generated column. What 0001 stored and the new tables derive
-- (formats, finding_count, severity_counts, updated_at, deleted_by, the findings' report, owner,
-- time and severity rank) is dropped; a deleter other than the owner is kept in
-- threatlint_private.legacy_report_deleters.

do $$
declare
  v_key text := threatlint_private.data_key();
begin
  if not exists (
    select 1 from pg_attribute a
    where a.attrelid = 'public.threatlint_reports'::regclass and a.attname = 'version'
      and a.attnum > 0 and not a.attisdropped
  ) then
    return;
  end if;
  -- (1) The content of every 0001 row, live or deleted, as its report's one version.
  insert into public.threatlint_report_versions (
    report_id, version, agent_id, label, title, source_kind, source_label, workspace, created_at,
    summary, quality_status, quality_note, conversion_note, upload, local, has_pdf, has_docx
  )
  select r.id, r.version, r.agent_id, r.label, r.title, r.source_kind,
    threatlint_private.seal(r.source_label, v_key), threatlint_private.seal(r.workspace, v_key),
    r.created_at, threatlint_private.seal(r.summary, v_key),
    coalesce(nullif(left(r.quality ->> 'status', 40), ''), 'unknown'),
    threatlint_private.seal(case when jsonb_typeof(r.quality -> 'note') = 'string'
      then r.quality ->> 'note' else '' end, v_key),
    threatlint_private.seal(r.conversion_note, v_key),
    threatlint_private.seal(r.upload::text, v_key), threatlint_private.seal(r.local::text, v_key),
    r.has_pdf, r.has_docx
  from public.threatlint_reports r
  on conflict (report_id, version) do nothing;
  -- (2) Its one publication: the row's origin, bytes and last publish (updated_at).
  insert into public.threatlint_report_publications (version_id, origin, bytes, published_at)
  select v.id, r.origin, r.bytes, r.updated_at
  from public.threatlint_reports r
    join public.threatlint_report_versions v on v.report_id = r.id and v.version = r.version
  where not exists (
    select 1 from public.threatlint_report_publications p where p.version_id = v.id
  );
  -- (3) Its quality issues that are text, in order.
  insert into public.threatlint_quality_issues (version_id, position, detail)
  select v.id, (row_number() over (partition by v.id order by e.ord) - 1)::integer,
    threatlint_private.seal(e.issue #>> '{}', v_key)
  from public.threatlint_reports r
    join public.threatlint_report_versions v on v.report_id = r.id and v.version = r.version
    cross join lateral jsonb_array_elements(case jsonb_typeof(r.quality -> 'issues')
      when 'array' then r.quality -> 'issues' else '[]'::jsonb end) with ordinality as e(issue, ord)
  where jsonb_typeof(e.issue) = 'string'
  on conflict do nothing;
  -- (4) A quality the columns do not rebuild exactly (a long or missing status, issues that are not
  -- text, a note that is not text, other keys) is kept whole. A tombstone's {} is not.
  insert into threatlint_private.legacy_report_quality (version_id, quality)
  select v.id, threatlint_private.seal(r.quality::text, v_key)
  from public.threatlint_reports r
    join public.threatlint_report_versions v on v.report_id = r.id and v.version = r.version
  where r.quality <> '{}'::jsonb and r.quality is distinct from (
    jsonb_build_object(
      'status', coalesce(nullif(left(r.quality ->> 'status', 40), ''), 'unknown'),
      'issues', coalesce((
        select jsonb_agg(e.issue order by e.ord)
        from jsonb_array_elements(case jsonb_typeof(r.quality -> 'issues')
          when 'array' then r.quality -> 'issues' else '[]'::jsonb end) with ordinality as e(issue, ord)
        where jsonb_typeof(e.issue) = 'string'), '[]'::jsonb))
    || case when jsonb_typeof(r.quality -> 'note') = 'string' and r.quality ->> 'note' <> ''
      then jsonb_build_object('note', r.quality -> 'note') else '{}'::jsonb end)
  on conflict do nothing;
  -- (5) The deleter of a 0001 row, where it is not the owner.
  insert into threatlint_private.legacy_report_deleters (report_id, deleted_by)
  select r.id, r.deleted_by from public.threatlint_reports r
  where r.deleted_by is not null and r.deleted_by <> r.owner_id
  on conflict do nothing;
  -- (6) Findings: attached to their report's version, their text sealed.
  alter table public.threatlint_findings
    add column version_id bigint, add column location_sealed bytea,
    add column fingerprint_sealed bytea, add column body_sealed bytea,
    add column evidence_sealed bytea;
  update public.threatlint_findings f set
    version_id = v.id,
    location_sealed = threatlint_private.seal(f.location, v_key),
    fingerprint_sealed = threatlint_private.seal(f.fingerprint, v_key),
    body_sealed = threatlint_private.seal(f.body, v_key),
    evidence_sealed = threatlint_private.seal(f.evidence::text, v_key)
  from public.threatlint_reports r
    join public.threatlint_report_versions v on v.report_id = r.id and v.version = r.version
  where r.id = f.report_id;
  alter table public.threatlint_findings drop constraint threatlint_findings_pkey;
  -- Drops threatlint_findings_report_fkey, the severity rank and evidence checks and the three 0001
  -- indexes with them.
  alter table public.threatlint_findings
    drop column report_id, drop column owner_id, drop column created_at,
    drop column severity_rank, drop column id_key, drop column location, drop column fingerprint,
    drop column body, drop column evidence;
  alter table public.threatlint_findings rename column location_sealed to location;
  alter table public.threatlint_findings rename column fingerprint_sealed to fingerprint;
  alter table public.threatlint_findings rename column body_sealed to body;
  alter table public.threatlint_findings rename column evidence_sealed to evidence;
  -- Every finding had a report (its foreign key), so every one has a version. Adding the stored
  -- column rewrites the table, which also takes the dropped plaintext out of its live files.
  -- Never change finding_id_key's body without rewriting this column.
  alter table public.threatlint_findings
    alter column version_id set not null, alter column fingerprint set not null,
    alter column body set not null, alter column evidence set not null,
    add column id_key text generated always as (threatlint_private.finding_id_key(finding_id)) stored,
    add constraint threatlint_findings_pkey primary key (version_id, position),
    add constraint threatlint_findings_version_fkey foreign key (version_id)
      references public.threatlint_report_versions (id) on delete restrict;
  -- (7) The report row keeps what belongs to the report. 0001's storage read policy reads the
  -- version column dropped below; only now does the migration lock storage.objects (until commit),
  -- once the findings are sealed and rewritten.
  drop policy if exists "threatlint: members read reports" on storage.objects;
  alter table public.threatlint_reports add column current_publication_id bigint;
  update public.threatlint_reports r set current_publication_id = p.id
  from public.threatlint_report_versions v
    join public.threatlint_report_publications p on p.version_id = v.id
  where v.report_id = r.id and v.version = r.version;
  alter table public.threatlint_reports drop constraint threatlint_reports_id_owner_key;
  -- Drops threatlint_reports_formats_check and threatlint_reports_created_idx with their columns.
  alter table public.threatlint_reports
    drop column origin, drop column agent_id, drop column label, drop column title,
    drop column source_kind, drop column source_label, drop column workspace,
    drop column created_at, drop column summary, drop column quality,
    drop column conversion_note, drop column finding_count, drop column severity_counts,
    drop column upload, drop column local, drop column formats, drop column has_pdf,
    drop column has_docx, drop column version, drop column bytes, drop column updated_at,
    drop column deleted_by;
  alter table public.threatlint_reports alter column current_publication_id set not null;
  execute 'cluster public.threatlint_reports using threatlint_reports_pkey';
end
$$;

-- ── Tables that need the converted keys, and the delete actions ──────────────

-- Names a member had before a rename (threatlint_private.rename_member).
create table if not exists public.threatlint_member_name_history (
  member_id bigint not null,
  position integer not null check (position >= 0),
  -- Sealed.
  display_name bytea not null,
  -- When rename_member replaced it.
  replaced_at timestamptz not null,
  constraint threatlint_member_name_history_pkey primary key (member_id, position),
  constraint threatlint_member_name_history_member_fkey foreign key (member_id)
    references public.threatlint_members (id) on delete restrict
);

-- Every member email 0001 kept, sealed (auth.users may change later).
create table if not exists threatlint_private.legacy_member_emails (
  member_id bigint primary key references public.threatlint_members (id) on delete restrict,
  email bytea not null
);

-- Set by the owner's purge (README step 7): the tombstone stops counting toward the member's rows.
alter table public.threatlint_reports add column if not exists purged_at bigint;

-- A threatlint foreign key that cascades or sets on delete becomes RESTRICT: no delete anywhere
-- removes a library row. 0001's two keys to auth.users (members and reports) keep their CASCADE:
-- rewriting them would lock auth.users, and with it every sign-in of the project, until commit. A
-- delete of a user who has a membership or a report still fails, because the cascade's delete is
-- refused by the threatlint_keep_rows trigger (library_no_delete). The current publication is
-- checked at commit, because the publish of a new report inserts the report before its first
-- publication.
do $$
declare
  v record;
begin
  for v in
    select c.conrelid::regclass as tbl, c.conname, pg_get_constraintdef(c.oid) as def
    from pg_constraint c join pg_class t on t.oid = c.conrelid
    where c.contype = 'f' and c.confdeltype in ('c', 'n', 'd')
      and c.confrelid <> 'auth.users'::regclass
      and ((t.relnamespace = 'public'::regnamespace and t.relname like 'threatlint\_%')
        or t.relnamespace = 'threatlint_private'::regnamespace)
  loop
    execute format('alter table %s drop constraint %I', v.tbl, v.conname);
    execute format('alter table %s add constraint %I %s', v.tbl, v.conname,
      regexp_replace(v.def, 'ON DELETE (CASCADE|SET NULL|SET DEFAULT)( \([^)]*\))?', 'ON DELETE RESTRICT'));
  end loop;
  if not exists (
    select 1 from pg_constraint
    where conname = 'threatlint_reports_current_publication_fkey'
      and conrelid = 'public.threatlint_reports'::regclass
  ) then
    alter table public.threatlint_reports add constraint threatlint_reports_current_publication_fkey
      foreign key (current_publication_id) references public.threatlint_report_publications (id)
      on delete restrict deferrable initially deferred;
  end if;
  if not exists (
    select 1 from pg_constraint
    where conname = 'threatlint_reports_purged_check'
      and conrelid = 'public.threatlint_reports'::regclass
  ) then
    alter table public.threatlint_reports add constraint threatlint_reports_purged_check
      check (purged_at is null or deleted_at is not null);
  end if;
end
$$;

-- One report per publication: the current pointer of exactly one report.
create unique index if not exists threatlint_reports_current_key
  on public.threatlint_reports (current_publication_id);

-- ── Private views: the one place that says "live" and "current" ─────────────
--
-- Every read RPC selects only from these views and the members table. New columns are only ever
-- appended, so applying this migration again keeps them valid.

create or replace view threatlint_private.live_reports as
  select r.id, r.owner_id, r.published_at, p.id as publication_id, p.origin, p.bytes,
    p.published_at as updated_at, v.id as version_id, v.version, v.agent_id, v.label, v.title,
    v.source_kind, v.source_label, v.workspace, v.created_at, v.summary, v.quality_status,
    v.quality_note, v.conversion_note, v.upload, v.local, v.has_pdf, v.has_docx
  from public.threatlint_reports r
    join public.threatlint_report_publications p on p.id = r.current_publication_id
    join public.threatlint_report_versions v on v.id = p.version_id
  where r.deleted_at is null;

create or replace view threatlint_private.live_findings as
  select l.id as report_id, l.owner_id, l.title as report_title, l.source_kind, l.source_label,
    l.created_at as report_created_at, l.local, l.origin, f.*
  from threatlint_private.live_reports l
    join public.threatlint_findings f on f.version_id = l.version_id;

-- ── Private helpers ──────────────────────────────────────────────────────────

-- Whether the caller is a member: a signed-in, non-anonymous user with a live membership.
create or replace function threatlint_private.is_member()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) = false
    and exists (
      select 1 from public.threatlint_members m
      where m.user_id = auth.uid() and m.deleted_at is null
    )
$$;

-- Whether the caller may write the storage object p_name: a member writing
-- <own uuid>/<report id>/<version>/report.<md|pdf|docx>, for a report id no other member owns,
-- while their folder holds fewer than 6100 objects and less than 2 GiB + 128 MiB (the owner byte
-- quota of threatlint_publish_report with its minor-update headroom). Both caps count every object
-- under <uid>/, replaced and refused versions too until the member's Workbench moves them into the
-- archive (threatlint_archive_plan); archived objects (archive/…) are not under it.
-- The caps are approximate: concurrent uploads of one member are each checked against the same
-- snapshot, so a burst can pass them by its number of uploads (up to 32 MiB each); further uploads
-- are then refused. (Storage's tables get no lock or trigger of ours.) The storage policies below
-- also refuse custom object metadata, which the byte cap does not count.
create or replace function threatlint_private.may_upload(p_name text)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_objects bigint;
  v_bytes numeric;
begin
  if v_uid is null or not threatlint_private.is_member() then
    return false;
  end if;
  if p_name is null or p_name !~ (
    '^' || v_uid::text || '/[A-Za-z0-9][A-Za-z0-9_-]{0,127}/[0-9a-f]{24}/report\.(md|pdf|docx)$'
  ) then
    return false;
  end if;
  if exists (
    select 1 from public.threatlint_reports r
    where r.id = split_part(p_name, '/', 2) and r.owner_id <> v_uid
  ) then
    return false;
  end if;
  select count(*),
      coalesce(sum(case when o.metadata ->> 'size' ~ '^[0-9]{1,15}$'
        then (o.metadata ->> 'size')::bigint else 0 end), 0)
    into v_objects, v_bytes
    from storage.objects o
    where o.bucket_id = 'threatlint-reports' and starts_with(o.name, v_uid::text || '/');
  return v_objects < 6100 and v_bytes < 2147483648 + 134217728;
end
$$;

-- The display name of p_user_id's live membership, or '' (a removed member reads as '', as a
-- member 0001 deleted did).
create or replace function threatlint_private.member_name(p_user_id uuid, p_key text)
returns text
language sql
stable
set search_path = ''
as $$
  select coalesce((
    select threatlint_private.unseal(m.display_name, p_key)
    from public.threatlint_members m
    where m.user_id = p_user_id and m.deleted_at is null
  ), '')
$$;

-- A version's quality notes as library-model.cjs normalizeQuality produces them: {status, issues}
-- and the note when it is not ''. Its callers pass a version_id taken from live_reports.
create or replace function threatlint_private.version_quality(p_version_id bigint, p_key text)
returns jsonb
language sql
stable
set search_path = ''
as $$
  select jsonb_build_object(
      'status', v.quality_status,
      'issues', coalesce((
        select jsonb_agg(threatlint_private.unseal(q.detail, p_key) order by q.position)
        from public.threatlint_quality_issues q
        where q.version_id = v.id
      ), '[]'::jsonb))
    || case when n.note <> '' then jsonb_build_object('note', n.note) else '{}'::jsonb end
  from public.threatlint_report_versions v
    cross join lateral (select threatlint_private.unseal(v.quality_note, p_key) as note) n
  where v.id = p_version_id
$$;

-- The report list item of a live report (0001's list keys): its counts come from its version's
-- findings and quality issues, its sealed text is opened.
create or replace function threatlint_private.report_item(
  p threatlint_private.live_reports,
  p_key text
)
returns jsonb
language sql
stable
set search_path = ''
as $$
  select jsonb_build_object(
    'id', p.id,
    'owner_id', p.owner_id,
    'owner_name', threatlint_private.member_name(p.owner_id, p_key),
    'origin', p.origin,
    'agent_id', p.agent_id,
    'label', p.label,
    'title', p.title,
    'source_kind', p.source_kind,
    'source_label', threatlint_private.unseal(p.source_label, p_key),
    'workspace', threatlint_private.unseal(p.workspace, p_key),
    'created_at', p.created_at,
    'finding_count', c.total,
    'severity_counts', jsonb_build_object(
      'CRITICAL', c.critical, 'HIGH', c.high, 'MEDIUM', c.medium, 'LOW', c.low, 'INFO', c.info,
      'UNSPECIFIED', c.unspecified),
    'upload', threatlint_private.unseal(p.upload, p_key)::jsonb,
    'local', threatlint_private.unseal(p.local, p_key)::jsonb,
    'quality_status', p.quality_status,
    'quality_issue_count', (
      select count(*) from public.threatlint_quality_issues q where q.version_id = p.version_id
    ),
    'has_pdf', p.has_pdf,
    'has_docx', p.has_docx,
    'version', p.version
  )
  from (
    select count(*) as total,
      count(*) filter (where f.severity = 'CRITICAL') as critical,
      count(*) filter (where f.severity = 'HIGH') as high,
      count(*) filter (where f.severity = 'MEDIUM') as medium,
      count(*) filter (where f.severity = 'LOW') as low,
      count(*) filter (where f.severity = 'INFO') as info,
      count(*) filter (where f.severity = 'UNSPECIFIED') as unspecified
    from public.threatlint_findings f
    where f.version_id = p.version_id
  ) c
$$;

-- The state of p_owner's object p_name, written (uploaded) at p_written. A version row is a
-- threatlint_report_versions row of report <part 2>, owned by p_owner, with version <part 3>. The
-- object is counted when a publication of its version row that has its format (md always, pdf and
-- docx when the version has them) was published after the object was written: that publish found it
-- in place and added its size to the member's quotas, ownerHistory included. (An object is never
-- overwritten, and a move takes it off its name, so the object in place then was this one.)
--   current      a file of the current version of the owner's live report: never archived
--   hidden       counted, and not current (the report is deleted, or the version was replaced):
--                archived at once, readable only while its move is planned
--   waiting      not counted; the report is live, a version row exists, it is not current, and the
--                object was written after the current publication (another computer of the member
--                may be about to publish it)
--   unpublished  any other object no publication counted: a refused or in-flight upload, an upload
--                under a deleted report, or a file of an earlier version uploaded again and not
--                published again. Archived an hour after its upload, while the member's archive of
--                such objects is not full (unpublished_archive_full).
create or replace function threatlint_private.file_state(
  p_owner uuid,
  p_name text,
  p_written timestamptz
)
returns text
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_id text := split_part(p_name, '/', 2);
  v_version text := split_part(p_name, '/', 3);
  v_file text := split_part(p_name, '/', 4);
  v_written bigint := (extract(epoch from coalesce(p_written, now())) * 1000)::bigint;
  v_deleted_at bigint;
  v_current text;
  v_current_at bigint;
begin
  select r.deleted_at, v.version, pub.published_at
    into v_deleted_at, v_current, v_current_at
    from public.threatlint_reports r
      join public.threatlint_report_publications pub on pub.id = r.current_publication_id
      join public.threatlint_report_versions v on v.id = pub.version_id
    where r.id = v_id and r.owner_id = p_owner;
  if not found then
    return 'unpublished';
  end if;
  if v_deleted_at is null and v_current = v_version then
    return 'current';
  end if;
  if exists (
    select 1 from public.threatlint_report_versions v
      join public.threatlint_report_publications pub on pub.version_id = v.id
    where v.report_id = v_id and v.version = v_version
      and pub.published_at > v_written
      and case v_file when 'report.pdf' then v.has_pdf when 'report.docx' then v.has_docx
        else true end
  ) then
    return 'hidden';
  end if;
  if v_deleted_at is null and v_written >= v_current_at and exists (
    select 1 from public.threatlint_report_versions v
    where v.report_id = v_id and v.version = v_version
  ) then
    return 'waiting';
  end if;
  return 'unpublished';
end
$$;

-- Whether p_uid's archived objects that no publication counted (file_state's unpublished: refused
-- uploads, uploads under a deleted report, files of an earlier version uploaded again) reach the caps
-- of may_upload: 6100 objects or 2 GiB + 128 MiB. An archived object is counted as file_state counts
-- it, by a publication of its version after its upload (created_at, which the move keeps: the move
-- updates only its name and updated_at, UNVERIFIED as the rest of Storage's move) and no later than
-- its move's plan, after which it no longer stood at its name. Archived files that a publication
-- counted are not counted here: the ownerHistory quota bounds how fast they arrive.
create or replace function threatlint_private.unpublished_archive_full(p_uid uuid)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_objects bigint;
  v_bytes numeric;
begin
  select count(*),
      coalesce(sum(case when o.metadata ->> 'size' ~ '^[0-9]{1,15}$'
        then (o.metadata ->> 'size')::bigint else 0 end), 0)
    into v_objects, v_bytes
    from storage.objects o
    where o.bucket_id = 'threatlint-reports' and starts_with(o.name, 'archive/')
      and split_part(o.name, '/', 3) = p_uid::text
      and not exists (
        select 1 from threatlint_private.archive_moves a
          join public.threatlint_report_versions v
            on v.report_id = split_part(a.object_name, '/', 2)
              and v.version = split_part(a.object_name, '/', 3)
          join public.threatlint_reports r on r.id = v.report_id
          join public.threatlint_report_publications pub on pub.version_id = v.id
        where a.id = case when split_part(o.name, '/', 2) ~ '^[0-9]{1,18}$'
            then split_part(o.name, '/', 2)::bigint end
          and threatlint_private.archive_name(a.id, a.object_name) = o.name
          and r.owner_id = p_uid
          and pub.published_at > (extract(epoch from coalesce(o.created_at, now())) * 1000)::bigint
          and pub.published_at <= (extract(epoch from a.planned_at) * 1000)::bigint
          and case split_part(a.object_name, '/', 4) when 'report.pdf' then v.has_pdf
            when 'report.docx' then v.has_docx else true end
      );
  return v_objects >= 6100 or v_bytes >= 2147483648 + 134217728;
end
$$;

-- Whether the caller may read the storage object p_name, written at p_written: a member reading
-- (a) their own object, unless it is hidden (a deleted report's or a replaced version's), which they
--     read only while a move of it is planned (the move reads its source);
-- (b) another member's file of a live report's current version;
-- (c) an archive name of their own move planned in the last 15 minutes (the move's RETURNING).
-- After its window an archived object matches nothing: its first folder is archive, not a user id.
create or replace function threatlint_private.may_read(p_name text, p_written timestamptz)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_first text := split_part(p_name, '/', 1);
  v_object uuid;
begin
  if v_uid is null or p_name is null or not threatlint_private.is_member() then
    return false;
  end if;
  if v_first = 'archive' then
    if p_name !~ '^archive/[0-9]{1,18}/' then
      return false;
    end if;
    return exists (
      select 1 from threatlint_private.archive_moves a
      where a.id = split_part(p_name, '/', 2)::bigint
        and p_name = threatlint_private.archive_name(a.id, a.object_name)
        and starts_with(a.object_name, v_uid::text || '/')
        and a.planned_at > now() - interval '15 minutes'
    );
  end if;
  if v_first = v_uid::text then
    if threatlint_private.file_state(v_uid, p_name, p_written) <> 'hidden' then
      return true;
    end if;
    select o.id into v_object from storage.objects o
      where o.bucket_id = 'threatlint-reports' and o.name = p_name;
    return exists (
      select 1 from threatlint_private.archive_moves a
      where a.object_id = v_object and a.object_name = p_name
        and a.planned_at > now() - interval '15 minutes'
    );
  end if;
  return exists (
    select 1 from threatlint_private.live_reports l
    where l.owner_id::text = v_first
      and l.id = split_part(p_name, '/', 2)
      and l.version = split_part(p_name, '/', 3)
  );
end
$$;

-- Whether the caller may move their object p_id to the archive name p_name (the storage update
-- policy's check of the moved row, which keeps the source's id): a member's move planned by
-- threatlint_archive_plan in the last 15 minutes for exactly that object, of a file that is not
-- current now, and of an object no publication counted (unpublished) only while their archive of
-- those is not full.
create or replace function threatlint_private.may_archive(p_name text, p_id uuid)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_plan bigint;
  v_object_id uuid;
  v_object_name text;
  v_planned_at timestamptz;
  v_written timestamptz;
  v_state text;
begin
  if p_name is null or p_name !~ '^archive/[0-9]{1,18}/' then
    return false;
  end if;
  if v_uid is null or not threatlint_private.is_member() then
    return false;
  end if;
  select a.id, a.object_id, a.object_name, a.planned_at
    into v_plan, v_object_id, v_object_name, v_planned_at
    from threatlint_private.archive_moves a
    where a.id = split_part(p_name, '/', 2)::bigint;
  if v_plan is null
      or p_name <> threatlint_private.archive_name(v_plan, v_object_name)
      or v_object_id is distinct from p_id
      or not starts_with(v_object_name, v_uid::text || '/')
      or v_planned_at <= now() - interval '15 minutes' then
    return false;
  end if;
  -- The source row as it was before this move (the statement's snapshot).
  select greatest(o.created_at, o.updated_at) into v_written
    from storage.objects o where o.id = p_id;
  v_state := threatlint_private.file_state(v_uid, v_object_name, v_written);
  if v_state = 'current' then
    return false;
  end if;
  if v_state = 'unpublished' and threatlint_private.unpublished_archive_full(v_uid) then
    return false;
  end if;
  return true;
end
$$;

-- The directory's identity fields of p: array[issuer, subject], or a directory_invalid refusal. An
-- issuer is 1 to 300 characters without control characters; a subject 1 to 1024 characters without
-- U+0001 to U+0020 or U+007F, exactly what auth0-config.cjs strategyOf refuses (explicit ranges, not
-- [[:space:]] or [[:cntrl:]], whose members depend on the database's locale). A refusal never names
-- the value.
create or replace function threatlint_private.directory_subject(p jsonb)
returns text[]
language plpgsql
stable
set search_path = ''
as $$
begin
  if p is null or jsonb_typeof(p) <> 'object' then
    perform threatlint_private.refuse('directory_invalid', 'an identity is not an object');
  end if;
  if jsonb_typeof(p -> 'issuer') is distinct from 'string'
      or char_length(p ->> 'issuer') not between 1 and 300
      or (p ->> 'issuer') ~ '[[:cntrl:]]' then
    perform threatlint_private.refuse('directory_invalid',
      'issuer is not 1 to 300 characters without control characters');
  end if;
  if jsonb_typeof(p -> 'subject') is distinct from 'string'
      or char_length(p ->> 'subject') not between 1 and 1024
      or (p ->> 'subject') ~ '[\u0001-\u0020\u007f]' then
    perform threatlint_private.refuse('directory_invalid',
      'subject is not 1 to 1024 characters without spaces or control characters');
  end if;
  return array[p ->> 'issuer', p ->> 'subject'];
end
$$;

-- The id of the recorded identity p ({issuer, subject}), or null when the directory does not know it.
create or replace function threatlint_private.directory_known_identity(p jsonb, p_index text)
returns bigint
language plpgsql
stable
set search_path = ''
as $$
declare
  v_pair text[] := threatlint_private.directory_subject(p);
  v_id bigint;
begin
  select i.id into v_id from public.threatlint_identities i
    where i.issuer = v_pair[1]
      and i.subject_key = threatlint_private.blind('subject', v_pair[2], p_index);
  return v_id;
end
$$;

-- The id of the identity p ({issuer, subject, email?, display_name?}), recorded when missing. An
-- email that is missing, '', over 254 characters or not an email address (supabase-users.cjs EMAIL),
-- and a display name that is '', over 80 characters or has control characters, are unknown: they
-- never refuse, and an unknown value never erases a stored one. A known value that differs from the
-- stored one replaces it, and the stored values go to threatlint_identity_history first.
create or replace function threatlint_private.directory_identity(p jsonb, p_key text, p_index text)
returns bigint
language plpgsql
volatile
set search_path = ''
as $$
declare
  v_pair text[] := threatlint_private.directory_subject(p);
  v_subject_key bytea := threatlint_private.blind('subject', v_pair[2], p_index);
  v_email text;
  v_name text;
  v_id bigint;
  v_stored_email bytea;
  v_stored_name bytea;
begin
  if jsonb_typeof(p -> 'email') = 'string' then
    v_email := p ->> 'email';
    if v_email = '' or char_length(v_email) > 254
        or v_email !~ '^[^[:space:]@[:cntrl:]]+@[^[:space:]@[:cntrl:]]+\.[^[:space:]@[:cntrl:]]+$' then
      v_email := null;
    end if;
  end if;
  if jsonb_typeof(p -> 'display_name') = 'string' then
    v_name := p ->> 'display_name';
    if v_name = '' or char_length(v_name) > 80 or v_name ~ '[[:cntrl:]\u0080-\u009f]' then
      v_name := null;
    end if;
  end if;
  select i.id, i.email, i.display_name into v_id, v_stored_email, v_stored_name
    from public.threatlint_identities i
    where i.issuer = v_pair[1] and i.subject_key = v_subject_key
    for update;
  if v_id is null then
    insert into public.threatlint_identities as i (
      issuer, subject, subject_key, email, email_key, display_name
    ) values (
      v_pair[1], threatlint_private.seal(v_pair[2], p_key), v_subject_key,
      threatlint_private.seal(v_email, p_key),
      threatlint_private.blind('email', lower(btrim(v_email)), p_index),
      threatlint_private.seal(v_name, p_key)
    )
    on conflict (issuer, subject_key) do nothing
    returning i.id into v_id;
    if v_id is not null then
      return v_id;
    end if;
    -- Another request recorded it first (it committed while this insert waited).
    select i.id, i.email, i.display_name into v_id, v_stored_email, v_stored_name
      from public.threatlint_identities i
      where i.issuer = v_pair[1] and i.subject_key = v_subject_key
      for update;
    if v_id is null then
      perform threatlint_private.refuse('directory_conflict',
        'the identity is being recorded by another request; try again');
    end if;
  end if;
  if (v_email is not null
        and v_email is distinct from threatlint_private.unseal(v_stored_email, p_key))
      or (v_name is not null
        and v_name is distinct from threatlint_private.unseal(v_stored_name, p_key)) then
    insert into public.threatlint_identity_history (
      identity_id, position, email, display_name, replaced_at
    )
    select v_id, coalesce(max(h.position) + 1, 0), v_stored_email, v_stored_name, now()
      from public.threatlint_identity_history h
      where h.identity_id = v_id;
    update public.threatlint_identities i set
      email = coalesce(threatlint_private.seal(v_email, p_key), i.email),
      email_key = coalesce(threatlint_private.blind('email', lower(btrim(v_email)), p_index), i.email_key),
      display_name = coalesce(threatlint_private.seal(v_name, p_key), i.display_name)
    where i.id = v_id;
  end if;
  return v_id;
end
$$;

-- Records the organization p ({id, slug, name}) with p_source ('created' or 'registered') when it is
-- missing: 'created'. A known one answers 'existing'; when its slug or name differs, the stored pair
-- goes to threatlint_organization_history first, then the new one replaces it. A name is refused for
-- U+0001 to U+001F and U+007F only, as the gateway refuses it (organization-service.cjs,
-- companies.cjs): explicit ranges, not [[:cntrl:]], whose members depend on the database's locale
-- (C1 controls and U+2028/U+2029 under glibc UTF-8), so every name the gateway accepts is recorded.
create or replace function threatlint_private.directory_organization(
  p jsonb,
  p_source text,
  p_key text
)
returns text
language plpgsql
volatile
set search_path = ''
as $$
declare
  v_id text;
  v_slug text;
  v_name text;
  v_rows integer;
  v_stored_slug bytea;
  v_stored_name bytea;
begin
  if p is null or jsonb_typeof(p) <> 'object' then
    perform threatlint_private.refuse('directory_invalid', 'the organization is not an object');
  end if;
  if jsonb_typeof(p -> 'id') is distinct from 'string'
      or (p ->> 'id') !~ '^org_[A-Za-z0-9]{1,128}$' then
    perform threatlint_private.refuse('directory_invalid',
      'the organization id is not an Auth0 organization id');
  end if;
  if jsonb_typeof(p -> 'slug') is distinct from 'string'
      or (p ->> 'slug') !~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$' then
    perform threatlint_private.refuse('directory_invalid', 'the organization slug is malformed');
  end if;
  if jsonb_typeof(p -> 'name') is distinct from 'string'
      or btrim(p ->> 'name') = ''
      or char_length(p ->> 'name') > 120
      or (p ->> 'name') ~ '[\u0001-\u001f\u007f]' then
    perform threatlint_private.refuse('directory_invalid',
      'the organization name is not 1 to 120 characters without control characters');
  end if;
  if p_source is null or p_source not in ('created', 'registered') then
    perform threatlint_private.refuse('directory_invalid', 'source is not created or registered');
  end if;
  v_id := p ->> 'id';
  v_slug := p ->> 'slug';
  v_name := p ->> 'name';
  insert into public.threatlint_organizations (id, slug, name, source)
    values (v_id, threatlint_private.seal(v_slug, p_key), threatlint_private.seal(v_name, p_key),
      p_source)
    on conflict (id) do nothing;
  get diagnostics v_rows = row_count;
  if v_rows = 1 then
    return 'created';
  end if;
  select o.slug, o.name into v_stored_slug, v_stored_name
    from public.threatlint_organizations o where o.id = v_id
    for update;
  if threatlint_private.unseal(v_stored_slug, p_key) is distinct from v_slug
      or threatlint_private.unseal(v_stored_name, p_key) is distinct from v_name then
    insert into public.threatlint_organization_history (
      organization_id, position, slug, name, replaced_at
    )
    select v_id, coalesce(max(h.position) + 1, 0), v_stored_slug, v_stored_name, now()
      from public.threatlint_organization_history h
      where h.organization_id = v_id;
    update public.threatlint_organizations o set
      slug = threatlint_private.seal(v_slug, p_key),
      name = threatlint_private.seal(v_name, p_key)
    where o.id = v_id;
  end if;
  return 'existing';
end
$$;

-- Records that p_identity belongs to p_org with p_role, by p_by: a live membership with that role
-- answers 'existing'; one with another role is ended and a new one starts: 'updated'; none: 'created'.
create or replace function threatlint_private.directory_membership(
  p_org text,
  p_identity bigint,
  p_role text,
  p_by bigint
)
returns text
language plpgsql
volatile
set search_path = ''
as $$
declare
  v_live bigint;
  v_role text;
begin
  if p_role is null or p_role not in ('administrator', 'analyst', 'viewer') then
    perform threatlint_private.refuse('directory_invalid',
      'role is not administrator, analyst or viewer');
  end if;
  select m.id, m.role into v_live, v_role
    from public.threatlint_organization_members m
    where m.organization_id = p_org and m.identity_id = p_identity and m.deleted_at is null
    for update;
  if v_live is not null then
    if v_role = p_role then
      return 'existing';
    end if;
    update public.threatlint_organization_members m set deleted_at = now(), deleted_by = p_by
      where m.id = v_live;
    insert into public.threatlint_organization_members (organization_id, identity_id, role, added_by)
      values (p_org, p_identity, p_role, p_by);
    return 'updated';
  end if;
  insert into public.threatlint_organization_members (organization_id, identity_id, role, added_by)
    values (p_org, p_identity, p_role, p_by);
  return 'created';
end
$$;

-- ── Owner functions (SQL editor; no API role may call them) ──────────────────

-- Adds a member: the one confirmed, active auth.users user without a password whose email is
-- p_email, shown to every member as p_display_name. Answers 'added' or 'already a member'.
create or replace function threatlint_private.add_member(p_email text, p_display_name text)
returns text
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  v_users uuid[];
  v_name text;
  v_key text;
  v_index text;
  v_constraint text;
begin
  select array_agg(u.id) into v_users
    from auth.users u
    where lower(u.email) = lower(btrim(p_email))
      and u.email_confirmed_at is not null
      and not coalesce(u.is_anonymous, false)
      and coalesce(u.encrypted_password, '') = ''
      and u.deleted_at is null
      and (u.banned_until is null or u.banned_until < now());
  if coalesce(cardinality(v_users), 0) <> 1 then
    perform threatlint_private.refuse('library_member_missing',
      'no confirmed, active user without a password has that email');
  end if;
  v_name := threatlint_private.valid_display_name(p_display_name);
  if exists (
    select 1 from public.threatlint_members m
    where m.user_id = v_users[1] and m.deleted_at is null
  ) then
    return 'already a member';
  end if;
  -- Holds off a key rotation until commit (rotate_keys), so nothing is sealed with a retired key.
  perform pg_advisory_xact_lock_shared(hashtext('threatlint_keys'));
  v_key := threatlint_private.data_key();
  v_index := threatlint_private.index_key();
  begin
    insert into public.threatlint_members (user_id, display_name, display_name_key)
      values (v_users[1], threatlint_private.seal(v_name, v_key),
        threatlint_private.blind('member-name', lower(normalize(v_name, NFKC)), v_index));
  exception when unique_violation then
    get stacked diagnostics v_constraint = constraint_name;
    if v_constraint = 'threatlint_members_user_key' then
      return 'already a member';
    end if;
    perform threatlint_private.refuse('library_member_name_taken',
      'another member''s name looks the same');
  end;
  return 'added';
end
$$;

-- Renames the live member whose email is p_email; the old name goes to
-- threatlint_member_name_history. Answers 'renamed', 'unchanged' or 'not a member'.
create or replace function threatlint_private.rename_member(p_email text, p_display_name text)
returns text
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  v_name text := threatlint_private.valid_display_name(p_display_name);
  v_key text;
  v_index text;
  v_member bigint;
  v_old bytea;
begin
  -- Holds off a key rotation until commit (rotate_keys), so nothing is sealed with a retired key.
  perform pg_advisory_xact_lock_shared(hashtext('threatlint_keys'));
  v_key := threatlint_private.data_key();
  v_index := threatlint_private.index_key();
  select m.id, m.display_name into v_member, v_old
    from public.threatlint_members m
      join auth.users u on u.id = m.user_id
    where lower(u.email) = lower(btrim(p_email)) and m.deleted_at is null
    order by m.id
    limit 1
    for update of m;
  if v_member is null then
    return 'not a member';
  end if;
  if threatlint_private.unseal(v_old, v_key) = v_name then
    return 'unchanged';
  end if;
  begin
    insert into public.threatlint_member_name_history (member_id, position, display_name, replaced_at)
    select v_member, coalesce(max(h.position) + 1, 0), v_old, now()
      from public.threatlint_member_name_history h
      where h.member_id = v_member;
    update public.threatlint_members m set
      display_name = threatlint_private.seal(v_name, v_key),
      display_name_key = threatlint_private.blind(
        'member-name', lower(normalize(v_name, NFKC)), v_index
      )
    where m.id = v_member;
  exception when unique_violation then
    perform threatlint_private.refuse('library_member_name_taken',
      'another member''s name looks the same');
  end;
  return 'renamed';
end
$$;

-- Ends the live membership of the user whose email is p_email, on their very next request. The row
-- stays with deleted_at; a later add_member starts a new one. Answers 'removed' or 'not a member'.
create or replace function threatlint_private.remove_member(p_email text)
returns text
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update public.threatlint_members m set deleted_at = now()
    from auth.users u
    where u.id = m.user_id and lower(u.email) = lower(btrim(p_email)) and m.deleted_at is null;
  get diagnostics v_rows = row_count;
  return case when v_rows > 0 then 'removed' else 'not a member' end;
end
$$;

-- remove_member by the user id (list_members), also after the user's email changed.
create or replace function threatlint_private.remove_member_by_id(p_user_id uuid)
returns text
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update public.threatlint_members m set deleted_at = now()
    where m.user_id = p_user_id and m.deleted_at is null;
  get diagnostics v_rows = row_count;
  return case when v_rows > 0 then 'removed' else 'not a member' end;
end
$$;

-- Every membership, live and ended, with its name opened and the user's current email.
create or replace function threatlint_private.list_members()
returns table (
  user_id uuid,
  display_name text,
  email text,
  added_at timestamptz,
  removed_at timestamptz
)
language sql
stable
security definer
set search_path = ''
as $$
  with k as materialized (select threatlint_private.data_key() as data_key)
  select m.user_id, threatlint_private.unseal(m.display_name, k.data_key), u.email::text,
    m.added_at, m.deleted_at
  from public.threatlint_members m
    cross join k
    left join auth.users u on u.id = m.user_id
  order by m.added_at, m.id
$$;

-- Replaces both Vault keys: every sealed value is sealed again and every blind index computed again
-- with the new keys, in one transaction. Readers continue. Every function that writes sealed values
-- or blind indexes takes the keys' shared advisory lock before it reads a key, and rotate_keys takes
-- it exclusively first: it waits for those writers to commit, and a writer that starts during the
-- rotation waits for it (a publish or a directory call 3 s, then 55P03, retried), so it reads the new
-- keys. Nothing is sealed with a retired key. The old keys are kept under
-- threatlint_*_key_retired_<UTC time> names: backups from before need them.
create or replace function threatlint_private.rotate_keys()
returns text
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '0'
as $$
declare
  v_old text;
  v_old_index text;
  v_new text := encode(extensions.gen_random_bytes(32), 'base64');
  v_new_index text := encode(extensions.gen_random_bytes(32), 'base64');
  v_stamp text := to_char(now() at time zone 'UTC', 'YYYYMMDD"T"HH24MISS');
  v_data_id uuid;
  v_index_id uuid;
  v_next_data_id uuid;
  v_next_index_id uuid;
begin
  -- Waits for every writer that holds a key (the shared lock they take before data_key() and
  -- index_key()) and keeps new ones out until commit, so none seals with the old key after this.
  perform pg_advisory_xact_lock(hashtext('threatlint_keys'));
  v_old := threatlint_private.data_key();
  v_old_index := threatlint_private.index_key();
  lock table public.threatlint_members, public.threatlint_member_name_history,
    public.threatlint_report_versions, public.threatlint_findings,
    public.threatlint_quality_issues, public.threatlint_identities,
    public.threatlint_identity_history, public.threatlint_organizations,
    public.threatlint_organization_history, public.threatlint_invitations,
    threatlint_private.key_check, threatlint_private.legacy_member_emails,
    threatlint_private.legacy_report_quality
    in exclusive mode;
  select s.id into v_data_id from vault.decrypted_secrets s where s.name = 'threatlint_data_key';
  select s.id into v_index_id from vault.decrypted_secrets s where s.name = 'threatlint_index_key';
  v_next_data_id := vault.create_secret(v_new, 'threatlint_data_key_next_' || v_stamp,
    'Threatlint team library: the next data key, while rotate_keys runs.');
  v_next_index_id := vault.create_secret(v_new_index, 'threatlint_index_key_next_' || v_stamp,
    'Threatlint team library: the next lookup key, while rotate_keys runs.');

  update public.threatlint_members m set
    display_name = threatlint_private.seal(threatlint_private.unseal(m.display_name, v_old), v_new),
    display_name_key = threatlint_private.blind('member-name',
      lower(normalize(threatlint_private.unseal(m.display_name, v_old), NFKC)), v_new_index);
  update public.threatlint_member_name_history h set
    display_name = threatlint_private.seal(threatlint_private.unseal(h.display_name, v_old), v_new);
  update public.threatlint_report_versions v set
    source_label = threatlint_private.seal(threatlint_private.unseal(v.source_label, v_old), v_new),
    workspace = threatlint_private.seal(threatlint_private.unseal(v.workspace, v_old), v_new),
    summary = threatlint_private.seal(threatlint_private.unseal(v.summary, v_old), v_new),
    quality_note = threatlint_private.seal(threatlint_private.unseal(v.quality_note, v_old), v_new),
    conversion_note = threatlint_private.seal(
      threatlint_private.unseal(v.conversion_note, v_old), v_new),
    upload = threatlint_private.seal(threatlint_private.unseal(v.upload, v_old), v_new),
    local = threatlint_private.seal(threatlint_private.unseal(v.local, v_old), v_new);
  update public.threatlint_findings f set
    location = threatlint_private.seal(threatlint_private.unseal(f.location, v_old), v_new),
    fingerprint = threatlint_private.seal(threatlint_private.unseal(f.fingerprint, v_old), v_new),
    body = threatlint_private.seal(threatlint_private.unseal(f.body, v_old), v_new),
    evidence = threatlint_private.seal(threatlint_private.unseal(f.evidence, v_old), v_new);
  update public.threatlint_quality_issues q set
    detail = threatlint_private.seal(threatlint_private.unseal(q.detail, v_old), v_new);
  update public.threatlint_identities i set
    subject = threatlint_private.seal(threatlint_private.unseal(i.subject, v_old), v_new),
    subject_key = threatlint_private.blind('subject',
      threatlint_private.unseal(i.subject, v_old), v_new_index),
    email = threatlint_private.seal(threatlint_private.unseal(i.email, v_old), v_new),
    email_key = threatlint_private.blind('email',
      lower(btrim(threatlint_private.unseal(i.email, v_old))), v_new_index),
    display_name = threatlint_private.seal(threatlint_private.unseal(i.display_name, v_old), v_new);
  update public.threatlint_identity_history h set
    email = threatlint_private.seal(threatlint_private.unseal(h.email, v_old), v_new),
    display_name = threatlint_private.seal(threatlint_private.unseal(h.display_name, v_old), v_new);
  update public.threatlint_organizations o set
    slug = threatlint_private.seal(threatlint_private.unseal(o.slug, v_old), v_new),
    name = threatlint_private.seal(threatlint_private.unseal(o.name, v_old), v_new);
  update public.threatlint_organization_history h set
    slug = threatlint_private.seal(threatlint_private.unseal(h.slug, v_old), v_new),
    name = threatlint_private.seal(threatlint_private.unseal(h.name, v_old), v_new);
  update public.threatlint_invitations i set
    email = threatlint_private.seal(threatlint_private.unseal(i.email, v_old), v_new),
    email_key = threatlint_private.blind('email',
      lower(btrim(threatlint_private.unseal(i.email, v_old))), v_new_index);
  update threatlint_private.legacy_member_emails l set
    email = threatlint_private.seal(threatlint_private.unseal(l.email, v_old), v_new);
  update threatlint_private.legacy_report_quality l set
    quality = threatlint_private.seal(threatlint_private.unseal(l.quality, v_old), v_new);
  update threatlint_private.key_check k set
    sealed = threatlint_private.seal('threatlint key check', v_new),
    blind = threatlint_private.blind('check', 'threatlint key check', v_new_index);

  perform vault.update_secret(v_data_id, v_old, 'threatlint_data_key_retired_' || v_stamp,
    'Threatlint team library: a retired data key. Backups from before ' || v_stamp || ' need it.');
  perform vault.update_secret(v_index_id, v_old_index, 'threatlint_index_key_retired_' || v_stamp,
    'Threatlint team library: a retired lookup key. Backups from before ' || v_stamp || ' need it.');
  perform vault.update_secret(v_next_data_id, v_new, 'threatlint_data_key',
    'Threatlint team library: encrypts names, email addresses and report text. Deleting it makes them unreadable.');
  perform vault.update_secret(v_next_index_id, v_new_index, 'threatlint_index_key',
    'Threatlint team library: keys the lookups of encrypted names and email addresses. Deleting it breaks them.');
  -- The new keys open the new check row.
  perform threatlint_private.data_key(), threatlint_private.index_key();
  return 'rotated';
end
$$;

-- ── Library RPCs ─────────────────────────────────────────────────────────────
--
-- As in 0001, every RPC sets statement_timeout = '25s' (PostgREST 12 and later apply it to the
-- request) and bounds lock waits with lock_timeout 3 s. Every read RPC is security definer, because
-- it opens sealed values, reads only the private views and the members table, and answers its empty
-- value to a caller who is not a member, as row level security did, before it fetches the key.

-- Publishes one report version of the caller: p_report holds the report columns (snake_case
-- column names; the camelCase keys of library-model.cjs normalizePublishedReport are accepted too)
-- with id, version, origin and formats {md, pdf, docx}; p_findings is the array of its findings in
-- position order. Every declared file must already be in the bucket under the caller's folder.
-- Every version is kept: a new version adds a version with its findings and quality issues and a
-- publication; an earlier version of the report published again adds only a publication (its stored
-- findings stay, and the incoming ones are not stored). Answers {status: 'published', id, version,
-- previous_version}, {status: 'unchanged', id, version} for the current version, or
-- {status: 'deleted', id} for a report its owner deleted.
create or replace function public.threatlint_publish_report(p_report jsonb, p_findings jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  c_owner_reports constant bigint := 2000;
  -- The rows one member may have, live and deleted, that are not purged: tombstones count against no
  -- other quota.
  c_owner_rows constant bigint := 10 * 2000;
  c_owner_bytes constant numeric := 2147483648;
  c_owner_findings constant bigint := 100000;
  c_scope_reports constant bigint := 20000;
  c_scope_bytes constant numeric := 21474836480;
  c_scope_findings constant bigint := 500000;
  -- What one member's publications of the last 30 days may hold: it bounds how fast history grows.
  c_owner_history constant numeric := 4 * 2147483648;
  v_uid uuid := auth.uid();
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_key text;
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
  v_count integer;
  v_bad record;
  v_existing public.threatlint_reports%rowtype;
  v_held boolean := false;
  v_current_version_id bigint;
  v_current_version text;
  v_current_bytes bigint := 0;
  v_current_findings bigint := 0;
  v_version_id bigint;
  v_pub bigint;
  v_format text;
  v_size bigint;
  v_files numeric := 0;
  v_bytes numeric;
  v_owner_reports bigint;
  v_owner_rows bigint;
  v_owner_bytes numeric;
  v_owner_findings bigint;
  v_scope_reports bigint;
  v_scope_bytes numeric;
  v_scope_findings bigint;
  v_history numeric;
  v_minor boolean;
  v_grows boolean;
  v_adds boolean;
  v_slack_owner numeric := 0;
  v_slack_scope numeric := 0;
  v_rows integer;
  v_constraint text;
  v_message text;
begin
  if v_uid is null or not threatlint_private.is_member() then
    raise exception using errcode = '42501',
      message = 'not_member: you are not a member of this library';
  end if;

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
  if v_source_kind not in ('agent-review', 'scan-import', 'scanner-review', 'mcp-client-review', 'other') then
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
  v_created_at := (v_value #>> '{}')::bigint;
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

  -- The byte limits 0001 kept as CHECKs of its jsonb columns, which now hold sealed text. They hold
  -- the most library-model.cjs keeps at 3 bytes a character (its text has no control characters,
  -- which jsonb would escape): 200 quality issues of 1000 characters and a note, an upload's 8000
  -- characters of links, messages and warnings, 50 evidence entries of 500 characters.
  if exists (
    select 1 from jsonb_array_elements(p_findings) e
    where octet_length(coalesce(nullif(e -> 'evidence', 'null'::jsonb), '[]'::jsonb)::text) > 131072
  ) then
    perform threatlint_private.refuse('library_invalid_report',
      'the evidence of one of its findings is larger than the shared library accepts (128 KiB)');
  end if;
  if octet_length(v_quality::text) > 1048576 then
    perform threatlint_private.refuse('library_invalid_report',
      'its quality notes are larger than the shared library accepts (1 MiB)');
  end if;
  if v_upload is not null and octet_length(v_upload::text) > 65536 then
    perform threatlint_private.refuse('library_invalid_report',
      'its upload record is larger than the shared library accepts (64 KiB)');
  end if;
  if v_local is not null and octet_length(v_local::text) > 1024 then
    perform threatlint_private.refuse('library_invalid_report',
      'it breaks the library rule threatlint_reports_local_check');
  end if;
  -- The quality notes are a status, a list of issues and a note (library-model.cjs
  -- normalizeQuality), stored as columns and rows.
  if exists (
        select 1 from jsonb_object_keys(v_quality) k where k not in ('status', 'issues', 'note')
      )
      or coalesce(jsonb_typeof(v_quality -> 'status'), 'string') <> 'string'
      or char_length(coalesce(v_quality ->> 'status', 'unknown')) not between 1 and 40
      or coalesce(jsonb_typeof(v_quality -> 'issues'), 'array') <> 'array'
      or coalesce(jsonb_typeof(v_quality -> 'note'), 'string') <> 'string'
      or char_length(coalesce(v_quality ->> 'note', '')) > 2000 then
    perform threatlint_private.refuse('library_invalid_report',
      'its quality notes are not a status, a list of issues and a note');
  end if;
  if jsonb_array_length(coalesce(v_quality -> 'issues', '[]'::jsonb)) > 200 or exists (
    select 1 from jsonb_array_elements(coalesce(v_quality -> 'issues', '[]'::jsonb)) e
    where jsonb_typeof(e) <> 'string' or char_length(e #>> '{}') > 1000
  ) then
    perform threatlint_private.refuse('library_invalid_report',
      'its quality notes are not a status, a list of issues and a note');
  end if;

  -- One publish at a time per member, so the member's own quotas below (and the bound on their rows)
  -- are exact. The library's quotas are approximate: publishes of different members run side by
  -- side, and each counts without the other's report. A wait for a lock (this member's other publish,
  -- the row of an id another member is writing, or a key rotation) ends after 3 s with SQLSTATE
  -- 55P03, which the Workbench retries on a later pass, so a queue never runs into the statement
  -- timeout.
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtext('threatlint_publish'), hashtext(v_uid::text));

  select * into v_existing from public.threatlint_reports r where r.id = v_id for update;
  if found then
    if v_existing.owner_id <> v_uid then
      perform threatlint_private.refuse(
        'library_owner_conflict',
        'Report ' || v_id || ' belongs to another member of this library; it was not replaced'
      );
    end if;
    if v_existing.deleted_at is not null then
      return jsonb_build_object('status', 'deleted', 'id', v_id);
    end if;
    select v.id, v.version, pub.bytes
      into v_current_version_id, v_current_version, v_current_bytes
      from public.threatlint_report_publications pub
        join public.threatlint_report_versions v on v.id = pub.version_id
      where pub.id = v_existing.current_publication_id;
    if v_current_version = v_version then
      return jsonb_build_object('status', 'unchanged', 'id', v_id, 'version', v_version);
    end if;
    select count(*) into v_current_findings
      from public.threatlint_findings f where f.version_id = v_current_version_id;
    v_held := true;
  end if;

  -- The files, uploaded by the caller for this version; their sizes count against the quotas.
  foreach v_format in array array['md']
    || case when v_pdf then array['pdf'] else array[]::text[] end
    || case when v_docx then array['docx'] else array[]::text[] end
  loop
    select case when o.metadata ->> 'size' ~ '^[0-9]{1,15}$'
        then (o.metadata ->> 'size')::bigint else 0 end
      into v_size
      from storage.objects o
      where o.bucket_id = 'threatlint-reports'
        and o.name = v_uid::text || '/' || v_id || '/' || v_version || '/report.' || v_format;
    if not found then
      perform threatlint_private.refuse(
        'library_artifact_missing',
        'the ' || case v_format when 'md' then 'Markdown' when 'pdf' then 'PDF' else 'Word' end
          || ' file of report ' || v_id || ' version ' || v_version || ' is not in storage'
      );
    end if;
    v_files := v_files + v_size;
  end loop;
  v_bytes := v_files + octet_length((p_report - 'findings')::text) + octet_length(p_findings::text);

  -- library-model.cjs quotaRefusal: a count quota applies only to a report the library does not
  -- hold yet, the byte and finding quotas only to growth, and a minor update (no new findings, at
  -- most 64 KiB more) may use a sixteenth of a byte quota as headroom. They count the current
  -- versions of live reports.
  select count(*) filter (where l.owner_id = v_uid),
      coalesce(sum(l.bytes) filter (where l.owner_id = v_uid), 0),
      count(*),
      coalesce(sum(l.bytes), 0)
    into v_owner_reports, v_owner_bytes, v_scope_reports, v_scope_bytes
    from threatlint_private.live_reports l
    where l.id <> v_id;
  select count(*) filter (where l.owner_id = v_uid), count(*)
    into v_owner_findings, v_scope_findings
    from threatlint_private.live_reports l
      join public.threatlint_findings f on f.version_id = l.version_id
    where l.id <> v_id;
  v_minor := v_held and v_count <= v_current_findings
    and v_bytes - v_current_bytes <= 65536;
  if v_minor then
    v_slack_owner := floor(c_owner_bytes / 16);
    v_slack_scope := floor(c_scope_bytes / 16);
  end if;
  v_grows := not v_held or v_bytes > v_current_bytes;
  v_adds := not v_held or v_count > v_current_findings;
  if not v_held and v_owner_reports + 1 > c_owner_reports then
    perform threatlint_private.refuse('library_quota_exceeded:ownerReports',
      'Not published: you already keep ' || v_owner_reports
        || ' reports in the library, the most one member may keep. '
        || 'Delete reports you no longer need from the Report library.');
  end if;
  if not v_held then
    select count(*) into v_owner_rows from public.threatlint_reports r
      where r.owner_id = v_uid and r.purged_at is null;
    if v_owner_rows + 1 > c_owner_rows then
      perform threatlint_private.refuse('library_quota_exceeded:ownerReports',
        'Not published: the library already keeps ' || v_owner_rows || ' reports of yours, '
          || 'counting the ' || (v_owner_rows - v_owner_reports) || ' you deleted, the most one member '
          || 'may have. Deleted reports count because the library remembers them so they are never '
          || 'published again. Ask the library owner to purge old deleted reports.');
    end if;
  end if;
  if not v_held and v_scope_reports + 1 > c_scope_reports then
    perform threatlint_private.refuse('library_quota_exceeded:scopeReports',
      'Not published: the library already holds ' || v_scope_reports
        || ' reports, the most it keeps. Ask members to delete reports they no longer need.');
  end if;
  if v_grows and v_owner_bytes + v_bytes > c_owner_bytes + v_slack_owner then
    perform threatlint_private.refuse('library_quota_exceeded:ownerBytes',
      'Not published: its files and findings (' || threatlint_private.size_text(v_bytes)
        || ') would take your reports past the ' || threatlint_private.size_text(c_owner_bytes)
        || ' one member may keep. Delete reports you no longer need from the Report library.');
  end if;
  if v_grows and v_scope_bytes + v_bytes > c_scope_bytes + v_slack_scope then
    perform threatlint_private.refuse('library_quota_exceeded:scopeBytes',
      'Not published: its files and findings (' || threatlint_private.size_text(v_bytes)
        || ') would take the library past the ' || threatlint_private.size_text(c_scope_bytes)
        || ' it keeps. Ask members to delete reports they no longer need.');
  end if;
  if v_adds and v_owner_findings + v_count > c_owner_findings then
    perform threatlint_private.refuse('library_quota_exceeded:ownerFindings',
      'Not published: its ' || v_count || ' findings would take your reports past the '
        || c_owner_findings || ' findings one member may keep. '
        || 'Delete reports you no longer need from the Report library.');
  end if;
  if v_adds and v_scope_findings + v_count > c_scope_findings then
    perform threatlint_private.refuse('library_quota_exceeded:scopeFindings',
      'Not published: its ' || v_count || ' findings would take the library past the '
        || c_scope_findings || ' findings it keeps. Ask members to delete reports they no longer need.');
  end if;
  select coalesce(sum(pub.bytes), 0) into v_history
    from public.threatlint_report_publications pub
      join public.threatlint_report_versions v on v.id = pub.version_id
      join public.threatlint_reports r on r.id = v.report_id
    where r.owner_id = v_uid and pub.published_at > v_now - 2592000000;
  if v_history + v_bytes > c_owner_history then
    perform threatlint_private.refuse('library_quota_exceeded:ownerHistory',
      'Not published: with this version your reports'' versions of the last 30 days would hold more than '
        || threatlint_private.size_text(c_owner_history) || ', the history the library keeps for one member '
        || 'in 30 days. The library keeps every version. Publish this report later.');
  end if;

  -- Holds off a key rotation until commit (rotate_keys), so nothing is sealed with a retired key.
  perform pg_advisory_xact_lock_shared(hashtext('threatlint_keys'));
  v_key := threatlint_private.data_key();
  -- An earlier version of this report published again keeps its stored content.
  select v.id into v_version_id from public.threatlint_report_versions v
    where v.report_id = v_id and v.version = v_version;

  begin
    -- A new report first: its current publication is checked at commit.
    if not v_held then
      v_pub := nextval(pg_get_serial_sequence('public.threatlint_report_publications', 'id'));
      insert into public.threatlint_reports (id, owner_id, published_at, current_publication_id)
        values (v_id, v_uid, v_now, v_pub)
        on conflict (id) do nothing;
      get diagnostics v_rows = row_count;
      if v_rows = 0 then
        perform threatlint_private.refuse(
          'library_owner_conflict',
          'Report ' || v_id || ' belongs to another member of this library; it was not replaced'
        );
      end if;
    end if;

    if v_version_id is null then
      insert into public.threatlint_report_versions (
        report_id, version, agent_id, label, title, source_kind, source_label, workspace,
        created_at, summary, quality_status, quality_note, conversion_note, upload, local, has_pdf,
        has_docx
      ) values (
        v_id, v_version, v_agent_id, v_label, v_title, v_source_kind,
        threatlint_private.seal(v_source_label, v_key), threatlint_private.seal(v_workspace, v_key),
        v_created_at, threatlint_private.seal(v_summary, v_key),
        coalesce(v_quality ->> 'status', 'unknown'),
        threatlint_private.seal(coalesce(v_quality ->> 'note', ''), v_key),
        threatlint_private.seal(v_conversion_note, v_key),
        threatlint_private.seal(v_upload::text, v_key), threatlint_private.seal(v_local::text, v_key),
        v_pdf, v_docx
      )
      returning id into v_version_id;

      insert into public.threatlint_quality_issues (version_id, position, detail)
      select v_version_id, (e.ord - 1)::integer, threatlint_private.seal(e.issue #>> '{}', v_key)
        from jsonb_array_elements(coalesce(v_quality -> 'issues', '[]'::jsonb))
          with ordinality as e(issue, ord);

      insert into public.threatlint_findings (
        version_id, position, finding_id, title, severity, confidence, disposition, unverified,
        rule, cwe, scanner, location, fingerprint, body, evidence, located
      )
      select v_version_id, x.position, x.finding_id, x.title, x.severity, x.confidence,
          x.disposition, x.unverified, x.rule, x.cwe, x.scanner,
          threatlint_private.seal(x.location, v_key), threatlint_private.seal(x.fingerprint, v_key),
          threatlint_private.seal(x.body, v_key), threatlint_private.seal(x.evidence::text, v_key),
          x.located
        from (
          select (e.ord - 1)::integer as position,
            threatlint_private.text_field(e.f -> 'id', 64, 'finding ' || (e.ord - 1) || ' id', true)
              as finding_id,
            threatlint_private.text_field(e.f -> 'title', 500, 'finding ' || (e.ord - 1) || ' title')
              as title,
            coalesce(nullif(e.f ->> 'severity', ''), 'UNSPECIFIED') as severity,
            coalesce(nullif(e.f ->> 'confidence', ''), 'UNSPECIFIED') as confidence,
            threatlint_private.text_field(
              e.f -> 'disposition', 40, 'finding ' || (e.ord - 1) || ' disposition'
            ) as disposition,
            coalesce((e.f ->> 'unverified')::boolean, false) as unverified,
            threatlint_private.text_field(e.f -> 'rule', 300, 'finding ' || (e.ord - 1) || ' rule')
              as rule,
            threatlint_private.text_field(e.f -> 'cwe', 300, 'finding ' || (e.ord - 1) || ' cwe')
              as cwe,
            threatlint_private.text_field(
              e.f -> 'scanner', 300, 'finding ' || (e.ord - 1) || ' scanner'
            ) as scanner,
            nullif(threatlint_private.text_field(
              e.f -> 'location', 500, 'finding ' || (e.ord - 1) || ' location'
            ), '') as location,
            threatlint_private.text_field(
              e.f -> 'fingerprint', 64, 'finding ' || (e.ord - 1) || ' fingerprint'
            ) as fingerprint,
            threatlint_private.text_field(e.f -> 'body', 200000, 'finding ' || (e.ord - 1) || ' body')
              as body,
            coalesce(nullif(e.f -> 'evidence', 'null'::jsonb), '[]'::jsonb) as evidence,
            coalesce((e.f ->> 'located')::boolean, false) as located
          from jsonb_array_elements(p_findings) with ordinality as e(f, ord)
        ) x;
    end if;

    if v_held then
      insert into public.threatlint_report_publications (version_id, origin, bytes, published_at)
        values (v_version_id, v_origin, v_bytes::bigint, v_now)
        returning id into v_pub;
      update public.threatlint_reports r set current_publication_id = v_pub where r.id = v_id;
    else
      insert into public.threatlint_report_publications (id, version_id, origin, bytes, published_at)
        values (v_pub, v_version_id, v_origin, v_bytes::bigint, v_now);
    end if;
  exception
    when check_violation or not_null_violation or data_exception then
      get stacked diagnostics v_constraint = constraint_name, v_message = message_text;
      perform threatlint_private.refuse(
        'library_invalid_report',
        coalesce('it breaks the library rule ' || nullif(v_constraint, ''), v_message)
      );
  end;

  return jsonb_build_object(
    'status', 'published',
    'id', v_id,
    'version', v_version,
    'previous_version', case when v_held then v_current_version end
  );
end
$$;

-- Deletes the caller's report p_id: the report is marked deleted (deleted_at) and everything it had
-- is kept, hidden from every member, so no Workbench publishes it again. Answers {id, version,
-- formats} of its current version (the files the caller's Workbench archives), null for a report that
-- is missing or already deleted, and refuses another member's report with library_delete_forbidden.
create or replace function public.threatlint_delete_report(p_id text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_uid uuid := auth.uid();
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_row public.threatlint_reports%rowtype;
  v_version text;
  v_pdf boolean;
  v_docx boolean;
begin
  if v_uid is null or not threatlint_private.is_member() then
    raise exception using errcode = '42501',
      message = 'not_member: you are not a member of this library';
  end if;
  if p_id is null or p_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$' then
    return null;
  end if;
  -- A wait for the row (the owner's publish of it in progress) ends after 3 s with 55P03, retried.
  perform set_config('lock_timeout', '3s', true);
  select * into v_row from public.threatlint_reports r where r.id = p_id for update;
  if not found or v_row.deleted_at is not null then
    return null;
  end if;
  if v_row.owner_id <> v_uid then
    perform threatlint_private.refuse(
      'library_delete_forbidden',
      'Only ' || coalesce(nullif(threatlint_private.member_name(
        v_row.owner_id, threatlint_private.data_key()), ''), 'its owner') || ' can delete this report'
    );
  end if;
  update public.threatlint_reports r set deleted_at = v_now where r.id = p_id;
  select v.version, v.has_pdf, v.has_docx into v_version, v_pdf, v_docx
    from public.threatlint_report_publications pub
      join public.threatlint_report_versions v on v.id = pub.version_id
    where pub.id = v_row.current_publication_id;
  return jsonb_build_object(
    'id', p_id,
    'version', v_version,
    'formats', jsonb_build_object('md', true, 'pdf', v_pdf, 'docx', v_docx)
  );
end
$$;

-- {"<report id>": "<version>" | "deleted"} for every report the caller owns that is not purged.
create or replace function public.threatlint_my_versions()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_uid uuid := auth.uid();
  v_versions jsonb;
begin
  if v_uid is null or not threatlint_private.is_member() then
    return '{}'::jsonb;
  end if;
  select coalesce(
      jsonb_object_agg(r.id, case when r.deleted_at is null then v.version else 'deleted' end),
      '{}'::jsonb
    )
    into v_versions
    from public.threatlint_reports r
      join public.threatlint_report_publications pub on pub.id = r.current_publication_id
      join public.threatlint_report_versions v on v.id = pub.version_id
    where r.owner_id = v_uid and r.purged_at is null;
  return v_versions;
end
$$;

-- The report list: p = {q, source, agent, mine, limit, offset}, filtered and ordered as
-- report-library-pg.cjs list() (newest first, then id). Answers {total, items: [row]}. q matches the
-- title or label, then, for a report neither matched, the workspace or source label: only those are
-- opened.
create or replace function public.threatlint_list_reports(p jsonb default '{}'::jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_uid uuid := auth.uid();
  v_q text := lower(coalesce(p ->> 'q', ''));
  v_source text := coalesce(p ->> 'source', '');
  v_agent text := coalesce(p ->> 'agent', '');
  v_mine boolean := coalesce((p ->> 'mine')::boolean, false);
  v_limit integer := least(greatest(coalesce((p ->> 'limit')::numeric, 50), 1), 200)::integer;
  v_offset integer := least(greatest(coalesce((p ->> 'offset')::numeric, 0), 0), 1000000)::integer;
  v_key text;
  v_result jsonb;
begin
  if v_uid is null or not threatlint_private.is_member() then
    return jsonb_build_object('total', 0, 'items', '[]'::jsonb);
  end if;
  v_key := threatlint_private.data_key();
  with matched as (
    select l.id, l.created_at
    from threatlint_private.live_reports l
    where (not v_mine or l.owner_id = v_uid)
      and (v_source = '' or l.source_kind = v_source)
      and (v_agent = '' or l.agent_id = v_agent)
      and case
        when v_q = '' then true
        when strpos(lower(l.title), v_q) > 0 or strpos(lower(l.label), v_q) > 0 then true
        else strpos(lower(threatlint_private.unseal(l.workspace, v_key)), v_q) > 0
          or strpos(lower(threatlint_private.unseal(l.source_label, v_key)), v_q) > 0
      end
  ), page as (
    select m.id, m.created_at
    from matched m
    order by m.created_at desc, m.id collate "C"
    limit v_limit offset v_offset
  )
  select jsonb_build_object(
      'total', (select count(*) from matched),
      'items', coalesce((
        select jsonb_agg(threatlint_private.report_item(l, v_key)
          order by g.created_at desc, g.id collate "C")
        from page g join threatlint_private.live_reports l on l.id = g.id
      ), '[]'::jsonb)
    )
    into v_result;
  return v_result;
end
$$;

-- The findings list: p = {q, severity, disposition, source, report, mine, limit, offset}, filtered
-- and ordered as report-library-pg.cjs findings() (severity, newest report, natural finding id).
-- Answers {total, items: [row]}; rows carry no body or evidence. q matches the finding id, title and
-- rule and the report title; locations are sealed and not searched.
create or replace function public.threatlint_list_findings(p jsonb default '{}'::jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_uid uuid := auth.uid();
  v_q text := lower(coalesce(p ->> 'q', ''));
  v_severity text := coalesce(p ->> 'severity', '');
  v_disposition text := coalesce(p ->> 'disposition', '');
  v_source text := coalesce(p ->> 'source', '');
  v_report text := coalesce(p ->> 'report', '');
  v_mine boolean := coalesce((p ->> 'mine')::boolean, false);
  v_limit integer := least(greatest(coalesce((p ->> 'limit')::numeric, 50), 1), 200)::integer;
  v_offset integer := least(greatest(coalesce((p ->> 'offset')::numeric, 0), 0), 1000000)::integer;
  v_key text;
  v_result jsonb;
begin
  if v_uid is null or not threatlint_private.is_member() then
    return jsonb_build_object('total', 0, 'items', '[]'::jsonb);
  end if;
  v_key := threatlint_private.data_key();
  with matched as (
    select f.report_id, f.position, f.severity, f.report_created_at, f.id_key, f.finding_id
    from threatlint_private.live_findings f
    where (not v_mine or f.owner_id = v_uid)
      and (v_source = '' or f.source_kind = v_source)
      and (v_report = '' or f.report_id = v_report)
      and (v_severity = '' or f.severity = v_severity)
      and case
        when v_disposition = '' then true
        when v_disposition = 'UNVERIFIED' then f.unverified and f.disposition = 'TRUE POSITIVE'
        when v_disposition = 'NONE' then f.disposition = ''
        else f.disposition = v_disposition
      end
      and (v_q = ''
        or strpos(lower(f.finding_id), v_q) > 0
        or strpos(lower(f.title), v_q) > 0
        or strpos(lower(f.rule), v_q) > 0
        or strpos(lower(f.report_title), v_q) > 0)
  ), page as (
    select m.report_id, m.position
    from matched m
    order by threatlint_private.severity_rank(m.severity), m.report_created_at desc,
      m.id_key collate "C", m.finding_id collate "C", m.report_id collate "C", m.position
    limit v_limit offset v_offset
  )
  select jsonb_build_object(
      'total', (select count(*) from matched),
      'items', coalesce((
        select jsonb_agg(jsonb_build_object(
          'report_id', f.report_id,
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
          'location', threatlint_private.unseal(f.location, v_key),
          'fingerprint', threatlint_private.unseal(f.fingerprint, v_key),
          'id', f.report_id,
          'report_title', f.report_title,
          'source_kind', f.source_kind,
          'source_label', threatlint_private.unseal(f.source_label, v_key),
          'created_at', f.report_created_at,
          'owner_id', f.owner_id,
          'owner_name', threatlint_private.member_name(f.owner_id, v_key),
          'local', threatlint_private.unseal(f.local, v_key)::jsonb,
          'origin', f.origin
        ) order by threatlint_private.severity_rank(f.severity), f.report_created_at desc,
          f.id_key collate "C", f.finding_id collate "C", f.report_id collate "C", f.position)
        from page g
          join threatlint_private.live_findings f
            on f.report_id = g.report_id and f.position = g.position
      ), '[]'::jsonb)
    )
    into v_result;
  return v_result;
end
$$;

-- The grouped counts report-library-pg.cjs facets() reads, for library-model.cjs emptyFacets,
-- addReportFacet and addFindingFacet: {reports: [{source_kind, mine, count}],
-- findings: [{severity, disposition, unverified, mine, count}]}.
create or replace function public.threatlint_facets()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_uid uuid := auth.uid();
begin
  if v_uid is null or not threatlint_private.is_member() then
    return jsonb_build_object('reports', '[]'::jsonb, 'findings', '[]'::jsonb);
  end if;
  return jsonb_build_object(
    'reports', coalesce((
      select jsonb_agg(jsonb_build_object(
        'source_kind', g.source_kind, 'mine', g.mine, 'count', g.count
      ) order by g.source_kind, g.mine)
      from (
        select l.source_kind, coalesce(l.owner_id = v_uid, false) as mine, count(*) as count
        from threatlint_private.live_reports l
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
          coalesce(f.owner_id = v_uid, false) as mine, count(*) as count
        from threatlint_private.live_findings f
        group by 1, 2, 3, 4
      ) g
    ), '[]'::jsonb)
  );
end
$$;

-- One live report: {report: row, findings: [row in position order]}, or null.
create or replace function public.threatlint_get_report(p_id text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_key text;
  v_report jsonb;
  v_findings jsonb;
begin
  if auth.uid() is null or not threatlint_private.is_member() then
    return null;
  end if;
  v_key := threatlint_private.data_key();
  select threatlint_private.report_item(l, v_key) || jsonb_build_object(
      'quality', threatlint_private.version_quality(l.version_id, v_key),
      'summary', threatlint_private.unseal(l.summary, v_key),
      'conversion_note', threatlint_private.unseal(l.conversion_note, v_key),
      'formats', jsonb_build_object('md', true, 'pdf', l.has_pdf, 'docx', l.has_docx),
      'published_at', l.published_at,
      'updated_at', l.updated_at
    )
    into v_report
    from threatlint_private.live_reports l
    where l.id = p_id;
  if v_report is null then
    return null;
  end if;
  select coalesce(jsonb_agg(jsonb_build_object(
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
      'location', threatlint_private.unseal(f.location, v_key),
      'fingerprint', threatlint_private.unseal(f.fingerprint, v_key),
      'body', threatlint_private.unseal(f.body, v_key),
      'evidence', threatlint_private.unseal(f.evidence, v_key)::jsonb,
      'located', f.located
    ) order by f.position), '[]'::jsonb)
    into v_findings
    from threatlint_private.live_findings f
    where f.report_id = p_id;
  return jsonb_build_object('report', v_report, 'findings', v_findings);
end
$$;

-- Kept for Workbenches from before this migration, whose sweep deleted the files it listed: files
-- are no longer deleted (threatlint_archive_plan moves them), so it answers [] to a member.
create or replace function public.threatlint_stale_objects(p_limit integer default 1000)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
begin
  if auth.uid() is null or not threatlint_private.is_member() then
    raise exception using errcode = '42501',
      message = 'not_member: you are not a member of this library';
  end if;
  return '[]'::jsonb;
end
$$;

-- The caller's membership: {user_id, display_name, email} (email from auth.users), or null for a
-- caller who is not a member.
create or replace function public.threatlint_me()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_uid uuid := auth.uid();
  v_key text;
  v_me jsonb;
begin
  if v_uid is null or not threatlint_private.is_member() then
    return null;
  end if;
  v_key := threatlint_private.data_key();
  select jsonb_build_object(
      'user_id', m.user_id,
      'display_name', threatlint_private.unseal(m.display_name, v_key),
      'email', coalesce(u.email, '')
    )
    into v_me
    from public.threatlint_members m
      left join auth.users u on u.id = m.user_id
    where m.user_id = v_uid and m.deleted_at is null;
  return v_me;
end
$$;

-- Whether a live report p_id exists, of any member.
create or replace function public.threatlint_report_exists(p_id text)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
begin
  if auth.uid() is null or not threatlint_private.is_member() then
    return false;
  end if;
  return exists (select 1 from threatlint_private.live_reports l where l.id = p_id);
end
$$;

-- The files of live report p_id: {id, owner_id, version, title, has_pdf, has_docx}, or null.
create or replace function public.threatlint_report_file(p_id text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_file jsonb;
begin
  if auth.uid() is null or not threatlint_private.is_member() then
    return null;
  end if;
  select jsonb_build_object(
      'id', l.id,
      'owner_id', l.owner_id,
      'version', l.version,
      'title', l.title,
      'has_pdf', l.has_pdf,
      'has_docx', l.has_docx
    )
    into v_file
    from threatlint_private.live_reports l
    where l.id = p_id;
  return v_file;
end
$$;

-- Plans the moves of the caller's objects that no live version uses into the archive, at most
-- p_limit (1 to 1000): [{from, to}], where to is archive/<plan id>/<from>. Due are the files a
-- publication counted of a deleted report and of a replaced version (hidden: at once) and the objects
-- no publication counted (unpublished: an hour after their upload, while the caller's archive of
-- those is not full). A plan younger
-- than 15 minutes whose move has not happened is answered again; an object planned in the last 6
-- hours is otherwise left out, so a failed move is retried after 6 hours.
create or replace function public.threatlint_archive_plan(p_limit integer default 1000)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_uid uuid := auth.uid();
  v_limit integer := least(greatest(coalesce(p_limit, 1000), 1), 1000);
  v_full boolean;
  v_object record;
  v_state text;
  v_plan bigint;
  v_planned_at timestamptz;
  v_plan_name text;
  v_items jsonb := '[]'::jsonb;
  v_count integer := 0;
begin
  if v_uid is null or not threatlint_private.is_member() then
    raise exception using errcode = '42501',
      message = 'not_member: you are not a member of this library';
  end if;
  -- One plan at a time per member, so two sweeps never plan one object twice.
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtext('threatlint_archive'), hashtext(v_uid::text));
  v_full := threatlint_private.unpublished_archive_full(v_uid);
  for v_object in
    select o.id, o.name, coalesce(greatest(o.created_at, o.updated_at), now()) as written
    from storage.objects o
    where o.bucket_id = 'threatlint-reports'
      and starts_with(o.name, v_uid::text || '/')
      and o.name ~ (
        '^' || v_uid::text || '/[A-Za-z0-9][A-Za-z0-9_-]{0,127}/[0-9a-f]{24}/report\.(md|pdf|docx)$'
      )
    order by o.name collate "C"
  loop
    v_state := threatlint_private.file_state(v_uid, v_object.name, v_object.written);
    continue when not (
      v_state = 'hidden'
      or (v_state = 'unpublished' and v_object.written < now() - interval '1 hour' and not v_full)
    );
    v_plan := null;
    v_planned_at := null;
    v_plan_name := null;
    select a.id, a.planned_at, a.object_name into v_plan, v_planned_at, v_plan_name
      from threatlint_private.archive_moves a
      where a.object_id = v_object.id
      order by a.planned_at desc, a.id desc
      limit 1;
    if v_plan is not null
        and v_planned_at > now() - interval '15 minutes'
        and v_plan_name = v_object.name
        and not exists (
          select 1 from storage.objects x
          where x.bucket_id = 'threatlint-reports'
            and x.name = threatlint_private.archive_name(v_plan, v_plan_name)
        ) then
      -- The plan still holds: answered again.
      null;
    elsif v_plan is not null and v_planned_at > now() - interval '6 hours' then
      continue;
    else
      insert into threatlint_private.archive_moves (object_id, object_name)
        values (v_object.id, v_object.name)
        returning id into v_plan;
    end if;
    v_items := v_items || jsonb_build_array(jsonb_build_object(
      'from', v_object.name,
      'to', threatlint_private.archive_name(v_plan, v_object.name)
    ));
    v_count := v_count + 1;
    exit when v_count >= v_limit;
  end loop;
  return v_items;
end
$$;

-- ── Directory RPCs (the web gateway's secret key only) ───────────────────────
--
-- Each takes p jsonb and answers {status: ...}. Records of one organization are serialized (an
-- advisory lock, waited for at most 3 s). Refusals are P0001 'directory_<code>: <text>', and their
-- text never holds a value. Times in p are epoch milliseconds. Every call is idempotent.

-- p = {id, slug, name, source: 'created' | 'registered', creator?: {issuer, subject, email?,
-- display_name?}}. The creator becomes an administrator only when they never had a membership there,
-- so a completed retry never reverses a later role change or removal. Answers created or existing.
create or replace function public.threatlint_directory_record_organization(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_key text;
  v_index text;
  v_status text;
  v_creator bigint;
begin
  if p is null or jsonb_typeof(p) <> 'object' then
    perform threatlint_private.refuse('directory_invalid', 'the request is not an object');
  end if;
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtext('threatlint_directory'), hashtext(coalesce(p ->> 'id', '')));
  -- Holds off a key rotation until commit (rotate_keys), so nothing is sealed with a retired key.
  perform pg_advisory_xact_lock_shared(hashtext('threatlint_keys'));
  v_key := threatlint_private.data_key();
  v_index := threatlint_private.index_key();
  v_status := threatlint_private.directory_organization(p, p ->> 'source', v_key);
  if coalesce(jsonb_typeof(p -> 'creator'), 'null') <> 'null' then
    v_creator := threatlint_private.directory_identity(p -> 'creator', v_key, v_index);
    if not exists (
      select 1 from public.threatlint_organization_members m
      where m.organization_id = p ->> 'id' and m.identity_id = v_creator
    ) then
      perform threatlint_private.directory_membership(p ->> 'id', v_creator, 'administrator', null);
    end if;
  end if;
  return jsonb_build_object('status', v_status);
end
$$;

-- p = {organization: {id, slug, name}, member: {issuer, subject, email?, display_name?}, role,
-- by?: {issuer, subject}}. An unknown organization is recorded as registered. Answers created,
-- existing or updated (a role change ends the old membership).
create or replace function public.threatlint_directory_record_member(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_key text;
  v_index text;
  v_member bigint;
  v_by bigint;
  v_status text;
begin
  if p is null or jsonb_typeof(p) <> 'object' then
    perform threatlint_private.refuse('directory_invalid', 'the request is not an object');
  end if;
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(
    hashtext('threatlint_directory'), hashtext(coalesce(p #>> '{organization,id}', ''))
  );
  -- Holds off a key rotation until commit (rotate_keys), so nothing is sealed with a retired key.
  perform pg_advisory_xact_lock_shared(hashtext('threatlint_keys'));
  v_key := threatlint_private.data_key();
  v_index := threatlint_private.index_key();
  perform threatlint_private.directory_organization(p -> 'organization', 'registered', v_key);
  v_member := threatlint_private.directory_identity(p -> 'member', v_key, v_index);
  if coalesce(jsonb_typeof(p -> 'by'), 'null') <> 'null' then
    v_by := threatlint_private.directory_identity(p -> 'by', v_key, v_index);
  end if;
  v_status := threatlint_private.directory_membership(
    p #>> '{organization,id}', v_member, p ->> 'role', v_by
  );
  return jsonb_build_object('status', v_status);
end
$$;

-- p = {organization_id, member: {issuer, subject}, by?: {issuer, subject}}. Ends the live
-- membership (deleted_at, deleted_by); the row is kept. Answers removed or absent.
create or replace function public.threatlint_directory_remove_member(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_key text;
  v_index text;
  v_org text;
  v_member bigint;
  v_by bigint;
  v_rows integer;
begin
  if p is null or jsonb_typeof(p) <> 'object' then
    perform threatlint_private.refuse('directory_invalid', 'the request is not an object');
  end if;
  if jsonb_typeof(p -> 'organization_id') is distinct from 'string'
      or (p ->> 'organization_id') !~ '^org_[A-Za-z0-9]{1,128}$' then
    perform threatlint_private.refuse('directory_invalid',
      'the organization id is not an Auth0 organization id');
  end if;
  v_org := p ->> 'organization_id';
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtext('threatlint_directory'), hashtext(v_org));
  -- Holds off a key rotation until commit (rotate_keys), so nothing is sealed with a retired key.
  perform pg_advisory_xact_lock_shared(hashtext('threatlint_keys'));
  v_key := threatlint_private.data_key();
  v_index := threatlint_private.index_key();
  v_member := threatlint_private.directory_known_identity(p -> 'member', v_index);
  if v_member is null then
    return jsonb_build_object('status', 'absent');
  end if;
  if coalesce(jsonb_typeof(p -> 'by'), 'null') <> 'null' then
    v_by := threatlint_private.directory_identity(p -> 'by', v_key, v_index);
  end if;
  update public.threatlint_organization_members m set deleted_at = now(), deleted_by = v_by
    where m.organization_id = v_org and m.identity_id = v_member and m.deleted_at is null;
  get diagnostics v_rows = row_count;
  return jsonb_build_object('status', case when v_rows > 0 then 'removed' else 'absent' end);
end
$$;

-- p = {organization: {id, slug, name}, members: [{issuer, subject, email?, display_name?, role}]
-- (at most 10000, rbac.cjs MAX_MEMBERS), listed_at: epoch ms, by?}. A listed member whose live
-- membership started at or after listed_at - 5 s is left as it is (a concurrent add or role change
-- wins); every other listed member is recorded; every live membership that is not listed and started
-- before listed_at - 5 s is ended. Answers {status: 'synced', created, updated, removed, existing}.
create or replace function public.threatlint_directory_sync_members(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_key text;
  v_index text;
  v_org text;
  v_by bigint;
  v_listed_at numeric;
  v_cutoff timestamptz;
  v_member jsonb;
  v_identity bigint;
  v_listed bigint[] := '{}'::bigint[];
  v_created integer := 0;
  v_updated integer := 0;
  v_removed integer := 0;
  v_existing integer := 0;
begin
  if p is null or jsonb_typeof(p) <> 'object' then
    perform threatlint_private.refuse('directory_invalid', 'the request is not an object');
  end if;
  if jsonb_typeof(p -> 'members') is distinct from 'array' then
    perform threatlint_private.refuse('directory_invalid', 'members is not a list');
  end if;
  if jsonb_array_length(p -> 'members') > 10000 then
    perform threatlint_private.refuse('directory_invalid', 'members holds more than 10000 entries');
  end if;
  if jsonb_typeof(p -> 'listed_at') is distinct from 'number'
      or (p ->> 'listed_at')::numeric <> trunc((p ->> 'listed_at')::numeric)
      or (p ->> 'listed_at')::numeric not between 0 and 253402300799999 then
    perform threatlint_private.refuse('directory_invalid',
      'listed_at is not a time in epoch milliseconds');
  end if;
  v_listed_at := (p ->> 'listed_at')::numeric;
  v_cutoff := to_timestamp((v_listed_at - 5000) / 1000);
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(
    hashtext('threatlint_directory'), hashtext(coalesce(p #>> '{organization,id}', ''))
  );
  -- Holds off a key rotation until commit (rotate_keys), so nothing is sealed with a retired key.
  perform pg_advisory_xact_lock_shared(hashtext('threatlint_keys'));
  v_key := threatlint_private.data_key();
  v_index := threatlint_private.index_key();
  perform threatlint_private.directory_organization(p -> 'organization', 'registered', v_key);
  v_org := p #>> '{organization,id}';
  if coalesce(jsonb_typeof(p -> 'by'), 'null') <> 'null' then
    v_by := threatlint_private.directory_identity(p -> 'by', v_key, v_index);
  end if;
  for v_member in
    select e.value from jsonb_array_elements(p -> 'members') with ordinality as e(value, ord)
    order by e.ord
  loop
    v_identity := threatlint_private.directory_identity(v_member, v_key, v_index);
    v_listed := v_listed || v_identity;
    if exists (
      select 1 from public.threatlint_organization_members m
      where m.organization_id = v_org and m.identity_id = v_identity and m.deleted_at is null
        and m.added_at >= v_cutoff
    ) then
      v_existing := v_existing + 1;
      continue;
    end if;
    case threatlint_private.directory_membership(v_org, v_identity, v_member ->> 'role', v_by)
      when 'created' then v_created := v_created + 1;
      when 'updated' then v_updated := v_updated + 1;
      else v_existing := v_existing + 1;
    end case;
  end loop;
  update public.threatlint_organization_members m set deleted_at = now(), deleted_by = v_by
    where m.organization_id = v_org and m.deleted_at is null and m.added_at < v_cutoff
      and m.identity_id <> all (v_listed);
  get diagnostics v_removed = row_count;
  return jsonb_build_object(
    'status', 'synced',
    'created', v_created,
    'updated', v_updated,
    'removed', v_removed,
    'existing', v_existing
  );
end
$$;

-- p = {id, organization: {id, slug, name}, email, role, invited_by: {issuer, subject, ...}, status,
-- expires_at?: epoch ms (required for pending, allowed for awaiting_approval, ignored otherwise),
-- actor?: {issuer, subject, ...}}. Records a missing invitation; an existing id of another
-- organization or email refuses directory_conflict. Appends a status event when (status, expires_at)
-- differs from the latest one. Answers recorded or unchanged.
create or replace function public.threatlint_directory_record_invitation(p jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_key text;
  v_index text;
  v_id text;
  v_org text;
  v_email text;
  v_email_key bytea;
  v_role text;
  v_status text;
  v_expires timestamptz;
  v_inviter bigint;
  v_actor bigint;
  v_stored_org text;
  v_stored_email_key bytea;
  v_last_position integer;
  v_last_status text;
  v_last_expires timestamptz;
begin
  if p is null or jsonb_typeof(p) <> 'object' then
    perform threatlint_private.refuse('directory_invalid', 'the request is not an object');
  end if;
  if jsonb_typeof(p -> 'id') is distinct from 'string'
      or (p ->> 'id') !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$' then
    perform threatlint_private.refuse('directory_invalid', 'the invitation id is malformed');
  end if;
  v_id := p ->> 'id';
  if jsonb_typeof(p -> 'email') is distinct from 'string'
      or char_length(p ->> 'email') > 254
      or (p ->> 'email') !~ '^[^[:space:]@[:cntrl:]]+@[^[:space:]@[:cntrl:]]+\.[^[:space:]@[:cntrl:]]+$' then
    perform threatlint_private.refuse('directory_invalid', 'email is not an email address');
  end if;
  v_email := p ->> 'email';
  v_role := p ->> 'role';
  if v_role is null or v_role not in ('administrator', 'analyst', 'viewer') then
    perform threatlint_private.refuse('directory_invalid',
      'role is not administrator, analyst or viewer');
  end if;
  v_status := p ->> 'status';
  if v_status is null or v_status not in (
    'pending', 'awaiting_approval', 'accepted', 'declined', 'expired', 'revoked', 'send_failed'
  ) then
    perform threatlint_private.refuse('directory_invalid', 'status is not an invitation status');
  end if;
  if v_status in ('pending', 'awaiting_approval')
      and coalesce(jsonb_typeof(p -> 'expires_at'), 'null') <> 'null' then
    if jsonb_typeof(p -> 'expires_at') <> 'number'
        or (p ->> 'expires_at')::numeric <> trunc((p ->> 'expires_at')::numeric)
        or (p ->> 'expires_at')::numeric not between 0 and 253402300799999 then
      perform threatlint_private.refuse('directory_invalid',
        'expires_at is not a time in epoch milliseconds');
    end if;
    v_expires := to_timestamp((p ->> 'expires_at')::numeric / 1000);
  end if;
  if v_status = 'pending' and v_expires is null then
    perform threatlint_private.refuse('directory_invalid', 'a pending invitation needs expires_at');
  end if;
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(
    hashtext('threatlint_directory'), hashtext(coalesce(p #>> '{organization,id}', ''))
  );
  -- Holds off a key rotation until commit (rotate_keys), so nothing is sealed with a retired key.
  perform pg_advisory_xact_lock_shared(hashtext('threatlint_keys'));
  v_key := threatlint_private.data_key();
  v_index := threatlint_private.index_key();
  perform threatlint_private.directory_organization(p -> 'organization', 'registered', v_key);
  v_org := p #>> '{organization,id}';
  v_inviter := threatlint_private.directory_identity(p -> 'invited_by', v_key, v_index);
  if coalesce(jsonb_typeof(p -> 'actor'), 'null') <> 'null' then
    v_actor := threatlint_private.directory_identity(p -> 'actor', v_key, v_index);
  end if;
  v_email_key := threatlint_private.blind('email', lower(btrim(v_email)), v_index);
  insert into public.threatlint_invitations (id, organization_id, email, email_key, role, invited_by)
    values (v_id, v_org, threatlint_private.seal(v_email, v_key), v_email_key, v_role, v_inviter)
    on conflict (id) do nothing;
  select i.organization_id, i.email_key into v_stored_org, v_stored_email_key
    from public.threatlint_invitations i where i.id = v_id
    for update;
  if v_stored_org is distinct from v_org or v_stored_email_key is distinct from v_email_key then
    perform threatlint_private.refuse('directory_conflict',
      'that invitation id belongs to another invitation');
  end if;
  select e.position, e.status, e.expires_at into v_last_position, v_last_status, v_last_expires
    from public.threatlint_invitation_events e
    where e.invitation_id = v_id
    order by e.position desc
    limit 1;
  if v_last_position is not null and v_last_status = v_status
      and v_last_expires is not distinct from v_expires then
    return jsonb_build_object('status', 'unchanged');
  end if;
  insert into public.threatlint_invitation_events (invitation_id, position, status, expires_at, actor_id)
    values (v_id, coalesce(v_last_position + 1, 0), v_status, v_expires, v_actor);
  return jsonb_build_object('status', 'recorded');
end
$$;

-- ── No deletes ───────────────────────────────────────────────────────────────
--
-- Every threatlint table refuses DELETE and TRUNCATE: a Dashboard "Delete row", a stray statement or
-- a cascade from auth.users. The project owner can still disable a trigger on purpose.

do $$
declare
  v record;
begin
  for v in
    select c.oid::regclass as tbl
    from pg_class c
    where c.relkind in ('r', 'p')
      and ((c.relnamespace = 'public'::regnamespace and c.relname like 'threatlint\_%')
        or c.relnamespace = 'threatlint_private'::regnamespace)
  loop
    execute format('drop trigger if exists threatlint_keep_rows on %s', v.tbl);
    execute format('create trigger threatlint_keep_rows before delete on %s '
      || 'for each row execute function threatlint_private.refuse_delete()', v.tbl);
    execute format('drop trigger if exists threatlint_keep_table on %s', v.tbl);
    execute format('create trigger threatlint_keep_table before truncate on %s '
      || 'for each statement execute function threatlint_private.refuse_delete()', v.tbl);
  end loop;
end
$$;

-- ── Row level security and grants ────────────────────────────────────────────
--
-- Supabase's default privileges give anon, authenticated and service_role every right on a new
-- public table, sequence and function: take them all back. With row level security on, no policy and
-- no grant, every API role is denied every table, also through pg_graphql; members reach the library
-- only through its functions, and the gateway only through the directory functions.

do $$
declare
  v record;
begin
  for v in
    select c.oid::regclass as tbl, c.relkind
    from pg_class c
    where c.relkind in ('r', 'p', 'v')
      and ((c.relnamespace = 'public'::regnamespace and c.relname like 'threatlint\_%')
        or c.relnamespace = 'threatlint_private'::regnamespace)
  loop
    if v.relkind <> 'v' then
      execute format('alter table %s enable row level security', v.tbl);
    end if;
    execute format('revoke all on table %s from public, anon, authenticated, service_role', v.tbl);
  end loop;
  -- Every identity sequence owned by a threatlint table, in public or threatlint_private.
  for v in
    select s.oid::regclass as seq
    from pg_class s
      join pg_depend d on d.objid = s.oid and d.classid = 'pg_class'::regclass
        and d.deptype in ('a', 'i')
      join pg_class t on t.oid = d.refobjid
    where s.relkind = 'S'
      and ((t.relnamespace = 'public'::regnamespace and t.relname like 'threatlint\_%')
        or t.relnamespace = 'threatlint_private'::regnamespace)
  loop
    execute format('revoke all on sequence %s from public, anon, authenticated, service_role', v.seq);
  end loop;
  -- Every private function; the four the storage policies call are granted below.
  for v in
    select p.oid::regprocedure as fn
    from pg_proc p
    where p.pronamespace = 'threatlint_private'::regnamespace
  loop
    execute format('revoke all on function %s from public, anon, authenticated, service_role', v.fn);
  end loop;
end
$$;

grant execute on function threatlint_private.is_member(),
  threatlint_private.may_upload(text),
  threatlint_private.may_read(text, timestamptz),
  threatlint_private.may_archive(text, uuid)
  to authenticated;

revoke execute on function public.threatlint_publish_report(jsonb, jsonb),
  public.threatlint_delete_report(text),
  public.threatlint_my_versions(),
  public.threatlint_id_taken(text),
  public.threatlint_list_reports(jsonb),
  public.threatlint_list_findings(jsonb),
  public.threatlint_facets(),
  public.threatlint_get_report(text),
  public.threatlint_stale_objects(integer),
  public.threatlint_me(),
  public.threatlint_report_exists(text),
  public.threatlint_report_file(text),
  public.threatlint_archive_plan(integer)
  from public, anon, service_role;
grant execute on function public.threatlint_publish_report(jsonb, jsonb),
  public.threatlint_delete_report(text),
  public.threatlint_my_versions(),
  public.threatlint_id_taken(text),
  public.threatlint_list_reports(jsonb),
  public.threatlint_list_findings(jsonb),
  public.threatlint_facets(),
  public.threatlint_get_report(text),
  public.threatlint_stale_objects(integer),
  public.threatlint_me(),
  public.threatlint_report_exists(text),
  public.threatlint_report_file(text),
  public.threatlint_archive_plan(integer)
  to authenticated;

revoke execute on function public.threatlint_directory_record_organization(jsonb),
  public.threatlint_directory_record_member(jsonb),
  public.threatlint_directory_remove_member(jsonb),
  public.threatlint_directory_sync_members(jsonb),
  public.threatlint_directory_record_invitation(jsonb)
  from public, anon, authenticated;
grant execute on function public.threatlint_directory_record_organization(jsonb),
  public.threatlint_directory_record_member(jsonb),
  public.threatlint_directory_remove_member(jsonb),
  public.threatlint_directory_sync_members(jsonb),
  public.threatlint_directory_record_invitation(jsonb)
  to service_role;

-- ── Catalog check ────────────────────────────────────────────────────────────

do $$
declare
  v record;
begin
  for v in
    select c.oid::regclass as tbl, c.relrowsecurity,
      (select count(*) from pg_trigger t
        where t.tgrelid = c.oid and not t.tgisinternal
          and t.tgname in ('threatlint_keep_rows', 'threatlint_keep_table')) as triggers
    from pg_class c
    where c.relkind in ('r', 'p')
      and ((c.relnamespace = 'public'::regnamespace and c.relname like 'threatlint\_%')
        or c.relnamespace = 'threatlint_private'::regnamespace)
  loop
    if not v.relrowsecurity or v.triggers <> 2 then
      raise exception 'Table % lacks row level security or its no-delete triggers', v.tbl;
    end if;
  end loop;
  -- A key to auth.users may cascade: the threatlint_keep_rows trigger checked above refuses the
  -- cascade's delete. A key that sets null or a default on delete would update instead, so none may.
  for v in
    select c.conrelid::regclass as tbl, c.conname
    from pg_constraint c join pg_class t on t.oid = c.conrelid
    where c.contype = 'f' and c.confdeltype <> 'r'
      and not (c.confdeltype = 'c' and c.confrelid = 'auth.users'::regclass)
      and ((t.relnamespace = 'public'::regnamespace and t.relname like 'threatlint\_%')
        or t.relnamespace = 'threatlint_private'::regnamespace)
  loop
    raise exception 'Foreign key % of % neither restricts deletes nor is refused by the no-delete trigger',
      v.conname, v.tbl;
  end loop;
end
$$;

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

-- A member reads their own files (not a deleted report's or a replaced version's, except while
-- their move is planned), and another member's files only of a live report's current version
-- (threatlint_private.may_read). The archive is read by no one after its move.
drop policy if exists "threatlint: members read reports" on storage.objects;
create policy "threatlint: members read reports" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'threatlint-reports'
    and threatlint_private.may_read(name, greatest(created_at, updated_at))
  );

-- An upload, and the move of a member's own file into the archive: Storage's move keeps the object's
-- id and updates its name, so the check sees the new name and the source's id
-- (threatlint_private.may_archive). No other update passes, so a file is never overwritten, and no
-- member may delete one. Storage keeps custom metadata of an object (the x-metadata header, up to
-- 1 MiB) in storage.objects.user_metadata, which no byte cap counts, so where Storage has that column
-- an object must carry none: null, or the {} Storage writes when an upload sends none (Threatlint
-- never does).
do $$
declare
  v_no_metadata text := '';
begin
  if exists (
    select 1 from pg_attribute a
    where a.attrelid = 'storage.objects'::regclass and a.attname = 'user_metadata'
      and a.attnum > 0 and not a.attisdropped
  ) then
    v_no_metadata := ' and coalesce(user_metadata, ''{}''::jsonb) = ''{}''::jsonb';
  end if;

  drop policy if exists "threatlint: members upload own reports" on storage.objects;
  execute 'create policy "threatlint: members upload own reports" on storage.objects
    for insert to authenticated
    with check (
      bucket_id = ''threatlint-reports'' and (select threatlint_private.may_upload(name))'
      || v_no_metadata || '
    )';

  drop policy if exists "threatlint: members replace own reports" on storage.objects;
  drop policy if exists "threatlint: members archive own reports" on storage.objects;
  execute 'create policy "threatlint: members archive own reports" on storage.objects
    for update to authenticated
    using (
      bucket_id = ''threatlint-reports''
      and owner_id = (select auth.uid())::text
      and (storage.foldername(name))[1] = (select auth.uid())::text
    )
    with check (
      bucket_id = ''threatlint-reports'' and (select threatlint_private.may_archive(name, id))'
      || v_no_metadata || '
    )';
end
$$;

drop policy if exists "threatlint: members delete own reports" on storage.objects;
