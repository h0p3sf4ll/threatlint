-- The shared report library of signed-in desktop Workbenches, in a Supabase project
-- (deploy/supabase/README.md).
--
-- Apply it as the project's postgres role: in the Dashboard SQL editor, or with the Supabase MCP
-- apply_migration. It can be applied again: tables and indexes are created only when missing,
-- functions are replaced, every policy is dropped and created again, the grants are applied again,
-- and the storage bucket is set back to private with its limits.
--
-- What it creates:
--
-- * public.threatlint_members: who may use the library. Only the project owner adds and removes
--   rows (SQL editor); a member cannot add anyone or rename themselves.
-- * public.threatlint_reports and public.threatlint_findings: one row per shared report and one per
--   finding, with the column names of the web gateway's library (web/lib/data/report-library-pg.cjs).
--   A deleted report keeps its row as a tombstone (deleted_at), so it is never published again.
-- * The private bucket threatlint-reports for the Markdown, PDF and Word files, named
--   <owner uuid>/<report id>/<version>/report.<md|pdf|docx>.
-- * The RPCs the Workbench calls through the Data API (public.threatlint_*), and helpers in the
--   schema threatlint_private, which is never exposed.
--
-- The API roles read through row level security and never write a table: every write is a
-- security definer RPC that checks its caller (auth.uid(), a member, the report's owner) itself.
-- A refusal is raised as SQLSTATE P0001 with the message '<code>: <text>'; a caller who is not a
-- member gets SQLSTATE 42501 'not_member: ...'.

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
begin
  if to_regclass('storage.objects') is null or to_regprocedure('auth.uid()') is null then
    raise exception 'This migration needs a Supabase project: the auth and storage schemas are missing';
  end if;
  if not exists (select 1 from pg_roles where rolname = 'anon')
      or not exists (select 1 from pg_roles where rolname = 'authenticated') then
    raise exception 'This migration needs the Supabase API roles anon and authenticated';
  end if;
  -- The security definer helpers read storage.objects, whose row level security only the
  -- project's postgres role (or a superuser) bypasses.
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
end
$$;

-- A project with later migrations (0002 and on) must not get this file's functions, grants and
-- policies back. The rest of this run becomes read-only, so every following statement fails and
-- changes nothing, whether the run is one transaction or not. Apply only the latest file.
do $$
begin
  if to_regclass('public.threatlint_report_versions') is not null then
    perform set_config('transaction_read_only', 'on', true);
    perform set_config('default_transaction_read_only', 'on', false);
    raise warning 'This project has later threatlint migrations: apply only the latest file in deploy/supabase/migrations';
  end if;
end
$$;

create schema if not exists threatlint_private;
-- No API role needs the schema: the policies reach is_member and may_upload by OID (they need only
-- EXECUTE, granted below), and every RPC body that names threatlint_private is security definer, so
-- it runs as the owner. Without USAGE, no signed-in user can call a helper directly, also one a later
-- migration adds here: PostgreSQL grants EXECUTE on every new function to PUBLIC, a global default
-- that a per-schema ALTER DEFAULT PRIVILEGES cannot revoke.
revoke all on schema threatlint_private from public, anon, authenticated;

-- ── Tables ───────────────────────────────────────────────────────────────────

create table if not exists public.threatlint_members (
  user_id uuid primary key references auth.users (id) on delete cascade,
  -- Shown to every member as the owner of a report: one trimmed line without control, bidi or
  -- invisible format characters (written as regex escapes, so that a reader sees them).
  display_name text not null constraint threatlint_members_display_name_check check (
    char_length(display_name) between 1 and 80
    and display_name = btrim(display_name)
    and display_name !~ '[[:cntrl:]\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]'
  ),
  email text not null constraint threatlint_members_email_check check (
    char_length(email) between 3 and 320
  ),
  added_at timestamptz not null default now()
);
-- No two members whose names look alike after compatibility folding (Alice, ALICE, fullwidth Alice).
create unique index if not exists threatlint_members_display_name_key
  on public.threatlint_members (lower(normalize(display_name, NFKC)));

create table if not exists public.threatlint_reports (
  id text primary key check (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$'),
  owner_id uuid not null references auth.users (id) on delete cascade,
  -- The Workbench installation that last published it (a random UUID of that installation).
  origin text not null check (
    origin ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  ),
  agent_id text not null check (agent_id ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
  label text not null default '' check (char_length(label) <= 200),
  title text not null check (char_length(title) between 1 and 500),
  source_kind text not null default 'other' check (
    source_kind in ('agent-review', 'scan-import', 'scanner-review', 'mcp-client-review', 'other')
  ),
  source_label text not null default '' check (char_length(source_label) <= 200),
  workspace text not null default '' check (char_length(workspace) <= 200),
  -- Epoch milliseconds; threatlint_publish_report refuses a time more than a day ahead.
  created_at bigint not null check (created_at between 0 and 253402300799999),
  summary text not null default '' check (char_length(summary) <= 8000),
  -- The byte limits of quality, upload and evidence (as jsonb text) hold the most library-model.cjs
  -- keeps at 3 bytes a character (its text has no control characters, which jsonb would escape):
  -- 200 quality issues of 1000 characters and a note, an upload's 8000 characters of links,
  -- messages and warnings, 50 evidence entries of 500 characters.
  quality jsonb not null default '{}'::jsonb constraint threatlint_reports_quality_check check (
    jsonb_typeof(quality) = 'object' and octet_length(quality::text) <= 1048576
  ),
  conversion_note text not null default '' check (char_length(conversion_note) <= 2000),
  finding_count integer not null default 0 check (finding_count between 0 and 5000),
  severity_counts jsonb not null default '{}'::jsonb check (
    jsonb_typeof(severity_counts) = 'object' and octet_length(severity_counts::text) <= 1024
  ),
  upload jsonb constraint threatlint_reports_upload_check check (
    upload is null or (jsonb_typeof(upload) = 'object' and octet_length(upload::text) <= 65536)
  ),
  local jsonb check (
    local is null or (jsonb_typeof(local) = 'object' and octet_length(local::text) <= 1024)
  ),
  formats jsonb not null default '{"md": true, "pdf": false, "docx": false}'::jsonb,
  has_pdf boolean not null default false,
  has_docx boolean not null default false,
  -- The local library's manifest version: 24 hex digits, part of every object name.
  version text not null check (version ~ '^[0-9a-f]{24}$'),
  -- What the report counts against the byte quotas: its files plus its report and finding JSON.
  bytes bigint not null default 0 check (bytes >= 0),
  published_at bigint not null,
  updated_at bigint not null,
  deleted_at bigint,
  deleted_by uuid,
  constraint threatlint_reports_id_owner_key unique (id, owner_id),
  constraint threatlint_reports_formats_check check (
    formats = jsonb_build_object('md', true, 'pdf', has_pdf, 'docx', has_docx)
  )
);
create index if not exists threatlint_reports_created_idx
  on public.threatlint_reports (created_at desc, id);
create index if not exists threatlint_reports_owner_idx on public.threatlint_reports (owner_id);

create table if not exists public.threatlint_findings (
  report_id text not null,
  owner_id uuid not null,
  position integer not null check (position between 0 and 4999),
  finding_id text not null check (char_length(finding_id) between 1 and 64),
  title text not null default '' check (char_length(title) <= 500),
  severity text not null default 'UNSPECIFIED' check (
    severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED')
  ),
  severity_rank smallint not null default 5,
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
  created_at bigint not null,
  -- Natural finding-id order (FP-2 before FP-10), compared COLLATE "C": threatlint_private.finding_id_key.
  id_key text not null default '' check (char_length(id_key) <= 200),
  primary key (report_id, position),
  constraint threatlint_findings_severity_rank_check check (
    severity_rank = array_position(
      array['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED']::text[], severity
    ) - 1
  ),
  -- A finding belongs to a report of its own owner: no member can attach one to another's report.
  constraint threatlint_findings_report_fkey foreign key (report_id, owner_id)
    references public.threatlint_reports (id, owner_id) on delete cascade
);
create index if not exists threatlint_findings_order_idx
  on public.threatlint_findings (severity_rank, created_at desc, id_key collate "C");
create index if not exists threatlint_findings_report_idx
  on public.threatlint_findings (report_id, finding_id);
create index if not exists threatlint_findings_owner_idx on public.threatlint_findings (owner_id);

-- ── Private helpers ──────────────────────────────────────────────────────────

-- Whether the caller is a member: a signed-in, non-anonymous user with a threatlint_members row.
create or replace function threatlint_private.is_member()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) = false
    and exists (select 1 from public.threatlint_members m where m.user_id = auth.uid())
$$;

-- Whether the caller may write the storage object p_name: a member writing
-- <own uuid>/<report id>/<version>/report.<md|pdf|docx>, for a report id no other member owns,
-- while their folder holds fewer than 6100 objects and less than 2 GiB + 128 MiB (the owner byte
-- quota of threatlint_publish_report with its minor-update headroom). Both caps count every object of
-- the folder, replaced and refused versions too until threatlint_stale_objects' sweep removes them,
-- so a member near the publish quota can reach them first.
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

-- Raises the refusal '<p_code>: <p_text>' (SQLSTATE P0001).
create or replace function threatlint_private.refuse(p_code text, p_text text)
returns void
language plpgsql
set search_path = ''
as $$
begin
  raise exception using errcode = 'P0001', message = p_code || ': ' || p_text;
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
set search_path = ''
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

-- library-model.cjs findingIdKey: every run of digits becomes its length (two digits) and its value
-- without leading zeros, so FP-2 sorts before FP-10 in byte order.
create or replace function threatlint_private.finding_id_key(p_id text)
returns text
language sql
immutable
strict
set search_path = ''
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
set search_path = ''
as $$
  select case
    when p_bytes >= 1073741824 then trim_scale(round(p_bytes / 1073741824, 1))::text || ' GiB'
    when p_bytes >= 1048576 then trim_scale(round(p_bytes / 1048576, 1))::text || ' MiB'
    when p_bytes >= 1024 then trim_scale(round(p_bytes / 1024, 1))::text || ' KiB'
    else p_bytes::text || ' bytes'
  end
$$;

-- ── RPCs ─────────────────────────────────────────────────────────────────────
--
-- Every RPC sets statement_timeout = '25s'. PostgREST 12 and later (as Supabase runs it) apply a
-- function's statement_timeout to the request's transaction before calling it, so through the Data
-- API 25 s is the limit. A function's own SET does not extend a statement already running: called
-- any other way (an older PostgREST, plain SQL), the caller's timeout applies, for the authenticated
-- role 8 s by Supabase's default. Waits for a lock are bounded separately (lock_timeout 3 s, below),
-- so a cancelled statement (57014) is the function's own work running long, never a queue.

-- Publishes one report version of the caller: p_report holds the report columns (snake_case
-- column names; the camelCase keys of library-model.cjs normalizePublishedReport are accepted too)
-- with id, version, origin and formats {md, pdf, docx}; p_findings is the array of its findings in
-- position order. Every declared file must already be in the bucket under the caller's folder.
-- Answers {status: 'published', id, version, previous_version}, {status: 'unchanged', id, version}
-- for the version the library holds, or {status: 'deleted', id} for a report its owner deleted.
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
  -- The rows one member may have, live and deleted: tombstones count against no other quota.
  c_owner_rows constant bigint := 10 * 2000;
  c_owner_bytes constant numeric := 2147483648;
  c_owner_findings constant bigint := 100000;
  c_scope_reports constant bigint := 20000;
  c_scope_bytes constant numeric := 21474836480;
  c_scope_findings constant bigint := 500000;
  v_uid uuid := auth.uid();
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
  v_count integer;
  v_bad record;
  v_existing public.threatlint_reports%rowtype;
  v_held boolean := false;
  v_format text;
  v_size bigint;
  v_files numeric := 0;
  v_bytes numeric;
  v_severity_counts jsonb;
  v_owner_reports bigint;
  v_owner_rows bigint;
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

  -- One publish at a time per member, so the member's own quotas below (and the bound on their rows)
  -- are exact. The library's quotas are approximate: publishes of different members run side by
  -- side, and each counts without the other's report. A wait for a lock (this member's other publish,
  -- or the row of an id another member is writing) ends after 3 s with SQLSTATE 55P03, which the
  -- Workbench retries on a later pass, so a queue never runs into the statement timeout.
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
    if v_existing.version = v_version then
      return jsonb_build_object('status', 'unchanged', 'id', v_id, 'version', v_version);
    end if;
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
  -- most 64 KiB more) may use a sixteenth of a byte quota as headroom.
  select count(*) filter (where r.owner_id = v_uid),
      coalesce(sum(r.bytes) filter (where r.owner_id = v_uid), 0),
      coalesce(sum(r.finding_count) filter (where r.owner_id = v_uid), 0),
      count(*),
      coalesce(sum(r.bytes), 0),
      coalesce(sum(r.finding_count), 0)
    into v_owner_reports, v_owner_bytes, v_owner_findings,
      v_scope_reports, v_scope_bytes, v_scope_findings
    from public.threatlint_reports r
    where r.deleted_at is null and r.id <> v_id;
  v_minor := v_held and v_count <= v_existing.finding_count
    and v_bytes - v_existing.bytes <= 65536;
  if v_minor then
    v_slack_owner := floor(c_owner_bytes / 16);
    v_slack_scope := floor(c_scope_bytes / 16);
  end if;
  v_grows := not v_held or v_bytes > v_existing.bytes;
  v_adds := not v_held or v_count > v_existing.finding_count;
  if not v_held and v_owner_reports + 1 > c_owner_reports then
    perform threatlint_private.refuse('library_quota_exceeded:ownerReports',
      'Not published: you already keep ' || v_owner_reports
        || ' reports in the library, the most one member may keep. '
        || 'Delete reports you no longer need from the Report library.');
  end if;
  if not v_held then
    select count(*) into v_owner_rows from public.threatlint_reports r where r.owner_id = v_uid;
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

  select jsonb_build_object(
      'CRITICAL', count(*) filter (where x.severity = 'CRITICAL'),
      'HIGH', count(*) filter (where x.severity = 'HIGH'),
      'MEDIUM', count(*) filter (where x.severity = 'MEDIUM'),
      'LOW', count(*) filter (where x.severity = 'LOW'),
      'INFO', count(*) filter (where x.severity = 'INFO'),
      'UNSPECIFIED', count(*) filter (where x.severity = 'UNSPECIFIED'))
    into v_severity_counts
    from (
      select coalesce(nullif(e ->> 'severity', ''), 'UNSPECIFIED') as severity
      from jsonb_array_elements(p_findings) e
    ) x;

  begin
    insert into public.threatlint_reports as r (
      id, owner_id, origin, agent_id, label, title, source_kind, source_label, workspace,
      created_at, summary, quality, conversion_note, finding_count, severity_counts, upload,
      local, formats, has_pdf, has_docx, version, bytes, published_at, updated_at
    ) values (
      v_id, v_uid, v_origin, v_agent_id, v_label, v_title, v_source_kind, v_source_label,
      v_workspace, v_created_at, v_summary, v_quality, v_conversion_note, v_count,
      v_severity_counts, v_upload, v_local,
      jsonb_build_object('md', true, 'pdf', v_pdf, 'docx', v_docx), v_pdf, v_docx, v_version,
      v_bytes::bigint, v_now, v_now
    )
    on conflict (id) do update set
      origin = excluded.origin, agent_id = excluded.agent_id, label = excluded.label,
      title = excluded.title, source_kind = excluded.source_kind,
      source_label = excluded.source_label, workspace = excluded.workspace,
      created_at = excluded.created_at, summary = excluded.summary, quality = excluded.quality,
      conversion_note = excluded.conversion_note, finding_count = excluded.finding_count,
      severity_counts = excluded.severity_counts, upload = excluded.upload, local = excluded.local,
      formats = excluded.formats, has_pdf = excluded.has_pdf, has_docx = excluded.has_docx,
      version = excluded.version, bytes = excluded.bytes, updated_at = excluded.updated_at
    where r.owner_id = v_uid and r.deleted_at is null;
    get diagnostics v_rows = row_count;
    if v_rows = 0 then
      perform threatlint_private.refuse(
        'library_owner_conflict',
        'Report ' || v_id || ' belongs to another member of this library; it was not replaced'
      );
    end if;

    delete from public.threatlint_findings f where f.report_id = v_id;
    insert into public.threatlint_findings (
      report_id, owner_id, position, finding_id, title, severity, severity_rank, confidence,
      disposition, unverified, rule, cwe, scanner, location, fingerprint, body, evidence, located,
      created_at, id_key
    )
    select v_id, v_uid, x.position, x.finding_id, x.title, x.severity,
        array_position(
          array['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED']::text[], x.severity
        ) - 1,
        x.confidence, x.disposition, x.unverified, x.rule, x.cwe, x.scanner, x.location,
        x.fingerprint, x.body, x.evidence, x.located, v_created_at,
        threatlint_private.finding_id_key(x.finding_id)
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
  exception
    when check_violation or not_null_violation or data_exception then
      get stacked diagnostics v_constraint = constraint_name, v_message = message_text;
      perform threatlint_private.refuse(
        'library_invalid_report',
        case v_constraint
          when 'threatlint_findings_evidence_check' then
            'the evidence of one of its findings is larger than the shared library accepts (128 KiB)'
          when 'threatlint_reports_quality_check' then
            'its quality notes are larger than the shared library accepts (1 MiB)'
          when 'threatlint_reports_upload_check' then
            'its upload record is larger than the shared library accepts (64 KiB)'
          else coalesce('it breaks the library rule ' || nullif(v_constraint, ''), v_message)
        end
      );
  end;

  return jsonb_build_object(
    'status', 'published',
    'id', v_id,
    'version', v_version,
    'previous_version', case when v_held then v_existing.version end
  );
end
$$;

-- Deletes the caller's report p_id: its findings and texts are removed and the row stays as a
-- tombstone, so no Workbench publishes it again. The tombstone keeps the id, owner, title, source
-- kind, installation (origin), version, formats and times; its label, source label, workspace and
-- agent are cleared. Answers {id, version, formats} (the files the
-- caller should delete from the bucket), null for a report that is missing or already deleted, and
-- refuses another member's report with library_delete_forbidden.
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
  v_name text;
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
    select m.display_name into v_name
      from public.threatlint_members m where m.user_id = v_row.owner_id;
    perform threatlint_private.refuse(
      'library_delete_forbidden', 'Only ' || coalesce(v_name, 'its owner') || ' can delete this report'
    );
  end if;
  delete from public.threatlint_findings f where f.report_id = p_id;
  update public.threatlint_reports r set
      label = '', source_label = '', workspace = '', agent_id = 'deleted',
      summary = '', quality = '{}'::jsonb, upload = null, local = null, conversion_note = '',
      finding_count = 0, severity_counts = '{}'::jsonb, bytes = 0,
      deleted_at = v_now, deleted_by = v_uid, updated_at = v_now
    where r.id = p_id;
  return jsonb_build_object('id', p_id, 'version', v_row.version, 'formats', v_row.formats);
end
$$;

-- {"<report id>": "<version>" | "deleted"} for every report the caller owns.
create or replace function public.threatlint_my_versions()
returns jsonb
language sql
stable
security invoker
set search_path = ''
set statement_timeout = '25s'
as $$
  select coalesce(
    jsonb_object_agg(r.id, case when r.deleted_at is null then r.version else 'deleted' end),
    '{}'::jsonb
  )
  from public.threatlint_reports r
  where r.owner_id = auth.uid()
$$;

-- Whether another member holds report p_id, live or deleted. Storage refuses an upload under such
-- an id (may_upload counts deleted reports too), and RLS hides other members' deleted reports, so
-- the Workbench asks this to tell another member's id from its own storage cap. Report ids are
-- random UUIDs: the answer tells a member nothing about anyone's reports.
create or replace function public.threatlint_id_taken(p_id text)
returns boolean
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
    raise exception using errcode = '42501',
      message = 'not_member: you are not a member of this library';
  end if;
  return exists (
    select 1 from public.threatlint_reports r
    where r.id = p_id and r.owner_id <> v_uid
  );
end
$$;

-- The report list: p = {q, source, agent, mine, limit, offset}, filtered and ordered as
-- report-library-pg.cjs list() (newest first, then id). Answers {total, items: [row]}.
create or replace function public.threatlint_list_reports(p jsonb default '{}'::jsonb)
returns jsonb
language sql
stable
security invoker
set search_path = ''
set statement_timeout = '25s'
as $$
  with args as (
    select lower(coalesce(p ->> 'q', '')) as q,
      coalesce(p ->> 'source', '') as source,
      coalesce(p ->> 'agent', '') as agent,
      coalesce((p ->> 'mine')::boolean, false) as mine,
      least(greatest(coalesce((p ->> 'limit')::numeric, 50), 1), 200)::integer as lim,
      least(greatest(coalesce((p ->> 'offset')::numeric, 0), 0), 1000000)::integer as off
  ), matched as (
    select r.*
    from public.threatlint_reports r cross join args a
    where r.deleted_at is null
      and (not a.mine or r.owner_id = auth.uid())
      and (a.source = '' or r.source_kind = a.source)
      and (a.agent = '' or r.agent_id = a.agent)
      and (a.q = ''
        or strpos(lower(r.title), a.q) > 0
        or strpos(lower(r.label), a.q) > 0
        or strpos(lower(r.workspace), a.q) > 0
        or strpos(lower(r.source_label), a.q) > 0)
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
        'owner_id', g.owner_id,
        'owner_name', coalesce(mb.display_name, ''),
        'origin', g.origin,
        'agent_id', g.agent_id,
        'label', g.label,
        'title', g.title,
        'source_kind', g.source_kind,
        'source_label', g.source_label,
        'workspace', g.workspace,
        'created_at', g.created_at,
        'finding_count', g.finding_count,
        'severity_counts', g.severity_counts,
        'upload', g.upload,
        'local', g.local,
        'quality_status', g.quality ->> 'status',
        'quality_issue_count', jsonb_array_length(case when jsonb_typeof(g.quality -> 'issues') = 'array'
          then g.quality -> 'issues' else '[]'::jsonb end),
        'has_pdf', g.has_pdf,
        'has_docx', g.has_docx,
        'version', g.version
      ) order by g.created_at desc, g.id collate "C")
      from page g left join public.threatlint_members mb on mb.user_id = g.owner_id
    ), '[]'::jsonb)
  )
$$;

-- The findings list: p = {q, severity, disposition, source, report, mine, limit, offset}, filtered
-- and ordered as report-library-pg.cjs findings() (severity, newest report, natural finding id).
-- Answers {total, items: [row]}; rows carry no body or evidence.
create or replace function public.threatlint_list_findings(p jsonb default '{}'::jsonb)
returns jsonb
language sql
stable
security invoker
set search_path = ''
set statement_timeout = '25s'
as $$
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
    select f.report_id, f.position, f.finding_id, f.title, f.severity, f.severity_rank,
      f.confidence, f.disposition, f.unverified, f.rule, f.cwe, f.scanner, f.location,
      f.fingerprint, f.created_at, f.id_key,
      r.title as report_title, r.source_kind, r.source_label, r.created_at as report_created_at,
      r.owner_id, r.local, r.origin
    from public.threatlint_findings f
      join public.threatlint_reports r on r.id = f.report_id
      cross join args a
    where r.deleted_at is null
      and (not a.mine or r.owner_id = auth.uid())
      and (a.source = '' or r.source_kind = a.source)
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
        or strpos(lower(r.title), a.q) > 0)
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
        'created_at', g.report_created_at,
        'owner_id', g.owner_id,
        'owner_name', coalesce(mb.display_name, ''),
        'local', g.local,
        'origin', g.origin
      ) order by g.severity_rank, g.created_at desc, g.id_key collate "C",
        g.finding_id collate "C", g.report_id collate "C", g.position)
      from page g left join public.threatlint_members mb on mb.user_id = g.owner_id
    ), '[]'::jsonb)
  )
$$;

-- The grouped counts report-library-pg.cjs facets() reads, for library-model.cjs emptyFacets,
-- addReportFacet and addFindingFacet: {reports: [{source_kind, mine, count}],
-- findings: [{severity, disposition, unverified, mine, count}]}.
create or replace function public.threatlint_facets()
returns jsonb
language sql
stable
security invoker
set search_path = ''
set statement_timeout = '25s'
as $$
  select jsonb_build_object(
    'reports', coalesce((
      select jsonb_agg(jsonb_build_object(
        'source_kind', g.source_kind, 'mine', g.mine, 'count', g.count
      ) order by g.source_kind, g.mine)
      from (
        select r.source_kind, coalesce(r.owner_id = auth.uid(), false) as mine, count(*) as count
        from public.threatlint_reports r
        where r.deleted_at is null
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
          coalesce(r.owner_id = auth.uid(), false) as mine, count(*) as count
        from public.threatlint_findings f
          join public.threatlint_reports r on r.id = f.report_id
        where r.deleted_at is null
        group by 1, 2, 3, 4
      ) g
    ), '[]'::jsonb)
  )
$$;

-- One live report: {report: row, findings: [row in position order]}, or null.
create or replace function public.threatlint_get_report(p_id text)
returns jsonb
language sql
stable
security invoker
set search_path = ''
set statement_timeout = '25s'
as $$
  select (
    select jsonb_build_object(
      'report', jsonb_build_object(
        'id', r.id,
        'owner_id', r.owner_id,
        'owner_name', coalesce(mb.display_name, ''),
        'origin', r.origin,
        'agent_id', r.agent_id,
        'label', r.label,
        'title', r.title,
        'source_kind', r.source_kind,
        'source_label', r.source_label,
        'workspace', r.workspace,
        'created_at', r.created_at,
        'finding_count', r.finding_count,
        'severity_counts', r.severity_counts,
        'upload', r.upload,
        'local', r.local,
        'quality', r.quality,
        'quality_status', r.quality ->> 'status',
        'quality_issue_count', jsonb_array_length(case when jsonb_typeof(r.quality -> 'issues') = 'array'
          then r.quality -> 'issues' else '[]'::jsonb end),
        'summary', r.summary,
        'conversion_note', r.conversion_note,
        'has_pdf', r.has_pdf,
        'has_docx', r.has_docx,
        'formats', r.formats,
        'version', r.version,
        'published_at', r.published_at,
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
        where f.report_id = r.id
      ), '[]'::jsonb)
    )
    from public.threatlint_reports r
      left join public.threatlint_members mb on mb.user_id = r.owner_id
    where r.id = p_id and r.deleted_at is null
  )
$$;

-- The names of the caller's objects in the bucket that no live report version of theirs uses (a
-- deleted report, a replaced version, an upload whose publish was refused), uploaded or re-uploaded
-- more than an hour ago so no publish in progress loses its files: at most p_limit (1 to 1000) names,
-- as a list. A re-upload (x-upsert) keeps created_at and moves updated_at, so both are compared.
create or replace function public.threatlint_stale_objects(p_limit integer default 1000)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
set statement_timeout = '25s'
as $$
declare
  v_uid uuid := auth.uid();
  v_names jsonb;
begin
  if v_uid is null or not threatlint_private.is_member() then
    raise exception using errcode = '42501',
      message = 'not_member: you are not a member of this library';
  end if;
  select coalesce(jsonb_agg(s.name order by s.name collate "C"), '[]'::jsonb) into v_names
  from (
    select o.name
    from storage.objects o
    where o.bucket_id = 'threatlint-reports'
      and starts_with(o.name, v_uid::text || '/')
      and greatest(o.created_at, o.updated_at) < now() - interval '1 hour'
      and not exists (
        select 1 from public.threatlint_reports r
        where r.owner_id = v_uid and r.deleted_at is null
          and r.id = split_part(o.name, '/', 2) and r.version = split_part(o.name, '/', 3)
      )
    order by o.name collate "C"
    limit least(greatest(coalesce(p_limit, 1000), 1), 1000)
  ) s;
  return v_names;
end
$$;

-- ── Row level security and grants ────────────────────────────────────────────

alter table public.threatlint_members enable row level security;
alter table public.threatlint_reports enable row level security;
alter table public.threatlint_findings enable row level security;

-- Supabase's default privileges give anon and authenticated every right on a new public table:
-- take them all back, then let members read only.
revoke all on table public.threatlint_members, public.threatlint_reports,
  public.threatlint_findings from public, anon, authenticated;
grant select on table public.threatlint_members, public.threatlint_reports,
  public.threatlint_findings to authenticated;

drop policy if exists threatlint_members_select on public.threatlint_members;
create policy threatlint_members_select on public.threatlint_members
  for select to authenticated
  using ((select threatlint_private.is_member()));

-- Members read every live report; an owner also reads their own tombstones (threatlint_my_versions).
drop policy if exists threatlint_reports_select on public.threatlint_reports;
create policy threatlint_reports_select on public.threatlint_reports
  for select to authenticated
  using (
    (select threatlint_private.is_member())
    and (deleted_at is null or owner_id = (select auth.uid()))
  );

drop policy if exists threatlint_findings_select on public.threatlint_findings;
create policy threatlint_findings_select on public.threatlint_findings
  for select to authenticated
  using (
    (select threatlint_private.is_member())
    and exists (
      select 1 from public.threatlint_reports r
      where r.id = threatlint_findings.report_id and r.deleted_at is null
    )
  );

revoke execute on function threatlint_private.is_member() from public, anon;
grant execute on function threatlint_private.is_member() to authenticated;
revoke execute on function threatlint_private.may_upload(text) from public, anon;
grant execute on function threatlint_private.may_upload(text) to authenticated;
revoke execute on function threatlint_private.refuse(text, text),
  threatlint_private.text_field(jsonb, integer, text, boolean),
  threatlint_private.finding_id_key(text),
  threatlint_private.size_text(numeric)
  from public, anon, authenticated;

revoke execute on function public.threatlint_publish_report(jsonb, jsonb),
  public.threatlint_delete_report(text),
  public.threatlint_my_versions(),
  public.threatlint_list_reports(jsonb),
  public.threatlint_list_findings(jsonb),
  public.threatlint_facets(),
  public.threatlint_get_report(text),
  public.threatlint_stale_objects(integer),
  public.threatlint_id_taken(text)
  from public, anon;
grant execute on function public.threatlint_publish_report(jsonb, jsonb),
  public.threatlint_delete_report(text),
  public.threatlint_my_versions(),
  public.threatlint_list_reports(jsonb),
  public.threatlint_list_findings(jsonb),
  public.threatlint_facets(),
  public.threatlint_get_report(text),
  public.threatlint_stale_objects(integer),
  public.threatlint_id_taken(text)
  to authenticated;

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

-- A member reads their own files, and another member's files only of a live report's current
-- version (never a pending upload, a replaced version or a deleted report).
drop policy if exists "threatlint: members read reports" on storage.objects;
create policy "threatlint: members read reports" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'threatlint-reports'
    and (select threatlint_private.is_member())
    and (
      (storage.foldername(name))[1] = (select auth.uid())::text
      or exists (
        select 1 from public.threatlint_reports r
        where r.deleted_at is null
          and r.owner_id::text = (storage.foldername(objects.name))[1]
          and r.id = (storage.foldername(objects.name))[2]
          and r.version = (storage.foldername(objects.name))[3]
      )
    )
  );

-- An upload, and an upsert of a file the member uploaded before. Storage keeps custom metadata of an
-- object (the x-metadata header, up to 1 MiB) in storage.objects.user_metadata, which no byte cap
-- counts, so where Storage has that column an object must carry none: null, or the {} Storage writes
-- when an upload sends none (Threatlint never does).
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
  execute 'create policy "threatlint: members replace own reports" on storage.objects
    for update to authenticated
    using (
      bucket_id = ''threatlint-reports''
      and owner_id = (select auth.uid())::text
      and (storage.foldername(name))[1] = (select auth.uid())::text
    )
    with check (
      bucket_id = ''threatlint-reports'' and (select threatlint_private.may_upload(name))'
      || v_no_metadata || '
    )';
end
$$;

drop policy if exists "threatlint: members delete own reports" on storage.objects;
create policy "threatlint: members delete own reports" on storage.objects
  for delete to authenticated
  using (bucket_id = 'threatlint-reports' and owner_id = (select auth.uid())::text);
