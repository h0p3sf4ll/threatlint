-- How often a finding was found, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 13): a finding that another report of the
-- organization already has is a known one, found again, and its found_count goes up by one.
--
-- Apply it as the project's postgres role, after 0006 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: tables are created only when missing, functions are replaced, triggers are
-- dropped and created again, the grants are applied again, and every count is worked out again. 0005
-- and 0006 can still be applied again after it, and so can it after 0008.
--
-- It follows the rules of 0004 to 0006: no API role reads a table, and nothing is deleted. It adds no
-- function that an API role may execute. op_list_findings also answers found_count, and
-- op_metric_facts finding_key; an app that does not know them reads the rest as before.
--
-- found_count is the number of live reports of the organization whose current version has the finding:
-- 1 the first time, one more for each other report that has it, one less when such a report is deleted
-- or a new version of it no longer has the finding. Publishing a new version of a report that had it
-- already does not count again. Which finding is the same one is decided by known_finding() alone, as
-- in web/lib/data/library-model.cjs (knownFindingsOf): change the two together. It only counts: it never
-- carries a decision from one finding to another (0006's finding_words() decides that, more strictly).
--
-- What it creates, all in threatlint_private: finding_keys and found_findings, and one trigger each on
-- public.threatlint_findings and public.threatlint_reports, which keep them.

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
end
$$;

-- No report is published or deleted between the counting below and the triggers that go on with it.
lock table public.threatlint_reports, public.threatlint_findings in share row exclusive mode;

-- ── Tables ───────────────────────────────────────────────────────────────────

-- Which known finding each finding of a published version is: a sha256 of known_finding() and of which
-- one of these it is in its report. A version never changes, and neither do these (append_only, below).
create table if not exists threatlint_private.finding_keys (
  org_id text not null,
  report_id text not null,
  version text not null,
  position integer not null,
  finding_key text not null check (finding_key ~ '^[0-9a-f]{64}$'),
  constraint finding_keys_pkey primary key (org_id, report_id, version, position),
  constraint finding_keys_finding_fkey foreign key (org_id, report_id, version, position)
    references public.threatlint_findings (org_id, report_id, version, position)
);

-- One row per known finding of an organization. It stays when its count falls to 0.
create table if not exists threatlint_private.found_findings (
  org_id text not null references threatlint_private.organizations (id),
  finding_key text not null check (finding_key ~ '^[0-9a-f]{64}$'),
  found_count integer not null check (found_count >= 0),
  constraint found_findings_pkey primary key (org_id, finding_key)
);

-- ── No deletes ───────────────────────────────────────────────────────────────

-- As in 0004: row level security on, without a policy, and triggers that refuse DELETE and TRUNCATE,
-- and for the keys UPDATE too, and that fire always.
do $$
declare
  v_table text;
begin
  foreach v_table in array array['finding_keys', 'found_findings'] loop
    execute format('alter table threatlint_private.%I enable row level security', v_table);
    execute format('drop trigger if exists %I on threatlint_private.%I', v_table || '_no_delete', v_table);
    execute format(
      'create trigger %I before delete on threatlint_private.%I for each row execute function threatlint_private.no_delete()',
      v_table || '_no_delete', v_table
    );
    execute format(
      'alter table threatlint_private.%I enable always trigger %I', v_table, v_table || '_no_delete'
    );
    execute format('drop trigger if exists %I on threatlint_private.%I', v_table || '_no_truncate', v_table);
    execute format(
      'create trigger %I before truncate on threatlint_private.%I for each statement execute function threatlint_private.no_delete()',
      v_table || '_no_truncate', v_table
    );
    execute format(
      'alter table threatlint_private.%I enable always trigger %I', v_table, v_table || '_no_truncate'
    );
  end loop;
end
$$;
drop trigger if exists finding_keys_append_only on threatlint_private.finding_keys;
create trigger finding_keys_append_only before update on threatlint_private.finding_keys
  for each row execute function threatlint_private.no_delete();
alter table threatlint_private.finding_keys enable always trigger finding_keys_append_only;

-- ── Which finding is known ───────────────────────────────────────────────────

-- What tells one known finding from another in every report of an organization: the workspace, the rule
-- (the title of a finding without one) and the file without its line, so that a finding whose line moved
-- is known again. An address (https://…) is kept whole. Letter case counts.
create or replace function threatlint_private.known_finding(
  p_workspace text,
  p_rule text,
  p_title text,
  p_location text
)
returns text
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select p_workspace || E'\n' || case when p_rule = '' then p_title else p_rule end || E'\n'
    || case when strpos(p_location, '://') > 0 then p_location
      else regexp_replace(coalesce(p_location, ''), '(:[0-9]+(-[0-9]+)?){1,2}$', '') end
$$;

-- Writes the keys of the findings of one published version that have none yet. A second match of a rule
-- in one file is a finding of its own: the key also says which one it is, in the report's order.
create or replace function threatlint_private.write_finding_keys(
  p_org text,
  p_report text,
  p_version text
)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  insert into threatlint_private.finding_keys (org_id, report_id, version, position, finding_key)
  select p_org, p_report, p_version, n.position,
      encode(sha256(convert_to(n.known || E'\n' || (
        row_number() over (partition by n.known order by n.position)
      )::text, 'UTF8')), 'hex')
    from (
      select f.position,
        threatlint_private.known_finding(v.workspace, f.rule, f.title, f.location) as known
      from public.threatlint_findings f
        join public.threatlint_report_versions v
          on v.org_id = f.org_id and v.report_id = f.report_id and v.version = f.version
      where f.org_id = p_org and f.report_id = p_report and f.version = p_version
    ) n
  on conflict (org_id, report_id, version, position) do nothing
$$;

-- ── Counting ─────────────────────────────────────────────────────────────────

-- After op_publish_report wrote the findings of a version (all in one statement): their keys.
create or replace function threatlint_private.key_new_findings()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.write_finding_keys(n.org_id, n.report_id, n.version)
    from (select distinct i.org_id, i.report_id, i.version from inserted i) n;
  return null;
end
$$;

-- At the end of a transaction that published or deleted a report: one more for each known finding that
-- the report has now and did not have before, one less for each that it had and has no more. A report is
-- live or not, at one version, so this is the same whatever happened to it in between. Two of these never
-- run at once in an organization: publishing and deleting hold its row of organization_changes by then
-- (record_change). A deleted organization answers nobody, so it is not counted any more.
create or replace function threatlint_private.count_found()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_before text;
  v_after text := case when new.deleted_at is null then new.version end;
begin
  if tg_op = 'UPDATE' and old.deleted_at is null then
    v_before := old.version;
  end if;
  if v_before is not distinct from v_after or exists (
    select 1 from threatlint_private.organizations o
    where o.id = new.org_id and o.deleted_at is not null
  ) then
    return null;
  end if;
  insert into threatlint_private.found_findings as c (org_id, finding_key, found_count)
  select k.org_id, k.finding_key, 1
    from threatlint_private.finding_keys k
    where k.org_id = new.org_id and k.report_id = new.id and k.version = v_after
      and not exists (
        select 1 from threatlint_private.finding_keys b
        where b.org_id = k.org_id and b.report_id = k.report_id and b.version = v_before
          and b.finding_key = k.finding_key
      )
    order by k.finding_key
  on conflict (org_id, finding_key) do update set found_count = c.found_count + 1;
  update threatlint_private.found_findings c set found_count = greatest(c.found_count - 1, 0)
    from threatlint_private.finding_keys b
    where b.org_id = new.org_id and b.report_id = new.id and b.version = v_before
      and c.org_id = b.org_id and c.finding_key = b.finding_key
      and not exists (
        select 1 from threatlint_private.finding_keys k
        where k.org_id = b.org_id and k.report_id = b.report_id and k.version = v_after
          and k.finding_key = b.finding_key
      );
  return null;
end
$$;

-- These two do not fire with session_replication_role = replica, unlike those that refuse a delete: a
-- restore brings the keys and the counts themselves.
drop trigger if exists threatlint_findings_keys on public.threatlint_findings;
create trigger threatlint_findings_keys after insert on public.threatlint_findings
  referencing new table as inserted
  for each statement execute function threatlint_private.key_new_findings();
drop trigger if exists threatlint_reports_found_count on public.threatlint_reports;
create constraint trigger threatlint_reports_found_count
  after insert or update on public.threatlint_reports
  deferrable initially deferred
  for each row execute function threatlint_private.count_found();

-- What was published before this migration: its keys, then every count, worked out from the live reports.
do $$
begin
  perform threatlint_private.write_finding_keys(m.org_id, m.report_id, m.version)
    from (
      select distinct f.org_id, f.report_id, f.version from public.threatlint_findings f
      where not exists (
        select 1 from threatlint_private.finding_keys k
        where k.org_id = f.org_id and k.report_id = f.report_id and k.version = f.version
          and k.position = f.position
      )
    ) m;
end
$$;
insert into threatlint_private.found_findings as c (org_id, finding_key, found_count)
select k.org_id, k.finding_key, count(r.id)
  from threatlint_private.finding_keys k
    left join public.threatlint_reports r
      on r.org_id = k.org_id and r.id = k.report_id and r.version = k.version
        and r.deleted_at is null
  group by k.org_id, k.finding_key
on conflict (org_id, finding_key) do update set found_count = excluded.found_count
  where c.found_count <> excluded.found_count;

-- ── Answers ──────────────────────────────────────────────────────────────────

-- The findings list of p_org: p = {q, severity, disposition, source, report, mine, limit, offset},
-- filtered and ordered as report-library-pg.cjs findings() (severity, newest report, natural finding
-- id), over the current versions of its live reports. Answers {total, items: [row]}; rows carry no
-- body or evidence. found_count is in how many live reports of p_org the finding is, 1 the first time.
-- (0004's, with found_count.)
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
        f.version, f.fingerprint, threatlint_private.finding_id_key(f.finding_id) as id_key,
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
          'found_count', c.found_count,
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
          left join threatlint_private.finding_keys k
            on k.org_id = p_org and k.report_id = g.report_id and k.version = g.version
              and k.position = g.position
          left join threatlint_private.found_findings c
            on c.org_id = k.org_id and c.finding_key = k.finding_key
      ), '[]'::jsonb)
    )
  );
end
$$;

-- What the metrics count of the findings of versions p_reports = [{id, version}] (1 to 5000 of them,
-- as op_metric_reports names them): {reports: [{id, version, findings: [{finding_id, title, severity,
-- confidence, disposition, rule, cwe, fingerprint, has_evidence, finding_key}]}], left: [id]}. Whole
-- reports, in the order asked for, until the next one would take the answer past 5000 findings; left names that
-- one and the rest, to ask for again. A version that is no longer the current one of a live report
-- is in neither. No finding's text, and no evidence: has_evidence tests the stored size of the list
-- (an empty one takes 8 bytes at most), which reads no evidence. finding_key is the same for the same
-- finding of another report: a version's facts never change, so the client that keeps them counts by it
-- in how many of the live reports each finding is. (0004's, with finding_key.)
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
            'fingerprint', x.fingerprint, 'has_evidence', pg_column_size(x.evidence) > 8,
            'finding_key', k.finding_key
          ) order by x.position), '[]'::jsonb) as findings
          from public.threatlint_findings x
            left join threatlint_private.finding_keys k
              on k.org_id = x.org_id and k.report_id = x.report_id and k.version = x.version
                and k.position = x.position
          where x.org_id = p_org and x.report_id = r.id and x.version = r.version
        ) f
    ),
    'left', to_jsonb(v_left)
  );
end
$$;

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new table and function to the API roles and to PUBLIC, so what
-- this migration made is revoked here. Nothing is granted.

do $$
declare
  v_roles text := 'public, anon, authenticated, service_role, threatlint_gateway';
  v_name text;
begin
  for v_name in
    select p.oid::regprocedure::text from pg_proc p
    where p.pronamespace = 'threatlint_private'::regnamespace and p.proname in (
      'known_finding', 'write_finding_keys', 'key_new_findings', 'count_found', 'op_list_findings',
      'op_metric_facts'
    )
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  foreach v_name in array array['finding_keys', 'found_findings'] loop
    execute format('revoke all on table threatlint_private.%I from %s', v_name, v_roles);
  end loop;
end
$$;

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
    'threatlint_private.finding_keys', 'threatlint_private.found_findings'
  ]::regclass[];
  -- Every function of threatlint_private that an API role may execute is one of 0004's policy
  -- helpers; of the public ones, the desktop's are authenticated's, and the gateway's and the
  -- service's (threatlint_svc_*, made by 0008) their own.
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
          when v_role = 'service_role'
            then p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_svc\_%'
          when v_role = 'threatlint_gateway'
            then p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gw\_%'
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

  -- (pg_trigger.tgtype: 1 row, 2 before, 8 delete, 16 update, 32 truncate; tgenabled 'A': always.)
  select string_agg(t::text, ', ' order by t::text)
    into v_bad
    from unnest(v_tables) t
    where not (select c.relrowsecurity from pg_class c where c.oid = t)
      or exists (
        select 1 from unnest(case when t = 'threatlint_private.finding_keys'::regclass
          then array[1 | 2 | 8, 2 | 32, 1 | 2 | 16] else array[1 | 2 | 8, 2 | 32] end) as wanted(bits)
        where not exists (
          select 1 from pg_trigger g
          where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
            and g.tgtype::integer & wanted.bits = wanted.bits
        )
      );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack row level security or a trigger refusing DELETE, TRUNCATE or, for finding_keys, UPDATE that fires always: %', v_bad;
  end if;

  if (select count(*) from pg_trigger g
      where g.tgenabled in ('O', 'A') and (g.tgrelid, g.tgfoid) in (
        ('public.threatlint_findings'::regclass, 'threatlint_private.key_new_findings()'::regprocedure),
        ('public.threatlint_reports'::regclass, 'threatlint_private.count_found()'::regprocedure)
      )) <> 2 then
    raise exception 'Verification failed: the triggers that count known findings are missing or disabled';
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
