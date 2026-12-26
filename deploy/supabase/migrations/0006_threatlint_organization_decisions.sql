-- The triage decisions of an organization, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 12): what its administrators and analysts decided
-- about the findings of its reports, who and when, and on what evidence.
--
-- Apply it as the project's postgres role, after 0005 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: tables, columns and indexes are created only when missing, functions are
-- replaced, triggers are dropped and created again, and the grants are applied again. The owner's
-- limits in threatlint_private.settings stay as they are. 0005 can still be applied again after it.
--
-- It follows the rules of 0004 and 0005: a person is their GitHub number; every rule is written once
-- as threatlint_private.op_*(p_actor bigint, ...), with a wrapper public.threatlint_* for the desktop
-- (EXECUTE for authenticated) and one public.threatlint_gw_* for the web gateway (EXECUTE for
-- threatlint_gateway); no API role reads a table; nothing is deleted; a refusal is raised as
-- '<code>: <text>' with 0004's codes. Recording a decision moves the organization's 'decisions' number
-- as its last step. It writes no event: the decision's own row, which never changes, says who and when.
--
-- A decision is about findings as a published version of a report says them, and it is never changed:
-- a new one is added, and the newest of a finding is the current one, computed when it is read. Which
-- finding of the report's current version is the same one is decided by finding_words() alone. When it
-- is not sure, two findings are kept apart: a decision on the wrong one would hide a vulnerability.
--
-- The reasons and the evidence are stored as they are, like the findings they are about, because the
-- members' apps read them directly. They may hold source code.
--
-- What it creates, all in threatlint_private: finding_decisions, finding_decision_words,
-- finding_decision_findings, finding_decision_basis, finding_decision_evidence,
-- finding_decision_citations. It adds four columns to settings (limits).

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0005')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0005_threatlint_organization_data.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
end
$$;

-- ── Tables ───────────────────────────────────────────────────────────────────

-- The limits of this migration, beside those of 0004 and 0005: the decisions of an organization in a
-- day (one decision may be about up to 100 findings; 0005's changes_per_group bounds all of them), and
-- the room that decisions take, as no decision is ever deleted. An organization has 500 MiB, as for its
-- reports, and one person a fifth of that in all organizations together. The decisions about one report
-- have 48 MiB, as op_report_decisions answers all of them at once, and one person a third of that. So
-- nobody can use up the room of the others alone.
alter table threatlint_private.settings
  add column if not exists decisions_per_org_per_day integer not null default 5000
    check (decisions_per_org_per_day >= 0),
  add column if not exists decision_bytes_per_org bigint not null default 524288000
    check (decision_bytes_per_org >= 0),
  add column if not exists decision_bytes_per_person bigint not null default 104857600
    check (decision_bytes_per_person >= 0),
  add column if not exists decision_bytes_per_report bigint not null default 50331648
    check (decision_bytes_per_report >= 0);

-- One decision: what was decided, why, by whom and when. The ids of the decisions of one finding go up
-- in the order they were made: each is given while the finding's report is locked.
create table if not exists threatlint_private.finding_decisions (
  id bigint generated always as identity primary key,
  org_id text not null references threatlint_private.organizations (id),
  disposition text not null check (
    disposition in ('TRUE POSITIVE', 'FALSE POSITIVE', 'REMEDIATED')
  ),
  reason text not null check (char_length(reason) between 1 and 8000),
  safe_behavior text not null default '' check (char_length(safe_behavior) <= 8000),
  decided_by bigint not null check (decided_by > 0),
  decided_at timestamptz not null default clock_timestamp(),
  constraint finding_decisions_safe_check check (
    disposition <> 'FALSE POSITIVE' or safe_behavior <> ''
  ),
  constraint finding_decisions_org_key unique (org_id, id)
);
-- What it counts toward the limits, given when it is made: the bytes of the decision as it was sent,
-- which no other column keeps, and 512 for each row it may add to these tables: two for a finding, its
-- own and that of its digest, which only its first decision adds. So it is more than the
-- decision takes, stored or in an answer, and the limits bound the rows too. 0: made before the limits.
alter table threatlint_private.finding_decisions
  add column if not exists bytes integer not null default 0 check (bytes >= 0);
create index if not exists finding_decisions_org_at_idx
  on threatlint_private.finding_decisions (org_id, decided_at);
create index if not exists finding_decisions_person_idx
  on threatlint_private.finding_decisions (decided_by);

-- The digest (finding_words) of each finding that has a decision, kept from its first decision on: so
-- reading decisions does not read the texts of every version that was ever decided again, however long
-- they are. It depends on the finding alone, which never changes. A migration that changes
-- finding_words(), or adds a column to threatlint_findings, has to work these out again, or the
-- decisions made before it no longer apply.
create table if not exists threatlint_private.finding_decision_words (
  org_id text not null,
  report_id text not null,
  version text not null,
  position integer not null,
  words bytea not null check (octet_length(words) = 32),
  constraint finding_decision_words_pkey primary key (org_id, report_id, version, position),
  constraint finding_decision_words_finding_fkey foreign key (org_id, report_id, version, position)
    references public.threatlint_findings (org_id, report_id, version, position)
);

-- The findings a decision is about, each as the version that was current then says it. The decision
-- alone gives org_id, and with the report version, so both depend on a part of the key. They are here
-- because the key of a finding has them: without org_id in both foreign keys a decision could name a
-- finding of another organization, and without version none at all. No row of either table changes, so
-- they cannot come apart.
create table if not exists threatlint_private.finding_decision_findings (
  decision_id bigint not null,
  org_id text not null,
  report_id text not null,
  version text not null,
  position integer not null,
  constraint finding_decision_findings_pkey primary key (decision_id, report_id, position),
  constraint finding_decision_findings_decision_fkey foreign key (org_id, decision_id)
    references threatlint_private.finding_decisions (org_id, id),
  constraint finding_decision_findings_finding_fkey foreign key (org_id, report_id, version, position)
    references public.threatlint_findings (org_id, report_id, version, position)
);
create index if not exists finding_decision_findings_finding_idx
  on threatlint_private.finding_decision_findings (org_id, report_id, version, position);

-- The claims a decision rests on, in the order they were given.
create table if not exists threatlint_private.finding_decision_basis (
  decision_id bigint not null references threatlint_private.finding_decisions (id),
  position integer not null check (position between 0 and 29),
  claim text not null check (char_length(claim) between 1 and 4000),
  primary key (decision_id, position)
);

-- The evidence a decision added. verified: the person attested that they checked it, and how. What it
-- refutes is a claim of an earlier decision.
create table if not exists threatlint_private.finding_decision_evidence (
  decision_id bigint not null references threatlint_private.finding_decisions (id),
  position integer not null check (position between 0 and 99),
  path text not null default '' check (char_length(path) <= 2000),
  line integer check (line between 1 and 100000000),
  reference text not null default '' check (char_length(reference) <= 3000),
  quote text not null default '' check (char_length(quote) <= 12000),
  kind text not null check (char_length(kind) between 1 and 60),
  verified boolean not null,
  verification_method text not null default '' check (char_length(verification_method) <= 2000),
  refutes_decision_id bigint,
  refutes_position integer,
  primary key (decision_id, position),
  constraint finding_decision_evidence_place_check check (path <> '' or reference <> ''),
  constraint finding_decision_evidence_verified_check check (
    not verified or (quote <> '' and verification_method <> '')
  ),
  constraint finding_decision_evidence_refutes_check check (
    (refutes_decision_id is null) = (refutes_position is null)
    and (refutes_decision_id is null or refutes_decision_id < decision_id)
  ),
  constraint finding_decision_evidence_refutes_fkey foreign key (refutes_decision_id, refutes_position)
    references threatlint_private.finding_decision_basis (decision_id, position)
);

-- The evidence each claim rests on: of the same decision, or of an earlier one.
create table if not exists threatlint_private.finding_decision_citations (
  decision_id bigint not null,
  basis_position integer not null,
  evidence_decision_id bigint not null,
  evidence_position integer not null,
  constraint finding_decision_citations_pkey
    primary key (decision_id, basis_position, evidence_decision_id, evidence_position),
  constraint finding_decision_citations_order_check check (evidence_decision_id <= decision_id),
  constraint finding_decision_citations_basis_fkey foreign key (decision_id, basis_position)
    references threatlint_private.finding_decision_basis (decision_id, position),
  constraint finding_decision_citations_evidence_fkey
    foreign key (evidence_decision_id, evidence_position)
    references threatlint_private.finding_decision_evidence (decision_id, position)
);

-- ── No deletes ───────────────────────────────────────────────────────────────

-- As in 0004: row level security on (no policy: only the functions below read these tables), and
-- triggers that refuse DELETE, TRUNCATE and UPDATE. No row of these tables ever changes. Each trigger
-- fires always.
do $$
declare
  v_table text;
begin
  foreach v_table in array array[
    'finding_decisions', 'finding_decision_words', 'finding_decision_findings',
    'finding_decision_basis', 'finding_decision_evidence', 'finding_decision_citations'
  ] loop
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
    execute format('drop trigger if exists %I on threatlint_private.%I',
      v_table || '_append_only', v_table);
    execute format(
      'create trigger %I before update on threatlint_private.%I for each row execute function threatlint_private.no_delete()',
      v_table || '_append_only', v_table
    );
    execute format('alter table threatlint_private.%I enable always trigger %I',
      v_table, v_table || '_append_only');
  end loop;
end
$$;

-- ── Which finding is the same ────────────────────────────────────────────────

-- What a finding says: a digest of every word of it. Only its place in the report is left out, so two
-- findings of versions of ONE report are the same finding exactly when this is equal. It holds the
-- organization and the report too: what a report publishes says neither which repository nor which
-- revision it was made from, so nothing shows that a finding of another report is the same one,
-- however much it looks like it. A column that is added later counts until it is left out here.
create or replace function threatlint_private.finding_words(p_finding public.threatlint_findings)
returns bytea
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select sha256(convert_to(
    (to_jsonb(p_finding) - array['version', 'position', 'located'])::text, 'UTF8'
  ))
$$;

-- The digests of the findings that were decided before this migration kept them. Every decided finding
-- has one: without it its decisions would no longer apply, so the key below refuses that. (A decision
-- that an earlier form of op_record_decision is recording waits for this migration, and is refused.)
insert into threatlint_private.finding_decision_words (org_id, report_id, version, position, words)
select f.org_id, f.report_id, f.version, f.position, threatlint_private.finding_words(f)
from public.threatlint_findings f
where (f.org_id, f.report_id, f.version, f.position) in (
    select n.org_id, n.report_id, n.version, n.position
    from threatlint_private.finding_decision_findings n
    where not exists (
      select 1 from threatlint_private.finding_decision_words w
      where w.org_id = n.org_id and w.report_id = n.report_id and w.version = n.version
        and w.position = n.position
    )
  );
-- The first reads after this know how many there are, instead of guessing until autovacuum has looked.
analyze threatlint_private.finding_decision_words;
do $$
begin
  if not exists (
    select 1 from pg_constraint c
    where c.conrelid = 'threatlint_private.finding_decision_findings'::regclass
      and c.conname = 'finding_decision_findings_words_fkey'
  ) then
    alter table threatlint_private.finding_decision_findings
      add constraint finding_decision_findings_words_fkey
        foreign key (org_id, report_id, version, position)
        references threatlint_private.finding_decision_words (org_id, report_id, version, position);
  end if;
end
$$;

-- What earlier forms of this migration had in place of the functions below.
drop function if exists threatlint_private.decided_findings(text, text);
drop function if exists threatlint_private.decided_findings(text, text, integer);
drop function if exists threatlint_private.known_findings(text, text);
drop function if exists threatlint_private.same_finding(
  public.threatlint_findings, public.threatlint_findings
);

-- The findings that decisions are about, in live report p_report: each finding that a decision names
-- (current false), and each finding of the current version that may be the same as one of those
-- (current true), or only those of them at p_positions. finding_words() alone says what is the same.
-- The texts of a finding are read only when it has no digest yet: one of the current version, once,
-- however many decisions there are and however many findings look alike. They are read by a query of
-- their own, as a row that is carried along whole is read in full whether it is used or not.
create or replace function threatlint_private.known_findings(
  p_org text,
  p_report text,
  p_positions integer[] default null
)
returns table (version text, "position" integer, current boolean, words bytea)
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  with named as materialized (
    select w.version, w.position, f.finding_id, f.fingerprint, w.words
    from threatlint_private.finding_decision_words w
      join public.threatlint_findings f
        on f.org_id = p_org and f.report_id = p_report and f.version = w.version
          and f.position = w.position
    where w.org_id = p_org and w.report_id = p_report
  )
  select n.version, n.position, false, n.words from named n
  union all
  select f.version, f.position, true, coalesce(w.words, (
      select threatlint_private.finding_words(t) from public.threatlint_findings t
      where t.org_id = p_org and t.report_id = p_report and t.version = f.version
        and t.position = f.position
    ))
  from public.threatlint_reports r
    join public.threatlint_findings f
      on f.org_id = p_org and f.report_id = p_report and f.version = r.version
    left join threatlint_private.finding_decision_words w
      on w.org_id = p_org and w.report_id = p_report and w.version = f.version
        and w.position = f.position
  where r.org_id = p_org and r.id = p_report and r.deleted_at is null
    and (p_positions is null or f.position = any (p_positions))
    and (f.finding_id, f.fingerprint) in (select n.finding_id, n.fingerprint from named n)
$$;

-- The findings of the current version of live report p_report that have decisions: one row for all that
-- are the same, with their positions, and their decisions from the oldest to the newest. So findings
-- that look alike do not multiply the decisions. With p_positions, only the findings there.
create or replace function threatlint_private.decided_findings(
  p_org text,
  p_report text,
  p_positions integer[] default null
)
returns table (positions integer[], decisions bigint[])
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  with known as materialized (
    select k.version, k.position, k.current, k.words
    from threatlint_private.known_findings(p_org, p_report, p_positions) k
  ), said as materialized (
    select k.words, array_agg(distinct n.decision_id order by n.decision_id) as decisions
    from known k
      join threatlint_private.finding_decision_findings n
        on n.org_id = p_org and n.report_id = p_report and n.version = k.version
          and n.position = k.position
    where not k.current
    group by k.words
  )
  select array_agg(k.position order by k.position), s.decisions
  from known k join said s on s.words = k.words
  where k.current
  group by k.words, s.decisions
$$;

-- ── Reading what was sent ────────────────────────────────────────────────────

-- The number of a JSON value that is a whole number from 0 to p_max; else null.
create or replace function threatlint_private.whole_number(p_value jsonb, p_max bigint)
returns bigint
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case when jsonb_typeof(p_value) = 'number' and (p_value #>> '{}') ~ '^[0-9]{1,15}$'
    then case when (p_value #>> '{}')::bigint <= p_max then (p_value #>> '{}')::bigint end
  end
$$;

-- Whether a JSON value is a text of p_min to p_max characters, and not of spaces only when p_min > 0.
create or replace function threatlint_private.is_text_of(
  p_value jsonb,
  p_min integer,
  p_max integer
)
returns boolean
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce(
    jsonb_typeof(p_value) = 'string'
      and char_length(p_value #>> '{}') between p_min and p_max
      and (p_min = 0 or btrim(p_value #>> '{}') <> ''),
    false
  )
$$;

-- The evidence of a decision as it is sent, one row each in its order. decision_problem() comes first.
create or replace function threatlint_private.sent_evidence(p_decision jsonb)
returns table (
  "position" integer,
  path text,
  line integer,
  reference text,
  quote text,
  kind text,
  verified boolean,
  verification_method text,
  refutes_decision_id bigint,
  refutes_position integer
)
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select (e.ord - 1)::integer, e.item ->> 'path', (e.item ->> 'line')::integer,
    e.item ->> 'reference', e.item ->> 'quote', e.item ->> 'kind',
    (e.item ->> 'verified')::boolean, e.item ->> 'method',
    (e.item #>> '{refutes,decision}')::bigint, (e.item #>> '{refutes,position}')::integer
  from jsonb_array_elements(p_decision -> 'evidence') with ordinality as e(item, ord)
$$;

-- What the claims of a decision cite, as it is sent: a null decision is this one's own evidence.
create or replace function threatlint_private.sent_citations(p_decision jsonb)
returns table (basis_position integer, evidence_decision_id bigint, evidence_position integer)
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select (b.ord - 1)::integer, (c.item ->> 'decision')::bigint, (c.item ->> 'position')::integer
  from jsonb_array_elements(p_decision -> 'basis') with ordinality as b(item, ord)
    cross join lateral jsonb_array_elements(b.item -> 'evidence') as c(item)
$$;

-- What is wrong with a decision as it is sent, whatever findings it is about, or null:
-- {disposition, reason, safeBehavior, evidence: [{path, line, reference, quote, kind, verified, method,
-- refutes: {decision, position} | null}], basis: [{claim, evidence: [{decision | null, position}]}]}.
create or replace function threatlint_private.decision_problem(p_decision jsonb)
returns text
language plpgsql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_bytes constant integer := 524288;
  c_id constant bigint := 999999999999999;
begin
  if jsonb_typeof(p_decision) is distinct from 'object' then
    return 'the decision is missing';
  end if;
  if octet_length(p_decision::text) > c_bytes then
    return 'a decision with its evidence is at most 512 KiB';
  end if;
  if coalesce(p_decision ->> 'disposition', '')
      not in ('TRUE POSITIVE', 'FALSE POSITIVE', 'REMEDIATED') then
    return 'a decision is TRUE POSITIVE, FALSE POSITIVE or REMEDIATED';
  end if;
  if not threatlint_private.is_text_of(p_decision -> 'reason', 1, 8000) then
    return 'a decision has a reason of 1 to 8000 characters';
  end if;
  if not threatlint_private.is_text_of(p_decision -> 'safeBehavior', 0, 8000) then
    return 'the safe behavior is a text of at most 8000 characters';
  end if;
  if p_decision ->> 'disposition' = 'FALSE POSITIVE'
      and btrim(p_decision ->> 'safeBehavior') = '' then
    return 'a false positive needs verified safe behavior';
  end if;

  if jsonb_typeof(p_decision -> 'evidence') is distinct from 'array' then
    return 'the evidence is a list';
  end if;
  if jsonb_array_length(p_decision -> 'evidence') > 100 then
    return 'a decision adds at most 100 pieces of evidence';
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_decision -> 'evidence') e(item)
    where not (
      jsonb_typeof(e.item) = 'object'
      and threatlint_private.is_text_of(e.item -> 'path', 0, 2000)
      and threatlint_private.is_text_of(e.item -> 'reference', 0, 3000)
      and threatlint_private.is_text_of(e.item -> 'quote', 0, 12000)
      and threatlint_private.is_text_of(e.item -> 'kind', 1, 60)
      and threatlint_private.is_text_of(e.item -> 'method', 0, 2000)
      and coalesce(jsonb_typeof(e.item -> 'verified') = 'boolean', false)
      and (coalesce(jsonb_typeof(e.item -> 'line'), 'null') = 'null'
        or coalesce(threatlint_private.whole_number(e.item -> 'line', 100000000), 0) > 0)
      and (coalesce(jsonb_typeof(e.item -> 'refutes'), 'null') = 'null'
        or (jsonb_typeof(e.item -> 'refutes') = 'object'
          and threatlint_private.whole_number(e.item #> '{refutes,decision}', c_id) is not null
          and threatlint_private.whole_number(e.item #> '{refutes,position}', 29) is not null))
    )
  ) then
    return 'a piece of evidence is not complete, or too long';
  end if;
  if exists (
    select 1 from threatlint_private.sent_evidence(p_decision) e
    where (btrim(e.path) = '' and btrim(e.reference) = '')
      or (e.verified and (btrim(e.quote) = '' or btrim(e.verification_method) = ''))
  ) then
    return 'evidence needs a path or a reference, and verified evidence a quote and how it was verified';
  end if;

  if jsonb_typeof(p_decision -> 'basis') is distinct from 'array' then
    return 'the basis is a list';
  end if;
  if jsonb_array_length(p_decision -> 'basis') not between 1 and 30 then
    return 'a decision has 1 to 30 claims as its basis';
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_decision -> 'basis') b(item)
    where not (
      jsonb_typeof(b.item) = 'object'
      and threatlint_private.is_text_of(b.item -> 'claim', 1, 4000)
      and coalesce(jsonb_typeof(b.item -> 'evidence') = 'array', false)
    )
  ) then
    return 'a claim is a text of 1 to 4000 characters with a list of evidence';
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_decision -> 'basis') b(item)
    where jsonb_array_length(b.item -> 'evidence') not between 1 and 100
      or exists (
        select 1 from jsonb_array_elements(b.item -> 'evidence') c(item)
        where jsonb_typeof(c.item) <> 'object'
          or threatlint_private.whole_number(c.item -> 'position', 99) is null
          or (coalesce(jsonb_typeof(c.item -> 'decision'), 'null') <> 'null'
            and threatlint_private.whole_number(c.item -> 'decision', c_id) is null)
      )
  ) then
    return 'a claim cites 1 to 100 pieces of evidence';
  end if;
  if exists (
    select 1 from threatlint_private.sent_citations(p_decision) c
    group by c.basis_position, c.evidence_decision_id, c.evidence_position
    having count(*) > 1
  ) then
    return 'a claim cites each piece of evidence once';
  end if;
  if exists (
    select 1 from threatlint_private.sent_citations(p_decision) c
    where c.evidence_decision_id is null
      and not exists (
        select 1 from threatlint_private.sent_evidence(p_decision) e
        where e.position = c.evidence_position and e.verified
      )
  ) then
    return 'a claim cites verified evidence only';
  end if;
  return null;
end
$$;

-- What the evidence of a decision as it is sent lacks for a finding whose earlier decisions are
-- p_history (their ids, in order; an empty array for none), or null. These are the rules of
-- web/lib/finding-intelligence-graph.cjs reviewFinding:
-- - what is cited or refuted besides its own evidence belongs to an earlier decision of this finding;
-- - a false positive or a remediation is changed to something else only with new verified evidence
--   that refutes a claim of the decision which closed the finding, and which the new basis cites. A
--   place and quote that is there already is not new, whatever it is called now;
-- - a remediation cites new verified evidence of the kind 'remediation'.
create or replace function threatlint_private.decision_evidence_problem(
  p_decision jsonb,
  p_history bigint[]
)
returns text
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_disposition text := p_decision ->> 'disposition';
  v_was text;
  v_closed_by bigint;
begin
  if exists (
    select 1 from threatlint_private.sent_citations(p_decision) c
    where c.evidence_decision_id is not null
      and not exists (
        select 1 from threatlint_private.finding_decision_evidence o
        where o.decision_id = c.evidence_decision_id and o.position = c.evidence_position
          and o.verified and o.decision_id = any (p_history)
      )
  ) then
    return 'a claim cites verified evidence of this finding only';
  end if;
  if exists (
    select 1 from threatlint_private.sent_evidence(p_decision) e
    where e.refutes_decision_id is not null
      and not exists (
        select 1 from threatlint_private.finding_decision_basis o
        where o.decision_id = e.refutes_decision_id and o.position = e.refutes_position
          and o.decision_id = any (p_history)
      )
  ) then
    return 'evidence refutes a claim of an earlier decision of this finding only';
  end if;

  select d.disposition into v_was
    from threatlint_private.finding_decisions d
    where d.id = any (p_history)
    order by d.id desc
    limit 1;
  if v_was in ('FALSE POSITIVE', 'REMEDIATED') and v_was <> v_disposition then
    -- The first of the decisions in a row that say the same as the newest one.
    select min(d.id) into v_closed_by
      from threatlint_private.finding_decisions d
      where d.id = any (p_history)
        and d.id > coalesce((
          select max(o.id) from threatlint_private.finding_decisions o
          where o.id = any (p_history) and o.disposition <> v_was
        ), 0);
    if not exists (
      select 1
      from threatlint_private.sent_evidence(p_decision) e
        join threatlint_private.sent_citations(p_decision) c
          on c.evidence_decision_id is null and c.evidence_position = e.position
      where e.verified and e.refutes_decision_id = v_closed_by
        and not exists (
          select 1 from threatlint_private.finding_decision_evidence o
          where o.decision_id = any (p_history) and o.path = e.path
            and o.line is not distinct from e.line and o.reference = e.reference
            and o.quote = e.quote
        )
    ) then
      return 'changing a closed decision needs new verified evidence that refutes its basis';
    end if;
  end if;

  if v_disposition = 'REMEDIATED' and not exists (
    select 1
    from threatlint_private.sent_evidence(p_decision) e
      join threatlint_private.sent_citations(p_decision) c
        on c.evidence_decision_id is null and c.evidence_position = e.position
    where e.verified and e.kind = 'remediation'
      and not exists (
        select 1 from threatlint_private.finding_decision_evidence o
        where o.decision_id = any (p_history) and o.path = e.path
          and o.line is not distinct from e.line and o.reference = e.reference
          and o.quote = e.quote and o.kind = e.kind and o.verified
          and o.verification_method = e.verification_method
      )
  ) then
    return 'a remediation needs new verified evidence of the fix';
  end if;
  return null;
end
$$;

-- ── Operations ───────────────────────────────────────────────────────────────

-- One decision with all it says: {id, disposition, reason, safeBehavior, by, at, evidence: [{path, line,
-- reference, quote, kind, verified, method, refutes}], basis: [{claim, evidence: [{decision, position}]}]}.
-- A piece of evidence is named by its decision and its place in that decision's evidence.
create or replace function threatlint_private.decision_entry(p_decision bigint)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'id', d.id,
    'disposition', d.disposition,
    'reason', d.reason,
    'safeBehavior', d.safe_behavior,
    'by', threatlint_private.person_ref(d.decided_by),
    'at', d.decided_at,
    'evidence', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'path', e.path, 'line', e.line, 'reference', e.reference, 'quote', e.quote,
        'kind', e.kind, 'verified', e.verified, 'method', e.verification_method,
        'refutes', case when e.refutes_decision_id is not null then jsonb_build_object(
          'decision', e.refutes_decision_id, 'position', e.refutes_position
        ) end
      ) order by e.position), '[]'::jsonb)
      from threatlint_private.finding_decision_evidence e
      where e.decision_id = d.id
    ),
    'basis', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'claim', b.claim,
        'evidence', (
          select coalesce(jsonb_agg(jsonb_build_object(
            'decision', c.evidence_decision_id, 'position', c.evidence_position
          ) order by c.evidence_decision_id, c.evidence_position), '[]'::jsonb)
          from threatlint_private.finding_decision_citations c
          where c.decision_id = b.decision_id and c.basis_position = b.position
        )
      ) order by b.position), '[]'::jsonb)
      from threatlint_private.finding_decision_basis b
      where b.decision_id = d.id
    )
  )
  from threatlint_private.finding_decisions d
  where d.id = p_decision
$$;

-- The current decision of every finding of p_org that has one, for every member: {change, reports:
-- [{id, version, findings: [{position, findingId, fingerprint, decision, disposition, by, at}]}], next},
-- by report id. Whole reports, until the next one would take the page past 5000 findings or 5 s have
-- passed; next is the id to pass as p_after for the next page, null on the last one. change is the organization's 'decisions'
-- number: a client that reads several pages starts again when it differs between them.
create or replace function threatlint_private.op_decisions(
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
  v_report record;
  v_findings jsonb;
  v_reports jsonb[] := array[]::jsonb[];
  v_total integer := 0;
  v_last text;
  v_seen text;
  v_next text;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  -- One report at a time, so a page costs what its own reports do. A page also ends after 5 s, with
  -- what it has: reports with long texts, or whose decisions no longer apply, take time all the same.
  for v_report in
    select r.id, r.version from public.threatlint_reports r
    where r.org_id = p_org and r.deleted_at is null
      and (p_after is null or r.id collate "C" > p_after collate "C")
      and exists (
        select 1 from threatlint_private.finding_decision_findings n
        where n.org_id = p_org and n.report_id = r.id
      )
    order by r.id collate "C"
  loop
    if v_seen is not null and clock_timestamp() > statement_timestamp() + interval '5 seconds' then
      v_next := v_seen;
      exit;
    end if;
    select jsonb_agg(jsonb_build_object(
        'position', n.position,
        'findingId', f.finding_id,
        'fingerprint', f.fingerprint,
        'decision', d.id,
        'disposition', d.disposition,
        'by', threatlint_private.person_ref(d.decided_by),
        'at', d.decided_at
      ) order by n.position)
      into v_findings
      from (
          select unnest(g.positions) as position, g.decisions[cardinality(g.decisions)] as decision_id
          from threatlint_private.decided_findings(p_org, v_report.id) g
        ) n
        join threatlint_private.finding_decisions d on d.id = n.decision_id
        join public.threatlint_findings f
          on f.org_id = p_org and f.report_id = v_report.id and f.version = v_report.version
            and f.position = n.position;
    if v_findings is null then
      v_seen := v_report.id;
      continue;
    end if;
    v_total := v_total + jsonb_array_length(v_findings);
    if v_total > c_page and v_last is not null then
      v_next := v_last;
      exit;
    end if;
    v_last := v_report.id;
    v_seen := v_report.id;
    v_reports := v_reports || jsonb_build_object(
      'id', v_report.id, 'version', v_report.version, 'findings', v_findings
    );
  end loop;
  return jsonb_build_object(
    'change', coalesce((
      select c.number from threatlint_private.organization_changes c
      where c.org_id = p_org and c.change_group = 'decisions'
    ), 0),
    'reports', to_jsonb(v_reports),
    'next', v_next
  );
end
$$;

-- Every decision about the findings of live report p_report as its current version says them, for every
-- member: {change, report, version, findings: [{position, findingId, title, fingerprint, alike,
-- decisions: [id]}], decisions: [decision_entry]}, the ids and the entries oldest first; or null
-- without that report. alike counts the findings of that version with this id and fingerprint: more
-- than one, and only their position tells them apart.
create or replace function threatlint_private.op_report_decisions(
  p_actor bigint,
  p_org text,
  p_report text
)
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
    with decided as materialized (
      select f.positions, f.decisions
      from threatlint_private.decided_findings(p_org, p_report) f
    )
    select jsonb_build_object(
      'change', coalesce((
        select c.number from threatlint_private.organization_changes c
        where c.org_id = p_org and c.change_group = 'decisions'
      ), 0),
      'report', r.id,
      'version', r.version,
      'findings', (
        select coalesce(jsonb_agg(jsonb_build_object(
          'positions', to_jsonb(d.positions),
          'findingId', f.finding_id,
          'title', f.title,
          'fingerprint', f.fingerprint,
          'alike', (
            select count(*) from public.threatlint_findings a
            where a.org_id = p_org and a.report_id = p_report and a.version = r.version
              and a.finding_id = f.finding_id and a.fingerprint = f.fingerprint
          ),
          'decisions', to_jsonb(d.decisions)
        ) order by f.position), '[]'::jsonb)
        from decided d
          join public.threatlint_findings f
            on f.org_id = p_org and f.report_id = p_report and f.version = r.version
              and f.position = d.positions[1]
      ),
      'decisions', (
        select coalesce(
          jsonb_agg(threatlint_private.decision_entry(i.id) order by i.id), '[]'::jsonb)
        from (select distinct unnest(d.decisions) as id from decided d) i
      )
    )
    from public.threatlint_reports r
    where r.org_id = p_org and r.id = p_report and r.deleted_at is null
  );
end
$$;

-- Records one decision about 1 to 100 findings p_findings = [{report, version, position, from}]: all of
-- them, or none. version is the report's current one, else conflict: the finding may say something else
-- now. from is the id of the newest decision the person saw, null for none; when that is not the
-- newest any more: conflict, with who decided. p_decision is as decision_problem() says, and its
-- evidence must hold for each finding by itself (decision_evidence_problem). Administrators and
-- analysts only, and not in a suspended organization. Answers the new decision_entry.
create or replace function threatlint_private.op_record_decision(
  p_actor bigint,
  p_org text,
  p_findings jsonb,
  p_decision jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_findings constant integer := 100;
  c_id constant bigint := 999999999999999;
  c_row_bytes constant integer := 512;
  v_bytes integer;
  v_settings threatlint_private.settings;
  v_problem text;
  v_item record;
  v_checked bigint[];
  v_version text;
  v_newest bigint;
  v_id bigint;
begin
  perform threatlint_private.check_actor(p_actor);
  -- One decision at a time per person, across their organizations: so their own limits below hold
  -- exactly, and a change of the members waits for one decision of theirs, however many they send at
  -- once. As in op_publish_report, this lock is taken before the organization's row, and nothing that
  -- holds an organization's row waits for it, so the two never wait for each other in a cycle. A wait
  -- ends after 3 s, as 55P03.
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtext('threatlint_decide'), hashtext(p_actor::text));
  if threatlint_private.member_role(p_actor, p_org, 'share') = 'viewer' then
    perform threatlint_private.deny('forbidden', 'a viewer cannot record a decision');
  end if;
  perform threatlint_private.require_not_suspended(p_org);

  if jsonb_typeof(p_findings) is distinct from 'array' then
    perform threatlint_private.refuse('invalid', 'name the findings as a list');
  end if;
  if jsonb_array_length(p_findings) not between 1 and c_findings then
    perform threatlint_private.refuse('invalid', 'a decision is about 1 to 100 findings');
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_findings) f(item)
    where not (
      jsonb_typeof(f.item) = 'object'
      and threatlint_private.is_text_of(f.item -> 'report', 1, 128)
      and threatlint_private.is_text_of(f.item -> 'version', 1, 24)
      and threatlint_private.whole_number(f.item -> 'position', 4999) is not null
      and (coalesce(jsonb_typeof(f.item -> 'from'), 'null') = 'null'
        or threatlint_private.whole_number(f.item -> 'from', c_id) is not null)
      and f.item - array['report', 'version', 'position', 'from'] = '{}'::jsonb
    )
  ) then
    perform threatlint_private.refuse('invalid', 'a finding is {report, version, position, from}');
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_findings) f(item)
    group by f.item ->> 'report', f.item ->> 'position'
    having count(*) > 1
  ) then
    perform threatlint_private.refuse('invalid', 'name each finding once');
  end if;
  v_problem := threatlint_private.decision_problem(p_decision);
  if v_problem is not null then
    perform threatlint_private.refuse('invalid', v_problem);
  end if;

  v_settings := threatlint_private.settings_row();
  -- A finding counts as two rows, its own and its digest's, also when its digest is there already.
  v_bytes := octet_length(p_decision::text) + c_row_bytes * (
    1 + 2 * jsonb_array_length(p_findings) + jsonb_array_length(p_decision -> 'basis')
      + jsonb_array_length(p_decision -> 'evidence')
      + (select count(*) from threatlint_private.sent_citations(p_decision))
  );

  -- One decision at a time for each report, always in the order of the ids, so two never wait for each
  -- other; and no new version meanwhile. A wait ends after 3 s (member_role set it), as 55P03.
  perform 1 from public.threatlint_reports r
    where r.org_id = p_org
      and r.id in (select f.item ->> 'report' from jsonb_array_elements(p_findings) f(item))
    order by r.id collate "C"
    for update;
  for v_item in
    with named as materialized (
      select distinct f.item ->> 'report' as id from jsonb_array_elements(p_findings) f(item)
    ), about as materialized (
      select distinct n.report_id, n.decision_id
      from threatlint_private.finding_decision_findings n
      where n.org_id = p_org and n.report_id in (select r.id from named r)
    )
    select coalesce(sum(d.bytes), 0) as taken,
      coalesce(sum(d.bytes) filter (where d.decided_by = p_actor), 0) as by_actor
    from named r
      left join about a on a.report_id = r.id
      left join threatlint_private.finding_decisions d on d.id = a.decision_id
    group by r.id
  loop
    if v_bytes + v_item.taken > v_settings.decision_bytes_per_report then
      perform threatlint_private.refuse('limit', 'the decisions about this report reached '
        || threatlint_private.size_text(v_settings.decision_bytes_per_report)
        || ', the most they may take');
    end if;
    if v_bytes + v_item.by_actor > v_settings.decision_bytes_per_report / 3 then
      perform threatlint_private.refuse('limit', 'your decisions about this report reached '
        || threatlint_private.size_text(v_settings.decision_bytes_per_report / 3)
        || ', the most that those of one person may take');
    end if;
  end loop;

  -- The digests first, so the texts of these findings are read once and no others are (each by a query
  -- of its own, as in known_findings). A finding that is not there gets none, and is refused below.
  insert into threatlint_private.finding_decision_words (org_id, report_id, version, position, words)
  select f.org_id, f.report_id, f.version, f.position, (
        select threatlint_private.finding_words(t) from public.threatlint_findings t
        where t.org_id = f.org_id and t.report_id = f.report_id and t.version = f.version
          and t.position = f.position
      )
    from jsonb_array_elements(p_findings) i(item)
      join public.threatlint_findings f
        on f.org_id = p_org and f.report_id = i.item ->> 'report'
          and f.version = i.item ->> 'version' and f.position = (i.item ->> 'position')::integer
    where not exists (
      select 1 from threatlint_private.finding_decision_words w
      where w.org_id = f.org_id and w.report_id = f.report_id and w.version = f.version
        and w.position = f.position
    );

  for v_item in
    with items as materialized (
      select f.item ->> 'report' as report_id, f.item ->> 'version' as version,
        (f.item ->> 'position')::integer as place, (f.item ->> 'from')::bigint as seen
      from jsonb_array_elements(p_findings) f(item)
    ), histories as materialized (
      select r.report_id, d.positions, d.decisions
      from (
          select i.report_id, array_agg(i.place) as places from items i group by i.report_id
        ) r
        cross join lateral threatlint_private.decided_findings(p_org, r.report_id, r.places) d
    )
    select i.*, coalesce(h.decisions, array[]::bigint[]) as history
    from items i left join histories h on h.report_id = i.report_id and i.place = any (h.positions)
    order by i.report_id, i.place
  loop
    select r.version into v_version from public.threatlint_reports r
      where r.org_id = p_org and r.id = v_item.report_id and r.deleted_at is null;
    if not found then
      perform threatlint_private.refuse('not_found', 'this report is no longer there');
    end if;
    if v_version <> v_item.version then
      perform threatlint_private.refuse(
        'conflict', 'this report was published again after you opened it'
      );
    end if;
    if not exists (
      select 1 from public.threatlint_findings f
      where f.org_id = p_org and f.report_id = v_item.report_id and f.version = v_version
        and f.position = v_item.place
    ) then
      perform threatlint_private.refuse('not_found', 'this finding is not in the report');
    end if;
    v_newest := v_item.history[cardinality(v_item.history)];
    if v_newest is distinct from v_item.seen then
      perform threatlint_private.refuse('conflict', coalesce('@' || (
          select p.login
          from threatlint_private.finding_decisions d
            join threatlint_private.people p on p.github_id = d.decided_by
          where d.id = v_newest
        ), 'another member') || ' decided this after you opened it');
    end if;
    -- Findings that are the same, one after the other, have one history to check.
    if v_checked is distinct from v_item.history then
      v_problem := threatlint_private.decision_evidence_problem(p_decision, v_item.history);
      if v_problem is not null then
        perform threatlint_private.refuse('invalid', v_problem);
      end if;
      v_checked := v_item.history;
    end if;
  end loop;

  -- What all decisions of an organization share is counted last, for one decision at a time: so its
  -- limits hold exactly, and nobody else waits for the work above.
  perform pg_advisory_xact_lock(hashtext('threatlint_decisions'), hashtext(p_org));
  select count(*) as total, count(*) filter (where d.decided_by = p_actor) as by_actor,
      count(*) filter (where d.decided_at > now() - interval '1 day') as today,
      count(*) filter (where d.decided_by = p_actor and d.decided_at > now() - interval '1 day')
        as today_by_actor,
      coalesce(sum(d.bytes), 0) as taken
    into v_item
    from threatlint_private.finding_decisions d
    where d.org_id = p_org;
  if v_item.today >= v_settings.decisions_per_org_per_day then
    perform threatlint_private.refuse('limit',
      'this organization recorded ' || v_settings.decisions_per_org_per_day
        || ' decisions in the last day; try again tomorrow');
  end if;
  if v_item.today_by_actor * 3 >= v_settings.decisions_per_org_per_day then
    perform threatlint_private.refuse('limit', 'you recorded ' || v_item.today_by_actor
      || ' decisions in the last day, the most that one person may; try again tomorrow');
  end if;
  if v_item.total >= v_settings.changes_per_group then
    perform threatlint_private.refuse('limit',
      'this organization reached ' || v_settings.changes_per_group
        || ' decisions, the most it may record');
  end if;
  if v_item.by_actor * 3 >= v_settings.changes_per_group then
    perform threatlint_private.refuse('limit', 'you recorded ' || v_item.by_actor
      || ' decisions in this organization, the most that one person may');
  end if;
  if v_bytes + v_item.taken > v_settings.decision_bytes_per_org then
    perform threatlint_private.refuse('limit', 'the decisions of this organization reached '
      || threatlint_private.size_text(v_settings.decision_bytes_per_org)
      || ', the most they may take');
  end if;
  if v_bytes + (select coalesce(sum(d.bytes), 0) from threatlint_private.finding_decisions d
      where d.decided_by = p_actor) > v_settings.decision_bytes_per_person then
    perform threatlint_private.refuse('limit', 'your decisions reached '
      || threatlint_private.size_text(v_settings.decision_bytes_per_person)
      || ', the most that those of one person may take');
  end if;

  insert into threatlint_private.finding_decisions (
    org_id, disposition, reason, safe_behavior, decided_by, bytes
  )
  values (
    p_org, p_decision ->> 'disposition', p_decision ->> 'reason', p_decision ->> 'safeBehavior',
    p_actor, v_bytes
  )
  returning id into v_id;
  insert into threatlint_private.finding_decision_findings (
    decision_id, org_id, report_id, version, position
  )
  select v_id, p_org, f.item ->> 'report', f.item ->> 'version', (f.item ->> 'position')::integer
    from jsonb_array_elements(p_findings) f(item);
  insert into threatlint_private.finding_decision_basis (decision_id, position, claim)
  select v_id, (b.ord - 1)::integer, b.item ->> 'claim'
    from jsonb_array_elements(p_decision -> 'basis') with ordinality as b(item, ord);
  insert into threatlint_private.finding_decision_evidence (
    decision_id, position, path, line, reference, quote, kind, verified, verification_method,
    refutes_decision_id, refutes_position
  )
  select v_id, e.position, e.path, e.line, e.reference, e.quote, e.kind, e.verified,
      e.verification_method, e.refutes_decision_id, e.refutes_position
    from threatlint_private.sent_evidence(p_decision) e;
  insert into threatlint_private.finding_decision_citations (
    decision_id, basis_position, evidence_decision_id, evidence_position
  )
  select v_id, c.basis_position, coalesce(c.evidence_decision_id, v_id), c.evidence_position
    from threatlint_private.sent_citations(p_decision) c;
  perform threatlint_private.record_change(p_org, 'decisions');
  return threatlint_private.decision_entry(v_id);
end
$$;

-- ── Desktop wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_decisions(p_org text, p_after text default null)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_decisions(threatlint_private.desktop_actor(), p_org, p_after)
$$;

create or replace function public.threatlint_report_decisions(p_org text, p_report text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_report_decisions(
    threatlint_private.desktop_actor(), p_org, p_report
  )
$$;

create or replace function public.threatlint_record_decision(
  p_org text,
  p_findings jsonb,
  p_decision jsonb
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_record_decision(
    threatlint_private.desktop_actor(), p_org, p_findings, p_decision
  )
$$;

-- ── Gateway wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_gw_decisions(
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
  select threatlint_private.op_decisions(threatlint_private.gw_actor(p_actor), p_org, p_after)
$$;

create or replace function public.threatlint_gw_report_decisions(
  p_actor bigint,
  p_org text,
  p_report text
)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_report_decisions(
    threatlint_private.gw_actor(p_actor), p_org, p_report
  )
$$;

create or replace function public.threatlint_gw_record_decision(
  p_actor bigint,
  p_org text,
  p_findings jsonb,
  p_decision jsonb
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_record_decision(
    threatlint_private.gw_actor(p_actor), p_org, p_findings, p_decision
  )
$$;

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new table and function to the API roles and to PUBLIC, so what
-- this migration made is revoked here and then granted explicitly. The grants of 0004 and 0005 stay
-- as they are.

do $$
declare
  v_roles text := 'public, anon, authenticated, service_role, threatlint_gateway';
  v_name text;
begin
  for v_name in
    select p.oid::regprocedure::text from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace and p.proname in (
        'finding_words', 'known_findings', 'decided_findings', 'whole_number', 'is_text_of',
        'sent_evidence', 'sent_citations', 'decision_problem', 'decision_evidence_problem',
        'decision_entry', 'op_decisions', 'op_report_decisions', 'op_record_decision'
      ))
      or (p.pronamespace = 'public'::regnamespace
        and p.proname ~ '^threatlint_(gw_)?(decisions|report_decisions|record_decision)$')
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  foreach v_name in array array[
    'finding_decisions', 'finding_decision_words', 'finding_decision_findings',
    'finding_decision_basis', 'finding_decision_evidence', 'finding_decision_citations'
  ] loop
    execute format('revoke all on table threatlint_private.%I from %s', v_name, v_roles);
  end loop;
  execute format(
    'revoke all on sequence %s from %s',
    pg_get_serial_sequence('threatlint_private.finding_decisions', 'id'), v_roles
  );
end
$$;

grant execute on function public.threatlint_decisions(text, text),
  public.threatlint_report_decisions(text, text),
  public.threatlint_record_decision(text, jsonb, jsonb)
  to authenticated;

grant execute on function public.threatlint_gw_decisions(bigint, text, text),
  public.threatlint_gw_report_decisions(bigint, text, text),
  public.threatlint_gw_record_decision(bigint, text, jsonb, jsonb)
  to threatlint_gateway;

insert into threatlint_private.schema_version (version) values ('0006')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 and 0005 assert of their own functions and
-- tables also holds with those of this migration: who may execute what, no grant on a private table,
-- security definer with a fixed search_path, the triggers, and no foreign key that cascades.

do $$
declare
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array[
    'threatlint_private.finding_decisions', 'threatlint_private.finding_decision_words',
    'threatlint_private.finding_decision_findings', 'threatlint_private.finding_decision_basis',
    'threatlint_private.finding_decision_evidence', 'threatlint_private.finding_decision_citations'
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
    if has_sequence_privilege(v_role,
        pg_get_serial_sequence('threatlint_private.finding_decisions', 'id'),
        'USAGE, SELECT, UPDATE') then
      raise exception 'Verification failed: % holds a grant on the sequence of finding_decisions', v_role;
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
        select 1 from unnest(array[1 | 2 | 8, 2 | 32, 1 | 2 | 16]) as wanted(bits)
        where not exists (
          select 1 from pg_trigger g
          where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
            and g.tgtype::integer & wanted.bits = wanted.bits
        )
      );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack row level security or a trigger refusing DELETE, TRUNCATE or UPDATE that fires always: %', v_bad;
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
