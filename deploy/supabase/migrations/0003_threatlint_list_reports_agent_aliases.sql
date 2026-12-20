-- Threatlint shared library, migration 3: the report list's agent filter also matches rows stored
-- under an agent's retired id (deploy/supabase/README.md). Apply it after
-- 0001_threatlint_shared_library.sql, as the project's postgres role; it can be applied again.
--
-- It only replaces public.threatlint_list_reports: no table, row, policy or grant changes, and a
-- function keeps its grants when it is replaced. A row published before an agent was renamed keeps
-- the agent_id it was stored with; the Workbench maps that id to the current one when it reads the
-- row (web/lib/agents.cjs AGENT_ALIASES) and sends agents = [current id, retired ids...], so a
-- filter on the agent lists those rows too. A Workbench from before this migration sends only
-- agent and gets the answer it got before.

-- Migration 0004 (organizations) replaces the library this function lists. Once it is applied, this
-- one refuses to run: it would add back a report list over tables 0004 replaced.
do $$
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    if exists (select 1 from threatlint_private.schema_version where version = '0004') then
      raise exception 'Migration 0004 (organizations) is applied: this migration (0003) must not be applied again';
    end if;
  end if;
end
$$;

-- The report list: p = {q, source, agent, agents, mine, limit, offset}, filtered and ordered as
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
      -- agents (from 0003) lists every stored id of one agent: its current id and its retired ids.
      -- A caller that sends only agent, as before, matches that id alone.
      case when jsonb_typeof(p -> 'agents') = 'array'
        then array(select jsonb_array_elements_text(p -> 'agents'))
        else array_remove(array[coalesce(p ->> 'agent', '')], '')
      end as agents,
      coalesce((p ->> 'mine')::boolean, false) as mine,
      least(greatest(coalesce((p ->> 'limit')::numeric, 50), 1), 200)::integer as lim,
      least(greatest(coalesce((p ->> 'offset')::numeric, 0), 0), 1000000)::integer as off
  ), matched as (
    select r.*
    from public.threatlint_reports r cross join args a
    where r.deleted_at is null
      and (not a.mine or r.owner_id = auth.uid())
      and (a.source = '' or r.source_kind = a.source)
      and (cardinality(a.agents) = 0 or r.agent_id = any(a.agents))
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
