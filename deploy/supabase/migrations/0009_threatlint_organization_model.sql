-- The model an organization reviews with, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 15): a connection to a model service also says
-- which model it runs, and an administrator chooses the connection whose model is the organization's.
--
-- Apply it as the project's postgres role, after 0008 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: the table and its index are created only when missing, functions are
-- replaced, triggers are dropped and created again, and the grants are applied again. 0006 to 0008 can
-- still be applied again after it. Once it is recorded, 0005 refuses to run: it would bring back its own
-- forms of the four functions that this migration replaces.
--
-- It follows the rules of 0004 to 0008: a person is their GitHub number; every rule is written once as
-- threatlint_private.op_*(p_actor bigint, ...), with a wrapper public.threatlint_* for the desktop
-- (EXECUTE for authenticated) and one public.threatlint_gw_* for the web gateway (EXECUTE for
-- threatlint_gateway); no API role reads a table; nothing is deleted; a refusal is raised as
-- '<code>: <text>' with 0004's codes; every change writes an event and moves the organization's
-- 'settings' number as its last step.
--
-- The choice names a connection and nothing else: its model, effort and family are fields of the
-- connection. They say neither where the key is sent nor as whom, so changing one ends no secret and
-- moves no destination. A connection that is removed, turned off, or loses its model or its key is no
-- longer the choice, in the same transaction, and no other one takes its place.
--
-- What it creates, all in threatlint_private: organization_models. It adds two kinds of events, and
-- replaces 0005's integration_provider, require_configurator, op_save_integration and
-- op_remove_integration.

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0008')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0008_threatlint_github_access.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
end
$$;

-- ── The providers ────────────────────────────────────────────────────────────

-- What a connection to p_provider is, or null for a provider Threatlint does not know:
-- {kind, fields: [<field>, ...], address: [<field>, ...], secrets: {<name>: [<field>, ...]}}. fields
-- are all it may have, and address those that say where requests go. The fields of a secret are those
-- it is bound to: they say where it is sent and as whom, so changing one ends the saved secret. This
-- is the database's copy of web/lib/organization-data/integration-providers.cjs, which seals with the
-- same lists; web/tests/shared-library-org-model-rls.test.cjs compares the two. (0005's, with the
-- fields model, effort and family of the model services.)
create or replace function threatlint_private.integration_provider(p_provider text)
returns jsonb
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select v.provider from (values
    ('jira', '{"kind": "tracker",
      "fields": ["baseUrl", "username", "project", "issueType", "closeTransitionId", "triageQuery"],
      "address": ["baseUrl", "project"],
      "secrets": {"token": ["baseUrl", "project"]}}'::jsonb),
    ('azure-boards', '{"kind": "tracker",
      "fields": ["organization", "project", "issueType", "closeState"],
      "address": ["organization", "project"],
      "secrets": {"token": ["project", "organization"]}}'::jsonb),
    ('github-issues', '{"kind": "tracker",
      "fields": ["repository"],
      "address": ["repository"],
      "secrets": {"token": ["repository"]}}'::jsonb),
    ('defectdojo', '{"kind": "tracker",
      "fields": ["baseUrl", "test"],
      "address": ["baseUrl"],
      "secrets": {"token": ["baseUrl"]}}'::jsonb),
    ('github', '{"kind": "source",
      "fields": ["organization"],
      "address": ["organization"],
      "secrets": {"token": ["organization"]}}'::jsonb),
    ('github-enterprise-cloud', '{"kind": "source",
      "fields": ["baseUrl", "organization"],
      "address": ["baseUrl", "organization"],
      "secrets": {"token": ["baseUrl", "organization"]}}'::jsonb),
    ('github-enterprise-server', '{"kind": "source",
      "fields": ["baseUrl", "organization"],
      "address": ["baseUrl", "organization"],
      "secrets": {"token": ["baseUrl", "organization"]}}'::jsonb),
    ('github-app', '{"kind": "source",
      "fields": ["appId", "installationId", "baseUrl"],
      "address": ["baseUrl"],
      "secrets": {"privateKey": ["baseUrl", "appId"]}}'::jsonb),
    ('azure-devops', '{"kind": "source",
      "fields": ["organization", "signIn", "username", "tenantId", "clientId"],
      "address": ["organization"],
      "secrets": {
        "token": ["organization", "signIn"],
        "password": ["organization", "signIn", "username", "tenantId", "clientId"]}}'::jsonb),
    ('gitlab', '{"kind": "source",
      "fields": ["baseUrl", "organization"],
      "address": ["baseUrl", "organization"],
      "secrets": {"token": ["baseUrl", "organization"]}}'::jsonb),
    ('bitbucket', '{"kind": "source",
      "fields": ["organization", "email"],
      "address": ["organization"],
      "secrets": {"token": ["organization", "email"]}}'::jsonb),
    ('bitbucket-server', '{"kind": "source",
      "fields": ["baseUrl"],
      "address": ["baseUrl"],
      "secrets": {"token": ["baseUrl"]}}'::jsonb),
    ('servicenow', '{"kind": "records",
      "fields": ["instance", "clientId", "isstTable", "falsePositiveState",
        "falsePositiveSubstate", "view", "taskClosedState"],
      "address": ["instance"],
      "secrets": {"clientSecret": ["instance", "clientId"]}}'::jsonb),
    ('semgrep', '{"kind": "scanner",
      "fields": ["deployment", "baseUrl"],
      "address": ["deployment", "baseUrl"],
      "secrets": {"token": ["baseUrl", "deployment"]}}'::jsonb),
    ('sonarqube', '{"kind": "scanner",
      "fields": ["baseUrl", "repositoryUrl"],
      "address": ["baseUrl", "repositoryUrl"],
      "secrets": {"token": ["baseUrl", "repositoryUrl"]}}'::jsonb),
    ('claude', '{"kind": "model",
      "fields": ["baseUrl", "model", "effort"],
      "address": ["baseUrl"],
      "secrets": {"apiKey": ["baseUrl"]}}'::jsonb),
    ('bedrock', '{"kind": "model",
      "fields": ["region", "model", "effort"],
      "address": ["region"],
      "secrets": {"apiKey": ["region"]}}'::jsonb),
    ('foundry', '{"kind": "model",
      "fields": ["resource", "family", "model", "effort"],
      "address": ["resource"],
      "secrets": {"apiKey": ["resource"]}}'::jsonb),
    ('openai', '{"kind": "model",
      "fields": ["model", "effort"],
      "address": [],
      "secrets": {"apiKey": []}}'::jsonb),
    ('gemini', '{"kind": "model",
      "fields": ["model", "effort"],
      "address": [],
      "secrets": {"apiKey": []}}'::jsonb),
    ('grok', '{"kind": "model",
      "fields": ["model", "effort"],
      "address": [],
      "secrets": {"apiKey": []}}'::jsonb)
  ) as v(name, provider)
  where v.name = p_provider
$$;

-- ── Tables ───────────────────────────────────────────────────────────────────

-- (The kinds of 0005 and 0008, and the two of this migration.)
alter table threatlint_private.events drop constraint if exists events_kind_check;
alter table threatlint_private.events add constraint events_kind_check check (kind in (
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
  'github_role_set', 'member_joined', 'member_left_github',
  'organization_model_set', 'organization_model_cleared'
));

-- Which connection's model an organization reviews with. The newest row of an organization counts (the
-- largest id, given under the lock of the organization's row); one without a connection says that none
-- is chosen.
create table if not exists threatlint_private.organization_models (
  id bigint generated always as identity primary key,
  org_id text not null references threatlint_private.organizations (id),
  integration_id uuid references threatlint_private.integrations (id),
  set_by bigint not null check (set_by > 0),
  set_at timestamptz not null default now()
);
create index if not exists organization_models_newest_idx
  on threatlint_private.organization_models (org_id, id desc);

-- ── No deletes ───────────────────────────────────────────────────────────────

-- As in 0004: row level security on (no policy: only the functions below read this table), and triggers
-- that refuse DELETE, TRUNCATE and UPDATE, as no row of it ever changes. Each trigger fires always.
alter table threatlint_private.organization_models enable row level security;
drop trigger if exists organization_models_no_delete on threatlint_private.organization_models;
create trigger organization_models_no_delete before delete on threatlint_private.organization_models
  for each row execute function threatlint_private.no_delete();
alter table threatlint_private.organization_models
  enable always trigger organization_models_no_delete;
drop trigger if exists organization_models_no_truncate on threatlint_private.organization_models;
create trigger organization_models_no_truncate
  before truncate on threatlint_private.organization_models
  for each statement execute function threatlint_private.no_delete();
alter table threatlint_private.organization_models
  enable always trigger organization_models_no_truncate;
drop trigger if exists organization_models_append_only on threatlint_private.organization_models;
create trigger organization_models_append_only before update on threatlint_private.organization_models
  for each row execute function threatlint_private.no_delete();
alter table threatlint_private.organization_models
  enable always trigger organization_models_append_only;

-- ── Helpers ──────────────────────────────────────────────────────────────────

-- The one check of every change of configuration but a removal: an administrator, with the
-- organization's row locked FOR UPDATE, so changes of one organization follow each other and the
-- limits are exact; not suspended; within the changes of a day and of the group. Taking a connection
-- away is always possible (require_administrator). (0005's, with organization_model_set. A choice ends
-- only after it was made, so counting those that were made bounds both.)
create or replace function threatlint_private.require_configurator(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_settings threatlint_private.settings;
begin
  perform threatlint_private.require_administrator(p_actor, p_org);
  perform threatlint_private.require_not_suspended(p_org);
  v_settings := threatlint_private.settings_row();
  if (select count(*) from threatlint_private.events e
      where e.org_id = p_org and e.at > now() - interval '1 day'
        and e.kind in ('integration_saved', 'integration_default_set', 'integration_removed',
          'setting_set', 'organization_model_set')) >= v_settings.config_changes_per_org_per_day then
    perform threatlint_private.refuse('limit',
      'this organization changed its configuration ' || v_settings.config_changes_per_org_per_day
        || ' times in the last day; try again tomorrow');
  end if;
  if coalesce((select c.number from threatlint_private.organization_changes c
      where c.org_id = p_org and c.change_group = 'settings'), 0) >= v_settings.changes_per_group then
    perform threatlint_private.refuse('limit',
      'this organization reached ' || v_settings.changes_per_group
        || ' changes of its configuration, the most it may make');
  end if;
end
$$;

-- Why the organization cannot review with live connection p_integration, in words for a refusal; null
-- when it can: a model service that is turned on, with a model and a saved API key.
create or replace function threatlint_private.model_problem(p_integration uuid)
returns text
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case
    when threatlint_private.integration_provider(i.provider) ->> 'kind' is distinct from 'model'
      then 'this connection is not a model service'
    when not r.enabled then 'turn this connection on first'
    when not exists (
      select 1 from threatlint_private.integration_fields f
      where f.integration_id = i.id and f.revision = i.revision and f.name = 'model'
        and btrim(f.value) <> ''
    ) then 'choose a model for this connection first'
    when not exists (
      select 1 from threatlint_private.integration_secrets s
      where s.integration_id = i.id and s.name = 'apiKey' and s.ended_at is null
    ) then 'save the API key of this connection first'
  end
  from threatlint_private.integrations i
    join threatlint_private.integration_revisions r
      on r.integration_id = i.id and r.revision = i.revision
  where i.id = p_integration
$$;

-- The newest row of p_org's choice, all null when it never made one.
create or replace function threatlint_private.newest_organization_model(p_org text)
returns threatlint_private.organization_models
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select m.* from threatlint_private.organization_models m
  where m.org_id = p_org
  order by m.id desc
  limit 1
$$;

-- The choice of p_org: {id, integration, setBy, setAt}, or null when none is chosen.
create or replace function threatlint_private.organization_model_entry(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'id', m.id,
    'integration', m.integration_id,
    'setBy', threatlint_private.person_ref(m.set_by),
    'setAt', m.set_at
  )
  from threatlint_private.newest_organization_model(p_org) m
  where m.integration_id is not null
$$;

-- Ends the choice of connection p_integration when the organization can no longer review with it. After
-- a save or a removal has made all its changes; nothing takes its place.
create or replace function threatlint_private.drop_unusable_model(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if (threatlint_private.newest_organization_model(p_org)).integration_id = p_integration
      and threatlint_private.model_problem(p_integration) is not null then
    insert into threatlint_private.organization_models (org_id, integration_id, set_by)
    values (p_org, null, p_actor);
    perform threatlint_private.log_configuration_event(
      p_actor, p_org, 'organization_model_cleared', p_integration
    );
  end if;
end
$$;

-- ── Operations: connections ──────────────────────────────────────────────────

-- Saves a connection as a new revision, and its secrets. Administrators only.
--   p_integration  the id, chosen by the client also for a new connection
--   p_revision     the revision the person started from; 0 for a new connection. When it is not the
--                  current one any more: conflict, with who changed it
--   p_connection   {provider, name, enabled, isDefault, fields: {<name>: <text>}}, all of it: a field
--                  that is not there has no value, and one the provider does not have is refused.
--                  The provider never changes
--   p_secrets      {<name>: <sealed value>}: only those typed now. The others stay, but for one that
--                  is bound to a field that changes: it ends, and has to be entered again
-- Answers the connection (integration_entry). (0005's, with drop_unusable_model.)
create or replace function threatlint_private.op_save_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_revision integer,
  p_connection jsonb,
  p_secrets jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_provider jsonb;
  v_fields jsonb;
  v_secrets jsonb := coalesce(p_secrets, '{}'::jsonb);
  v_current threatlint_private.integrations;
  v_before jsonb;
  v_revision integer;
  v_limit integer;
  v_changed_by text;
  v_entry record;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_configurator(p_actor, p_org);

  if p_integration is null or p_revision is null or p_revision < 0 then
    perform threatlint_private.refuse('invalid', 'the connection or its revision is missing');
  end if;
  if jsonb_typeof(p_connection) is distinct from 'object'
      or exists (select 1 from jsonb_object_keys(p_connection) k(name)
        where k.name not in ('provider', 'name', 'enabled', 'isDefault', 'fields'))
      or jsonb_typeof(p_connection -> 'provider') is distinct from 'string'
      or jsonb_typeof(p_connection -> 'name') is distinct from 'string'
      or jsonb_typeof(p_connection -> 'enabled') is distinct from 'boolean'
      or jsonb_typeof(p_connection -> 'isDefault') is distinct from 'boolean'
      or jsonb_typeof(p_connection -> 'fields') is distinct from 'object'
      or jsonb_typeof(v_secrets) <> 'object' then
    perform threatlint_private.refuse('invalid', 'the connection is not complete');
  end if;
  v_provider := threatlint_private.integration_provider(p_connection ->> 'provider');
  if v_provider is null then
    perform threatlint_private.refuse('invalid', 'this provider is not known');
  end if;
  if threatlint_private.clean_text(p_connection ->> 'name', 200)
      is distinct from (p_connection ->> 'name') then
    perform threatlint_private.refuse('invalid',
      'a connection name is 1 to 200 characters on one line, without hidden characters');
  end if;
  v_fields := p_connection -> 'fields';
  -- No refusal repeats what was sent: it may be a secret in the wrong place.
  if exists (
    select 1 from jsonb_object_keys(v_fields) k(name) where not (v_provider -> 'fields') ? k.name
  ) then
    perform threatlint_private.refuse('invalid',
      'this provider has no field of that name; a secret is never saved as a field');
  end if;
  if exists (
    select 1 from jsonb_each(v_fields) f
    where jsonb_typeof(f.value) <> 'string' or octet_length(f.value #>> '{}') not between 1 and 8192
  ) then
    perform threatlint_private.refuse('invalid', 'a field is a text of 1 byte to 8 KiB');
  end if;
  -- Every member reads an address, so its server follows at once and has no @ or \ in it. What only
  -- looks like a user part to one program is one to another.
  if exists (
    select 1 from jsonb_each_text(v_fields) f
    where f.key in ('baseUrl', 'instance', 'repositoryUrl')
      and f.value !~* '^https?://[^/?#\\@[:space:]]+([/?#]|$)'
  ) then
    perform threatlint_private.refuse('invalid',
      'an address starts with https:// or http:// and holds no username or password');
  end if;
  -- An address in a field for something else (github-issues repository) holds none either.
  if exists (
    select 1 from jsonb_each_text(v_fields) f
    where f.value ~* '^[[:space:]]*[a-z][a-z0-9+.-]*:[/\\]*[^/?#]*@'
  ) then
    perform threatlint_private.refuse('invalid', 'an address holds no username or password');
  end if;
  if exists (
    select 1 from jsonb_object_keys(v_secrets) k(name)
    where not (v_provider -> 'secrets') ? k.name
  ) then
    perform threatlint_private.refuse('invalid', 'this provider has no secret of that name');
  end if;
  if exists (
    select 1 from jsonb_each(v_secrets) s
    where jsonb_typeof(s.value) <> 'string'
      or (s.value #>> '{}') !~ '^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$'
      or char_length(s.value #>> '{}') not between 52 and 65536
      or (char_length(s.value #>> '{}') - 12) % 4 <> 0
  ) then
    perform threatlint_private.refuse('invalid', 'a secret is saved only sealed');
  end if;

  select * into v_current from threatlint_private.integrations i
    where i.id = p_integration and i.org_id = p_org;
  if found then
    if v_current.deleted_at is not null then
      perform threatlint_private.refuse('not_found', 'this connection is no longer there');
    end if;
    if v_current.revision <> p_revision then
      select p.login into v_changed_by
        from threatlint_private.integration_revisions r
          left join threatlint_private.people p on p.github_id = r.changed_by
        where r.integration_id = p_integration and r.revision = v_current.revision;
      perform threatlint_private.refuse('conflict',
        coalesce('@' || v_changed_by, 'another administrator')
          || ' changed this connection after you opened it');
    end if;
    if v_current.provider <> p_connection ->> 'provider' then
      perform threatlint_private.refuse('invalid', 'the provider of a connection never changes');
    end if;
    v_before := threatlint_private.integration_field_values(p_integration, v_current.revision);
    v_revision := v_current.revision + 1;
    update threatlint_private.integrations i set revision = v_revision where i.id = p_integration;
  else
    if p_revision <> 0 then
      perform threatlint_private.refuse('not_found', 'this connection is no longer there');
    end if;
    v_limit := (threatlint_private.settings_row()).integrations_per_org;
    if (select count(*) from threatlint_private.integrations i
        where i.org_id = p_org and i.deleted_at is null) >= v_limit then
      perform threatlint_private.refuse('limit', 'this organization already has ' || v_limit
        || ' connections, the most it may have; remove one first');
    end if;
    v_revision := 1;
    insert into threatlint_private.integrations (id, org_id, provider, revision, created_by)
    values (p_integration, p_org, p_connection ->> 'provider', v_revision, p_actor)
    on conflict (id) do nothing
    returning * into v_current;
    if not found then
      perform threatlint_private.refuse('invalid', 'choose another id for this connection');
    end if;
  end if;

  insert into threatlint_private.integration_revisions (
    integration_id, revision, name, enabled, moved, changed_by
  ) values (
    p_integration, v_revision, p_connection ->> 'name', (p_connection -> 'enabled')::boolean,
    v_before is not null and threatlint_private.integration_fields_differ(
      v_provider -> 'address', v_before, v_fields
    ),
    p_actor
  );
  insert into threatlint_private.integration_fields (integration_id, revision, name, value)
  select p_integration, v_revision, f.key, f.value #>> '{}' from jsonb_each(v_fields) f;
  perform threatlint_private.log_configuration_event(
    p_actor, p_org, 'integration_saved', p_integration, p_count => v_revision
  );

  for v_entry in
    select s.key as name, s.value as bound, v_secrets ->> s.key as ciphertext
    from jsonb_each(v_provider -> 'secrets') s order by s.key
  loop
    if v_entry.ciphertext is not null then
      perform threatlint_private.end_integration_secret(
        p_actor, p_org, p_integration, v_entry.name, 'replaced'
      );
      insert into threatlint_private.integration_secrets (integration_id, name, ciphertext, set_by)
      values (p_integration, v_entry.name, v_entry.ciphertext, p_actor);
      perform threatlint_private.log_configuration_event(
        p_actor, p_org, 'integration_secret_set', p_integration, v_entry.name
      );
    elsif v_before is not null and threatlint_private.integration_fields_differ(
      v_entry.bound, v_before, v_fields
    ) then
      perform threatlint_private.end_integration_secret(
        p_actor, p_org, p_integration, v_entry.name, 'destination'
      );
    end if;
  end loop;

  -- A connection that is turned off is nobody's default.
  perform threatlint_private.put_integration_default(
    p_actor, v_current,
    (p_connection -> 'enabled')::boolean and (p_connection -> 'isDefault')::boolean
  );
  perform threatlint_private.drop_unusable_model(p_actor, p_org, p_integration);
  perform threatlint_private.record_change(p_org, 'settings');
  return threatlint_private.integration_entry(p_integration);
end
$$;

-- Removes a connection: its row and history stay, its secrets end. Administrators only, also in a
-- suspended organization and past the limits. Answers {id}. (0005's, with drop_unusable_model.)
create or replace function threatlint_private.op_remove_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_name text;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_administrator(p_actor, p_org);
  perform threatlint_private.require_integration(p_org, p_integration);
  for v_name in
    select s.name from threatlint_private.integration_secrets s
    where s.integration_id = p_integration and s.ended_at is null order by s.name
  loop
    perform threatlint_private.end_integration_secret(
      p_actor, p_org, p_integration, v_name, 'removed'
    );
  end loop;
  update threatlint_private.integrations i
    set deleted_at = now(), deleted_by = p_actor, is_default = false
    where i.id = p_integration;
  perform threatlint_private.log_configuration_event(
    p_actor, p_org, 'integration_removed', p_integration
  );
  perform threatlint_private.drop_unusable_model(p_actor, p_org, p_integration);
  perform threatlint_private.record_change(p_org, 'settings');
  return jsonb_build_object('id', p_integration);
end
$$;

-- ── Operations: the organization's model ─────────────────────────────────────

-- The choice of p_org, for every member: {change, model}. change is the organization's 'settings'
-- number, and model {id, integration, setBy, setAt}, or null when none is chosen. What it runs is in the
-- fields of that connection (op_integrations).
create or replace function threatlint_private.op_organization_model(p_actor bigint, p_org text)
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
    'change', coalesce((
      select c.number from threatlint_private.organization_changes c
      where c.org_id = p_org and c.change_group = 'settings'
    ), 0),
    'model', threatlint_private.organization_model_entry(p_org)
  );
end
$$;

-- Chooses the connection whose model is the organization's, or none when p_integration is null.
-- Administrators only. p_from is the id of the choice the person started from, null when there was none;
-- when another one counts now: conflict, with who changed it. The same choice again changes nothing.
-- Answers as op_organization_model does.
create or replace function threatlint_private.op_set_organization_model(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_from bigint
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_newest threatlint_private.organization_models;
  v_problem text;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_configurator(p_actor, p_org);
  if p_integration is not null then
    perform threatlint_private.require_integration(p_org, p_integration);
    v_problem := threatlint_private.model_problem(p_integration);
    if v_problem is not null then
      perform threatlint_private.refuse('invalid', v_problem);
    end if;
  end if;
  v_newest := threatlint_private.newest_organization_model(p_org);
  if v_newest.id is distinct from p_from
      and (p_from is not null or v_newest.integration_id is not null) then
    perform threatlint_private.refuse('conflict',
      coalesce(
        '@' || (threatlint_private.person_ref(v_newest.set_by) ->> 'login'),
        'another administrator'
      ) || ' changed the organization model after you opened it');
  end if;

  if v_newest.integration_id is distinct from p_integration then
    insert into threatlint_private.organization_models (org_id, integration_id, set_by)
    values (p_org, p_integration, p_actor);
    perform threatlint_private.log_configuration_event(
      p_actor, p_org,
      case when p_integration is null
        then 'organization_model_cleared' else 'organization_model_set' end,
      coalesce(p_integration, v_newest.integration_id)
    );
    perform threatlint_private.record_change(p_org, 'settings');
  end if;
  return threatlint_private.op_organization_model(p_actor, p_org);
end
$$;

-- ── Desktop wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_organization_model(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_organization_model(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_set_organization_model(
  p_org text,
  p_integration uuid,
  p_from bigint default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_set_organization_model(
    threatlint_private.desktop_actor(), p_org, p_integration, p_from
  )
$$;

-- ── Gateway wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_gw_organization_model(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_organization_model(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_set_organization_model(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_from bigint default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_set_organization_model(
    threatlint_private.gw_actor(p_actor), p_org, p_integration, p_from
  )
$$;

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new table and function to the API roles and to PUBLIC, so what
-- this migration made is revoked here and then granted explicitly. The other grants stay as they are.

do $$
declare
  v_roles text := 'public, anon, authenticated, service_role, threatlint_gateway';
  v_name text;
begin
  for v_name in
    select p.oid::regprocedure::text from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace and p.proname in (
        'integration_provider', 'require_configurator', 'op_save_integration',
        'op_remove_integration', 'model_problem', 'newest_organization_model',
        'organization_model_entry', 'drop_unusable_model', 'op_organization_model',
        'op_set_organization_model'
      ))
      or (p.pronamespace = 'public'::regnamespace
        and p.proname ~ '^threatlint_(gw_)?(set_)?organization_model$')
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  execute format('revoke all on table threatlint_private.organization_models from %s', v_roles);
  execute format(
    'revoke all on sequence %s from %s',
    pg_get_serial_sequence('threatlint_private.organization_models', 'id'), v_roles
  );
end
$$;

grant execute on function public.threatlint_organization_model(text),
  public.threatlint_set_organization_model(text, uuid, bigint)
  to authenticated;

grant execute on function public.threatlint_gw_organization_model(bigint, text),
  public.threatlint_gw_set_organization_model(bigint, text, uuid, bigint)
  to threatlint_gateway;

insert into threatlint_private.schema_version (version) values ('0009')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0008 assert of their own functions and
-- tables also holds with those of this migration: who may execute what, no grant on a private table,
-- security definer with a fixed search_path, the triggers, and no foreign key that cascades.

do $$
declare
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array['threatlint_private.organization_models']::regclass[];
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
        pg_get_serial_sequence('threatlint_private.organization_models', 'id'),
        'USAGE, SELECT, UPDATE') then
      raise exception 'Verification failed: % holds a grant on the sequence of organization_models', v_role;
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
