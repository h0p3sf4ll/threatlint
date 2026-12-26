-- The data of an organization besides its reports, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 11): its connections to other services with
-- their saved secrets, and its settings.
--
-- Apply it as the project's postgres role, after 0004 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: tables, columns and indexes are created only when missing, functions are
-- replaced, triggers are dropped and created again, and the grants are applied again. The owner's
-- limits in threatlint_private.settings stay as they are. Once it is recorded, 0004 refuses to run.
-- Once migration 0009 is recorded, this one refuses to run: it would bring back the functions that 0009
-- replaced.
--
-- It follows the rules of 0004: a person is their GitHub number; every rule is written once as
-- threatlint_private.op_*(p_actor bigint, ...), with a wrapper public.threatlint_* for the desktop
-- (EXECUTE for authenticated) and one public.threatlint_gw_* for the web gateway (EXECUTE for
-- threatlint_gateway); no API role reads a table; nothing is deleted; a refusal is raised as
-- '<code>: <text>' with 0004's codes; every change writes an event and moves the organization's
-- 'settings' number as its last step.
--
-- Secrets. The database never sees a plain secret and never holds a key. A client seals a secret
-- before it saves it, in the format of web/lib/organization-records/codec.cjs, bound to the
-- organization, the connection, the provider, the kind, the secret's name and the fields that say
-- where the secret is sent. Anything else is refused, and so is a field the provider does not have. No
-- list, history, event or refusal holds a ciphertext: only op_use_integration answers it, to an
-- administrator or analyst. A secret that ends keeps its row and loses its ciphertext, also when its
-- organization is deleted.
--
-- What it creates, all in threatlint_private: integrations, integration_revisions,
-- integration_fields, integration_secrets, integration_secret_receipts, organization_settings,
-- organization_setting_items. It adds columns to settings (three limits) and to events
-- (integration_id), more kinds of events, and one trigger to organizations.

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  -- 0009 builds on this migration and replaces functions of it, which are created again below.
  if to_regclass('threatlint_private.schema_version') is not null then
    if exists (select 1 from threatlint_private.schema_version v where v.version = '0009') then
      raise exception 'This project has migration 0009, which builds on 0005: 0005 is not applied again after it. Nothing was changed';
    end if;
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0004')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0004_threatlint_organizations.sql first: this project has no organizations. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
end
$$;

-- ── The providers and the settings ───────────────────────────────────────────

-- What a connection to p_provider is, or null for a provider Threatlint does not know:
-- {kind, fields: [<field>, ...], address: [<field>, ...], secrets: {<name>: [<field>, ...]}}. fields
-- are all it may have, and address those that say where requests go. The fields of a secret are those
-- it is bound to: they say where it is sent and as whom, so changing one ends the saved secret. This
-- is the database's copy of web/lib/organization-data/integration-providers.cjs, which seals with the
-- same lists; web/tests/shared-library-org-data-rls.test.cjs compares the two.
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
      "fields": ["baseUrl"],
      "address": ["baseUrl"],
      "secrets": {"apiKey": ["baseUrl"]}}'::jsonb),
    ('bedrock', '{"kind": "model",
      "fields": ["region"],
      "address": ["region"],
      "secrets": {"apiKey": ["region"]}}'::jsonb),
    ('foundry', '{"kind": "model",
      "fields": ["resource"],
      "address": ["resource"],
      "secrets": {"apiKey": ["resource"]}}'::jsonb),
    ('openai', '{"kind": "model", "fields": [], "address": [], "secrets": {"apiKey": []}}'::jsonb),
    ('gemini', '{"kind": "model", "fields": [], "address": [], "secrets": {"apiKey": []}}'::jsonb),
    ('grok', '{"kind": "model", "fields": [], "address": [], "secrets": {"apiKey": []}}'::jsonb)
  ) as v(name, provider)
  where v.name = p_provider
$$;

-- The names a setting can have. (Threatlint no longer shows or changes settings: the saved rows stay.)
create or replace function threatlint_private.organization_setting_names()
returns text[]
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select array[
    'scan_model', 'general_model', 'allowed_models', 'aws_start_url', 'aws_sso_region',
    'aws_region', 'aws_account_id', 'aws_role', 'sso_url', 'report_footer', 'email_domain',
    'secret_validation'
  ]
$$;

-- ── Tables ───────────────────────────────────────────────────────────────────

-- The limits of this migration, beside 0004's in the one row the project owner may edit: the live
-- connections of an organization, its changes of configuration in a day, and all changes of one group
-- of its data (organization_changes.number).
alter table threatlint_private.settings
  add column if not exists integrations_per_org integer not null default 50
    check (integrations_per_org >= 0),
  add column if not exists config_changes_per_org_per_day integer not null default 200
    check (config_changes_per_org_per_day >= 0),
  add column if not exists changes_per_group bigint not null default 100000
    check (changes_per_group >= 0);

-- The connection an event is about; its reason holds the name of the secret or setting, or the
-- purpose of a use, and its count the revision a save made. The last seven kinds are written by 0008;
-- they are here because this check is set again whenever this migration is applied.
alter table threatlint_private.events add column if not exists integration_id uuid;
create index if not exists events_integration_at_idx
  on threatlint_private.events (integration_id, at) where integration_id is not null;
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
  'github_role_set', 'member_joined', 'member_left_github'
));

-- A connection of an organization to another service. What it says is a row of
-- integration_revisions with its fields; revision names the current one. What kind of service it is
-- follows from the provider (integration_provider), so it is not a column. A removed connection keeps
-- its row (deleted_at). The client chooses the id, because a secret is sealed for it before the first
-- save.
create table if not exists threatlint_private.integrations (
  id uuid primary key,
  org_id text not null references threatlint_private.organizations (id),
  provider text not null check (provider ~ '^[a-z][a-z0-9-]{0,39}$'),
  revision integer not null check (revision > 0),
  is_default boolean not null default false,
  created_by bigint not null check (created_by > 0),
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  deleted_by bigint,
  constraint integrations_deleted_check check (
    (deleted_at is null) = (deleted_by is null) and (deleted_at is null or not is_default)
  )
);
create index if not exists integrations_org_idx on threatlint_private.integrations (org_id);
-- One default for each provider of an organization, as on a computer without one.
create unique index if not exists integrations_default_key
  on threatlint_private.integrations (org_id, provider) where is_default;

-- moved: an address field (integration_provider) differs from the revision before. It is kept, so the
-- list need not compare all revisions of a connection to find the last one that moved it.
create table if not exists threatlint_private.integration_revisions (
  integration_id uuid not null references threatlint_private.integrations (id),
  revision integer not null check (revision > 0),
  name text not null check (char_length(name) between 1 and 200),
  enabled boolean not null,
  moved boolean not null,
  changed_by bigint not null check (changed_by > 0),
  changed_at timestamptz not null default now(),
  primary key (integration_id, revision)
);
create index if not exists integration_revisions_moved_idx
  on threatlint_private.integration_revisions (integration_id, revision) where moved;
-- The connection's row comes first, so its current revision is checked at the end of the transaction.
do $$
begin
  if not exists (
    select 1 from pg_constraint c
    where c.conrelid = 'threatlint_private.integrations'::regclass
      and c.conname = 'integrations_revision_fkey'
  ) then
    alter table threatlint_private.integrations add constraint integrations_revision_fkey
      foreign key (id, revision)
      references threatlint_private.integration_revisions (integration_id, revision)
      deferrable initially deferred;
  end if;
end
$$;

-- The fields of a revision that have a value, addresses included. Never a secret: those names are
-- refused in any case.
create table if not exists threatlint_private.integration_fields (
  integration_id uuid not null,
  revision integer not null,
  name text not null constraint integration_fields_name_check check (
    name ~ '^[a-z][A-Za-z0-9]{0,39}$'
    and lower(name) not in ('token', 'password', 'privatekey', 'clientsecret', 'apikey')
  ),
  value text not null check (octet_length(value) between 1 and 8192),
  primary key (integration_id, revision, name),
  constraint integration_fields_revision_fkey foreign key (integration_id, revision)
    references threatlint_private.integration_revisions (integration_id, revision)
);

-- The secrets of a connection, sealed (format v1:<key id>:<base64 of at least 28 bytes>). One current
-- row for each name; one that ended keeps who and when, and no ciphertext.
create table if not exists threatlint_private.integration_secrets (
  id uuid primary key default gen_random_uuid(),
  integration_id uuid not null references threatlint_private.integrations (id),
  name text not null check (
    name in ('token', 'password', 'privateKey', 'clientSecret', 'apiKey')
  ),
  ciphertext text constraint integration_secrets_sealed_check check (
    ciphertext ~ '^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$'
    and char_length(ciphertext) between 52 and 65536
    and (char_length(ciphertext) - 12) % 4 = 0
  ),
  set_by bigint not null check (set_by > 0),
  set_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by bigint,
  end_reason text check (end_reason in ('replaced', 'destination', 'removed')),
  constraint integration_secrets_ended_check check (
    (ended_at is null) = (ciphertext is not null) and (ended_at is null) = (ended_by is null)
    and (ended_at is null) = (end_reason is null)
  )
);
create unique index if not exists integration_secrets_current_key
  on threatlint_private.integration_secrets (integration_id, name) where ended_at is null;
create index if not exists integration_secrets_integration_idx
  on threatlint_private.integration_secrets (integration_id);

-- Whose computer received which secret, and when first: what has to be replaced at the service when
-- that person leaves.
create table if not exists threatlint_private.integration_secret_receipts (
  secret_id uuid not null references threatlint_private.integration_secrets (id),
  github_id bigint not null check (github_id > 0),
  received_at timestamptz not null default now(),
  primary key (secret_id, github_id)
);
create index if not exists integration_secret_receipts_person_idx
  on threatlint_private.integration_secret_receipts (github_id);

-- The settings of an organization. The newest row of a name counts (the largest id, given under the
-- lock of the organization's row); one without a value and without items says that the setting was
-- cleared. A setting that is a list has one row for each entry in organization_setting_items.
create table if not exists threatlint_private.organization_settings (
  id bigint generated always as identity primary key,
  org_id text not null references threatlint_private.organizations (id),
  name text not null check (name = any (threatlint_private.organization_setting_names())),
  value text check (octet_length(value) between 1 and 8192),
  set_by bigint not null check (set_by > 0),
  set_at timestamptz not null default now(),
  constraint organization_settings_list_check check (name <> 'allowed_models' or value is null)
);
create index if not exists organization_settings_newest_idx
  on threatlint_private.organization_settings (org_id, name, id desc);
create table if not exists threatlint_private.organization_setting_items (
  setting_id bigint not null references threatlint_private.organization_settings (id),
  item text not null check (char_length(item) between 1 and 200),
  primary key (setting_id, item)
);

-- ── No deletes ───────────────────────────────────────────────────────────────

-- As in 0004: row level security on (no policy: only the functions below read these tables), and
-- triggers that refuse DELETE and TRUNCATE, and UPDATE where a row never changes. Each fires always.
-- integrations changes its current revision, its default and its end; integration_secrets its end.
do $$
declare
  v_table text;
begin
  foreach v_table in array array[
    'integrations', 'integration_revisions', 'integration_fields', 'integration_secrets',
    'integration_secret_receipts', 'organization_settings', 'organization_setting_items'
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
  end loop;
  foreach v_table in array array[
    'integration_revisions', 'integration_fields', 'integration_secret_receipts',
    'organization_settings', 'organization_setting_items'
  ] loop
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

-- ── Helpers ──────────────────────────────────────────────────────────────────

-- Writes one event about the configuration of p_org, as log_event does for its members.
create or replace function threatlint_private.log_configuration_event(
  p_actor bigint,
  p_org text,
  p_kind text,
  p_integration uuid default null,
  p_reason text default null,
  p_count integer default null
)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  insert into threatlint_private.events (actor, org_id, kind, integration_id, reason, count)
  values (p_actor, p_org, p_kind, p_integration, p_reason, p_count)
$$;

-- Refuses unless p_org may work: a suspended organization is only read.
create or replace function threatlint_private.require_not_suspended(p_org text)
returns void
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if exists (
    select 1 from threatlint_private.organizations o
    where o.id = p_org and o.suspended_at is not null
  ) then
    perform threatlint_private.refuse('suspended', 'this organization is suspended');
  end if;
end
$$;

-- The one check of every change of configuration but a removal: an administrator, with the
-- organization's row locked FOR UPDATE, so changes of one organization follow each other and the
-- limits are exact; not suspended; within the changes of a day and of the group. Taking a connection
-- away is always possible (require_administrator).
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
          'setting_set')) >= v_settings.config_changes_per_org_per_day then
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

-- The fields of a revision: {<name>: <value>}.
create or replace function threatlint_private.integration_field_values(
  p_integration uuid,
  p_revision integer
)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce(jsonb_object_agg(f.name, f.value), '{}'::jsonb)
  from threatlint_private.integration_fields f
  where f.integration_id = p_integration and f.revision = p_revision
$$;

-- Whether one of p_names (an array of field names) has another value in p_new than in p_old.
create or replace function threatlint_private.integration_fields_differ(
  p_names jsonb,
  p_old jsonb,
  p_new jsonb
)
returns boolean
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select exists (
    select 1 from jsonb_array_elements_text(p_names) as f(name)
    where (p_old ->> f.name) is distinct from (p_new ->> f.name)
  )
$$;

-- One live connection as its members see it: {id, provider, kind, name, enabled, isDefault, revision,
-- fields, secrets: {<name>: {setBy, setAt}}, createdBy, createdAt, changedBy, changedAt,
-- destinationChangedBy, destinationChangedAt}. The last two say who last changed its address (null
-- when nobody did since it was made). Never a ciphertext.
create or replace function threatlint_private.integration_entry(p_integration uuid)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'id', i.id,
    'provider', i.provider,
    'kind', threatlint_private.integration_provider(i.provider) -> 'kind',
    'name', r.name,
    'enabled', r.enabled,
    'isDefault', i.is_default,
    'revision', i.revision,
    'fields', threatlint_private.integration_field_values(i.id, i.revision),
    'secrets', (
      select coalesce(jsonb_object_agg(s.name, jsonb_build_object(
        'setBy', threatlint_private.person_ref(s.set_by), 'setAt', s.set_at
      )), '{}'::jsonb)
      from threatlint_private.integration_secrets s
      where s.integration_id = i.id and s.ended_at is null
    ),
    'createdBy', threatlint_private.person_ref(i.created_by),
    'createdAt', i.created_at,
    'changedBy', threatlint_private.person_ref(r.changed_by),
    'changedAt', r.changed_at,
    'destinationChangedBy', threatlint_private.person_ref(d.changed_by),
    'destinationChangedAt', d.changed_at
  )
  from threatlint_private.integrations i
    join threatlint_private.integration_revisions r
      on r.integration_id = i.id and r.revision = i.revision
    left join lateral (
      select n.changed_by, n.changed_at
      from threatlint_private.integration_revisions n
      where n.integration_id = i.id and n.moved
      order by n.revision desc
      limit 1
    ) d on true
  where i.id = p_integration and i.deleted_at is null
$$;

-- The live connection p_integration of p_org; not_found for any other id, also another
-- organization's.
create or replace function threatlint_private.require_integration(p_org text, p_integration uuid)
returns threatlint_private.integrations
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_row threatlint_private.integrations;
begin
  select * into v_row from threatlint_private.integrations i
    where i.id = p_integration and i.org_id = p_org and i.deleted_at is null;
  if not found then
    perform threatlint_private.refuse('not_found', 'this connection is no longer there');
  end if;
  return v_row;
end
$$;

-- Ends the current secret p_name of a connection, if it has one: its ciphertext goes, its row stays.
create or replace function threatlint_private.end_integration_secret(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_name text,
  p_reason text
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  update threatlint_private.integration_secrets s
    set ciphertext = null, ended_at = now(), ended_by = p_actor, end_reason = p_reason
    where s.integration_id = p_integration and s.name = p_name and s.ended_at is null;
  -- A replaced one is told by the event of the new one.
  if found and p_reason <> 'replaced' then
    perform threatlint_private.log_configuration_event(
      p_actor, p_org, 'integration_secret_ended', p_integration, p_name
    );
  end if;
end
$$;

-- A deleted organization keeps no secret: nobody could end them afterwards.
create or replace function threatlint_private.end_organization_secrets()
returns trigger
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_secret record;
begin
  for v_secret in
    select s.integration_id, s.name
    from threatlint_private.integrations i
      join threatlint_private.integration_secrets s on s.integration_id = i.id
    where i.org_id = new.id and s.ended_at is null
    order by s.integration_id, s.name
  loop
    -- The project owner may delete one by hand, too.
    if new.deleted_by is null then
      raise exception 'This organization has saved secrets, and each says who ended it: set deleted_by, the GitHub number of who deletes the organization, together with deleted_at. Nothing was changed';
    end if;
    perform threatlint_private.end_integration_secret(
      new.deleted_by, new.id, v_secret.integration_id, v_secret.name, 'removed'
    );
  end loop;
  return null;
end
$$;
drop trigger if exists organizations_end_secrets on threatlint_private.organizations;
create trigger organizations_end_secrets
  after update of deleted_at on threatlint_private.organizations
  for each row when (old.deleted_at is null and new.deleted_at is not null)
  execute function threatlint_private.end_organization_secrets();
alter table threatlint_private.organizations enable always trigger organizations_end_secrets;

-- Makes a connection the default of its provider, or takes that away.
create or replace function threatlint_private.put_integration_default(
  p_actor bigint,
  p_integration threatlint_private.integrations,
  p_default boolean
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if p_integration.is_default = p_default then
    return;
  end if;
  if p_default then
    update threatlint_private.integrations i set is_default = false
      where i.org_id = p_integration.org_id and i.provider = p_integration.provider and i.is_default;
  end if;
  update threatlint_private.integrations i set is_default = p_default
    where i.id = p_integration.id;
  perform threatlint_private.log_configuration_event(
    p_actor, p_integration.org_id,
    case when p_default then 'integration_default_set' else 'integration_default_cleared' end,
    p_integration.id
  );
end
$$;

-- ── Operations: connections ──────────────────────────────────────────────────

-- The connections of p_org, for every member: {change, memberSince, integrations: [entry]}, by name.
-- change is the organization's 'settings' number and memberSince when the actor joined, so a client
-- announces no change of a destination that is older than that.
create or replace function threatlint_private.op_integrations(p_actor bigint, p_org text)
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
    'memberSince', (
      select m.accepted_at from threatlint_private.memberships m
      where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
    ),
    'integrations', (
      select coalesce(jsonb_agg(e.entry order by lower(e.entry ->> 'name') collate "C", i.id),
        '[]'::jsonb)
      from threatlint_private.integrations i
        cross join lateral (select threatlint_private.integration_entry(i.id) as entry) e
      where i.org_id = p_org and i.deleted_at is null
    )
  );
end
$$;

-- Saves a connection as a new revision, and its secrets. Administrators only.
--   p_integration  the id, chosen by the client also for a new connection
--   p_revision     the revision the person started from; 0 for a new connection. When it is not the
--                  current one any more: conflict, with who changed it
--   p_connection   {provider, name, enabled, isDefault, fields: {<name>: <text>}}, all of it: a field
--                  that is not there has no value, and one the provider does not have is refused.
--                  The provider never changes
--   p_secrets      {<name>: <sealed value>}: only those typed now. The others stay, but for one that
--                  is bound to a field that changes: it ends, and has to be entered again
-- Answers the connection (integration_entry).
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
  perform threatlint_private.record_change(p_org, 'settings');
  return threatlint_private.integration_entry(p_integration);
end
$$;

-- Removes a connection: its row and history stay, its secrets end. Administrators only, also in a
-- suspended organization and past the limits. Answers {id}.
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
  perform threatlint_private.record_change(p_org, 'settings');
  return jsonb_build_object('id', p_integration);
end
$$;

-- Makes a connection that is turned on the default of its provider. Administrators only. Answers the
-- connection.
create or replace function threatlint_private.op_set_default_integration(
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
  v_current threatlint_private.integrations;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_configurator(p_actor, p_org);
  v_current := threatlint_private.require_integration(p_org, p_integration);
  if not (select r.enabled from threatlint_private.integration_revisions r
      where r.integration_id = v_current.id and r.revision = v_current.revision) then
    perform threatlint_private.refuse('invalid', 'turn this connection on first');
  end if;
  if not v_current.is_default then
    perform threatlint_private.put_integration_default(p_actor, v_current, true);
    perform threatlint_private.record_change(p_org, 'settings');
  end if;
  return threatlint_private.integration_entry(p_integration);
end
$$;

-- What revision p_revision of a connection changed: [{field, from, to}], by name.
create or replace function threatlint_private.integration_changes(
  p_integration uuid,
  p_revision integer
)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce(jsonb_agg(
    jsonb_build_object('field', c.name, 'from', c.old, 'to', c.new) order by c.name collate "C"
  ), '[]'::jsonb)
  from threatlint_private.integration_revisions r
    left join threatlint_private.integration_revisions b
      on b.integration_id = r.integration_id and b.revision = r.revision - 1
    cross join lateral (
      select 'name' as name, to_jsonb(b.name) as old, to_jsonb(r.name) as new
      union all
      select 'enabled', to_jsonb(b.enabled), to_jsonb(r.enabled)
      union all
      select coalesce(o.key, n.key), o.value, n.value
      from jsonb_each(threatlint_private.integration_field_values(p_integration, p_revision - 1)) o
        full join jsonb_each(threatlint_private.integration_field_values(p_integration, p_revision)) n
          on n.key = o.key
    ) c
  where r.integration_id = p_integration and r.revision = p_revision
    and c.old is distinct from c.new
$$;

-- Who changed what in a connection, newest first, at most 200 entries, for every member and also
-- after it was removed: {id, provider, name, entries: [{at, by, kind, ...}]}. The kinds:
--   saved        {revision, changes: [{field, from, to}]}: the fields that differ from the revision
--                before, and the pseudo-fields name and enabled; from is null in the first one
--   secret_set   {secret, replaced}; never a value
--   secret_ended {secret, reason: 'destination' or 'removed'}
--   default_set, default_cleared, removed
create or replace function threatlint_private.op_integration_history(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_entries constant integer := 200;
  v_provider text;
  v_name text;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  select i.provider, r.name into v_provider, v_name
    from threatlint_private.integrations i
      join threatlint_private.integration_revisions r
        on r.integration_id = i.id and r.revision = i.revision
    where i.id = p_integration and i.org_id = p_org;
  if not found then
    perform threatlint_private.refuse('not_found', 'this connection is no longer there');
  end if;
  return jsonb_build_object('id', p_integration, 'provider', v_provider, 'name', v_name, 'entries', (
    select coalesce(jsonb_agg(
      jsonb_build_object('at', h.at, 'by', threatlint_private.person_ref(h.by), 'kind', h.kind)
        || h.detail
        -- Only for the entries that are answered: a connection can have many thousand revisions.
        || case when h.kind = 'saved' then jsonb_build_object('changes',
            threatlint_private.integration_changes(p_integration, (h.detail ->> 'revision')::integer))
          else '{}'::jsonb end
      order by h.at desc, h.step desc, h.detail ->> 'secret'
    ), '[]'::jsonb)
    from (
      select * from (
        select r.changed_at as at, r.changed_by as by, 'saved' as kind, 1 as step,
          jsonb_build_object('revision', r.revision) as detail
        from threatlint_private.integration_revisions r
        where r.integration_id = p_integration
        union all
        select s.set_at, s.set_by, 'secret_set', 2,
          jsonb_build_object('secret', s.name, 'replaced', (s.name, s.set_at) in (
            select b.name, b.ended_at from threatlint_private.integration_secrets b
            where b.integration_id = p_integration and b.end_reason = 'replaced'
          ))
        from threatlint_private.integration_secrets s
        where s.integration_id = p_integration
        union all
        select s.ended_at, s.ended_by, 'secret_ended', 2,
          jsonb_build_object('secret', s.name, 'reason', s.end_reason)
        from threatlint_private.integration_secrets s
        where s.integration_id = p_integration and s.end_reason <> 'replaced'
        union all
        select e.at, e.actor, replace(e.kind, 'integration_', ''), 3, '{}'::jsonb
        from threatlint_private.events e
        where e.integration_id = p_integration and e.org_id = p_org and e.kind in (
          'integration_default_set', 'integration_default_cleared', 'integration_removed'
        )
      ) every_entry
      order by every_entry.at desc, every_entry.step desc
      limit c_entries
    ) h
  ));
end
$$;

-- What a run needs of a connection: {id, provider, kind, name, revision, fields, secrets: {<name>:
-- <sealed value>}}. Administrators and analysts; a viewer never causes a secret to be handed out.
-- p_purpose is a short word that says what for ('test' also reads a connection that is turned off).
-- Writes a credential_used event, at most one an hour for each person and connection, and, when
-- p_to_computer (the desktop), that the person's computer received these secrets. A connection without
-- a secret answers its fields and records nothing.
create or replace function threatlint_private.op_use_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_purpose text,
  p_to_computer boolean
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_current threatlint_private.integrations;
  v_revision threatlint_private.integration_revisions;
  v_secrets jsonb;
begin
  perform threatlint_private.check_actor(p_actor);
  -- The lock keeps a removal of the person, or of the connection, from passing in between.
  if threatlint_private.member_role(p_actor, p_org, 'share') not in ('administrator', 'analyst') then
    perform threatlint_private.deny('forbidden', 'a viewer cannot use a connection');
  end if;
  perform threatlint_private.require_not_suspended(p_org);
  if p_purpose is null or p_purpose !~ '^[a-z][a-z-]{0,39}$' then
    perform threatlint_private.refuse('invalid', 'say what the connection is used for');
  end if;
  v_current := threatlint_private.require_integration(p_org, p_integration);
  select * into v_revision from threatlint_private.integration_revisions r
    where r.integration_id = v_current.id and r.revision = v_current.revision;
  if not v_revision.enabled and p_purpose <> 'test' then
    perform threatlint_private.refuse('invalid', 'this connection is turned off');
  end if;
  select coalesce(jsonb_object_agg(s.name, s.ciphertext), '{}'::jsonb) into v_secrets
    from threatlint_private.integration_secrets s
    where s.integration_id = v_current.id and s.ended_at is null;

  if v_secrets <> '{}'::jsonb then
    if p_to_computer then
      insert into threatlint_private.integration_secret_receipts (secret_id, github_id)
      select s.id, p_actor from threatlint_private.integration_secrets s
        where s.integration_id = v_current.id and s.ended_at is null
      on conflict (secret_id, github_id) do nothing;
    end if;
    -- One use of a person and connection at a time, so two of them write one event.
    perform pg_advisory_xact_lock(
      hashtext('threatlint_use_integration'), hashtext(p_actor::text || ' ' || v_current.id::text)
    );
    if not exists (
      select 1 from threatlint_private.events e
      where e.integration_id = v_current.id and e.actor = p_actor and e.kind = 'credential_used'
        and e.at > now() - interval '1 hour'
    ) then
      perform threatlint_private.log_configuration_event(
        p_actor, p_org, 'credential_used', v_current.id, p_purpose
      );
    end if;
  end if;
  return jsonb_build_object(
    'id', v_current.id,
    'provider', v_current.provider,
    'kind', threatlint_private.integration_provider(v_current.provider) -> 'kind',
    'name', v_revision.name,
    'revision', v_current.revision,
    'fields', threatlint_private.integration_field_values(v_current.id, v_current.revision),
    'secrets', v_secrets
  );
end
$$;

-- What the computers of people who may no longer use a connection received and is still saved: {people:
-- [{person, role, endedAt, secrets: [{integration, name, provider, secret, receivedAt}]}]}, the last to
-- lose it first. role is 'viewer' for a member who is one now, null for someone who is no longer a
-- member. Administrators only. Each of these secrets has to be replaced at its service; saving the new
-- one here ends the old one, and it leaves the list.
create or replace function threatlint_private.op_received_secrets(p_actor bigint, p_org text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  if threatlint_private.member_role(p_actor, p_org) <> 'administrator' then
    perform threatlint_private.deny(
      'forbidden', 'only an administrator of this organization can do this'
    );
  end if;
  return jsonb_build_object('people', (
    select coalesce(jsonb_agg(jsonb_build_object(
        'person', threatlint_private.person_ref(r.github_id),
        'role', r.role,
        'endedAt', r.ended_at,
        'secrets', r.secrets
      ) order by r.ended_at desc, r.github_id), '[]'::jsonb)
    from (
      select c.github_id, m.role,
        -- When they left, or were made a viewer (role_set: reason is the role before), whichever is
        -- later.
        greatest(
          (
            select max(b.ended_at) from threatlint_private.memberships b
            where b.org_id = p_org and b.github_id = c.github_id
          ),
          (
            select max(e.at) from threatlint_private.events e
            where e.org_id = p_org and e.kind = 'role_set' and e.membership_id = m.id
              and e.role = 'viewer' and e.reason <> 'viewer'
          )
        ) as ended_at,
        jsonb_agg(jsonb_build_object(
          'integration', i.id,
          'name', v.name,
          'provider', i.provider,
          'secret', s.name,
          'receivedAt', c.received_at
        ) order by lower(v.name) collate "C", i.id, s.name) as secrets
      from threatlint_private.integration_secret_receipts c
        join threatlint_private.integration_secrets s
          on s.id = c.secret_id and s.ended_at is null
        join threatlint_private.integrations i on i.id = s.integration_id and i.org_id = p_org
        join threatlint_private.integration_revisions v
          on v.integration_id = i.id and v.revision = i.revision
        left join threatlint_private.memberships m
          on m.org_id = p_org and m.github_id = c.github_id and m.ended_at is null
            and m.accepted_at is not null
      where m.id is null or m.role = 'viewer'
      group by c.github_id, m.id, m.role
    ) r
  ));
end
$$;

-- ── Operations: settings ─────────────────────────────────────────────────────

-- The newest row of a setting: {id, value, setBy, setAt}, or null when it was never set. value is a
-- text, an array of texts for allowed_models, or null when the setting was cleared.
create or replace function threatlint_private.setting_entry(p_org text, p_name text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'id', s.id,
    'value', coalesce(to_jsonb(s.value), (
      select jsonb_agg(i.item order by i.item collate "C")
      from threatlint_private.organization_setting_items i where i.setting_id = s.id
    )),
    'setBy', threatlint_private.person_ref(s.set_by),
    'setAt', s.set_at
  )
  from threatlint_private.organization_settings s
  where s.org_id = p_org and s.name = p_name
  order by s.id desc
  limit 1
$$;

-- The settings of p_org that were ever set, for every member: {change, settings: {<name>: entry}}.
create or replace function threatlint_private.op_organization_settings(p_actor bigint, p_org text)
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
    'settings', (
      select coalesce(jsonb_object_agg(n.name, threatlint_private.setting_entry(p_org, n.name)),
        '{}'::jsonb)
      from (
        select distinct s.name from threatlint_private.organization_settings s
        where s.org_id = p_org
      ) n
    )
  );
end
$$;

-- Sets one setting: p_value is a text, an array of texts for allowed_models, or null to clear it.
-- p_from is the id of the entry the person started from, null when it was never set; when that is not
-- the newest any more: conflict, with who changed it. Administrators only. Answers the new entry.
create or replace function threatlint_private.op_set_setting(
  p_actor bigint,
  p_org text,
  p_name text,
  p_value jsonb,
  p_from bigint
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_items constant integer := 100;
  v_value jsonb := nullif(p_value, 'null'::jsonb);
  v_newest jsonb;
  v_id bigint;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_configurator(p_actor, p_org);
  if p_name is null or p_name <> all (threatlint_private.organization_setting_names()) then
    perform threatlint_private.refuse('invalid', 'this setting is not known');
  end if;
  if p_name = 'allowed_models' then
    if v_value is not null and jsonb_typeof(v_value) <> 'array' then
      perform threatlint_private.refuse('invalid', 'this setting is a list of texts');
    end if;
    if jsonb_array_length(v_value) not between 1 and c_items
        or exists (select 1 from jsonb_array_elements(v_value) i(item)
          where jsonb_typeof(i.item) <> 'string'
            or char_length(i.item #>> '{}') not between 1 and 200) then
      perform threatlint_private.refuse('invalid',
        'this setting is a list of 1 to ' || c_items || ' texts of 1 to 200 characters');
    end if;
  elsif v_value is not null and (jsonb_typeof(v_value) <> 'string'
      or octet_length(v_value #>> '{}') not between 1 and 8192) then
    perform threatlint_private.refuse('invalid', 'this setting is a text of 1 byte to 8 KiB');
  end if;
  v_newest := threatlint_private.setting_entry(p_org, p_name);
  if (v_newest ->> 'id')::bigint is distinct from p_from then
    perform threatlint_private.refuse('conflict',
      coalesce('@' || (v_newest #>> '{setBy,login}'), 'another administrator')
        || ' changed this setting after you opened it');
  end if;

  insert into threatlint_private.organization_settings (org_id, name, value, set_by)
  values (p_org, p_name, case when p_name <> 'allowed_models' then v_value #>> '{}' end, p_actor)
  returning id into v_id;
  if p_name = 'allowed_models' and v_value is not null then
    insert into threatlint_private.organization_setting_items (setting_id, item)
    select distinct v_id, i.item from jsonb_array_elements_text(v_value) i(item);
  end if;
  perform threatlint_private.log_configuration_event(
    p_actor, p_org, 'setting_set', p_reason => p_name
  );
  perform threatlint_private.record_change(p_org, 'settings');
  return threatlint_private.setting_entry(p_org, p_name);
end
$$;

-- ── Desktop wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_integrations(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_integrations(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_save_integration(
  p_org text,
  p_integration uuid,
  p_revision integer,
  p_connection jsonb,
  p_secrets jsonb default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_save_integration(
    threatlint_private.desktop_actor(), p_org, p_integration, p_revision, p_connection, p_secrets
  )
$$;

create or replace function public.threatlint_remove_integration(p_org text, p_integration uuid)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_remove_integration(
    threatlint_private.desktop_actor(), p_org, p_integration
  )
$$;

create or replace function public.threatlint_set_default_integration(p_org text, p_integration uuid)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_set_default_integration(
    threatlint_private.desktop_actor(), p_org, p_integration
  )
$$;

create or replace function public.threatlint_integration_history(p_org text, p_integration uuid)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_integration_history(
    threatlint_private.desktop_actor(), p_org, p_integration
  )
$$;

create or replace function public.threatlint_use_integration(
  p_org text,
  p_integration uuid,
  p_purpose text
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_use_integration(
    threatlint_private.desktop_actor(), p_org, p_integration, p_purpose, true
  )
$$;

create or replace function public.threatlint_received_secrets(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_received_secrets(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_organization_settings(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_organization_settings(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_set_setting(
  p_org text,
  p_name text,
  p_value jsonb,
  p_from bigint default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_set_setting(
    threatlint_private.desktop_actor(), p_org, p_name, p_value, p_from
  )
$$;

-- ── Gateway wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_gw_integrations(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_integrations(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_save_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_revision integer,
  p_connection jsonb,
  p_secrets jsonb default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_save_integration(
    threatlint_private.gw_actor(p_actor), p_org, p_integration, p_revision, p_connection, p_secrets
  )
$$;

create or replace function public.threatlint_gw_remove_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_remove_integration(
    threatlint_private.gw_actor(p_actor), p_org, p_integration
  )
$$;

create or replace function public.threatlint_gw_set_default_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_set_default_integration(
    threatlint_private.gw_actor(p_actor), p_org, p_integration
  )
$$;

create or replace function public.threatlint_gw_integration_history(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_integration_history(
    threatlint_private.gw_actor(p_actor), p_org, p_integration
  )
$$;

-- The gateway opens the secret itself and keeps it on the server, so no computer receives it.
create or replace function public.threatlint_gw_use_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_purpose text
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_use_integration(
    threatlint_private.gw_actor(p_actor), p_org, p_integration, p_purpose, false
  )
$$;

create or replace function public.threatlint_gw_received_secrets(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_received_secrets(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_organization_settings(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_organization_settings(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_set_setting(
  p_actor bigint,
  p_org text,
  p_name text,
  p_value jsonb,
  p_from bigint default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_set_setting(
    threatlint_private.gw_actor(p_actor), p_org, p_name, p_value, p_from
  )
$$;

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new table and function to the API roles and to PUBLIC, so what
-- this migration made is revoked here and then granted explicitly. 0004's grants stay as they are.

do $$
declare
  v_roles text := 'public, anon, authenticated, service_role, threatlint_gateway';
  v_name text;
begin
  for v_name in
    select p.oid::regprocedure::text from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace and p.proname in (
        'integration_provider', 'organization_setting_names', 'log_configuration_event',
        'require_not_suspended', 'require_configurator', 'integration_field_values',
        'integration_fields_differ', 'integration_entry', 'require_integration',
        'end_integration_secret', 'end_organization_secrets', 'put_integration_default',
        'integration_changes', 'setting_entry', 'op_integrations', 'op_save_integration',
        'op_remove_integration', 'op_set_default_integration', 'op_integration_history',
        'op_use_integration', 'op_received_secrets', 'op_organization_settings', 'op_set_setting'
      ))
      or (p.pronamespace = 'public'::regnamespace
        and p.proname ~ '^threatlint_(gw_)?(integrations|(save|remove|set_default|use)_integration|integration_history|received_secrets|organization_settings|set_setting)$')
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  foreach v_name in array array[
    'integrations', 'integration_revisions', 'integration_fields', 'integration_secrets',
    'integration_secret_receipts', 'organization_settings', 'organization_setting_items'
  ] loop
    execute format('revoke all on table threatlint_private.%I from %s', v_name, v_roles);
  end loop;
  execute format(
    'revoke all on sequence %s from %s',
    pg_get_serial_sequence('threatlint_private.organization_settings', 'id'), v_roles
  );
end
$$;

grant execute on function public.threatlint_integrations(text),
  public.threatlint_save_integration(text, uuid, integer, jsonb, jsonb),
  public.threatlint_remove_integration(text, uuid),
  public.threatlint_set_default_integration(text, uuid),
  public.threatlint_integration_history(text, uuid),
  public.threatlint_use_integration(text, uuid, text),
  public.threatlint_received_secrets(text),
  public.threatlint_organization_settings(text),
  public.threatlint_set_setting(text, text, jsonb, bigint)
  to authenticated;

grant execute on function public.threatlint_gw_integrations(bigint, text),
  public.threatlint_gw_save_integration(bigint, text, uuid, integer, jsonb, jsonb),
  public.threatlint_gw_remove_integration(bigint, text, uuid),
  public.threatlint_gw_set_default_integration(bigint, text, uuid),
  public.threatlint_gw_integration_history(bigint, text, uuid),
  public.threatlint_gw_use_integration(bigint, text, uuid, text),
  public.threatlint_gw_received_secrets(bigint, text),
  public.threatlint_gw_organization_settings(bigint, text),
  public.threatlint_gw_set_setting(bigint, text, text, jsonb, bigint)
  to threatlint_gateway;

insert into threatlint_private.schema_version (version) values ('0005')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 asserts of its own functions and tables
-- also holds with those of this migration: who may execute what, no grant on a private table,
-- security definer with a fixed search_path, the triggers, and no foreign key that cascades.

do $$
declare
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array[
    'threatlint_private.integrations', 'threatlint_private.integration_revisions',
    'threatlint_private.integration_fields', 'threatlint_private.integration_secrets',
    'threatlint_private.integration_secret_receipts', 'threatlint_private.organization_settings',
    'threatlint_private.organization_setting_items'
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
        pg_get_serial_sequence('threatlint_private.organization_settings', 'id'),
        'USAGE, SELECT, UPDATE') then
      raise exception 'Verification failed: % holds a grant on the sequence of organization_settings', v_role;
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
      or not exists (
        select 1 from pg_trigger g
        where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
          and g.tgtype::integer & (1 | 2 | 8) = (1 | 2 | 8)
      )
      or not exists (
        select 1 from pg_trigger g
        where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
          and g.tgtype::integer & (2 | 32) = (2 | 32)
      )
      or (t not in ('threatlint_private.integrations'::regclass,
          'threatlint_private.integration_secrets'::regclass)
        and not exists (
          select 1 from pg_trigger g
          where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
            and g.tgtype::integer & (1 | 2 | 16) = (1 | 2 | 16)
        ));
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
