'use strict';

/**
 * The connections and settings of a project with migration 0005, and the organization's model of 0008,
 * in memory: a part of helpers/supabase-orgs-fake.cjs, whose people, organizations and events it uses.
 * No test reaches a real project.
 *
 * It copies deploy/supabase/migrations/0005_threatlint_organization_data.sql and
 * 0008_threatlint_organization_model.sql: each function below names the SQL function it follows and
 * keeps the order of its checks, its codes, texts, events and answer keys. Change them together;
 * helpers/organizations-conformance.cjs runs both sides. The providers with their fields and what their
 * secrets are bound to come from the code's own table, which the suite of 0008 compares with the
 * database's; that of 0005 compares SETTING_NAMES.
 *
 * project.organizationModels = null makes it a project without 0008: its two functions are PGRST202, and
 * a model service has no field of 0008.
 */
const {
  addressFields,
  boundFields,
  databaseKind,
  providerOf,
} = require('../../lib/organization-data/integration-providers.cjs');

/** Times are whole microseconds, as in supabase-orgs-fake.cjs. */
const HOUR = 3_600_000_000;
const DAY = 24 * HOUR;
/** The settings 0005 adds, with their defaults. */
const DATA_SETTINGS = Object.freeze({
  integrations_per_org: 50,
  config_changes_per_org_per_day: 200,
  changes_per_group: 100_000,
});
/** The desktop functions of 0005: their named arguments and types; '?' marks one with a default. */
const DATA_FUNCTIONS = Object.freeze({
  threatlint_integrations: { p_org: 'text' },
  threatlint_save_integration: {
    p_org: 'text',
    p_integration: 'uuid',
    p_revision: 'integer',
    p_connection: 'jsonb',
    p_secrets: 'jsonb?',
  },
  threatlint_remove_integration: { p_org: 'text', p_integration: 'uuid' },
  threatlint_set_default_integration: { p_org: 'text', p_integration: 'uuid' },
  threatlint_integration_history: { p_org: 'text', p_integration: 'uuid' },
  threatlint_use_integration: { p_org: 'text', p_integration: 'uuid', p_purpose: 'text' },
  threatlint_received_secrets: { p_org: 'text' },
  threatlint_organization_settings: { p_org: 'text' },
  threatlint_set_setting: { p_org: 'text', p_name: 'text', p_value: 'jsonb', p_from: 'bigint?' },
});
/** The desktop functions of 0008. */
const MODEL_FUNCTIONS = Object.freeze({
  threatlint_organization_model: { p_org: 'text' },
  threatlint_set_organization_model: { p_org: 'text', p_integration: 'uuid', p_from: 'bigint?' },
});
/** The fields 0008 adds to the model services. */
const MODEL_FIELDS = Object.freeze(['model', 'effort', 'family']);
/** organization_setting_names */
const SETTING_NAMES = Object.freeze([
  ...['scan_model', 'general_model', 'allowed_models', 'aws_start_url', 'aws_sso_region'],
  ...['aws_region', 'aws_account_id', 'aws_role', 'sso_url', 'report_footer', 'email_domain'],
  'secret_validation',
]);
const CONFIGURATION_CHANGES = new Set([
  'integration_saved',
  'integration_default_set',
  'integration_removed',
  'setting_set',
  'organization_model_set',
]);
const URL_FIELDS = new Set(['baseUrl', 'instance', 'repositoryUrl']);
const ADDRESS = /^https?:\/\/[^/?#\\@\s]+([/?#]|$)/i;
const WITH_USER = /^\s*[a-z][a-z0-9+.-]*:[/\\]*[^/?#]*@/i;
const SEALED = /^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$/;

const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const bytes = value => Buffer.byteLength(value);
const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const isText = (value, max) =>
  typeof value === 'string' && bytes(value) >= 1 && bytes(value) <= max;
const isSealed = value =>
  typeof value === 'string' &&
  SEALED.test(value) &&
  value.length >= 52 &&
  value.length <= 65536 &&
  (value.length - 12) % 4 === 0;

/** The operations of 0005 and 0008 on a fake project; tools are the helpers of 0004's SQL that it has. */
function organizationData(project, tools) {
  const { deny, refuse, memberRole, requireAdministrator, logEvent, personRef, cleanText } = tools;
  const { timestamp } = tools;
  const integrations = new Map();
  const settings = [];
  Object.assign(project, {
    integrations,
    organizationSettings: settings,
    organizationModels: [],
  });
  for (const [name, value] of Object.entries(DATA_SETTINGS)) project.settings[name] ??= value;

  const changeOf = orgId => project.changes.get(orgId)?.settings ?? 0;

  /** require_not_suspended */
  function requireNotSuspended(orgId) {
    if (project.organizations.get(orgId).suspended_at !== null)
      refuse('suspended', 'this organization is suspended');
  }

  /** require_configurator */
  function requireConfigurator({ actor, now }, orgId) {
    requireAdministrator(actor, orgId);
    requireNotSuspended(orgId);
    const { config_changes_per_org_per_day: daily, changes_per_group: most } = project.settings;
    const today = project.events.filter(
      event =>
        event.org_id === orgId &&
        CONFIGURATION_CHANGES.has(event.kind) &&
        Date.parse(event.at) * 1000 > now - DAY,
    ).length;
    if (today >= daily)
      refuse(
        'limit',
        `this organization changed its configuration ${daily} times in the last day; try again tomorrow`,
      );
    if (changeOf(orgId) >= most)
      refuse(
        'limit',
        `this organization reached ${most} changes of its configuration, the most it may make`,
      );
  }

  const log = (context, orgId, kind, integration, reason = null, count = null) =>
    logEvent(context, orgId, kind, { integration_id: integration, reason, count });
  const currentOf = row => row.revisions[row.revision - 1];
  const liveSecrets = row => row.secrets.filter(secret => secret.ended_at === null);

  /** integration_fields_differ */
  const fieldsDiffer = (names, before, after) =>
    names.some(field => before[field] !== after[field]);

  /** integration_entry */
  function entryOf(row) {
    const revision = currentOf(row);
    const moved = row.revisions.findLast(each => each.moved);
    return {
      id: row.id,
      provider: row.provider,
      kind: databaseKind(providerOf(row.provider)),
      name: revision.name,
      enabled: revision.enabled,
      isDefault: row.is_default,
      revision: row.revision,
      fields: { ...revision.fields },
      secrets: Object.fromEntries(
        liveSecrets(row).map(secret => [
          secret.name,
          { setBy: personRef(secret.set_by), setAt: timestamp(secret.set_at) },
        ]),
      ),
      createdBy: personRef(row.created_by),
      createdAt: timestamp(row.created_at),
      changedBy: personRef(revision.changed_by),
      changedAt: timestamp(revision.changed_at),
      destinationChangedBy: moved ? personRef(moved.changed_by) : null,
      destinationChangedAt: moved ? timestamp(moved.changed_at) : null,
    };
  }

  /** require_integration */
  function requireIntegration(orgId, id) {
    const row = integrations.get(id);
    if (!row || row.org_id !== orgId || row.deleted_at !== null)
      refuse('not_found', 'this connection is no longer there');
    return row;
  }

  /** end_integration_secret */
  function endSecret(context, row, name, reason) {
    const secret = liveSecrets(row).find(each => each.name === name);
    if (!secret) return;
    Object.assign(secret, {
      ciphertext: null,
      ended_at: context.now,
      ended_by: context.actor,
      end_reason: reason,
    });
    if (reason !== 'replaced') log(context, row.org_id, 'integration_secret_ended', row.id, name);
  }

  /** end_organization_secrets, the trigger on a deleted organization */
  project.endOrganizationSecrets = (context, orgId) => {
    const rows = [...integrations.values()].filter(row => row.org_id === orgId);
    for (const row of rows.sort((a, b) => compare(a.id, b.id)))
      for (const name of liveSecrets(row)
        .map(secret => secret.name)
        .sort(compare))
        endSecret(context, row, name, 'removed');
  };

  /** put_integration_default */
  function putDefault(context, row, wanted) {
    if (row.is_default === wanted) return;
    if (wanted)
      for (const each of integrations.values())
        if (each.org_id === row.org_id && each.provider === row.provider) each.is_default = false;
    row.is_default = wanted;
    log(
      context,
      row.org_id,
      wanted ? 'integration_default_set' : 'integration_default_cleared',
      row.id,
    );
  }

  /** newest_organization_model */
  const newestModel = orgId => project.organizationModels.findLast(row => row.org_id === orgId);

  /** model_problem */
  function modelProblem(row) {
    if (providerOf(row.provider).kind !== 'model') return 'this connection is not a model service';
    const { enabled, fields } = currentOf(row);
    if (!enabled) return 'turn this connection on first';
    if (!/[^ ]/.test(fields.model ?? '')) return 'choose a model for this connection first';
    if (!liveSecrets(row).some(secret => secret.name === 'apiKey'))
      return 'save the API key of this connection first';
    return null;
  }

  function addModel(context, orgId, integration, before) {
    project.organizationModels.push({
      id: project.organizationModels.length + 1,
      org_id: orgId,
      integration_id: integration,
      set_by: context.actor,
      set_at: context.now,
    });
    log(
      context,
      orgId,
      integration === null ? 'organization_model_cleared' : 'organization_model_set',
      integration ?? before,
    );
  }

  /** drop_unusable_model */
  function dropUnusableModel(context, row) {
    if (project.organizationModels === null) return;
    if (newestModel(row.org_id)?.integration_id === row.id && modelProblem(row) !== null)
      addModel(context, row.org_id, null, row.id);
  }

  /** op_integrations */
  function list({ actor }, { p_org: orgId }) {
    memberRole(actor, orgId);
    const member = [...project.memberships.values()].find(
      row => row.org_id === orgId && row.github_id === actor && row.ended_at === null,
    );
    return {
      change: changeOf(orgId),
      memberSince: timestamp(member.accepted_at),
      integrations: [...integrations.values()]
        .filter(row => row.org_id === orgId && row.deleted_at === null)
        .map(entryOf)
        .sort((a, b) => compare(a.name.toLowerCase(), b.name.toLowerCase()) || compare(a.id, b.id)),
    };
  }

  /** The checks of op_save_integration on what was sent, in its order: the provider's descriptor. */
  function checkConnection({ p_integration: id, p_revision, p_connection: value }, secrets) {
    if (id === null || p_revision === null || p_revision < 0)
      refuse('invalid', 'the connection or its revision is missing');
    const known = ['provider', 'name', 'enabled', 'isDefault', 'fields'];
    if (
      !isObject(value) ||
      Object.keys(value).some(key => !known.includes(key)) ||
      typeof value.provider !== 'string' ||
      typeof value.name !== 'string' ||
      typeof value.enabled !== 'boolean' ||
      typeof value.isDefault !== 'boolean' ||
      !isObject(value.fields) ||
      !isObject(secrets)
    )
      refuse('invalid', 'the connection is not complete');
    const provider = providerOf(value.provider);
    if (!provider) refuse('invalid', 'this provider is not known');
    if (cleanText(value.name, 200) !== value.name)
      refuse(
        'invalid',
        'a connection name is 1 to 200 characters on one line, without hidden characters',
      );
    const fields = Object.entries(value.fields);
    const has = name =>
      provider.fields.some(field => field.name === name) &&
      !(project.organizationModels === null && MODEL_FIELDS.includes(name));
    if (fields.some(([name]) => !has(name)))
      refuse(
        'invalid',
        'this provider has no field of that name; a secret is never saved as a field',
      );
    if (fields.some(([, text]) => !isText(text, 8192)))
      refuse('invalid', 'a field is a text of 1 byte to 8 KiB');
    if (fields.some(([name, text]) => URL_FIELDS.has(name) && !ADDRESS.test(text)))
      refuse(
        'invalid',
        'an address starts with https:// or http:// and holds no username or password',
      );
    if (fields.some(([, text]) => WITH_USER.test(text)))
      refuse('invalid', 'an address holds no username or password');
    const names = provider.secrets.map(secret => secret.name);
    if (Object.keys(secrets).some(name => !names.includes(name)))
      refuse('invalid', 'this provider has no secret of that name');
    if (Object.values(secrets).some(secret => !isSealed(secret)))
      refuse('invalid', 'a secret is saved only sealed');
    return provider;
  }

  /** op_save_integration */
  function save(context, args) {
    const { p_org: orgId, p_integration: id, p_revision: from, p_connection: value } = args;
    const secrets = args.p_secrets ?? {};
    requireConfigurator(context, orgId);
    const provider = checkConnection(args, secrets);
    let row = integrations.get(id);
    let before = null;
    if (row?.org_id === orgId) {
      requireIntegration(orgId, id);
      if (row.revision !== from) {
        const { login } = personRef(currentOf(row).changed_by);
        refuse(
          'conflict',
          `${login ? `@${login}` : 'another administrator'} changed this connection after you opened it`,
        );
      }
      if (row.provider !== value.provider)
        refuse('invalid', 'the provider of a connection never changes');
      before = currentOf(row).fields;
    } else {
      if (from !== 0) refuse('not_found', 'this connection is no longer there');
      const most = project.settings.integrations_per_org;
      const live = [...integrations.values()].filter(
        each => each.org_id === orgId && each.deleted_at === null,
      );
      if (live.length >= most)
        refuse(
          'limit',
          `this organization already has ${most} connections, the most it may have; remove one first`,
        );
      if (row) refuse('invalid', 'choose another id for this connection');
      row = {
        id,
        org_id: orgId,
        provider: value.provider,
        revision: 0,
        is_default: false,
        created_by: context.actor,
        created_at: context.now,
        deleted_at: null,
        deleted_by: null,
        revisions: [],
        secrets: [],
      };
      integrations.set(id, row);
    }
    row.revision += 1;
    row.revisions.push({
      name: value.name,
      enabled: value.enabled,
      moved: before !== null && fieldsDiffer(addressFields(value.provider), before, value.fields),
      fields: { ...value.fields },
      changed_by: context.actor,
      changed_at: context.now,
    });
    log(context, orgId, 'integration_saved', id, null, row.revision);
    for (const name of provider.secrets.map(secret => secret.name).sort(compare))
      if (Object.hasOwn(secrets, name)) {
        endSecret(context, row, name, 'replaced');
        row.secrets.push({
          name,
          ciphertext: secrets[name],
          set_by: context.actor,
          set_at: context.now,
          ended_at: null,
          ended_by: null,
          end_reason: null,
          received_by: new Map(),
        });
        log(context, orgId, 'integration_secret_set', id, name);
      } else if (before && fieldsDiffer(boundFields(row.provider, name), before, value.fields))
        endSecret(context, row, name, 'destination');
    putDefault(context, row, value.enabled && value.isDefault);
    dropUnusableModel(context, row);
    project.recordChange(orgId, 'settings');
    return entryOf(row);
  }

  /** op_remove_integration */
  function remove(context, { p_org: orgId, p_integration: id }) {
    requireAdministrator(context.actor, orgId);
    const row = requireIntegration(orgId, id);
    for (const { name } of liveSecrets(row).sort((a, b) => compare(a.name, b.name)))
      endSecret(context, row, name, 'removed');
    Object.assign(row, { deleted_at: context.now, deleted_by: context.actor, is_default: false });
    log(context, orgId, 'integration_removed', id);
    dropUnusableModel(context, row);
    project.recordChange(orgId, 'settings');
    return { id };
  }

  /** op_set_default_integration */
  function setDefault(context, { p_org: orgId, p_integration: id }) {
    requireConfigurator(context, orgId);
    const row = requireIntegration(orgId, id);
    if (!currentOf(row).enabled) refuse('invalid', 'turn this connection on first');
    if (!row.is_default) {
      putDefault(context, row, true);
      project.recordChange(orgId, 'settings');
    }
    return entryOf(row);
  }

  /** The fields of a saved revision that differ from the one before it. */
  function changesOf(after, before) {
    const flat = revision =>
      revision ? { ...revision.fields, name: revision.name, enabled: revision.enabled } : {};
    const [old, now] = [flat(before), flat(after)];
    return [...new Set([...Object.keys(old), ...Object.keys(now)])]
      .filter(field => old[field] !== now[field])
      .sort(compare)
      .map(field => ({ field, from: old[field] ?? null, to: now[field] ?? null }));
  }

  /** op_integration_history */
  function history({ actor }, { p_org: orgId, p_integration: id }) {
    memberRole(actor, orgId);
    const row = integrations.get(id);
    if (row?.org_id !== orgId) refuse('not_found', 'this connection is no longer there');
    const entries = [
      ...row.revisions.map((each, at) => ({
        at: each.changed_at,
        by: each.changed_by,
        step: 1,
        kind: 'saved',
        revision: at + 1,
        changes: changesOf(each, row.revisions[at - 1]),
      })),
      ...row.secrets.map(each => ({
        at: each.set_at,
        by: each.set_by,
        step: 2,
        kind: 'secret_set',
        secret: each.name,
        replaced: row.secrets.some(
          other =>
            other.name === each.name &&
            other.end_reason === 'replaced' &&
            other.ended_at === each.set_at,
        ),
      })),
      ...row.secrets
        .filter(each => ['destination', 'removed'].includes(each.end_reason))
        .map(each => ({
          at: each.ended_at,
          by: each.ended_by,
          step: 2,
          kind: 'secret_ended',
          secret: each.name,
          reason: each.end_reason,
        })),
      ...project.events
        .filter(
          event => event.integration_id === id && /^integration_(default|removed)/.test(event.kind),
        )
        .map(event => ({
          at: tools.micros(event),
          by: String(event.actor),
          step: 3,
          kind: event.kind.replace('integration_', ''),
        })),
    ];
    return {
      id,
      provider: row.provider,
      name: currentOf(row).name,
      entries: entries
        .sort((a, b) => b.at - a.at || b.step - a.step || compare(a.secret ?? '~', b.secret ?? '~'))
        .slice(0, 200)
        .map(({ at, by, step: _step, ...rest }) => ({
          at: timestamp(at),
          by: personRef(by),
          ...rest,
        })),
    };
  }

  /** op_use_integration, as the desktop calls it */
  function use(context, { p_org: orgId, p_integration: id, p_purpose: purpose }) {
    const { actor, now } = context;
    if (memberRole(actor, orgId, { lock: true }) === 'viewer')
      deny('forbidden', 'a viewer cannot use a connection');
    requireNotSuspended(orgId);
    if (purpose === null || !/^[a-z][a-z-]{0,39}$/.test(purpose))
      refuse('invalid', 'say what the connection is used for');
    const row = requireIntegration(orgId, id);
    const revision = currentOf(row);
    if (!revision.enabled && purpose !== 'test') refuse('invalid', 'this connection is turned off');
    const secrets = liveSecrets(row);
    for (const { received_by: receivers } of secrets)
      if (!receivers.has(actor)) receivers.set(actor, now);
    const lately = project.events.some(
      event =>
        event.integration_id === id &&
        event.actor === Number(actor) &&
        event.kind === 'credential_used' &&
        tools.micros(event) > now - HOUR,
    );
    if (secrets.length && !lately) log(context, orgId, 'credential_used', id, purpose);
    return {
      id,
      provider: row.provider,
      kind: databaseKind(providerOf(row.provider)),
      name: revision.name,
      revision: row.revision,
      fields: { ...revision.fields },
      secrets: Object.fromEntries(secrets.map(secret => [secret.name, secret.ciphertext])),
    };
  }

  /** op_received_secrets */
  function received({ actor }, { p_org: orgId }) {
    if (memberRole(actor, orgId) !== 'administrator')
      deny('forbidden', 'only an administrator of this organization can do this');
    const of = person =>
      [...project.memberships.values()].filter(
        row => row.org_id === orgId && row.github_id === person,
      );
    const memberNow = person =>
      of(person).find(each => each.ended_at === null && each.accepted_at !== null);
    const people = new Map();
    for (const row of [...integrations.values()].filter(each => each.org_id === orgId))
      for (const secret of liveSecrets(row))
        for (const [person, at] of secret.received_by) {
          if (![undefined, 'viewer'].includes(memberNow(person)?.role)) continue;
          const { name } = currentOf(row);
          people.set(person, [
            ...(people.get(person) ?? []),
            {
              ...{ integration: row.id, name, provider: row.provider, secret: secret.name },
              receivedAt: timestamp(at),
            },
          ]);
        }
    /** When they left or were made a viewer, whichever is later. */
    const endedAt = person => {
      const id = memberNow(person)?.id;
      const isDemotion = each =>
        each.kind === 'role_set' &&
        each.membership_id === id &&
        each.role === 'viewer' &&
        each.reason !== 'viewer';
      return [
        ...of(person)
          .filter(each => each.ended_at !== null)
          .map(each => timestamp(each.ended_at)),
        ...project.events.filter(isDemotion).map(({ at }) => at),
      ]
        .sort(compare)
        .at(-1);
    };
    return {
      people: [...people.keys()]
        .sort((a, b) => compare(endedAt(b), endedAt(a)) || Number(a) - Number(b))
        .map(person => ({
          person: personRef(person),
          role: memberNow(person)?.role ?? null,
          endedAt: endedAt(person),
          secrets: people
            .get(person)
            .sort(
              (a, b) =>
                compare(a.name.toLowerCase(), b.name.toLowerCase()) ||
                compare(a.integration, b.integration) ||
                compare(a.secret, b.secret),
            ),
        })),
    };
  }

  /** setting_entry */
  function settingEntry(orgId, name) {
    const row = settings.findLast(each => each.org_id === orgId && each.name === name);
    return row
      ? {
          id: row.id,
          value: row.value,
          setBy: personRef(row.set_by),
          setAt: timestamp(row.set_at),
        }
      : null;
  }

  /** op_organization_settings */
  function readSettings({ actor }, { p_org: orgId }) {
    memberRole(actor, orgId);
    const names = settings.filter(row => row.org_id === orgId).map(row => row.name);
    return {
      change: changeOf(orgId),
      settings: Object.fromEntries(
        [...new Set(names)].map(name => [name, settingEntry(orgId, name)]),
      ),
    };
  }

  /** op_set_setting */
  function setSetting(
    context,
    { p_org: orgId, p_name: name, p_value: value, p_from: from = null },
  ) {
    requireConfigurator(context, orgId);
    if (!SETTING_NAMES.includes(name)) refuse('invalid', 'this setting is not known');
    if (name === 'allowed_models' && value !== null) {
      if (!Array.isArray(value)) refuse('invalid', 'this setting is a list of texts');
      if (
        value.length < 1 ||
        value.length > 100 ||
        value.some(item => typeof item !== 'string' || !item || [...item].length > 200)
      )
        refuse('invalid', 'this setting is a list of 1 to 100 texts of 1 to 200 characters');
    } else if (value !== null && !isText(value, 8192))
      refuse('invalid', 'this setting is a text of 1 byte to 8 KiB');
    const newest = settingEntry(orgId, name);
    if (String(newest?.id ?? null) !== String(from)) {
      const login = newest?.setBy.login;
      refuse(
        'conflict',
        `${login ? `@${login}` : 'another administrator'} changed this setting after you opened it`,
      );
    }
    settings.push({
      id: settings.length + 1,
      org_id: orgId,
      name,
      value: Array.isArray(value) ? [...new Set(value)].sort(compare) : value,
      set_by: context.actor,
      set_at: context.now,
    });
    log(context, orgId, 'setting_set', null, name);
    project.recordChange(orgId, 'settings');
    return settingEntry(orgId, name);
  }

  /** op_organization_model */
  function readModel({ actor }, { p_org: orgId }) {
    memberRole(actor, orgId);
    const row = newestModel(orgId);
    return {
      change: changeOf(orgId),
      model: row?.integration_id
        ? {
            id: row.id,
            integration: row.integration_id,
            setBy: personRef(row.set_by),
            setAt: timestamp(row.set_at),
          }
        : null,
    };
  }

  /** op_set_organization_model */
  function setModel(context, { p_org: orgId, p_integration: id, p_from: from = null }) {
    requireConfigurator(context, orgId);
    if (id !== null) {
      const problem = modelProblem(requireIntegration(orgId, id));
      if (problem !== null) refuse('invalid', problem);
    }
    const newest = newestModel(orgId);
    const chosen = newest?.integration_id ?? null;
    if (String(newest?.id ?? null) !== String(from) && (from !== null || chosen !== null)) {
      const login = newest && personRef(newest.set_by).login;
      refuse(
        'conflict',
        `${login ? `@${login}` : 'another administrator'} changed the organization model after you opened it`,
      );
    }
    if (chosen !== id) {
      addModel(context, orgId, id, chosen);
      project.recordChange(orgId, 'settings');
    }
    return readModel(context, { p_org: orgId });
  }

  return {
    threatlint_integrations: list,
    threatlint_save_integration: save,
    threatlint_remove_integration: remove,
    threatlint_set_default_integration: setDefault,
    threatlint_integration_history: history,
    threatlint_use_integration: use,
    threatlint_received_secrets: received,
    threatlint_organization_settings: readSettings,
    threatlint_set_setting: setSetting,
    threatlint_organization_model: readModel,
    threatlint_set_organization_model: setModel,
  };
}

module.exports = {
  organizationData,
  DATA_FUNCTIONS,
  DATA_SETTINGS,
  MODEL_FUNCTIONS,
  SETTING_NAMES,
};
