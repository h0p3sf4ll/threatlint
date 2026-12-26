'use strict';

/**
 * What an organization has configured, for both apps: its connections to other services, and which of
 * them has the model it reviews with (deploy/supabase/organizations-contract.md §11 and §14). Every
 * member reads it; an administrator changes it, and the project decides that again on every call.
 *
 *   createOrganizationIntegrations() -> { of(place) }
 *   place = { org, name, role, reader, call, change, credentials }
 *     name, role   what the organization is called, and the person's role in it, as known here
 *     reader       the person's GitHub number, a string
 *     call(function, args)            asks the project; functions are named without their prefix
 *     change({ send, read, shown })   sends a change and answers read() after it
 *                                     (shared-library/organization-turns.cjs)
 *     credentials  the project's credential service (deploy/supabase/functions/threatlint-credentials),
 *                  the only place with the key of the saved secrets:
 *       ready()        whether it is there. Without it secrets cannot be saved, and everything else can
 *       seal({ integration, provider, fields, secrets })  -> { <name>: <sealed text> }
 *       open({ integration, purpose })                    -> the connection with its secrets, in plain
 *   of(place) -> { read(), save(form), remove(id), setDefault(id), chooseModel({ integration, from }),
 *                  history(id), list(), organizationModel(), use(id, purpose), modelConnection(form) }
 *
 * read() and the changes answer the whole configuration, read again after a change:
 *
 *   { organization: { id, name, role, canChange, savesSecrets, choosesModel, moved, received },
 *     organizationModel, connections, providers }
 *   connection  the shape of a connection saved on a computer (publicConnection in
 *               integration-management.cjs), and { revision, changedBy, changedAt, secrets: [{ label,
 *               setBy, setAt }] }. A person is their GitHub username, or null
 *   moved       [{ id, at, text }]: model, tracker and source connections that go to a new place since
 *               the person joined, because someone else added them or changed their address. The page
 *               shows each once
 *   received    [{ login, role, endedAt, secrets: [{ id, name, label, receivedAt }] }]: the people who
 *               may no longer use a connection since endedAt, and the secrets still saved here that
 *               their computer received (id and name are the connection's). role is 'viewer' for a
 *               member who is one now, null for someone who left. The secrets have to be replaced at
 *               the service. For an administrator; empty for the others. null when the project cannot
 *               say, because it took 0005 before that list was part of it. An earlier form of the list
 *               names only people who left, and no role
 *   organizationModel  { id, integration, setBy, setAt }: the choice, and the id of the connection
 *               whose model it is; null when none is chosen. A change of it names the id it started from
 *   choosesModel  false for a project without migration 0008. Its connections have no model fields, and
 *               everything else works
 *
 * form is what the connection dialog sends (integration-providers.cjs checkedConnection()), with the id
 * and the revision it was opened with when it changes one. With useForOrganization it is also chosen
 * for the organization, as a change from organizationModelFrom. These are two calls: when only the
 * second fails, the refusal has the code saved_not_chosen and says so. history(id) is { id, name,
 * entries: [{ at, by, text, changes: [{ label, from, to }] }] }, the newest first.
 *
 * list() is the connections alone, and organizationModel() is { choosesModel, organizationModel }.
 * modelConnection(form) is the connection to a model service that a form describes, with the key that
 * was typed or, without one, the saved key of connection form.id: only for the address it was saved
 * for. It is for listing the models the key can use (model-services.cjs), by an administrator.
 *
 * use(id, purpose) is a connection as this computer's own ones are read (integration-management.cjs),
 * with its secrets: { id, name, kind, provider, enabled, revision, ...fields, ...secrets }. It and
 * modelConnection() are for the request that needs them, and are never kept, answered to a page or
 * logged; the project records that this person's computer received a saved secret.
 *
 * No other answer, and no message or log line, holds a secret or its sealed text; a secret that was
 * typed goes to the credential service alone.
 */
const crypto = require('node:crypto');
const { HttpError } = require('../http.cjs');
const { refuseConnectedTwice } = require('../integration-management.cjs');
const { SEALED } = require('../organization-records/codec.cjs');
const {
  ORGANIZATION_PROVIDERS,
  SECRET_NAMES,
  providerOf,
  addressFields,
  boundFields,
  checkedConnection,
} = require('./integration-providers.cjs');
const { MODEL_FIELDS } = require('./model-services.cjs');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CHANGED_BY = /^(@[a-z0-9][a-z0-9_-]{0,60}) changed th(?:is|e) /;
const changedBy = error => CHANGED_BY.exec(error.message)?.[1] ?? 'Another administrator';
/** The connections whose place every member is told about, and what they are called there. */
const ANNOUNCED = Object.freeze({
  scm: 'Source server',
  tracker: 'Tracker',
  model: 'Model server',
});
/** The names a revision has besides the provider's fields. */
const REVISION_LABELS = Object.freeze({ name: 'Name', enabled: 'Turned on' });

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
const noService = () =>
  refusal(
    'Tokens, passwords and keys cannot be saved for an organization yet: this library has no credential service. Leave them empty to save the rest.',
    409,
    'secrets_unavailable',
  );
const gone = () =>
  refusal('This connection is no longer there. Load the page again.', 404, 'not_found');
const loginOf = person => person?.login ?? null;
const outdated = what =>
  refusal(
    `This library cannot ${what} yet. The library owner has to update it.`,
    409,
    'library_outdated',
  );
const labelOf = (rows, name) => rows.find(row => row.name === name)?.label ?? name;

/** Whether the project has no credential service, or one without a usable key. */
const isServiceMissing = error => ['NOT_FOUND', 'http_404', 'not_configured'].includes(error?.code);

/** Whether the project does not know the function that was called: it has no, or an older, migration. */
const isFunctionMissing = error => error?.code === 'PGRST202';

/** The HttpError for a refusal that says something of its own about a connection, or error. */
function toldAs(error, { name }) {
  // The project has 0004 without 0005, and trying again does not help.
  if (isFunctionMissing(error)) return outdated('keep connections');
  if (isServiceMissing(error)) return noService();
  if (error?.kind !== 'refused') return error;
  switch (error.code) {
    case 'not_found':
      return gone();
    case 'conflict':
      return refusal(
        `${changedBy(error)} changed this after you opened it. Nothing was saved. Load the page again, then make your change.`,
        409,
        'changed_meanwhile',
      );
    case 'unreadable':
      return refusal(
        'The saved secret of this connection could not be opened. An administrator has to enter it again.',
        409,
        'unreadable',
      );
    case 'suspended':
      return refusal(
        `${name} is suspended by the library owner. Its connections can be read and removed.`,
        409,
        'suspended',
      );
    case 'invalid':
      return refusal(
        'The team library did not accept this. Nothing was saved. Check what you entered and try again.',
        400,
        'invalid',
      );
    default:
      return error;
  }
}

/** The same for a connection that was to be used: nothing was to be saved then. */
function toldOfUse(error, place) {
  if (isServiceMissing(error))
    return refusal(
      'The saved tokens of this library cannot be opened: its credential service is not set up. Ask the library owner.',
      409,
      'secrets_unavailable',
    );
  if (error?.kind === 'refused' && error.code === 'invalid')
    return refusal(
      'This connection is turned off or cannot be used for this. Load the page again.',
      409,
      'not_usable',
    );
  return toldAs(error, place);
}

/** The same for the choice of the organization's model. */
function toldOfChoice(error, place) {
  if (isFunctionMissing(error)) return outdated('choose an organization model');
  if (error?.kind !== 'refused') return error;
  if (error.code === 'conflict')
    return refusal(
      `${changedBy(error)} changed the organization model after you opened it. Load the page again, then make your choice.`,
      409,
      'changed_meanwhile',
    );
  if (error.code === 'invalid')
    return refusal(
      'The organization model needs a model service that is turned on, with a model and a saved API key.',
      400,
      'invalid',
    );
  return toldAs(error, place);
}

function serverOf(address) {
  try {
    const { host, pathname } = new URL(address);
    return `${host}${pathname}`.replace(/\/$/, '');
  } catch {
    return address;
  }
}
/**
 * Where a connection goes, for a sentence: its server, else the service, and what it names there. It
 * is made of every address field, so it differs whenever one of them does.
 */
function destinationOf(provider, fields) {
  const { baseUrl, ...others } = Object.fromEntries(
    addressFields(provider.id).map(name => [name, fields[name]]),
  );
  const server = baseUrl ? serverOf(baseUrl) : provider.label;
  return [server, ...Object.values(others).filter(Boolean)].join(' / ');
}

/** A provider as a project without migration 0008 has it. */
const withoutModel = provider =>
  provider?.kind === 'model'
    ? { ...provider, fields: provider.fields.filter(({ name }) => !MODEL_FIELDS.includes(name)) }
    : provider;

function shownConnection(entry, choosesModel = true) {
  const known = providerOf(entry.provider);
  const provider = choosesModel ? known : withoutModel(known);
  const secrets = provider?.secrets.filter(({ name }) => entry.secrets[name]) ?? [];
  return {
    id: entry.id,
    name: entry.name,
    kind: provider?.kind ?? entry.kind,
    provider: entry.provider,
    enabled: entry.enabled,
    isDefault: entry.isDefault,
    ...Object.fromEntries(
      SECRET_NAMES.map(name => [
        `has${name[0].toUpperCase()}${name.slice(1)}`,
        secrets.some(secret => secret.name === name),
      ]),
    ),
    ...Object.fromEntries(
      (provider?.fields ?? []).map(({ name }) => [name, entry.fields[name] ?? '']),
    ),
    revision: entry.revision,
    changedBy: loginOf(entry.changedBy),
    changedAt: entry.changedAt,
    secrets: secrets.map(({ name, label }) => ({
      label,
      setBy: loginOf(entry.secrets[name].setBy),
      setAt: entry.secrets[name].setAt,
    })),
  };
}

/** What history says of an entry, in words. */
function historyText({ kind, revision, secret, replaced, reason }, provider) {
  const label = labelOf(provider?.secrets ?? [], secret);
  switch (kind) {
    case 'saved':
      return revision === 1 ? 'Added' : 'Changed';
    case 'secret_set':
      return replaced ? `${label} replaced` : `${label} saved`;
    case 'secret_ended':
      return reason === 'destination'
        ? `${label} removed, because the address or account it was saved for changed`
        : `${label} removed with the connection`;
    case 'default_set':
      return 'Made the default';
    case 'default_cleared':
      return 'No longer the default';
    case 'removed':
      return 'Removed';
    default:
      return 'Changed';
  }
}

function shownChange({ field, from, to }, provider) {
  const fields = provider?.fields ?? [];
  const options = fields.find(({ name }) => name === field)?.options ?? [];
  const text = value =>
    typeof value === 'boolean'
      ? value
        ? 'Yes'
        : 'No'
      : (options.find(option => option.value === value)?.label ?? value ?? '');
  return {
    label: REVISION_LABELS[field] ?? labelOf(fields, field),
    from: text(from),
    to: text(to),
  };
}

/** A saved secret opens only for the place it was saved for, so going elsewhere needs it again. */
function requireSecretAgain(previous, value) {
  for (const { name, label, showWhen } of providerOf(value.provider).secrets) {
    const used = !showWhen || value.fields[showWhen.field] === showWhen.equals;
    const moves = boundFields(value.provider, name).some(
      field => (previous.fields[field] ?? '') !== (value.fields[field] ?? ''),
    );
    if (used && moves && previous.secrets[name] && !value.secrets[name])
      throw new HttpError(
        `Enter the ${label} again: the saved one is only for the address and account it was saved with.`,
      );
  }
}

function createOrganizationIntegrations() {
  /** The typed secrets, sealed for this connection by the credential service. */
  async function sealed(place, id, { provider, fields, secrets }) {
    const names = Object.keys(secrets);
    if (!names.length) return {};
    const rows = await place.credentials.seal({ integration: id, provider, fields, secrets });
    // Whatever the service answers, a secret never goes to the database as it was typed.
    if (names.some(name => typeof rows?.[name] !== 'string' || !SEALED.test(rows[name])))
      throw refusal('The secret could not be encrypted. Nothing was saved.', 503, 'not_sealed');
    return Object.fromEntries(names.map(name => [name, rows[name]]));
  }

  function of(place) {
    const { org, name, role, reader } = place;
    const canChange = role === 'administrator';
    const isReader = person => String(person?.githubId ?? '') === reader;
    const told = work => work.catch(error => Promise.reject(toldAs(error, place)));
    const call = (called, args) => told(place.call(called, args));

    /**
     * The people who may no longer use a connection and what their computers received, or null from a
     * project with an earlier 0005, which has all the rest: its connections and settings stay readable.
     */
    async function receivers() {
      if (!canChange) return [];
      try {
        return (await place.call('received_secrets')).people;
      } catch (error) {
        if (isFunctionMissing(error)) return null;
        throw toldAs(error, place);
      }
    }

    /** The choice of the organization's model, or none and choosesModel: false without 0008. */
    async function organizationModel() {
      try {
        const { model } = await place.call('organization_model');
        return {
          choosesModel: true,
          organizationModel: model && { ...model, setBy: loginOf(model.setBy) },
        };
      } catch (error) {
        if (isFunctionMissing(error)) return { choosesModel: false, organizationModel: null };
        throw toldAs(error, place);
      }
    }

    /** What the project answers: { integrations, memberSince, model, people, savesSecrets }. */
    async function load() {
      const { integrations, memberSince } = await call('integrations');
      const model = await organizationModel();
      const people = await receivers();
      const savesSecrets = canChange ? await place.credentials.ready() : true;
      return { integrations, memberSince, model, people, savesSecrets };
    }

    /** One such person, and what their computer received that is still saved here. */
    const shownReceiver = ({ person, role: roleNow = null, endedAt, secrets }) => ({
      login: loginOf(person),
      role: roleNow,
      endedAt,
      secrets: secrets.map(({ integration, name: called, provider, secret, receivedAt }) => ({
        id: integration,
        name: called,
        label: labelOf(providerOf(provider)?.secrets ?? [], secret),
        receivedAt,
      })),
    });

    /** How a connection came to go where it goes: { id, at, by, text }. */
    function lastMove(entry) {
      const provider = providerOf(entry.provider);
      const added = !entry.destinationChangedAt;
      const by = added ? entry.createdBy : entry.destinationChangedBy;
      const who = by?.login ? `@${by.login}` : 'an administrator';
      const what = `${ANNOUNCED[provider.kind]} “${entry.name}”`;
      const place = destinationOf(provider, entry.fields);
      return {
        id: entry.id,
        at: added ? entry.createdAt : entry.destinationChangedAt,
        by,
        // One that was added is told too: removing a connection and adding it with another address
        // must not go unnoticed.
        text: added
          ? `${what} was added by ${who} and goes to ${place}.`
          : `${what} changed to ${place} by ${who}.`,
      };
    }

    function answer({ integrations, memberSince, model, people, savesSecrets }) {
      const { choosesModel } = model;
      const moved = integrations
        .filter(entry => Object.hasOwn(ANNOUNCED, providerOf(entry.provider)?.kind ?? ''))
        .map(lastMove)
        .filter(({ at, by }) => !isReader(by) && Date.parse(at) > Date.parse(memberSince));
      return {
        organization: {
          ...{ id: org, name, role, canChange, savesSecrets, choosesModel },
          moved: moved.map(({ id, at, text }) => ({ id, at, text })),
          received: people?.map(shownReceiver) ?? null,
        },
        organizationModel: model.organizationModel,
        connections: integrations.map(entry => shownConnection(entry, choosesModel)),
        providers: choosesModel ? ORGANIZATION_PROVIDERS : ORGANIZATION_PROVIDERS.map(withoutModel),
      };
    }

    /** Before a secret is sealed or anything is sent; the project decides it again. */
    function requireChange() {
      if (!canChange)
        throw refusal(`Only an administrator of ${name} can do this.`, 403, 'forbidden');
    }
    function requireId(id) {
      if (typeof id !== 'string' || !UUID.test(id)) throw gone();
      return id.toLowerCase();
    }
    /** The revision or id that a change says it started from. */
    function requireNumber(value) {
      if (!Number.isSafeInteger(value) || value < 0)
        throw new HttpError('Load the page again, then make your change.');
    }
    const send = (called, args, shown) =>
      place.change({ send: () => place.call(called, args), read: load, shown });
    const change = async (called, args, shown) => answer(await told(send(called, args, shown)));
    const entryIn = ({ integrations }, id) => integrations.find(entry => entry.id === id);

    async function chooseModel({ integration: raw, from = null }) {
      requireChange();
      const integration = raw === null ? null : requireId(raw);
      if (from !== null) requireNumber(from);
      const after = await send(
        'set_organization_model',
        { p_integration: integration, p_from: from },
        ({ model }) => (model.organizationModel?.integration ?? null) === integration,
      ).catch(error => Promise.reject(toldOfChoice(error, place)));
      return answer(after);
    }

    /** Before the connection is saved: what would keep it from being the organization's model. */
    function requireChoosable({ provider, enabled, fields, secrets }, previous) {
      if (providerOf(provider).kind !== 'model')
        throw new HttpError('Only a model service can be the organization model');
      if (!enabled)
        throw new HttpError('Turn the connection on to use it as the organization model');
      if (!fields.model) throw new HttpError('Choose a model to use as the organization model');
      if (!secrets.apiKey && !previous?.secrets.apiKey)
        throw new HttpError('Enter the API key to use this as the organization model');
    }

    async function save({
      id: opened,
      revision = 0,
      useForOrganization = false,
      organizationModelFrom = null,
      ...form
    }) {
      requireChange();
      const value = checkedConnection(form);
      requireNumber(revision);
      if (typeof useForOrganization !== 'boolean')
        throw new HttpError('useForOrganization must be true or false');
      if (organizationModelFrom !== null) requireNumber(organizationModelFrom);
      const { integrations } = await call('integrations');
      const previous = opened === undefined ? null : entryIn({ integrations }, requireId(opened));
      if (previous === undefined) throw gone();
      if (previous && previous.provider !== value.provider)
        throw new HttpError('Create a new connection to change its provider');
      refuseConnectedTwice(
        { provider: value.provider, organization: value.fields.organization },
        integrations
          .filter(entry => entry !== previous)
          .map(entry => ({ provider: entry.provider, organization: entry.fields.organization })),
      );
      if (previous) requireSecretAgain(previous, value);
      if (useForOrganization) requireChoosable(value, previous);
      if (
        (useForOrganization || MODEL_FIELDS.some(name => value.fields[name])) &&
        !(await organizationModel()).choosesModel
      ) {
        if (useForOrganization) throw outdated('choose an organization model');
        for (const name of MODEL_FIELDS) delete value.fields[name];
      }
      const id = previous?.id ?? crypto.randomUUID();
      const secrets = await told(sealed(place, id, value));
      const { provider, name: called, enabled, isDefault, fields } = value;
      const saved = await change(
        'save_integration',
        {
          p_integration: id,
          p_revision: revision,
          p_connection: { provider, name: called, enabled, isDefault, fields },
          p_secrets: secrets,
        },
        after => {
          const entry = entryIn(after, id);
          return entry?.revision === revision + 1 && isReader(entry.changedBy);
        },
      );
      if (!useForOrganization) return saved;
      try {
        return await chooseModel({ integration: id, from: organizationModelFrom });
      } catch (error) {
        if (error.code === 'list_not_read') throw error;
        const known = error instanceof HttpError;
        throw refusal(
          known
            ? `The connection was saved, but it was not made the organization model. ${error.message}`
            : 'The connection was saved, but the team library did not confirm that it is the organization model. Load the page again.',
          known ? error.status : 503,
          'saved_not_chosen',
        );
      }
    }

    async function modelConnection({ id: opened, provider, name: _name, ...form }) {
      requireChange();
      const service = providerOf(provider);
      if (service?.kind !== 'model') throw new HttpError('Choose a model service');
      // The model is not chosen yet: only the address, the kind of model and the key count here.
      const { model: _model, effort: _effort, ...rest } = form;
      const { fields, secrets } = checkedConnection({
        ...rest,
        ...{ provider, kind: 'model', name: service.label },
      });
      if (secrets.apiKey) return { provider, ...fields, ...secrets };
      if (opened === undefined || opened === null)
        throw new HttpError('Enter the API key to load its models');
      const id = requireId(opened);
      const previous = entryIn(await call('integrations'), id);
      if (!previous) throw gone();
      if (previous.provider !== provider)
        throw new HttpError('Create a new connection to change its provider');
      if (!previous.secrets.apiKey) throw new HttpError('Enter the API key to load its models');
      requireSecretAgain(previous, { provider, fields, secrets });
      const saved = await use(id, 'test');
      // It may have been saved for another address since the list was read.
      requireSecretAgain(
        { fields: saved, secrets: { apiKey: true } },
        { provider, fields, secrets },
      );
      return { provider, ...fields, apiKey: saved.apiKey };
    }

    async function use(raw, purpose) {
      const id = requireId(raw);
      const opened = await place.credentials
        .open({ integration: id, purpose })
        .catch(error => Promise.reject(toldOfUse(error, place)));
      const { provider } = opened;
      return {
        ...{ id, name: opened.name, kind: providerOf(provider)?.kind, provider, enabled: true },
        revision: opened.revision,
        ...opened.fields,
        ...opened.secrets,
      };
    }

    return {
      read: async () => answer(await load()),
      save,
      async remove(raw) {
        requireChange();
        const id = requireId(raw);
        return change('remove_integration', { p_integration: id }, after => !entryIn(after, id));
      },
      async setDefault(raw) {
        requireChange();
        const id = requireId(raw);
        return change(
          'set_default_integration',
          { p_integration: id },
          after => entryIn(after, id)?.isDefault === true,
        );
      },
      chooseModel,
      organizationModel,
      modelConnection,
      use,
      async list() {
        return (await call('integrations')).integrations.map(entry => shownConnection(entry));
      },
      async history(raw) {
        const id = requireId(raw);
        const { name: called, ...found } = await call('integration_history', { p_integration: id });
        const provider = providerOf(found.provider);
        return {
          id,
          name: called,
          entries: found.entries.map(entry => ({
            at: entry.at,
            by: loginOf(entry.by),
            text: historyText(entry, provider),
            changes: (entry.changes ?? []).map(each => shownChange(each, provider)),
          })),
        };
      },
    };
  }

  return { of };
}

module.exports = { createOrganizationIntegrations, isServiceMissing };
