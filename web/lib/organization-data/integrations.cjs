'use strict';

/**
 * What an organization has configured, for both apps: its connections to other services and its
 * settings (deploy/supabase/organizations-contract.md §11). Every member reads it; an administrator
 * changes it, and the project decides that again on every call.
 *
 *   createOrganizationIntegrations({ sealer }) -> { of(place) }
 *     sealer  { seal(text, binding) -> the sealed text, or a promise of it }, in the format of
 *             organization-records/codec.cjs. null: secrets cannot be saved yet, and everything else can
 *   place = { org, name, role, reader, call, change }
 *     name, role   what the organization is called, and the person's role in it, as known here
 *     reader       the person's GitHub number, a string
 *     call(function, args)            asks the project; functions are named without their prefix
 *     change({ send, read, shown })   sends a change and answers read() after it
 *                                     (shared-library/organization-turns.cjs)
 *   of(place) -> { read(), save(form), remove(id), setDefault(id), history(id),
 *                  setSetting({ name, value, from }) }
 *
 * All but history() answer the whole configuration, read again after a change:
 *
 *   { organization: { id, name, role, canChange, savesSecrets, moved }, connections, providers, settings }
 *   connection  the shape of a connection saved on a computer (publicConnection in
 *               integration-management.cjs), and { revision, changedBy, changedAt, secrets: [{ label,
 *               setBy, setAt }] }. A person is their GitHub username, or null
 *   moved       [{ id, at, text }]: model, tracker and source connections that go to a new place since
 *               the person joined, because someone else added them or changed their address. The page
 *               shows each once
 *   setting     a row of ORGANIZATION_SETTINGS (settings.cjs) and { id, value, setBy, setAt }
 *
 * form is what the connection dialog sends (integration-providers.cjs checkedConnection()), with the id
 * and the revision it was opened with when it changes one. history(id) is { id, name, entries: [{ at,
 * by, text, changes: [{ label, from, to }] }] }, the newest first.
 *
 * No answer, message or log line holds a secret or its sealed text: the project does not send them
 * here, and a secret that was typed goes to the sealer alone.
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
  sealBinding,
  checkedConnection,
} = require('./integration-providers.cjs');
const { ORGANIZATION_SETTINGS, checkedSetting } = require('./settings.cjs');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CHANGED_BY = /^(@[a-z0-9][a-z0-9_-]{0,60}) changed this /;
/** The connections whose place every member is told about, and what they are called there. */
const ANNOUNCED = Object.freeze({
  scm: 'Source server',
  tracker: 'Tracker',
  model: 'Model server',
});
/** The names a revision has besides the provider's fields. */
const REVISION_LABELS = Object.freeze({ name: 'Name', enabled: 'Turned on' });

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
const gone = () =>
  refusal('This connection is no longer there. Load the page again.', 404, 'not_found');
const loginOf = person => person?.login ?? null;
const labelOf = (rows, name) => rows.find(row => row.name === name)?.label ?? name;

/** The HttpError for a refusal that says something of its own about a connection or setting, or error. */
function toldAs(error, { name }) {
  // The project does not know the function: it has 0004 without 0005, and trying again does not help.
  if (error?.code === 'PGRST202')
    return refusal(
      'This library cannot keep connections yet. The library owner has to update it.',
      409,
      'library_outdated',
    );
  if (error?.kind !== 'refused') return error;
  switch (error.code) {
    case 'not_found':
      return gone();
    case 'conflict':
      return refusal(
        `${CHANGED_BY.exec(error.message)?.[1] ?? 'Another administrator'} changed this after you opened it. Nothing was saved. Load the page again, then make your change.`,
        409,
        'changed_meanwhile',
      );
    case 'suspended':
      return refusal(
        `${name} is suspended by the library owner. Its connections and settings can be read, and connections can be removed.`,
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

function shownConnection(entry) {
  const provider = providerOf(entry.provider);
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

function createOrganizationIntegrations({ sealer = null } = {}) {
  async function sealed(place, id, { provider, fields, secrets }) {
    const rows = {};
    for (const [name, text] of Object.entries(secrets)) {
      const binding = { organization: place.org, integration: id, provider, name, fields };
      const value = await sealer.seal(text, sealBinding(binding));
      // Whatever a sealer does, a secret never leaves here as it was typed.
      if (typeof value !== 'string' || !SEALED.test(value))
        throw refusal('The secret could not be encrypted. Nothing was saved.', 503, 'not_sealed');
      rows[name] = value;
    }
    return rows;
  }

  function of(place) {
    const { org, name, role, reader } = place;
    const canChange = role === 'administrator';
    const isReader = person => String(person?.githubId ?? '') === reader;
    const told = work => work.catch(error => Promise.reject(toldAs(error, place)));
    const call = (called, args) => told(place.call(called, args));

    /** What the project answers: { integrations, memberSince, settings }. */
    async function load() {
      const { integrations, memberSince } = await call('integrations');
      const { settings } = await call('organization_settings');
      return { integrations, memberSince, settings };
    }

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

    function answer({ integrations, memberSince, settings }) {
      const moved = integrations
        .filter(entry => Object.hasOwn(ANNOUNCED, providerOf(entry.provider)?.kind ?? ''))
        .map(lastMove)
        .filter(({ at, by }) => !isReader(by) && Date.parse(at) > Date.parse(memberSince));
      return {
        organization: {
          ...{ id: org, name, role, canChange, savesSecrets: sealer !== null },
          moved: moved.map(({ id, at, text }) => ({ id, at, text })),
        },
        connections: integrations.map(shownConnection),
        providers: ORGANIZATION_PROVIDERS,
        settings: ORGANIZATION_SETTINGS.map(setting => {
          const saved = settings[setting.name];
          return {
            ...setting,
            id: saved?.id ?? null,
            value: saved?.value ?? null,
            setBy: loginOf(saved?.setBy),
            setAt: saved?.setAt ?? null,
          };
        }),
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
    const change = async (called, args, shown) =>
      answer(await told(place.change({ send: () => place.call(called, args), read: load, shown })));
    const entryIn = ({ integrations }, id) => integrations.find(entry => entry.id === id);

    async function save({ id: opened, revision = 0, ...form }) {
      requireChange();
      const value = checkedConnection(form);
      if (Object.keys(value.secrets).length && !sealer)
        throw refusal(
          'Tokens, passwords and keys cannot be saved for an organization yet. Leave them empty to save the rest.',
          409,
          'secrets_unavailable',
        );
      requireNumber(revision);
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
      const id = previous?.id ?? crypto.randomUUID();
      const secrets = await sealed(place, id, value);
      const { provider, name: called, enabled, isDefault, fields } = value;
      return change(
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
      async setSetting({ name: setting, value: typed, from = null }) {
        requireChange();
        const value = checkedSetting(setting, typed);
        if (from !== null) requireNumber(from);
        return change(
          'set_setting',
          { p_name: setting, p_value: value, p_from: from },
          ({ settings }) => {
            const saved = settings[setting];
            return Boolean(saved) && saved.id !== from && isReader(saved.setBy);
          },
        );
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

module.exports = { createOrganizationIntegrations };
