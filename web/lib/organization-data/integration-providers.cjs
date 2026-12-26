'use strict';

/**
 * Every service an organization can be connected to, in one table: its fields, the names of its
 * secrets and the fields each secret is bound to. Sealing, saving and the forms use it.
 *
 *   ORGANIZATION_PROVIDERS    the published descriptors, in the shape of ../trackers/registry.cjs,
 *                             whose providers come first; those below are single settings of a person
 *                             without an organization (ServiceNow, Semgrep, SonarQube, model services)
 *   providerOf(id)            a descriptor, or undefined
 *   databaseKind(provider)    tracker, source, records, scanner or model, as the project answers it
 *   addressFields(id)         the fields that say where a connection's requests go, in the
 *                             descriptor's order
 *   boundFields(id, secret)   the fields that say where the secret is sent and as whom. The lists are
 *                             SECRET_BINDING's and ORGANIZATION_SECRET_BINDING's
 *                             (integration-management.cjs); a provider or secret without a row is refused
 *   sealBinding(row)          the text a secret is sealed with: its organization, connection, provider,
 *                             kind, name, and the bound fields that have a value. Another connection,
 *                             another organization or a changed address does not open it
 *   checkedConnection(raw)    what a form sent, by the rules of the provider: { provider, name,
 *                             enabled, isDefault, fields, secrets }; fields without a value are left
 *                             out, and secrets holds only what was typed now
 *
 * The database keeps its own copy of the kinds, fields and lists (integration_provider in
 * deploy/supabase/migrations/0008_threatlint_organization_model.sql), so that no other field is saved
 * and a changed destination ends the saved secret, whoever saves;
 * tests/shared-library-org-model-rls.test.cjs compares the two.
 */
const { HttpError } = require('../http.cjs');
const {
  DESTINATION_FIELDS,
  SECRET_BINDING,
  ORGANIZATION_SECRET_BINDING,
} = require('../integration-management.cjs');
const { ADAPTERS } = require('../trackers/registry.cjs');
const { frozen } = require('../trackers/shared.cjs');
const { validateWith } = require('../issue-trackers.cjs');
const { modelProvider } = require('../model-providers.cjs');
const { checkModel } = require('./model-services.cjs');

const BINDING_VERSION = 'threatlint-integration-secret-v1';
/** Every name a secret can have: never the name of a field. */
const SECRET_NAMES = Object.freeze(['token', 'password', 'privateKey', 'clientSecret', 'apiKey']);
/** Fields besides those of type url that say where a request goes. A DefectDojo test does not. */
const ADDRESS_FIELDS = new Set([
  ...DESTINATION_FIELDS.filter(name => name !== 'test'),
  'instance',
  'deployment',
  'region',
  'resource',
]);
const isAddress = field => field.type === 'url' || ADDRESS_FIELDS.has(field.name);

// ── The services without a saved connection on a computer ────────────────────────────────────────

/** An HTTPS address without credentials, query or fragment, and without a trailing slash. */
function httpsAddress(value, label) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new HttpError(`Enter the HTTPS ${label}`);
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash)
    throw new HttpError(`Enter the HTTPS ${label}, without a username, password or query`);
  return url.href.replace(/\/+$/, '');
}
function matching(value, name, pattern, message) {
  if (value[name] && !pattern.test(value[name])) throw new HttpError(message);
}
const CHOICE_CODE = /^-?\d{1,6}$/;
const TABLE = /^(?!task$)[a-z][a-z0-9_]{1,79}$/;
const VIEW = /^[\w .-]{1,80}$/;
const DEPLOYMENT = /^[\w.-]{1,100}$/;

const code = (name, label) => ({ name, label, placeholder: '3', maxLength: 7 });
const serviceNow = {
  descriptor: {
    id: 'servicenow',
    label: 'ServiceNow',
    kind: 'records',
    fields: [
      {
        name: 'instance',
        label: 'Instance URL',
        type: 'url',
        required: true,
        placeholder: 'https://example.service-now.com',
      },
      { name: 'clientId', label: 'OAuth client ID', required: true },
      {
        name: 'isstTable',
        label: 'ISST table (optional)',
        placeholder: 'u_example_infosec_task',
        maxLength: 80,
      },
      code('falsePositiveState', 'State of a false positive (optional)'),
      code('falsePositiveSubstate', 'Substate of a false positive (optional)'),
      { name: 'view', label: 'View (optional)', placeholder: 'CodeSecurity', maxLength: 80 },
      code('taskClosedState', 'Closed state of catalog tasks (optional)'),
    ],
    secrets: [{ name: 'clientSecret', label: 'OAuth client secret', format: 'password' }],
  },
  validate(value) {
    value.instance = require('../servicenow.cjs').validateInstanceUrl(value.instance);
    matching(value, 'isstTable', TABLE, 'Enter the name of the ISST table, not task');
    matching(value, 'view', VIEW, 'Enter a valid ServiceNow view name');
    for (const name of ['falsePositiveState', 'falsePositiveSubstate', 'taskClosedState'])
      matching(value, name, CHOICE_CODE, 'A ServiceNow state is a number, such as 3');
  },
};
const semgrep = {
  descriptor: {
    id: 'semgrep',
    label: 'Semgrep AppSec Platform',
    kind: 'scanner',
    fields: [
      { name: 'deployment', label: 'Deployment (optional)', placeholder: 'your-deployment' },
      {
        name: 'baseUrl',
        label: 'API address (optional)',
        type: 'url',
        placeholder: 'https://semgrep.dev',
      },
    ],
    secrets: [{ name: 'token', label: 'API token', format: 'token' }],
  },
  validate(value) {
    if (value.baseUrl) value.baseUrl = httpsAddress(value.baseUrl, 'Semgrep API address');
    matching(value, 'deployment', DEPLOYMENT, 'Enter a valid Semgrep deployment slug');
  },
};
const sonarQube = {
  descriptor: {
    id: 'sonarqube',
    label: 'SonarQube',
    kind: 'scanner',
    fields: [
      {
        name: 'baseUrl',
        label: 'SonarQube URL',
        type: 'url',
        required: true,
        placeholder: 'https://sonarqube.example.test',
      },
      {
        name: 'repositoryUrl',
        label: 'Repository address (optional)',
        type: 'url',
        maxLength: 300,
        note: 'Used when a project in SonarQube does not say where its source is.',
      },
    ],
    secrets: [{ name: 'token', label: 'API token', format: 'token' }],
  },
  validate(value) {
    value.baseUrl = require('../scanners.cjs').validateBaseUrl(value.baseUrl, 'sonar');
    if (value.repositoryUrl)
      value.repositoryUrl = httpsAddress(value.repositoryUrl, 'repository address');
  },
};
const EFFORT_LABELS = Object.freeze({ xhigh: 'Extra high' });
const effortLabel = level => EFFORT_LABELS[level] ?? `${level[0].toUpperCase()}${level.slice(1)}`;
/** Whether a Microsoft Foundry deployment is Claude: its name does not say it, and it decides the API. */
const FAMILY = {
  name: 'family',
  label: 'Kind of model',
  type: 'select',
  options: [
    { value: '', label: 'Not chosen' },
    { value: 'claude', label: 'Claude' },
    { value: 'other', label: 'Another model' },
  ],
};
/**
 * A model service with a key of the organization, and the model that it runs with it. Neither the
 * model nor the effort is where the key goes, so changing one keeps the key.
 */
const modelService = (id, label, fields = [], validate = () => {}) => ({
  descriptor: {
    id,
    label,
    kind: 'model',
    fields: [
      ...fields,
      { name: 'model', label: 'Model (optional)' },
      {
        name: 'effort',
        label: 'Effort (optional)',
        type: 'select',
        options: [
          { value: '', label: 'Default' },
          ...modelProvider(id === 'foundry' ? 'foundry-claude' : id).efforts.map(value => ({
            value,
            label: effortLabel(value),
          })),
        ],
      },
    ],
    secrets: [{ name: 'apiKey', label: 'API key', format: 'token' }],
  },
  validate(value) {
    validate(value);
    if (value.model) checkModel(value);
    else if (value.effort) throw new HttpError('Choose a model before its effort');
  },
});

const ENTRIES = Object.freeze([
  // servicenow-avit reads the ServiceNow connection; it is not one of its own.
  ...Object.values(ADAPTERS).filter(adapter => !adapter.descriptor.credentialSource),
  serviceNow,
  semgrep,
  sonarQube,
  modelService(
    'claude',
    'Anthropic (Claude)',
    [
      {
        name: 'baseUrl',
        label: 'Gateway address (optional)',
        type: 'url',
        placeholder: 'https://api.anthropic.com',
      },
    ],
    value => {
      if (value.baseUrl) value.baseUrl = httpsAddress(value.baseUrl, 'gateway address');
    },
  ),
  modelService(
    'bedrock',
    'Amazon Bedrock',
    [{ name: 'region', label: 'AWS region', required: true, placeholder: 'us-east-1' }],
    value => {
      value.region = require('../bedrock.cjs').bedrockRegion(value.region, {});
    },
  ),
  modelService(
    'foundry',
    'Microsoft Foundry',
    [
      { name: 'resource', label: 'Resource name', required: true, placeholder: 'my-foundry' },
      FAMILY,
    ],
    value => {
      value.resource = require('../foundry.cjs').foundryResource(value.resource, {});
    },
  ),
  modelService('openai', 'OpenAI'),
  modelService('gemini', 'Google Gemini'),
  modelService('grok', 'xAI Grok'),
]);
const BY_ID = new Map(ENTRIES.map(entry => [entry.descriptor.id, entry]));

// ── What a secret is bound to ───────────────────────────────────────────────────────────────────

const providerOf = id => BY_ID.get(id)?.descriptor;
const addressFields = id =>
  providerOf(id)
    .fields.filter(isAddress)
    .map(field => field.name);
const databaseKind = provider => (provider.kind === 'scm' ? 'source' : provider.kind);

/** The bound fields of a secret of this descriptor, or null when no table has a row for it. */
function rowOf(provider, secret) {
  if (Object.hasOwn(ORGANIZATION_SECRET_BINDING, provider.id))
    return ORGANIZATION_SECRET_BINDING[provider.id][secret] ?? null;
  if (!Object.hasOwn(SECRET_BINDING, secret)) return null;
  const own = new Set(provider.fields.map(field => field.name));
  return SECRET_BINDING[secret].filter(field => own.has(field));
}

/** Throws unless each secret of the descriptor has a row, and the row names each address field. */
function assertBound(provider) {
  for (const { name } of provider.secrets) {
    const row = SECRET_NAMES.includes(name) ? rowOf(provider, name) : null;
    if (!row) throw new Error(`${provider.id}: its secret ${name} is bound to nothing`);
    for (const field of provider.fields)
      if (isAddress(field) && !row.includes(field.name))
        throw new Error(`${provider.id}: its secret ${name} is not bound to ${field.name}`);
  }
}
for (const { descriptor } of ENTRIES) assertBound(frozen(descriptor));

const ORGANIZATION_PROVIDERS = Object.freeze(ENTRIES.map(entry => entry.descriptor));

function boundFields(id, secret) {
  const provider = providerOf(id);
  const row = provider?.secrets.some(({ name }) => name === secret) && rowOf(provider, secret);
  if (!row) throw new HttpError('This provider has no such secret');
  return row;
}

function sealBinding({ organization, integration, provider, name, fields }) {
  return JSON.stringify([
    BINDING_VERSION,
    organization,
    integration,
    provider,
    databaseKind(providerOf(provider) || {}),
    name,
    ...boundFields(provider, name)
      .filter(field => fields[field])
      .map(field => [field, fields[field]]),
  ]);
}

// ── What a form sends ───────────────────────────────────────────────────────────────────────────

const ROW_KEYS = ['id', 'kind', 'provider', 'name', 'enabled', 'isDefault'];

function checkedConnection(raw) {
  const entry = BY_ID.get(raw?.provider);
  if (!entry) throw new HttpError('Choose a supported connection type and provider');
  const { fields, secrets } = entry.descriptor;
  const known = new Set([...ROW_KEYS, ...SECRET_NAMES, ...fields.map(field => field.name)]);
  // A field nobody bound a secret to would be a way around the binding.
  if (Object.keys(raw).some(key => !known.has(key)))
    throw new HttpError(`A ${entry.descriptor.label} connection has no such field`);
  const typed = SECRET_NAMES.filter(name => raw[name] !== undefined && raw[name] !== '');
  if (typed.some(name => !secrets.some(secret => secret.name === name)))
    throw new HttpError(`A ${entry.descriptor.label} connection has no such secret`);
  // A connection may be saved before its secret is known, and a saved secret stays: neither is asked
  // for here.
  const pending = secrets.map(secret => secret.name).filter(name => !typed.includes(name));
  const value = validateWith(entry, raw, null, { pending });
  return {
    provider: value.provider,
    name: value.name,
    enabled: value.enabled,
    isDefault: value.enabled && value.isDefault,
    fields: Object.fromEntries(
      fields.filter(field => value[field.name]).map(field => [field.name, value[field.name]]),
    ),
    secrets: Object.fromEntries(typed.map(name => [name, value[name]])),
  };
}

module.exports = {
  ORGANIZATION_PROVIDERS,
  SECRET_NAMES,
  providerOf,
  databaseKind,
  addressFields,
  boundFields,
  assertBound,
  sealBinding,
  checkedConnection,
};
