'use strict';

/**
 * The Issue-management tracker registry: one literal line per adapter, in the order the connection list
 * is published (GET /api/management/connections and /issue-sources return PROVIDERS as it is). The
 * facade web/lib/issue-trackers.cjs keeps every export and asks adapterFor() for the adapter of a saved
 * connection before any URL, header or token is touched.
 *
 * The adapter contract (every adapter is a frozen object):
 *   id, kind              'tracker' or 'scm'; a saved row must carry both, or it is refused.
 *   descriptor            The published PROVIDERS entry, deep-frozen:
 *                           { id, label, kind, credentialSource?, pullOnly?, fields, secrets, authNote? }
 *                         field  { name, label, type?: 'text'|'url'|'email'|'select', required?, placeholder?,
 *                                  maxLength?, options?: [{ value, label }], default?, pattern?, showWhen?:
 *                                  { field, equals }, note? }
 *                         secret { name, label, format: 'token'|'password'|'pem', showWhen?, note?, warning? }
 *                         The registry fills secrets with one API token when an adapter omits them, and with
 *                         none for a credentialSource, and refuses at require time: a select without 1-10
 *                         unique options or with a default outside them, a showWhen that does not name an
 *                         earlier select and one of its values, a secret name that is not a SECRET_COLUMNS
 *                         key, and a field named like a secret or a row key.
 *   scopeFields           The saved fields that name where tickets live. Each must be in the literal
 *                         CURSOR_SCOPE_FIELDS and DESTINATION_FIELDS lists of integration-management.cjs
 *                         and, for each secret the adapter's rows hold, in its SECRET_BINDING list too
 *                         (tests/tracker-registry.test.cjs checks it).
 *   hosts                 { family, allows(url, connection), custom?(connection) }: the host policy. The
 *                         transport checks every request URL against it with the row it is for, so a server
 *                         a user typed (GitHub Enterprise Server, GitLab Self-Managed, Bitbucket Data Center,
 *                         DefectDojo) is compared with that row's own validated base URL and allows nothing
 *                         without one; custom(connection) true sends the request through the DNS pin of
 *                         ../pinned-https.cjs and its private-network policy. Families never accept each
 *                         other's hosts; two adapters share a family only when they share a credential host.
 *   operations            The literal list of facade operations it supports; anything else is refused
 *                         with 'Choose a supported issue source'.
 *   refusals?             { operation: message } answered with 409 before any request (pull-only sources).
 *   ownFilters?           true when pullPage validates the raw pull filters itself (ServiceNow).
 *   checkStored(c)        Re-runs the save-time scope and host rules on a stored row before each use.
 *                         It checks shape only; the store seals each secret bound to its own row's id,
 *                         provider, kind and the secret's SECRET_BINDING fields (integration-management).
 *   validate(value)       The provider's save-time rules and defaults, after the shared ones; it may
 *                         canonicalize a value, such as a GitHub API URL.
 *   upgradeStored?(row)   An in-memory default for a row saved before a field existed, applied after the
 *                         row's secrets are opened (Azure DevOps rows without signIn are 'pat').
 *   url(c, suffix), authorization(c, auth), extraHeaders
 *                         Build requests only from the saved scope, never from a provider-supplied URL.
 *                         authorization may return a Promise; auth = { mintEntra(c), mintInstallation(c) }
 *                         derives a short-lived token from a password or a private key in this process, so
 *                         an adapter never calls fetch itself.
 *   probeSuffix(c)        The testConnection request.
 *   externalId, issueSuffix, normalize, createRequest, createdId, close, pullScope, pullPage,
 *   reviewReference       Ticket operations; normalize keeps text() clipping so ticket text stays data.
 *                         createRequest(c, title, body, severity, prepared) is synchronous; severity is
 *                         a SEVERITY_LEVELS value of ./shared.cjs or 'UNSPECIFIED'.
 *   prepareCreate?(ctx, c) An async read before a create (DefectDojo reads its test's type); its result is
 *                         createRequest's prepared. A failure there creates nothing, so it is safe to retry.
 * Adapters never call fetch, read files or settings, or see another connection: they get ctx.request,
 * bound to their own connection, URL builder, credential and host policy.
 */
const { HttpError } = require('../http.cjs');
const scmProbes = require('./scm-probes.cjs');
const { frozen } = require('./shared.cjs');

/** Each secret a row may hold and its on-disk column. Literal: adding a secret is adding a column. */
const SECRET_COLUMNS = Object.freeze({
  token: 'encryptedToken',
  password: 'encryptedPassword',
  privateKey: 'encryptedPrivateKey',
});
const ROW_KEYS = Object.freeze(['id', 'name', 'kind', 'provider', 'enabled', 'isDefault']);
const DEFAULT_SECRETS = frozen([{ name: 'token', label: 'API token', format: 'token' }]);

/** The descriptor rules above, checked once when the registry loads; a broken descriptor stops the server. */
function assertDescriptor(descriptor) {
  const fail = reason => {
    throw new Error(`Tracker descriptor ${descriptor.id}: ${reason}`);
  };
  const selects = new Map();
  const conditional = item => {
    if (!item.showWhen) return;
    const options = selects.get(item.showWhen.field);
    if (!options || !options.includes(item.showWhen.equals))
      fail(`${item.name} shows for an unknown select value`);
  };
  for (const field of descriptor.fields) {
    if (Object.hasOwn(SECRET_COLUMNS, field.name) || ROW_KEYS.includes(field.name))
      fail(`field ${field.name} collides with a secret or row key`);
    conditional(field);
    if (field.type === 'select') {
      const values = (field.options || []).map(option => option.value);
      if (!values.length || values.length > 10 || new Set(values).size !== values.length)
        fail(`select ${field.name} needs 1-10 unique options`);
      if (field.default !== undefined && !values.includes(field.default))
        fail(`select ${field.name} has a default outside its options`);
      selects.set(field.name, values);
    }
  }
  for (const secret of descriptor.secrets) {
    if (!Object.hasOwn(SECRET_COLUMNS, secret.name)) fail(`secret ${secret.name} has no column`);
    conditional(secret);
  }
}
/** The adapter with its published descriptor's secrets filled in, checked and deep-frozen. */
function registered(adapter) {
  const descriptor = {
    ...adapter.descriptor,
    secrets: adapter.descriptor.credentialSource
      ? []
      : adapter.descriptor.secrets || DEFAULT_SECRETS,
  };
  assertDescriptor(descriptor);
  return frozen({ ...adapter, descriptor });
}

const ADAPTERS = Object.freeze(
  Object.assign(Object.create(null), {
    'servicenow-avit': registered(require('./servicenow-avit.cjs')),
    jira: registered(require('./jira.cjs')),
    'azure-boards': registered(require('./azure-boards.cjs')),
    'github-issues': registered(require('./github-issues.cjs')),
    github: registered(scmProbes.github),
    'github-enterprise-cloud': registered(scmProbes['github-enterprise-cloud']),
    'github-enterprise-server': registered(scmProbes['github-enterprise-server']),
    'github-app': registered(scmProbes['github-app']),
    'azure-devops': registered(scmProbes['azure-devops']),
    gitlab: registered(scmProbes.gitlab),
    bitbucket: registered(scmProbes.bitbucket),
    'bitbucket-server': registered(scmProbes['bitbucket-server']),
    defectdojo: registered(require('./defectdojo.cjs')),
  }),
);
const PROVIDERS = Object.freeze(Object.values(ADAPTERS).map(adapter => adapter.descriptor));

/** The adapter registered under exactly this provider id, or undefined. Never throws. */
function adapterById(provider) {
  return typeof provider === 'string' && Object.hasOwn(ADAPTERS, provider)
    ? ADAPTERS[provider]
    : undefined;
}
/** The published descriptor, or undefined. Never throws, so listing an unknown saved row still works. */
function descriptorFor(provider) {
  return adapterById(provider)?.descriptor;
}
function isPullOnly(provider) {
  return descriptorFor(provider)?.pullOnly === true;
}
/**
 * The adapter for a saved connection and operation. It still refuses an unknown provider or kind and an
 * unsupported operation; only checkStored and the adapter's per-operation 409 refusals are skipped.
 */
function adapterWithoutStoredCheck(connection, operation) {
  const adapter = adapterById(connection?.provider);
  if (!adapter || connection.kind !== adapter.kind)
    throw new HttpError('Choose a supported connection type and provider');
  if (!adapter.operations.includes(operation))
    throw new HttpError('Choose a supported issue source');
  return adapter;
}
/**
 * adapterWithoutStoredCheck(), then the stored-row scope and host check and the adapter's refusals, before
 * any request.
 */
function adapterFor(connection, operation) {
  const adapter = adapterWithoutStoredCheck(connection, operation);
  adapter.checkStored(connection);
  const refusal = adapter.refusals?.[operation];
  if (refusal) throw new HttpError(refusal, 409);
  return adapter;
}

module.exports = {
  ADAPTERS,
  PROVIDERS,
  SECRET_COLUMNS,
  registered,
  adapterById,
  descriptorFor,
  isPullOnly,
  adapterWithoutStoredCheck,
  adapterFor,
};
