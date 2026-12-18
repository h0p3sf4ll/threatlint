'use strict';

/**
 * The Issue-management tracker registry: one literal line per adapter, in the order the connection list
 * is published (GET /api/management/connections and /issue-sources return PROVIDERS as it is). The
 * facade web/lib/issue-trackers.cjs keeps every export and asks adapterFor() for the adapter of a saved
 * connection before any URL, header or token is touched.
 *
 * The adapter contract (every adapter is a frozen object):
 *   id, kind              'tracker' or 'scm'; a saved row must carry both, or it is refused.
 *   descriptor            The published PROVIDERS entry (id, label, kind, credentialSource?, pullOnly?,
 *                         fields), deep-frozen.
 *   scopeFields           The saved fields that name where tickets live. Each must be in the literal
 *                         CURSOR_SCOPE_FIELDS and DESTINATION_FIELDS lists of integration-management.cjs
 *                         and, when the adapter's rows hold a saved token, in TOKEN_BINDING_FIELDS too
 *                         (tests/tracker-registry.test.cjs checks it).
 *   hosts                 { family, allows(url, connection), selfHosted? }: the literal host policy. The
 *                         transport checks every request URL against it, with the connection the request
 *                         is for.
 *                         A cloud family's policy is static and ignores the connection; a self-hosted
 *                         tracker (defectdojo) allows only its own saved https origin and context path,
 *                         and nothing without a connection. Families (atlassian, github, azure,
 *                         servicenow, defectdojo) never accept each other's hosts; two adapters share a
 *                         family only when they share a credential host.
 *                         selfHosted: true (defectdojo) also puts every address its host resolves to
 *                         through the transport's address rule (./transport.cjs).
 *   operations            The literal list of facade operations it supports; anything else is refused
 *                         with 'Choose a supported issue source'.
 *   refusals?             { operation: message } answered with 409 before any request (pull-only sources).
 *   ownFilters?           true when pullPage validates the raw pull filters itself (ServiceNow).
 *   checkStored(c)        Re-runs the save-time scope and host rules on a stored row before each use.
 *                         It checks shape only; the store binds each token it saves to its own row's id,
 *                         provider, kind and destination fields (tokenBinding in integration-management),
 *                         but a ciphertext saved before binding still decrypts for any row until the
 *                         owner decides on a one-way key migration.
 *   validate(value)       The provider's save-time rules and defaults, after the shared ones.
 *   url(c, suffix), authorization(c), extraHeaders
 *                         Build requests only from the saved scope, never from a provider-supplied URL.
 *   probeSuffix(c)        The testConnection request.
 *   externalId, issueSuffix, normalize, createRequest, createdId, close, pullScope, pullPage,
 *   reviewReference       Ticket operations; normalize keeps text() clipping so ticket text stays data.
 *                         createRequest(c, title, body, severity, prepared) is synchronous; severity is
 *                         a SEVERITY_LEVELS value of ./shared.cjs or 'UNSPECIFIED'.
 *   prepareCreate?(ctx, c) An async read before a create (DefectDojo reads its test's type); its result is
 *                         createRequest's prepared. A failure there creates nothing, so it is safe to retry.
 * Adapters never call fetch, read files or settings, or see another connection: they get ctx.request,
 * bound to their own connection, URL builder and host policy.
 */
const { HttpError } = require('../http.cjs');
const scmProbes = require('./scm-probes.cjs');

const ADAPTERS = Object.freeze(
  Object.assign(Object.create(null), {
    'servicenow-avit': require('./servicenow-avit.cjs'),
    jira: require('./jira.cjs'),
    'azure-boards': require('./azure-boards.cjs'),
    'github-issues': require('./github-issues.cjs'),
    github: scmProbes.github,
    'azure-devops': scmProbes.azureDevops,
    defectdojo: require('./defectdojo.cjs'),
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
  adapterById,
  descriptorFor,
  isPullOnly,
  adapterWithoutStoredCheck,
  adapterFor,
};
