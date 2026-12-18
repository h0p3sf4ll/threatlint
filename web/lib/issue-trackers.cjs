'use strict';

/**
 * The Issue-management tracker facade. Each operation first asks registry.adapterFor for the adapter of
 * the saved connection, which refuses an unknown, misspelled, prototype-named or kind-mismatched
 * provider and re-runs the stored row's save-time scope and host rules, before any URL, header or token
 * is touched; nothing falls through to another provider's host. The adapters live in ./trackers/ and
 * their contract is documented in ./trackers/registry.cjs. What stays here is shared by every provider:
 * the connection save rules, the ticket identity re-check, create retry safety and the closure readback.
 */
const { HttpError } = require('./http.cjs');
const { contextFor } = require('./trackers/transport.cjs');
const { ORGANIZATION, text, input } = require('./trackers/shared.cjs');
const registry = require('./trackers/registry.cjs');

const { PROVIDERS, adapterById, adapterFor, isPullOnly, descriptorFor } = registry;

function validateConnection(raw, previous = null) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    throw new HttpError('Enter connection settings');
  const adapter = adapterById(raw.provider);
  const provider = adapter?.descriptor;
  if (!provider || raw.kind !== provider.kind)
    throw new HttpError('Choose a supported connection type and provider');
  if (provider.credentialSource)
    throw new HttpError('ServiceNow issues use the current profile’s ServiceNow Settings');
  if (previous && (raw.provider !== previous.provider || raw.kind !== previous.kind))
    throw new HttpError('Create a new connection to change its provider');
  const value = {
    provider: provider.id,
    kind: provider.kind,
    name: input(raw.name, 'connection name', 100),
    enabled: raw.enabled !== false,
    isDefault: raw.isDefault === true,
  };
  for (const field of provider.fields)
    value[field.name] = input(
      raw[field.name],
      field.label,
      field.name === 'baseUrl' ? 300 : field.maxLength || 200,
      !field.required,
    );
  const token = raw.token === undefined || raw.token === '' ? previous?.token : raw.token;
  if (
    typeof token !== 'string' ||
    !token ||
    token.length > 8192 ||
    /\s|[\p{Cc}\p{Cf}]/u.test(token)
  )
    throw new HttpError('Enter an API token without whitespace');
  value.token = token;
  if (value.organization && !ORGANIZATION.test(value.organization))
    throw new HttpError('Use an organization slug, not a URL');
  adapter.validate(value);
  return value;
}
function externalId(connection, value) {
  return adapterFor(connection, 'externalId').externalId(connection, value);
}
async function getIssue(connection, id, { fetchImpl } = {}) {
  const adapter = adapterFor(connection, 'getIssue');
  const expected = adapter.externalId(connection, id),
    issue = adapter.normalize(
      connection,
      await contextFor(adapter, connection, fetchImpl).request(
        adapter.issueSuffix(connection, expected),
      ),
    );
  if (issue.externalId !== expected)
    throw new HttpError('Provider returned an unexpected ticket identity', 502);
  return issue;
}
async function testConnection(connection, { fetchImpl } = {}) {
  const adapter = adapterFor(connection, 'testConnection');
  await contextFor(adapter, connection, fetchImpl).request(adapter.probeSuffix(connection));
  return { ok: true };
}
async function createIssue(connection, finding, { fetchImpl, onCreated } = {}) {
  const adapter = adapterFor(connection, 'createIssue');
  const title = text(`[ThreatLint] ${finding.title}`, 250),
    body = finding.body;
  let response;
  try {
    const { suffix, options } = adapter.createRequest(connection, title, body);
    response = await contextFor(adapter, connection, fetchImpl).request(suffix, options);
  } catch (error) {
    // An explicit client rejection of the POST did not create a ticket. Readback errors below remain uncertain.
    if ([400, 401, 403, 404, 405, 409, 422, 429].includes(error.upstreamStatus))
      error.safeToRetry = true;
    throw error;
  }
  const id = adapter.externalId(connection, adapter.createdId(response));
  if (onCreated) await onCreated(id);
  return getIssue(connection, id, { fetchImpl });
}
async function closeIssue(connection, id, note, { fetchImpl, onClosed } = {}) {
  const adapter = adapterFor(connection, 'closeIssue');
  const before = await getIssue(connection, id, { fetchImpl });
  if (before.closed) return { ...before, alreadyClosed: true };
  await adapter.close(contextFor(adapter, connection, fetchImpl), connection, id, note, before);
  // Record only an acknowledged closing mutation. A failed or merely attempted request cannot
  // justify reclassifying a ticket that a later read finds closed by somebody else.
  if (onClosed) await onClosed();
  const after = await getIssue(connection, id, { fetchImpl });
  if (!after.closed)
    throw new HttpError(
      'The provider did not confirm closure. Check its workflow or approval rules.',
      409,
    );
  return after;
}

function pullFilters(connection, raw = {}) {
  const adapter = adapterFor(connection, 'pullFilters');
  if (
    !raw ||
    typeof raw !== 'object' ||
    Array.isArray(raw) ||
    Object.keys(raw).some(key => !['state', 'issueType'].includes(key))
  )
    throw new HttpError('Use the supported issue state and type filters');
  const state = raw.state === undefined ? 'all' : raw.state;
  if (!['all', 'open', 'closed'].includes(state))
    throw new HttpError('Choose all, open or closed issues');
  return { state, ...adapter.pullScope(connection, raw) };
}
/** One read-only page. All URLs are constructed from the saved scope, never a provider-supplied URL. */
async function pullIssues(
  connection,
  { filters, position = null, fetchImpl, signal, serviceNowPage } = {},
) {
  const adapter = adapterFor(connection, 'pullIssues');
  return adapter.pullPage(contextFor(adapter, connection, fetchImpl), connection, {
    filters,
    selected: adapter.ownFilters ? undefined : pullFilters(connection, filters),
    position,
    signal,
    serviceNowPage,
  });
}

/** The closure proof a tracked row stores; only a provider with its own scoped reference has one. */
function reviewReference(connection, externalId) {
  if (connection.kind !== 'tracker')
    throw new HttpError('Choose a supported connection type and provider');
  return registry
    .adapterWithoutStoredCheck(connection, 'reviewReference')
    .reviewReference(connection, externalId);
}

module.exports = {
  PROVIDERS,
  isPullOnly,
  descriptorFor,
  validateConnection,
  externalId,
  testConnection,
  getIssue,
  createIssue,
  closeIssue,
  text,
  pullFilters,
  pullIssues,
  reviewReference,
};
