'use strict';

const { HttpError } = require('./http.cjs');
const transport = require('./trackers/transport.cjs');
const { contextFor } = transport;
const {
  PAGE_SIZE,
  ORGANIZATION,
  text,
  input,
  segment,
  numericId,
} = require('./trackers/shared.cjs');
const registry = require('./trackers/registry.cjs');

const { PROVIDERS } = registry;
/**
 * Providers whose operations run through their adapter in ./trackers/ (registry.adapterFor, which fails
 * closed and re-checks the stored row); the others still use the branches below, behind supported().
 */
const MIGRATED = Object.freeze(['jira', 'github-issues', 'azure-boards']);
function migrated(connection, operation) {
  return typeof connection?.provider === 'string' && MIGRATED.includes(connection.provider)
    ? registry.adapterFor(connection, operation)
    : null;
}
/**
 * The static host policy of the providers not yet migrated: the only hosts a request carrying each
 * provider's credential may reach, as literals. storedScope below runs the save-time rules again on
 * every use.
 */
function hostAllowed(provider, url) {
  if (url.protocol !== 'https:' || url.port || url.username || url.password) return false;
  if (provider === 'github') return url.hostname === 'api.github.com';
  if (provider === 'azure-devops') return url.hostname === 'dev.azure.com';
  return false;
}
/**
 * A saved row is plain text beside its encrypted token and the store does not validate it again on
 * load, so each use re-runs the save-time scope and host rules before the token is sent anywhere.
 */
function storedScope(connection) {
  if (
    connection.provider === 'azure-devops' &&
    (typeof connection.organization !== 'string' || !ORGANIZATION.test(connection.organization))
  )
    throw new HttpError('Use an organization slug, not a URL');
}
/**
 * Every exported operation starts here, before any URL, header or token is touched: an unknown,
 * misspelled or prototype-named provider, or one saved with another kind, is refused and never falls
 * through to another provider's host.
 */
function supported(connection) {
  const provider =
    typeof connection?.provider === 'string' &&
    PROVIDERS.find(item => item.id === connection.provider);
  if (!provider || connection.kind !== provider.kind)
    throw new HttpError('Choose a supported connection type and provider');
  storedScope(connection);
  return provider;
}
/** Ticket operations also refuse the source-control probe entries, which only test a token. */
function ticketSource(connection) {
  if (supported(connection).kind !== 'tracker')
    throw new HttpError('Choose a supported issue source');
}
function validateConnection(raw, previous = null) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    throw new HttpError('Enter connection settings');
  const provider = PROVIDERS.find(item => item.id === raw.provider);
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
      field.name === 'baseUrl' ? 300 : 200,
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
  if (MIGRATED.includes(provider.id)) registry.ADAPTERS[provider.id].validate(value);
  return value;
}
function endpoint(connection, suffix) {
  if (connection.provider === 'github') return 'https://api.github.com' + suffix;
  return 'https://dev.azure.com/' + segment(connection.organization) + suffix;
}
function headers(connection) {
  return {
    Accept: 'application/json',
    'User-Agent': 'ThreatLint',
    Authorization: connection.provider.startsWith('azure-')
      ? `Basic ${Buffer.from(`:${connection.token}`).toString('base64')}`
      : `Bearer ${connection.token}`,
    ...(connection.provider.startsWith('github') ? { 'X-GitHub-Api-Version': '2022-11-28' } : {}),
  };
}
function request(connection, suffix, options = {}, fetchImpl = fetch) {
  return transport.request(
    () => ({
      url: endpoint(connection, suffix),
      headers: headers(connection),
      allows: url => hostAllowed(connection.provider, url),
    }),
    options,
    fetchImpl,
  );
}
function externalId(connection, value) {
  const adapter = migrated(connection, 'externalId');
  if (adapter) return adapter.externalId(connection, value);
  ticketSource(connection);
  return numericId(value);
}
async function getIssue(connection, id, { fetchImpl } = {}) {
  const adapter = migrated(connection, 'getIssue');
  if (!adapter) {
    ticketSource(connection);
    if (connection.provider === 'servicenow-avit')
      throw new HttpError('Use Pull issues to refresh ServiceNow AVIT records', 409);
    throw new HttpError('Choose a supported issue source');
  }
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
  const adapter = migrated(connection, 'testConnection');
  if (adapter) {
    await contextFor(adapter, connection, fetchImpl).request(adapter.probeSuffix(connection));
    return { ok: true };
  }
  supported(connection);
  if (connection.provider === 'servicenow-avit')
    throw new HttpError('Check the current profile’s ServiceNow connection in Settings', 409);
  let suffix;
  if (connection.provider === 'github') suffix = '/user';
  else if (connection.provider === 'azure-devops')
    suffix = '/_apis/projects?$top=1&api-version=7.1';
  else throw new HttpError('Choose a supported connection type and provider');
  await request(connection, suffix, {}, fetchImpl);
  return { ok: true };
}
async function createIssue(connection, finding, { fetchImpl, onCreated } = {}) {
  const adapter = migrated(connection, 'createIssue');
  if (!adapter) {
    ticketSource(connection);
    if (connection.provider === 'servicenow-avit')
      throw new HttpError(
        'ServiceNow AVIT is a read-only issue source; use the dedicated AVIT workflow',
        409,
      );
    throw new HttpError('Choose a supported issue source');
  }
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
  const adapter = migrated(connection, 'closeIssue');
  if (!adapter) {
    ticketSource(connection);
    if (connection.provider === 'servicenow-avit')
      throw new HttpError('Use the dedicated AVIT review workflow to update ServiceNow', 409);
    throw new HttpError('Choose a supported issue source');
  }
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
  const adapter = migrated(connection, 'pullFilters');
  if (!adapter) ticketSource(connection);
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
  if (adapter) return { state, ...adapter.pullScope(connection, raw) };
  return { state };
}
function serviceNowIssue(connection, row) {
  if (!row || !/^AVIT\d{7,15}$/.test(row.number || '') || !/^[a-f0-9]{32}$/i.test(row.id || ''))
    throw new HttpError('ServiceNow returned an invalid AVIT identity', 502);
  const expected =
    connection.instance + '/nav_to.do?uri=sn_vul_app_vulnerable_item.do%3Fsys_id%3D' + row.id;
  if (row.url !== expected)
    throw new HttpError('ServiceNow returned an unexpected AVIT destination', 502);
  const state = text(row.state, 100);
  return {
    externalId: row.number,
    title: text(row.title),
    state,
    closed: /^(?:closed|resolved)$/i.test(state),
    url: expected,
    severity: text(row.riskRating, 50) || 'UNSPECIFIED',
    body: '',
    issueType: 'AVIT',
  };
}
/** One read-only page. All URLs are constructed from the saved scope, never a provider-supplied URL. */
async function pullIssues(
  connection,
  { filters, position = null, fetchImpl, signal, serviceNowPage } = {},
) {
  const adapter = migrated(connection, 'pullIssues');
  if (adapter)
    return adapter.pullPage(contextFor(adapter, connection, fetchImpl), connection, {
      filters,
      selected: adapter.ownFilters ? undefined : pullFilters(connection, filters),
      position,
      signal,
      serviceNowPage,
    });
  ticketSource(connection);
  if (connection.provider !== 'servicenow-avit')
    throw new HttpError('Choose a supported issue source');
  if (typeof serviceNowPage !== 'function')
    throw new HttpError('ServiceNow issue pull is unavailable in this runtime', 503);
  const selected = require('./servicenow.cjs').validateAggregateFilters(filters || {});
  if (position !== null && (!Number.isSafeInteger(position) || position < 0 || position > 10000000))
    throw new HttpError('Invalid ServiceNow issue cursor');
  const page = await serviceNowPage(connection, { filters: selected, offset: position || 0 });
  if (
    !page ||
    !Array.isArray(page.items) ||
    page.items.length > PAGE_SIZE ||
    (page.nextOffset !== null &&
      (!Number.isSafeInteger(page.nextOffset) ||
        page.nextOffset <= (position || 0) ||
        page.nextOffset > 10000000))
  )
    throw new HttpError('ServiceNow returned an invalid issue page', 502);
  return {
    issues: page.items.map(row => serviceNowIssue(connection, row)),
    nextPosition: page.nextOffset,
    filters: selected,
  };
}

/** The closure proof a tracked row stores; only a provider with its own scoped reference has one. */
function reviewReference(connection, externalId) {
  if (connection.kind !== 'tracker')
    throw new HttpError('Choose a supported connection type and provider');
  if (typeof connection.provider === 'string' && MIGRATED.includes(connection.provider))
    return registry.resolve(connection, 'reviewReference').reviewReference(connection, externalId);
  if (connection.provider === 'servicenow-avit') return `${connection.instance}#${externalId}`;
  // A provider without its own closure proof never gets one: an unscoped reference would authorize closure.
  throw new HttpError('Choose a supported connection type and provider');
}

module.exports = {
  PROVIDERS,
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
