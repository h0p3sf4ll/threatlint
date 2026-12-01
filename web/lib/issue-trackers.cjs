'use strict';

const { HttpError } = require('./http.cjs');
const transport = require('./trackers/transport.cjs');
const { contextFor } = transport;
const { PAGE_SIZE, ORGANIZATION, text, input, segment } = require('./trackers/shared.cjs');
const registry = require('./trackers/registry.cjs');

const { PROVIDERS } = registry;
/**
 * Providers whose operations run through their adapter in ./trackers/ (registry.adapterFor, which fails
 * closed and re-checks the stored row); the others still use the branches below, behind supported().
 */
const MIGRATED = Object.freeze(['jira']);
function migrated(connection, operation) {
  return typeof connection?.provider === 'string' && MIGRATED.includes(connection.provider)
    ? registry.adapterFor(connection, operation)
    : null;
}
const GITHUB_REPOSITORY = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/;
/**
 * The static host policy of the providers not yet migrated: the only hosts a request carrying each
 * provider's credential may reach, as literals. storedScope below runs the save-time rules again on
 * every use.
 */
function hostAllowed(provider, url) {
  if (url.protocol !== 'https:' || url.port || url.username || url.password) return false;
  if (provider === 'github-issues' || provider === 'github')
    return url.hostname === 'api.github.com';
  if (provider === 'azure-boards' || provider === 'azure-devops')
    return url.hostname === 'dev.azure.com';
  return false;
}
/**
 * A saved row is plain text beside its encrypted token and the store does not validate it again on
 * load, so each use re-runs the save-time scope and host rules before the token is sent anywhere.
 */
function storedScope(connection) {
  if (
    connection.provider === 'github-issues' &&
    (typeof connection.repository !== 'string' || !GITHUB_REPOSITORY.test(connection.repository))
  )
    throw new HttpError('Use owner/repository for GitHub Issues');
  if (
    (connection.provider === 'azure-boards' || connection.provider === 'azure-devops') &&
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
  if (provider.id === 'azure-boards') {
    value.issueType ||= 'Bug';
    value.closeState ||= 'Closed';
  }
  if (provider.id === 'github-issues' && !GITHUB_REPOSITORY.test(value.repository))
    throw new HttpError('Use owner/repository for GitHub Issues');
  return value;
}
function endpoint(connection, suffix) {
  if (connection.provider === 'github-issues')
    return (
      'https://api.github.com/repos/' +
      connection.repository.split('/').map(segment).join('/') +
      suffix
    );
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
  const id = String(value ?? '').trim();
  if (!/^[1-9][0-9]{0,14}$/.test(id))
    throw new HttpError('Use positive issue or work item numbers');
  return id;
}
function issueSuffix(connection, id) {
  externalId(connection, id);
  if (connection.provider === 'github-issues') return `/issues/${id}`;
  return `/${segment(connection.project)}/_apis/wit/workitems/${id}?api-version=7.1`;
}
function normalized(connection, row) {
  if (!row || typeof row !== 'object')
    throw new HttpError('Provider returned an invalid ticket', 502);
  if (connection.provider === 'github-issues') {
    if (row.pull_request)
      throw new HttpError('A pull request cannot be imported as a finding', 400);
    const id = externalId(connection, row.number);
    if (
      row.repository_url !== undefined &&
      (typeof row.repository_url !== 'string' ||
        row.repository_url.toLowerCase() !==
          ('https://api.github.com/repos/' + connection.repository).toLowerCase())
    )
      throw new HttpError('GitHub returned an issue outside this repository', 502);
    if (!['open', 'closed'].includes(row.state))
      throw new HttpError('GitHub returned an invalid issue state', 502);
    return {
      externalId: id,
      title: text(row.title),
      state: row.state,
      closed: row.state === 'closed',
      url: `https://github.com/${connection.repository}/issues/${id}`,
      body: text(row.body, 100_000),
      severity: 'UNSPECIFIED',
    };
  }
  const id = externalId(connection, row.id),
    fields = row.fields || {};
  // Item IDs are organization-wide. Verify the project before returning or updating one.
  if (
    typeof fields['System.TeamProject'] !== 'string' ||
    fields['System.TeamProject'].toLowerCase() !== connection.project.toLowerCase()
  )
    throw new HttpError('Azure Boards returned a work item outside this project', 502);
  return {
    externalId: id,
    title: text(fields['System.Title']),
    state: text(fields['System.State'], 100),
    closed: String(fields['System.State']).toLowerCase() === connection.closeState.toLowerCase(),
    url: `https://dev.azure.com/${segment(connection.organization)}/${segment(connection.project)}/_workitems/edit/${id}`,
    body: text(fields['System.Description'], 100_000),
    severity: 'UNSPECIFIED',
    revision: row.rev,
    issueType: text(fields['System.WorkItemType'], 200),
  };
}
async function getIssue(connection, id, { fetchImpl } = {}) {
  const adapter = migrated(connection, 'getIssue');
  if (!adapter) {
    ticketSource(connection);
    if (connection.provider === 'servicenow-avit')
      throw new HttpError('Use Pull issues to refresh ServiceNow AVIT records', 409);
  }
  const expected = adapter ? adapter.externalId(connection, id) : externalId(connection, id),
    issue = adapter
      ? adapter.normalize(
          connection,
          await contextFor(adapter, connection, fetchImpl).request(
            adapter.issueSuffix(connection, expected),
          ),
        )
      : normalized(
          connection,
          await request(connection, issueSuffix(connection, expected), {}, fetchImpl),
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
  if (connection.provider === 'github-issues') suffix = '';
  else if (connection.provider === 'github') suffix = '/user';
  else
    suffix =
      connection.provider === 'azure-boards'
        ? `/_apis/projects/${segment(connection.project)}?api-version=7.1`
        : '/_apis/projects?$top=1&api-version=7.1';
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
  }
  const title = text(`[ThreatLint] ${finding.title}`, 250),
    body = finding.body;
  let response;
  try {
    if (adapter) {
      const { suffix, options } = adapter.createRequest(connection, title, body);
      response = await contextFor(adapter, connection, fetchImpl).request(suffix, options);
    } else if (connection.provider === 'github-issues')
      response = await request(
        connection,
        '/issues',
        { method: 'POST', body: { title, body } },
        fetchImpl,
      );
    else
      response = await request(
        connection,
        `/${segment(connection.project)}/_apis/wit/workitems/$${segment(connection.issueType)}?api-version=7.1`,
        {
          method: 'POST',
          contentType: 'application/json-patch+json',
          body: [
            { op: 'add', path: '/fields/System.Title', value: title },
            {
              op: 'add',
              path: '/fields/System.Description',
              value: `<pre>${escapeHtml(body)}</pre>`,
            },
            { op: 'add', path: '/fields/System.Tags', value: 'ThreatLint' },
          ],
        },
        fetchImpl,
      );
  } catch (error) {
    // An explicit client rejection of the POST did not create a ticket. Readback errors below remain uncertain.
    if ([400, 401, 403, 404, 405, 409, 422, 429].includes(error.upstreamStatus))
      error.safeToRetry = true;
    throw error;
  }
  const id = adapter
    ? adapter.externalId(connection, adapter.createdId(response))
    : externalId(
        connection,
        connection.provider === 'github-issues' ? response.number : response.id,
      );
  if (onCreated) await onCreated(id);
  return getIssue(connection, id, { fetchImpl });
}
function escapeHtml(value) {
  return String(value).replace(
    /[&<>"']/g,
    c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );
}
async function closeIssue(connection, id, note, { fetchImpl, onClosed } = {}) {
  const adapter = migrated(connection, 'closeIssue');
  if (!adapter) {
    ticketSource(connection);
    if (connection.provider === 'servicenow-avit')
      throw new HttpError('Use the dedicated AVIT review workflow to update ServiceNow', 409);
  }
  const before = await getIssue(connection, id, { fetchImpl });
  if (before.closed) return { ...before, alreadyClosed: true };
  if (adapter)
    await adapter.close(contextFor(adapter, connection, fetchImpl), connection, id, note, before);
  else if (connection.provider === 'github-issues') {
    await request(
      connection,
      `/issues/${id}/comments`,
      { method: 'POST', body: { body: note } },
      fetchImpl,
    );
    await request(
      connection,
      `/issues/${id}`,
      { method: 'PATCH', body: { state: 'closed', state_reason: 'not_planned' } },
      fetchImpl,
    );
  } else {
    if (!Number.isSafeInteger(before.revision))
      throw new HttpError('Azure Boards did not return the work item revision', 502);
    await request(
      connection,
      `/${segment(connection.project)}/_apis/wit/workitems/${id}?api-version=7.1`,
      {
        method: 'PATCH',
        contentType: 'application/json-patch+json',
        body: [
          { op: 'test', path: '/rev', value: before.revision },
          { op: 'add', path: '/fields/System.History', value: escapeHtml(note) },
          { op: 'add', path: '/fields/System.State', value: connection.closeState },
        ],
      },
      fetchImpl,
    );
  }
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
  if (connection.provider === 'github-issues' && raw.issueType !== undefined)
    throw new HttpError('GitHub Issues does not use a work item type filter');
  return {
    state,
    ...(connection.provider === 'azure-boards'
      ? { issueType: input(raw.issueType ?? connection.issueType, 'issue type', 200) }
      : {}),
  };
}
function wiqlString(value) {
  // WIQL accepts either quote delimiter. Never splice an unquoted user expression.
  if (!value.includes("'")) return "'" + value + "'";
  if (!value.includes('"')) return '"' + value + '"';
  throw new HttpError('Azure project and work item type names cannot contain both quote styles');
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
  if (connection.provider === 'servicenow-avit') {
    if (typeof serviceNowPage !== 'function')
      throw new HttpError('ServiceNow issue pull is unavailable in this runtime', 503);
    const selected = require('./servicenow.cjs').validateAggregateFilters(filters || {});
    if (
      position !== null &&
      (!Number.isSafeInteger(position) || position < 0 || position > 10000000)
    )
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
  const selected = pullFilters(connection, filters);
  if (connection.provider === 'github-issues') {
    const pageNumber = position === null ? 1 : position;
    if (!Number.isSafeInteger(pageNumber) || pageNumber < 1 || pageNumber > 100000)
      throw new HttpError('Invalid GitHub issue cursor');
    const query = new URLSearchParams({
      state: selected.state,
      sort: 'created',
      direction: 'asc',
      per_page: String(PAGE_SIZE),
      page: String(pageNumber),
    });
    const { data: rows, headers: responseHeaders } = await request(
      connection,
      '/issues?' + query,
      { signal, includeHeaders: true },
      fetchImpl,
    );
    if (!Array.isArray(rows) || rows.length > PAGE_SIZE)
      throw new HttpError('GitHub returned an invalid issue page', 502);
    const hasNext =
      /<[^>]+>\s*;\s*rel="next"/.test(responseHeaders?.get?.('link') || '') ||
      rows.length === PAGE_SIZE;
    return {
      issues: rows.filter(row => !row.pull_request).map(row => normalized(connection, row)),
      nextPosition: hasNext ? pageNumber + 1 : null,
      filters: selected,
    };
  }
  if (connection.provider !== 'azure-boards')
    throw new HttpError('Choose a supported issue source');
  if (
    position !== null &&
    (!Number.isSafeInteger(position) || position < 1 || position > 2147483647)
  )
    throw new HttpError('Invalid Azure work item cursor');
  const state =
    selected.state === 'all'
      ? ''
      : ` AND [System.State] ${selected.state === 'closed' ? '=' : '<>'} ${wiqlString(connection.closeState)}`;
  const query = `SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = ${wiqlString(connection.project)} AND [System.WorkItemType] = ${wiqlString(selected.issueType)}${state}${position ? ` AND [System.Id] > ${position}` : ''} ORDER BY [System.Id] ASC`;
  const page = await request(
    connection,
    `/${segment(connection.project)}/_apis/wit/wiql?$top=${PAGE_SIZE + 1}&api-version=7.1`,
    { method: 'POST', signal, body: { query } },
    fetchImpl,
  );
  if (!Array.isArray(page.workItems) || page.workItems.length > PAGE_SIZE + 1)
    throw new HttpError('Azure Boards returned an invalid work item page', 502);
  const ids = page.workItems.map(row => row.id);
  if (
    ids.some(
      (id, index) =>
        !Number.isSafeInteger(id) ||
        id < 1 ||
        id > 2147483647 ||
        (index ? id <= ids[index - 1] : position && id <= position),
    )
  )
    throw new HttpError('Azure Boards returned invalid or repeated work item IDs', 502);
  const selectedIds = ids.slice(0, PAGE_SIZE);
  if (!selectedIds.length) return { issues: [], nextPosition: null, filters: selected };
  if (
    page.asOf !== undefined &&
    (typeof page.asOf !== 'string' ||
      page.asOf.length > 64 ||
      !Number.isFinite(Date.parse(page.asOf)))
  )
    throw new HttpError('Azure Boards returned an invalid query timestamp', 502);
  const rows = await request(
    connection,
    `/${segment(connection.project)}/_apis/wit/workitemsbatch?api-version=7.1`,
    {
      method: 'POST',
      signal,
      body: {
        ids: selectedIds,
        errorPolicy: 'Fail',
        fields: [
          'System.Id',
          'System.TeamProject',
          'System.WorkItemType',
          'System.Title',
          'System.State',
          'System.Description',
        ],
        ...(typeof page.asOf === 'string' ? { asOf: page.asOf } : {}),
      },
    },
    fetchImpl,
  );
  if (
    !Array.isArray(rows.value) ||
    rows.value.length !== selectedIds.length ||
    new Set(rows.value.map(row => row.id)).size !== selectedIds.length ||
    rows.value.some(
      row =>
        !selectedIds.includes(row.id) ||
        typeof row.fields?.['System.WorkItemType'] !== 'string' ||
        row.fields['System.WorkItemType'].toLowerCase() !== selected.issueType.toLowerCase(),
    )
  )
    throw new HttpError('Azure Boards returned work items outside the selected scope', 502);
  return {
    issues: rows.value.map(row => normalized(connection, row)),
    nextPosition: ids.length > PAGE_SIZE ? selectedIds.at(-1) : null,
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
  if (connection.provider === 'github-issues') return `${connection.repository}#${externalId}`;
  if (connection.provider === 'azure-boards')
    return `${connection.organization}/${connection.project}#${externalId}`;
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
