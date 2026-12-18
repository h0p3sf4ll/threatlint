'use strict';

/**
 * Azure Boards as an Issue-management tracker adapter. Its contract is documented above the ADAPTERS
 * table in ./registry.cjs. Requests go only to https://dev.azure.com with Basic ':<token>'; work item
 * IDs are organization-wide, so every row is checked against the saved project.
 */
const { HttpError } = require('../http.cjs');
const {
  PAGE_SIZE,
  ORGANIZATION,
  severityLabel,
  AZURE_HOSTS,
  azureAuthorization,
  text,
  input,
  segment,
  numericId,
  ticketRow,
  frozen,
} = require('./shared.cjs');

function escapeHtml(value) {
  return String(value).replace(
    /[&<>"']/g,
    c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );
}
function wiqlString(value) {
  // WIQL accepts either quote delimiter. Never splice an unquoted user expression.
  if (!value.includes("'")) return "'" + value + "'";
  if (!value.includes('"')) return '"' + value + '"';
  throw new HttpError('Azure project and work item type names cannot contain both quote styles');
}

const azureBoardsAdapter = {
  id: 'azure-boards',
  kind: 'tracker',
  descriptor: {
    id: 'azure-boards',
    label: 'Azure Boards',
    kind: 'tracker',
    fields: [
      { name: 'organization', label: 'Organization slug', required: true },
      { name: 'project', label: 'Project', required: true },
      { name: 'issueType', label: 'Work item type', required: true, placeholder: 'Bug' },
      { name: 'closeState', label: 'Closed state', placeholder: 'Closed' },
    ],
  },
  scopeFields: ['organization', 'project'],
  hosts: AZURE_HOSTS,
  operations: [
    'testConnection',
    'getIssue',
    'createIssue',
    'closeIssue',
    'pullIssues',
    'pullFilters',
    'externalId',
    'reviewReference',
  ],
  // Re-checks only the organization, although scopeFields lists the project too: the project is bound into a
  // token saved by this build (TOKEN_BINDING_FIELDS in ../integration-management.cjs), so an on-disk edit of it
  // makes that token unreadable and the load fails (a ciphertext saved before binding still decrypts for any row
  // until the owner decides on a one-way key migration); requests encode the project with segment() or quote it
  // with wiqlString().
  checkStored(connection) {
    if (typeof connection.organization !== 'string' || !ORGANIZATION.test(connection.organization))
      throw new HttpError('Use an organization slug, not a URL');
  },
  // The organization slug is checked by the facade for every provider that has one.
  validate(value) {
    value.closeState ||= 'Closed';
  },
  url: (connection, suffix) => 'https://dev.azure.com/' + segment(connection.organization) + suffix,
  authorization: azureAuthorization,
  extraHeaders: {},
  probeSuffix: connection => `/_apis/projects/${segment(connection.project)}?api-version=7.1`,
  externalId: (_connection, value) => numericId(value),
  issueSuffix(connection, id) {
    numericId(id);
    return `/${segment(connection.project)}/_apis/wit/workitems/${id}?api-version=7.1`;
  },
  normalize(connection, row) {
    ticketRow(row);
    const id = numericId(row.id),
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
  },
  createRequest: (connection, title, body, severity) => ({
    suffix: `/${segment(connection.project)}/_apis/wit/workitems/$${segment(connection.issueType)}?api-version=7.1`,
    options: {
      method: 'POST',
      contentType: 'application/json-patch+json',
      body: [
        { op: 'add', path: '/fields/System.Title', value: title },
        {
          op: 'add',
          path: '/fields/System.Description',
          value: `<pre>${escapeHtml(body)}</pre>`,
        },
        {
          op: 'add',
          path: '/fields/System.Tags',
          value: ['ThreatLint', severityLabel(severity, '-')].filter(Boolean).join('; '),
        },
      ],
    },
  }),
  createdId: response => response.id,
  async close(ctx, connection, id, note, before) {
    if (!Number.isSafeInteger(before.revision))
      throw new HttpError('Azure Boards did not return the work item revision', 502);
    await ctx.request(`/${segment(connection.project)}/_apis/wit/workitems/${id}?api-version=7.1`, {
      method: 'PATCH',
      contentType: 'application/json-patch+json',
      body: [
        { op: 'test', path: '/rev', value: before.revision },
        { op: 'add', path: '/fields/System.History', value: escapeHtml(note) },
        { op: 'add', path: '/fields/System.State', value: connection.closeState },
      ],
    });
  },
  pullScope: (connection, raw) => ({
    issueType: input(raw.issueType ?? connection.issueType, 'issue type', 200),
  }),
  async pullPage(ctx, connection, { selected, position, signal }) {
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
    const page = await ctx.request(
      `/${segment(connection.project)}/_apis/wit/wiql?$top=${PAGE_SIZE + 1}&api-version=7.1`,
      { method: 'POST', signal, body: { query } },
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
    const rows = await ctx.request(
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
      issues: rows.value.map(row => azureBoardsAdapter.normalize(connection, row)),
      nextPosition: ids.length > PAGE_SIZE ? selectedIds.at(-1) : null,
      filters: selected,
    };
  },
  reviewReference: (connection, id) => `${connection.organization}/${connection.project}#${id}`,
};

module.exports = frozen(azureBoardsAdapter);
