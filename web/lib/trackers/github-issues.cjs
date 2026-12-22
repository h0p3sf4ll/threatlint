'use strict';

/**
 * GitHub Issues as an Issue-management tracker adapter. Its contract is documented above the ADAPTERS
 * table in ./registry.cjs. Requests go only to https://api.github.com, scoped to the saved repository,
 * with a Bearer token and the pinned REST API version.
 */
const { HttpError } = require('../http.cjs');
const {
  PATTERNS,
  PAGE_SIZE,
  severityLabel,
  GITHUB_HOSTS,
  GITHUB_HEADERS,
  githubAuthorization,
  text,
  segment,
  numericId,
  ticketRow,
  frozen,
} = require('./shared.cjs');

const REPOSITORY_NAME = /^[A-Za-z0-9_.-]{1,100}$/;
/** owner/repository, with the owner a GitHub login as every other GitHub check reads it. */
function githubRepository(value) {
  const parts = typeof value === 'string' ? value.split('/') : [];
  return (
    parts.length === 2 && PATTERNS.githubOwner.test(parts[0]) && REPOSITORY_NAME.test(parts[1])
  );
}
const REPOSITORY_MESSAGE = 'Use owner/repository for GitHub Issues';

const githubIssuesAdapter = {
  id: 'github-issues',
  kind: 'tracker',
  descriptor: {
    id: 'github-issues',
    label: 'GitHub Issues',
    kind: 'tracker',
    fields: [
      { name: 'repository', label: 'Repository', required: true, placeholder: 'owner/repository' },
    ],
  },
  scopeFields: ['repository'],
  hosts: GITHUB_HOSTS,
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
  checkStored(connection) {
    if (!githubRepository(connection.repository)) throw new HttpError(REPOSITORY_MESSAGE);
  },
  validate(value) {
    if (!githubRepository(value.repository)) throw new HttpError(REPOSITORY_MESSAGE);
  },
  url: (connection, suffix) =>
    'https://api.github.com/repos/' +
    connection.repository.split('/').map(segment).join('/') +
    suffix,
  authorization: githubAuthorization,
  extraHeaders: GITHUB_HEADERS,
  probeSuffix: () => '',
  externalId: (_connection, value) => numericId(value),
  issueSuffix(connection, id) {
    numericId(id);
    return `/issues/${id}`;
  },
  normalize(connection, row) {
    ticketRow(row);
    if (row.pull_request)
      throw new HttpError('A pull request cannot be imported as a finding', 400);
    const id = numericId(row.number);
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
  },
  createRequest: (_connection, title, body, severity) => ({
    suffix: '/issues',
    options: {
      method: 'POST',
      body: { title, body, labels: ['threatlint', severityLabel(severity, ':')].filter(Boolean) },
    },
  }),
  createdId: response => response.number,
  async close(ctx, _connection, id, note) {
    await ctx.request(`/issues/${id}/comments`, { method: 'POST', body: { body: note } });
    await ctx.request(`/issues/${id}`, {
      method: 'PATCH',
      body: { state: 'closed', state_reason: 'not_planned' },
    });
  },
  pullScope(_connection, raw) {
    if (raw.issueType !== undefined)
      throw new HttpError('GitHub Issues does not use a work item type filter');
    return {};
  },
  async pullPage(ctx, connection, { selected, position, signal }) {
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
    const { data: rows, headers: responseHeaders } = await ctx.request('/issues?' + query, {
      signal,
      includeHeaders: true,
    });
    if (!Array.isArray(rows) || rows.length > PAGE_SIZE)
      throw new HttpError('GitHub returned an invalid issue page', 502);
    const hasNext =
      /<[^>]+>\s*;\s*rel="next"/.test(responseHeaders?.get?.('link') || '') ||
      rows.length === PAGE_SIZE;
    return {
      issues: rows
        .filter(row => !row.pull_request)
        .map(row => githubIssuesAdapter.normalize(connection, row)),
      nextPosition: hasNext ? pageNumber + 1 : null,
      filters: selected,
    };
  },
  reviewReference: (connection, id) => `${connection.repository}#${id}`,
};

module.exports = frozen(githubIssuesAdapter);
