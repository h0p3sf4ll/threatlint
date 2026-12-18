'use strict';

/**
 * Jira Cloud as an Issue-management tracker adapter. Its contract is documented above the ADAPTERS
 * table in ./registry.cjs. A Jira Cloud site is any HTTPS *.atlassian.net origin, which is exactly what
 * saving a Jira connection accepts; every use runs the save-time site rule again on the stored row
 * (checkStored). That rule alone admits any atlassian.net site: a token saved by this build is bound to
 * the row's own saved site by the store, which encrypts it with the row's id, provider, kind and
 * destination fields as associated data (tokenBinding in ../integration-management.cjs). A ciphertext
 * saved before binding still decrypts for any row, so it does not pin the site, until the owner decides
 * on a one-way key migration.
 */
const { HttpError } = require('../http.cjs');
const {
  PAGE_SIZE,
  severityLabel,
  httpsHost,
  text,
  input,
  segment,
  ticketRow,
  frozen,
} = require('./shared.cjs');

const JIRA_HOST = /^[a-z0-9][a-z0-9-]*\.atlassian\.net$/;
const JIRA_PROJECT = /^[A-Z][A-Z0-9_]{1,39}$/;
const SITE_MESSAGE = 'Use a Jira Cloud site origin such as https://company.atlassian.net';

const allows = httpsHost(hostname => JIRA_HOST.test(hostname));
/** The URL when value is a bare Jira Cloud site origin under the host policy, else null. */
function site(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  return !allows(url) || url.search || url.hash || url.pathname !== '/' ? null : url;
}
function adf(body) {
  return {
    version: 1,
    type: 'doc',
    content: [
      {
        type: 'paragraph',
        content: [{ type: 'text', text: text(body, 100_000) || 'ThreatLint finding' }],
      },
    ],
  };
}
function adfText(value) {
  if (!value || typeof value !== 'object') return text(value || '', 100_000);
  const parts = [];
  const visit = (node, depth) => {
    if (!node || depth > 20 || parts.length > 10000) return;
    if (node.type === 'text') parts.push(text(node.text, 10000));
    for (const child of Array.isArray(node.content) ? node.content.slice(0, 10000) : [])
      visit(child, depth + 1);
  };
  visit(value, 0);
  return parts.join('\n').slice(0, 100_000);
}
function externalId(connection, value) {
  const id = String(value ?? '').trim();
  if (!new RegExp(`^${connection.project}-[1-9][0-9]{0,14}$`).test(id))
    throw new HttpError('Use Jira issue keys in this connection’s project');
  return id;
}

const jiraAdapter = {
  id: 'jira',
  kind: 'tracker',
  descriptor: {
    id: 'jira',
    label: 'Jira Cloud',
    kind: 'tracker',
    fields: [
      {
        name: 'baseUrl',
        label: 'Jira site URL',
        type: 'url',
        required: true,
        placeholder: 'https://company.atlassian.net',
      },
      { name: 'username', label: 'Account email', required: true },
      { name: 'project', label: 'Project key', required: true },
      { name: 'issueType', label: 'Issue type', required: true, placeholder: 'Task' },
      {
        name: 'closeTransitionId',
        label: 'False-positive close transition ID',
        placeholder: 'Workflow transition to a Done status',
      },
      // Ticket triage and Metrics sync the issues this query finds; empty means the whole project.
      // A filter, not a destination, so it is in neither DESTINATION_FIELDS nor SECRET_BINDING.
      {
        name: 'triageQuery',
        label: 'Security findings JQL',
        placeholder: 'project = SEC AND labels = security',
        maxLength: 1000,
      },
    ],
  },
  scopeFields: ['baseUrl', 'project'],
  hosts: { family: 'atlassian', allows },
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
    if (
      typeof connection.baseUrl !== 'string' ||
      site(connection.baseUrl)?.origin !== connection.baseUrl
    )
      throw new HttpError(SITE_MESSAGE);
    if (typeof connection.project !== 'string' || !JIRA_PROJECT.test(connection.project))
      throw new HttpError('Use the Jira project key');
  },
  validate(value) {
    let url;
    try {
      url = new URL(value.baseUrl);
    } catch {
      throw new HttpError('Enter the Jira Cloud HTTPS site URL');
    }
    if (!site(value.baseUrl)) throw new HttpError(SITE_MESSAGE);
    value.baseUrl = url.origin;
    if (!JIRA_PROJECT.test(value.project)) throw new HttpError('Use the Jira project key');
    if (value.closeTransitionId && !/^\d{1,10}$/.test(value.closeTransitionId))
      throw new HttpError('Use a numeric Jira close transition ID');
  },
  url: (connection, suffix) => connection.baseUrl + '/rest/api/3' + suffix,
  authorization: connection =>
    `Basic ${Buffer.from(`${connection.username}:${connection.token}`).toString('base64')}`,
  extraHeaders: {},
  probeSuffix: connection => `/project/${segment(connection.project)}`,
  externalId,
  issueSuffix(connection, id) {
    externalId(connection, id);
    return `/issue/${segment(id)}?fields=summary,status,description,priority,labels,issuetype`;
  },
  normalize(connection, row) {
    ticketRow(row);
    const id = externalId(connection, row.key);
    const fields = row.fields || {};
    return {
      externalId: id,
      title: text(fields.summary),
      state: text(fields.status?.name, 100),
      closed: fields.status?.statusCategory?.key === 'done',
      url: `${connection.baseUrl}/browse/${segment(id)}`,
      body: adfText(fields.description),
      severity: text(fields.priority?.name, 50) || 'UNSPECIFIED',
      issueType: text(fields.issuetype?.name, 200),
    };
  },
  createRequest: (connection, title, body, severity) => ({
    suffix: '/issue',
    options: {
      method: 'POST',
      body: {
        fields: {
          project: { key: connection.project },
          summary: title,
          description: adf(body),
          issuetype: { name: connection.issueType },
          labels: ['threatlint', severityLabel(severity, '-')].filter(Boolean),
        },
      },
    },
  }),
  createdId: response => response.key,
  async close(ctx, connection, id, note) {
    if (!connection.closeTransitionId)
      throw new HttpError(
        'Configure the Jira false-positive close transition ID before closing tickets',
        409,
      );
    const transitions = await ctx.request(`/issue/${segment(id)}/transitions`);
    const transition =
      Array.isArray(transitions.transitions) &&
      transitions.transitions.find(item => String(item.id) === connection.closeTransitionId);
    if (!transition || transition.to?.statusCategory?.key !== 'done')
      throw new HttpError(
        'The configured Jira transition must be available and lead to a Done status',
        409,
      );
    await ctx.request(`/issue/${segment(id)}/transitions`, {
      method: 'POST',
      body: {
        transition: { id: connection.closeTransitionId },
        update: { comment: [{ add: { body: adf(note) } }] },
      },
    });
  },
  pullScope: (connection, raw) => ({
    issueType: input(raw.issueType ?? connection.issueType, 'issue type', 200),
  }),
  async pullPage(ctx, connection, { selected, position, signal }) {
    if (
      position !== null &&
      (typeof position !== 'string' ||
        !position ||
        position.length > 2048 ||
        /[\p{Cc}\p{Cf}]/u.test(position))
    )
      throw new HttpError('Invalid Jira issue cursor');
    const quote = value => '"' + value.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
    const state =
      selected.state === 'all'
        ? ''
        : selected.state === 'closed'
          ? ' AND statusCategory = Done'
          : ' AND statusCategory != Done';
    const page = await ctx.request('/search/jql', {
      method: 'POST',
      signal,
      body: {
        jql: `project = ${quote(connection.project)} AND issuetype = ${quote(selected.issueType)}${state} ORDER BY key ASC`,
        maxResults: PAGE_SIZE,
        fields: ['summary', 'status', 'description', 'priority', 'issuetype'],
        ...(position ? { nextPageToken: position } : {}),
      },
    });
    if (
      !Array.isArray(page.issues) ||
      page.issues.length > PAGE_SIZE ||
      typeof page.isLast !== 'boolean' ||
      (page.isLast === false && !page.nextPageToken)
    )
      throw new HttpError('Jira returned an invalid issue page', 502);
    for (const row of page.issues)
      if (
        ![row.fields?.issuetype?.name, row.fields?.issuetype?.id].some(
          value =>
            typeof value === 'string' && value.toLowerCase() === selected.issueType.toLowerCase(),
        )
      )
        throw new HttpError('Jira returned an issue outside the selected issue type', 502);
    const next = page.isLast === true ? null : (page.nextPageToken ?? null);
    if (
      next !== null &&
      (typeof next !== 'string' ||
        !next ||
        next.length > 2048 ||
        next === position ||
        /[\p{Cc}\p{Cf}]/u.test(next))
    )
      throw new HttpError('Jira returned an invalid next-page token', 502);
    return {
      issues: page.issues.map(row => jiraAdapter.normalize(connection, row)),
      nextPosition: next,
      filters: selected,
    };
  },
  reviewReference: (connection, id) => `${connection.baseUrl}/browse/${id}`,
};

module.exports = frozen(jiraAdapter);
