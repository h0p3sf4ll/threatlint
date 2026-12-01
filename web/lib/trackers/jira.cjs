'use strict';

/**
 * Jira Cloud as an Issue-management tracker adapter. Its contract is documented above the ADAPTERS
 * table in ./registry.cjs. A Jira Cloud site is any HTTPS *.atlassian.net origin, which is exactly what
 * saving a Jira connection accepts; the token is bound to the row's own saved site because every use
 * runs the save-time site rule again on the stored row.
 */
const { frozen } = require('./shared.cjs');

const JIRA_HOST = /^[a-z0-9][a-z0-9-]*\.atlassian\.net$/;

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
      { name: 'issueType', label: 'Issue type', placeholder: 'Task' },
      {
        name: 'closeTransitionId',
        label: 'False-positive close transition ID',
        placeholder: 'Workflow transition to a Done status',
      },
    ],
  },
  scopeFields: ['baseUrl', 'project'],
  hosts: {
    family: 'atlassian',
    allows: url =>
      url.protocol === 'https:' &&
      !url.port &&
      !url.username &&
      !url.password &&
      JIRA_HOST.test(url.hostname),
  },
  operations: [],
};

module.exports = frozen(jiraAdapter);
