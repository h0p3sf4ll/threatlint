'use strict';

/**
 * GitHub Issues as an Issue-management tracker adapter. Its contract is documented above the ADAPTERS
 * table in ./registry.cjs. Requests go only to https://api.github.com, scoped to the saved repository,
 * with a Bearer token and the pinned REST API version.
 */
const { GITHUB_HOSTS, frozen } = require('./shared.cjs');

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
  operations: [],
};

module.exports = frozen(githubIssuesAdapter);
