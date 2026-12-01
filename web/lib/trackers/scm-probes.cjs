'use strict';

/**
 * The two source-control entries the Issue-management connection list publishes, GitHub and Azure
 * DevOps. They only test a saved token (and Settings hands the token to source activation); they have
 * no ticket operations. Their contract is documented above the ADAPTERS table in ./registry.cjs. The
 * source-control adapters themselves live in ../scm-providers/.
 */
const { HttpError } = require('../http.cjs');
const {
  ORGANIZATION,
  GITHUB_HOSTS,
  GITHUB_HEADERS,
  AZURE_HOSTS,
  githubAuthorization,
  azureAuthorization,
  segment,
  frozen,
} = require('./shared.cjs');

const githubProbe = {
  id: 'github',
  kind: 'scm',
  descriptor: {
    id: 'github',
    label: 'GitHub',
    kind: 'scm',
    fields: [{ name: 'organization', label: 'Organization filter (optional)' }],
  },
  scopeFields: ['organization'],
  hosts: GITHUB_HOSTS,
  operations: ['testConnection'],
  // The optional organization filter is never part of a request URL; the facade checks its slug rule.
  checkStored() {},
  validate() {},
  url: (_connection, suffix) => 'https://api.github.com' + suffix,
  authorization: githubAuthorization,
  extraHeaders: GITHUB_HEADERS,
  probeSuffix: () => '/user',
};

const azureDevopsProbe = {
  id: 'azure-devops',
  kind: 'scm',
  descriptor: {
    id: 'azure-devops',
    label: 'Azure DevOps',
    kind: 'scm',
    fields: [{ name: 'organization', label: 'Organization slug', required: true }],
  },
  scopeFields: ['organization'],
  hosts: AZURE_HOSTS,
  operations: ['testConnection'],
  checkStored(connection) {
    if (typeof connection.organization !== 'string' || !ORGANIZATION.test(connection.organization))
      throw new HttpError('Use an organization slug, not a URL');
  },
  // The organization slug is checked by the facade for every provider that has one.
  validate() {},
  url: (connection, suffix) => 'https://dev.azure.com/' + segment(connection.organization) + suffix,
  authorization: azureAuthorization,
  extraHeaders: {},
  probeSuffix: () => '/_apis/projects?$top=1&api-version=7.1',
};

module.exports = frozen({ github: githubProbe, azureDevops: azureDevopsProbe });
