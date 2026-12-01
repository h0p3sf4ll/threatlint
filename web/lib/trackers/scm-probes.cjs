'use strict';

/**
 * The two source-control entries the Issue-management connection list publishes, GitHub and Azure
 * DevOps. They only test a saved token (and Settings hands the token to source activation); they have
 * no ticket operations. Their contract is documented above the ADAPTERS table in ./registry.cjs. The
 * source-control adapters themselves live in ../scm-providers/.
 */
const { GITHUB_HOSTS, AZURE_HOSTS, frozen } = require('./shared.cjs');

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
  operations: [],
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
  operations: [],
};

module.exports = frozen({ github: githubProbe, azureDevops: azureDevopsProbe });
