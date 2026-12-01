'use strict';

/**
 * Azure Boards as an Issue-management tracker adapter. Its contract is documented above the ADAPTERS
 * table in ./registry.cjs. Requests go only to https://dev.azure.com with Basic ':<token>'; work item
 * IDs are organization-wide, so every row is checked against the saved project.
 */
const { AZURE_HOSTS, frozen } = require('./shared.cjs');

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
      { name: 'issueType', label: 'Work item type', placeholder: 'Bug' },
      { name: 'closeState', label: 'Closed state', placeholder: 'Closed' },
    ],
  },
  scopeFields: ['organization', 'project'],
  hosts: AZURE_HOSTS,
  operations: [],
};

module.exports = frozen(azureBoardsAdapter);
