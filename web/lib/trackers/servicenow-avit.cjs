'use strict';

/**
 * ServiceNow AVIT as a pull-only Issue-management source. Its contract is documented above the ADAPTERS
 * table in ./registry.cjs. Its credential lives in the current profile's ServiceNow Settings and its
 * pages come from the injected serviceNowPage (servicenow.cjs, required lazily), never through the
 * tracker transport, so its host policy allows nothing there.
 */
const { frozen } = require('./shared.cjs');

const serviceNowAvitAdapter = {
  id: 'servicenow-avit',
  kind: 'tracker',
  descriptor: {
    id: 'servicenow-avit',
    label: 'ServiceNow AVIT',
    kind: 'tracker',
    credentialSource: 'servicenow-settings',
    pullOnly: true,
    fields: [],
  },
  scopeFields: ['instance'],
  hosts: { family: 'servicenow', allows: () => false },
  operations: [],
};

module.exports = frozen(serviceNowAvitAdapter);
