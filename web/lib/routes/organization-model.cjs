'use strict';

/**
 * GET /api/organization-model: the model of the open organization (../organization-model.cjs status()),
 * for every member, a viewer too. organization is null while none is open. It holds no secret.
 */
const { routeSteps } = require('../shared-library/route-step.cjs');

function registerOrganizationModelRoutes(
  app,
  { organizationModel, log = message => console.error(message) },
) {
  const step = routeSteps(organizationModel, log);
  app.get(
    '/api/organization-model',
    step(() => organizationModel.status()),
  );
}

module.exports = { registerOrganizationModelRoutes };
