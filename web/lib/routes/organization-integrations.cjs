'use strict';

/**
 * The management routes while an organization is open in the desktop Workbench: the page asks the same
 * paths as for connections saved on this computer (management.cjs), and gets the organization's
 * (shared-library/organization-configuration.cjs). server.js registers these first; with no
 * organization open they pass every request on.
 *
 *   GET    /api/management/connections               the configuration (organization-data/integrations.cjs
 *                                                    read()), and organization.localConnections: how many
 *                                                    connections of this computer are not used meanwhile,
 *                                                    or null when they cannot be read
 *   GET    /api/management/connections/:id/history
 *   POST   /api/management/connections, .../connect  the form of a connection. It is saved without a
 *                                                    test: that needs its secret
 *   POST   /api/management/connections/settings      { name, value, from }
 *   POST   /api/management/connections/:id/default
 *   DELETE /api/management/connections/:id
 *
 * Each change names the organization its page shows in the query (?organization=<id>; in a form, that
 * is a field of some connections) and is refused 409 organization_changed when another one, or none, is
 * open; so nothing meant for one place is saved in another. A change answers what the first route does.
 *
 * A project without migration 0005 answers 409 library_outdated.
 *
 * Everything else under /api/management uses a connection, its tickets or this computer's own ones. No
 * local connection stands in for the organization's: the lists are empty, and the rest is refused 409
 * not_available until runs and tickets use the organization's.
 */
const express = require('express');
const { HttpError } = require('../http.cjs');
const { routeSteps } = require('../shared-library/route-step.cjs');

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
/** Why nothing uses a connection while this organization is open. */
const connectionsNotUsed = organization =>
  refusal(
    `Threatlint cannot use the connections of ${organization.name} for this yet, and does not use your own while it is open.`,
    409,
    'not_available',
  );
/** The organization the page that sent a change shows. */
const namedBy = req => req.query.organization;

/**
 * configuration: createOrganizationConfiguration()'s. localConnections() answers how many connections
 * are saved on this computer.
 */
function registerOrganizationIntegrationRoutes(
  app,
  { configuration, localConnections, log = message => console.error(message) },
) {
  const step = routeSteps(configuration, log);
  const routes = express.Router();

  const refuse = error => step(() => Promise.reject(error));
  // With no organization open, the request goes on to this computer's own routes.
  routes.use(async (req, res, next) => {
    try {
      req.openOrganization = await configuration.open();
    } catch (error) {
      return refuse(error)(req, res);
    }
    if (req.openOrganization) return next();
    if (namedBy(req) === undefined) return next('router');
    return refuse(
      refusal(
        'No organization is open any more. Nothing was changed. Load the page again.',
        409,
        'organization_changed',
      ),
    )(req, res);
  });

  async function answer(work) {
    const { organization, ...rest } = await work;
    const local = await localConnections().catch(() => null);
    return { organization: { ...organization, localConnections: local }, ...rest };
  }
  const change = work => step((body, req) => answer(work(namedBy(req), body, req.params.id)));
  const save = change((org, form) => configuration.save(org, form));

  routes.get(
    '/connections',
    step((_body, req) => answer(configuration.read(req.openOrganization.id))),
  );
  routes.get(
    '/connections/:id/history',
    step((_body, req) => configuration.history(req.openOrganization.id, req.params.id)),
  );
  routes.post('/connections', save);
  routes.post('/connections/connect', save);
  routes.post(
    '/connections/settings',
    change((org, { name, value, from }) => configuration.setSetting(org, { name, value, from })),
  );
  routes.post(
    '/connections/:id/default',
    change((org, _body, id) => configuration.setDefault(org, id)),
  );
  routes.delete(
    '/connections/:id',
    change((org, _body, id) => configuration.remove(org, id)),
  );
  routes.get(
    '/connections/import/:source',
    step(() => ({ items: [] })),
  );
  routes.get(
    '/findings',
    step(() => ({ findings: [], connections: [] })),
  );
  routes.get(
    '/issue-sources',
    step(() => ({ sources: [], providers: [] })),
  );
  routes.get(
    '/audit',
    step(() => ({ audit: [] })),
  );
  routes.use(
    step((_body, req) => {
      throw connectionsNotUsed(req.openOrganization);
    }),
  );

  app.use('/api/management', routes);
}

module.exports = { registerOrganizationIntegrationRoutes, connectionsNotUsed };
