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
 *                                                    test: that needs its secret. With
 *                                                    useForOrganization and organizationModelFrom its
 *                                                    model also becomes the organization's
 *   POST   /api/management/connections/organization-model  { integration, from }: the connection whose
 *                                                    model is the organization's, or null for none
 *   POST   /api/management/connections/models        { id, provider, apiKey, family, ...address }: the
 *                                                    models a key can use, asked of its service with
 *                                                    the typed key, or the saved one of connection id.
 *                                                    It changes nothing and is for an administrator
 *   POST   /api/management/connections/:id/default
 *   DELETE /api/management/connections/:id
 *   POST   /api/management/connections/:id/test      asks a tracker or source server with the saved secret
 *   POST   /api/management/connections/:id/activate  connects a source for this session: the answer is the
 *                                                    source manager's summary, never the secret
 *
 * Each change names the organization its page shows in the query (?organization=<id>; in a form, that
 * is a field of some connections) and is refused 409 organization_changed when another one, or none, is
 * open; so nothing meant for one place is saved in another. A change answers what the first route does.
 *
 * A project without migration 0005 answers 409 library_outdated.
 *
 * Everything else under /api/management is the issue inbox, whose tickets are kept on this computer. No
 * local connection stands in for the organization's: the lists are empty, and the rest is refused 409
 * not_available until an organization has an inbox of its own.
 */
const express = require('express');
const { HttpError } = require('../http.cjs');
const { routeSteps } = require('../shared-library/route-step.cjs');
const { activationInput, activationAuth } = require('../connection-activation.cjs');
const { listModels } = require('../organization-data/model-services.cjs');
const trackers = require('../issue-trackers.cjs');

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
/** Why there is no issue inbox while this organization is open. */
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
 * are saved on this computer. activateSource(organization, input, { renew, revision }) connects a source
 * (sources.cjs activateShared()). network is what the requests to a server a person typed go through.
 */
function registerOrganizationIntegrationRoutes(
  app,
  {
    configuration,
    localConnections,
    activateSource,
    network = {},
    log = message => console.error(message),
  },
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
    '/connections/organization-model',
    change((org, { integration, from }) => configuration.chooseModel(org, { integration, from })),
  );
  routes.post(
    '/connections/models',
    step(async (form, req) =>
      listModels(await configuration.modelConnection(namedBy(req), form), network),
    ),
  );
  routes.post(
    '/connections/:id/default',
    change((org, _body, id) => configuration.setDefault(org, id)),
  );
  routes.delete(
    '/connections/:id',
    change((org, _body, id) => configuration.remove(org, id)),
  );
  routes.post(
    '/connections/:id/test',
    step(async (_body, req) => {
      const connection = await configuration.use(req.openOrganization.id, req.params.id, 'test');
      return trackers.testConnection(connection, network);
    }),
  );
  routes.post(
    '/connections/:id/activate',
    step(async (_body, req) => {
      const { id: organization } = req.openOrganization;
      const auth = activationAuth(network);
      const use = async () => {
        const row = await configuration.use(organization, req.params.id, 'source');
        if (row.kind !== 'scm') throw new HttpError('Choose a source control connection');
        return row;
      };
      const row = await use();
      const connection = await activateSource(organization, await activationInput(row, auth), {
        renew: async () => activationInput(await use(), auth),
        revision: row.revision,
      });
      return { ok: true, connection };
    }),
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
