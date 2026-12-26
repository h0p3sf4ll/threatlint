'use strict';

/**
 * The link of the open organization to a GitHub organization (lib/shared-library/github-access.cjs),
 * beside its members (lib/routes/shared-members.cjs) and behind the same loopback guard and launch
 * secret. JSON in, JSON out; no answer or log line carries a token or the project's key.
 *
 *   GET  /api/shared-library/github-access?organization=<id>   any member of it
 *   POST /api/shared-library/github-access/connect     { organization, githubOrganization, role }:
 *                                       githubOrganization is its name on GitHub, of which the caller
 *                                       has to be an owner, and role what its members get. 400
 *                                       invalid_github_organization, 400 invalid_role, 403
 *                                       not_an_owner, 409 already_connected (this organization), 409
 *                                       connected_elsewhere (that GitHub organization), 409 limit, 409
 *                                       suspended, 503 github_unavailable
 *   POST /api/shared-library/github-access/role        { organization, role }: what who joins from now
 *                                       on gets. 400 invalid_role, 404 not_found (no link any more)
 *   POST /api/shared-library/github-access/disconnect  { organization }: ends the link, and with it the
 *                                       membership of everybody who is in only through it. 404 not_found
 *
 * Each answers, read after the change:
 *
 *   { organization: { id, name }, available, link: null | { githubOrganization: { id, login },
 *     defaultRole, linkedBy: { githubId, login } | null, linkedAt, suspended, refusedSince | null },
 *     mayChange, app: null | { name, installUrl } }
 *
 * What the fields mean is said in lib/shared-library/github-access.cjs. With available false the page
 * shows nothing of it. A refused call answers { error, code }, whose text can be shown as it is.
 * Refusals of every call: those of the members' calls; of every change: 403 not_lasting (only an
 * administrator who was added directly may do it), 409 github_access_off (the project has no access
 * through GitHub).
 */
const { routeSteps } = require('../shared-library/route-step.cjs');

const GITHUB_ACCESS = '/api/shared-library/github-access';

/** shared: the shared library (createSharedLibrary), or null when none is configured. */
function registerSharedGithubAccessRoutes(
  app,
  { shared = null, log = message => console.error(message) } = {},
) {
  const step = routeSteps(shared, log);
  const route = (name, work) => app.post(`${GITHUB_ACCESS}/${name}`, step(work));
  app.get(
    GITHUB_ACCESS,
    step((body, req) => shared.githubAccess.read(req.query.organization)),
  );
  route('connect', ({ organization, githubOrganization, role }) =>
    shared.githubAccess.connect({ organization, githubOrganization, role }),
  );
  route('role', ({ organization, role }) => shared.githubAccess.setRole({ organization, role }));
  route('disconnect', ({ organization }) => shared.githubAccess.disconnect(organization));
}

module.exports = { registerSharedGithubAccessRoutes };
