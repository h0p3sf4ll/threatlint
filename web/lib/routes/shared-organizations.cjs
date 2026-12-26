'use strict';

/**
 * The organization steps of a signed-in person (lib/shared-library/organizations.cjs), beside the
 * team library's own routes (lib/routes/shared-library.cjs) and behind the same loopback guard and
 * launch secret. JSON in, JSON out; the page never talks to the project itself, and no answer or log
 * line carries a token, the project's key or a request id.
 *
 *   POST /api/shared-library/organizations/refresh    {}, { now: true } or { check: true }: reads the
 *                                       organizations again when the last answer is over 5 minutes old;
 *                                       with now (the person's own click) also when it is not, at most
 *                                       every 15 seconds, and GitHub is asked for organizations they
 *                                       may be new in; with check, only confirms the open
 *                                       organization. organization.syncedAt says when the project last
 *                                       answered. When it does not: 200, with organization.state
 *                                       'offline'
 *   POST /api/shared-library/organizations/create     { name, request }: request is a UUID that the
 *                                       page makes for each new attempt and sends again when the same
 *                                       attempt is tried again, so it never makes two organizations.
 *                                       400 invalid_name, 400 invalid_request, 409 limit
 *   POST /api/shared-library/organizations/accept     { organization }: joins and opens it. 403
 *                                       not_member, 409 invitation_ended, 409 limit
 *   POST /api/shared-library/organizations/decline    { organization }. 409 already_accepted; an
 *                                       invitation that has ended already is declined
 *   POST /api/shared-library/organizations/open       { organization }: switches to it. 403
 *                                       not_member, 409 not_accepted, 409 limit
 *   POST /api/shared-library/organizations/leave      { organization }. 403 not_member, 409 last_admin
 *   POST /api/shared-library/organizations/delete     { organization, name }: deletes the open
 *                                       organization for everyone; name is its name, typed to confirm.
 *                                       400 name_differs, 409 organization_changed, 403 forbidden (not
 *                                       an administrator), 403 not_lasting (an administrator through
 *                                       GitHub), 403 not_member
 *   POST /api/shared-library/organizations/not-now    {}: no organization is open on this computer
 *
 * organization is an organization's id. Every step that succeeds answers the full status, as GET
 * /api/shared-library does. A refused one answers { error, code }, whose text can be shown as it is.
 * Refusals of every step: 409 shared_library_off (no project), 409 wrong_method (the project signs in
 * with an email code), 409 not_signed_in, 409 no_organizations (a project without migration 0004, or
 * one that has not answered yet), 400 invalid_organization, 429 rate_limited, 500 not_saved (this
 * computer could not save the change), 409 paused (GitHub does not confirm the membership now), 503
 * library_unavailable. accept and open also: 409 organization_changed (another one was opened here while
 * GitHub was asked). After a refusal the page reads the status again: the list may have changed.
 */
const { routeSteps } = require('../shared-library/route-step.cjs');

/** shared: the shared library (createSharedLibrary), or null when none is configured. */
function registerSharedOrganizationRoutes(
  app,
  { shared = null, log = message => console.error(message) } = {},
) {
  const step = routeSteps(shared, log);
  const route = (name, work) => app.post(`/api/shared-library/organizations/${name}`, step(work));
  route('refresh', ({ check, now }) =>
    shared.organizations.refresh({ check: check === true, now: now === true }),
  );
  route('create', ({ name, request }) => shared.organizations.create({ name, request }));
  route('accept', ({ organization }) => shared.organizations.accept(organization));
  route('decline', ({ organization }) => shared.organizations.decline(organization));
  route('open', ({ organization }) => shared.organizations.open(organization));
  route('leave', ({ organization }) => shared.organizations.leave(organization));
  route('delete', ({ organization, name }) => shared.organizations.delete({ organization, name }));
  route('not-now', () => shared.organizations.notNow());
}

module.exports = { registerSharedOrganizationRoutes };
