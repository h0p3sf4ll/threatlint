'use strict';

/**
 * The people of the open organization (lib/shared-library/organization-members.cjs), beside the
 * organization steps (lib/routes/shared-organizations.cjs) and behind the same loopback guard and
 * launch secret. JSON in, JSON out; no answer or log line carries a token or the project's key.
 *
 *   GET  /api/shared-library/members?organization=<id>   any member of it
 *   POST /api/shared-library/members/find    { organization, login }: which GitHub account has this
 *                                       username. 200 { result, account? } for every result: 'found'
 *                                       with account { githubId, login, name|null }, 'unknown',
 *                                       'not_a_person', 'limited' or 'unreachable'. Nothing is sent to
 *                                       GitHub before the project has shown the caller as an
 *                                       administrator
 *   POST /api/shared-library/members/add     { organization, login, githubId, role }: adds the
 *                                       account that find showed for login. githubId is the number the
 *                                       page shows; it is only compared, never added. 409 find_first
 *                                       (nothing found in the last 10 minutes, or since then another
 *                                       account), 409 already_member, 409 limit
 *   POST /api/shared-library/members/invite  { organization, login, role }: an invitation for whoever
 *                                       signs in with that username in the next 7 days. 409 limit
 *   POST /api/shared-library/members/revoke  { organization, invitation }: invitation is an
 *                                       invitation's id, or a member's `invitation`. 404 not_found
 *   POST /api/shared-library/members/role    { organization, member, role }
 *   POST /api/shared-library/members/remove  { organization, member }. 409 use_leave for oneself
 *
 * member is { githubId } for someone whose number the list shows, or { login } for someone added by
 * number who has not accepted. Role and remove refuse 400 invalid_member, 404 not_found, 409
 * last_admin and 409 account_not_confirmed (it is not certain whose account the username is now).
 *
 * All but find answer { organization: { id, name }, role, members, invitations?, notice? }, read
 * after the change (a member's fields: organization-members.cjs): invitations only for an
 * administrator; notice, to be shown as it is, when a change by { login } changed something else or
 * is not to be seen, and when others lost their place because the administrator who had added or
 * invited them was demoted or removed.
 *
 * A refused call answers { error, code }, whose text can be shown as it is. Refusals of every call:
 * those of the organization steps, 409 organization_changed (another one is open here), 403
 * not_member, 409 paused (GitHub does not confirm the caller's membership now), 403 forbidden (not an
 * administrator), 403 not_lasting (an administrator through GitHub, who may not make anyone else than
 * such a member an administrator), 400 invalid_login, 400 invalid_role, and 503
 * list_not_read: the change was made, and only the list could not be read. After a refusal the page
 * reads the status and the list again. After a change of one's own role it reads the status again.
 */
const { routeSteps } = require('../shared-library/route-step.cjs');

const MEMBERS = '/api/shared-library/members';

/** shared: the shared library (createSharedLibrary), or null when none is configured. */
function registerSharedMemberRoutes(
  app,
  { shared = null, log = message => console.error(message) } = {},
) {
  const step = routeSteps(shared, log);
  const route = (name, work) => app.post(`${MEMBERS}/${name}`, step(work));
  app.get(
    MEMBERS,
    step((body, req) => shared.members.list(req.query.organization)),
  );
  route('find', ({ organization, login }) => shared.members.find({ organization, login }));
  route('add', ({ organization, login, githubId, role }) =>
    shared.members.add({ organization, login, githubId, role }),
  );
  route('invite', ({ organization, login, role }) =>
    shared.members.invite({ organization, login, role }),
  );
  route('revoke', ({ organization, invitation }) =>
    shared.members.revoke({ organization, invitation }),
  );
  route('role', ({ organization, member, role }) =>
    shared.members.setRole({ organization, member, role }),
  );
  route('remove', ({ organization, member }) => shared.members.remove({ organization, member }));
}

module.exports = { registerSharedMemberRoutes };
