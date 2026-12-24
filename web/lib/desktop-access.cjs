'use strict';

/**
 * What the person may do on the desktop: their role in the open organization, from the one permission
 * table (permissions.cjs), on every /api request and WebSocket action. With no organization open they
 * are the administrator of their own work.
 *
 * In a worker of the web gateway no organization is ever open here: the gateway has decided before a
 * request arrives (rbac.cjs), and this refuses nothing, so the two never answer differently.
 *
 * An MCP client sends every request to one route, so that route lets each through and every tool asks
 * toolRefusal() for the permission it takes (mcp.cjs): a viewer's tools read, and start nothing.
 *
 * `organization()` is the open one, { name, role }, or null (lib/shared-library/index.cjs
 * openOrganization()). `scopeKnown()` is false while that null may be wrong.
 */
const { ROLES, PERMISSIONS, requiredPermission, viewerText } = require('./permissions.cjs');

const MCP_ROUTE = /^\/api\/mcp\/?$/i;
const SCOPE_UNKNOWN =
  'Threatlint cannot tell which organization is open on this computer, so nothing was done. Open Threatlint, check your sign-in to the team library, and try again.';

function createDesktopAccess({ organization, scopeKnown = () => true }) {
  const roleIn = open => (open ? open.role : 'administrator');

  /** Why the person may not do what needs `permission`, as { error, code }, or null when they may. */
  function refusal(permission) {
    const open = organization();
    const role = roleIn(open);
    if (PERMISSIONS[role]?.[permission] === true) return null;
    return {
      error:
        role === 'analyst'
          ? `Only an administrator of ${open.name} can do this.`
          : viewerText(open.name),
      code: 'role_forbidden',
    };
  }

  /**
   * The same for a tool of an MCP client. The client sees no page that says whose work is shown, so
   * while that is not known it gets nothing, instead of the person's own work.
   */
  function toolRefusal(permission) {
    return scopeKnown()
      ? refusal(permission)
      : { error: SCOPE_UNKNOWN, code: 'organization_unknown' };
  }

  function middleware(req, res, next) {
    if (!/^\/api(?:\/|$)/i.test(req.path)) return next();
    const permission = requiredPermission(req.method, req.path);
    // What a worker is asked for while it answers this (http.cjs changingRequestCount()).
    req.changes = permission !== 'read';
    const refused = MCP_ROUTE.test(req.path) ? null : refusal(permission);
    return refused ? res.status(403).json(refused) : next();
  }

  /**
   * The answer to GET /api/access. Members are no part of it: who may change those of the open
   * organization is answered with the list (routes/shared-members.cjs). explanation
   * is what the page tells a person who may only view, else null.
   */
  function answer(_req, res) {
    const role = roleIn(organization());
    res.json({
      role,
      permissions: { ...PERMISSIONS[role], manageMembers: false },
      roles: ROLES,
      members: [],
      explanation: refusal('review')?.error ?? null,
      local: true,
    });
  }

  return { refusal, toolRefusal, middleware, answer };
}

module.exports = { createDesktopAccess, SCOPE_UNKNOWN };
