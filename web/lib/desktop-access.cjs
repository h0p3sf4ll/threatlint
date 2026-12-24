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
 *
 * `signedIn()`, when it is there, is a Workbench that requires a sign-in (the desktop app; never `npm
 * start`): while it answers false, nothing is started or changed and no saved credential is used, over
 * HTTP, the socket or MCP. The page's login page is what a person sees of this; here it holds for
 * every other caller too.
 */
const {
  ROLES,
  PERMISSIONS,
  requiredPermission,
  allowedSignedOut,
  viewerText,
} = require('./permissions.cjs');

const MCP_ROUTE = /^\/api\/mcp\/?$/i;
const SCOPE_UNKNOWN =
  'Threatlint cannot tell which organization is open on this computer, so nothing was done. Open Threatlint, check your sign-in to the team library, and try again.';

const SIGN_IN_FIRST = Object.freeze({
  error: 'Sign in to Threatlint first.',
  code: 'sign_in_required',
});

function createDesktopAccess({ organization, scopeKnown = () => true, signedIn = null }) {
  const roleIn = open => (open ? open.role : 'administrator');
  const signedOut = () => signedIn !== null && signedIn() !== true;

  /** Why the person may not do what needs `permission`, as { error, code }, or null when they may. */
  function refusal(permission) {
    if (signedOut()) return permission === 'read' ? null : SIGN_IN_FIRST;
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
    if (signedOut()) return SIGN_IN_FIRST;
    return scopeKnown()
      ? refusal(permission)
      : { error: SCOPE_UNKNOWN, code: 'organization_unknown' };
  }

  /**
   * The same for one request. Signed out, the route decides, not the permission. The MCP route is
   * let through to whoever is signed in: its tools ask toolRefusal() one by one.
   */
  function refusedRequest(req, permission) {
    if (signedOut()) return allowedSignedOut(req.method, req.path) ? null : SIGN_IN_FIRST;
    return MCP_ROUTE.test(req.path) ? null : refusal(permission);
  }

  function middleware(req, res, next) {
    if (!/^\/api(?:\/|$)/i.test(req.path)) return next();
    const permission = requiredPermission(req.method, req.path);
    // What a worker is asked for while it answers this (http.cjs changingRequestCount()).
    req.changes = permission !== 'read';
    const refused = refusedRequest(req, permission);
    return refused ? res.status(403).json(refused) : next();
  }

  /**
   * The answer to GET /api/access. Members are no part of it: who may change those of the open
   * organization is answered with the list (routes/shared-members.cjs). explanation
   * is what the page tells a person who may only view, else null.
   */
  function answer(_req, res) {
    const role = signedOut() ? 'viewer' : roleIn(organization());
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

module.exports = { createDesktopAccess, SCOPE_UNKNOWN, SIGN_IN_FIRST };
