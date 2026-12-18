'use strict';

/**
 * The routes a desktop app session (an Authorization bearer from POST /auth/desktop/session) may reach,
 * as a pure function: its own session, organization discovery, sign-out and a renewed exchange, the
 * organization's members (/api/access) and its report library (/api/library/*). Everything else,
 * above all a path the worker proxy would answer, is refused before a profile worker is acquired.
 * RBAC still decides what the member's role may do on an allowed route.
 */
const ACCOUNT_ROUTES = new Set([
  'GET /auth/session',
  'GET /auth/organizations',
  'POST /auth/organizations',
  'POST /auth/logout',
  'POST /auth/desktop/session',
]);

function desktopRouteAllowed(method, pathname) {
  let verb = String(method || '').toUpperCase();
  if (verb === 'HEAD') verb = 'GET';
  // Express routes accept mixed case and an optional trailing slash by default.
  const path = String(pathname || '')
    .toLowerCase()
    .replace(/\/+$/, '');
  return (
    ACCOUNT_ROUTES.has(`${verb} ${path}`) ||
    path === '/api/access' ||
    path.startsWith('/api/access/') ||
    path.startsWith('/api/library/')
  );
}

/** The answer to a desktop app session on a route it may not reach. */
const DESKTOP_ROUTE_REFUSAL = Object.freeze({
  error: 'The desktop app cannot use this route. Open Threatlint on the web for it.',
  code: 'desktop_route',
});

module.exports = { desktopRouteAllowed, DESKTOP_ROUTE_REFUSAL };
