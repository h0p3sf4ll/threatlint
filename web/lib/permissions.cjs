'use strict';

/**
 * The one table of roles and permissions. The web gateway (rbac.cjs, web-server.cjs) and the desktop
 * (desktop-access.cjs) both ask it, so a person may do the same in both apps. The database decides
 * again on every write.
 *
 * A `read` route never uses a credential: what a viewer sees is what is stored. A GET that calls a
 * service live therefore needs `review`. tests/permission-routes.test.cjs lists every route of the
 * Workbench with its permission and fails for a new one.
 */
const ROLES = Object.freeze(['administrator', 'analyst', 'viewer']);
const PERMISSIONS = Object.freeze({
  administrator: Object.freeze({
    read: true,
    review: true,
    manageFindings: true,
    manageSettings: true,
    manageMembers: true,
  }),
  analyst: Object.freeze({
    read: true,
    review: true,
    manageFindings: true,
    manageSettings: false,
    manageMembers: false,
  }),
  viewer: Object.freeze({
    read: true,
    review: false,
    manageFindings: false,
    manageSettings: false,
    manageMembers: false,
  }),
});

/** GETs that ask a service with a credential: ServiceNow, a model server, source control. */
const LIVE_READS = [
  /^\/api\/scm\/connections(?:\/[^/]+\/(?:repositories|branches))?$/,
  /^\/api\/trackers\/servicenow-avit\/context-values$/,
  /^\/api\/sidekick\/owner$/,
  /^\/api\/lmstudio\/models$/,
];

/** pathname as routeOf answers it. */
const isLiveRead = pathname => LIVE_READS.some(route => route.test(pathname));

/** Writes that concern only the person: their sign-in, choice of organization, preferences, conversations. */
const PERSONAL_WRITES = [
  /^\/api\/shared-library(?:\/|$)/,
  /^\/api\/launch(?:\/|$)/,
  /^\/api\/model-preferences$/,
  /^\/api\/metrics\/preferences$/,
  /^\/api\/ui-preferences$/,
];

const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS'];

/** Express routes accept mixed case and an optional trailing slash by default. */
const routeOf = pathname =>
  String(pathname || '')
    .toLowerCase()
    .replace(/\/+$/, '');

function requiredPermission(method, pathname) {
  const verb = String(method || '').toUpperCase();
  pathname = routeOf(pathname);
  // A personal sign-in, so that reviews can read keys; the setup is the company's.
  if (pathname === '/api/aws/login') return 'review';
  if (pathname.startsWith('/api/aws/')) return 'manageSettings';
  if (SAFE_METHODS.includes(verb)) return isLiveRead(pathname) ? 'review' : 'read';
  if (
    pathname.startsWith('/api/access/') ||
    pathname.startsWith('/api/shared-library/members/') ||
    pathname.startsWith('/api/shared-library/github-access/') ||
    pathname === '/api/shared-library/organizations/delete'
  )
    return 'manageMembers';
  if (PERSONAL_WRITES.some(route => route.test(pathname))) return 'read';
  if (verb === 'DELETE' && /^\/api\/conversations\/[^/]+$/.test(pathname)) return 'read';
  // Saving, testing, deleting and importing connections, and choosing a provider's default, change the
  // organization's settings. Each route outside the first pattern is pinned by name, so a new one never
  // falls through to review. Activating a saved source (/connections/:id/activate) is not among them: a
  // member starts it in their own session, and only a derived short-lived token or the row's own token
  // leaves the gateway, never a password or private key.
  if (
    /^\/api\/management\/connections(?:\/[^/]+)?(?:\/test)?\/?$/.test(pathname) ||
    pathname === '/api/management/connections/connect' ||
    /^\/api\/management\/connections\/[^/]+\/default$/.test(pathname) ||
    /^\/api\/management\/connections\/import\/[^/]+$/.test(pathname) ||
    /^\/api\/(?:servicenow|semgrep)\/settings(?:\/|$)/.test(pathname) ||
    /^\/api\/issue-trackers\/[^/]+\/settings(?:\/|$)/.test(pathname) ||
    /^\/api\/scanners\/[^/]+\/settings(?:\/|$)/.test(pathname)
  )
    return 'manageSettings';
  // A query over stored facts. It never uses a credential or writes anything.
  if (verb === 'POST' && pathname === '/api/metrics/query') return 'read';
  if (pathname.startsWith('/api/management/findings')) return 'manageFindings';
  // Everything else starts or changes work, each analyst's own source sessions and Codex sign-in included.
  return 'review';
}

/**
 * Whether a request is answered while nobody is signed in to a Workbench that requires it
 * (desktop-access.cjs): every read of what is stored, so that the page loads under its login page,
 * and the writes that concern only the person, their sign-in among them. A company's setup link too:
 * it may come before the first sign-in, and the person confirms it in the app. Nothing here starts or
 * changes work, or uses a saved credential: a live read waits for the sign-in.
 */
function allowedSignedOut(method, pathname) {
  const verb = String(method || '').toUpperCase();
  pathname = routeOf(pathname);
  if (SAFE_METHODS.includes(verb)) return !isLiveRead(pathname);
  if (PERSONAL_WRITES.some(route => route.test(pathname))) return true;
  return verb === 'POST' && ['/api/metrics/query', '/api/aws/setup'].includes(pathname);
}

/** What a viewer of the organization `name` is told: the one wording for every answer and page. */
const viewerText = name =>
  `You are a viewer in ${name}: you can look at everything, but not start or change anything. Ask an administrator of ${name} if you need to.`;

module.exports = { ROLES, PERMISSIONS, requiredPermission, allowedSignedOut, viewerText };
