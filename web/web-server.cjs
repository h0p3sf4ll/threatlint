'use strict';

const express = require('express');
const http = require('node:http');
const { createAuth } = require('./lib/web-auth.cjs');
const { createProfileWorkers } = require('./lib/profile-workers.cjs');
const { stateDirectory, acquireStateLock } = require('./lib/web-state.cjs');
const { auth0Configuration } = require('./lib/auth0-config.cjs');
const { createAuth0Api } = require('@auth0/auth0-express-api');
const { AuthClient } = require('@auth0/auth0-auth-js');
const { createCompanies } = require('./lib/companies.cjs');
const { createAccessControl, requiredPermission } = require('./lib/rbac.cjs');
const { registerGatewayManagement } = require('./lib/management-gateway.cjs');
const { createAuth0Management } = require('./lib/auth0-management.cjs');
const { createOrganizationService } = require('./lib/organization-service.cjs');
const { createRateLimiter } = require('./lib/gateway/rate-limits.cjs');
const { createLiveSessions } = require('./lib/gateway/live-sessions.cjs');
const { registerMemberRoutes } = require('./lib/gateway/member-routes.cjs');
const { registerAccountRoutes } = require('./lib/gateway/account-routes.cjs');
const { createWorkerProxy } = require('./lib/gateway/worker-proxy.cjs');

// The install's web/ folder: the sign-in pages and the packaged Auth0 SPA SDK are served from here.
const webRoot = __dirname;
// One loopback set for the Workbench: lib/http.cjs guards the local runner with the same three hosts.
const { LOOPBACK_HOSTS: LOOPBACK } = require('./lib/http.cjs');

function webOrigin(value) {
  const url = new URL(value);
  if (
    !['http:', 'https:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== '/'
  )
    throw new Error('Set THREATLINT_WEB_ORIGIN to the externally visible HTTP(S) origin');
  if (url.protocol !== 'https:' && !LOOPBACK.has(url.hostname))
    throw new Error('Public web deployments require an HTTPS origin');
  return url;
}

function createWebApp(options = {}) {
  const origin = webOrigin(
    options.origin || process.env.THREATLINT_WEB_ORIGIN || 'https://app.threatlint.dev',
  );
  const configuration = auth0Configuration(origin, options.auth0);
  const authShutdown = new AbortController();
  const tenantOrigin = `https://${configuration.domain}`;
  const csp = `default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' ws: wss: ${tenantOrigin}; frame-src ${tenantOrigin}; worker-src 'self'; img-src 'self' data:; media-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`;
  // These are official SDK transports. Test injection changes transport, never token validation.
  const sdkFetch = async (url, init = {}) =>
    (options.auth0Fetch || fetch)(url, {
      ...init,
      redirect: 'error',
      signal: AbortSignal.any([
        authShutdown.signal,
        AbortSignal.timeout(10_000),
        ...(init.signal ? [init.signal] : []),
      ]),
    });
  const auth0Router = createAuth0Api({
    domain: configuration.domain,
    clientId: configuration.clientId,
    audience: configuration.audience,
    customFetch: sdkFetch,
  });
  const auth0Client = new AuthClient({
    domain: configuration.domain,
    clientId: configuration.clientId,
    customFetch: sdkFetch,
  });
  const directory = options.directory || stateDirectory();
  const mode = options.mode || process.env.THREATLINT_PROFILE_MODE || 'docker';
  if (mode === 'process' && !LOOPBACK.has(origin.hostname))
    throw new Error('Process profiles are only available for trusted loopback development');
  const release = acquireStateLock(directory);
  let auth, workers, access, companies, organizations;
  try {
    companies = createCompanies({ companies: options.companies, directory });
    auth = createAuth({ directory, sessionTtlMs: options.sessionTtlMs, now: options.now });
    access = createAccessControl({
      directory,
      adminSubjects: options.adminSubjects,
      issuer: `${tenantOrigin}/`,
    });
    const management = createAuth0Management({
      ...(options.auth0Management || {}),
      domain: configuration.domain,
      transport: options.auth0ManagementFetch || options.auth0Fetch || fetch,
      signal: authShutdown.signal,
    });
    organizations = createOrganizationService({
      directory,
      issuer: `${tenantOrigin}/`,
      companies,
      management,
      grantCreator: (identity, company) => access.grantCreator(identity, company),
    });
    workers =
      options.workers ||
      createProfileWorkers({
        directory,
        mode,
        image: process.env.THREATLINT_PROFILE_IMAGE || 'threatlint-profile:local',
        maxWorkers: Number(process.env.THREATLINT_MAX_PROFILES || 8),
        ...(process.env.THREATLINT_PROFILE_NAMESPACE
          ? { namespace: process.env.THREATLINT_PROFILE_NAMESPACE }
          : {}),
      });
  } catch (error) {
    release();
    throw error;
  }
  const secure = origin.protocol === 'https:';
  const app = express();
  app.disable('x-powered-by');
  const server = http.createServer(app);
  server.headersTimeout = 15_000;
  const { limit, admitSignIn } = createRateLimiter();
  let closing = false;
  // Code that may move out of createWebApp reads the flag through this function, never a copy.
  const isClosing = () => closing;
  const {
    activeSession,
    verifiedSession,
    forgetMemberships,
    trackTunnel,
    expireTunnels,
    stopSweep,
    closeTunnels,
  } = createLiveSessions({ auth, companies, organizations, access, isClosing });

  function allowed(req, mutation = false) {
    // Universal Login and logout return by cross-site top-level navigation. The SPA SDK validates callback state.
    const entryNavigation =
      !mutation &&
      req.method === 'GET' &&
      (['/', '/login', '/login.html'].includes(req.path) ||
        /^\/c\/[^/]+\/?(?:login)?$/.test(req.path)) &&
      req.headers['sec-fetch-mode'] === 'navigate' &&
      req.headers['sec-fetch-dest'] === 'document';
    if (
      req.headers.host?.toLowerCase() !== origin.host ||
      (req.headers['sec-fetch-site'] === 'cross-site' && !entryNavigation)
    )
      return false;
    if (req.headers.origin && req.headers.origin !== origin.origin) return false;
    return !mutation || req.headers.origin === origin.origin;
  }
  app.use((req, res, next) => {
    res.set({
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy': csp,
    });
    if (closing)
      return res.status(503).json({ error: 'The Workbench is restarting. Try again shortly.' });
    if (secure) res.set('Strict-Transport-Security', 'max-age=31536000');
    if (!allowed(req, !['GET', 'HEAD', 'OPTIONS'].includes(req.method)))
      return res.status(403).json({ error: 'Use the configured same-origin web app' });
    next();
  });
  app.get('/healthz', (_req, res) => res.json({ status: 'ok' }));
  // Worker lifecycle probes are gateway-internal and are never forwarded from browser requests.
  app.use('/internal', (_req, res) => res.status(404).json({ error: 'Not found' }));
  registerAccountRoutes(app, {
    webRoot,
    configuration,
    companies,
    access,
    auth,
    organizations,
    auth0Router,
    auth0Client,
    admitSignIn,
    limit,
    activeSession,
    verifiedSession,
    expireTunnels,
    forgetMemberships,
    isClosing,
    tenantOrigin,
    secure,
  });
  app.use(async (req, res, next) => {
    try {
      const session = await verifiedSession(req);
      if (!session) {
        if (
          req.path.toLowerCase().startsWith('/api/') ||
          req.headers.accept?.includes('application/json')
        )
          return res
            .set('X-Threatlint-Auth', 'required')
            .status(401)
            .json({ error: 'Sign in to continue' });
        return res.redirect('/login');
      }
      if (req.path.toLowerCase().startsWith('/api/')) {
        const headerProfile = req.headers['x-threatlint-profile'];
        const linkProfile = req.query._profile;
        if (
          (headerProfile !== undefined && headerProfile !== session.user.id) ||
          (linkProfile !== undefined && linkProfile !== session.user.id)
        ) {
          return res.status(409).json({ error: 'Your active profile changed. Reload this page.' });
        }
        if (linkProfile !== undefined) {
          const target = new URL(req.originalUrl, origin);
          target.searchParams.delete('_profile');
          req.workbenchPath = target.pathname + target.search;
        }
        const current = access.permissionsFor(session.user);
        const permission = requiredPermission(req.method, req.path);
        if (!current.permissions[permission])
          return res.status(403).json({
            error: `Your ${current.role} role cannot perform this action`,
            code: 'role_forbidden',
          });
      }
      req.threatlintSession = session;
      next();
    } catch (error) {
      next(error);
    }
  });
  registerMemberRoutes(app, {
    access,
    auth,
    organizations,
    limit,
    expireTunnels,
    forgetMemberships,
    tenantOrigin,
    secure,
  });
  // Organization management routes share their own verified tenant scope, before personal-worker proxying.
  registerGatewayManagement(app, {
    scopeDirectory: req => access.scopeDirectory(req.threatlintSession.user),
    userForRequest: req => req.threatlintSession.user,
    workers,
    integrations: options.integrations || {},
  });
  const { forward, upgrade } = createWorkerProxy({
    workers,
    access,
    verifiedSession,
    trackTunnel,
    allowed,
    origin,
    csp,
  });
  app.use(forward);
  app.use((error, _req, res, _next) => {
    const status =
      Number.isInteger(error.status) && error.status >= 400 && error.status < 600
        ? error.status
        : 500;
    if (Number.isInteger(error.retryAfter) && error.retryAfter > 0 && error.retryAfter <= 3600)
      res.set('Retry-After', String(error.retryAfter));
    const capacity = error.code === 'profile_capacity';
    const organizationFailure = [
      'organization_management_unavailable',
      'organization_operation_unavailable',
    ].includes(error.code);
    res.status(status).json({
      error:
        capacity || organizationFailure
          ? error.message
          : status < 500
            ? status === 413
              ? 'Account request is too large'
              : error.message
            : 'Your Workbench could not start. Ask the administrator to check the profile runtime.',
      ...(capacity || organizationFailure ? { code: error.code } : {}),
    });
  });

  server.on('upgrade', upgrade);

  let closePromise;
  function close() {
    if (closePromise) return closePromise;
    // In this order and synchronously, before anything is awaited: refuse new work, abort Auth0 calls,
    // stop the sweep, then cut every open WebSocket.
    closing = true;
    authShutdown.abort();
    stopSweep();
    closeTunnels();
    closePromise = (async () => {
      try {
        await organizations.close();
        await workers.close();
        if (server.listening) {
          server.closeAllConnections();
          await new Promise(resolve => server.close(resolve));
        }
      } finally {
        release();
      }
    })();
    return closePromise;
  }
  return { app, server, auth, workers, access, organizations, close, origin: origin.origin };
}

if (require.main === module) {
  try {
    const host = process.env.THREATLINT_WEB_HOST || '127.0.0.1';
    if (process.env.THREATLINT_PROFILE_MODE === 'process' && !LOOPBACK.has(host))
      throw new Error('Process mode must bind to loopback');
    const web = createWebApp();
    web.server.listen(Number(process.env.PORT || 3000), host, () =>
      console.log(`Threatlint web app: ${web.origin}`),
    );
    web.server.once('error', error => {
      console.error(error.message);
      web.close().then(() => {
        process.exitCode = 1;
      });
    });
    process.once('SIGINT', () => web.close().then(() => process.exit(0)));
    process.once('SIGTERM', () => web.close().then(() => process.exit(0)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
module.exports = { createWebApp, webOrigin };
