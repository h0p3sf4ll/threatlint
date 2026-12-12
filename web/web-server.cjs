'use strict';

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('./lib/program-search.cjs');

const express = require('express');
const http = require('node:http');
const path = require('node:path');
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
const { webOrigin, originAllowed } = require('./lib/gateway/origin-policy.cjs');
const { registerLibraryRoutes } = require('./lib/gateway/library-routes.cjs');
const { createLibrarySync } = require('./lib/gateway/library-sync.cjs');
const { createFileReportLibrary } = require('./lib/data/report-library-file.cjs');
const { createPgReportLibrary } = require('./lib/data/report-library-pg.cjs');
const { createDatabase } = require('./lib/data/database.cjs');
const { loadDocumentSnapshot, createPgDocuments } = require('./lib/data/documents.cjs');
// One loopback set for the Workbench: lib/http.cjs guards the local runner with the same three hosts.
const { LOOPBACK_HOSTS } = require('./lib/http.cjs');

// The install's web/ folder: the sign-in pages and the packaged Auth0 SPA SDK are served from here.
const webRoot = __dirname;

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
  if (mode === 'process' && !LOOPBACK_HOSTS.has(origin.hostname))
    throw new Error('Process profiles are only available for trusted loopback development');
  const release = acquireStateLock(directory);
  let auth, workers, access, companies, organizations, librarySync;
  // The gateway's PostgreSQL database (web/lib/data/database.cjs), when main() or a test gives one.
  const database = options.database || null;
  // The gateway's JSON document stores: files under `directory` unless a documents adapter is given.
  const documents = options.documents;
  try {
    companies = createCompanies({ companies: options.companies, directory, documents });
    auth = createAuth({
      directory,
      sessionTtlMs: options.sessionTtlMs,
      now: options.now,
      documents,
    });
    access = createAccessControl({
      directory,
      adminSubjects: options.adminSubjects,
      issuer: `${tenantOrigin}/`,
      documents,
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
      documents,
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
        // An idle worker's new reports reach the shared library before it stops.
        beforeRetire: (user, worker) => librarySync?.beforeRetire(user, worker),
      });
  } catch (error) {
    release();
    throw error;
  }
  // The shared report library: PostgreSQL with a database, else files under the state directory.
  const library =
    options.library ||
    (database
      ? createPgReportLibrary({ db: database })
      : createFileReportLibrary({ directory: path.join(directory, 'library') }));
  librarySync = createLibrarySync({
    library,
    workers,
    // A member removed from their company publishes nothing more.
    canPublish: user => {
      try {
        access.permissionsFor(user);
        return true;
      } catch {
        return false;
      }
    },
    ...(options.librarySync || {}),
  });
  const secure = origin.protocol === 'https:';
  // The gateway's own security headers. The first middleware sets them on every reply, and the worker
  // proxy writes them over a worker's, so the gateway's value always wins.
  const securityHeaders = Object.freeze({
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': csp,
  });
  const transportSecurity = Object.freeze(
    secure ? { 'Strict-Transport-Security': 'max-age=31536000' } : {},
  );
  const app = express();
  app.disable('x-powered-by');
  const server = http.createServer(app);
  server.headersTimeout = 15_000;
  const { limit, admitSignIn } = createRateLimiter();
  let closing = false;
  // live-sessions.cjs and account-routes.cjs read the flag through this function, never a copy.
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

  const allowed = (req, mutation) => originAllowed(origin, req, mutation);
  app.use((req, res, next) => {
    res.set(securityHeaders);
    if (closing)
      return res.status(503).json({ error: 'The Workbench is restarting. Try again shortly.' });
    res.set(transportSecurity);
    if (!allowed(req, !['GET', 'HEAD', 'OPTIONS'].includes(req.method)))
      return res.status(403).json({ error: 'Use the configured same-origin web app' });
    next();
  });
  app.get('/healthz', (_req, res) => {
    if (!database) return res.json({ status: 'ok' });
    // Public and unauthenticated: states only, never an error message or address.
    database.healthy().then(up => {
      const saving = documents?.status?.().failures > 0 ? 'retrying' : 'ok';
      const ok = up && saving === 'ok';
      res.status(ok ? 200 : 503).json({
        status: ok ? 'ok' : 'degraded',
        database: up ? 'ok' : 'unavailable',
        documents: saving,
      });
    });
  });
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
    documents,
  });
  // The company-shared report library, served by the gateway; the worker's own library is never reached.
  registerLibraryRoutes(app, { library, sync: librarySync, access });
  const { forward, upgrade } = createWorkerProxy({
    workers,
    access,
    verifiedSession,
    trackTunnel,
    allowed,
    origin,
    securityHeaders: { ...securityHeaders, ...transportSecurity },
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
    // Then in this order, each step even when an earlier one rejected; the lock is released last and
    // close() rejects with the first error.
    const steps = [
      () => organizations.close(),
      () => librarySync.close(),
      () => workers.close(),
      async () => {
        if (server.listening) {
          server.closeAllConnections();
          await new Promise(resolve => server.close(resolve));
        }
      },
      // Every gateway document write reaches the database before its connections end.
      () => documents?.flush?.(),
      () => database?.close(),
    ];
    closePromise = (async () => {
      const failures = [];
      for (const step of steps) {
        try {
          await step();
        } catch (error) {
          failures.push(error);
        }
      }
      release();
      if (failures.length) throw failures[0];
    })();
    return closePromise;
  }
  librarySync.start();
  return {
    app,
    server,
    auth,
    workers,
    access,
    organizations,
    library,
    librarySync,
    close,
    origin: origin.origin,
  };
}

/**
 * Connects to the gateway database, applies the schema migrations and loads the gateway documents
 * (importing existing JSON files under root on first use). The pool is closed again on failure.
 */
async function prepareDatabase(url, root) {
  const database = createDatabase({ url });
  try {
    await database.migrate();
    const snapshot = await loadDocumentSnapshot(database, { root });
    return { database, documents: createPgDocuments({ db: database, root, snapshot }) };
  } catch (error) {
    await database.close().catch(() => {});
    throw new Error(`The PostgreSQL database could not be prepared: ${error.message}`, {
      cause: error,
    });
  }
}

async function main() {
  const host = process.env.THREATLINT_WEB_HOST || '127.0.0.1';
  if (process.env.THREATLINT_PROFILE_MODE === 'process' && !LOOPBACK_HOSTS.has(host))
    throw new Error('Process mode must bind to loopback');
  const url = process.env.THREATLINT_DATABASE_URL;
  // Only this process holds the credential: no program the gateway starts (the Docker CLI) inherits it.
  delete process.env.THREATLINT_DATABASE_URL;
  const directory = stateDirectory();
  const prepared = url ? await prepareDatabase(url, directory) : {};
  let web;
  try {
    web = createWebApp({ directory, ...prepared });
  } catch (error) {
    await prepared.database?.close().catch(() => {});
    throw error;
  }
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
}

if (require.main === module) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
module.exports = { createWebApp, webOrigin };
