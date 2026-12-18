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
const { createMailer } = require('./lib/mailer.cjs');
const { createInvitationService } = require('./lib/invitation-service.cjs');
const { createRateLimiter } = require('./lib/gateway/rate-limits.cjs');
const { createLiveSessions } = require('./lib/gateway/live-sessions.cjs');
const { registerMemberRoutes } = require('./lib/gateway/member-routes.cjs');
const { registerAccountRoutes } = require('./lib/gateway/account-routes.cjs');
const { supabaseUsersConfig, createSupabaseUsers } = require('./lib/supabase-users.cjs');
const { createSupabaseDirectory } = require('./lib/supabase-directory.cjs');
const { createWorkerProxy } = require('./lib/gateway/worker-proxy.cjs');
const { webOrigin, originAllowed } = require('./lib/gateway/origin-policy.cjs');
const { registerLibraryRoutes } = require('./lib/gateway/library-routes.cjs');
const { createLibrarySync } = require('./lib/gateway/library-sync.cjs');
const { createFileReportLibrary } = require('./lib/data/report-library-file.cjs');
const { createPgReportLibrary } = require('./lib/data/report-library-pg.cjs');
const { createDatabase, untilDatabaseReady } = require('./lib/data/database.cjs');
const {
  loadDocumentSnapshot,
  createPgDocuments,
  unsavedReport,
} = require('./lib/data/documents.cjs');
// One loopback set for the Workbench: lib/http.cjs guards the local runner with the same three hosts.
const { LOOPBACK_HOSTS } = require('./lib/http.cjs');

// The install's web/ folder: the sign-in pages and the packaged Auth0 SPA SDK are served from here.
const webRoot = __dirname;

function createWebApp(options = {}) {
  const origin = webOrigin(
    options.origin || process.env.THREATLINT_WEB_ORIGIN || 'https://app.threatlint.dev',
  );
  const configuration = auth0Configuration(origin, options.auth0);
  // GitHub sign-ins get a Supabase Auth user (lib/supabase-users.cjs) when the gateway holds
  // the team library's secret key. options.supabaseUsers replaces the environment's settings; false is off.
  const supabaseProject =
    options.supabaseUsers === undefined ? supabaseUsersConfig() : options.supabaseUsers || null;
  const authShutdown = new AbortController();
  // The same project also records the gateway's organizations and member changes
  // (lib/supabase-directory.cjs). options.supabaseDirectory === false turns only that off (tests).
  const supabaseDirectory =
    supabaseProject && options.supabaseDirectory !== false
      ? createSupabaseDirectory({
          ...supabaseProject,
          fetchImpl: options.supabaseFetch || fetch,
          signal: authShutdown.signal,
        })
      : null;
  // Operator messages: options.log, else standard error.
  const log = typeof options.log === 'function' ? options.log : line => console.error(line);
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
  // main() takes the state lock before it prepares the database and passes its release function here.
  if (options.stateLock !== undefined && typeof options.stateLock !== 'function')
    throw new TypeError('stateLock must be the release function acquireStateLock returned');
  if (
    options.changeSaveMs !== undefined &&
    (!Number.isSafeInteger(options.changeSaveMs) || options.changeSaveMs < 0)
  )
    throw new TypeError('changeSaveMs must be whole milliseconds');
  const release = options.stateLock || acquireStateLock(directory);
  let auth, workers, access, companies, organizations, invitations, librarySync;
  // The gateway's PostgreSQL database (web/lib/data/database.cjs), when main() or a test gives one.
  const database = options.database || null;
  // The gateway's JSON document stores: files under `directory` unless a documents adapter is given.
  const documents = options.documents;
  // How long a sign-out, a role change or a member removal waits for the database to save it.
  const changeSaveMs = options.changeSaveMs ?? 5000;
  /**
   * Resolves (to null) once every gateway record change made so far is saved: at once with files,
   * where each change is written before the request goes on. With a documents adapter that saves
   * behind the request (PostgreSQL), it waits for the save at most changeSaveMs, retrying a failed one,
   * and otherwise rejects with a 503 (code database_unavailable) whose message is inEffect, the change
   * that already applies on this gateway, followed by what that means. The save goes on in the
   * background either way, and a revocation stays in effect in memory.
   *
   * With { signOut: true } it resolves to that message instead of rejecting: a sign-out is done in the
   * browser the moment the cookie goes, and the browser must then end the identity provider's session
   * too, which it does only after a successful answer. A 503 would leave that session signed in on a
   * shared computer, a worse outcome than a sign-out a restart could undo.
   */
  async function saved(inEffect, { signOut = false } = {}) {
    if (typeof documents?.flush !== 'function') return null;
    try {
      await documents.flush({ retryForMs: changeSaveMs });
      return null;
    } catch (cause) {
      const message = `${inEffect} The database has not confirmed it yet: the gateway keeps saving it, and if the gateway restarts before it is saved, the change is undone. Check again in a few seconds.`;
      if (signOut) return message;
      throw Object.assign(new Error(message, { cause }), {
        status: 503,
        code: 'database_unavailable',
        retryAfter: 5,
      });
    }
  }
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
      recordOrganization: supabaseDirectory
        ? (identity, company) =>
            supabaseDirectory.recordOrganization({
              ...company,
              source: 'created',
              creator: identity,
            })
        : null,
      documents,
    });
    // Invitation email (lib/mailer.cjs): null, so no invitation can be sent, until THREATLINT_MAIL_*
    // or options.mail configures it. Tests inject the provider's transport, never its checks.
    const mailer = createMailer({
      ...(options.mail || {}),
      transport: options.mailFetch || fetch,
      signal: authShutdown.signal,
    });
    invitations = createInvitationService({
      directory,
      issuer: `${tenantOrigin}/`,
      origin: origin.origin,
      companies,
      management,
      mailer,
      access,
      // Records every invitation and status change in the team library's Supabase project.
      supabaseDirectory,
      ...(typeof options.log === 'function' ? { log: options.log } : {}),
      // A new member's role is saved before Auth0 makes them a member, so a restart never loses it,
      // and an invitation is saved before its email is sent, so a restart never breaks a sent link.
      saved: notSaved =>
        saved('').catch(error => {
          throw Object.assign(
            new Error(
              notSaved ||
                'The member was not added: the database did not confirm their role in time. Try again in a few seconds.',
              { cause: error },
            ),
            { status: 503, code: 'database_unavailable', retryAfter: 5 },
          );
        }),
      documents,
      ...(options.now ? { now: options.now } : {}),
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
    // A member removed from their company publishes nothing more: neither through Threatlint's member
    // list nor through Auth0 alone. A background sync (periodic or before retirement) has no request,
    // so mayPublish (live-sessions.cjs, created below) asks the company and membership checks a request
    // passes, and revokes the sessions of a member who lost the organization.
    canPublish: async user => {
      try {
        access.permissionsFor(user);
      } catch {
        return false;
      }
      return mayPublish(user);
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
    mayPublish,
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
    invitations,
    auth0Router,
    auth0Client,
    admitSignIn,
    limit,
    activeSession,
    verifiedSession,
    expireTunnels,
    forgetMemberships,
    isClosing,
    saved,
    tenantOrigin,
    secure,
    supabaseUsers:
      supabaseProject &&
      createSupabaseUsers({
        ...supabaseProject,
        fetchImpl: options.supabaseFetch || fetch,
        signal: authShutdown.signal,
      }),
    ...(typeof options.log === 'function' ? { log: options.log } : {}),
    // Tests shorten an anonymous workspace's lifetime or lower the cap; production keeps 24 h and 100.
    ...(options.anonymous ? { anonymous: options.anonymous } : {}),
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
    invitations,
    workers,
    limit,
    expireTunnels,
    forgetMemberships,
    saved,
    tenantOrigin,
    secure,
    supabaseDirectory,
    companies,
    ...(typeof options.log === 'function' ? { log: options.log } : {}),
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
    // These 5xx errors carry a message written for the person who made the request.
    const explained =
      error.code === 'profile_capacity' ||
      error.code === 'anonymous_capacity' ||
      error.code === 'organization_management_unavailable' ||
      error.code === 'organization_operation_unavailable' ||
      // The team library's Supabase project did not record a new member (member-routes.cjs).
      error.code === 'directory_unavailable' ||
      // The invitation email provider refused or could not be reached (lib/mailer.cjs).
      error.code === 'invitation_email_unavailable' ||
      error.code === 'invitation_capacity' ||
      // The gateway's records could not be saved (lib/data/documents.cjs, saved() above).
      (error.code === 'database_unavailable' && status === 503);
    res.status(status).json({
      error: explained
        ? error.message
        : status < 500
          ? status === 413
            ? 'Account request is too large'
            : error.message
          : 'Your Workbench could not start. Ask the administrator to check the profile runtime.',
      ...(explained ? { code: error.code } : {}),
    });
  });

  server.on('upgrade', upgrade);

  let closePromise;
  function close() {
    if (closePromise) return closePromise;
    // In this order and synchronously, before anything is awaited: refuse new work, abort Auth0 and
    // Supabase calls, stop the sweep and the directory backfill, then cut every open WebSocket.
    closing = true;
    authShutdown.abort();
    stopSweep();
    clearInterval(backfillTimer);
    closeTunnels();
    // Then in this order, each step even when an earlier one rejected; the lock is released last and
    // close() rejects with the first error. Unsaved gateway documents are retried until 75 s after
    // close() began (options.shutdownFlushMs), however the database behaves; what is still unsaved then
    // is reported at once (through options.log), before the database connections close, and closing
    // them waits at most 10 s more: all inside the unit's 90 s TimeoutStopSec, so the report is never
    // lost to a SIGKILL.
    const flushWindow = Number.isSafeInteger(options.shutdownFlushMs)
      ? Math.max(0, options.shutdownFlushMs)
      : 75_000;
    const flushBy = Date.now() + flushWindow;
    const databaseCloseMs = 10_000;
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
      // Every gateway document write reaches the database before its connections end, or close()
      // reports which documents were not saved and rejects with error.reported set.
      async () => {
        try {
          await documents?.flush?.({ retryForMs: Math.max(0, flushBy - Date.now()) });
        } catch (error) {
          const unsaved = unsavedReport(documents, error);
          if (unsaved) log(unsaved);
          throw Object.assign(error, { reported: !!unsaved });
        }
      },
      async () => {
        if (!database) return;
        let timer;
        const closed = await Promise.race([
          database.close().then(() => true),
          new Promise(resolve => {
            // Not unref'd: shutdown awaits this bound, so a hung close is reported before exiting.
            timer = setTimeout(() => resolve(false), databaseCloseMs);
          }),
        ]).finally(() => clearTimeout(timer));
        if (!closed)
          log(
            `The database connections did not close within ${databaseCloseMs / 1000} s; stopping anyway.`,
          );
      },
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
  // Seeded, discovered and earlier-created organizations are recorded in the directory now and every
  // hour; a renamed one is recorded again. Each run logs its own failures, without names.
  let backfillTimer = null;
  if (supabaseDirectory) {
    const backfill = () =>
      supabaseDirectory
        .backfill(companies, { log })
        .catch(error =>
          log(
            `Supabase directory: the organizations could not be read for recording (${error?.reason || 'error'}); tried again within the hour.`,
          ),
        );
    backfill();
    backfillTimer = setInterval(backfill, 60 * 60_000).unref();
  }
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
 * How long a start waits for a database that is not reachable yet: THREATLINT_DATABASE_WAIT_SECONDS,
 * 0 to 3600, default 300.
 */
function databaseWaitMs(value) {
  if (value === undefined || value === '') return 300_000;
  if (!/^\d{1,4}$/.test(value) || Number(value) > 3600)
    throw new Error(
      'THREATLINT_DATABASE_WAIT_SECONDS must be a whole number of seconds from 0 to 3600',
    );
  return Number(value) * 1000;
}

/**
 * Connects to the gateway database, takes the one-gateway-per-database lock, applies the schema
 * migrations and loads the gateway documents (importing JSON files under root that are new or changed
 * since their import). A database that is not reachable yet, or still locked by a gateway that just
 * stopped, is waited for with backoff for up to waitMs; any other failure ends the start at once. Each
 * attempt's pool is closed again when it fails. onSuperseded is called if this gateway later loses its
 * database lock to another gateway (database.cjs).
 */
async function prepareDatabase(url, root, { waitMs = 300_000, signal, onSuperseded } = {}) {
  try {
    return await untilDatabaseReady(
      async () => {
        const database = createDatabase({ url, onSuperseded });
        try {
          // The lock comes first, so a second gateway on this database migrates and imports nothing.
          await database.lockGateway();
          await database.migrate();
          const snapshot = await loadDocumentSnapshot(database, { root });
          return { database, documents: createPgDocuments({ db: database, root, snapshot }) };
        } catch (error) {
          await database.close().catch(() => {});
          throw error;
        }
      },
      { waitMs, signal },
    );
  } catch (error) {
    if (signal?.aborted) throw error;
    const waited =
      error.attempts > 1
        ? ` (still failing after ${error.attempts} attempts in ${Math.round(error.waitedMs / 1000)} s)`
        : '';
    throw new Error(`The PostgreSQL database could not be prepared: ${error.message}${waited}`, {
      cause: error,
    });
  }
}

/**
 * The operator message when close() failed (the process then exits with status 1); null when close()
 * already reported it (the NOT SAVED report of unsaved gateway records).
 */
function shutdownFailure(error) {
  return error?.reported ? null : `The gateway did not stop cleanly: ${error?.message || error}`;
}

async function main() {
  const host = process.env.THREATLINT_WEB_HOST || '127.0.0.1';
  if (process.env.THREATLINT_PROFILE_MODE === 'process' && !LOOPBACK_HOSTS.has(host))
    throw new Error('Process mode must bind to loopback');
  const url = process.env.THREATLINT_DATABASE_URL;
  // Only this process holds the credential: no program the gateway starts (the Docker CLI) inherits it.
  delete process.env.THREATLINT_DATABASE_URL;
  const waitMs = url ? databaseWaitMs(process.env.THREATLINT_DATABASE_WAIT_SECONDS) : 0;
  const directory = stateDirectory();
  // The state lock comes first: nothing is imported from a directory another gateway is serving.
  const releaseState = acquireStateLock(directory);
  const starting = new AbortController();
  let web = null,
    prepared = {},
    exitCode = 0;
  // A stop (code 0) or a superseded gateway (code 1, so that systemd starts it again from a fresh
  // snapshot). A stop while the database is awaited ends the wait; the start then cleans up and exits.
  const stop = code => {
    exitCode = Math.max(exitCode, code);
    if (!web) return starting.abort();
    web.close().then(
      () => process.exit(exitCode),
      error => {
        const failure = shutdownFailure(error);
        if (failure) console.error(failure);
        process.exit(1);
      },
    );
  };
  const onSignal = () => stop(0);
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  // database.cjs has logged why; the gateway refuses every change from then on.
  const onSuperseded = () => stop(1);
  try {
    if (url)
      prepared = await prepareDatabase(url, directory, {
        waitMs,
        signal: starting.signal,
        onSuperseded,
      });
    // A stop that came while the last attempt was still succeeding.
    starting.signal.throwIfAborted();
    web = createWebApp({ directory, stateLock: releaseState, ...prepared });
  } catch (error) {
    await prepared.database?.close().catch(() => {});
    releaseState();
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    if (!starting.signal.aborted) throw error;
    console.error('Stopped before the gateway started.');
    process.exit(exitCode);
  }
  web.server.listen(Number(process.env.PORT || 3000), host, () =>
    console.log(`Threatlint web app: ${web.origin}`),
  );
  web.server.once('error', error => {
    console.error(error.message);
    web
      .close()
      .catch(closeError => {
        const failure = shutdownFailure(closeError);
        if (failure) console.error(failure);
      })
      .finally(() => {
        process.exitCode = 1;
      });
  });
}

if (require.main === module) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
module.exports = { createWebApp, webOrigin };
