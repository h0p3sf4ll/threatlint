'use strict';

/**
 * Threatlint Workbench runner. The browser and the Electron app both call createWorkbench();
 * routes live in lib/routes, the WebSocket protocol in lib/socket.cjs.
 */

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('./lib/program-search.cjs');

const express = require('express');
const http = require('node:http');
const path = require('node:path');
// Express 5 (send@1) applies dotfiles 'ignore' to the whole absolute path; these files are fixed paths
// inside the install, which may itself sit under a dot directory (for example ~/.local).
const SEND_FILE = { dotfiles: 'allow' };
const { createStore } = require('./lib/store.cjs');
const { createSourceManagers } = require('./lib/scm.cjs');
const { createRuntimeScanner } = require('./lib/runtime.cjs');
const { createDashboardStore } = require('./lib/metrics.cjs');
const { createTrackerMetrics } = require('./lib/tracker-metrics.cjs');
const { createAvitAggregateStore } = require('./lib/avit-aggregate-store.cjs');
const { createReportWriter } = require('./lib/report-writer.cjs');
const { createPipeline, buildUserMessage, validateAttachment } = require('./lib/pipeline.cjs');
const { createConversations } = require('./lib/chat.cjs');
const { attachSocket } = require('./lib/socket.cjs');
const {
  securityHeaders,
  localRequest,
  activeRequestCount,
  changingRequestCount,
  handle,
} = require('./lib/http.cjs');
const { registerWorkspaceRoutes } = require('./lib/routes/workspace.cjs');
const { registerModelPreferenceRoutes } = require('./lib/routes/model-preferences.cjs');
const { registerOrganizationModelRoutes } = require('./lib/routes/organization-model.cjs');
const { registerUiPreferenceRoutes } = require('./lib/routes/ui-preferences.cjs');
const { registerSourceRoutes } = require('./lib/routes/sources.cjs');
const { registerRuntimeRoutes, createRuntimeHistory } = require('./lib/routes/runtime.cjs');
const { registerInsightRoutes } = require('./lib/routes/insights.cjs');
const {
  registerMetricsRoutes,
  registerOrganizationMetricsRoutes,
} = require('./lib/routes/metrics.cjs');
const { prepareProcess } = require('./lib/system-env.cjs');
const { createAvitBatch } = require('./lib/avit-batch.cjs');
const { createAvitRuns } = require('./lib/avit-runs.cjs');
const { createReviewSlots, createUpdateLane } = require('./lib/concurrency.cjs');
const { createClaims } = require('./lib/review-claims.cjs');
const { createManualWrites } = require('./lib/manual-writes.cjs');
const { createReviewSetRegistry } = require('./lib/review-set-registry.cjs');
const { createScannerRuns } = require('./lib/scanner-runs.cjs');
const { registerTriageRoutes } = require('./lib/routes/triage.cjs');
const { registerSidekickRoutes } = require('./lib/routes/sidekick.cjs');
const { registerScanImportRoutes, scanImportBodyParsers } = require('./lib/routes/scan-import.cjs');
const { createOrganizationModel } = require('./lib/organization-model.cjs');
const { createScanImports } = require('./lib/scan-import/jobs.cjs');
const { createDesignInputs } = require('./lib/design-inputs.cjs');
const {
  registerDesignInputRoutes,
  designInputBodyParsers,
} = require('./lib/routes/design-inputs.cjs');
const { createScannerBatch } = require('./lib/scanner-batch.cjs');
const { registerScannerRoutes } = require('./lib/routes/scanners.cjs');
const { registerManagementRoutes } = require('./lib/routes/management.cjs');
const {
  registerOrganizationIntegrationRoutes,
} = require('./lib/routes/organization-integrations.cjs');
const { createSavedSourceActivator, pickActivation } = require('./lib/saved-sources.cjs');
const { activationInput, activationAuth } = require('./lib/connection-activation.cjs');
const {
  scmHandoff,
  azureOrganizations,
  handoffFor,
  heldRows,
  acceptHandoff,
  NO_HANDOFF,
} = require('./lib/scm-handoff.cjs');
const { privateHostsAllowed } = require('./lib/pinned-https.cjs');
const { sealSecretsAtStart } = require('./lib/seal-at-start.cjs');
const { createSecurityScanner } = require('./lib/security-scanner.cjs');
const { registerSecurityScannerRoutes } = require('./lib/routes/security-scanner.cjs');
const { ingestionFromScan } = require('./lib/finding-intelligence.cjs');
const { createScopedIntelligence } = require('./lib/scoped-intelligence.cjs');
const { createScopedRuntime } = require('./lib/scoped-runtime.cjs');
const { createWorkScope } = require('./lib/work-scope.cjs');
const { createDesktopAccess } = require('./lib/desktop-access.cjs');
const { registerFindingIntelligenceRoutes } = require('./lib/routes/finding-intelligence.cjs');
const { createLocalReportLibrary } = require('./lib/report-library.cjs');
const {
  registerLibraryRoutes,
  registerInternalLibraryRoutes,
} = require('./lib/routes/library.cjs');
const { sharedLibraryConfig } = require('./lib/shared-library/config.cjs');
const { pauseStoredGitHubSession } = require('./lib/shared-library/session-file.cjs');
const { registerSharedLibraryRoutes } = require('./lib/routes/shared-library.cjs');
const { registerSharedOrganizationRoutes } = require('./lib/routes/shared-organizations.cjs');
const { registerSharedMemberRoutes } = require('./lib/routes/shared-members.cjs');
const { registerSharedGithubAccessRoutes } = require('./lib/routes/shared-github-access.cjs');
const { registerOrganizationDecisionRoutes } = require('./lib/routes/organization-decisions.cjs');
const { registerWorkingCopyRoutes } = require('./lib/routes/working-copies.cjs');
const { createWorkingCopies, copyIn } = require('./lib/working-copies.cjs');
const { registerGitHubSignInRoutes } = require('./lib/routes/github-sign-in.cjs');
const { sayOpenFolders, secretFolder } = require('./lib/private-folder.cjs');
const { threatlintHome } = require('./lib/secret-box.cjs');
const {
  createLaunchGuard,
  announceLaunchLinks,
  stopOnSignals,
  LAUNCH_TOKEN_HEADER,
  TOKEN_USED,
} = require('./lib/launch-secret.cjs');
const { createMcpAccess, workbenchFolder } = require('./lib/mcp-access.cjs');

const BODY_LIMIT = '7mb';
const DEFAULT_PORT = 3000;

function defaultStorageDir() {
  if (process.env.NODE_TEST_CONTEXT) return null;
  return workbenchFolder();
}

function buildInfo() {
  try {
    const stamped = JSON.parse(process.env.THREATLINT_BUILD_INFO || 'null');
    if (stamped) return stamped;
  } catch {
    /* fall through to live source */
  }
  return { fingerprint: 'source', commit: 'live', version: require('./package.json').version };
}

/**
 * options: storageDir, sourceManagers, runtimeScanner (test seams),
 * launchSecret (the desktop's per-launch secret, lib/launch-secret.cjs: every API request, every
 * request that is not a GET or HEAD and every WebSocket upgrade must carry it; without one nothing
 * changes until enableLaunchTokens(), which `npm start` calls),
 * requireSignIn (the desktop app: nothing is started or changed while nobody is signed in to the team
 * library, lib/desktop-access.cjs; off by default, so `npm start` and a profile worker work without),
 * claims and updateLane (test seams: the record claims and update lane every set and every manual write share),
 * runProvider (replaces model calls for reviews and conversations in tests/recordings),
 * integrations ({ semgrepVersion, fetchImpl, readParameters, semgrepToken, threatlintCli, convertToPdf } for external I/O;
 * scmCredentials replaces the source-control hand-off of CLI runs, managedSources the saved source rows).
 */
function createWorkbench(options = {}) {
  // OS certificate store and the user's PATH, so gateways behind TLS inspection and CLIs like `gh` work from the Dock.
  prepareProcess();
  const app = express();
  app.disable('x-powered-by');
  // Before the first route: the router reads it once. Express otherwise answers /API/x as /api/x; the
  // launch guard ignores case either way, and this turns a mixed-case API path into a 404 as well. A
  // profile worker has no launch secret and keeps today's routing, so the web portal answers the
  // mixed-case paths it answers now (ui-preferences.test.cjs sends PUT /API/UI-PREFERENCES/).
  if (process.env.THREATLINT_PROFILE_WORKER !== '1') app.set('case sensitive routing', true);
  const server = http.createServer(app);
  const mcpAccess = createMcpAccess();
  const launch = createLaunchGuard({ secret: options.launchSecret, mcp: mcpAccess });
  const store = createStore(options.storageDir ?? defaultStorageDir());
  // The open organization (lib/shared-library/index.cjs), asked only once all of this is made. A worker of
  // the web gateway has no team library, so all of its work is in one scope.
  const work = createWorkScope({
    current: () => shared?.scope() ?? null,
    start: named => shared?.workContext(named) ?? null,
    endsWork: organization => shared?.endsWork(organization) ?? false,
  });
  const reports = createReportWriter(store, {
    convertToPdf: options.integrations?.convertToPdf,
    workContext: named => work.start(named),
  });
  // Whose work this is (lib/work-scope.cjs). Routes, the socket and MCP get the store and the reports as
  // the scope open now sees them; what runs keeps the real ones.
  const shownStore = work.store(store);
  const shownReports = work.reports(reports);
  const scm = options.sourceManagers || createSourceManagers();
  const activateSavedSource = createSavedSourceActivator(scm);
  const resolveSource = require('./lib/source-context.cjs').createSourceResolver({ scm, store });
  const runtime = createScopedRuntime(
    require('./lib/runtime-sandbox.cjs').createSandboxRuntime({
      live: options.runtimeScanner || createRuntimeScanner(),
      store: shownStore,
      resolveSource,
      spawnImpl: options.integrations?.runtimeSpawn,
    }),
    { work },
  );
  const history = createRuntimeHistory(runtime);
  const dashboards = createDashboardStore(store.directory);
  const trackerMetrics = createTrackerMetrics(store.directory);
  const scannerPolicies = require('./lib/scanner-policies.cjs').createScannerPolicies(
    store.directory,
  );
  const avitAggregate = createAvitAggregateStore(store.directory);
  const designInputs = createDesignInputs();
  const intelligence = createScopedIntelligence({
    directory: store.directory,
    work,
    organizationFor: () => shared?.organizationData() ?? null,
    copyOf: (id, repoPath) => copyIn(shownStore, id, repoPath),
  });
  let securityScanner;
  /** The open organization's connections (shared-library/organization-connections.cjs), or null. */
  const organizationRows = async asked => (shared ? shared.connections.rows(asked) : null);
  const organizationModel = createOrganizationModel(() => shared);
  const pipeline = createPipeline({
    sessions: store.sessions,
    reports,
    override: options.runProvider,
    integrations: options.integrations,
    designInputs,
    isSessionBusy: sessionId => securityScanner?.isBusy(sessionId) || false,
    work,
    ownTrackers: () => !work.current(),
    trackerConnections: asked => trackerConnections(asked),
    organizationModel,
  });
  securityScanner = createSecurityScanner({
    store,
    scannerPolicies,
    integrations: options.integrations,
    isSessionBusy: sessionId => pipeline.isSessionBusy(sessionId),
    onScanComplete: (scan, session) =>
      intelligence.ledgerOf(scan.organization).ingest(ingestionFromScan(scan, session)),
    work,
  });
  const conversations = createConversations({
    store: shownStore,
    reports: shownReports,
    runtime,
    override: options.runProvider,
    work,
    organizationModel,
  });
  // Every review set, whatever its kind, and every MCP scanner job take one pool of review slots and one set of
  // record claims: the Workbench never runs more reviews than its slots, and a record is reviewed once. Every
  // ServiceNow, Semgrep, fix-PR, DefectDojo and SonarQube write, from a set or from a person, takes one update lane;
  // a person's write (manualWrites) is also refused while a set holds its record.
  const reviewSlots = createReviewSlots();
  const claims = options.claims || createClaims();
  const updateLane = options.updateLane || createUpdateLane();
  const manualWrites = createManualWrites({
    claims,
    lane: updateLane,
    work,
  });
  const scanImports = createScanImports({
    store,
    reports,
    override: options.runProvider,
    integrations: { ...options.integrations, resolveSource, sourceConnections: () => scm.list() },
    manualWrites,
    work,
    organizationModel,
  });
  // Every saved report in this store, for the Findings page and Report library (the web gateway
  // serves those paths itself and pulls each profile's reports through /internal/library/*).
  const library = createLocalReportLibrary({
    store,
    reports,
    scanImports: { list: scanImports.listAll },
  });
  // The team's shared report library in a Supabase project (lib/shared-library), only when one is
  // configured: signed in, this Workbench publishes the member's reports there and /api/library/*
  // answers from it. It starts once the server listens (the default Workbench never does).
  const sharedConfig = sharedLibraryConfig();
  const shared =
    sharedConfig && !sharedConfig.error
      ? require('./lib/shared-library/index.cjs').createSharedLibrary({
          storageDir: store.directory,
          localLibrary: library,
          scanImports,
          integrations: options.integrations,
          config: sharedConfig,
        })
      : null;
  if (shared) {
    // Every saved, changed or deleted report goes through store.save: publish it (debounced).
    const save = store.save;
    store.save = (...args) => {
      const result = save(...args);
      shared.changed();
      return result;
    };
    server.once('listening', () => {
      shared.onOrganizationsChange(() => {
        work.stopEnded();
        sources.dropUnused();
        organizationModel.organizationChanged();
      });
      void shared.start().catch(() => {});
    });
  } else if (store.directory && process.env.THREATLINT_PROFILE_WORKER !== '1') {
    // No team library this launch (no project, or settings that are not valid: a rollback release
    // carries none). Nobody shows as signed in, so a GitHub sign-in saved here is marked paused once
    // the server listens: when GitHub mode takes it up again, what was saved meanwhile is shared only
    // by that person's new answer, not their earlier one (lib/shared-library/session-file.cjs).
    server.once('listening', () => {
      try {
        pauseStoredGitHubSession(store.directory);
      } catch (error) {
        console.error(
          `Shared library: the saved GitHub sign-in could not be marked paused (${error?.code || 'error'}).`,
        );
      }
    });
  }
  const issueTrackers = require('./lib/ticket-ingestion.cjs');
  // The Integrations registry (routes/management.cjs), registered below; read only when a request runs.
  let management = null;
  // The source-control hand-off of each CLI run that reaches a repository (scm-handoff.cjs): a local
  // Workbench resolves its own Integrations rows for every run, minting Entra and GitHub App tokens in this
  // process; a hosted profile worker uses the rows the gateway resolved and posted for the request (POST
  // /internal/management/scm, below), held in memory only, replaced on every post and used only while
  // fresh (heldRows: no expired token, nothing older than HELD_MS).
  let hostedScm = { rows: [], at: 0 };
  // What requests to a server someone typed go through: address-checked and pinned without a fetchImpl.
  const network = {
    fetchImpl: options.integrations?.fetchImpl,
    lookup: options.integrations?.lookup,
    allowPrivate: privateHostsAllowed(),
  };
  const scmCredentials =
    options.integrations?.scmCredentials ||
    (async ({ work: started } = {}) => {
      if (process.env.THREATLINT_PROFILE_WORKER === '1') return handoffFor(heldRows(hostedScm));
      const auth = activationAuth(network);
      const rows = await organizationRows({ kind: 'scm', purpose: 'checkout', work: started });
      // One that cannot be opened refuses the run: this computer's own sign-ins never take its place.
      if (rows) {
        const opened = await Promise.all(
          rows.map(async row => ({ isDefault: row.isDefault, ...(await row.open()) })),
        );
        return scmHandoff(opened, { resolve: row => activationInput(row, auth), only: true });
      }
      if (!management) return NO_HANDOFF;
      return scmHandoff((await management.storeFor({})).liveConnections(), {
        resolve: row => activationInput(row, auth),
      });
    });
  /** The Azure DevOps organizations scmCredentials() would serve, by name: it opens no secret. */
  const sourceOrganizations = async () => {
    if (process.env.THREATLINT_PROFILE_WORKER === '1')
      return azureOrganizations(heldRows(hostedScm).map(row => ({ ...row, kind: 'scm' })));
    const rows = await organizationRows({ kind: 'scm' });
    if (rows) return azureOrganizations(rows) ?? [];
    return management
      ? azureOrganizations((await management.storeFor({})).liveConnections())
      : null;
  };
  const runIntegrations = { ...options.integrations, scmCredentials, sourceOrganizations };
  const scannerBatch = createScannerBatch({
    store,
    reports,
    override: options.runProvider,
    integrations: runIntegrations,
    reviewSlots,
    claims,
    updateLane,
    work,
    organizationModel,
  });
  const avitBatch = createAvitBatch({
    store,
    reports,
    override: options.runProvider,
    integrations: runIntegrations,
    reviewSlots,
    claims,
    updateLane,
    work,
    organizationModel,
  });
  // One registry: the set limit, set names and retention count ServiceNow, DefectDojo and SonarQube sets together.
  const sets = createReviewSetRegistry({ slots: reviewSlots.limit, work });
  const avitRuns = createAvitRuns(avitBatch, { registry: sets, work });
  const scannerRuns = createScannerRuns(scannerBatch, { registry: sets });
  const reviews = require('./lib/mcp-reviews.cjs').createMcpReviews({
    pipeline,
    store: shownStore,
    scannerBatch,
    conversations,
  });
  const workspaces = require('./lib/workspaces.cjs').createWorkspaces({
    store: shownStore,
    integrations: options.integrations,
  });
  // A disconnected socket can leave an aborting provider operation in flight, and MCP jobs run reviews
  // and scanner reviews in the background. Keep the worker busy until those promises settle, in
  // addition to review sets and other background jobs that intentionally outlive a page.
  let socketOperations = 0;
  for (const [service, method] of [
    [pipeline, 'run'],
    [conversations, 'ask'],
    [scannerBatch, 'run'],
  ]) {
    const execute = service[method];
    service[method] = async (...args) => {
      socketOperations++;
      try {
        return await execute(...args);
      } finally {
        socketOperations--;
      }
    };
  }

  // A GitHub sign-in's start link and callback, which the system browser opens: it arrives from
  // GitHub and Supabase (a cross-site navigation) without the launch secret, so these two come before
  // the loopback guard and check their own Host and method (lib/routes/github-sign-in.cjs). They
  // answer only a GitHub sign-in that is waiting for them.
  registerGitHubSignInRoutes(app, {
    server,
    shared,
    timers: options.integrations?.sharedLibrary?.timers,
  });
  app.use(securityHeaders(server, { launch }));
  // The person's role in the open organization decides on every /api request and socket action.
  const access = createDesktopAccess({
    organization: () => shared?.openOrganization() ?? null,
    // With settings that are not valid, a sign-in with an organization open may be saved here. A
    // Workbench that does not listen (stdio) has none, and in a worker the gateway decides.
    scopeKnown: () =>
      shared
        ? shared.scopeKnown()
        : !(
            sharedConfig?.error &&
            server.listening &&
            process.env.THREATLINT_PROFILE_WORKER !== '1'
          ),
    signedIn: options.requireSignIn === true ? () => shared?.signedIn() ?? false : null,
  });
  app.use(access.middleware);
  // Scan reports, design inputs and MCP support 25 MB uploads; other routes keep the 7 MB JSON limit.
  scanImportBodyParsers(app);
  designInputBodyParsers(app);
  app.use('/api/mcp', express.json({ limit: require('./lib/mcp.cjs').MAX_REQUEST_BYTES }));
  app.use(express.json({ limit: BODY_LIMIT }));
  app.get('/vendor/marked.js', (_req, res) =>
    res.sendFile(path.join(__dirname, 'node_modules/marked/lib/marked.umd.js'), SEND_FILE),
  );
  app.get('/vendor/purify.js', (_req, res) =>
    res.sendFile(path.join(__dirname, 'node_modules/dompurify/dist/purify.min.js'), SEND_FILE),
  );
  // Swagger UI, for the API explorer (public/api-explorer.html).
  for (const [route, file] of [
    ['/vendor/swagger-ui.js', 'swagger-ui-bundle.js'],
    ['/vendor/swagger-ui.css', 'swagger-ui.css'],
  ])
    app.use(route, express.static(path.join(__dirname, 'node_modules/swagger-ui-dist', file)));
  app.use(express.static(path.join(__dirname, 'public')));

  // AWS SSO sign-in for connect forms that read a Parameter Store reference (secret-source.cjs). A
  // company sign-in's session reads them; otherwise the AWS CLI profile does.
  const awsLogin = require('./lib/aws-login.cjs').registerAwsLoginRoutes(
    app,
    options.integrations?.awsLogin || {},
  );
  const secretIntegrations = {
    ...options.integrations,
    readParameters: options.integrations?.readParameters || awsLogin.readParameters,
  };
  registerWorkspaceRoutes(app, {
    store: shownStore,
    reports: shownReports,
    build: buildInfo(),
    integrations: secretIntegrations,
  });
  // A sign-in signs Codex out, so it waits for every review, review set and agent job in this
  // worker, not only a Codex child running now. Read at request time: some are registered below.
  const codexLogin = require('./lib/codex-login.cjs').registerCodexLoginRoutes(app, {
    ...options.integrations?.codexLogin,
    reviewsActive: () =>
      sets.active ||
      socketOperations > 0 ||
      mcpActivity.active > 0 ||
      sidekick.active ||
      runtime.active === true,
  });
  registerModelPreferenceRoutes(app, { store });
  registerOrganizationModelRoutes(app, { organizationModel });
  registerUiPreferenceRoutes(app, { store });
  // The local Integrations rows the source routes connect from, or null while they are unknown: the registry
  // loads on its first request, and a profile worker's rows stay with the gateway. Only an array lets the
  // source routes disconnect the session of a row that is gone.
  const managedSources = () => {
    if (process.env.THREATLINT_PROFILE_WORKER === '1' || !management) return null;
    void management.storeFor({}).catch(() => {});
    return management.stores.get(store.directory || 'memory')?.liveConnections() || null;
  };
  const sources = registerSourceRoutes(app, {
    store: shownStore,
    scm,
    activateSavedSource,
    integrations: { managedSources, ...options.integrations },
    ownSources: () => !work.current(),
    openOrganization: () => work.current()?.org ?? null,
    organizationSources: async () =>
      (await organizationRows({ kind: 'scm', purpose: 'source' })) ?? [],
  });
  registerRuntimeRoutes(app, { runtime, history });
  // Ticket triage and Metrics use the encrypted Integrations connections (routes/management.cjs,
  // registered below). A hosted profile worker cannot read its organization's registry, which the
  // gateway keeps: before each request that may need a tracker, the gateway hands the worker the rows
  // triage and Metrics use (POST /internal/management/trackers, below), held in memory only. A legacy
  // tracker-<id>.json is still read when there is no row.
  let hostedTrackers = [],
    hostedTrackerChoices = [];
  const trackerConnections = async ({ provider, work: started } = {}) => {
    if (process.env.THREATLINT_PROFILE_WORKER === '1') return hostedTrackers;
    const asked = { kind: 'tracker', provider, purpose: 'tickets', work: started };
    const rows = await organizationRows(asked);
    if (rows) return rows;
    return management ? (await management.storeFor({})).state.connections : [];
  };
  registerInsightRoutes(app, { conversations });
  registerOrganizationMetricsRoutes(app, {
    organizationFor: () => shared?.organizationData() ?? null,
  });
  registerMetricsRoutes(app, {
    store: shownStore,
    history,
    dashboards,
    trackerMetrics,
    avitAggregate,
    integrations: options.integrations,
    trackerConnections,
  });
  registerTriageRoutes(app, {
    reports: shownReports,
    scannerPolicies,
    integrations: options.integrations,
    manualWrites,
    organizationModel,
    work,
  });
  const sidekick = registerSidekickRoutes(app, {
    integrations: runIntegrations,
    manualWrites,
    work,
  });
  registerScanImportRoutes(app, { scanImports });
  issueTrackers.registerIssueTrackerRoutes(app, {
    scanImports,
    integrations: options.integrations,
    connections: trackerConnections,
    ...(process.env.THREATLINT_PROFILE_WORKER === '1'
      ? { choices: async () => hostedTrackerChoices }
      : {}),
  });
  registerDesignInputRoutes(app, { designInputs });
  registerScannerRoutes(app, { scannerBatch, scannerRuns, integrations: secretIntegrations });
  registerSecurityScannerRoutes(app, { securityScanner });
  const twoShellFleet = require('./lib/two-shell-fleet.cjs').createTwoShellFleet({
    sources,
    store,
    pipeline,
    integrations: options.integrations,
    work,
    organizationModel,
  });
  require('./lib/routes/two-shell.cjs').registerTwoShellRoutes(app, { twoShellFleet });
  registerFindingIntelligenceRoutes(app, { intelligence, store: shownStore });
  registerWorkingCopyRoutes(app, {
    copies:
      shared &&
      createWorkingCopies({
        store: shownStore,
        reports: shownReports,
        library: shared.library,
        work,
      }),
  });
  registerOrganizationDecisionRoutes(app, {
    organizationFor: () => shared?.organizationData() ?? null,
  });
  registerLibraryRoutes(app, { library: shared?.library || library });
  registerSharedLibraryRoutes(app, { shared, configError: sharedConfig?.error });
  registerSharedOrganizationRoutes(app, { shared });
  registerSharedMemberRoutes(app, { shared });
  registerSharedGithubAccessRoutes(app, { shared });
  const mcpActivity = { active: 0 };
  const mcpDependencies = {
    access,
    store: shownStore,
    intelligence,
    reports: shownReports,
    scm,
    securityScanner,
    workspaces,
    reviews,
    sources,
    mcpActivity,
    scanImports,
    designInputs,
    runtime,
    history,
    conversations,
    scannerBatch,
    avitRuns,
    twoShellFleet,
    integrations: options.integrations,
    trackerConnections,
  };
  app.get('/api/mcp', mcpAccess.prove);
  require('./lib/mcp.cjs').registerMcpRoutes(app, mcpDependencies);

  // On the web the gateway answers this before a request reaches a profile worker.
  app.get('/api/access', access.answer);
  if (shared)
    registerOrganizationIntegrationRoutes(app, {
      configuration: shared.configuration,
      localConnections: async () => (await management.storeFor({})).listConnections().length,
      activateSource: sources.activateShared,
      network,
    });
  management = registerManagementRoutes(app, {
    directory: store.directory,
    reports: shownReports,
    integrations: secretIntegrations,
    activateSource: (_req, input, activation) => activateSavedSource(input, activation),
  });

  // Only the gateway can call these endpoints, using the private worker transport credential.
  // Never expose local report paths or source credentials in the response.
  app.get('/internal/management/report/:id', (req, res) => {
    if (process.env.THREATLINT_PROFILE_WORKER !== '1')
      return res.status(404).json({ error: 'Not found' });
    const located = reports.find(req.params.id);
    if (!located) return res.status(404).json({ error: 'Report not found' });
    res.json({ report: reports.metadata(located.report), parsed: reports.read(located.report) });
  });
  // The gateway publishes this profile's reports to the company library through these: the
  // manifest of { id, version }, each published report with artifact hashes, the raw artifact
  // bytes, and deleting the local copy when the owner deletes the shared one.
  registerInternalLibraryRoutes(app, { library });
  app.post('/internal/management/source', async (req, res) => {
    if (process.env.THREATLINT_PROFILE_WORKER !== '1')
      return res.status(404).json({ error: 'Not found' });
    try {
      // The gateway's activation input (management-gateway.cjs): only the activation fields are read.
      res.json(await activateSavedSource(pickActivation(req.body || {})));
    } catch {
      res.status(502).json({
        error: 'Source connection could not be activated. Check its credentials and permissions.',
      });
    }
  });
  // The gateway's organization trackers for ticket triage and Metrics, replaced on every hand-off (an
  // empty list clears them). Never returned, written to disk or logged.
  app.post('/internal/management/trackers', (req, res) => {
    if (process.env.THREATLINT_PROFILE_WORKER !== '1')
      return res.status(404).json({ error: 'Not found' });
    const rows = req.body?.connections;
    if (!Array.isArray(rows) || rows.length > 10)
      return res.status(400).json({ error: 'Invalid tracker connections' });
    hostedTrackers = issueTrackers.handoffRows(rows);
    hostedTrackerChoices = issueTrackers.acceptChoices(req.body?.choices);
    res.json({ ok: true, count: hostedTrackers.length });
  });
  // The gateway's source-control connections for this profile's CLI runs, already resolved (a minted token,
  // never a password or private key), replaced on every hand-off (an empty list clears them). Never
  // returned, written to disk or logged.
  app.post('/internal/management/scm', (req, res) => {
    if (process.env.THREATLINT_PROFILE_WORKER !== '1')
      return res.status(404).json({ error: 'Not found' });
    const rows = req.body?.connections;
    if (!Array.isArray(rows) || rows.length > 64)
      return res.status(400).json({ error: 'Invalid source-control connections' });
    hostedScm = { rows: acceptHandoff({ connections: rows }), at: Date.now() };
    res.json({ ok: true, count: hostedScm.rows.length });
  });
  app.get('/internal/management/servicenow/source', (_req, res) => {
    if (process.env.THREATLINT_PROFILE_WORKER !== '1')
      return res.status(404).json({ error: 'Not found' });
    try {
      const credentials = require('./lib/servicenow.cjs').validateCredentials({});
      res.json({ instance: credentials.instance, available: true });
    } catch {
      res.json({ available: false });
    }
  });
  app.post(
    '/internal/management/servicenow/page',
    handle(async (req, res) => {
      if (process.env.THREATLINT_PROFILE_WORKER !== '1')
        return res.status(404).json({ error: 'Not found' });
      try {
        const serviceNow = require('./lib/servicenow.cjs'),
          credentials = serviceNow.validateCredentials({});
        if (credentials.instance !== req.body?.instance)
          return res.status(409).json({ error: 'ServiceNow instance changed' });
        res.json(
          await serviceNow.fetchAvitPage(credentials, {
            filters: req.body?.filters || {},
            offset: req.body?.offset ?? 0,
            fetchImpl: options.integrations?.fetchImpl || fetch,
            signal: AbortSignal.timeout(25_000),
          }),
        );
      } catch {
        res.status(502).json({
          error:
            'ServiceNow issues could not be read. Check this profile’s ServiceNow Settings and filters.',
        });
      }
    }),
  );

  // What a person who may only view could not have started: the gateway stops it when a role ends
  // (lib/gateway/live-sessions.cjs). Reading keeps a worker busy too, but is no such work.
  const working = () =>
    changingRequestCount() > 0 ||
    codexLogin.active ||
    mcpActivity.active > 0 ||
    socketOperations > 0 ||
    sets.active ||
    avitRuns.retrying !== null ||
    scanImports.active ||
    twoShellFleet.active ||
    [...store.sessions.keys()].some(id => securityScanner.isBusy(id)) ||
    sidekick.active ||
    runtime.active === true;
  // Only the gateway's private worker credential can reach this endpoint. Desktop does not expose it.
  app.get('/internal/activity', (_req, res) => {
    if (process.env.THREATLINT_PROFILE_WORKER !== '1')
      return res.status(404).json({ error: 'Not found' });
    res.json({
      busy: working() || activeRequestCount() > 0 || wss.clients.size > 0,
      working: working(),
    });
  });

  // `npm start` only: the page exchanges the one-time token of its launch link for the secret (the
  // one request the launch guard lets through without it), and a tab that has the secret asks for a
  // new launch link for another tab.
  app.post('/api/launch', (req, res) => {
    if (!launch.tokensEnabled) return res.status(404).json({ error: 'Unknown API route' });
    const secret = launch.redeemToken(req.get(LAUNCH_TOKEN_HEADER));
    if (!secret) return res.status(403).json(TOKEN_USED);
    res.json({ secret });
  });
  app.post('/api/launch/link', (req, res) => {
    if (!launch.tokensEnabled) return res.status(404).json({ error: 'Unknown API route' });
    res.json({ link: launchLink() });
  });

  // Every other API path, in any case: routing is case-sensitive, so /API/x reaches no route above and
  // must not fall through to the page shell either.
  app.use((req, res, next) => {
    const lower = req.path.toLowerCase();
    if (lower === '/api' || lower.startsWith('/api/'))
      return res.status(404).json({ error: 'Unknown API route' });
    return next();
  });
  // Express 5 (path-to-regexp 8): a wildcard must be named; the braces make it match "/" too.
  app.get('/{*spa}', (_req, res) =>
    res.sendFile(path.join(__dirname, 'public/index.html'), SEND_FILE),
  );
  app.use((error, req, res, _next) =>
    res.status(error.status || 500).json({
      error:
        error.status === 413
          ? req.path.toLowerCase().startsWith('/api/mcp')
            ? 'MCP request exceeds the 36 MiB limit'
            : 'Request exceeds the 7 MB limit'
          : 'Request could not be processed',
    }),
  );

  server.once('listening', () => {
    void avitBatch.retryCleanup();
  });
  const wss = attachSocket(server, {
    pipeline,
    conversations,
    avitRuns,
    scannerRuns,
    launch,
    access,
  });
  // Scan-import progress goes to every open Workbench connection; polling GET /api/scan-import/:id works too.
  const unsubscribe = scanImports.subscribe((event, job) => {
    if (!work.owns(job)) return;
    for (const socket of wss.clients)
      if (socket.readyState === 1) socket.send(JSON.stringify(event));
  });

  /** A new one-time launch link to this listening Workbench (`npm start`). */
  function launchLink() {
    return `http://127.0.0.1:${server.address().port}/#launch=${launch.issueToken()}`;
  }
  let launchTokens = null;
  /**
   * `npm start`, before listen: every request then needs the per-launch secret (made here, in memory
   * only) and the page gets it by exchanging a one-time launch link's token. After listen the secret
   * is written to <store>/launch-secret (0600) for scripts, and the port to <store>/launch-port (on
   * Windows, for a store outside the user's profile, in a folder there: lib/private-folder.cjs);
   * close() removes both. A data folder that other accounts may be able to open is named then too.
   * Returns { link(), removeSecretFile() }: link() issues a new one-time launch link, and
   * removeSecretFile() is for an exit that never reaches close().
   */
  function enableLaunchTokens() {
    if (launchTokens) return launchTokens;
    launch.enableTokens();
    const folder = secretFolder(store.directory);
    const onListening = () => {
      try {
        if (store.directory && !folder) throw new Error('No folder is private');
        launch.writeSecretFile(folder, { port: server.address().port });
        if (folder !== store.directory)
          console.log(
            `Threatlint Workbench: the launch secret for scripts is in ${folder}, because ${store.directory} is outside your Windows profile or reached by a link.`,
          );
      } catch {
        console.error(
          'Threatlint Workbench: the launch secret file could not be written, so scripts cannot reach this Workbench.',
        );
      }
      sayOpenFolders([store.directory, threatlintHome()]);
    };
    if (server.listening) onListening();
    else server.once('listening', onListening);
    launchTokens = Object.freeze({
      link: launchLink,
      removeSecretFile: () => launch.removeSecretFile(folder),
    });
    return launchTokens;
  }

  /**
   * The desktop app and `npm start`, once they listen: a stdio MCP server of the same user passes its
   * calls to this Workbench (lib/mcp-access.cjs). close() ends it, as does the answered function, for
   * an exit that never reaches close(). A Workbench that keeps nothing on disk has no such server.
   */
  function enableStdioMcp() {
    if (!store.directory) return () => {};
    try {
      mcpAccess.open({
        directory: store.directory,
        home: threatlintHome(),
        port: server.address().port,
        signIn: options.requireSignIn === true,
      });
    } catch {
      console.error(
        'Threatlint Workbench: its MCP files could not be written, so AI tools connected through stdio cannot reach it.',
      );
    }
    return mcpAccess.close;
  }

  async function close() {
    launchTokens?.removeSecretFile();
    mcpAccess.close();
    awsLogin.close();
    codexLogin.close();
    pipeline.abortAll();
    // Every set of every kind, and a kept review's ServiceNow update retry (avit-runs.cjs).
    const setsClosing = Promise.all([sets.close(), avitRuns.closeRetries()]);
    unsubscribe();
    await Promise.all([
      setsClosing,
      shared?.close(),
      reviews.close(),
      pipeline.close(),
      scanImports.close(),
      securityScanner.close(),
      twoShellFleet.close(),
    ]);
    await runtime.close?.();
    for (const socket of wss.clients) socket.terminate();
    await new Promise(resolve => wss.close(resolve));
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
  return {
    app,
    server,
    wss,
    store,
    close,
    scanImports,
    securityScanner,
    intelligence,
    // Read-only view of every review set (ServiceNow, DefectDojo, SonarQube), e.g. for a desktop prompt before
    // quitting with sets running.
    reviewSets: Object.freeze({
      list: () => sets.list(),
      get activeCount() {
        return sets.activeCount;
      },
    }),
    generateReport: reports.save,
    createMcpServer: () => require('./lib/mcp.cjs').createMcpServer(mcpDependencies),
    enableLaunchTokens,
    enableStdioMcp,
    // Whether anything it started goes on, for the stdio MCP server (lib/mcp-stdio.cjs).
    working,
  };
}

const workbench = createWorkbench();
if (require.main === module) {
  const port = Number(process.env.PORT || DEFAULT_PORT);
  // Before listen, so no request is ever served without the per-launch secret.
  const launchTokens = workbench.enableLaunchTokens();
  // A crash or process.exit still removes <store>/launch-secret (close() does it otherwise).
  let stopStdioMcp = () => {};
  process.once('exit', () => {
    launchTokens.removeSecretFile();
    stopStdioMcp();
  });
  let stopLinks = () => {};
  workbench.server.listen(port, '127.0.0.1', () => {
    // The one-time launch link: it works once, so a copy in scrollback or history is no use later.
    stopLinks = announceLaunchLinks({ link: launchTokens.link });
    stopStdioMcp = workbench.enableStdioMcp();
    console.log('Reports and saved integrations remain local. Model keys are session-only.');
    // The one sealing pass of a start (seal-at-start.cjs): secrets an older build saved in plaintext are
    // sealed, the CLI's own files by `threatlint setup --seal-secrets` in the background. The process that
    // starts the Workbench runs it after listen, never createWorkbench, so a Workbench a test builds starts
    // no CLI. Never fatal.
    void sealSecretsAtStart().cli;
  });
  // close() removes <store>/launch-secret first, synchronously, so the file goes even if the rest of
  // the stop waits; a second signal of another kind joins the stop already under way.
  let stopping = null;
  const stop = () => {
    stopLinks();
    stopping ??= workbench.close().then(() => process.exit(0));
    return stopping;
  };
  stopOnSignals(stop);
}

module.exports = {
  ...workbench,
  createWorkbench,
  buildUserMessage,
  validateAttachment,
  localRequest,
};
