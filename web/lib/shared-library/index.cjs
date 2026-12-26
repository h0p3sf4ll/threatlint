'use strict';

/**
 * The team's shared report library on the desktop Workbench: a member signs in to a Supabase project
 * (session.cjs) with an email code or with GitHub, as the project's sign-in method says
 * (config.signIn), their reports are published to it (publisher.cjs, driving the gateway's
 * library-sync.cjs over repository.cjs), and /api/library/* answers from it while they are signed in
 * (switch.cjs). Not signed in, everything stays local with npm start, as before, and the desktop app
 * starts nothing (lib/desktop-access.cjs, which asks signedIn()).
 *
 *   createSharedLibrary({ storageDir, localLibrary, scanImports, integrations, log }) -> null | {
 *     method,     'email' or 'github': the project's sign-in method
 *     active(),   signed in as a member, consent answered; or an organization is open (0004)
 *     signedIn(), a sign-in is stored here that can be read and is not known to be no member's. The
 *                 project is not asked, so being offline never signs anybody out
 *     library,    the switch, for registerLibraryRoutes
 *     changed(),  a report changed: a debounced publish pass
 *     start(), close(),  close() also waits (bounded) for the session's refresh in flight
 *     status(), requestCode(email), verifyCode(email, code), consent(shareExisting), signOut(),
 *     sync(), dismiss(), startGitHubSignIn(port), reopenGitHubSignIn(), cancelGitHubSignIn(),
 *     confirmGitHubSignIn(accept), markWelcomed(): what the /api/shared-library routes
 *                 (lib/routes/shared-library.cjs, which server.js registers: a domain module never
 *                 requires a route module) answer, each the status JSON. The email steps answer 409
 *                 wrong_method in GitHub mode, and the GitHub steps in email mode;
 *     takeStart(startId), takeAttempt(nonce), completeGitHubSignIn(attempt, outcome): the steps of
 *                 the browser's start link and callback (lib/routes/github-sign-in.cjs), as the
 *                 session answers them; takeStart answers only the project's own authorize URL;
 *                 startTaken(startId) whether a refused start id is the live attempt's own, used;
 *     syncMe():   threatlint_sync_me() for the stored GitHub sign-in (session.cjs)
 *     organizations: { refresh({ check }), create({ name, request }), accept(id), decline(id),
 *                 open(id), leave(id), delete({ organization, name }), notNow() }: the steps of the
 *                 person's organizations on a 0004 project (organizations.cjs), what the
 *                 /api/shared-library/organizations routes (lib/routes/shared-organizations.cjs)
 *                 answer, each the status JSON
 *     members: { list(id), find, add, invite, revoke, setRole, remove }: the people of the open
 *                 organization (organization-members.cjs), what the /api/shared-library/members routes
 *                 (lib/routes/shared-members.cjs) answer: the members answer, not the status
 *     githubAccess: { read(id), connect, setRole, disconnect(id) }: the link of the open organization to
 *                 a GitHub organization (github-access.cjs), what the /api/shared-library/github-access
 *                 routes (lib/routes/shared-github-access.cjs) answer
 *     organizationData(): the open organization's data (organization-reads.cjs), which Metrics counts;
 *                 null with none open
 *     configuration: { open(), read, save, remove, setDefault, chooseModel, history,
 *                 modelConnection }: the connections of the open organization and the choice of its
 *                 model (organization-configuration.cjs), what
 *                 lib/routes/organization-integrations.cjs answers; organizationModel(org), which
 *                 lib/organization-model.cjs reads; and list(org) and use(org, id, purpose), which
 *                 connections.rows() (organization-connections.cjs) calls for the runs and requests
 *                 that use one
 *     workContext(named): the organization and person that work started now is for (organizations.cjs),
 *                 asked by the report writer (lib/report-writer.cjs); null before start() and with no
 *                 organization open. Synchronous, and never asks the project. Throws for a viewer, and
 *                 for a page that names another organization than the open one
 *     scope(), endsWork(scope): whose items show now, and which running work must stop
 *                 (organizations.cjs); openOrganization(): what organizations.cjs active() is, or null
 *     scopeKnown(): false while that null may be wrong: the saved sign-in cannot be read, the project
 *                 has not said yet what organizations there are, or it ended the sign-in while one was
 *                 open (session.cjs knowsPerson()). Before start() no organization is open here, and that is known
 *     onOrganizationsChange(listener): called at every change of the person's organizations
 *   }
 *
 * It is null (the Workbench stays local and GET /api/shared-library says off) without a storage
 * folder, in a web profile worker (the gateway has its own library) and without a valid project
 * (config.cjs). server.js requires this module only when a project is configured; without one, it
 * marks a GitHub sign-in saved in the store paused once it listens (session-file.cjs
 * pauseStoredGitHubSession), so that sign-in is not taken up later on its person's earlier answer.
 *
 * On a 0004 project with an organization open, the status is active with the person as its user (their
 * GitHub number, no email), also for a viewer: they read its library (organization-repository.cjs).
 * organization.waiting says which reports of theirs wait here for which organization, and why
 * (publisher.cjs waiting()).
 *
 * The session, repositories, publisher and organizations are made (and their modules required) only by
 * start(), which server.js calls once its server is listening: the default Workbench that requiring
 * server.js builds (the desktop app builds its own) never listens, so it never reads the sign-in file,
 * holds a timer or calls the project. The GitHub lookup has a way out of its own,
 * integrations.githubLookup = { fetchImpl }; everything else comes in by integrations.sharedLibrary =
 * { fetchImpl, now, secretBox, adoptedFrom, openExternal, focus, timers } (desktop/main.cjs passes
 * the secretBox when the keychain offers one; adoptedFrom, the id of the 18 December per-account folder its store
 * migration adopted as this store, for the sharing rule; openExternal, which opens only this
 * Workbench's own one-time sign-in start link in the system browser; and focus, which brings the
 * window forward when a GitHub sign-in waits for the person's Continue. Tests pass a fake project's
 * fetchImpl, a clock and timers: { setTimeout, clearTimeout } for the sign-in's attempt and
 * confirmation and the organizations' repeated syncs, which server.js also gives the callback route),
 * plus timings for tests ({ debounceMs, intervalMs, sweepMs, membershipMs, closeWaitMs }; checkMs, the
 * longest look at GitHub before a sync; and requestMs, the client's base timeout of one request).
 */
const { createOrganizationConnections } = require('./organization-connections.cjs');
const { sharedLibraryConfig } = require('./config.cjs');
const { createLibrarySwitch } = require('./switch.cjs');
const { isAuthorizeUrl } = require('./github-sign-in.cjs');

const NOT_STARTED = 'The shared library is starting; try again in a moment.';
/** How long close() waits for the session's work in flight (a token refresh being saved). */
const SESSION_WAIT_MS = 5000;

/** Settles when work does, or after ms when it is slower; the timer never outlives the race. */
async function atMost(work, ms) {
  let timer;
  try {
    await Promise.race([
      work,
      new Promise(resolve => {
        // Not unref'd: the caller awaits this bound (finally clears it), so the process waits for it.
        timer = setTimeout(resolve, ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Whether timers is a test's { setTimeout, clearTimeout }. */
const timersOf = timers =>
  typeof timers?.setTimeout === 'function' && typeof timers.clearTimeout === 'function';

function createSharedLibrary({
  storageDir,
  localLibrary,
  scanImports = null,
  integrations = {},
  log = message => console.error(message),
  env = process.env,
  config = sharedLibraryConfig(env),
} = {}) {
  if (!storageDir || env.THREATLINT_PROFILE_WORKER === '1' || !config || config.error) return null;
  const options = integrations?.sharedLibrary || {};
  let parts = null,
    started = false,
    closed = false,
    unsubscribe = null;

  /** The parts, made on first use (start(), or a route). */
  function build() {
    if (parts) return parts;
    if (closed) throw Object.assign(new Error(NOT_STARTED), { status: 503 });
    const { createSupabaseClient } = require('./client.cjs');
    const { createSharedSession } = require('./session.cjs');
    const { createSupabaseRepository } = require('./repository.cjs');
    const { createSharedPublisher } = require('./publisher.cjs');
    const { createOrganizations } = require('./organizations.cjs');
    const { createOrganizationRepository } = require('./organization-repository.cjs');
    const { createOrganizationMembers } = require('./organization-members.cjs');
    const { createGithubAccessCheck, createGithubAccess } = require('./github-access.cjs');
    const { createOrganizationReads } = require('./organization-reads.cjs');
    const { createOrganizationConfiguration } = require('./organization-configuration.cjs');
    const { createGitHubLookup } = require('../github-lookup.cjs');
    const now = typeof options.now === 'function' ? options.now : Date.now;
    const { requestMs, checkMs, ...timings } = options.timings || {};
    const client = createSupabaseClient({
      url: config.url,
      key: config.key,
      fetchImpl: typeof options.fetchImpl === 'function' ? options.fetchImpl : globalThis.fetch,
      ...(Number.isFinite(requestMs) && requestMs > 0 ? { timeoutMs: requestMs } : {}),
    });
    const session = createSharedSession({
      config,
      storageDir,
      client,
      secretBox: options.secretBox ?? null,
      adoptedFrom: options.adoptedFrom ?? null,
      openExternal: typeof options.openExternal === 'function' ? options.openExternal : null,
      focus: typeof options.focus === 'function' ? options.focus : null,
      ...(timersOf(options.timers) ? { timers: options.timers } : {}),
      now,
      log,
    });
    const repository = createSupabaseRepository({ client, session, log });
    const check = createGithubAccessCheck({
      session,
      client,
      now,
      log,
      ...(Number.isFinite(checkMs) && checkMs > 0 ? { timings: { checkMs } } : {}),
    });
    const organizations = createOrganizations({
      session,
      client,
      access: check,
      now,
      ...(timersOf(options.timers) ? { timers: options.timers } : {}),
      log,
    });
    const organizationRepository = createOrganizationRepository({
      client,
      session,
      // One sync decides whether the access is lost; it never fails, and nothing here waits for it.
      onNotMember: ({ org, pin }) => void organizations.lostAccess(org, pin),
      log,
    });
    const publisher = createSharedPublisher({
      session,
      repository,
      localLibrary,
      organizations,
      organizationRepository,
      now,
      log,
      timings,
    });
    // Its own way out, never the project's fetchImpl: a username goes to GitHub, and nothing else does.
    const lookupFetch = integrations?.githubLookup?.fetchImpl;
    const members = createOrganizationMembers({
      session,
      client,
      organizations,
      lookup: createGitHubLookup(
        typeof lookupFetch === 'function' ? { fetchImpl: lookupFetch } : {},
      ),
      now,
      log,
    });
    const githubAccess = createGithubAccess({ session, client, organizations, check, log });
    const reads = createOrganizationReads({
      client,
      session,
      organizations,
      organization: () => publisher.organization(),
      now,
      log,
    });
    const configuration = createOrganizationConfiguration({
      session,
      client,
      organizations,
      log,
    });
    parts = {
      client,
      session,
      publisher,
      organizations,
      members,
      githubAccess,
      reads,
      configuration,
    };
    return parts;
  }

  /** The open organization's target, null with none open, or undefined where none can be. */
  const organization = () => (parts && !closed ? parts.publisher.organization() : undefined);

  /** The publisher's view for the switch: inactive (local) until the parts exist. */
  const shared = {
    /** A member of a 0001 library. An organization is not: organization() says which is open. */
    active: () =>
      Boolean(parts) && !closed && organization() === undefined && parts.publisher.publishing(),
    organization,
    waitingFor: org => parts.publisher.waiting().find(({ id }) => id === org) ?? null,
    lostAccess: ({ context }) => parts.organizations.lostAccess(context.org, context.pin),
    pausedRefusal: ({ org }) => parts.organizations.pausedRefusal(org),
    whileNotDelivered: (id, work) => parts.publisher.whileNotDelivered(id, work),
    user: () => parts.publisher.user(),
    viewer: () => parts.publisher.viewer(),
    get repository() {
      return parts.publisher.repository;
    },
    refresh: options => parts.publisher.refresh(options),
    holds: id => parts.publisher.holds(id),
    unpublished: () => parts.publisher.unpublished(),
    released: scope => parts.publisher.released(scope),
    unshared: () => (parts ? parts.publisher.unshared() : 0),
    /**
     * Why the member is signed out when the project ended the session (a refused refresh, a sign-in
     * this computer cannot read): the session's notice while signed out, else ''. A sign-out the
     * member chose leaves none.
     */
    notice: () => {
      if (!parts || closed) return '';
      const status = parts.session.status();
      return status.state === 'signed_out' && typeof status.notice === 'string'
        ? status.notice
        : '';
    },
  };
  const library = createLibrarySwitch({ local: localLibrary, shared, log });

  /** How many reports this computer holds that consent could share. */
  function existing() {
    try {
      return localLibrary.manifest().reports.length;
    } catch {
      return 0;
    }
  }

  /**
   * GET /api/shared-library: the session's status plus consent.existing, lastSync, organization (on
   * a 0004 project: the person's organizations, organizations.cjs block()) and, while active,
   * unshared (reports saved here before "share only new reports", which are never published). With an
   * organization open it is active and names the person, without unshared. From memory and this
   * computer's library; never waits on the project. On a restricted store consent.existing is 0: none
   * of those reports can be shared from it, so the consent question offers no "share them all".
   */
  function status() {
    const { session, publisher, organizations } = build();
    const answer = { ...session.status() };
    if (answer.consent?.needed)
      answer.consent = { needed: true, existing: answer.restricted === true ? 0 : existing() };
    const lastSync = publisher.lastSync();
    if (lastSync && answer.state === 'signed_in') answer.lastSync = lastSync;
    if (answer.active) answer.unshared = publisher.unshared();
    const open = publisher.organization();
    if (open) Object.assign(answer, { active: true, user: { ...open.reader, email: '' } });
    const block = organizations.block();
    if (block) answer.organization = { ...block, waiting: publisher.waiting() };
    return answer;
  }

  /** Runs a session step, then answers the status (with the routes' additions). */
  const step =
    work =>
    async (...args) => {
      await work(build(), ...args);
      return status();
    };

  async function start() {
    if (started || closed) return;
    started = true;
    const { publisher } = build();
    // A scan import that saves or uploads a report publishes it (debounced).
    if (typeof scanImports?.subscribe === 'function')
      unsubscribe = scanImports.subscribe(() => publisher.changed());
    await publisher.start();
  }

  /**
   * Stops publishing, then waits (bounded) for the session's work and the organization steps in
   * flight, so a rotated refresh token, and the choice a step made at the project, are saved before
   * the app quits, and nothing is written after close() resolves.
   */
  async function close() {
    if (closed) return;
    closed = true;
    unsubscribe?.();
    if (!parts) return;
    parts.reads.close();
    parts.organizations.close();
    parts.members.close();
    parts.githubAccess.close();
    parts.configuration.close();
    await parts.publisher.close();
    await atMost(
      Promise.all(
        [
          parts.session,
          parts.organizations,
          parts.members,
          parts.githubAccess,
          parts.configuration,
        ].map(part => part.settle()),
      ),
      SESSION_WAIT_MS,
    );
    // A request still in flight (a hung refresh or download) is aborted, not left to its time limit.
    parts.client.close();
    parts.session.close();
  }

  /**
   * The browser's start link (takeStart) and callback (takeAttempt) are answered synchronously by a
   * session that exists: one only a start made. Without one, or once closed, there is no attempt.
   */
  const live = () => (parts && !closed ? parts.session : null);

  const openOrganization = () => (closed ? null : (parts?.organizations.active() ?? null));

  const api = {
    method: config.signIn === 'github' ? 'github' : 'email',
    active: () => Boolean(parts) && !closed && parts.publisher.reading(),
    signedIn: () => Boolean(parts) && !closed && parts.session.signedIn(),
    library,
    workContext: named => (closed ? null : (parts?.organizations.workContext(named) ?? null)),
    scope: () => (closed ? null : (parts?.organizations.scope() ?? null)),
    endsWork: scope => !closed && Boolean(parts?.organizations.endsWork(scope)),
    openOrganization,
    scopeKnown: () => !started || (!closed && Boolean(parts?.session.knowsPerson())),
    onOrganizationsChange: listener => build().organizations.onChange(listener),
    organizationData: () => (closed ? null : (parts?.reads.open() ?? null)),
    changed: () => parts?.publisher.changed(),
    start,
    close,
    status,
    requestCode: step(({ session }, email) => session.requestCode(email)),
    verifyCode: step(({ session }, email, code) => session.verifyCode(email, code)),
    consent: step(({ session }, shareExisting) => session.consent(shareExisting)),
    signOut: step(({ session }) => session.signOut()),
    // The pass runs on; the answer is the status as it is now.
    sync: step(({ publisher }) => {
      void publisher.syncNow();
    }),
    dismiss: step(({ session }) => session.dismissBanner()),
    startGitHubSignIn: step(({ session }, port) => session.startGitHubSignIn({ port })),
    reopenGitHubSignIn: step(({ session }) => session.reopenGitHubSignIn()),
    cancelGitHubSignIn: step(({ session }) => session.cancelGitHubSignIn()),
    confirmGitHubSignIn: step(({ session }, accept) => session.confirmGitHubSignIn(accept)),
    markWelcomed: step(({ session }) => session.markWelcomed()),
    /** The authorize URL of the attempt with this start id, once; only ever the project's own. */
    takeStart: startId => {
      const url = live()?.takeStart(startId) ?? null;
      return typeof url === 'string' && isAuthorizeUrl(config, url) ? url : null;
    },
    startTaken: startId => live()?.startTaken(startId) === true,
    takeAttempt: nonce => live()?.takeAttempt(nonce) ?? null,
    completeGitHubSignIn: (attempt, outcome) =>
      build().session.completeGitHubSignIn(attempt, outcome),
    syncMe: async () => build().session.syncMe(),
    organizations: {
      refresh: step(({ organizations }, options) => organizations.refresh(options)),
      create: step(({ organizations }, options) => organizations.create(options)),
      accept: step(({ organizations }, org) => organizations.accept(org)),
      decline: step(({ organizations }, org) => organizations.decline(org)),
      open: step(({ organizations }, org) => organizations.open(org)),
      leave: step(({ organizations }, org) => organizations.leave(org)),
      delete: step(({ organizations }, options) => organizations.deleteOrganization(options)),
      notNow: step(({ organizations }) => organizations.notNow()),
    },
    members: {
      list: async organization => build().members.list(organization),
      find: async options => build().members.find(options),
      add: async options => build().members.add(options),
      invite: async options => build().members.invite(options),
      revoke: async options => build().members.revoke(options),
      setRole: async options => build().members.setRole(options),
      remove: async options => build().members.remove(options),
    },
    githubAccess: {
      read: async organization => build().githubAccess.read(organization),
      connect: async options => build().githubAccess.connect(options),
      setRole: async options => build().githubAccess.setRole(options),
      disconnect: async organization => build().githubAccess.disconnect(organization),
    },
    configuration: {
      open: async () => build().configuration.open(),
      read: async org => build().configuration.read(org),
      save: async (org, form) => build().configuration.save(org, form),
      remove: async (org, id) => build().configuration.remove(org, id),
      setDefault: async (org, id) => build().configuration.setDefault(org, id),
      history: async (org, id) => build().configuration.history(org, id),
      chooseModel: async (org, choice) => build().configuration.chooseModel(org, choice),
      organizationModel: async org => build().configuration.organizationModel(org),
      modelConnection: async (org, form) => build().configuration.modelConnection(org, form),
      list: async org => build().configuration.list(org),
      use: async (org, id, purpose) => build().configuration.use(org, id, purpose),
    },
  };
  api.connections = createOrganizationConnections({
    configuration: api.configuration,
    open: openOrganization,
    scope: api.scope,
  });
  return api;
}

module.exports = { createSharedLibrary };
