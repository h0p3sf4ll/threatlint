'use strict';

/**
 * The team's shared report library on the desktop Workbench: a member signs in to a Supabase project
 * with an email code (session.cjs), their reports are published to it (publisher.cjs, driving the
 * gateway's library-sync.cjs over repository.cjs), and /api/library/* answers from it while they are
 * signed in (switch.cjs). Not signed in, everything stays local, as before.
 *
 *   createSharedLibrary({ storageDir, localLibrary, scanImports, integrations, log }) -> null | {
 *     active(),   signed in as a member, consent answered
 *     library,    the switch, for registerLibraryRoutes
 *     changed(),  a report changed: a debounced publish pass
 *     start(), close(),  close() also waits (bounded) for the session's refresh in flight
 *     status(), requestCode(email), verifyCode(email, code), consent(shareExisting), signOut(),
 *     sync(), dismiss(): what the /api/shared-library routes (lib/routes/shared-library.cjs, which
 *                 server.js registers: a domain module never requires a route module) answer, each
 *                 the status JSON
 *   }
 *
 * It is null (the Workbench stays local and GET /api/shared-library says off) without a storage
 * folder, in a web profile worker (the gateway has its own library) and without a valid project
 * (config.cjs). server.js requires this module only when a project is configured.
 *
 * The session, repository and publisher are made (and their modules required) only by start(), which
 * server.js calls once its server is listening: the default Workbench that requiring server.js
 * builds (the desktop app builds its own) never listens, so it never reads the sign-in file, holds a
 * timer or calls the project. The one injection point is integrations.sharedLibrary = { fetchImpl, now,
 * secretBox } (desktop/main.cjs passes the secretBox; tests pass a fake project's fetchImpl), plus
 * timings for tests ({ debounceMs, intervalMs, sweepMs, membershipMs, closeWaitMs }, and requestMs: the
 * client's base timeout of one request).
 */
const { sharedLibraryConfig } = require('./config.cjs');
const { createLibrarySwitch } = require('./switch.cjs');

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

  /** The client, session, repository and publisher, made on first use (start(), or a route). */
  function build() {
    if (parts) return parts;
    if (closed) throw Object.assign(new Error(NOT_STARTED), { status: 503 });
    const { createSupabaseClient } = require('./client.cjs');
    const { createSharedSession } = require('./session.cjs');
    const { createSupabaseRepository } = require('./repository.cjs');
    const { createSharedPublisher } = require('./publisher.cjs');
    const now = typeof options.now === 'function' ? options.now : Date.now;
    const { requestMs, ...timings } = options.timings || {};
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
      now,
      log,
    });
    const repository = createSupabaseRepository({ client, session, log });
    const publisher = createSharedPublisher({
      session,
      repository,
      localLibrary,
      now,
      log,
      timings,
    });
    parts = { client, session, publisher };
    return parts;
  }

  /** The publisher's view for the switch: inactive (local) until the parts exist. */
  const shared = {
    active: () => Boolean(parts) && !closed && parts.publisher.active(),
    user: () => parts.publisher.user(),
    viewer: () => parts.publisher.viewer(),
    get repository() {
      return parts.publisher.repository;
    },
    refresh: options => parts.publisher.refresh(options),
    holds: id => parts.publisher.holds(id),
    unpublished: () => parts.publisher.unpublished(),
    released: () => parts.publisher.released(),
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
   * GET /api/shared-library: the session's status plus consent.existing, lastSync and, while active,
   * unshared (reports saved here before "share only new reports", which are never published). From
   * memory and this computer's library; never waits on the project.
   */
  function status() {
    const { session, publisher } = build();
    const answer = { ...session.status() };
    if (answer.consent?.needed) answer.consent = { needed: true, existing: existing() };
    const lastSync = publisher.lastSync();
    if (lastSync && answer.state === 'signed_in') answer.lastSync = lastSync;
    if (answer.active) answer.unshared = publisher.unshared();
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
   * Stops publishing, then waits (bounded) for the session's work in flight, so a rotated refresh
   * token is saved before the app quits and nothing is written after close() resolves.
   */
  async function close() {
    if (closed) return;
    closed = true;
    unsubscribe?.();
    if (!parts) return;
    await parts.publisher.close();
    await atMost(parts.session.settle(), SESSION_WAIT_MS);
    // A request still in flight (a hung refresh or download) is aborted, not left to its time limit.
    parts.client.close();
    parts.session.close();
  }

  const api = {
    active: () => shared.active(),
    library,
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
  };
  return api;
}

module.exports = { createSharedLibrary };
