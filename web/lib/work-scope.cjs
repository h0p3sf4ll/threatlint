'use strict';

/**
 * Whose work this is. Everything the Workbench keeps on a computer (open workspaces, scans,
 * conversations, imports, kept ServiceNow reviews, the ledger, reports) belongs to the person and the
 * organization that was open when the work started, or to nobody's organization: the person's own work.
 * An item carries that as `organization` = { project, githubId, org }; without it, it is own work, as
 * everything was before there were organizations.
 *
 *   start(named)   what the work that starts now is for: the open organization, or null. It throws for
 *                  a person who may not start work there (lib/shared-library/organizations.cjs)
 *   current()      whose items this computer shows now; it never throws
 *   owns(item)     whether an item belongs to that scope: every list and every read of one item asks it
 *   track(organization, stop)   work that runs for organization: stop() is called when the person may
 *                  not write there any more. Answers the function to call when the work has ended
 *   stopEnded()    asks that for all work that runs now; server.js calls it at every change
 *   store(store), reports(reports)   the same store and report writer as the current scope sees them,
 *                  for the routes, the socket and MCP. Work that is running keeps the real ones: it goes
 *                  on for its own organization, whichever is open
 *
 * Without a team library, and in a worker of the web gateway, there is one scope: null.
 */

/** '' for own work. A stamp's time (report-writer.cjs) is no part of the scope. */
function scopeKey(organization) {
  if (!organization) return '';
  const { project, githubId, org } = organization;
  return `${project}|${githubId}|${org}`;
}
const sameScope = (one, other) => scopeKey(one) === scopeKey(other);

function createWorkScope({
  current = () => null,
  start = () => null,
  endsWork = () => false,
  log = message => console.error(message),
} = {}) {
  const running = new Set();
  const owns = item => Boolean(item) && sameScope(item.organization, current());

  function stopIfEnded(entry) {
    if (!endsWork(entry.organization)) return;
    running.delete(entry);
    try {
      entry.stop();
    } catch (error) {
      log(`Work for an organization could not be stopped (${error?.name || 'error'}).`);
    }
  }

  function track(organization, stop) {
    if (!organization) return () => {};
    const entry = { organization, stop };
    running.add(entry);
    // The role may have changed while the work was being prepared.
    stopIfEnded(entry);
    return () => running.delete(entry);
  }

  function stopEnded() {
    for (const entry of [...running]) stopIfEnded(entry);
  }

  /** The part of the sessions Map that readers use. */
  function sessionsOf(all) {
    const own = () => [...all].filter(([, session]) => owns(session));
    return Object.freeze({
      get: id => (owns(all.get(id)) ? all.get(id) : undefined),
      has: id => owns(all.get(id)),
      keys: () =>
        own()
          .map(([id]) => id)
          [Symbol.iterator](),
      values: () =>
        own()
          .map(([, session]) => session)
          [Symbol.iterator](),
      get size() {
        return own().length;
      },
    });
  }

  function storeOf(store) {
    // Everything else is read from the store when it is used: server.js replaces its save().
    return Object.create(store, {
      sessions: { value: sessionsOf(store.sessions) },
      scope: { value: current },
      create: {
        value: (repoPath, isTempRepo, tempDir, organization = current(), provenance) =>
          store.create(repoPath, isTempRepo, tempDir, organization, provenance),
      },
    });
  }

  function reportsOf(reports) {
    return Object.create(reports, {
      find: {
        value: id => {
          const located = reports.find(id);
          return located && owns(located.session) && owns(located.report) ? located : null;
        },
      },
    });
  }

  return { current, start, owns, track, stopEnded, store: storeOf, reports: reportsOf };
}

/** What work says that was stopped because its person may not write in its organization any more. */
const ACCESS_ENDED = 'Stopped: you may not work in this organization any more.';

/** One person's own work: what a service without organizations gets. */
const OWN_WORK = Object.freeze(createWorkScope());

module.exports = { createWorkScope, sameScope, scopeKey, ACCESS_ENDED, OWN_WORK };
