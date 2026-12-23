'use strict';

/**
 * Runtime scans, each for the organization that was open when it started (work-scope.cjs). A scan is
 * read, exported, used in a conversation and cancelled only in that scope; to anyone else its id does
 * not exist. It stops when the person may not write in its organization any more. Everything else is
 * the runtime's own (runtime-sandbox.cjs).
 */
const { HttpError } = require('./http.cjs');
const { OWN_WORK } = require('./work-scope.cjs');

function createScopedRuntime(runtime, { work = OWN_WORK } = {}) {
  /** id -> { organization, ended } of the scans the runtime still has. */
  const scans = new Map();

  function known(id) {
    try {
      return runtime.get(id);
    } catch {
      return null;
    }
  }
  /** The runtime drops its oldest scans by itself; what is kept here about them goes too. */
  function prune() {
    for (const [id, { ended }] of scans)
      if (!known(id)) {
        ended();
        scans.delete(id);
      }
  }
  function requireOwn(id) {
    if (!work.owns({ organization: scans.get(id)?.organization }))
      throw new HttpError('Scan not found', 404);
  }

  return {
    get active() {
      return runtime.active === true;
    },
    /** named: the organization the starting page shows, null when it did not say (report-writer.cjs startWork()). */
    async start(config, { named } = {}) {
      const organization = work.start(named);
      const { id } = await runtime.start(config, organization);
      prune();
      const stop = () => {
        if (known(id)?.status === 'running') runtime.cancel(id);
      };
      scans.set(id, { organization, ended: work.track(organization, stop) });
      return { id };
    },
    get(id) {
      requireOwn(id);
      return runtime.get(id);
    },
    cancel(id) {
      requireOwn(id);
      return runtime.cancel(id);
    },
    exportScan(id, format) {
      requireOwn(id);
      return runtime.exportScan(id, format);
    },
    startBrowser: config => runtime.startBrowser(config),
    finishBrowser: id => runtime.finishBrowser(id),
    close: () => runtime.close?.(),
  };
}

module.exports = { createScopedRuntime };
