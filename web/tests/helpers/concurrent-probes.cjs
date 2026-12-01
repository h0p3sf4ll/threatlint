'use strict';

/**
 * Helpers for scenarios that prove two probes run at the same time and that nothing rejects
 * unhandled while they do. Shared by server-core-workbench-invariants and
 * model-provider-routes-invariants.
 */

/** The unhandled rejections reported while work runs and for one turn of the event loop after it. */
async function unhandledRejectionsDuring(work) {
  const seen = [];
  const listener = reason => seen.push(reason);
  process.on('unhandledRejection', listener);
  try {
    await work();
    await new Promise(resolve => setImmediate(resolve));
  } finally {
    process.off('unhandledRejection', listener);
  }
  return seen;
}

/**
 * A meeting point for count callers: arrive(value) resolves with value once all of them have
 * arrived, and rejects after the guard if they never do, which is what serial calls do.
 */
function barrier(count, guardMs = 2000) {
  let arrived = 0;
  let open;
  let refuse;
  const gate = new Promise((resolve, reject) => {
    open = resolve;
    refuse = reject;
  });
  const guard = setTimeout(
    () => refuse(new Error(`only ${arrived} of ${count} probes started together`)),
    guardMs,
  );
  const release = () => {
    clearTimeout(guard);
    open();
  };
  return {
    arrive: async value => {
      arrived += 1;
      if (arrived === count) release();
      await gate;
      return value;
    },
    release,
  };
}

module.exports = { unhandledRejectionsDuring, barrier };
