'use strict';

/**
 * Polling waits. until and holdLane: scenarios that hold the ServiceNow update lane (manual-writes,
 * scan-import-record-upload). untilTurns: work settling on the event loop with no timer
 * (organization-sign-in-session, desktop-compat).
 */

/** Waits, 5ms at a time, until condition() holds; fails naming `what` after 5 seconds. */
async function until(condition, what) {
  const deadline = Date.now() + 5000;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${what}`);
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

/**
 * Lets pending callbacks run, one setImmediate turn at a time and never a timer, until check()
 * (which may be async) answers a truthy value, and returns it; fails naming `what` after `turns`.
 */
async function untilTurns(check, what = 'the awaited step', turns = 200) {
  for (let turn = 0; ; turn++) {
    const value = await check();
    if (value) return value;
    if (turn >= turns) throw new Error(`Timed out waiting for ${what}`);
    await new Promise(resolve => setImmediate(resolve));
  }
}

/**
 * A set's update holding the update lane, as a set's ServiceNow update would, until the returned
 * function lets it go.
 */
async function holdLane(lane) {
  let release;
  const held = lane(() => new Promise(resolve => (release = resolve)));
  await until(() => lane.active === 1 && release, 'the set update to hold the lane');
  return async () => {
    release();
    await held;
  };
}

module.exports = { until, untilTurns, holdLane };
