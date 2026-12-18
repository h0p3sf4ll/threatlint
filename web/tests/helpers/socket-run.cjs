'use strict';

/**
 * Run-to-completion collector for the Workbench WebSocket protocol (web/lib/socket.cjs).
 *
 *   const events = await collectRun(socket, { action: 'run_pipeline', sessionId, ... });
 *   assert.equal(events.at(-1).status, 'complete');
 *
 * It sends one action and resolves with every event received up to and including the event that
 * ends that action. A run that never ends rejects at the deadline instead of hanging the suite:
 * node --test has no default timeout, so a missing terminal event would otherwise stall CI.
 *
 * The collector does not filter by correlation id (only review-set events carry one, their set's
 * runId), so it sees everything the connection receives while it waits. Use one collector per
 * connection at a time; open a second connection to follow a second run.
 */

const DEFAULT_TIMEOUT_MS = 15_000;

// The event types that end each action. 'error' is the connection-level refusal (a malformed
// workspace list, a pipeline already running on the connection). Chat and review sets report every
// failure through their own *_error event, so a bare 'error' never answers those actions.
const TERMINAL_EVENTS = Object.freeze({
  run_pipeline: Object.freeze(['pipeline_complete', 'error']),
  run_scanner_batch: Object.freeze(['scanner_batch_complete', 'scanner_batch_error']),
  chat: Object.freeze(['chat_complete', 'chat_error']),
  run_avit_batch: Object.freeze(['avit_batch_complete', 'avit_batch_error']),
});

function terminalTypes(action, override) {
  if (override !== undefined) {
    const valid =
      Array.isArray(override) &&
      override.length > 0 &&
      override.every(type => typeof type === 'string' && type);
    if (!valid) throw new TypeError('terminal must be a non-empty list of event types');
    return override;
  }
  if (typeof action === 'string' && Object.hasOwn(TERMINAL_EVENTS, action)) {
    return TERMINAL_EVENTS[action];
  }
  const known = Object.keys(TERMINAL_EVENTS).join(', ');
  throw new Error(
    `No terminal events are known for action ${JSON.stringify(action)} ` +
      `(known: ${known}); pass { terminal: [...] } to name them`,
  );
}

function describeLast(events) {
  if (!events.length) return 'none';
  const last = events.at(-1);
  return typeof last?.type === 'string' ? last.type : JSON.stringify(last).slice(0, 120);
}

/**
 * options.onEvent     called with each event in order; an error it throws rejects the run with
 *                     that error, so assertions inside it fail the test instead of the process.
 * options.timeoutMs   deadline in milliseconds (default 15 s). At the deadline the socket is
 *                     terminated, which makes the Workbench abort the run as a closed page would.
 * options.terminal    event types that end the run, for a message the table does not cover
 *                     (for example a deliberately malformed one, which ends with 'error').
 *
 * A rejection carries `action` and the `events` collected so far.
 */
function collectRun(socket, payload, options = {}) {
  const { onEvent = () => {}, timeoutMs = DEFAULT_TIMEOUT_MS } = options;
  const action = payload?.action;
  const label = typeof action === 'string' && action ? action : 'message';

  return new Promise((resolve, reject) => {
    const terminal = terminalTypes(action, options.terminal);
    if (!(timeoutMs > 0)) throw new TypeError('timeoutMs must be a positive number');
    const events = [];
    let timer = null;
    let settled = false;

    function settle(finish, value) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.off('message', onMessage);
      socket.off('close', onClose);
      socket.off('error', onError);
      finish(value);
    }
    function fail(reason) {
      const error = new Error(`${label} ${reason}; last event: ${describeLast(events)}`);
      settle(reject, Object.assign(error, { action, events }));
    }
    function onMessage(raw) {
      let event;
      try {
        event = JSON.parse(raw);
      } catch {
        fail('received a frame that is not JSON');
        return;
      }
      events.push(event);
      try {
        onEvent(event);
      } catch (error) {
        settle(reject, error);
        return;
      }
      if (terminal.includes(event?.type)) settle(resolve, events);
    }
    function onClose() {
      fail('lost its connection before a terminal event');
    }
    function onError(error) {
      fail(`failed on a connection error (${error?.message || error})`);
    }

    socket.on('message', onMessage);
    socket.on('close', onClose);
    socket.on('error', onError);
    timer = setTimeout(() => {
      // Listeners go first, so the close that terminate() causes is not a second failure.
      fail(`did not finish within ${timeoutMs} ms`);
      socket.terminate();
    }, timeoutMs);
    try {
      socket.send(JSON.stringify(payload), error => {
        if (error) fail(`could not be sent (${error.message})`);
      });
    } catch (error) {
      fail(`could not be sent (${error.message})`);
    }
  });
}

module.exports = { collectRun, TERMINAL_EVENTS, DEFAULT_TIMEOUT_MS };
