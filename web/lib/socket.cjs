'use strict';

/**
 * WebSocket protocol. One connection runs at most one pipeline and one conversation answer.
 * run_pipeline reviews one workspace (sessionId) or, with sessionIds, several repositories or branches one after
 * another with the same specialists and context: pipeline_target precedes each, pipeline_target_error reports a
 * workspace that could not start, and one pipeline_complete ends the run (complete only when every target completed).
 * cancel stops that pipeline, and only it. Actions: run_pipeline, cancel, chat, chat_cancel, and the review-set
 * actions below.
 *
 * Review sets belong to the Workbench (review-set-registry.cjs), not to the connection: several run at once, closing
 * the page leaves them running, and any page can follow them. Each kind answers with the same protocol under its own
 * names: ServiceNow sets (avit-runs.cjs) as avit_*, DefectDojo and SonarQube sets (scanner-runs.cjs) as scanner_*.
 * - avit_runs_attach / scanner_runs_attach watches every set of the kind: it answers avit_runs / scanner_runs
 *   (summaries, limits, and the instance id that changes when the Workbench restarts) and one avit_batch_replay /
 *   scanner_batch_replay per active set, then every set's events
 *   (each with its runId) and the avit_run_update / scanner_run_update and avit_run_removed / scanner_run_removed
 *   lifecycle messages. Attaching again re-sends the snapshot without a second subscription.
 * - run_avit_batch / run_scanner_batch starts a set: avit_run_created / scanner_run_created (with the page's
 *   requestId; scanner_* also names the tool) when it starts, or avit_batch_error / scanner_batch_error with that
 *   requestId when it cannot.
 * - avit_batch_attach / scanner_batch_attach replays one set; avit_batch_cancel / scanner_batch_cancel stops one
 *   (_ack with accepted); avit_run_dismiss / scanner_run_dismiss removes a finished one (_ack with accepted).
 * They name a set by runId. Without one, avit_batch_attach and avit_batch_cancel keep their single-run meaning (the
 * most recent set; the only active set) for pages from before review sets; the scanner_* family, newer than review
 * sets, always needs one. Disconnecting only stops following.
 *
 * Finished ServiceNow reviews whose update did not complete are kept (pending-writebacks.cjs): avit_writeback_list,
 * retry_avit_writeback and discard_avit_writeback list them (avit_writeback_pending), retry their update beside
 * running sets, or delete them. A retry reaches the page that asked for it and every page that watches the ServiceNow
 * sets: avit_writeback_started, its avit_item steps (writebackRetry; with the runId of the set that kept the review
 * when it joins that set's log), then avit_writeback_done or avit_writeback_error. A discard reaches them all as
 * avit_writeback_discarded. A retry or discard refused before it starts answers only the asking page, with
 * avit_writeback_error naming the review.
 *
 * On the desktop a role that may only view can follow, list and stop its own page's work (ANY_ROLE) but not start or
 * steer anything: desktop-access.cjs decides. In a worker of the web gateway the gateway decided before the
 * connection was made.
 */

const { WebSocketServer } = require('ws');
const { localRequest } = require('./http.cjs');
const { scannerTool } = require('./scanner-runs.cjs');

const MAX_PAYLOAD = 7 * 1024 * 1024;
const MAX_TARGETS = 10;

/** The workspaces one run_pipeline reviews: sessionIds (2-10 distinct ids) or the single sessionId. */
function pipelineTargets(message) {
  if (message.sessionIds === undefined) return [message.sessionId];
  const ids = message.sessionIds;
  if (
    !Array.isArray(ids) ||
    !ids.length ||
    ids.length > MAX_TARGETS ||
    ids.some(id => typeof id !== 'string' || !id || id.length > 200) ||
    new Set(ids).size !== ids.length
  )
    throw new Error(`Choose between 1 and ${MAX_TARGETS} distinct workspaces to review`);
  // Tickets from any issue tracker, ServiceNow AVITs included, name their own repositories, so a ticket review has
  // one target (pipeline.cjs validates the rest).
  const avits = message.avits != null && message.avits !== '' && message.avits.length !== 0;
  if (ids.length > 1 && (message.tickets != null || avits))
    throw new Error(
      'Issue tracker tickets name their own repositories. Review one repository and branch at a time with tickets',
    );
  return ids;
}

/**
 * A start names the organization its page shows, so that work never goes to another one that was
 * opened since (report-writer.cjs startWork()). null: the page did not say.
 */
const organizationOf = message => message.organization ?? null;

/**
 * The actions for every role: they change nothing, or only stop what this connection started. That may be work
 * of another organization than the one open now, where the person has another role.
 */
const ANY_ROLE = new Set([
  'cancel',
  'chat_cancel',
  'avit_runs_attach',
  'avit_batch_attach',
  'avit_writeback_list',
  'scanner_runs_attach',
  'scanner_batch_attach',
]);
/** What the page listens to when an action is refused; any other action is refused as a plain error. */
const REFUSED_AS = {
  chat: 'chat_error',
  run_avit_batch: 'avit_batch_error',
  run_scanner_batch: 'scanner_batch_error',
  retry_avit_writeback: 'avit_writeback_error',
  discard_avit_writeback: 'avit_writeback_error',
};

/** The page's own id for a start, echoed so it can match the reply; anything else is not echoed. */
function requestIdOf(message) {
  const { requestId } = message;
  return typeof requestId === 'string' && /^[\w-]{1,64}$/.test(requestId) ? requestId : undefined;
}

/**
 * The review set a message names. Absent (or null) keeps the single-run meaning; any other value names a set, so
 * a malformed id matches none instead of falling back to "the only active set". Ids are UUIDs; replies echo at
 * most 64 characters of one.
 */
function runIdOf(message) {
  return message.runId == null ? undefined : String(message.runId).slice(0, 64);
}

// The names one kind of review set answers under; the protocol is the same for every kind.
const AVIT_MESSAGES = Object.freeze({
  watch: 'avit_runs_attach',
  runs: 'avit_runs',
  replay: 'avit_batch_replay',
  start: 'run_avit_batch',
  created: 'avit_run_created',
  refused: 'avit_batch_error',
  attach: 'avit_batch_attach',
  cancel: 'avit_batch_cancel',
  cancelled: 'avit_batch_cancel_ack',
  dismiss: 'avit_run_dismiss',
  dismissed: 'avit_run_dismiss_ack',
});
const SCANNER_MESSAGES = Object.freeze({
  watch: 'scanner_runs_attach',
  runs: 'scanner_runs',
  replay: 'scanner_batch_replay',
  start: 'run_scanner_batch',
  created: 'scanner_run_created',
  refused: 'scanner_batch_error',
  attach: 'scanner_batch_attach',
  cancel: 'scanner_batch_cancel',
  cancelled: 'scanner_batch_cancel_ack',
  dismiss: 'scanner_run_dismiss',
  dismissed: 'scanner_run_dismiss_ack',
});

/**
 * One connection's actions for one kind of review set. `follow` receives the sets' events while the page is open;
 * the sets never depend on it. `about(message)` adds the kind's own fields to a start's reply, and `named(message)`
 * the organization the page names to the start itself. `legacy` lets attach
 * and cancel without a runId mean the most recent set and the only active set, as pages from before review sets
 * expect; otherwise they match no set.
 */
function reviewSetActions(
  runs,
  names,
  { send, follow, named, about = () => ({}), legacy = false },
) {
  let watching = false;
  const unnamed = runId => runId === undefined && !legacy;
  return {
    [names.watch]() {
      const { runs: summaries, logs, limits, instance } = runs.watch(follow);
      watching = true;
      send({ type: names.runs, runs: summaries, limits, instance });
      for (const log of logs) send({ type: names.replay, ...log });
    },
    [names.start](message) {
      const requestId = requestIdOf(message);
      try {
        // A watching page already receives every set's events; an older page follows the set it started.
        const start = { ...message, ...named(message) };
        const runId = runs.start(start, watching ? undefined : follow);
        send({ type: names.created, requestId, ...about(message), runId });
      } catch (error) {
        send({
          type: names.refused,
          requestId,
          ...about(message),
          code: error.code,
          message: error.message,
        });
      }
    },
    [names.attach](message) {
      const runId = runIdOf(message);
      send({
        type: names.replay,
        ...(unnamed(runId)
          ? { runId: null, active: false, events: [], missing: true }
          : runs.attach(runId, follow)),
      });
    },
    [names.cancel](message) {
      const runId = runIdOf(message);
      send({
        type: names.cancelled,
        runId: runId ?? null,
        accepted: !unnamed(runId) && runs.cancel(runId),
      });
    },
    [names.dismiss](message) {
      const runId = runIdOf(message) ?? null;
      send({ type: names.dismissed, runId, accepted: runId !== null && runs.dismiss(runId) });
    },
  };
}

/**
 * `launch` is the Workbench's launch guard (launch-secret.cjs): with a secret set, every upgrade
 * needs it, as the cookie (desktop) or the launch query parameter (`npm start`). `access` (desktop-access.cjs)
 * refuses what the person's role may not do; it refuses nothing in a worker of the web gateway.
 */
function attachSocket(server, { pipeline, conversations, avitRuns, scannerRuns, launch, access }) {
  const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_PAYLOAD });
  server.on('upgrade', (req, socket, head) => {
    if (!localRequest(req, server, { launch, upgrade: true })) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, ws => wss.emit('connection', ws, req));
  });

  wss.on('connection', ws => {
    const jobs = { pipeline: null, chat: null };
    const send = message => {
      if (ws.readyState === 1) ws.send(JSON.stringify(message));
    };
    const abortAll = () => {
      jobs.pipeline?.abort();
      jobs.chat?.abort();
    };

    async function runPipeline(message) {
      if (jobs.pipeline) {
        send({ type: 'error', message: 'A pipeline is already running on this connection' });
        return;
      }
      const controller = new AbortController();
      let targets;
      try {
        targets = pipelineTargets(message);
        pipeline.startWork?.(controller, organizationOf(message));
      } catch (error) {
        send({ type: 'error', code: error.code, message: error.message });
        return;
      }
      jobs.pipeline = controller;
      try {
        if (targets.length === 1) {
          const status = await pipeline.run(
            { ...message, sessionId: targets[0], sessionIds: undefined },
            send,
            controller,
          );
          if (status === 'cancelled') send({ type: 'cancelled' });
          send({ type: 'pipeline_complete', status });
          return;
        }
        // Each repository or branch is its own review and report; one that cannot start does not stop the others.
        const results = [];
        for (const [index, sessionId] of targets.entries()) {
          if (controller.signal.aborted) break;
          send({ type: 'pipeline_target', index, total: targets.length, sessionId });
          let status;
          try {
            status = await pipeline.run(
              { ...message, sessionId, sessionIds: undefined },
              send,
              controller,
            );
          } catch (error) {
            if (controller.signal.aborted) status = 'cancelled';
            else {
              send({
                type: 'pipeline_target_error',
                index,
                total: targets.length,
                sessionId,
                message: error.message,
              });
              status = 'error';
            }
          }
          results.push({ sessionId, status });
          if (status === 'cancelled') break;
        }
        const cancelled =
          controller.signal.aborted || results.some(result => result.status === 'cancelled');
        const status = cancelled
          ? 'cancelled'
          : results.length === targets.length &&
              results.every(result => result.status === 'complete')
            ? 'complete'
            : 'error';
        if (cancelled) send({ type: 'cancelled' });
        send({ type: 'pipeline_complete', status, targets: results });
      } catch (error) {
        send({ type: 'error', message: error.message });
      } finally {
        jobs.pipeline = null;
      }
    }

    // This page receives review-set events while it is open; the sets themselves never depend on it.
    const follow = event => send(event);

    // Finished reviews kept because their ServiceNow update did not complete (pending-writebacks.cjs).
    const keptId = message => (typeof message.id === 'string' ? message.id : null);
    function listKeptReviews() {
      try {
        send({
          type: 'avit_writeback_pending',
          items: avitRuns.keptReviews(),
          retrying: avitRuns.retrying,
        });
      } catch (error) {
        send({ type: 'avit_writeback_error', code: error.code, message: error.message });
      }
    }
    function retryKeptReview(message) {
      try {
        // The same function the ServiceNow watch registered, so a watching page gets each retry event once.
        avitRuns.retryWriteback({ ...message, ...named(message) }, follow);
      } catch (error) {
        send({
          type: 'avit_writeback_error',
          id: keptId(message),
          code: error.code,
          message: error.message,
        });
      }
    }
    function discardKeptReview(message) {
      try {
        // avit_writeback_discarded reaches this page and every other watching page.
        avitRuns.discardWriteback(keptId(message), follow);
      } catch (error) {
        send({
          type: 'avit_writeback_error',
          id: keptId(message),
          code: error.code,
          message: error.message,
        });
      }
      listKeptReviews();
    }

    async function chat(message) {
      if (jobs.chat) {
        send({ type: 'chat_error', message: 'Wait for the current answer or stop it first' });
        return;
      }
      const controller = new AbortController();
      jobs.chat = controller;
      try {
        await conversations.ask({ ...message, ...named(message) }, send, controller.signal);
      } catch (error) {
        send({
          type: 'chat_error',
          conversationId: message.conversationId || null,
          message: error.message,
        });
      } finally {
        jobs.chat = null;
      }
    }

    const named = message => ({ organization: organizationOf(message) });
    const actions = {
      run_pipeline: runPipeline,
      cancel: () => jobs.pipeline?.abort(),
      chat,
      chat_cancel: () => jobs.chat?.abort(),
      ...reviewSetActions(avitRuns, AVIT_MESSAGES, { send, follow, named, legacy: true }),
      avit_writeback_list: listKeptReviews,
      retry_avit_writeback: retryKeptReview,
      discard_avit_writeback: discardKeptReview,
      ...reviewSetActions(scannerRuns, SCANNER_MESSAGES, {
        send,
        follow,
        named,
        about: message => ({ tool: scannerTool(message.tool) }),
      }),
    };

    ws.on('message', raw => {
      let message;
      try {
        message = JSON.parse(raw);
      } catch {
        send({ type: 'error', message: 'Invalid JSON message' });
        return;
      }
      if (!message || typeof message !== 'object' || Array.isArray(message)) {
        send({ type: 'error', message: 'A structured action message is required' });
        return;
      }
      const action = Object.hasOwn(actions, message.action) ? actions[message.action] : null;
      if (!action) {
        send({ type: 'error', message: 'Unknown action' });
        return;
      }
      const refused = ANY_ROLE.has(message.action) ? null : access.refusal('review');
      if (refused) {
        send({
          type: REFUSED_AS[message.action] ?? 'error',
          requestId: requestIdOf(message),
          code: refused.code,
          message: refused.error,
        });
        return;
      }
      Promise.resolve(action(message)).catch(() =>
        send({ type: 'error', message: 'The request could not complete' }),
      );
    });
    const disconnect = () => {
      abortAll();
      avitRuns.detach(follow);
      scannerRuns.detach(follow);
    };
    ws.on('error', disconnect);
    ws.on('close', disconnect);
  });
  return wss;
}

module.exports = { attachSocket };
