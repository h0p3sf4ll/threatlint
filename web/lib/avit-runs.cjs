'use strict';

/**
 * ServiceNow review sets: pasted AVIT, SCTASK and ISST numbers, reviewed and updated by avit-batch.cjs, in the
 * review-set registry every kind of set shares (review-set-registry.cjs: outliving the page, the set limit, names,
 * logs, watchers, retention, Stop and Dismiss).
 *
 * Their messages are the avit_* family: fp_run_start opens a set's log, avit_batch_replay replays it, and
 * avit_run_update / avit_run_removed carry its lifecycle. A set's summary counts its AVITs by result (closed, noted,
 * blocked, error, skipped) and its SCTASKs and ISSTs. Sets share the Workbench's review slots, its one
 * external-update lane and its record claims (avit-batch.cjs), so an AVIT, SCTASK or ISST named by two sets is
 * reviewed and updated once and the other set shows that result.
 */

const { HttpError } = require('./http.cjs');
const { parseBatchInput, avitExecution } = require('./avit-batch.cjs');
const { createReviewSetRegistry } = require('./review-set-registry.cjs');

/**
 * `registry` is the Workbench's review-set registry; without one (tests, older callers) the sets get their own,
 * built from the other options (`maxSets`, `maxFinished`, `finishedEventBudget`, `activeEventBudget`).
 */
function createAvitRuns(avitBatch, { registry, ...options } = {}) {
  return (
    registry || createReviewSetRegistry({ ...options, slots: avitBatch.slots ?? null })
  ).family({
    messages: {
      update: 'avit_run_update',
      removed: 'avit_run_removed',
      complete: 'avit_batch_complete',
      error: 'avit_batch_error',
    },
    item: { type: 'avit_item', key: 'avit', call: 'tool', result: event => event.result },
    results: ['closed', 'noted', 'blocked', 'error', 'skipped'],
    plan(message) {
      const { avits, sctasks, issts, ritms, order } = parseBatchInput(message?.avits);
      if (ritms.length)
        throw new HttpError(
          'RITM numbers are recognized but cannot be expanded into AVITs yet; remove them or enter their AVIT, SCTASK, or ISST numbers instead.',
        );
      const execution = avitExecution(message.execution);
      return {
        kind: 'servicenow',
        status: sctasks.length || issts.length ? 'expanding' : 'running',
        fields: {
          input: { avits: avits.length, sctasks: sctasks.length, issts: issts.length },
          preview: order.slice(0, 3),
          total: null,
          groups: { total: sctasks.length + issts.length, done: 0 },
          execution: { maxConcurrency: execution.maxConcurrency },
        },
        // The final result of each SCTASK and ISST.
        state: new Map(),
        event: { type: 'fp_run_start', avits, sctasks, issts, execution },
        execute: (send, controller, context) =>
          avitBatch.run({ ...message, execution }, send, controller, context),
      };
    },
    account(event, summary, groups) {
      switch (event.type) {
        case 'avit_batch_start':
          summary.total = event.avits.length;
          if (summary.status === 'expanding') summary.status = 'running';
          return true;
        case 'sctask_item':
          if (!event.done) return false;
          groups.set(event.sctask, event.result);
          summary.groups.done = groups.size;
          return true;
        default:
          return false;
      }
    },
  });
}

module.exports = { createAvitRuns };
