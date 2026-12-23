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
 *
 * Finished reviews whose ServiceNow update did not complete are kept (pending-writebacks.cjs) and their update can be
 * retried (retryWriteback) beside running sets: the retry takes the AVIT's record claim and the update lane like a
 * set's update. Every page that watches the ServiceNow sets, and the page that asked, hears it start
 * (avit_writeback_started), its avit_item steps (marked writebackRetry), then avit_writeback_done or
 * avit_writeback_error. The steps join the log of the set whose own final event kept the review, as that set's
 * events (with its runId), so a returning page replays them on that card and the set's counts follow the result; a
 * set that no longer lists it gets none of them.
 *
 * A set and a kept review belong to an organization or to the person alone (work-scope.cjs): the registry shows the
 * sets of the scope open now, and a retry of another scope is not heard of here either.
 */

const { HttpError } = require('./http.cjs');
const { parseBatchInput, avitExecution } = require('./avit-batch.cjs');
const { createReviewSetRegistry } = require('./review-set-registry.cjs');
const { OWN_WORK } = require('./work-scope.cjs');

/**
 * `registry` is the Workbench's review-set registry; without one (tests, older callers) the sets get their own,
 * built from the other options (`maxSets`, `maxFinished`, `finishedEventBudget`, `activeEventBudget`).
 */
function createAvitRuns(avitBatch, { registry, work = OWN_WORK, ...options } = {}) {
  const family = (
    registry || createReviewSetRegistry({ ...options, work, slots: avitBatch.slots ?? null })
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
      const organization = work.start(message.organization);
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
        organization,
        // The final result of each SCTASK and ISST.
        state: new Map(),
        event: { type: 'fp_run_start', avits, sctasks, issts, execution },
        execute: (send, controller, context) =>
          avitBatch.run({ ...message, execution }, send, controller, { ...context, organization }),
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

  // Pages that watch the ServiceNow sets: each hears every kept-review retry, whichever page asked for it.
  const watchers = new Set();
  // While a kept review's ServiceNow update is retried: { id, organization, controller, promise }. One at a time.
  let retrying = null,
    closing = false;

  /** Sends `event` once to each listener; one closed page never stops a retry or reaches the others. */
  function deliver(listeners, event) {
    for (const listener of new Set(listeners)) {
      if (typeof listener !== 'function') continue;
      try {
        listener(event);
      } catch {
        /* a closed page never stops the retry or reaches the other pages */
      }
    }
  }

  /**
   * Retries the ServiceNow update of a kept review (avit-batch.cjs prepareRetry and retryWriteback) beside any
   * running sets: the retry holds the AVIT's record claim and takes the update lane, so no set reviews or updates
   * that AVIT meanwhile. One retry at a time. Throws before anything starts when the retry cannot run: 503 while
   * closing, 409 retry_active, then prepareRetry's 404 writeback_missing, or 409 already_updated, instance_mismatch,
   * outcome_unknown (the page did not send `confirmed: true` for an update ServiceNow may already have applied) or
   * record_in_review_set (a set is reviewing or updating that AVIT now). Returns the kept review's id.
   *
   * The requesting `subscriber` and every watching page each get, once: avit_writeback_started ({ id, avit }), the
   * avit_item steps (marked writebackRetry), then avit_writeback_done ({ id, avit, kept, updated, stage, result,
   * detail, outcomeUnknown }) or avit_writeback_error ({ id, avit, code, message }). The steps are recorded into the
   * log of the set whose last final event for the AVIT kept this review, while it is retained, and reach the
   * watching pages from there with its runId; the retry holds the AVIT under that set's name.
   */
  function retryWriteback(message, subscriber) {
    if (closing) throw new HttpError('The Workbench is shutting down', 503);
    if (retrying)
      throw Object.assign(
        new HttpError(
          'Another ServiceNow update retry is in progress; wait for it to finish.',
          409,
        ),
        { code: 'retry_active' },
      );
    const { id, avit, organization = null } = avitBatch.keptReview(message?.id);
    work.start(message.organization);
    const kept = final => final.writeback?.id === id;
    const keptBy = family.find(avit, kept);
    const prepared = avitBatch.prepareRetry(message, {
      runId: keptBy?.runId ?? null,
      ...(keptBy ? { name: `the ServiceNow update retry of ${keptBy.name}` } : {}),
    });
    // Nobody hears of it while another scope is shown than the review's.
    const everyone = () => (work.owns(job) ? [subscriber, ...watchers] : []);
    const controller = new AbortController();
    const job = { id, organization, controller, promise: null };
    retrying = job;
    deliver(everyone(), { type: 'avit_writeback_started', at: new Date().toISOString(), id, avit });
    const step = event => {
      // A step joins the set's log while that set still shows the review as kept, and reaches the watching pages
      // from there; the page that asked hears it here unless it watches too.
      if (!keptBy || !family.note(keptBy.runId, event, kept)) deliver(everyone(), event);
      else if (work.owns(job) && !watchers.has(subscriber))
        deliver([subscriber], { ...event, runId: keptBy.runId });
    };
    job.promise = (async () => {
      const ended = work.track(organization, () => controller.abort());
      let done;
      try {
        const result = await avitBatch.retryWriteback(prepared, step, {
          signal: controller.signal,
        });
        done = {
          type: 'avit_writeback_done',
          id: result.id,
          avit: result.avit,
          kept: result.kept,
          updated: result.updated,
          stage: result.stage,
          result: result.result,
          detail: result.detail,
          // The kept review's update may already be on the AVIT (any attempt): the page does not say it is not.
          outcomeUnknown: result.outcomeUnknown === true,
        };
      } catch (error) {
        done = { type: 'avit_writeback_error', id, avit, code: error.code, message: error.message };
      } finally {
        ended();
        retrying = null;
      }
      deliver(everyone(), { at: new Date().toISOString(), ...done });
    })();
    return id;
  }

  /** The id of the kept review whose update is being retried, or null; never one of another scope. */
  const shownRetry = () => (retrying && work.owns(retrying) ? retrying.id : null);

  /** Deletes a kept review without updating ServiceNow; not while its update is being retried. */
  function discardWriteback(id, subscriber) {
    if (shownRetry() === id)
      throw Object.assign(
        new HttpError(
          'This review’s ServiceNow update is being retried; wait for it to finish.',
          409,
        ),
        { code: 'retry_active' },
      );
    avitBatch.discardWriteback(id);
    // Every watching page drops it from its list; only the page that asked says so.
    deliver([subscriber, ...watchers], {
      type: 'avit_writeback_discarded',
      at: new Date().toISOString(),
      id,
    });
  }

  /**
   * The Workbench is quitting: no retry starts, one still waiting for the update lane is taken out of it, and one
   * already writing to ServiceNow finishes, as a set's update does.
   */
  function closeRetries() {
    closing = true;
    retrying?.controller.abort();
    return Promise.resolve(retrying?.promise).then(() => undefined);
  }

  return {
    start: family.start,
    attach: family.attach,
    /** Follows every set, as the registry's watch does, and every kept-review retry. */
    watch(subscriber) {
      watchers.add(subscriber);
      return family.watch(subscriber);
    },
    detach(subscriber) {
      watchers.delete(subscriber);
      family.detach(subscriber);
    },
    list: family.list,
    summary: family.summary,
    cancel: family.cancel,
    dismiss: family.dismiss,
    note: family.note,
    find: family.find,
    /** Stops every set of every kind (the registry's close) and closes retries. */
    close: () => Promise.all([family.close(), closeRetries()]).then(() => undefined),
    closeRetries,
    limits: family.limits,
    retryWriteback,
    discardWriteback,
    keptReviews: () => avitBatch.keptReviews(),
    /** A ServiceNow set or a kept-review retry is in progress. */
    get active() {
      return family.active || !!retrying;
    },
    get activeCount() {
      return family.activeCount;
    },
    get retrying() {
      return shownRetry();
    },
  };
}

module.exports = { createAvitRuns };
