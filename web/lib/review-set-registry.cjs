'use strict';

/**
 * Review sets that outlive the page that started them: the registry every kind of set shares.
 *
 * A review set (a "run"; runId is its id) belongs to the Workbench, not to a WebSocket: leaving the page, reloading
 * it, or losing the connection does not stop it. Sets of every kind run side by side, up to THREATLINT_REVIEW_SETS at
 * once across kinds (default 4, or 2 in a hosted per-user worker), and take their names from one sequence, so
 * "Set 3" is one set whatever its kind. Each kind registers a family with its own message names, its own start
 * checks and its own summary counts: ServiceNow sets (avit-runs.cjs, the avit_* messages) and DefectDojo and
 * SonarQube sets (scanner-runs.cjs, the scanner_* messages). A page watches the families it understands.
 *
 * Each set keeps a compact, append-only event log. A page attaches to one set to replay it and follow its live
 * events, or watches a family: every event of every set in it, plus a summary per set (sent on each status change,
 * at most every 250 ms for progress, and once when it finishes) and a removal notice when a finished set is
 * dismissed or evicted. Finished sets of every kind stay listed, within one count and one event budget (the set that
 * finished first is evicted first), so a returning page can still show their outcome. Quitting the Workbench stops
 * every set and drains updates and cleanup that have already started.
 *
 * A set belongs to the organization that was open when it started (work-scope.cjs). It runs on whichever is open, but
 * a page lists, follows, stops and dismisses only the sets of the scope shown now, and hears of no other.
 *
 * Events hold only what the page already receives (stages, details, outcomes); a set's start message, with its
 * provider and integration credentials, is never recorded, and the registry lets go of it when the set ends.
 */

const { randomUUID } = require('node:crypto');
const { HttpError } = require('./http.cjs');
const { environmentLimit, positiveLimit } = require('./concurrency.cjs');
const { OWN_WORK } = require('./work-scope.cjs');

// A set can take thousands of records, so the logs of running sets are bounded instead, by one budget they share:
// past this many events across every running set, intermediate stages of records are dropped while every final
// outcome and every set-level event is still kept. Shared, it bounds memory and the snapshot each page gets on
// connect as one set did before sets ran side by side, however many sets THREATLINT_REVIEW_SETS lets run.
const ACTIVE_EVENT_BUDGET = 200_000;
const UPDATE_INTERVAL_MS = 250;
// The statuses the registry gives a set itself; any other (a kind's own) means it is still under way.
const ENDED = new Set(['complete', 'cancelled', 'error']);
// Line breaks and tabs become spaces first. Other control characters, the bidi controls (which reorder what follows
// them on screen) and every character that shows as nothing (zero-width spaces and joiners, soft hyphens, tag and
// Hangul filler characters, variation selectors, the blank braille cell) are dropped, so a name made only of them
// is no name and gets the set's number instead. Named by property, so this source holds no invisible character.
const HIDDEN_CHARACTERS = /[\p{Cc}\p{Bidi_Control}\p{Default_Ignorable_Code_Point}\u2800]/gu;

/** The name a user gave a set, made safe to show: one line, at most 80 characters; nothing visible is null. */
function setLabel(value) {
  if (typeof value !== 'string') return null;
  const characters = Array.from(
    value.replace(/\s+/g, ' ').replace(HIDDEN_CHARACTERS, '').replace(/ {2,}/g, ' ').trim(),
  );
  return characters.slice(0, 80).join('').trim() || null;
}

/**
 * `maxSets` defaults to THREATLINT_REVIEW_SETS; `maxFinished` and `finishedEventBudget` bound what finished sets of
 * every kind keep (the set that finished first goes first); `activeEventBudget` bounds what running sets keep
 * together; `slots` is the shared review-slot count, reported in `limits`. Tests pass them. `work` says whose sets
 * are shown (work-scope.cjs).
 */
function createReviewSetRegistry({
  maxSets,
  maxFinished = 12,
  finishedEventBudget = 400_000,
  activeEventBudget = ACTIVE_EVENT_BUDGET,
  slots = null,
  work = OWN_WORK,
} = {}) {
  const limits = Object.freeze({
    sets: positiveLimit(
      maxSets,
      environmentLimit(
        'THREATLINT_REVIEW_SETS',
        process.env.THREATLINT_PROFILE_WORKER === '1' ? 2 : 4,
        8,
      ),
      8,
    ),
    slots,
  });
  // This Workbench's run of the registry, new on every start. A page that showed a set running and no longer finds it
  // listed tells a restart (the id changed: the set was interrupted) from a set that finished and was dismissed or
  // retained out while the page was away (the same id).
  const instance = randomUUID();
  // Every kind's sets in creation order: the last entry is the most recent set.
  const runs = new Map();
  // Finished sets in the order they finished, which retention goes by: a long set created first and finished last
  // holds the newest result, so it outlasts the shorter sets that finished while it ran.
  const finishedRuns = new Set();
  let seq = 0,
    activeCount = 0,
    // Events stored in the logs of running sets, against activeEventBudget.
    activeEvents = 0,
    closing = false;

  function deliver(listener, message) {
    try {
      listener(message);
    } catch {
      /* one closed page never affects a set or the other pages */
    }
  }
  /** Tells every page that watches the family; none while another scope than the set's is shown. */
  function broadcast(run, message) {
    if (!work.owns(run)) return;
    for (const watcher of run.family.watchers) deliver(watcher, message);
  }

  function publish(run) {
    clearTimeout(run.timer);
    run.timer = null;
    const { family } = run;
    if (family.watchers.size)
      broadcast(run, { type: family.messages.update, run: structuredClone(run.summary) });
  }
  // Trailing and unref'd: progress coalesces, and a pending update never keeps the process alive.
  function publishSoon(run) {
    if (run.timer || !run.family.watchers.size) return;
    run.timer = setTimeout(() => publish(run), UPDATE_INTERVAL_MS);
    run.timer.unref();
  }

  /** A record's last final event wins: the result it replaces is taken back. */
  function settle(run, event) {
    const { summary, outcomes, family } = run;
    const record = event[family.item.key],
      result = family.item.result(event),
      previous = outcomes.get(record);
    if (!previous) summary.done++;
    else {
      if (Object.hasOwn(summary.results, previous.result)) summary.results[previous.result]--;
      if (previous.shared) summary.shared--;
    }
    if (Object.hasOwn(summary.results, result)) summary.results[result]++;
    if (event.sharedFrom) summary.shared++;
    outcomes.set(record, { result, shared: !!event.sharedFrom });
  }

  /** Updates the summary from one event, without rescanning the log: 'status', 'counts', or null for no change. */
  function account(run, event) {
    const { summary, family } = run;
    const before = summary.status;
    switch (event.type) {
      // A set's last events: finish() sends its final summary once it is no longer active.
      case family.messages.complete:
        summary.status = event.cancelled ? 'cancelled' : 'complete';
        return null;
      case family.messages.error:
        summary.status = 'error';
        summary.error = { message: event.message, code: event.code ?? null };
        return null;
      case family.item.type:
        if (!event.done) return null;
        settle(run, event);
        break;
      default:
        if (!family.account(event, summary, run.state)) return null;
    }
    return summary.status === before ? 'counts' : 'status';
  }

  function record(run, event) {
    const { family } = run;
    const { type: item, key, call } = family.item;
    const stored = { ...event, runId: run.id };
    const last = run.events[run.events.length - 1];
    // Consecutive tool calls on one record collapse into one entry with a repeat count, as the page stores them.
    if (stored[call] && last?.[call] && last[key] === stored[key])
      last.repeat = (last.repeat || 1) + 1;
    else if (activeEvents < activeEventBudget || stored.done || stored.type !== item) {
      run.events.push({ ...stored });
      if (run.active) activeEvents++;
    }
    // A page that watches the family gets each event once, through the watch.
    if (work.owns(run))
      for (const subscriber of run.subscribers)
        if (!family.watchers.has(subscriber)) deliver(subscriber, stored);
    broadcast(run, stored);
    const change = account(run, stored);
    if (change === 'status') publish(run);
    else if (change === 'counts') publishSoon(run);
  }

  function remove(run) {
    clearTimeout(run.timer);
    runs.delete(run.id);
    finishedRuns.delete(run);
    broadcast(run, { type: run.family.messages.removed, runId: run.id });
  }

  /**
   * Keeps every active set; past maxFinished finished sets or the finished-event budget, the sets that finished first
   * go first, so `latest`, the set that has just finished, goes last. A set over the whole budget on its own could not
   * keep its records' intermediate stages even with every other set gone, so it drops them first (every final outcome
   * and set event stays; its log is then no longer append-only); it goes only if it is over the bounds even then.
   */
  function retain(latest) {
    const { type } = latest.family.item;
    if (latest.events.length > finishedEventBudget)
      latest.events = latest.events.filter(event => event.type !== type || event.done);
    let count = finishedRuns.size,
      events = 0;
    for (const run of finishedRuns) events += run.events.length;
    // finish() adds `latest` last, so it is the last this considers.
    for (const run of finishedRuns) {
      if (count <= maxFinished && events <= finishedEventBudget) break;
      remove(run);
      count--;
      events -= run.events.length;
    }
  }

  function finish(run) {
    run.active = false;
    activeCount--;
    activeEvents -= run.events.length;
    run.family.activeCount--;
    run.subscribers.clear();
    run.summary.active = false;
    run.summary.finishedAt = new Date().toISOString();
    finishedRuns.add(run);
    publish(run);
    retain(run);
  }

  async function close() {
    closing = true;
    for (const run of runs.values()) if (run.active) run.controller.abort();
    await Promise.allSettled([...runs.values()].map(run => run.promise));
  }

  /**
   * Registers a kind of set:
   * - messages: { update, removed } lifecycle message types, and the { complete, error } event types that end a set
   *   (complete carries `cancelled`);
   * - item: the event type of one record ({ type }), the field naming the record ({ key }), the field marking a tool
   *   call ({ call }), and result(finalEvent), the summary bucket a final event counts in;
   * - results: the buckets, each counted in summary.results;
   * - plan(message): checks a start synchronously (throwing before any set exists) and returns { kind, status,
   *   fields (the kind's summary fields), organization (what the set is for, null for own work), state (the kind's own accounting state), event (the first event, which the
   *   registry stamps with the set's identity), endFields (added to the event the registry ends a set with when its
   *   runner throws), execute(send, controller, context) };
   * - account(event, summary, state): folds the kind's other events into the summary; true when it changed.
   */
  function register({ messages, item, results, plan, account: fold }) {
    const family = { messages, item, account: fold, watchers: new Set(), activeCount: 0 };
    const every = () => [...runs.values()].filter(run => run.family === family);
    const members = () => every().filter(work.owns);
    const own = runId => {
      const run = runs.get(runId);
      return run?.family === family && work.owns(run) ? run : undefined;
    };

    /**
     * Starts a set and subscribes the starting page (a page that watches the family passes none). Invalid input,
     * shutdown and the set limit throw, in that order, before any set exists.
     */
    function start(message, subscriber) {
      const {
        kind,
        status,
        fields,
        organization = null,
        state = null,
        event,
        endFields = {},
        execute,
      } = plan(message);
      if (closing) throw new HttpError('The Workbench is shutting down', 503);
      if (activeCount >= limits.sets)
        throw Object.assign(
          new HttpError(
            `${limits.sets === 1 ? 'A review set is' : `${limits.sets} review sets are`} already running, the most this Workbench runs at once. Stop one or wait for one to finish.`,
            409,
          ),
          { code: 'set_limit' },
        );
      const id = randomUUID(),
        number = ++seq,
        label = setLabel(message.label),
        origin = message.origin === 'mcp' ? 'mcp' : 'page',
        model = typeof message.modelLabel === 'string' ? message.modelLabel.slice(0, 200) : '',
        createdAt = new Date().toISOString(),
        // A label never stands alone as the name other sets, toasts and controls show: "Set 1" as the label of
        // Set 5 would pass for another set.
        name = label ? `Set ${number} · ${label}` : `Set ${number}`;
      const run = {
        id,
        family,
        organization,
        active: true,
        events: [],
        controller: new AbortController(),
        subscribers: new Set(subscriber ? [subscriber] : []),
        outcomes: new Map(),
        state,
        timer: null,
        promise: null,
        summary: {
          runId: id,
          seq: number,
          label,
          name,
          kind,
          origin,
          status,
          active: true,
          createdAt,
          finishedAt: null,
          ...fields,
          done: 0,
          results: Object.fromEntries(results.map(result => [result, 0])),
          shared: 0,
          model,
          error: null,
        },
      };
      runs.set(id, run);
      activeCount++;
      family.activeCount++;
      publish(run);
      record(run, {
        type: event.type,
        at: createdAt,
        runId: id,
        seq: number,
        label,
        origin,
        model,
        ...event,
      });
      run.promise = (async () => {
        try {
          await execute(next => record(run, next), run.controller, {
            runId: id,
            seq: number,
            label,
            name,
          });
        } catch (error) {
          const at = new Date().toISOString();
          // A runner that throws because its set was stopped (a Stop mid-step) ends the set as stopped, not failed.
          record(
            run,
            run.controller.signal.aborted
              ? { type: messages.complete, at, ...endFields, cancelled: true }
              : {
                  type: messages.error,
                  at,
                  ...endFields,
                  message: error.message,
                  code: error.code ?? null,
                },
          );
        } finally {
          finish(run);
        }
      })();
      return id;
    }

    /**
     * A set's log, and its live events while it is active; synchronous, so no event falls between. With no runId,
     * the family's most recent set (as before sets ran side by side); an unknown runId is reported `missing`.
     */
    function attach(runId, subscriber) {
      const run = runId == null ? members().at(-1) : own(runId);
      if (!run)
        return runId == null
          ? { runId: null, active: false, events: [] }
          : { runId, active: false, events: [], missing: true };
      if (run.active && subscriber && !family.watchers.has(subscriber))
        run.subscribers.add(subscriber);
      return { runId: run.id, active: run.active, events: run.events.slice() };
    }

    /**
     * Follows every set of the family, current and future, with their lifecycle summaries. Returns the list and
     * every active set's log at once, so no event falls between the snapshot and live delivery, with the limits and
     * this registry's instance id.
     */
    function watch(subscriber) {
      family.watchers.add(subscriber);
      return {
        runs: list(),
        logs: members()
          .filter(run => run.active)
          .map(run => ({ runId: run.id, active: true, events: run.events.slice() })),
        limits,
        instance,
      };
    }

    function detach(subscriber) {
      family.watchers.delete(subscriber);
      for (const run of every()) run.subscribers.delete(subscriber);
    }

    /** Summaries of the family's retained sets, newest first. */
    function list() {
      return members()
        .reverse()
        .map(run => structuredClone(run.summary));
    }

    function summary(runId) {
      const run = own(runId);
      return run ? structuredClone(run.summary) : null;
    }

    /**
     * Stops a set from any page; its runner reports the records it has not finished as cancelled. Without a runId
     * only the family's single active set is stopped: with several running, an old page's Stop never guesses.
     */
    function cancel(runId) {
      let run;
      if (runId == null) {
        const active = members().filter(candidate => candidate.active);
        if (active.length !== 1) return false;
        [run] = active;
      } else run = own(runId);
      if (!run?.active) return false;
      run.controller.abort();
      if (!ENDED.has(run.summary.status) && run.summary.status !== 'stopping') {
        run.summary.status = 'stopping';
        publish(run);
      }
      return true;
    }

    /** Removes a finished set from the list; an active or unknown set is left alone. */
    function dismiss(runId) {
      const run = own(runId);
      if (!run || run.active) return false;
      remove(run);
      return true;
    }

    /**
     * Adds to a set's log, active or finished, what was done afterwards with one of its decided records (a confirmed
     * post of a reviewed finding): pages watching the family get it now, and every later replay has it. Only a
     * retained set holding a final event for that record that `matches(final, summary)` accepts takes it; true when it did.
     * It is work of the set, so it is noted whichever scope is shown now.
     */
    function note(runId, event, matches = () => true) {
      const run = every().find(candidate => candidate.id === runId);
      const { type, key } = family.item;
      const final = run?.events.findLast(
        stored => stored.type === type && stored.done && stored[key] === event[key],
      );
      if (!final || !matches(final, run.summary)) return false;
      record(run, { at: new Date().toISOString(), ...event });
      return true;
    }

    /** note() in every retained set but runId's that `matches` accepts: the ones that show the same result. */
    function noteOthers(runId, event, matches) {
      for (const run of every()) if (run.id !== runId) note(run.id, event, matches);
    }

    /**
     * The newest retained set whose last final event for `record` `matches(final)` accepts, as { runId, name }, or
     * null: the set that decided a record a later event (note) belongs to.
     */
    function find(record, matches) {
      const { type, key } = family.item;
      for (const run of members().reverse()) {
        const final = run.events.findLast(
          stored => stored.type === type && stored.done && stored[key] === record,
        );
        if (final && matches(final)) return { runId: run.id, name: run.summary.name };
      }
      return null;
    }

    return {
      start,
      attach,
      detach,
      watch,
      list,
      summary,
      cancel,
      dismiss,
      note,
      noteOthers,
      find,
      /** The Workbench is quitting: stops every set of every kind and waits for them. */
      close,
      limits,
      get active() {
        return family.activeCount > 0;
      },
      get activeCount() {
        return family.activeCount;
      },
    };
  }

  return {
    family: register,
    /** Summaries of every retained set of every kind, newest first. */
    list: () => [...runs.values()].reverse().map(run => structuredClone(run.summary)),
    close,
    limits,
    /** Any set of any kind active: keeps a hosted worker busy (/internal/activity). */
    get active() {
      return activeCount > 0;
    },
    get activeCount() {
      return activeCount;
    },
  };
}

module.exports = { createReviewSetRegistry };
