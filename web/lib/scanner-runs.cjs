'use strict';

/**
 * DefectDojo and SonarQube review sets: findings named by reference or found by a filter, reviewed by
 * scanner-batch.cjs, in the review-set registry every kind of set shares (review-set-registry.cjs: outliving the page,
 * the set limit and names shared with ServiceNow sets, logs, watchers, retention, Stop and Dismiss).
 *
 * Their messages are the scanner_* family, parallel to ServiceNow's avit_* one: scanner_run_start opens a set's log,
 * scanner_batch_replay replays it, and scanner_run_update / scanner_run_removed carry its lifecycle. A set's summary
 * counts its findings by verdict: false positive, true positive, ambiguous (any other disposition), error, and
 * skipped (cancelled). A set searching with a filter is 'searching' until the search names its findings.
 *
 * Nothing is posted to DefectDojo or SonarQube during a set: each reviewed finding is posted on its own, once the user
 * confirms (scanner-batch.cjs resolve). A post made from a set's view joins that set's log as scanner_posted, with
 * what the tool did, so every page and every replay shows the finding posted; the summary counts them as `posted`.
 * Another set showing the same report (it shared the finding) records the post too.
 */

const scanners = require('./scanners.cjs');
const { createReviewSetRegistry } = require('./review-set-registry.cjs');

const VERDICTS = { 'FALSE POSITIVE': 'falsePositive', 'TRUE POSITIVE': 'truePositive' };
// What a set's log keeps of a post: the lines the tool's resolve reported, as the page shows them, within bounds.
const POSTED_LINES = 20;
const POSTED_LINE_LENGTH = 300;

/** The summary bucket of a finding's final event. */
function resultOf(event) {
  if (event.stage === 'error') return 'error';
  if (event.stage === 'cancelled') return 'skipped';
  return VERDICTS[event.disposition] || 'ambiguous';
}

/** The canonical tool id ('dojo' or 'sonar') a start names, or undefined: echoed when a start is refused. */
function scannerTool(value) {
  try {
    return scanners.tool(value).id;
  } catch {
    return undefined;
  }
}

/**
 * `registry` is the Workbench's review-set registry; without one (tests) the sets get their own, built from the
 * other options (`maxSets`, `maxFinished`, `finishedEventBudget`, `activeEventBudget`).
 */
function createScannerRuns(scannerBatch, { registry, ...options } = {}) {
  const runs = (
    registry || createReviewSetRegistry({ ...options, slots: scannerBatch.slots ?? null })
  ).family({
    messages: {
      update: 'scanner_run_update',
      removed: 'scanner_run_removed',
      complete: 'scanner_batch_complete',
      error: 'scanner_batch_error',
    },
    item: { type: 'scanner_item', key: 'reference', call: 'agentTool', result: resultOf },
    results: ['falsePositive', 'truePositive', 'ambiguous', 'error', 'skipped'],
    plan(message) {
      const { toolId, references, filter, execution, organization } = scannerBatch.plan(
        message ?? {},
      );
      const searching = filter.length > 0;
      return {
        kind: toolId,
        status: searching ? 'searching' : 'running',
        fields: {
          input: { references: references.length, filter: searching },
          preview: references.length ? references.slice(0, 3) : ['filter'],
          total: null,
          execution: { maxConcurrency: execution.maxConcurrency },
          posted: 0,
        },
        organization,
        // The findings posted from the set: a finding posted again counts once.
        state: { posted: new Set() },
        event: {
          type: 'scanner_run_start',
          tool: toolId,
          references,
          filter: searching,
          execution,
        },
        endFields: { tool: toolId },
        execute: (send, controller, context) =>
          scannerBatch.run(message, send, controller, context),
      };
    },
    account(event, summary, state) {
      if (event.type === 'scanner_posted') {
        state.posted.add(event.reference);
        summary.posted = state.posted.size;
        return true;
      }
      if (event.type !== 'scanner_batch_start') return false;
      summary.total = event.references.length;
      summary.preview = event.references.slice(0, 3);
      if (summary.status === 'searching') summary.status = 'running';
      return true;
    },
  });

  /**
   * Records a confirmed post (scanner-batch.cjs resolve) in the set the page posted it from: only a retained set of
   * that tool whose result for the finding is the posted report takes it. The event holds the tool, the reference,
   * the outcome lines and when, never a credential. True when recorded.
   *
   * A finding two sets shared was reviewed once, and both show that one report, so the post is recorded in every
   * retained set of the tool showing it: none of them offers Post again, which would add the tool's note twice. That
   * holds whichever scope is shown when the post ends: the person may have switched while it ran.
   */
  function posted(runId, { tool, reference, reportId, lines }) {
    const event = {
      type: 'scanner_posted',
      tool,
      reference,
      lines: (Array.isArray(lines) ? lines : [])
        .filter(line => typeof line === 'string')
        .slice(0, POSTED_LINES)
        .map(line => line.replace(/^\s*[✓!]\s*/, '').slice(0, POSTED_LINE_LENGTH)),
    };
    const shows = (final, set) => set.kind === tool && final.report?.id === reportId;
    if (!runs.note(runId, event, shows)) return false;
    runs.noteOthers(runId, event, shows);
    return true;
  }
  return Object.assign(runs, { posted });
}

module.exports = { createScannerRuns, scannerTool };
