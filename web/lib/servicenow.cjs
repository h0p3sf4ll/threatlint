'use strict';

/**
 * ServiceNow for the Workbench: AVIT import for the findings reviewer, metrics, Insights counts and pages,
 * review attachment, resolve and close. Mirrors src/threatlint/servicenow.py so the CLI and
 * Workbench produce the same findings artifact. Credentials arrive per run from the UI (session
 * memory) or the local AWS CLI and are never stored.
 *
 * This file loads at Workbench start-up, so it holds only the exported constants and one forwarder
 * per exported function. Each forwarder names the module that holds the code, and that module
 * loads on its first call:
 * - servicenow-records.cjs: AVIT numbers, field values, reference links, report file names
 * - servicenow-client.cjs: the HTTP request and the client-credentials token
 * - servicenow-credentials.cjs: instance URL, client ID and secret, Parameter Store references
 * - servicenow-avit-import.cjs: the findings artifact for the findings reviewer
 * - servicenow-metrics.cjs: the scoped metrics sync
 * - servicenow-queries.cjs: aggregate counts, Issue Management pages, type-ahead values
 * - servicenow-attachments.cjs: report replacement and review-ticket attachment (no field changes)
 * - servicenow-resolve.cjs: resolveAvit, the only flow that changes an AVIT
 * - parameter-store.cjs and semgrep-preflight.cjs: the AWS and Semgrep CLIs
 * The family reads the exported constants from here; this file requires none of it while loading.
 * It requires only http.cjs, which start-up has already loaded.
 */

const { HttpError, loadOnFirstUse } = require('./http.cjs');

const AVIT_TABLE = 'sn_vul_app_vulnerable_item';
// AVIT numbers per ServiceNow numberIN query. Not a review limit: longer lists are fetched in several queries.
const AVIT_QUERY_CHUNK = 50;
const METRICS_PAGE_SIZE = 100;
const METRICS_CREATION_LAG_MS = 60_000;
// AVIT plus 7 to 15 digits: AVIT000000095938462 (CodeSecurity) or AVIT0042599 (other tools/views).
const AVIT_PATTERN = /^AVIT\d{7,15}$/;

// Agents whose proposals are validated with Semgrep CLI.
const SEMGREP_AGENTS = new Set(['appsec-findings-reviewer']);
const SEMGREP_INSTALL =
  'Install Semgrep CLI before running the Finding Review agent: `python3 -m pip install semgrep` (or `brew install semgrep`), confirm with `semgrep --version`, then retry.';

// Work notes, exactly as src/threatlint/avit_resolve.py writes them.
const CLOSING_COMMENT = 'Closed by Threatlint as a false positive, see attached report.';
const TRUE_POSITIVE_COMMENT = 'True positive, see attached report.';
const AMBIGUOUS_COMMENT =
  'Ambiguous, see attached report. Left open pending the evidence the report names.';
const UNREADABLE = 'AVIT not readable by the integration account';

/** What every forwarder throws (status 500) when the module behind it cannot be loaded. */
const SERVICENOW_UNAVAILABLE =
  'ServiceNow support could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';

/**
 * A loader that requires its module on the first call and returns the same exports after that. A
 * failed load carries absolute paths and a require stack, so it throws SERVICENOW_UNAVAILABLE instead,
 * and the next call tries again.
 */
const once = load => loadOnFirstUse(load, () => new HttpError(SERVICENOW_UNAVAILABLE, 500));
const fromRecords = once(() => require('./servicenow-records.cjs'));
const fromCredentials = once(() => require('./servicenow-credentials.cjs'));
const fromAvitImport = once(() => require('./servicenow-avit-import.cjs'));
const fromMetrics = once(() => require('./servicenow-metrics.cjs'));
const fromQueries = once(() => require('./servicenow-queries.cjs'));
const fromAttachments = once(() => require('./servicenow-attachments.cjs'));
const fromResolve = once(() => require('./servicenow-resolve.cjs'));
const fromParameterStore = once(() => require('./parameter-store.cjs'));
const fromSemgrepPreflight = once(() => require('./semgrep-preflight.cjs'));

module.exports = {
  access: (...args) => fromCredentials().access(...args),
  AVIT_TABLE,
  reportFamily: (...args) => fromRecords().reportFamily(...args),
  AVIT_PATTERN,
  isCodeSecurity: (...args) => fromRecords().isCodeSecurity(...args),
  SEMGREP_AGENTS,
  SEMGREP_INSTALL,
  parseAvitNumbers: (...args) => fromRecords().parseAvitNumbers(...args),
  parseReviewTicket: (...args) => fromAttachments().parseReviewTicket(...args),
  validateInstanceUrl: (...args) => fromCredentials().validateInstanceUrl(...args),
  validateCredentials: (...args) => fromCredentials().validateCredentials(...args),
  attachReview: (...args) => fromAttachments().attachReview(...args),
  readParameters: (...args) => fromParameterStore().readParameters(...args),
  readParameterStore: (...args) => fromCredentials().readParameterStore(...args),
  fetchAvits: (...args) => fromAvitImport().fetchAvits(...args),
  resolveAvit: (...args) => fromResolve().resolveAvit(...args),
  avitsMarkdown: (...args) => fromAvitImport().avitsMarkdown(...args),
  loadAvitAttachment: (...args) => fromAvitImport().loadAvitAttachment(...args),
  semgrepVersion: (...args) => fromSemgrepPreflight().semgrepVersion(...args),
  fetchAvitMetrics: (...args) => fromMetrics().fetchAvitMetrics(...args),
  validateMetricsScope: (...args) => fromMetrics().validateMetricsScope(...args),
  fetchAvitAggregate: (...args) => fromQueries().fetchAvitAggregate(...args),
  fetchAvitPage: (...args) => fromQueries().fetchAvitPage(...args),
  fetchAvitContextValues: (...args) => fromQueries().fetchAvitContextValues(...args),
  validateAggregateFilters: (...args) => fromQueries().validateAggregateFilters(...args),
  aggregateQuery: (...args) => fromQueries().aggregateQuery(...args),
  aggregateColumns: (...args) => fromQueries().aggregateColumns(...args),
  METRICS_PAGE_SIZE,
  AVIT_QUERY_CHUNK,
  METRICS_CREATION_LAG_MS,
  CLOSING_COMMENT,
  TRUE_POSITIVE_COMMENT,
  AMBIGUOUS_COMMENT,
  UNREADABLE,
};
