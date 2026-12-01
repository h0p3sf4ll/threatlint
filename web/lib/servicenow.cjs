'use strict';

/**
 * ServiceNow Application Vulnerable Item (AVIT) import for the FP reviewer, and the Semgrep
 * preflight for agents whose proposals are validated with Semgrep. Mirrors
 * src/threatlint/servicenow.py so the CLI and Workbench produce the same findings artifact.
 * Credentials arrive per run from the UI (session memory) or the local AWS CLI and are never stored.
 */

// Loaded on first use: semgrep-preflight.cjs runs the Semgrep CLI and is not needed at start-up.
let semgrepPreflight;
const preflight = () => (semgrepPreflight ??= require('./semgrep-preflight.cjs'));

const AVIT_TABLE = 'sn_vul_app_vulnerable_item';
// AVIT numbers per ServiceNow numberIN query. Not a review limit: longer lists are fetched in several queries.
const AVIT_QUERY_CHUNK = 50;
const METRICS_PAGE_SIZE = 100;
const METRICS_CREATION_LAG_MS = 60_000;
// AVIT plus 7 to 15 digits: AVIT000000095938462 (CodeSecurity) or AVIT0042599 (other tools/views).
const AVIT_PATTERN = /^AVIT\d{7,15}$/;

// Agents whose proposals are validated with Semgrep CLI.
const SEMGREP_AGENTS = new Set(['appsec-fp-reviewer']);
const SEMGREP_INSTALL =
  'Install Semgrep CLI before running the Finding Review agent: `python3 -m pip install semgrep` (or `brew install semgrep`), confirm with `semgrep --version`, then retry.';

// Loaded on first use: parameter-store.cjs runs the AWS CLI, servicenow-credentials.cjs reads saved settings.
let parameterStoreModule;
const parameterStore = () => (parameterStoreModule ??= require('./parameter-store.cjs'));
let credentialsModule;
let avitImportModule;
const fromAvitImport = () => (avitImportModule ??= require('./servicenow-avit-import.cjs'));
let metricsModule;
const fromMetrics = () => (metricsModule ??= require('./servicenow-metrics.cjs'));
let queriesModule;
const fromQueries = () => (queriesModule ??= require('./servicenow-queries.cjs'));
let attachmentsModule;
const fromAttachments = () => (attachmentsModule ??= require('./servicenow-attachments.cjs'));
let resolveModule;
const fromResolve = () => (resolveModule ??= require('./servicenow-resolve.cjs'));
let recordsModule;
const fromRecords = () => (recordsModule ??= require('./servicenow-records.cjs'));
const fromCredentials = () => (credentialsModule ??= require('./servicenow-credentials.cjs'));

// Work notes, exactly as src/threatlint/avit_resolve.py writes them.
const CLOSING_COMMENT = 'Closed by Threatlint as a false positive, see attached report.';
const TRUE_POSITIVE_COMMENT = 'True positive, see attached report.';
const AMBIGUOUS_COMMENT =
  'Ambiguous, see attached report. Left open pending the evidence the report names.';
const UNREADABLE = 'AVIT not readable by the integration account';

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
  readParameters: (...args) => parameterStore().readParameters(...args),
  readParameterStore: (...args) => fromCredentials().readParameterStore(...args),
  fetchAvits: (...args) => fromAvitImport().fetchAvits(...args),
  closeAvitAsFalsePositive: (...args) => fromResolve().closeAvitAsFalsePositive(...args),
  resolveAvit: (...args) => fromResolve().resolveAvit(...args),
  avitsMarkdown: (...args) => fromAvitImport().avitsMarkdown(...args),
  loadAvitAttachment: (...args) => fromAvitImport().loadAvitAttachment(...args),
  semgrepVersion: (...args) => preflight().semgrepVersion(...args),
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
