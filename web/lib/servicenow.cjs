'use strict';

/**
 * ServiceNow Application Vulnerable Item (AVIT) import for the FP reviewer, and the Semgrep
 * preflight for agents whose proposals are validated with Semgrep. Mirrors
 * src/threatlint/servicenow.py so the CLI and Workbench produce the same findings artifact.
 * Credentials arrive per run from the UI (session memory) or the local AWS CLI and are never stored.
 */

const { HttpError } = require('./http.cjs');

const { dispositionState, CONSERVATIVE_NOTE } = require('./finding-disposition.cjs');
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
let clientModule;
const fromClient = () => (clientModule ??= require('./servicenow-client.cjs'));
const requestJson = (...args) => fromClient().requestJson(...args);
const accessToken = (...args) => fromClient().accessToken(...args);
let avitImportModule;
const fromAvitImport = () => (avitImportModule ??= require('./servicenow-avit-import.cjs'));
const viewMembers = (...args) => fromAvitImport().viewMembers(...args);
let metricsModule;
const fromMetrics = () => (metricsModule ??= require('./servicenow-metrics.cjs'));
let queriesModule;
const fromQueries = () => (queriesModule ??= require('./servicenow-queries.cjs'));
let attachmentsModule;
const fromAttachments = () => (attachmentsModule ??= require('./servicenow-attachments.cjs'));
const replaceReports = (...args) => fromAttachments().replaceReports(...args);
let recordsModule;
const fromRecords = () => (recordsModule ??= require('./servicenow-records.cjs'));
const fieldValue = (...args) => fromRecords().fieldValue(...args);
const flatten = (...args) => fromRecords().flatten(...args);
const parseAvitNumbers = (...args) => fromRecords().parseAvitNumbers(...args);
const isCodeSecurity = (...args) => fromRecords().isCodeSecurity(...args);
const fromCredentials = () => (credentialsModule ??= require('./servicenow-credentials.cjs'));

// AVR Closed state / substate for a false positive. The OAuth client cannot read sys_choice, so the values are
// fixed; THREATLINT_SNOW_FP_STATE / _SUBSTATE override them.
async function falsePositiveChoices() {
  return {
    state: process.env.THREATLINT_SNOW_FP_STATE || '3',
    substate: process.env.THREATLINT_SNOW_FP_SUBSTATE || '3',
  };
}

/**
 * Attaches the report files to the AVIT, then closes it as a false positive with a work note.
 * Attachments go first so an AVIT is never closed without its evidence. files: [{ name, content: Buffer, type }].
 */
async function closeAvitAsFalsePositive(
  credentials,
  number,
  { note, files },
  { fetchImpl = fetch, signal, reviewSemgrep } = {},
) {
  const [avit] = parseAvitNumbers(number);
  const { instance } = credentials;
  const headers = { Authorization: `Bearer ${await accessToken(credentials, fetchImpl, signal)}` };
  const lookup = new URLSearchParams({
    sysparm_query: `number=${avit}`,
    sysparm_display_value: 'all',
    sysparm_limit: '1',
  });
  const row = (
    await requestJson(
      fetchImpl,
      `${instance}/api/now/table/${AVIT_TABLE}?${lookup}`,
      { headers },
      signal,
    )
  ).result?.[0];
  const record = row && {
    sys_id: fieldValue(row.sys_id?.value ?? row.sys_id),
    fields: flatten(row),
    references: {},
  };
  if (!record?.sys_id || !/^[0-9a-f]{32}$/.test(record.sys_id))
    throw new HttpError(`${avit} was not found or is not readable by the OAuth client`, 404);
  // The same gate as resolveAvit, before anything is attached or changed.
  if (needsSemgrepReview(record.fields)) {
    if (!reviewSemgrep) throw new HttpError(SEMGREP_REVIEW_REQUIRED, 409);
    return reviewSemgrep(avit, record.fields);
  }
  const members = await viewMembers(instance, headers, [avit], fetchImpl, signal);
  record.inView = members ? members.has(avit) : null;
  const choices = await falsePositiveChoices(instance, headers, fetchImpl, signal);
  const { attachments } = files.length
    ? await replaceReports(
        instance,
        headers,
        { table: AVIT_TABLE, sysId: record.sys_id, number: avit },
        files,
        fetchImpl,
        signal,
      )
    : { attachments: [] };
  const update = {
    state: choices.state,
    substate: choices.substate,
    work_notes: note,
    close_notes: note,
  };
  const updated =
    (
      await requestJson(
        fetchImpl,
        `${instance}/api/now/table/${AVIT_TABLE}/${record.sys_id}?sysparm_fields=number,state,substate`,
        {
          method: 'PATCH',
          headers: { ...headers, 'Content-Type': 'application/json' },
          body: JSON.stringify(update),
        },
        signal,
      )
    ).result || {};
  // Business rules can hold a false-positive closure for approval; report what ServiceNow actually stored.
  const closed =
    String(updated.state) === String(choices.state) &&
    String(updated.substate) === String(choices.substate);
  return {
    avit,
    sysId: record.sys_id,
    url: `${instance}/nav_to.do?uri=${AVIT_TABLE}.do?sys_id=${record.sys_id}`,
    attachments,
    closed,
    state: updated.state ?? null,
    substate: updated.substate ?? null,
  };
}

// Work notes, exactly as src/threatlint/avit_resolve.py writes them.
const CLOSING_COMMENT = 'Closed by Threatlint as a false positive, see attached report.';
const TRUE_POSITIVE_COMMENT = 'True positive, see attached report.';
const AMBIGUOUS_COMMENT =
  'Ambiguous, see attached report. Left open pending the evidence the report names.';
const UNREADABLE = 'AVIT not readable by the integration account';

/** The AVIT's sys_id; an empty result (e.g. source=Invicti rows hidden from the OAuth client) is a clear error, not a crash. */
async function avitRecord(instance, headers, avit, fetchImpl, signal) {
  const lookup = new URLSearchParams({
    sysparm_query: `number=${avit}`,
    sysparm_display_value: 'all',
    sysparm_limit: '1',
  });
  const rows = (
    await requestJson(
      fetchImpl,
      `${instance}/api/now/table/${AVIT_TABLE}?${lookup}`,
      { headers },
      signal,
    )
  )?.result;
  const row = Array.isArray(rows) ? rows[0] : null;
  const sysId = row ? fieldValue(row.sys_id?.value ?? row.sys_id) : '';
  if (!/^[0-9a-f]{32}$/.test(sysId)) {
    throw Object.assign(
      new HttpError(
        `${UNREADABLE}: ServiceNow returned no readable row for ${avit}. Check the number, or ask for read access to this AVIT's source (Invicti AVITs are often hidden from the OAuth client).`,
        404,
      ),
      { code: 'avit_unreadable' },
    );
  }
  return { sysId, fields: flatten(row) };
}

async function updateAvit(instance, headers, sysId, values, fetchImpl, signal) {
  return (
    (
      await requestJson(
        fetchImpl,
        `${instance}/api/now/table/${AVIT_TABLE}/${sysId}?sysparm_fields=number,state,substate`,
        {
          method: 'PATCH',
          headers: { ...headers, 'Content-Type': 'application/json' },
          body: JSON.stringify(values),
        },
        signal,
      )
    ).result || {}
  );
}

/**
 * `threatlint avit resolve` for a report the Workbench wrote: replace earlier Threatlint reports with the files, then
 * FALSE POSITIVE -> close (state/substate 3/3) with CLOSING_COMMENT; TRUE POSITIVE (including unverified) -> work note, left open.
 */
const SEMGREP_REVIEW_REQUIRED =
  'This code-scanner false positive requires the shared Finding Review workflow so Semgrep rule tuning is validated before completion.';

/** A code-scanner AVIT, whose false-positive closure must go through the Semgrep review. */
function needsSemgrepReview(fields) {
  const source = [
    'source',
    'scanner',
    'u_security_finding_source',
    'security_finding_source',
    'finding_source',
  ]
    .map(name => fields[name] || '')
    .join(' ');
  return isCodeSecurity({ fields }) || /semgrep|\b(?:sast|sca|secrets)\b/i.test(source);
}

async function resolveAvit(
  credentials,
  number,
  { disposition, unverified = false, files = [] },
  { fetchImpl = fetch, signal, reviewSemgrep } = {},
) {
  const [avit] = parseAvitNumbers(number);
  if (!['TRUE POSITIVE', 'FALSE POSITIVE', 'AMBIGUOUS'].includes(disposition))
    throw new HttpError(`${avit} has no TRUE POSITIVE / FALSE POSITIVE disposition`);
  ({ disposition, unverified } = dispositionState(disposition, unverified));
  const { instance } = credentials;
  const headers = { Authorization: `Bearer ${await accessToken(credentials, fetchImpl, signal)}` };
  const { sysId, fields } = await avitRecord(instance, headers, avit, fetchImpl, signal);
  if (disposition === 'FALSE POSITIVE' && needsSemgrepReview(fields)) {
    if (!reviewSemgrep) throw new HttpError(SEMGREP_REVIEW_REQUIRED, 409);
    return reviewSemgrep(avit, fields);
  }
  // Attach first so an AVIT is never closed without its evidence. ServiceNow cannot overwrite an attachment,
  // so earlier Threatlint reports for this AVIT are deleted before the new ones are uploaded.
  const { attachments, removed } = files.length
    ? await replaceReports(
        instance,
        headers,
        { table: AVIT_TABLE, sysId, number: avit },
        files,
        fetchImpl,
        signal,
      )
    : { attachments: [], removed: 0 };
  const falsePositive = disposition === 'FALSE POSITIVE';
  const note = falsePositive
    ? CLOSING_COMMENT
    : unverified
      ? CONSERVATIVE_NOTE
      : TRUE_POSITIVE_COMMENT;
  const values = { work_notes: note };
  const choices = falsePositive ? await falsePositiveChoices() : null;
  if (choices)
    Object.assign(values, { state: choices.state, substate: choices.substate, close_notes: note });
  const stored = await updateAvit(instance, headers, sysId, values, fetchImpl, signal);
  // As in avit_resolve.py: the state decides whether it closed; a cleared substate is reported, not failed.
  const closed = choices ? String(stored.state) === String(choices.state) : false;
  return {
    avit,
    disposition,
    unverified,
    action: falsePositive ? (closed ? 'closed' : 'close not applied') : 'noted',
    note,
    closed,
    leftOpen: !falsePositive,
    sysId,
    url: `${instance}/nav_to.do?uri=${AVIT_TABLE}.do?sys_id=${sysId}`,
    attachments,
    removed,
    state: stored.state ?? null,
    substate: stored.substate ?? null,
    ...(choices && closed && String(stored.substate) !== String(choices.substate)
      ? {
          substateNote: `ServiceNow stored substate ${stored.substate || 'blank'}, not ${choices.substate}`,
        }
      : {}),
  };
}

module.exports = {
  access: (...args) => fromCredentials().access(...args),
  AVIT_TABLE,
  reportFamily: (...args) => fromRecords().reportFamily(...args),
  AVIT_PATTERN,
  isCodeSecurity,
  SEMGREP_AGENTS,
  SEMGREP_INSTALL,
  parseAvitNumbers,
  parseReviewTicket: (...args) => fromAttachments().parseReviewTicket(...args),
  validateInstanceUrl: (...args) => fromCredentials().validateInstanceUrl(...args),
  validateCredentials: (...args) => fromCredentials().validateCredentials(...args),
  attachReview: (...args) => fromAttachments().attachReview(...args),
  readParameters: (...args) => parameterStore().readParameters(...args),
  readParameterStore: (...args) => fromCredentials().readParameterStore(...args),
  fetchAvits: (...args) => fromAvitImport().fetchAvits(...args),
  closeAvitAsFalsePositive,
  resolveAvit,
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
