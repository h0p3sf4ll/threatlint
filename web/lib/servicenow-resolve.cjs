'use strict';

/**
 * resolveAvit: the only ServiceNow flow that changes an AVIT's fields. It attaches the report first,
 * refuses a code-scanner false positive without the Semgrep review, and reports the state
 * ServiceNow stored. Mirrors src/threatlint/avit_resolve.py. servicenow.cjs loads this file
 * on first use.
 */

const { HttpError } = require('./http.cjs');
const { dispositionState, CONSERVATIVE_NOTE } = require('./finding-disposition.cjs');
const {
  AVIT_TABLE,
  CLOSING_COMMENT,
  TRUE_POSITIVE_COMMENT,
  UNREADABLE,
} = require('./servicenow.cjs');
const {
  requestJson,
  accessToken,
  ServiceNowStepError,
  stepFailure,
} = require('./servicenow-client.cjs');
const {
  fieldValue,
  flatten,
  parseAvitNumbers,
  isCodeSecurity,
  falsePositiveCodes,
} = require('./servicenow-records.cjs');
const { replaceReports } = require('./servicenow-attachments.cjs');

// The false-positive codes from the environment, read when a closure is about to be sent (see
// falsePositiveCodes). Nothing is fetched from ServiceNow, and falsePositiveCodes is synchronous, so this
// need not be async. It is kept async only so that resolveAvit's await between the report attachments
// and the update, and the turn it yields there, stay exactly as they are.
async function falsePositiveChoices() {
  return falsePositiveCodes();
}

/**
 * The AVIT's sys_id. A refused lookup and an empty result (e.g. source=Invicti rows hidden from the OAuth
 * client) are avit_unreadable step errors that name the AVIT; source is the scan source of the import
 * being posted, and only an Invicti one adds the Invicti remedy.
 */
async function avitRecord(instance, headers, avit, fetchImpl, signal, source = '') {
  const lookup = new URLSearchParams({
    sysparm_query: `number=${avit}`,
    sysparm_display_value: 'all',
    sysparm_limit: '1',
  });
  let rows;
  try {
    rows = (
      await requestJson(
        fetchImpl,
        `${instance}/api/now/table/${AVIT_TABLE}?${lookup}`,
        { headers },
        signal,
      )
    )?.result;
  } catch (error) {
    if (!signal?.aborted && [403, 404].includes(error.upstreamStatus))
      throw new ServiceNowStepError({
        lead: UNREADABLE,
        record: avit,
        step: 'lookup',
        status: 404,
        upstreamStatus: error.upstreamStatus,
        code: 'avit_unreadable',
        what: `ServiceNow refused to read ${avit} from the ${AVIT_TABLE} table`,
        remedy: `Give the integration account read access to the ${AVIT_TABLE} table, then retry.`,
      });
    throw stepFailure(error, { record: avit, step: 'lookup', table: AVIT_TABLE, signal });
  }
  const row = Array.isArray(rows) ? rows[0] : null;
  const sysId = row ? fieldValue(row.sys_id?.value ?? row.sys_id) : '';
  if (!/^[0-9a-f]{32}$/.test(sysId)) {
    throw new ServiceNowStepError({
      lead: UNREADABLE,
      record: avit,
      step: 'lookup',
      status: 404,
      code: 'avit_unreadable',
      what: `no AVIT ${avit} exists, or the integration account cannot see it (ServiceNow returned no readable row)`,
      remedy:
        source === 'invicti'
          ? 'Check the number, or ask for read access to Invicti AVITs; they are often hidden from the OAuth client.'
          : 'Check the number, or ask the ServiceNow admin for read access to this AVIT and its source.',
    });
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

/**
 * `threatlint avit resolve` for a report the Workbench wrote: replace earlier Threatlint reports with the files, then
 * FALSE POSITIVE -> close (state/substate 3/3) with CLOSING_COMMENT; TRUE POSITIVE (including unverified) -> work note, left open.
 * options.source is the scan source of the import being posted ('invicti' adds the Invicti remedy to a hidden AVIT).
 * Each ServiceNow failure is a ServiceNowStepError naming the AVIT, the step, the HTTP status and a remedy.
 */
async function resolveAvit(
  credentials,
  number,
  { disposition, unverified = false, files = [] },
  { fetchImpl = fetch, signal, reviewSemgrep, source = '' } = {},
) {
  const [avit] = parseAvitNumbers(number);
  if (!['TRUE POSITIVE', 'FALSE POSITIVE', 'AMBIGUOUS'].includes(disposition))
    throw new HttpError(`${avit} has no TRUE POSITIVE / FALSE POSITIVE disposition`);
  ({ disposition, unverified } = dispositionState(disposition, unverified));
  const { instance } = credentials;
  let token;
  try {
    token = await accessToken(credentials, fetchImpl, signal);
  } catch (error) {
    throw stepFailure(error, { record: avit, step: 'token', signal });
  }
  const headers = { Authorization: `Bearer ${token}` };
  const { sysId, fields } = await avitRecord(instance, headers, avit, fetchImpl, signal, source);
  if (disposition === 'FALSE POSITIVE' && needsSemgrepReview(fields)) {
    if (!reviewSemgrep) throw new HttpError(SEMGREP_REVIEW_REQUIRED, 409);
    return reviewSemgrep(avit, fields);
  }
  const falsePositive = disposition === 'FALSE POSITIVE';
  const verdict = falsePositive ? 'false-positive closure' : 'work note';
  const url = `${instance}/nav_to.do?uri=${AVIT_TABLE}.do?sys_id=${sysId}`;
  // Attach first so an AVIT is never closed without its evidence. ServiceNow cannot overwrite an attachment,
  // so earlier Threatlint reports for this AVIT are deleted before the new ones are uploaded.
  let replaced = { attachments: [], removed: 0 };
  if (files.length) {
    try {
      replaced = await replaceReports(
        instance,
        headers,
        { table: AVIT_TABLE, sysId, number: avit },
        files,
        fetchImpl,
        signal,
      );
    } catch (error) {
      // The report is on the AVIT but its one-page summary is not, so the verdict was not applied
      // either: the outcome says both and links to the AVIT.
      if (!Array.isArray(error?.attached) || !(error instanceof ServiceNowStepError)) throw error;
      throw Object.assign(
        stepFailure(error, {
          record: avit,
          step: error.step,
          table: AVIT_TABLE,
          signal,
          lead: `The report was attached to ${avit}, but its one-page summary was not, so the ${verdict} was not applied`,
        }),
        { attached: error.attached, removed: error.removed, url },
      );
    }
  }
  const { attachments, removed } = replaced;
  const note = falsePositive
    ? CLOSING_COMMENT
    : unverified
      ? CONSERVATIVE_NOTE
      : TRUE_POSITIVE_COMMENT;
  const values = { work_notes: note };
  const choices = falsePositive ? await falsePositiveChoices() : null;
  if (choices)
    Object.assign(values, { state: choices.state, substate: choices.substate, close_notes: note });
  let stored;
  try {
    stored = await updateAvit(instance, headers, sysId, values, fetchImpl, signal);
  } catch (error) {
    const failure = stepFailure(error, {
      record: avit,
      step: 'update-record',
      table: AVIT_TABLE,
      signal,
      lead: attachments.length
        ? `The report was attached to ${avit}, but the ${verdict} was not applied`
        : `Could not update ${avit}`,
    });
    // The report is on the AVIT though its verdict is not: the outcome says so and links to it.
    if (attachments.length && failure instanceof ServiceNowStepError)
      Object.assign(failure, { attached: attachments, removed, url });
    throw failure;
  }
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
    url,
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

module.exports = { resolveAvit };
