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
const { requestJson, accessToken } = require('./servicenow-client.cjs');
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

module.exports = { resolveAvit };
