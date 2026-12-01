'use strict';

/**
 * Resolve and close: the only ServiceNow flows that change an AVIT's fields. Each attaches the
 * report first, refuses a code-scanner false positive without the Semgrep review, and reports the
 * state ServiceNow stored. Mirrors src/threatlint/avit_resolve.py. servicenow.cjs loads this file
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
} = require('./servicenow-records.cjs');
const { viewMembers } = require('./servicenow-avit-import.cjs');
const { replaceReports } = require('./servicenow-attachments.cjs');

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

module.exports = { closeAvitAsFalsePositive, resolveAvit };
