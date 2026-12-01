'use strict';

/**
 * Report replacement and review-ticket attachment. ServiceNow cannot overwrite an attachment, so
 * earlier Threatlint reports are deleted and the deletion confirmed before anything is uploaded.
 * Nothing here changes a record's fields. servicenow.cjs loads this file on first use.
 */

const { createHash } = require('node:crypto');
const fs = require('node:fs');
const { HttpError, loadOnFirstUse } = require('./http.cjs');
const { AVIT_TABLE, AVIT_PATTERN } = require('./servicenow.cjs');
const { requestJson, accessToken } = require('./servicenow-client.cjs');
const { SYS_ID_PATTERN, fieldValue, reportFamily } = require('./servicenow-records.cjs');

const SCTASK_PATTERN = /^SCTASK\d{7,10}$/;
const ISST_PATTERN = /^ISST\d{7,15}$/;
const TABLE_PATTERN = /^[a-z][a-z0-9_]{1,79}$/;

function parseReviewTicket(value) {
  const number = typeof value === 'string' ? value.trim().toUpperCase() : '';
  if (!AVIT_PATTERN.test(number) && !SCTASK_PATTERN.test(number) && !ISST_PATTERN.test(number)) {
    throw new HttpError(
      'Enter one ServiceNow record number: AVIT or ISST plus 7 to 15 digits, or SCTASK plus 7 to 10 digits.',
    );
  }
  return number;
}

async function attachFile(instance, headers, sysId, file, fetchImpl, signal, table = AVIT_TABLE) {
  const query = new URLSearchParams({
    table_name: table,
    table_sys_id: sysId,
    file_name: file.name,
  });
  return (
    (
      await requestJson(
        fetchImpl,
        `${instance}/api/now/attachment/file?${query}`,
        { method: 'POST', headers: { ...headers, 'Content-Type': file.type }, body: file.content },
        signal,
      )
    ).result || {}
  );
}

/** IDs of earlier Threatlint reports for `number` on this record. Unrelated attachments are never listed. */
async function reportAttachments(instance, headers, { table, sysId, number }, fetchImpl, signal) {
  const family = reportFamily(number);
  const ids = new Set();
  const limit = 200;
  for (let offset = 0; offset < 2000; offset += limit) {
    const query = new URLSearchParams({
      sysparm_query: `table_name=${table}^table_sys_id=${sysId}^file_nameLIKE${number}-threatlint-^ORDERBYsys_id`,
      sysparm_fields: 'sys_id,file_name,table_name,table_sys_id',
      sysparm_limit: String(limit),
      sysparm_offset: String(offset),
    });
    const rows = (
      await requestJson(fetchImpl, `${instance}/api/now/attachment?${query}`, { headers }, signal)
    )?.result;
    if (
      !Array.isArray(rows) ||
      rows.some(row => !row || typeof row !== 'object' || !fieldValue(row.file_name))
    ) {
      throw new HttpError(
        `ServiceNow did not return a readable attachment list for ${number}; no new report was uploaded`,
        502,
      );
    }
    for (const row of rows) {
      if (!family.test(fieldValue(row.file_name))) continue;
      const id = fieldValue(row.sys_id?.value ?? row.sys_id);
      if (
        !SYS_ID_PATTERN.test(id) ||
        ids.has(id) ||
        fieldValue(row.table_name) !== table ||
        fieldValue(row.table_sys_id?.value ?? row.table_sys_id) !== sysId
      ) {
        throw new HttpError(
          `ServiceNow did not identify a previous report for ${number} on this record; no new report was uploaded`,
          502,
        );
      }
      ids.add(id);
    }
    if (rows.length < limit) return ids;
  }
  throw new HttpError(
    `The attachment list for ${number} exceeded the review limit; no new report was uploaded`,
    502,
  );
}

/**
 * ServiceNow cannot overwrite an attachment. Delete every earlier Threatlint report for `number` on the record,
 * confirm they are gone, then upload `files`. Nothing is uploaded unless the deletion is confirmed.
 * Returns { removed, attachments: [{ name, sysId }] }. Matches src/threatlint/avit_resolve.py replace_reports.
 */
async function replaceReports(instance, headers, target, files, fetchImpl, signal) {
  const { table, sysId, number, label = number } = target;
  const previous = await reportAttachments(instance, headers, target, fetchImpl, signal);
  if (previous.size) {
    let failure = null;
    for (const id of [...previous].sort()) {
      try {
        await requestJson(
          fetchImpl,
          `${instance}/api/now/attachment/${id}`,
          { method: 'DELETE', headers },
          signal,
        );
      } catch (error) {
        if (signal?.aborted) throw error;
        failure = error;
      } // A timed-out request may still have deleted it.
    }
    let remaining;
    try {
      remaining = await reportAttachments(instance, headers, target, fetchImpl, signal);
    } catch (error) {
      if (signal?.aborted) throw error;
      throw new HttpError(
        `Could not confirm removal of the previous Threatlint report for ${number} from ${label}; no new report was uploaded. ${error.message}`,
        502,
      );
    }
    if (remaining.size) {
      throw new HttpError(
        `Could not remove the previous Threatlint report for ${number} from ${label}; no new report was uploaded. ${failure?.message || 'ServiceNow still lists a previous report'}`,
        502,
      );
    }
  }
  const attachments = [];
  for (const [index, file] of files.entries()) {
    let id = '';
    try {
      const uploaded = await attachFile(instance, headers, sysId, file, fetchImpl, signal, table);
      id = fieldValue(uploaded.sys_id?.value ?? uploaded.sys_id);
    } catch (error) {
      if (signal?.aborted) throw error;
    }
    if (!SYS_ID_PATTERN.test(id)) {
      throw new HttpError(
        index
          ? `The report for ${number} was attached to ${label}, but its one-page summary could not be confirmed; the record was not changed further. Run it again to replace both.`
          : previous.size
            ? `The previous Threatlint report for ${number} was removed from ${label}, but the replacement ${file.name} could not be confirmed. Check the record before retrying.`
            : `ServiceNow did not confirm the ${file.name} attachment for ${label}. Check the record before retrying.`,
        502,
      );
    }
    attachments.push({ name: file.name, sysId: id });
  }
  return { removed: previous.size, attachments };
}

function unreadableRecord(number) {
  return Object.assign(
    new HttpError(
      `${number} was not found or is not readable by the integration account. Check the number and table access.`,
      404,
    ),
    { code: 'review_ticket_unreadable' },
  );
}

async function reviewTicketRecord(instance, headers, table, number, fetchImpl, signal) {
  const query = new URLSearchParams({
    sysparm_query: `number=${number}`,
    sysparm_display_value: 'all',
    sysparm_limit: '2',
    sysparm_fields: 'sys_id,number,sys_class_name',
  });
  let rows;
  try {
    rows = (
      await requestJson(
        fetchImpl,
        `${instance}/api/now/table/${table}?${query}`,
        { headers },
        signal,
      )
    ).result;
  } catch (error) {
    if ([403, 404].includes(error.upstreamStatus)) throw unreadableRecord(number);
    throw error;
  }
  if (!Array.isArray(rows) || rows.length > 1)
    throw new HttpError(`ServiceNow did not return a unique record for ${number}`, 502);
  if (!rows.length) return null;
  const row = rows[0];
  const sysId = fieldValue(row?.sys_id?.value ?? row?.sys_id);
  if (fieldValue(row?.number) !== number || !SYS_ID_PATTERN.test(sysId))
    throw new HttpError(`ServiceNow returned an unexpected record identity for ${number}`, 502);
  return { table, sysId, concrete: fieldValue(row?.sys_class_name?.value ?? row?.sys_class_name) };
}

async function isstMetadataTable(instance, headers, fetchImpl, signal) {
  const query = new URLSearchParams({
    sysparm_query: 'labelLIKEInformation Security',
    sysparm_fields: 'name,label',
    sysparm_limit: '100',
  });
  let rows;
  try {
    rows = (
      await requestJson(
        fetchImpl,
        `${instance}/api/now/table/sys_db_object?${query}`,
        { headers },
        signal,
      )
    ).result;
  } catch (error) {
    if (error.upstreamStatus === 403) return '';
    throw error;
  }
  if (!Array.isArray(rows) || rows.length >= 100) return '';
  const candidates = [
    ...new Set(
      rows
        .filter(
          row => /security/i.test(fieldValue(row?.label)) && /task/i.test(fieldValue(row?.label)),
        )
        .map(row => fieldValue(row?.name))
        .filter(name => TABLE_PATTERN.test(name) && name !== 'task'),
    ),
  ];
  if (candidates.length > 1)
    throw new HttpError(
      'Several Information Security task tables are available. Set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table.',
      409,
    );
  return candidates[0] || '';
}

/** ISSTs are instance-specific task subclasses. Read the concrete record and agree on both identifiers before posting. */
async function reviewTicketTarget(instance, headers, number, fetchImpl, signal) {
  const get = table => reviewTicketRecord(instance, headers, table, number, fetchImpl, signal);
  if (!ISST_PATTERN.test(number)) {
    const target = await get(AVIT_PATTERN.test(number) ? AVIT_TABLE : 'sc_task');
    if (!target) throw unreadableRecord(number);
    return target;
  }
  const configured = (process.env.THREATLINT_SNOW_ISST_TABLE || '').trim();
  if (configured && (!TABLE_PATTERN.test(configured) || configured === 'task'))
    throw new HttpError('THREATLINT_SNOW_ISST_TABLE must name the concrete ISST table');
  let parent;
  try {
    parent = await get('task');
  } catch (error) {
    if (error.code !== 'review_ticket_unreadable') throw error;
  }
  const table =
    parent?.concrete && parent.concrete !== 'task'
      ? parent.concrete
      : configured || (await isstMetadataTable(instance, headers, fetchImpl, signal));
  if (!table)
    throw new HttpError(
      `The concrete table for ${number} could not be determined. Give the integration account read access to the task or set THREATLINT_SNOW_ISST_TABLE.`,
      404,
    );
  if (!TABLE_PATTERN.test(table))
    throw new HttpError(`ServiceNow returned an invalid ISST table for ${number}`, 502);
  const target = await get(table);
  if (!target) throw unreadableRecord(number);
  if (parent && parent.sysId !== target.sysId)
    throw new HttpError(`The task and ISST record identities for ${number} do not match`, 502);
  return target;
}

const pendingReviewAttachments = new Set();

// The report file and its one-page summary load with the first attachment. A failed load names install
// paths, so it answers this fixed 500 instead, before any ServiceNow request, and the next attach tries again.
const REPORT_ATTACHMENT_UNAVAILABLE =
  'Report attachment support could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';
const reportAttachmentUnavailable = () => new HttpError(REPORT_ATTACHMENT_UNAVAILABLE, 500);
const reportDocuments = loadOnFirstUse(
  () => require('./report-document.cjs'),
  reportAttachmentUnavailable,
);
const onePagers = loadOnFirstUse(() => require('./one-pager.cjs'), reportAttachmentUnavailable);

/** Attaches a saved review to a verified ticket. Never writes its state, work notes, or other fields. */
async function attachReview(credentials, value, report, { fetchImpl = fetch, signal } = {}) {
  const number = parseReviewTicket(value);
  const document = reportDocuments().reportDocument(report);
  const filePath = document ? document.path : report.mdPath;
  if (!filePath || !fs.existsSync(filePath))
    throw new HttpError('No downloadable copy of this review is available', 409);
  const content = fs.readFileSync(filePath);
  const fingerprint = createHash('sha256').update(content).digest('hex').slice(0, 20);
  const name = `${number}-threatlint-review-${fingerprint}.${document ? document.ext : 'md'}`;
  const type = document ? document.type : 'text/markdown; charset=utf-8';
  // A PDF review always travels with its one-page summary; render it before any write.
  // A narrative-only review (no structured finding) has nothing to summarize and goes alone.
  const summary = document
    ? await onePagers().optionalAttachment(report.mdPath, name, { signal })
    : null;
  const files = [{ name, content, type }, ...(summary ? [summary] : [])];
  const { instance } = credentials;
  const headers = { Authorization: `Bearer ${await accessToken(credentials, fetchImpl, signal)}` };
  const { table, sysId } = await reviewTicketTarget(instance, headers, number, fetchImpl, signal);
  const key = `${instance}/${table}/${sysId}/${name}`;
  if (pendingReviewAttachments.has(key))
    throw new HttpError(`This review is already being attached to ${number}`, 409);
  pendingReviewAttachments.add(key);
  try {
    // ServiceNow cannot overwrite an attachment: earlier Threatlint reports for this ticket are deleted first.
    const { removed, attachments } = await replaceReports(
      instance,
      headers,
      { table, sysId, number },
      files,
      fetchImpl,
      signal,
    );
    return {
      number,
      action: 'attached',
      url: `${instance}/nav_to.do?uri=${table}.do?sys_id=${sysId}`,
      attachments,
      removed,
      detail: `${removed ? `Replaced ${removed} earlier Threatlint report file${removed > 1 ? 's' : ''}. ` : ''}Attached ${attachments.map(item => item.name).join(' and ')}. No ticket fields were changed.`,
    };
  } finally {
    pendingReviewAttachments.delete(key);
  }
}

module.exports = { parseReviewTicket, replaceReports, attachReview };
