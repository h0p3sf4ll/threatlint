'use strict';

/**
 * Report replacement and review-ticket attachment. ServiceNow cannot overwrite an attachment, so
 * earlier Threatlint reports are deleted and the deletion confirmed before anything is uploaded.
 * Nothing here changes a record's fields. Every failure after the ticket number is read is a
 * ServiceNowStepError that names the record, the step, ServiceNow's HTTP status and a remedy.
 * servicenow.cjs loads this file on first use.
 */

const { createHash } = require('node:crypto');
const fs = require('node:fs');
const { HttpError, loadOnFirstUse } = require('./http.cjs');
const { AVIT_TABLE, AVIT_PATTERN } = require('./servicenow.cjs');
const {
  requestJson,
  accessToken,
  ServiceNowStepError,
  stepFailure,
  summaryRenderFailure,
  serverSetting,
  webWorker,
  ATTACH_BY_HAND,
} = require('./servicenow-client.cjs');
const { SYS_ID_PATTERN, fieldValue, reportFamily } = require('./servicenow-records.cjs');

const SCTASK_PATTERN = /^SCTASK\d{7,10}$/;
const ISST_PATTERN = /^ISST\d{7,15}$/;
// A concrete table name. The web gateway passes THREATLINT_SNOW_ISST_TABLE to its profile workers
// only when it matches this pattern and is not task (ISST_TABLE in profile-workers.cjs).
const TABLE_PATTERN = /^[a-z][a-z0-9_]{1,79}$/;
const ATTACHMENT_LIMIT = 2000;
/** "set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table", or whom to ask in a web profile worker. */
const isstTableSetting = () =>
  serverSetting('THREATLINT_SNOW_ISST_TABLE', 'the concrete ISST table');
/**
 * The remedy when only the ISST table setting resolves the table. A web profile's member cannot set
 * it, so they are also told how to get the report onto the record meanwhile: by hand.
 */
const setIsstTable = () => {
  const setting = isstTableSetting();
  const remedy = `${setting.charAt(0).toUpperCase()}${setting.slice(1)}, then retry.`;
  return webWorker() ? `${remedy} Until then, ${ATTACH_BY_HAND}.` : remedy;
};

function parseReviewTicket(value) {
  const number = typeof value === 'string' ? value.trim().toUpperCase() : '';
  if (!AVIT_PATTERN.test(number) && !SCTASK_PATTERN.test(number) && !ISST_PATTERN.test(number)) {
    throw new HttpError(
      'Enter one ServiceNow record number: AVIT or ISST plus 7 to 15 digits, or SCTASK plus 7 to 10 digits.',
    );
  }
  return number;
}

/** Uploads one file; a rejected upload keeps ServiceNow's HTTP status on the thrown error. */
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
  const unreadable = what =>
    new ServiceNowStepError({
      record: number,
      step: 'list',
      what,
      remedy: "Check the record's attachments in ServiceNow, then retry.",
    });
  for (let offset = 0; offset < ATTACHMENT_LIMIT; offset += limit) {
    const query = new URLSearchParams({
      sysparm_query: `table_name=${table}^table_sys_id=${sysId}^file_nameLIKE${number}-threatlint-^ORDERBYsys_id`,
      sysparm_fields: 'sys_id,file_name,table_name,table_sys_id',
      sysparm_limit: String(limit),
      sysparm_offset: String(offset),
    });
    let rows;
    try {
      rows = (
        await requestJson(fetchImpl, `${instance}/api/now/attachment?${query}`, { headers }, signal)
      )?.result;
    } catch (error) {
      throw stepFailure(error, { record: number, step: 'list', table, signal });
    }
    if (
      !Array.isArray(rows) ||
      rows.some(row => !row || typeof row !== 'object' || !fieldValue(row.file_name))
    ) {
      throw unreadable(
        'ServiceNow did not return a readable attachment list for the record, so no new report was uploaded',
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
        throw unreadable(
          'ServiceNow listed a previous Threatlint report that it did not identify as attached to this record, so no new report was uploaded',
        );
      }
      ids.add(id);
    }
    if (rows.length < limit) return ids;
  }
  throw new ServiceNowStepError({
    record: number,
    step: 'list',
    what: `the record's attachment list exceeded the review limit of ${ATTACHMENT_LIMIT.toLocaleString('en-US')} files, so no new report was uploaded`,
    remedy: 'Delete old Threatlint reports from the record, then retry.',
  });
}

/**
 * ServiceNow cannot overwrite an attachment. Delete every earlier Threatlint report for `number` on the record,
 * confirm they are gone, then upload `files`. Nothing is uploaded unless the deletion is confirmed.
 * Returns { removed, attachments: [{ name, sysId }] }. Matches src/threatlint/avit_resolve.py replace_reports.
 * A failure is a ServiceNowStepError of the list, delete, upload-report or upload-summary step.
 */
async function replaceReports(instance, headers, target, files, fetchImpl, signal) {
  const { table, sysId, number } = target;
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
      throw stepFailure(error, {
        record: number,
        step: 'delete',
        table,
        signal,
        lead: `Could not confirm that the previous Threatlint report was removed from ${number}, so no new report was uploaded`,
      });
    }
    if (remaining.size) {
      const lead = `Could not remove the previous Threatlint report from ${number}, so no new report was uploaded`;
      throw failure
        ? stepFailure(failure, { record: number, step: 'delete', table, lead })
        : new ServiceNowStepError({
            record: number,
            step: 'delete',
            lead,
            what: 'ServiceNow still lists it after the deletion',
            remedy: `Give the integration account delete rights on attachments for the ${table} table, or delete the earlier Threatlint report from the record by hand, then retry.`,
          });
    }
  }
  const attachments = [];
  // A step error once the report is confirmed (its summary failed) says what ServiceNow already holds.
  const afterReport = error =>
    attachments.length && error instanceof ServiceNowStepError
      ? Object.assign(error, { attached: [...attachments], removed: previous.size })
      : error;
  for (const [index, file] of files.entries()) {
    const step = index ? 'upload-summary' : 'upload-report';
    const lead = index
      ? `The report was attached to ${number}, but its one-page summary was not`
      : previous.size
        ? `The previous Threatlint report was removed from ${number}, but its replacement was not uploaded`
        : undefined;
    let uploaded;
    try {
      uploaded = await attachFile(instance, headers, sysId, file, fetchImpl, signal, table);
    } catch (error) {
      throw afterReport(stepFailure(error, { record: number, step, table, lead, signal }));
    }
    const id = fieldValue(uploaded.sys_id?.value ?? uploaded.sys_id);
    if (!SYS_ID_PATTERN.test(id)) {
      throw afterReport(
        new ServiceNowStepError({
          record: number,
          step,
          lead,
          what: `ServiceNow accepted ${file.name} but returned no attachment id, so the upload could not be confirmed`,
          remedy: "Check the record's attachments, then retry; a retry replaces the file.",
        }),
      );
    }
    attachments.push({ name: file.name, sysId: id });
  }
  return { removed: previous.size, attachments };
}

/** The Invicti remedy, only for an AVIT of an Invicti import (their rows are often hidden from OAuth clients). */
function sourceHint(number, source) {
  return AVIT_PATTERN.test(number) && source === 'invicti'
    ? ' Invicti AVITs are often hidden from the OAuth client, so ask for read access to them.'
    : '';
}

/** The lookup of `number` in `table` was refused (403 or 404). */
function refusedRecord(number, table, upstreamStatus) {
  return new ServiceNowStepError({
    record: number,
    step: 'lookup',
    status: 404,
    upstreamStatus,
    code: 'review_ticket_unreadable',
    what: `ServiceNow refused to read ${number} from the ${table} table`,
    remedy: `Give the integration account read access to the ${table} table, then retry.`,
  });
}

/** The lookup of `number` in `table` was readable and returned no row. */
function missingRecord(number, table, source) {
  return new ServiceNowStepError({
    record: number,
    step: 'lookup',
    status: 404,
    code: 'review_ticket_unreadable',
    what: `no record ${number} exists in the ${table} table, or the integration account cannot see it (the lookup returned no rows)`,
    remedy: `Check the number; if it is right, ask the ServiceNow admin for read access to the record.${sourceHint(number, source)}`,
  });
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
    if (!signal?.aborted && [403, 404].includes(error.upstreamStatus))
      throw refusedRecord(number, table, error.upstreamStatus);
    throw stepFailure(error, { record: number, step: 'lookup', table, signal });
  }
  const unexpected = what =>
    new ServiceNowStepError({
      record: number,
      step: 'lookup',
      what,
      remedy: 'Check the record in ServiceNow, then retry.',
    });
  if (!Array.isArray(rows) || rows.length > 1)
    throw unexpected(`ServiceNow did not return a unique record from the ${table} table`);
  if (!rows.length) return null;
  const row = rows[0];
  const sysId = fieldValue(row?.sys_id?.value ?? row?.sys_id);
  if (fieldValue(row?.number) !== number || !SYS_ID_PATTERN.test(sysId))
    throw unexpected(`ServiceNow returned an unexpected record identity from the ${table} table`);
  return { table, sysId, concrete: fieldValue(row?.sys_class_name?.value ?? row?.sys_class_name) };
}

async function isstMetadataTable(instance, headers, number, fetchImpl, signal) {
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
    if (!signal?.aborted && error.upstreamStatus === 403) return '';
    throw stepFailure(error, { record: number, step: 'table', table: 'sys_db_object', signal });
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
    throw new ServiceNowStepError({
      record: number,
      step: 'table',
      status: 409,
      what: `several Information Security task tables are available (${candidates.slice(0, 5).join(', ')}${candidates.length > 5 ? ', …' : ''}), so the table that holds the record is ambiguous`,
      remedy: setIsstTable(),
    });
  return candidates[0] || '';
}

/**
 * ISSTs are instance-specific task subclasses. Read the concrete record and agree on both identifiers before posting.
 * source is the scan source of the import being attached ('invicti' adds the Invicti remedy to a hidden AVIT).
 */
async function reviewTicketTarget(instance, headers, number, fetchImpl, signal, source = '') {
  const get = table => reviewTicketRecord(instance, headers, table, number, fetchImpl, signal);
  if (!ISST_PATTERN.test(number)) {
    const table = AVIT_PATTERN.test(number) ? AVIT_TABLE : 'sc_task';
    const target = await get(table);
    if (!target) throw missingRecord(number, table, source);
    return target;
  }
  const configured = (process.env.THREATLINT_SNOW_ISST_TABLE || '').trim();
  if (configured && (!TABLE_PATTERN.test(configured) || configured === 'task'))
    throw new ServiceNowStepError({
      record: number,
      step: 'table',
      status: 400,
      what: 'THREATLINT_SNOW_ISST_TABLE does not name a concrete ISST table',
      remedy: webWorker()
        ? 'Ask the administrator of the Threatlint server to set it to the concrete ISST table name on the web gateway, or remove it there, then retry.'
        : 'Set it to the concrete ISST table name, or remove it, then retry.',
    });
  let parent = null;
  let refused = null;
  try {
    parent = await get('task');
  } catch (error) {
    if (error.code !== 'review_ticket_unreadable') throw error;
    refused = error;
  }
  const table =
    parent?.concrete && parent.concrete !== 'task'
      ? parent.concrete
      : configured || (await isstMetadataTable(instance, headers, number, fetchImpl, signal));
  if (!table) {
    // A readable task table without the number: the ISST does not exist, or its row is hidden.
    if (!parent && !refused) throw missingRecord(number, 'task', source);
    throw new ServiceNowStepError({
      record: number,
      step: 'table',
      status: 404,
      upstreamStatus: refused?.upstreamStatus,
      what: parent
        ? `ServiceNow stores ${number} as a plain task and lists no single Information Security task table, so its ISST table could not be determined`
        : `no single Information Security task table could be found, and ServiceNow refused to read ${number} from the task table`,
      remedy: parent
        ? setIsstTable()
        : `Give the integration account read access to the task table, or ${isstTableSetting()}, then retry.`,
    });
  }
  if (!TABLE_PATTERN.test(table))
    throw new ServiceNowStepError({
      record: number,
      step: 'table',
      what: 'ServiceNow named an invalid ISST table for the record',
      remedy: setIsstTable(),
    });
  const target = await get(table);
  if (!target) throw missingRecord(number, table, source);
  if (parent && parent.sysId !== target.sysId)
    throw new ServiceNowStepError({
      record: number,
      step: 'lookup',
      what: 'the task and ISST record identities do not match',
      remedy: `Check the record in ServiceNow, or ${isstTableSetting()}, then retry.`,
    });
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

/**
 * Attaches a saved review to a verified ticket. Never writes its state, work notes, or other fields.
 * options.source is the scan source of the import being attached, for the remedy of a hidden AVIT.
 */
async function attachReview(
  credentials,
  value,
  report,
  { fetchImpl = fetch, signal, source = '' } = {},
) {
  const number = parseReviewTicket(value);
  const document = reportDocuments().reportDocument(report);
  const filePath = document ? document.path : report.mdPath;
  if (!filePath || !fs.existsSync(filePath))
    throw new ServiceNowStepError({
      record: number,
      step: 'upload-report',
      status: 409,
      what: 'no downloadable copy of this review is available',
      remedy: 'Save the review again, then retry.',
    });
  const content = fs.readFileSync(filePath);
  const fingerprint = createHash('sha256').update(content).digest('hex').slice(0, 20);
  const name = `${number}-threatlint-review-${fingerprint}.${document ? document.ext : 'md'}`;
  const type = document ? document.type : 'text/markdown; charset=utf-8';
  // A PDF review always travels with its one-page summary; render it before any write.
  // A narrative-only review (no structured finding) has nothing to summarize and goes alone.
  let summary = null;
  if (document) {
    const { optionalAttachment: render, failureKind } = onePagers();
    try {
      summary = await render(report.mdPath, name, { signal });
    } catch (error) {
      if (signal?.aborted) throw error;
      // The remedy follows the cause: Python, a missing Markdown file, or the renderer's own reason.
      throw summaryRenderFailure(error, number, failureKind(error));
    }
  }
  const files = [{ name, content, type }, ...(summary ? [summary] : [])];
  const { instance } = credentials;
  let token;
  try {
    token = await accessToken(credentials, fetchImpl, signal);
  } catch (error) {
    throw stepFailure(error, { record: number, step: 'token', signal });
  }
  const headers = { Authorization: `Bearer ${token}` };
  const { table, sysId } = await reviewTicketTarget(
    instance,
    headers,
    number,
    fetchImpl,
    signal,
    source,
  );
  const url = `${instance}/nav_to.do?uri=${table}.do?sys_id=${sysId}`;
  const key = `${instance}/${table}/${sysId}/${name}`;
  if (pendingReviewAttachments.has(key))
    throw new ServiceNowStepError({
      record: number,
      step: 'upload-report',
      status: 409,
      what: `this review is already being attached to ${number}`,
      remedy: 'Wait for that upload to finish, then check the record.',
    });
  pendingReviewAttachments.add(key);
  try {
    // ServiceNow cannot overwrite an attachment: earlier Threatlint reports for this ticket are deleted first.
    let replaced;
    try {
      replaced = await replaceReports(
        instance,
        headers,
        { table, sysId, number },
        files,
        fetchImpl,
        signal,
      );
    } catch (error) {
      // The report is on the record and only its summary failed: the outcome links to the record.
      if (Array.isArray(error?.attached)) error.url = url;
      throw error;
    }
    const { removed, attachments } = replaced;
    return {
      number,
      action: 'attached',
      url,
      attachments,
      removed,
      detail: `${removed ? `Replaced ${removed} earlier Threatlint report file${removed > 1 ? 's' : ''}. ` : ''}Attached ${attachments.map(item => item.name).join(' and ')}. No ticket fields were changed.`,
    };
  } finally {
    pendingReviewAttachments.delete(key);
  }
}

module.exports = { parseReviewTicket, replaceReports, attachReview };
