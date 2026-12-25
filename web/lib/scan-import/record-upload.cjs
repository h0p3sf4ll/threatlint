'use strict';

/**
 * The ServiceNow upload of a finished import's report, and its persisted outcome, job.upload. When the
 * import names a record (an ISST or SCTASK number, or an AVIT or finding-id=AVIT mapping), jobs.cjs
 * attaches the saved report to each record once triage is done (trigger 'auto'); POST
 * /api/scan-import/:id/upload starts it again (trigger 'retry'); and the confirmed dialog post in
 * write-back.cjs records its own outcome through trackUpload (trigger 'manual'). Only
 * servicenow.attachReview runs here: it attaches the report and its one-page summary and changes
 * nothing else, so no AVIT is closed and no work note is written without the dialog's confirmation.
 */

const servicenow = require('../servicenow.cjs');
const { createManualWrites, serviceNowRecord } = require('../manual-writes.cjs');
const { redactSecrets } = require('../pipeline.cjs');
const {
  fail,
  ScanImportError,
  MAX_UPLOAD_RECORDS,
  uploadRecords,
  unfinishedRecords,
  repostAdvice,
} = require('./vocabulary.cjs');

const LIVE = new Set(['pending', 'uploading']);
// The steps that run after the report itself is attached: a failure there leaves the report on the record.
const AFTER_REPORT = new Set(['upload-summary', 'update-record']);
const MAX_WARNING = 500;

/**
 * One import's upload, as job.upload persists it in scan-imports.json.
 * @typedef {object} ScanImportUpload
 * @property {'auto'|'retry'|'manual'} trigger
 * @property {true} [verdict] Only on a confirmed AVIT verdict post, which a retry cannot redo
 * @property {true} [mapping] Only on a verdict post of a finding-id=AVIT mapping (through the API or an
 *   MCP client), which is posted again the same way: Post to ServiceNow… posts to one record
 * @property {'pending'|'uploading'|'succeeded'|'failed'} state
 * @property {UploadRecord[]} records
 * @property {string} message One line for the UI: "Uploaded to …." or "Not uploaded to …: <reason>"
 * @property {number} attempts
 * @property {number} startedAt
 * @property {number|null} finishedAt
 */

/**
 * One record of an upload. url, attachments and removed follow a success; step, upstreamStatus and
 * code follow a failure that carries them. A record whose report was attached before a later step
 * failed (its one-page summary, or an AVIT's verdict) succeeded with that step's outcome as warning.
 * @typedef {object} UploadRecord
 * @property {string} number
 * @property {'pending'|'uploading'|'succeeded'|'failed'} state
 * @property {string} [url]
 * @property {string[]} [attachments]
 * @property {number} [removed]
 * @property {string} [step]
 * @property {number} [upstreamStatus]
 * @property {string} [code]
 * @property {string} [message]
 * @property {string} [warning] What did not happen after the report was attached (at most 500 characters)
 * @property {number} [finishedAt]
 */

/** "A", "A and B", "A, B and C". */
function listOf(numbers) {
  return numbers.length > 1
    ? `${numbers.slice(0, -1).join(', ')} and ${numbers.at(-1)}`
    : numbers[0] || '';
}

/** Whether an upload is still running (or waiting to run), so another must not start. */
const isLiveUpload = upload => Boolean(upload && LIVE.has(upload.state));
/** What a second upload of `job` is refused with while one is live. */
const alreadyUploading = job =>
  `The report is already being uploaded to ${listOf(uploadRecords(job))}; wait for that upload to finish`;

const httpsUrl = value => typeof value === 'string' && /^https:\/\/\S+$/.test(value);
// The lead of an error that names the records it could not upload to; the summary line names them itself.
const UPLOAD_LEAD = /^Could not upload the report to [^:]*: /;
// The lead of a step error after the report was attached; the summary line says "Uploaded to X, but …".
const ATTACHED_LEAD = /^The report was attached to [^,]*, but /;

/** At most MAX_WARNING characters of `value`, cut with an ellipsis. */
const bounded = value =>
  value.length > MAX_WARNING ? `${value.slice(0, MAX_WARNING - 1).trimEnd()}…` : value;
/** `value` as stored text: secrets redacted, at most MAX_WARNING characters, a cut marked with "…". */
const text = value => bounded(redactSecrets(String(value ?? '')).trim());

/**
 * The attachments ServiceNow confirmed for `number` before `error`'s step failed, when that step ran
 * after the report itself was attached (servicenow-attachments.cjs and servicenow-resolve.cjs set
 * error.attached); null for any other failure.
 */
function attachedBefore(error, number) {
  if (!AFTER_REPORT.has(error?.step) || (error.record && error.record !== number)) return null;
  const names = (Array.isArray(error.attached) ? error.attached : [])
    .map(item => text(item?.name))
    .filter(Boolean);
  return names.length ? names : null;
}

/**
 * Starts one upload attempt and returns its tracker. job.upload becomes `state` ('uploading', or
 * 'pending' for a retry that has not started yet) with every record pending; `changes` (the record a
 * retry names) persist in the same update. `verdict` marks a confirmed AVIT verdict post, which a
 * retry (attachment only) cannot redo, and `mapping` one of a finding-id=AVIT mapping, which only the
 * API or an MCP client posts (the dialog posting one of its AVITs would regroup every finding under
 * it). Each tracker call is one update(job, …): it persists the job and tells the listeners, so the UI
 * follows the upload record by record. The first one claims the upload: it throws when another process
 * could not see it, and then nothing may be sent.
 */
function trackUpload(
  job,
  update,
  { trigger, numbers, state = 'uploading', changes = {}, verdict = false, mapping = false },
) {
  let upload = {
    trigger,
    ...(verdict ? { verdict: true } : {}),
    ...(verdict && mapping ? { mapping: true } : {}),
    state,
    records: numbers.map(number => ({ number, state: 'pending' })),
    message: `${state === 'pending' ? 'Waiting to upload' : 'Uploading'} the report to ${listOf(numbers)}.`,
    attempts: (Number.isInteger(job.upload?.attempts) ? job.upload.attempts : 0) + 1,
    startedAt: Date.now(),
    finishedAt: null,
  };
  // Each failure's reason without a "Could not upload the report to <record>" lead, for the summary
  // line; any other lead (such as "The report was attached to X, but …") stays, since it says what happened.
  const reasons = new Map();
  const commit = (patch, extra = {}, options = {}) => {
    upload = { ...upload, ...patch };
    update(job, { ...extra, upload }, options);
  };
  const replace = (number, record) =>
    upload.records.map(item => (item.number === number ? { number, ...record } : item));
  commit({}, changes, { claim: true });

  // A failed step's outcome for `number`. When the report was already attached (only its one-page
  // summary or an AVIT's verdict failed), the record succeeded, keeps its link, and warns.
  const failedRecord = (number, error) => {
    const message = text(error?.message) || 'The upload failed.';
    const attached = attachedBefore(error, number);
    const details = {
      ...(typeof error?.step === 'string' ? { step: error.step } : {}),
      ...(Number.isInteger(error?.upstreamStatus) ? { upstreamStatus: error.upstreamStatus } : {}),
      ...(typeof error?.code === 'string' ? { code: error.code } : {}),
      message,
    };
    if (attached)
      return {
        state: 'succeeded',
        ...(httpsUrl(error.url) ? { url: error.url } : {}),
        attachments: attached,
        removed: Number.isInteger(error.removed) ? error.removed : 0,
        ...details,
        warning: bounded(message.replace(ATTACHED_LEAD, '')),
        finishedAt: Date.now(),
      };
    reasons.set(number, message.replace(UPLOAD_LEAD, ''));
    return { state: 'failed', ...details, finishedAt: Date.now() };
  };

  return {
    numbers,
    /** The record is being uploaded now. */
    uploading(number) {
      commit({
        state: 'uploading',
        message: `Uploading the report to ${listOf(numbers)}.`,
        records: replace(number, { state: 'uploading' }),
      });
    },
    /**
     * The record has the report; action is attachReview's (or a confirmed post's) result. Its warning
     * says what the post asked for and ServiceNow did not apply (an AVIT it did not close).
     */
    succeeded(number, action = {}) {
      const warning = text(action.warning);
      commit({
        records: replace(number, {
          state: 'succeeded',
          ...(httpsUrl(action.url) ? { url: action.url } : {}),
          attachments: (Array.isArray(action.attachments) ? action.attachments : [])
            .map(item => text(item?.name))
            .filter(Boolean),
          removed: Number.isInteger(action.removed) ? action.removed : 0,
          ...(action.detail ? { message: text(action.detail) } : {}),
          ...(warning ? { warning: bounded(warning) } : {}),
          finishedAt: Date.now(),
        }),
      });
    },
    /**
     * A step failed for the record: the error's message, step, upstream status and code are kept. The
     * record failed, unless the report was attached before the step (then it succeeded with a warning).
     */
    failed(number, error) {
      commit({ records: replace(number, failedRecord(number, error)) });
    },
    /**
     * Every record still pending or uploading failed with `error` (one refusal before any record ran,
     * or the error of the record in flight, which may have its report attached already).
     */
    failRemaining(error) {
      commit({
        records: upload.records.map(item =>
          LIVE.has(item.state)
            ? { number: item.number, ...failedRecord(item.number, error) }
            : item,
        ),
      });
    },
    /**
     * Ends the attempt: succeeded when every record has the report, else failed; extra persists with
     * it. The line names the records uploaded, "Uploaded to X, but <warning>" for each whose later step
     * failed, and the reason of those not uploaded.
     */
    finish(extra = {}) {
      const succeeded = upload.records.filter(item => item.state === 'succeeded');
      const failed = upload.records.filter(item => item.state !== 'succeeded');
      const complete = succeeded.filter(item => !item.warning);
      const lines = [];
      if (complete.length) lines.push(`Uploaded to ${listOf(complete.map(item => item.number))}.`);
      for (const item of succeeded.filter(record => record.warning))
        lines.push(`Uploaded to ${item.number}, but ${item.warning}`);
      if (failed.length) {
        const reasonOf = item =>
          reasons.get(item.number) ||
          String(item.message || 'The upload did not finish.').replace(UPLOAD_LEAD, '');
        const [first, ...others] = failed;
        const reason = reasonOf(first);
        const numbers = listOf(failed.map(item => item.number));
        lines.push(
          others.every(item => reasonOf(item) === reason)
            ? `Not uploaded to ${numbers}: ${reason}`
            : `Not uploaded to ${numbers}. ${first.number}: ${reason}`,
        );
      }
      commit(
        {
          state: failed.length ? 'failed' : 'succeeded',
          message: lines.join(' '),
          finishedAt: Date.now(),
        },
        extra,
      );
    },
  };
}

const REPORT_GONE =
  'the triage report is no longer saved, so there is nothing to attach. Upload the scan report again to recreate it.';

/** The report an upload would attach was deleted (or never saved): the upload-report step for `number`. */
const reportGone = number =>
  Object.assign(
    new ScanImportError(`Could not upload the report to ${number}: ${REPORT_GONE}`, 404),
    { record: number, step: 'upload-report', code: 'report_unavailable', reason: REPORT_GONE },
  );

/**
 * Why a mapping to more AVITs than one upload takes is not uploaded, and what can be done instead. Post
 * to ServiceNow… posts to one record, so it is not offered: a mapping comes from the API or an MCP
 * client, which can post it (applying each AVIT's verdict), or the report is attached by hand.
 */
const tooManyRecords = numbers =>
  `This import maps findings to ${numbers.length} AVITs; an upload attaches the report to at most ${MAX_UPLOAD_RECORDS}. Post the mapping with POST /api/scan-import/:id/servicenow or the post_import_review MCP tool, which also applies each AVIT's verdict, or download the report from the Report library and attach it in ServiceNow.`;

/**
 * The automatic and retried uploads of createScanImports: update(job, changes) persists the job and
 * tells its listeners, reports finds the saved report, and integrations.fetchImpl is the ServiceNow
 * transport. Credentials come from this profile's saved ServiceNow settings. An upload is a write outside
 * review sets: each record's attachment waits for its turn in the update lane of manualWrites
 * (manual-writes.cjs), and a record a review set holds fails with the 409 that names the set.
 */
function createRecordUploads({
  update,
  reports,
  integrations = {},
  manualWrites = createManualWrites(),
}) {
  /**
   * Attaches the report to each record of `tracker` in turn, then finishes it; every failure is recorded,
   * not thrown. Once `signal` aborts (the import runner is closing) it stops and leaves the upload live:
   * createScanImports marks it interrupted, as it does for an upload it finds live after a restart.
   */
  async function run(job, tracker, signal) {
    // The saved report, looked up again when a record's turn comes: it may be deleted while it waits.
    const saved = number => {
      const located = job.reportId ? reports.find(job.reportId) : null;
      if (!located) throw reportGone(number);
      return located.report;
    };
    try {
      for (const number of tracker.numbers) {
        if (signal?.aborted) return;
        tracker.uploading(number);
        try {
          saved(number);
          const credentials = servicenow.validateCredentials(undefined, { record: number });
          const action = await manualWrites.run(
            [serviceNowRecord(credentials.instance, number)],
            () =>
              servicenow.attachReview(credentials, number, saved(number), {
                fetchImpl: integrations.fetchImpl,
                signal,
                source: job.source,
              }),
            { signal, organization: job.organization ?? null },
          );
          tracker.succeeded(number, action);
        } catch (error) {
          if (signal?.aborted) return;
          tracker.failed(number, error);
        }
      }
    } catch (error) {
      tracker.failRemaining(error);
    }
    tracker.finish();
  }

  /**
   * After triage: attaches the report to the import's records, if it names any. An upload failure is
   * recorded in job.upload; the import itself stays done.
   */
  async function afterTriage(job, signal) {
    const numbers = uploadRecords(job);
    if (!numbers.length) return;
    if (numbers.length > MAX_UPLOAD_RECORDS) {
      const now = Date.now();
      update(job, {
        upload: {
          trigger: 'auto',
          state: 'failed',
          records: [],
          message: `Not uploaded: ${tooManyRecords(numbers)}`,
          attempts: (Number.isInteger(job.upload?.attempts) ? job.upload.attempts : 0) + 1,
          startedAt: now,
          finishedAt: now,
        },
      });
      return;
    }
    await run(job, trackUpload(job, update, { trigger: 'auto', numbers }), signal);
  }

  /**
   * Checks a retry before it is accepted and marks the upload pending; run() does the work. It refuses,
   * in this order: an unconfirmed body (400), an unfinished import (409), an upload already running
   * (409), a confirmed verdict post whose verdict was not applied (409: a retry only attaches the
   * report, so that post is made again from the dialog), an invalid number (400), a number other than
   * the import's record (409), an import without a record (400), a last upload that did not finish
   * for a record this retry does not upload to (409: a dialog post to another record, which the retry
   * would hide without redoing), more records than one upload takes (400), and a report that is no
   * longer saved (404). body.number sets the record of an import that has none.
   */
  function prepareRetry(job, body = {}) {
    if (body.confirm !== true)
      fail(
        'Uploading the report to ServiceNow needs confirmation: send {"confirm": true} after the user confirms',
      );
    if (job.status !== 'done')
      fail(`The import is ${job.status}; upload the report once triage is done`, 409);
    if (isLiveUpload(job.upload)) fail(alreadyUploading(job), 409);
    // The records the last upload did not finish (failed, or attached with a later step missing).
    const unfinished = unfinishedRecords(job.upload).map(record => record.number);
    if (job.upload?.verdict && unfinished.length)
      fail(
        `The verdict posted to ${listOf(unfinished)} was not applied, and a retry would only attach the report. ${repostAdvice(job.upload)}`,
        409,
      );
    const given =
      body.number == null || body.number === '' ? null : servicenow.parseReviewTicket(body.number);
    let numbers = uploadRecords(job);
    const changes = {};
    if (given && !numbers.includes(given)) {
      if (numbers.length)
        fail(
          `This import uploads to ${listOf(numbers)}. Retry without a number, or attach the report to ${given} with Post to ServiceNow…`,
          409,
        );
      Object.assign(
        changes,
        servicenow.AVIT_PATTERN.test(given) ? { avit: given } : { number: given },
      );
      numbers = [given];
    }
    if (!numbers.length)
      fail(
        'This import names no ServiceNow record. Send {"number": "…"} with an AVIT, ISST, or SCTASK number to upload the report.',
      );
    const elsewhere = unfinished.filter(number => !numbers.includes(number));
    if (elsewhere.length)
      fail(
        `The last upload to ${listOf(elsewhere)} did not finish, and a retry uploads only to ${listOf(numbers)}. Post it to ${listOf(elsewhere)} again with Post to ServiceNow…`,
        409,
      );
    if (numbers.length > MAX_UPLOAD_RECORDS) fail(tooManyRecords(numbers));
    if (!job.reportId || !reports.find(job.reportId))
      fail('The triage report is no longer available; upload the scan report again', 404);
    return trackUpload(job, update, { trigger: 'retry', numbers, state: 'pending', changes });
  }

  return { afterTriage, prepareRetry, run };
}

module.exports = {
  MAX_UPLOAD_RECORDS,
  listOf,
  isLiveUpload,
  alreadyUploading,
  uploadRecords,
  trackUpload,
  createRecordUploads,
};
