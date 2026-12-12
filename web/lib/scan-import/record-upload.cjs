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
const { redact } = require('../pipeline.cjs');
const { fail, ScanImportError } = require('./vocabulary.cjs');

/** The most records one upload attaches the report to; a larger AVIT mapping is posted from the dialog. */
const MAX_UPLOAD_RECORDS = 25;
const LIVE = new Set(['pending', 'uploading']);

/**
 * One import's upload, as job.upload persists it in scan-imports.json.
 * @typedef {object} ScanImportUpload
 * @property {'auto'|'retry'|'manual'} trigger
 * @property {'pending'|'uploading'|'succeeded'|'failed'} state
 * @property {UploadRecord[]} records
 * @property {string} message One line for the UI: "Uploaded to …." or "Not uploaded to …: <reason>"
 * @property {number} attempts
 * @property {number} startedAt
 * @property {number|null} finishedAt
 */

/**
 * One record of an upload. url, attachments and removed follow a success; step, upstreamStatus and
 * code follow a failure that carries them.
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

/**
 * The ServiceNow records an import's report goes to: its ISST or SCTASK number, else its AVIT, else the
 * distinct AVITs of its finding-id=AVIT mapping, in mapping order.
 */
function uploadRecords(job) {
  if (typeof job?.number === 'string' && job.number) return [job.number];
  if (typeof job?.avit === 'string' && job.avit) return [job.avit];
  if (job?.avit && typeof job.avit === 'object')
    return [
      ...new Set(Object.values(job.avit).filter(value => typeof value === 'string' && value)),
    ];
  return [];
}

const httpsUrl = value => typeof value === 'string' && /^https:\/\/\S+$/.test(value);
const text = value => redact(String(value ?? '')).trim();
// The lead of an error that names the records it could not upload to; the summary line names them itself.
const UPLOAD_LEAD = /^Could not upload the report to [^:]*: /;

/**
 * Starts one upload attempt and returns its tracker. job.upload becomes `state` ('uploading', or
 * 'pending' for a retry that has not started yet) with every record pending; `changes` (the record a
 * retry names) persist in the same update. Each tracker call is one update(job, …): it persists the
 * job and tells the listeners, so the UI follows the upload record by record.
 */
function trackUpload(job, update, { trigger, numbers, state = 'uploading', changes = {} }) {
  let upload = {
    trigger,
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
  const commit = (patch, extra = {}) => {
    upload = { ...upload, ...patch };
    update(job, { ...extra, upload });
  };
  const replace = (number, record) =>
    upload.records.map(item => (item.number === number ? { number, ...record } : item));
  commit({}, changes);

  const failedRecord = (number, error) => {
    const message = text(error?.message) || 'The upload failed.';
    reasons.set(number, message.replace(UPLOAD_LEAD, ''));
    return {
      state: 'failed',
      ...(typeof error?.step === 'string' ? { step: error.step } : {}),
      ...(Number.isInteger(error?.upstreamStatus) ? { upstreamStatus: error.upstreamStatus } : {}),
      ...(typeof error?.code === 'string' ? { code: error.code } : {}),
      message,
      finishedAt: Date.now(),
    };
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
    /** The record has the report; action is attachReview's (or a confirmed post's) result. */
    succeeded(number, action = {}) {
      commit({
        records: replace(number, {
          state: 'succeeded',
          ...(httpsUrl(action.url) ? { url: action.url } : {}),
          attachments: (Array.isArray(action.attachments) ? action.attachments : [])
            .map(item => text(item?.name))
            .filter(Boolean),
          removed: Number.isInteger(action.removed) ? action.removed : 0,
          ...(action.detail ? { message: text(action.detail) } : {}),
          finishedAt: Date.now(),
        }),
      });
    },
    /** The record did not get the report: the error's message, step, upstream status and code are kept. */
    failed(number, error) {
      commit({ records: replace(number, failedRecord(number, error)) });
    },
    /** Every record still pending or uploading failed with `error` (one refusal before any record ran). */
    failRemaining(error) {
      commit({
        records: upload.records.map(item =>
          LIVE.has(item.state)
            ? { number: item.number, ...failedRecord(item.number, error) }
            : item,
        ),
      });
    },
    /** Ends the attempt: succeeded when every record has the report, else failed; extra persists with it. */
    finish(extra = {}) {
      const succeeded = upload.records.filter(item => item.state === 'succeeded');
      const failed = upload.records.filter(item => item.state !== 'succeeded');
      const lines = [];
      if (succeeded.length)
        lines.push(`Uploaded to ${listOf(succeeded.map(item => item.number))}.`);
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

const tooManyRecords = numbers =>
  `This import maps findings to ${numbers.length} AVITs; an upload attaches the report to at most ${MAX_UPLOAD_RECORDS}. Post it to them with Post to ServiceNow…`;

/**
 * The automatic and retried uploads of createScanImports: update(job, changes) persists the job and
 * tells its listeners, reports finds the saved report, and integrations.fetchImpl is the ServiceNow
 * transport. Credentials come from this profile's saved ServiceNow settings.
 */
function createRecordUploads({ update, reports, integrations = {} }) {
  /**
   * Attaches the report to each record of `tracker` in turn, then finishes it; every failure is recorded,
   * not thrown. Once `signal` aborts (the import runner is closing) it stops and leaves the upload live:
   * createScanImports marks it interrupted, as it does for an upload it finds live after a restart.
   */
  async function run(job, tracker, signal) {
    try {
      const located = job.reportId ? reports.find(job.reportId) : null;
      for (const number of tracker.numbers) {
        if (signal?.aborted) return;
        tracker.uploading(number);
        try {
          if (!located) throw reportGone(number);
          const credentials = servicenow.validateCredentials(undefined, { record: number });
          const action = await servicenow.attachReview(credentials, number, located.report, {
            fetchImpl: integrations.fetchImpl,
            signal,
            source: job.source,
          });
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
   * (409), an invalid number (400), a number other than the import's record (409), an import without a
   * record (400), more records than one upload takes (400), and a report that is no longer saved (404).
   * body.number sets the record of an import that has none.
   */
  function prepareRetry(job, body = {}) {
    if (body.confirm !== true)
      fail(
        'Uploading the report to ServiceNow needs confirmation: send {"confirm": true} after the user confirms',
      );
    if (job.status !== 'done')
      fail(`The import is ${job.status}; upload the report once triage is done`, 409);
    if (isLiveUpload(job.upload))
      fail(
        `The report is already being uploaded to ${listOf(uploadRecords(job))}; wait for that upload to finish`,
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
  uploadRecords,
  trackUpload,
  createRecordUploads,
};
