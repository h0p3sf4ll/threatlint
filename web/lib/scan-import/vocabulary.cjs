'use strict';

/**
 * The names more than one part of the scan-report import uses: its error type and refusal, the catalog
 * lookup that refuses an unknown source, text clipping and normalising, the severity scale, the shared
 * limits, the ServiceNow records an import uploads to, whether its failed upload can be retried or its
 * partial upload completed, and the loader that brings a stage in on first use. It requires only the HTTP error type and
 * the scan-source catalog, so the start-up modules that need a limit or a refusal load nothing else.
 */

const { HttpError, loadOnFirstUse } = require('../http.cjs');
const { sourceEntry } = require('../scan-sources.cjs');

const AGENT_ID = 'appsec-findings-reviewer';
const MAX_UPLOAD = 25 * 1024 * 1024;
const BATCH_SIZE = 20;
const TEXT_LIMIT = 4000;
// As in src/threatlint/abap_scanner.py. Refused, not cut: a path also says which file a suppression is for.
const MAX_PATH = 4096;
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const NOT_TRIAGED = 'not triaged: no model configured';

class ScanImportError extends HttpError {}
const fail = (message, status = 400) => {
  throw new ScanImportError(message, status);
};
/** The catalog entry for a parsed report's source; a source the catalog does not list is refused, never defaulted. */
const entryFor = source => sourceEntry(source) || fail(`${source} reports are not supported`);
const clip = (value, limit = TEXT_LIMIT) => {
  const text = String(value ?? '').trim();
  return text.length > limit
    ? `${text.slice(0, limit)}\n… [${text.length - limit} characters truncated]`
    : text;
};
/** A path that many findings repeat, or a refusal: each of them would clean and keep a long one again. */
const checkPath = path =>
  String(path ?? '').length > MAX_PATH
    ? fail(`A file path in the report has more than ${MAX_PATH} characters`)
    : path;
const norm = name =>
  String(name)
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');

const stripTags = value =>
  String(value ?? '')
    // An open '<' matches to the end of the text and stays: a search again from each later '<' takes quadratic time.
    .replace(/<[^>]*(>|$)/g, (tag, end) => (end ? ' ' : tag))
    .replace(/&nbsp;/g, ' ')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n\s*/g, '\n')
    .trim();
const cweOf = value => {
  const match = /(?:CWE-?)?(\d{1,5})/i.exec(String(value ?? ''));
  return match ? `CWE-${match[1]}` : '';
};
function dateOf(value) {
  const text = String(value ?? '').trim();
  const us = /^(\d{1,2})\/(\d{1,2})\/(\d{4})/.exec(text);
  if (us) return `${us[3]}-${us[1].padStart(2, '0')}-${us[2].padStart(2, '0')}`;
  const iso = /^(\d{4})-(\d{2})-(\d{2})/.exec(text);
  if (iso) return iso[0];
  const date = text ? new Date(text) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toISOString().slice(0, 10) : '';
}

// Bytes of all findings of one report together, as JSON and with what the report itself writes about each. The report
// and the history repeat a shared text, such as a SARIF rule's, for each finding. To save a report at this limit takes
// up to about 5 seconds and 1.3 GB of memory. 45,000 ordinary rows of an ABAP workbook, the most one can hold, take
// about 137 MB; 17,000 SARIF results that each repeat 6 KB of rule texts fit too.
const MAX_SAVED_SIZE = 144 * 1024 * 1024;
const REPORT_TEXT = 2048;
/** Bytes of the path:line pairs of a finding, which the report writes and then lists again as its evidence. */
const locationText = ({ files }) =>
  files
    .slice(0, 10)
    .reduce(
      (sum, file) => sum + 2 * Buffer.byteLength(file.path) * Math.min(file.lines.length, 5),
      0,
    );
/** Passes on each finding of one report as it is made, until they are too much to save. */
function savedWithin(limit = MAX_SAVED_SIZE) {
  let size = 0;
  return finding => {
    size += REPORT_TEXT + locationText(finding) + Buffer.byteLength(JSON.stringify(finding));
    if (size > limit)
      fail(
        'The findings of this report hold too much text to save. Split the report and import each part.',
      );
    return finding;
  };
}

const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((severity, index) => [severity, index]));

/**
 * The most records one upload attaches the report to. A larger finding-id=AVIT mapping (only the API
 * and MCP clients send mappings) is not uploaded automatically: it is posted through the API.
 */
const MAX_UPLOAD_RECORDS = 25;

/** What an import says, and a post of its verdicts is refused with, once its findings are not in the list. */
const ONLY_IN_REPORT =
  'The saved list of imports has no room for these findings: they are only in the report.';
/** Whether the findings of a finished import are only in its report, so that it lists none (jobs.cjs). */
const onlyInReport = job => job.counts?.total > 0 && !job.findings?.length;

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

/**
 * The records of `upload` that did not get everything: those that failed (or never finished), and
 * those whose report was attached but a later step was not (state succeeded with a warning).
 */
function unfinishedRecords(upload) {
  return (Array.isArray(upload?.records) ? upload.records : []).filter(
    record =>
      record &&
      typeof record === 'object' &&
      (record.state !== 'succeeded' ||
        (typeof record.warning === 'string' && record.warning.trim() !== '')),
  );
}

/**
 * Whether a retry (POST /api/scan-import/:id/upload, which attaches the report and its one-page
 * summary to the import's own records and changes nothing else) redoes what `upload` did not finish.
 * It does not for a confirmed verdict post (a retry would only attach the report, so the verdict is
 * posted again from Post to ServiceNow…), for an import that names no record or more than one upload
 * takes, or when a record that did not get everything is not one of the import's own (a dialog post
 * to another record). A failed upload with no such record (stopped after its last record, or before
 * any record ran) is redone whole.
 */
function retryRedoes(job, upload = job?.upload) {
  if (!upload || upload.verdict) return false;
  const own = uploadRecords(job);
  if (!own.length || own.length > MAX_UPLOAD_RECORDS) return false;
  const unfinished = unfinishedRecords(upload);
  if (unfinished.length) return unfinished.every(record => own.includes(record.number));
  return (
    upload.state === 'failed' &&
    (Array.isArray(upload.records) ? upload.records : []).every(record =>
      own.includes(record?.number),
    )
  );
}

/**
 * How a post that Retry upload cannot redo is made again, as a sentence: a finding-id=AVIT mapping
 * (upload.mapping) through the API or MCP client that posted it, since Post to ServiceNow… posts to one
 * record and one of the mapping's AVITs there would regroup every finding under it; anything else from
 * that dialog.
 */
function repostAdvice(upload) {
  return upload?.mapping
    ? 'Post the finding-id=AVIT mapping again through the API or MCP client that posted it.'
    : 'Post it again with Post to ServiceNow…';
}

/**
 * job.upload.retryable: whether the UI offers Retry upload for a finished import whose report is still
 * saved and whose upload failed: it does when a retry redoes what failed (retryRedoes). Any other
 * failure (a verdict post, a post to another record, a mapping larger than one upload takes) is posted
 * again the way it was posted. An upload that succeeded is never retryable (see completableUpload).
 */
function retryableUpload(job, reportSaved) {
  return Boolean(
    job?.status === 'done' && reportSaved && job.upload?.state === 'failed' && retryRedoes(job),
  );
}

/**
 * job.upload.completable: whether the UI offers Retry upload for an upload that succeeded with a
 * warning: the report is on the import's own records but a later step (its one-page summary) was not,
 * and a retry attaches both again (retryRedoes). Never for a verdict post, whose verdict a retry does
 * not apply.
 */
function completableUpload(job, reportSaved) {
  return Boolean(
    job?.status === 'done' &&
    reportSaved &&
    job.upload?.state === 'succeeded' &&
    unfinishedRecords(job.upload).length > 0 &&
    retryRedoes(job),
  );
}

/** What a request, a job and scan-imports.json say when a scan-import module cannot be loaded. */
const STAGE_UNAVAILABLE =
  'The scan import could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';

/**
 * A loader that requires a scan-import module on its first call and returns the same exports after
 * that, so the stages load with the first upload, job or post, not with the Workbench. A failed load
 * carries absolute paths and a require stack, so it maps to STAGE_UNAVAILABLE (500), and the next call
 * tries again (loadOnFirstUse in http.cjs). Callers pass a string-literal require, so it resolves from
 * web/lib and the packaged require closure still sees it.
 */
const onFirstUse = load => loadOnFirstUse(load, () => new ScanImportError(STAGE_UNAVAILABLE, 500));

module.exports = {
  AGENT_ID,
  MAX_UPLOAD,
  MAX_PATH,
  BATCH_SIZE,
  SEVERITIES,
  NOT_TRIAGED,
  ScanImportError,
  fail,
  entryFor,
  clip,
  checkPath,
  norm,
  stripTags,
  cweOf,
  dateOf,
  savedWithin,
  SEVERITY_RANK,
  MAX_UPLOAD_RECORDS,
  ONLY_IN_REPORT,
  onlyInReport,
  uploadRecords,
  unfinishedRecords,
  retryRedoes,
  repostAdvice,
  retryableUpload,
  completableUpload,
  onFirstUse,
};
