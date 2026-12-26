'use strict';

/**
 * The scan-import job store: createScanImports validates an upload, runs extraction and triage in the
 * background with bounded admission, saves the Finding Review report, persists job summaries (never
 * the upload, supporting evidence or provider credentials) in <store>/scan-imports.json, stops a
 * live import on request, attaches the saved report to the ServiceNow record the upload names once
 * triage is done (record-upload.cjs; the outcome is job.upload, and an upload failure never fails the
 * import), and posts verdicts to ServiceNow, DefectDojo or SonarQube only on an explicit, confirmed
 * second call. A job belongs to the organization that was open when it started (work-scope.cjs):
 * every list, read, stop and post finds only the jobs of the scope shown now.
 *
 * Another process may have imports under way in the same store: a stdio MCP server that began one
 * before the app opened. While an import runs or its report is uploaded, the job names the runner that
 * does it (job.owner, shared-records.cjs), and nobody else changes that. When its process is gone, the
 * next runner that reads the job ends it as interrupted.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { providerRequest, redact } = require('../pipeline.cjs');
const { usesOrganizationModel, NO_ORGANIZATION_MODEL } = require('../organization-model.cjs');
const { createOwner, createRecordFile, isGone, mergeFields } = require('../shared-records.cjs');
const { ACCESS_ENDED, OWN_WORK, sameScope } = require('../work-scope.cjs');
const { requireRepository } = require('../working-copies.cjs');
const servicenow = require('../servicenow.cjs');
const {
  environmentLimit,
  createLimiter,
  checkAbort,
  batchExecution,
} = require('../concurrency.cjs');
const {
  AGENT_ID,
  BATCH_SIZE,
  NOT_TRIAGED,
  ONLY_IN_REPORT,
  fail,
  entryFor,
  clip,
  onFirstUse,
  retryRedoes,
  repostAdvice,
  retryableUpload,
  completableUpload,
} = require('./vocabulary.cjs');
const { redactEvidenceText } = require('./redaction.cjs');

const BATCH_CONCURRENCY = environmentLimit('THREATLINT_BATCH_CONCURRENCY', 3, 8);

const MAX_SUPPORTING_EVIDENCE = 16_000;
const MAX_JOBS = 200;
const SAVE_AGAIN_MS = 5000;
// The final statuses. A job in any other one whose owner is gone was cut short by a restart.
const TERMINAL = ['done', 'error', 'cancelled'];
const NO_ROOM = `The saved list of imports has no room for the findings of this report. Split the report, or try again when older imports have left the list, which keeps the last ${MAX_JOBS}.`;
// Posting needs a finished report, so a stopped import has never written to a tracker.
const STOPPED = 'Stopped before triage finished. Nothing was posted.';
// job.upload's reason (after "Not uploaded: ") when a stop arrived while the finished report was saved.
const STOPPED_UPLOAD = 'stopped before the report was attached. Nothing was posted.';

/**
 * Intake with both parser modules (and the PDF layout parser), write-back, model triage and the report load
 * on the first upload, job or post that needs them, not with the Workbench (see onFirstUse in vocabulary.cjs).
 */
const fromIntake = onFirstUse(() => require('./intake.cjs'));
const fromTriage = onFirstUse(() => require('./model-triage.cjs'));
const fromReport = onFirstUse(() => require('./report-markdown.cjs'));
const fromWriteBack = onFirstUse(() => require('./write-back.cjs'));
const fromUpload = onFirstUse(() => require('./record-upload.cjs'));

/** What an upload the Workbench stopped during says once it is found live after a restart or a close. */
const UPLOAD_INTERRUPTED =
  'Interrupted: the Workbench restarted before the upload finished. Retry the upload.';
/**
 * The same, for a post that Retry upload cannot redo (a verdict post, or a dialog post to another
 * record), ending with how it is posted again (repostAdvice: a finding-id=AVIT mapping through the API
 * or MCP client that posted it, anything else from Post to ServiceNow…).
 */
const postInterrupted = upload =>
  `Interrupted: the Workbench restarted before the post finished. ${repostAdvice(upload)}`;
const LIVE_UPLOAD = new Set(['pending', 'uploading']);
const liveUpload = upload => Boolean(upload && LIVE_UPLOAD.has(upload.state));
const isLive = job => !TERMINAL.includes(job.status) || liveUpload(job.upload);
const RUNS_ELSEWHERE =
  'Another Threatlint program on this computer runs this import. It cannot be stopped here.';

/**
 * An upload ended without finishing: it and every record still pending or uploading failed with
 * `message`. Records that already have the report keep it, and the summary line names them.
 */
function endedUpload(upload, message, now = Date.now()) {
  const records = (Array.isArray(upload.records) ? upload.records : []).map(record =>
    LIVE_UPLOAD.has(record?.state)
      ? { number: record.number, state: 'failed', message, finishedAt: now }
      : record,
  );
  const uploaded = records
    .filter(record => record?.state === 'succeeded')
    .map(record => record.number);
  const named =
    uploaded.length > 1
      ? `${uploaded.slice(0, -1).join(', ')} and ${uploaded.at(-1)}`
      : uploaded[0];
  return {
    ...upload,
    state: 'failed',
    records,
    message: named ? `Uploaded to ${named}. ${message}` : message,
    finishedAt: now,
  };
}

/**
 * `job`'s live upload, stopped at `now`: it says to retry when a retry redoes it (retryRedoes), and
 * otherwise how to post it again (from the dialog, or a mapping the way it was posted).
 */
function interruptedUpload(job, now = Date.now()) {
  const ended = endedUpload(job.upload, UPLOAD_INTERRUPTED, now);
  return retryRedoes(job, ended)
    ? ended
    : endedUpload(job.upload, postInterrupted(job.upload), now);
}

/** Ends a live job whose runner is gone: the import, its upload, or both say that they were interrupted. */
function interrupt(job) {
  if (!TERMINAL.includes(job.status))
    Object.assign(job, {
      status: 'error',
      error: 'Interrupted: the Workbench restarted before this import finished; upload it again.',
    });
  if (liveUpload(job.upload)) {
    // The upload stopped no later than the job's last update, so every start reads the same time.
    const stoppedAt =
      Number.isInteger(job.updatedAt) && job.updatedAt >= (job.upload.startedAt || 0)
        ? job.updatedAt
        : Date.now();
    job.upload = interruptedUpload(job, stoppedAt);
  }
  delete job.owner;
}

/**
 * An upload recognised by readReport (intake.cjs): its catalog source, its format, and the parsed
 * document its parser in PARSERS reads.
 * @typedef {object} DetectedReport
 * @property {string} source
 * @property {'xml'|'json'|'pdf'|'xlsx'} format
 * @property {unknown} document
 */

/**
 * The redacted findings extract() returns, highest severity first with stable FR-NNN ids, plus the
 * parser's target, host, app and scan date where the source records them.
 * @typedef {object} ParsedReport
 * @property {string} source
 * @property {string} format
 * @property {object[]} findings
 * @property {number} total
 * @property {number} omitted
 * @property {string} [target]
 * @property {string} [host]
 * @property {{name: string, version: string, identifier: string, platform: string}} [app]
 * @property {string} [scanDate]
 */

/**
 * One import, as kept in memory and persisted in scan-imports.json. create() builds it in this key
 * order, and there number is present only for an ISST or SCTASK ticket; runJob keeps that order and
 * appends reviewedCount, and error is appended only once the import failed, was stopped or was
 * interrupted. A later post() or upload retry may set number (the record the report was attached to,
 * or null after an AVIT post) and appends any key the job did not have yet. upload is null until the
 * report is attached to a ServiceNow record (see ScanImportUpload in record-upload.cjs); jobs saved
 * before uploads were tracked have no upload key.
 * @typedef {object} ScanImportJob
 * @property {string} id
 * @property {object} execution
 * @property {'queued'|'parsing'|'triaging'|'done'|'error'|'cancelled'} status
 * @property {string} source
 * @property {string} format
 * @property {string} filename
 * @property {string} title
 * @property {string} target
 * @property {{total: number, tp: number, fp: number, unverified: number}} counts
 * @property {object[]} findings
 * @property {string|null} reportId
 * @property {string|null} sessionId
 * @property {string|null} workspaceId
 * @property {string|Object<string, string>|null} avit
 * @property {string|null} [number]
 * @property {{provider: string, model: string, effort?: string, organization?: true}|null} model
 * @property {string|null} warning
 * @property {string} detail
 * @property {object|null} servicenow
 * @property {object|null} upload
 * @property {Object<string, object>} scanners
 * @property {number} createdAt
 * @property {number} updatedAt
 * @property {{project: string, githubId: string, org: string}} [organization] whose job it is; never answered
 * @property {{id: string, pid: number, uptime: number}} [owner] the runner of a live import or upload; never answered
 * @property {number} [reviewedCount]
 * @property {string} [error]
 */

// ── Jobs ─────────────────────────────────────────────────────────────────────

const PROVIDER_FIELDS = [
  'provider',
  'model',
  'apiKey',
  'bedrockApiKey',
  'bedrockRegion',
  'openaiApiKey',
  'copilotToken',
  'lmstudioUrl',
  'lmstudioModel',
];

/**
 * Upload jobs. options.override replaces model calls (tests); integrations.fetchImpl is the ServiceNow transport;
 * manualWrites (manual-writes.cjs) is the Workbench's, so posts respect review sets and take the update lane.
 * organizationModel (organization-model.cjs) answers provider 'organization'; the job then only says that its model
 * is the organization's, and a later post asks for it again.
 * Job summaries (never the upload or provider credentials) persist in <store>/scan-imports.json.
 */
function createScanImports({
  store,
  reports,
  override,
  integrations = {},
  manualWrites,
  work = OWN_WORK,
  organizationModel = NO_ORGANIZATION_MODEL,
  indexLimit,
}) {
  const index = store.directory ? path.join(store.directory, 'scan-imports.json') : null;
  const owner = createOwner();
  const saved = createRecordFile(index, {
    ...{ isOwn: owner.owns, together: togetherIn, limit: indexLimit },
  });
  const jobs = new Map();
  const listeners = new Set();
  const admitImport = createLimiter(BATCH_CONCURRENCY, 32);
  const pending = new Map();
  // The signals cancel() aborted. close() aborts the rest at shutdown, and those end as errors.
  const stopped = new WeakSet();
  let closed = false;
  /** The timer of a save that is still to be done, because the file could not be written; else null. */
  let again = null;
  /** Whether something is only here, because the file could not be written or had no room. */
  let waiting = false;
  /** The ids of the jobs that the file, as last written here, says this process works on. */
  let claimed = new Set();
  if (index && fs.existsSync(index)) {
    try {
      for (const job of saved.read()) jobs.set(job.id, job);
      latest();
    } catch {
      /* an unreadable index starts empty; reports themselves are unaffected */
    }
  }

  /**
   * A job that this process and another one both changed: what each changed, and while its work is done
   * here only that, except for the posts to scanners, which any process may do. The later post counts. One
   * that its process left under way is only shown as interrupted here: what another process made of it counts.
   */
  function togetherIn(ours, theirs, base) {
    const posts = [theirs, ours].flatMap(job => Object.entries(job.scanners ?? {}));
    posts.sort(([, one], [, other]) => one.postedAt - other.postedAt);
    const left = base && isLive(base) && isGone(base.owner);
    const other = left ? theirs : mergeFields(ours, theirs, base);
    const job = owner.owns(ours) ? ours : other;
    return { ...job, scanners: Object.fromEntries(posts) };
  }

  /**
   * Work goes on when its state cannot be saved: a report that ServiceNow took is there all the same.
   * The jobs are then saved with the next change, or on their own a little later. Waiting makes no room in
   * a list that is too long, so that one is left to the next change, or to close().
   */
  function save() {
    try {
      write();
    } catch (error) {
      if (error instanceof RangeError) waiting = true;
      else saveLater();
    }
  }
  function saveLater() {
    waiting = true;
    again ??= setTimeout(saveLatest, SAVE_AGAIN_MS);
    again.unref();
  }
  function saveLatest() {
    clearTimeout(again);
    again = null;
    latest();
    save();
  }
  /** Saves the jobs after a change of job, or of several without one; or throws. */
  function write(job) {
    if (!index) return;
    const gaveWay = saveWithRoom(job);
    claimed = new Set([...jobs.values()].filter(owner.owns).map(({ id }) => id));
    clearTimeout(again);
    again = null;
    waiting = false;
    for (const one of gaveWay) if (one !== job) tell(one);
  }

  /** The jobs with findings that the file does not have. It parses the whole file. */
  function unsavedFindings() {
    const known = new Map(saved.last().map(({ id, findings }) => [id, JSON.stringify(findings)]));
    return [...jobs.values()].filter(
      ({ id, findings }) => findings?.length && JSON.stringify(findings) !== known.get(id),
    );
  }

  /**
   * Saves the jobs, and answers those that gave way. A list that is too long stays too long however often it
   * is saved, so findings that only wait to be saved leave it, those of job first, and then what is saved of
   * job's. The findings of the other jobs, which another process may have saved, stay.
   */
  function saveWithRoom(job) {
    const save = () => saved.save([...jobs.values()]);
    try {
      save();
      return [];
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      const unsaved = waiting ? unsavedFindings() : [];
      const first = unsaved.includes(job) ? [job] : [];
      const gaveWay = [];
      for (const one of new Set([...first, ...unsaved, job])) {
        if (!one?.findings?.length) continue;
        one.findings = [];
        // A finished import has its report, and an upload or a post may have changed its record: it stays finished.
        if (one.status === 'done')
          one.warning = [one.warning, ONLY_IN_REPORT].filter(Boolean).join(' ');
        gaveWay.push(one);
        try {
          save();
          return gaveWay;
        } catch (still) {
          if (!(still instanceof RangeError)) throw still;
        }
      }
      throw error;
    }
  }

  /**
   * The jobs, with what another process saved since; asked before each read and change. The listeners
   * hear of the jobs that are no longer as they were.
   */
  function latest() {
    if (!index) return jobs;
    const taken = saved.refresh(jobs);
    // The report of an import that ended there is in the store. Asked each time: a store that could not
    // be read when the jobs were is read by a later call.
    store.refresh();
    const left = [...jobs.values()].filter(job => isLive(job) && isGone(job.owner));
    for (const job of left) interrupt(job);
    // Saved as such at once, so it reads the same after every start (its upload time feeds the Report
    // library's version of the report).
    if (left.length) save();
    for (const job of new Set([...(taken ?? []), ...left])) tell(job);
    return jobs;
  }

  /**
   * A job as the API answers it. upload.retryable says whether its upload failed and POST
   * /api/scan-import/:id/upload would redo it (retryableUpload in vocabulary.cjs); upload.completable,
   * whether it succeeded with a warning that such a retry clears (completableUpload). The UI offers
   * Retry upload only then. Both are computed, never persisted.
   */
  function summary(job, withFindings = true) {
    const located = job.reportId ? reports.find(job.reportId) : null;
    const { findings, organization: _organization, owner: _owner, ...rest } = job;
    return {
      ...rest,
      upload: rest.upload
        ? {
            ...rest.upload,
            retryable: retryableUpload(job, Boolean(located)),
            completable: completableUpload(job, Boolean(located)),
          }
        : null,
      reportId: located ? job.reportId : null,
      reportUnavailable: Boolean(job.reportId && !located),
      report: located ? reports.metadata(located.report) : null,
      ...(withFindings ? { findings } : {}),
    };
  }

  /**
   * Changes, saves and announces a job; changes.scanners holds only the posts that are new. claim: the
   * change begins an upload, which another process must see before anything is sent. It throws, and the
   * job stays as it was, when one is under way there, when the list has no room for it, or when the file
   * cannot be saved and does not already say that this process works on the job. Any other change is
   * then saved later, but not one that has no room: a running import ends with that, and what has ended
   * is kept here only until the next change or close() finds room.
   */
  function update(job, changes, { claim = false } = {}) {
    latest();
    // The caller's own check may have read the job before that upload was seen.
    if (claim && liveUpload(job.upload)) fail(fromUpload().alreadyUploading(job), 409);
    const before = { ...job };
    const scanners = { ...job.scanners, ...changes.scanners };
    Object.assign(job, changes, changes.scanners && { scanners }, { updatedAt: Date.now() });
    if (!isLive(job)) delete job.owner;
    else if (changes.status || changes.upload) job.owner = owner.name;
    const listed = job.findings?.length > 0;
    let full;
    try {
      write(job);
    } catch (error) {
      if (error instanceof RangeError) full = error;
      if (claim && (full || !claimed.has(job.id))) {
        for (const key of Object.keys(job)) delete job[key];
        Object.assign(job, before);
        if (full) fail(NO_ROOM, 413);
        throw error;
      }
      if (full) waiting = true;
      else saveLater();
    }
    if (!TERMINAL.includes(job.status) && (full || (listed && !job.findings.length)))
      throw new Error(NO_ROOM, { cause: full });
    tell(job);
  }

  function tell(job) {
    if (!listeners.size) return;
    const event = {
      type: 'scan_import_update',
      id: job.id,
      status: job.status,
      detail: job.detail || '',
      scanImport: summary(job, false),
    };
    for (const listener of listeners) {
      try {
        listener(event, job);
      } catch {
        /* a closed socket must not stop the job */
      }
    }
  }

  /** The workspace that holds the reports of organization's imports that name none. */
  function importSession(organization) {
    const existing = [...store.sessions.values()].find(
      session =>
        session.provenance?.kind === 'scan-import' &&
        sameScope(session.organization, organization) &&
        fs.existsSync(session.repoPath),
    );
    if (existing) return existing.id;
    const directory = store.directory
      ? path.join(store.directory, 'scan-imports')
      : fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-imports-'));
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    return store.create(directory, false, null, organization, {
      kind: 'scan-import',
      repository: 'Scan imports',
    });
  }

  const notTriaged = error => ({
    settings: null,
    warning: `not triaged: ${redact(error.message)}`,
  });
  function resolveSettings(fields) {
    if (!PROVIDER_FIELDS.some(name => fields[name]))
      return { settings: null, warning: NOT_TRIAGED };
    try {
      return { settings: providerRequest(fields), warning: null };
    } catch (error) {
      return notTriaged(error);
    }
  }
  async function organizationSettings(context) {
    try {
      return {
        settings: await organizationModel.settings({ purpose: 'review', work: context }),
        warning: null,
      };
    } catch (error) {
      return notTriaged(error);
    }
  }

  /** Ends a job whose run threw: stopped when the user stopped it, whatever the error says. */
  function failed(job, error, signal) {
    update(
      job,
      stopped.has(signal)
        ? { status: 'cancelled', error: STOPPED, detail: '' }
        : { status: 'error', error: redact(error.message), detail: '' },
    );
  }

  async function runJob(job, detected, settings, workspace, supportingEvidence, signal) {
    const { organization = null } = job;
    const uploadedAt = new Date(job.createdAt);
    try {
      checkAbort(signal);
      update(job, { status: 'parsing', detail: 'Extracting and redacting findings' });
      const parsed = fromIntake().extract(detected);
      update(job, {
        target: parsed.target,
        title: fromReport().reportTitle(parsed, null, uploadedAt),
        counts: { total: parsed.findings.length, tp: 0, fp: 0, unverified: 0 },
        findings: parsed.findings.map(finding => ({
          id: finding.id,
          originalId: finding.originalId,
          title: finding.title,
          severity: finding.severity,
          disposition: null,
          confidence: null,
          location: finding.location,
        })),
      });
      const execution = batchExecution(
        job.execution,
        settings ? Math.ceil(parsed.findings.length / BATCH_SIZE) : 0,
      );
      update(job, {
        execution,
        status: 'triaging',
        detail: settings
          ? `Triaging with ${settings.model}`
          : 'Saving findings without model review',
      });
      const verdicts = await fromTriage().triage(parsed, {
        settings,
        override,
        workspace,
        signal,
        execution,
        emptyRepo: workspace ? null : store.sessions.get(importSession(organization))?.repoPath,
        filename: job.filename,
        supportingEvidence,
        warning: job.warning,
        onProgress: detail => update(job, { detail }),
      });
      checkAbort(signal);
      const tally = fromReport().counts(parsed.findings, verdicts);
      const unreviewed = [...verdicts.values()].filter(verdict => !verdict.triaged);
      const reviewedCount = tally.total - unreviewed.length;
      const warning = unreviewed.length
        ? job.warning ||
          `${unreviewed.length} finding(s) received no usable verdict. ${unreviewed[0].rationale}`
        : null;
      const title = fromReport().reportTitle(parsed, tally, uploadedAt);
      const markdown = fromReport().reportMarkdown(parsed, verdicts, {
        filename: job.filename,
        workspace,
        model: settings ? `${settings.provider} ${settings.model}` : null,
        warning,
        uploadedAt,
      });
      const sessionId = workspace?.id || importSession(organization);
      const report = await reports.save(AGENT_ID, markdown, sessionId, {
        title,
        source: {
          kind: 'scan-import',
          scanner: entryFor(parsed.source).label,
          importId: job.id,
          execution: job.execution,
        },
        context: organization,
      });
      update(job, {
        status: 'done',
        detail: report.pdfPath
          ? 'Report saved (Markdown and PDF)'
          : 'Report saved (Markdown only; PDF export unavailable)',
        title,
        counts: tally,
        reviewedCount,
        warning,
        reportId: report.id,
        sessionId,
        findings: parsed.findings.map(finding => {
          const verdict = verdicts.get(finding.id);
          return {
            id: finding.id,
            originalId: finding.originalId,
            title: finding.title,
            severity: verdict.severity,
            disposition: verdict.disposition,
            unverified: verdict.unverified,
            confidence: verdict.confidence,
            location: finding.location,
          };
        }),
      });
    } catch (error) {
      failed(job, error, signal);
      return false;
    }
    return true;
  }

  // The automatic and retried ServiceNow uploads live in record-upload.cjs, built once with the first
  // import that names a record or the first retry.
  let uploads;
  const loadUploads = () =>
    (uploads ??= fromUpload().createRecordUploads({ update, reports, integrations, manualWrites }));

  /**
   * An upload that broke outside a ServiceNow step (its stage could not load, or the import was stopped
   * before it started): job.upload says so.
   */
  function uploadBroke(job, trigger, error) {
    if (liveUpload(job.upload) && !owner.owns(job)) return; // another process uploads it
    const started = liveUpload(job.upload)
      ? job.upload
      : {
          trigger,
          state: 'uploading',
          records: [],
          attempts: (Number.isInteger(job.upload?.attempts) ? job.upload.attempts : 0) + 1,
          startedAt: Date.now(),
          finishedAt: null,
        };
    // The outcome is shared with the report, so a file error keeps its reason and not the path after it.
    const reason = error.path ? error.message.split(', ')[0] : error.message;
    update(job, { upload: endedUpload(started, `Not uploaded: ${redact(reason)}`) });
  }

  /**
   * Once triage is done, attaches the report to the record the upload names (an ISST or SCTASK number,
   * or its AVITs). It runs after the import has left admission, so an upload waiting for the update
   * lane holds no import slot, and while the import is still pending, so close() aborts it and idle()
   * waits for it. Its outcome is job.upload; the import stays done whatever happens.
   */
  async function uploadAfterTriage(job, signal) {
    if (!job.number && !job.avit) return;
    // A stop accepted while the finished report was being saved: the import still ends done, but its
    // report is not attached (an aborted run would leave the upload live), and job.upload says so.
    if (stopped.has(signal)) {
      uploadBroke(job, 'auto', new Error(STOPPED_UPLOAD));
      return;
    }
    try {
      await loadUploads().afterTriage(job, signal);
    } catch (error) {
      uploadBroke(job, 'auto', error);
    }
  }

  /** What an import that starts now is for (report-writer.cjs startWork(named)), or null. */
  const startWork = named => reports.startWork?.(named) ?? null;

  /**
   * Validates and structurally parses the upload now (bad input is a 400); extraction and triage run in the background.
   *
   * context is what the job and its report are for. An upload takes it here, before the first await.
   * A caller that fetches first (tracker tickets) takes startWork() before the fetch and passes it.
   */
  async function create({ filename, content, fields = {}, context = startWork() }) {
    if (closed) fail('The import runner is shutting down', 503);
    let execution;
    try {
      execution = batchExecution(fields.execution);
    } catch (error) {
      fail(error.message);
    }
    const name =
      path
        .basename(String(filename || 'scan-report'))
        .replace(/[^\w.() -]/g, '_')
        .slice(0, 200) || 'scan-report';
    const evidence = fields.supportingEvidence;
    if (
      evidence != null &&
      (typeof evidence !== 'string' || evidence.length > MAX_SUPPORTING_EVIDENCE)
    ) {
      fail(
        `Supporting evidence must be text of at most ${MAX_SUPPORTING_EVIDENCE.toLocaleString('en-US')} characters`,
      );
    }
    const detected = await fromIntake().readReport(
      content,
      String(fields.source || 'auto').toLowerCase(),
    );
    if (closed) fail('The import runner is shutting down', 503);
    const number =
      fields.number == null || fields.number === ''
        ? null
        : servicenow.parseReviewTicket(fields.number);
    if (number && fields.avit) fail('Supply either a ServiceNow ticket number or an AVIT mapping');
    const avit = fromWriteBack().parseAvitMapping(
      number && servicenow.AVIT_PATTERN.test(number) ? number : fields.avit,
    );
    let workspace = null;
    if (fields.workspaceId) {
      const session = store.sessions.get(String(fields.workspaceId));
      if (!session || !sameScope(session.organization, context) || !fs.existsSync(session.repoPath))
        fail('Workspace not found; open the repository in the Workbench first', 404);
      requireRepository(session, 'triage a scan report against it');
      workspace = { id: session.id, repoPath: session.repoPath, provenance: session.provenance };
    }
    if (fields.sourceUrl) {
      require('../source-context.cjs').sourceLink(
        fields.sourceUrl,
        integrations.sourceConnections?.() || [],
      );
      if (workspace)
        fail('Choose either a workspace or a source link, so the reviewed revision is unambiguous');
      if (!integrations.resolveSource) fail('Source checkout is unavailable', 503);
      workspace = await integrations.resolveSource(
        fields.sourceUrl,
        fields.sourceBranch || '',
        context,
      );
    }
    const fromOrganization = usesOrganizationModel(fields);
    // A person's own model is known at once: only the organization's is waited for.
    const { settings, warning } = fromOrganization
      ? await organizationSettings(context)
      : resolveSettings(fields);
    if (fromOrganization && closed) fail('The import runner is shutting down', 503);
    const supportingEvidence =
      settings && evidence ? clip(redactEvidenceText(evidence), MAX_SUPPORTING_EVIDENCE) : '';
    const id = crypto.randomUUID();
    const job = {
      id,
      execution,
      status: 'queued',
      source: detected.source,
      format: detected.format,
      filename: name,
      title: `${entryFor(detected.source).label} import — ${name}`,
      target: '',
      counts: { total: 0, tp: 0, fp: 0, unverified: 0 },
      findings: [],
      reportId: null,
      sessionId: workspace?.id || null,
      workspaceId: workspace?.id || null,
      avit,
      ...(number && !avit ? { number } : {}),
      model: settings
        ? {
            provider: settings.provider,
            model: settings.model,
            ...(settings.effort ? { effort: settings.effort } : {}),
            ...(fromOrganization ? { organization: true } : {}),
          }
        : null,
      warning,
      detail: 'Queued',
      servicenow: null,
      upload: null,
      scanners: {},
      createdAt: Date.now(),
      updatedAt: Date.now(),
      ...(context ? { organization: context } : {}),
      owner: owner.name,
    };
    const before = [...latest()];
    jobs.set(id, job);
    // The limit counts one scope at a time: a full organization never pushes out own imports.
    const kept = [...jobs.values()].filter(item => sameScope(item.organization, context));
    for (const old of kept.slice(0, -MAX_JOBS)) jobs.delete(old.id);
    try {
      write();
    } catch (error) {
      // Refused: nothing would run it, and none makes room for it.
      jobs.clear();
      for (const [key, old] of before) jobs.set(key, old);
      if (error instanceof RangeError) fail(NO_ROOM, 413);
      throw error;
    }
    // The caller's answer describes the job as accepted; the background run starts mutating `job` immediately.
    const accepted = { id: job.id, status: job.status };
    // Independent uploads may overlap. Supporting evidence and session keys remain only in this closure; admission is bounded.
    const controller = new AbortController();
    const done = startImport(job, controller, () =>
      runJob(job, detected, settings, workspace, supportingEvidence, controller.signal),
    );
    return { job, accepted, done };
  }

  /**
   * Runs `triage` (runJob) in admission, then the upload after it outside admission
   * (uploadAfterTriage); the import stays pending until both end. Built here rather than in create()
   * so the chain's closures do not share create()'s scope: an upload waiting for the update lane
   * keeps only its job and controller, not the parsed upload, evidence and settings.
   */
  function startImport(job, controller, triage) {
    const { id } = job;
    const ended = stopWithRole(job, controller);
    const done = admitImport(triage, { signal: controller.signal })
      .then(triaged => (triaged ? uploadAfterTriage(job, controller.signal) : undefined))
      .catch(error => failed(job, error, controller.signal))
      .finally(() => {
        ended();
        pending.delete(id);
      });
    pending.set(id, { controller, done });
    return done;
  }

  /**
   * Stops job's running work when the person may not write in its organization any more. Answers what
   * to call when that work has ended: an upload it cut off then says so, instead of looking live.
   */
  function stopWithRole(job, controller) {
    let cut = false;
    const ended = work.track(job.organization, () => {
      cut = true;
      stopped.add(controller.signal);
      controller.abort();
    });
    return () => {
      ended();
      if (cut && liveUpload(job.upload))
        update(job, { upload: endedUpload(job.upload, ACCESS_ENDED) });
    };
  }

  function jobFor(id) {
    const job = latest().get(id);
    return work.owns(job) ? job : fail('Scan import not found', 404);
  }

  /**
   * Stops a live import: a queued one leaves admission, a running one aborts its model calls, and
   * either ends 'cancelled'. accepted is false once the import has ended, and an unknown id is a
   * 404. A stop that arrives while the finished report is being saved does not undo the save; that
   * import still ends done, and its report is not attached to its record (uploadAfterTriage). An
   * import whose triage is done has ended even while it attaches its report to its record (still
   * pending): that upload is not stopped here, as a retried one is not. An import that another process
   * runs is refused (409): only that one can stop it.
   */
  function cancel(id) {
    const job = jobFor(id);
    if (!TERMINAL.includes(job.status) && !owner.owns(job)) fail(RUNS_ELSEWHERE, 409);
    const live = pending.get(id);
    if (!live || TERMINAL.includes(job.status)) return { id, accepted: false };
    stopped.add(live.controller.signal);
    live.controller.abort();
    return { id, accepted: true };
  }

  // post and postScanner live in write-back.cjs, built once with the first post. The stage loads
  // before jobFor runs, so while write-back.cjs cannot be loaded even an unknown import id answers the
  // generic 500 (STAGE_UNAVAILABLE), not 404.
  let posting;
  const loadPosting = () =>
    (posting ??= fromWriteBack().createPosting({
      jobFor,
      update,
      reports,
      integrations,
      manualWrites,
      organizationModel,
    }));

  /**
   * POST /api/scan-import/:id/upload: attaches the finished report to the import's ServiceNow records
   * again (or first, with body.number for an import that names none). The checks answer now; the upload
   * runs in the background, so close() aborts it, and the answer is the job with its upload pending.
   */
  async function retryUpload(id, body = {}) {
    if (closed) fail('The import runner is shutting down', 503);
    startWork();
    const stage = loadUploads();
    const job = jobFor(id);
    const tracker = stage.prepareRetry(job, body);
    // The answer is the accepted job, its upload pending; run() marks the first record uploading at once.
    const accepted = summary(job);
    const controller = new AbortController();
    const key = `upload:${id}`;
    const ended = stopWithRole(job, controller);
    const done = stage
      .run(job, tracker, controller.signal)
      .catch(error => uploadBroke(job, 'retry', error))
      .finally(() => {
        ended();
        pending.delete(key);
      });
    pending.set(key, { controller, done });
    return accepted;
  }

  const summaries = found =>
    found.sort((a, b) => b.createdAt - a.createdAt).map(job => summary(job, false));

  const idle = async () => {
    while (pending.size) await Promise.all([...pending.values()].map(item => item.done));
  };
  const close = async () => {
    closed = true;
    for (const item of pending.values()) item.controller.abort();
    await idle();
    try {
      // An aborted upload stops where it was; it is recorded as interrupted, as after a restart.
      for (const job of jobs.values())
        if (liveUpload(job.upload) && owner.owns(job))
          update(job, { upload: interruptedUpload(job) });
      if (waiting) saveLatest();
    } finally {
      clearTimeout(again);
      // What could not be saved is then interrupted by the next runner that reads it.
      owner.release();
    }
  };
  return {
    create,
    startWork,
    cancel,
    post: async (id, body) => {
      startWork();
      return loadPosting().post(id, body);
    },
    postScanner: async (id, body) => {
      startWork();
      return loadPosting().postScanner(id, body);
    },
    upload: retryUpload,
    get: id => summary(jobFor(id)),
    list: () => summaries([...latest().values()].filter(work.owns)),
    /** Every job of this computer, for the report library, which decides itself what it shows. */
    listAll: () => summaries([...latest().values()]),
    subscribe: listener => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    idle,
    close,
    get active() {
      return pending.size > 0;
    },
  };
}

module.exports = { createScanImports };
