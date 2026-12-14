'use strict';

/**
 * The scan-import job store: createScanImports validates an upload, runs extraction and triage in the
 * background with bounded admission, saves the Finding Review report, persists job summaries (never
 * the upload, supporting evidence or provider credentials) in <store>/scan-imports.json, stops a
 * live import on request, and posts to ServiceNow, DefectDojo or SonarQube only on an explicit,
 * confirmed second call.
 */

const crypto = require('node:crypto');
const { writeFileAtomic } = require('../atomic-file.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { providerRequest, redact } = require('../pipeline.cjs');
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
  fail,
  entryFor,
  clip,
  onFirstUse,
} = require('./vocabulary.cjs');
const { redactEvidenceText } = require('./redaction.cjs');

const BATCH_CONCURRENCY = environmentLimit('THREATLINT_BATCH_CONCURRENCY', 3, 8);

const MAX_SUPPORTING_EVIDENCE = 16_000;
const MAX_JOBS = 200;
// The final statuses. A job found in any other one on reload was cut short by a restart.
const TERMINAL = ['done', 'error', 'cancelled'];
// Posting needs a finished report, so a stopped import has never written to a tracker.
const STOPPED = 'Stopped before triage finished. Nothing was posted.';

/**
 * Intake with both parser modules (and the PDF layout parser), write-back, model triage and the report load
 * on the first upload, job or post that needs them, not with the Workbench (see onFirstUse in vocabulary.cjs).
 */
const fromIntake = onFirstUse(() => require('./intake.cjs'));
const fromTriage = onFirstUse(() => require('./model-triage.cjs'));
const fromReport = onFirstUse(() => require('./report-markdown.cjs'));
const fromWriteBack = onFirstUse(() => require('./write-back.cjs'));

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
 * interrupted. A later post() may set number (the record the report was attached to, or null after
 * an AVIT post) and appends any key the job did not have yet.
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
 * @property {{provider: string, model: string, effort?: string}|null} model
 * @property {string|null} warning
 * @property {string} detail
 * @property {object|null} servicenow
 * @property {Object<string, object>} scanners
 * @property {number} createdAt
 * @property {number} updatedAt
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
 * Job summaries (never the upload or provider credentials) persist in <store>/scan-imports.json.
 */
function createScanImports({ store, reports, override, integrations = {}, manualWrites }) {
  const index = store.directory ? path.join(store.directory, 'scan-imports.json') : null;
  const jobs = new Map();
  const listeners = new Set();
  const admitImport = createLimiter(BATCH_CONCURRENCY, 32);
  const pending = new Map();
  // The signals cancel() aborted. close() aborts the rest at shutdown, and those end as errors.
  const stopped = new WeakSet();
  let closed = false;
  if (index && fs.existsSync(index)) {
    try {
      for (const job of JSON.parse(fs.readFileSync(index, 'utf8'))) {
        if (!job?.id) continue;
        if (!TERMINAL.includes(job.status))
          Object.assign(job, {
            status: 'error',
            error:
              'Interrupted: the Workbench restarted before this import finished; upload it again.',
          });
        jobs.set(job.id, job);
      }
    } catch {
      /* an unreadable index starts empty; reports themselves are unaffected */
    }
  }

  function persist() {
    if (!index) return;
    writeFileAtomic(index, JSON.stringify([...jobs.values()].slice(-MAX_JOBS), null, 2), {
      ifModeRefused: 'continue',
    });
  }

  function summary(job, withFindings = true) {
    const located = job.reportId ? reports.find(job.reportId) : null;
    const { findings, ...rest } = job;
    return {
      ...rest,
      reportId: located ? job.reportId : null,
      reportUnavailable: Boolean(job.reportId && !located),
      report: located ? reports.metadata(located.report) : null,
      ...(withFindings ? { findings } : {}),
    };
  }

  function update(job, changes) {
    Object.assign(job, changes, { updatedAt: Date.now() });
    persist();
    const event = {
      type: 'scan_import_update',
      id: job.id,
      status: job.status,
      detail: job.detail || '',
      scanImport: summary(job, false),
    };
    for (const listener of listeners) {
      try {
        listener(event);
      } catch {
        /* a closed socket must not stop the job */
      }
    }
  }

  function importSession() {
    const existing = [...store.sessions.values()].find(
      session => session.provenance?.kind === 'scan-import' && fs.existsSync(session.repoPath),
    );
    if (existing) return existing.id;
    const directory = store.directory
      ? path.join(store.directory, 'scan-imports')
      : fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-imports-'));
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const id = store.create(directory);
    store.sessions.get(id).provenance = { kind: 'scan-import', repository: 'Scan imports' };
    store.save();
    return id;
  }

  function resolveSettings(fields) {
    if (!PROVIDER_FIELDS.some(name => fields[name]))
      return { settings: null, warning: NOT_TRIAGED };
    try {
      return { settings: providerRequest(fields), warning: null };
    } catch (error) {
      return { settings: null, warning: `not triaged: ${redact(error.message)}` };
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
        emptyRepo: workspace ? null : store.sessions.get(importSession())?.repoPath,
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
      const sessionId = workspace?.id || importSession();
      const report = await reports.save(AGENT_ID, markdown, sessionId, {
        title,
        source: {
          kind: 'scan-import',
          scanner: entryFor(parsed.source).label,
          importId: job.id,
          execution: job.execution,
        },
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
    }
  }

  /** Validates and structurally parses the upload now (bad input is a 400); extraction and triage run in the background. */
  async function create({ filename, content, fields = {} }) {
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
      if (!session || !fs.existsSync(session.repoPath))
        fail('Workspace not found; open the repository in the Workbench first', 404);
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
      workspace = await integrations.resolveSource(fields.sourceUrl, fields.sourceBranch || '');
    }
    const { settings, warning } = resolveSettings(fields);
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
          }
        : null,
      warning,
      detail: 'Queued',
      servicenow: null,
      scanners: {},
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
    jobs.set(id, job);
    while (jobs.size > MAX_JOBS) jobs.delete(jobs.keys().next().value);
    persist();
    // The caller's answer describes the job as accepted; the background run starts mutating `job` immediately.
    const accepted = { id: job.id, status: job.status };
    // Independent uploads may overlap. Supporting evidence and session keys remain only in this closure; admission is bounded.
    const controller = new AbortController();
    const done = admitImport(
      () => runJob(job, detected, settings, workspace, supportingEvidence, controller.signal),
      { signal: controller.signal },
    )
      .catch(error => failed(job, error, controller.signal))
      .finally(() => pending.delete(id));
    pending.set(id, { controller, done });
    return { job, accepted, done };
  }

  function jobFor(id) {
    return jobs.get(id) || fail('Scan import not found', 404);
  }

  /**
   * Stops a live import: a queued one leaves admission, a running one aborts its model calls, and
   * either ends 'cancelled'. accepted is false once the import has ended, and an unknown id is a
   * 404. A stop that arrives while the finished report is being saved does not undo the save; that
   * import still ends done.
   */
  function cancel(id) {
    const live = pending.get(id);
    if (!live) {
      jobFor(id);
      return { id, accepted: false };
    }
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
    }));

  const idle = async () => {
    while (pending.size) await Promise.all([...pending.values()].map(item => item.done));
  };
  const close = async () => {
    closed = true;
    for (const item of pending.values()) item.controller.abort();
    await idle();
  };
  return {
    create,
    cancel,
    post: async (id, body) => loadPosting().post(id, body),
    postScanner: async (id, body) => loadPosting().postScanner(id, body),
    get: id => summary(jobFor(id)),
    list: () =>
      [...jobs.values()].sort((a, b) => b.createdAt - a.createdAt).map(job => summary(job, false)),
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
