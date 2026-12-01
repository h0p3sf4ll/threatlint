'use strict';

/**
 * The scan-import job store: createScanImports validates an upload, runs extraction and triage in the
 * background with bounded admission, saves the Finding Review report, persists job summaries (never
 * the upload, supporting evidence or provider credentials) in <store>/scan-imports.json, and posts to
 * ServiceNow, DefectDojo or SonarQube only on an explicit, confirmed second call.
 */

const crypto = require('node:crypto');
const { writeFileAtomic } = require('../atomic-file.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { providerRequest, redact } = require('../pipeline.cjs');
const servicenow = require('../servicenow.cjs');
const onePager = require('../one-pager.cjs');
const scanners = require('../scanners.cjs');
const { sourceEntry } = require('../scan-sources.cjs');
const {
  environmentLimit,
  createLimiter,
  checkAbort,
  batchExecution,
} = require('../concurrency.cjs');
const { reportDocument, UNAVAILABLE: DOCUMENT_UNAVAILABLE } = require('../report-document.cjs');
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
 * The redacted findings extract() returns, highest severity first with stable FP-NNN ids, plus the
 * parser's target, host, app and scan date where the source records them.
 * @typedef {object} ParsedReport
 * @property {string} source
 * @property {string} format
 * @property {object[]} findings
 * @property {number} total
 * @property {number} omitted
 */

/**
 * One import, as kept in memory and persisted in scan-imports.json, in this key order. number is
 * present only for an ISST or SCTASK ticket; error only once the import failed or was interrupted.
 * @typedef {object} ScanImportJob
 * @property {string} id
 * @property {object} execution
 * @property {'queued'|'parsing'|'triaging'|'done'|'error'} status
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
 * @property {string} [number]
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
 * Upload jobs. options.override replaces model calls (tests); integrations.fetchImpl is the ServiceNow transport.
 * Job summaries (never the upload or provider credentials) persist in <store>/scan-imports.json.
 */
function createScanImports({ store, reports, override, integrations = {} }) {
  const index = store.directory ? path.join(store.directory, 'scan-imports.json') : null;
  const jobs = new Map();
  const listeners = new Set();
  const admitImport = createLimiter(BATCH_CONCURRENCY, 32);
  const pending = new Map();
  let closed = false;
  if (index && fs.existsSync(index)) {
    try {
      for (const job of JSON.parse(fs.readFileSync(index, 'utf8'))) {
        if (!job?.id) continue;
        if (!['done', 'error'].includes(job.status))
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
      update(job, { status: 'error', error: redact(error.message), detail: '' });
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
      .catch(error => update(job, { status: 'error', error: redact(error.message), detail: '' }))
      .finally(() => pending.delete(id));
    pending.set(id, { controller, done });
    return { job, accepted, done };
  }

  function jobFor(id) {
    return jobs.get(id) || fail('Scan import not found', 404);
  }

  /** Attach the report after confirmation. AVITs retain the reviewed verdict workflow. */
  async function post(id, body = {}) {
    const job = jobFor(id);
    if (body.confirm !== true)
      fail(
        'Posting to ServiceNow needs confirmation: send {"confirm": true} after the user confirms',
      );
    if (job.status !== 'done') fail(`The import is ${job.status}; post once triage is done`, 409);
    if (body.number && body.avit)
      fail('Supply either a ServiceNow ticket number or an AVIT mapping');
    const explicitAvit = body.avit != null && body.avit !== '';
    const number =
      body.number == null || body.number === ''
        ? explicitAvit
          ? null
          : job.number
        : servicenow.parseReviewTicket(body.number);
    const attachmentOnly = number && !servicenow.AVIT_PATTERN.test(number);
    const mapping = explicitAvit
      ? fromWriteBack().parseAvitMapping(body.avit)
      : number && !attachmentOnly
        ? number
        : job.avit;
    if (!attachmentOnly && !mapping)
      fail(
        'Posting to ServiceNow is disabled: enter an AVIT, ISST, or SCTASK number (or finding-id=AVIT pairs) to post.',
      );
    const located = job.reportId && reports.find(job.reportId);
    if (!located) fail('The triage report is no longer available', 404);
    const { report } = located;
    const attachmentNumber = attachmentOnly
      ? number
      : !job.findings.length && typeof mapping === 'string'
        ? mapping
        : null;
    const document = reportDocument(report);
    if (!attachmentNumber && !document) fail(DOCUMENT_UNAVAILABLE, 409);
    const credentials = servicenow.validateCredentials(body.servicenow);
    if (attachmentNumber) {
      const action = await servicenow.attachReview(credentials, attachmentNumber, report, {
        fetchImpl: integrations.fetchImpl,
      });
      update(job, {
        number: attachmentNumber,
        servicenow: { postedAt: Date.now(), ok: true, actions: [action] },
      });
      return { ok: true, actions: [action] };
    }
    const targets = fromWriteBack().avitTargets(mapping, job.findings);
    const content = fs.readFileSync(document.path);
    const actions = [];
    for (const target of targets) {
      const name = `${target.avit}-threatlint-fp-review.${document.ext}`;
      try {
        const files = [
          { name, content, type: document.type },
          await onePager.attachment(report.mdPath, name, {
            avit: target.avit,
            findingId: target.findings[0],
          }),
        ];
        const result = await servicenow.resolveAvit(
          credentials,
          target.avit,
          { disposition: target.disposition, unverified: target.unverified, files },
          {
            fetchImpl: integrations.fetchImpl,
            reviewSemgrep: avit =>
              fromWriteBack().reviewSemgrepAvit(avit, { job, body, credentials, integrations }),
          },
        );
        const attached = result.attachments
          .map(item => `${item.name}${item.alreadyAttached ? ' (already attached)' : ''}`)
          .join(', ');
        const detail =
          result.detail ||
          (result.action === 'closed'
            ? `Attached ${attached}; closed as false positive${result.substateNote ? ` (${result.substateNote})` : ''}`
            : result.action === 'noted'
              ? `Attached ${attached}; ${target.disposition} work note added; left open`
              : `Attached ${attached}; ServiceNow kept state ${result.state ?? 'unknown'} / ${result.substate ?? 'unknown'} (pending approval?)`);
        actions.push({ ...result, number: target.avit, detail, findings: target.findings });
      } catch (error) {
        // One AVIT: its error is the response. Several: each outcome is reported, so a partial post is never hidden.
        if (targets.length === 1) throw error;
        actions.push({
          avit: target.avit,
          number: target.avit,
          action: error.code === 'avit_review_blocked' ? 'blocked' : 'error',
          disposition: target.disposition,
          findings: target.findings,
          detail: error.message,
          error: error.message,
          ...(error.code ? { code: error.code } : {}),
        });
      }
    }
    const ok = actions.every(
      action => !action.error && (action.disposition !== 'FALSE POSITIVE' || action.closed),
    );
    update(job, {
      avit: mapping,
      number: null,
      servicenow: {
        postedAt: Date.now(),
        ok,
        actions: actions.map(({ sysId, ...action }) => action),
      },
    });
    return { ok, actions };
  }

  /**
   * The explicit, confirmed post to DefectDojo or SonarQube. Findings imported from that tool map to themselves; others
   * need a reference for the whole upload or finding-id=reference pairs. DefectDojo gets the PDF report attached;
   * SonarQube (no attachments) gets a summary comment naming where the report lives.
   */
  async function postScanner(id, body = {}) {
    const job = jobFor(id);
    const spec = scanners.tool(body.tool);
    if (body.confirm !== true)
      fail(
        `Posting to ${spec.label} needs confirmation: send {"confirm": true} after the user confirms`,
      );
    if (job.status !== 'done') fail(`The import is ${job.status}; post once triage is done`, 409);
    let mapping =
      body.references != null && body.references !== ''
        ? fromWriteBack().parseReferenceMapping(spec.id, body.references)
        : null;
    // job.source comes from the persisted index: an unknown, old or prototype-key source has no write-back tool.
    if (!mapping && sourceEntry(job.source)?.writeBack === spec.id)
      mapping = Object.fromEntries(job.findings.map(finding => [finding.id, finding.originalId]));
    if (!mapping)
      fail(
        `Posting to ${spec.label} is disabled: this upload did not come from ${spec.label}. Enter the ${spec.label} reference (or finding-id=reference pairs) to post.`,
      );
    const located = job.reportId && reports.find(job.reportId);
    if (!located) fail('The triage report is no longer available', 404);
    const { report } = located;
    const document = reportDocument(report);
    if (spec.attachments && !document) fail(DOCUMENT_UNAVAILABLE, 409);
    let where = '';
    if (spec.id === 'sonar') {
      if (body.reportUrl) {
        let url;
        try {
          url = new URL(String(body.reportUrl));
        } catch {
          fail('The report location must be an https:// URL');
        }
        if (url.protocol !== 'https:' || url.username || url.password)
          fail('The report location must be an https:// URL');
        where = url.href;
      } else
        where = `Threatlint Workbench report "${String(job.title).slice(0, 200)}" (Findings; PDF ${document ? path.basename(document.path) : 'unavailable'})`;
    }
    const targets = fromWriteBack().groupTargets(mapping, job.findings);
    const connection = scanners.connection(spec.id);
    const content = spec.attachments ? fs.readFileSync(document.path) : null;
    const actions = [];
    for (const target of targets) {
      try {
        const result =
          spec.id === 'dojo'
            ? await scanners.resolveDojo(
                connection,
                target.reference,
                {
                  disposition: target.disposition,
                  unverified: target.unverified,
                  files: [
                    {
                      name: `${target.reference}-threatlint-fp-review.${document.ext}`,
                      content,
                      type: document.type,
                    },
                    await onePager.attachment(
                      report.mdPath,
                      `${target.reference}-threatlint-fp-review.${document.ext}`,
                      { findingId: target.findings[0] },
                    ),
                  ],
                },
                { fetchImpl: integrations.fetchImpl },
              )
            : await scanners.resolveSonar(
                connection,
                target.reference,
                {
                  disposition: target.disposition,
                  unverified: target.unverified,
                  summary: `${target.findings.join(', ')} ${target.disposition} in ${String(job.title).slice(0, 200)}`,
                  where,
                },
                { fetchImpl: integrations.fetchImpl },
              );
        const attached = result.attachments
          .map(item => `${item.name}${item.alreadyAttached ? ' (already attached)' : ''}`)
          .join(', ');
        const detail =
          {
            closed:
              spec.id === 'dojo'
                ? 'marked false positive (inactive)'
                : 'marked false positive / safe',
            'close not applied': 'false positive not applied',
            verified: 'marked verified; left active',
            confirmed: 'confirmed; left open',
            noted: `${target.disposition} ${spec.id === 'dojo' ? 'note' : 'comment'} added; left open`,
            'verify not applied': 'verified not applied',
          }[result.action] || result.action;
        actions.push({
          ...result,
          number: target.reference,
          findings: target.findings,
          detail: `${attached ? `Attached ${attached}; ` : ''}${detail}${result.detail ? ` (${result.detail})` : ''}`,
        });
      } catch (error) {
        if (targets.length === 1) throw error;
        actions.push({
          reference: target.reference,
          number: target.reference,
          action: 'error',
          disposition: target.disposition,
          findings: target.findings,
          detail: error.message,
          error: error.message,
          ...(error.code ? { code: error.code } : {}),
        });
      }
    }
    const ok = actions.every(
      action => !action.error && (action.disposition !== 'FALSE POSITIVE' || action.closed),
    );
    update(job, {
      scanners: {
        ...(job.scanners || {}),
        [spec.id]: {
          postedAt: Date.now(),
          ok,
          actions: actions.map(({ note, ...action }) => action),
        },
      },
    });
    return { ok, tool: spec.id, actions };
  }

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
    post,
    postScanner,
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
