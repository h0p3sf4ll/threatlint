'use strict';

/**
 * Write-back of an imported report: the AVIT and scanner-reference mappings a user gives, the targets
 * they group findings into with their conservative combined disposition, reviewSemgrepAvit (the bridge
 * that hands a Semgrep AVIT to the Python CLI's shared Finding Review), the pure planners
 * planServiceNowPost and sonarReportLocation, and createPosting, which builds the post and postScanner
 * that createScanImports exposes. The posts to ServiceNow, DefectDojo and SonarQube run only when post
 * or postScanner is called with confirm: true; a ServiceNow post records its outcome, success or
 * failure, in job.upload (trigger 'manual', see record-upload.cjs) as well as job.servicenow.
 * reviewSemgrepAvit runs only when resolveAvit hands it a code-scanner false positive: from post, or
 * from POST /api/servicenow/close-false-positive.
 *
 * A post is a write outside review sets (manual-writes.cjs). While a set holds any record it would update, the whole
 * post is refused with 409 and nothing is posted; otherwise all of it takes one turn of the Workbench's update lane.
 * When the person may not work in the import's organization any more, the records not reached yet get nothing.
 */

const fs = require('node:fs');
const path = require('node:path');
const { providerRequest } = require('../pipeline.cjs');
const { usesOrganizationModel, NO_ORGANIZATION_MODEL } = require('../organization-model.cjs');
const { ANTHROPIC_API } = require('../model-catalog.cjs');
const { HttpError } = require('../http.cjs');
const servicenow = require('../servicenow.cjs');
const { summaryRenderFailure } = require('../servicenow-client.cjs');
const onePager = require('../one-pager.cjs');
const scanners = require('../scanners.cjs');
const { sourceEntry } = require('../scan-sources.cjs');
const { reportDocument, UNAVAILABLE: DOCUMENT_UNAVAILABLE } = require('../report-document.cjs');
const { dispositionState } = require('../finding-disposition.cjs');
const { runCli, errorOf } = require('../python-cli.cjs');
const { resolveOutcome } = require('../avit-review-policy.cjs');
const { fail, ONLY_IN_REPORT, onlyInReport } = require('./vocabulary.cjs');
const { trackUpload, isLiveUpload, uploadRecords, listOf } = require('./record-upload.cjs');
const {
  createManualWrites,
  checkAccess,
  serviceNowRecord,
  scannerRecord,
} = require('../manual-writes.cjs');

// ── AVIT mapping ─────────────────────────────────────────────────────────────

/** One AVIT for the whole upload (string), or finding id/original id -> AVIT (object, JSON text, or "id=AVIT" lines). */
function parseAvitMapping(value) {
  if (
    value == null ||
    value === '' ||
    (typeof value === 'object' && !Array.isArray(value) && !Object.keys(value).length)
  )
    return null;
  let mapping = value;
  if (typeof value === 'string') {
    const text = value.trim();
    if (!text) return null;
    if (text.length > 64 * 1024) fail('The AVIT mapping is too long');
    if (text.startsWith('{') || text.startsWith('[')) {
      try {
        mapping = JSON.parse(text);
      } catch {
        fail('The AVIT mapping is not valid JSON');
      }
    } else if (text.includes('='))
      mapping = Object.fromEntries(
        text
          .split(/[\n,;]+/)
          .map(pair => pair.trim())
          .filter(Boolean)
          .map(pair => {
            const eq = pair.lastIndexOf('=');
            return [pair.slice(0, eq).trim(), pair.slice(eq + 1).trim()];
          }),
      );
    else {
      const numbers = servicenow.parseAvitNumbers(text);
      if (numbers.length > 1)
        fail(
          'Several AVITs need a mapping: give finding-id=AVIT pairs (e.g. FR-001=AVIT0042599), or one AVIT for the whole upload',
        );
      return numbers[0];
    }
  }
  if (Array.isArray(mapping))
    mapping = Object.fromEntries(mapping.map(item => [item?.findingId ?? item?.id, item?.avit]));
  if (!mapping || typeof mapping !== 'object') fail('Invalid AVIT mapping');
  const entries = Object.entries(mapping);
  const result = {};
  for (const [key, avit] of entries) {
    if (!key || key.length > 200 || typeof avit !== 'string')
      fail('Each AVIT mapping entry needs a finding id and an AVIT number');
    const numbers = servicenow.parseAvitNumbers(avit);
    if (numbers.length !== 1) fail(`Map ${key} to exactly one AVIT`);
    result[key] = numbers[0];
  }
  return Object.keys(result).length ? result : null;
}

/** AVIT -> findings it covers; only a nonempty set of proven FPs may be closed. */
function avitTargets(mapping, findings) {
  return groupTargets(mapping, findings).map(({ reference, ...rest }) => ({
    avit: reference,
    ...rest,
  }));
}

/** Scanner reference (DOJO-…, SONAR-…) for the whole upload, or finding id/original id -> reference ("FR-001=DOJO-12" lines or JSON). */
function parseReferenceMapping(toolId, value) {
  if (
    value == null ||
    value === '' ||
    (typeof value === 'object' && !Array.isArray(value) && !Object.keys(value).length)
  )
    return null;
  let mapping = value;
  if (typeof value === 'string') {
    const text = value.trim();
    if (!text) return null;
    if (text.length > 64 * 1024) fail('The reference mapping is too long');
    if (text.startsWith('{') || text.startsWith('[')) {
      try {
        mapping = JSON.parse(text);
      } catch {
        fail('The reference mapping is not valid JSON');
      }
    } else if (text.includes('='))
      mapping = Object.fromEntries(
        text
          .split(/[\n,;]+/)
          .map(pair => pair.trim())
          .filter(Boolean)
          .map(pair => {
            const eq = pair.lastIndexOf('=');
            return [pair.slice(0, eq).trim(), pair.slice(eq + 1).trim()];
          }),
      );
    else {
      const references = scanners.parseReferences(toolId, text);
      if (references.length > 1)
        fail(
          `Several references need a mapping: give finding-id=reference pairs (e.g. FR-001=${scanners.tool(toolId).example}), or one reference for the whole upload`,
        );
      return references[0];
    }
  }
  if (Array.isArray(mapping))
    mapping = Object.fromEntries(
      mapping.map(item => [item?.findingId ?? item?.id, item?.reference]),
    );
  if (!mapping || typeof mapping !== 'object') fail('Invalid reference mapping');
  const entries = Object.entries(mapping);
  const result = {};
  for (const [key, reference] of entries) {
    if (!key || key.length > 200 || typeof reference !== 'string')
      fail('Each mapping entry needs a finding id and a reference');
    result[key] = scanners.parseReferences(toolId, reference)[0];
  }
  return Object.keys(result).length ? result : null;
}

/** Reference -> findings it covers, with the conservative combined disposition (as for AVITs). */
function groupTargets(mapping, findings) {
  const groups = new Map();
  const add = (avit, finding) => {
    if (!groups.has(avit)) groups.set(avit, []);
    if (!groups.get(avit).includes(finding)) groups.get(avit).push(finding);
  };
  if (typeof mapping === 'string') for (const finding of findings) add(mapping, finding);
  else {
    for (const [key, avit] of Object.entries(mapping)) {
      const matched = findings.filter(
        finding => finding.id === key.toUpperCase() || finding.originalId === key,
      );
      if (!matched.length)
        fail(`No finding ${key} in this upload (use an FR-NNN id or the scanner's original id)`);
      for (const finding of matched) add(avit, finding);
    }
  }
  return [...groups.entries()].map(([reference, covered]) => {
    const states = covered.map(finding =>
      dispositionState(finding.disposition, finding.unverified),
    );
    return {
      reference,
      findings: covered.map(finding => finding.id),
      disposition:
        states.length && states.every(state => state.disposition === 'FALSE POSITIVE')
          ? 'FALSE POSITIVE'
          : 'TRUE POSITIVE',
      ...(states.some(state => state.unverified) || !states.length ? { unverified: true } : {}),
    };
  });
}

/** The environment variable the Python CLI reads each provider's key from, for the Semgrep FP bridge. */
const FP_KEY_VARIABLES = Object.freeze(
  Object.assign(Object.create(null), {
    claude: 'ANTHROPIC_API_KEY',
    // A `claude setup-token` token typed for the session; the Python runner passes it on to the claude CLI.
    'claude-code': 'CLAUDE_CODE_OAUTH_TOKEN',
    copilot: 'COPILOT_GITHUB_TOKEN',
  }),
);

/**
 * The model of the Semgrep bridge: { provider, settings }. A job that ran with the organization's model says so, and
 * without another choice in body it is asked for again, for the organization of the job. Its key goes to the Python CLI,
 * which sends an Anthropic key to Anthropic alone: a gateway address, and any other service, is refused.
 */
async function bridgeModel({ job, body, organizationModel, work }) {
  if (usesOrganizationModel(body) || (!body.provider && job.model?.organization === true)) {
    const refuse = () =>
      fail(
        'Semgrep false positives cannot be tuned with the organization model: that needs an Anthropic key without a gateway address. Choose your own Claude, Codex, or Copilot model for this.',
        412,
      );
    if ((await organizationModel.chosen({ work })).provider !== 'claude') refuse();
    const settings = await organizationModel.settings({ purpose: 'review', work });
    if (settings.provider !== 'claude' || settings.baseUrl !== ANTHROPIC_API) refuse();
    return { provider: settings.provider, settings };
  }
  // The organization's choice of a model says nothing about the person's own provider.
  const kept = job.model?.organization === true ? null : job.model;
  const provider = body.provider || kept?.provider;
  if (!['claude', 'claude-code', 'codex', 'copilot'].includes(provider))
    fail(
      'Semgrep false positives require a configured Claude, Codex, or Copilot provider for the shared Finding Review and rule-tuning workflow.',
      412,
    );
  return { provider, settings: providerRequest({ ...kept, ...body, provider }) };
}

async function reviewSemgrepAvit(
  avit,
  {
    job = {},
    body = {},
    credentials,
    integrations = {},
    organizationModel = NO_ORGANIZATION_MODEL,
    work = job.organization ?? null,
  },
) {
  const { provider, settings } = await bridgeModel({ job, body, organizationModel, work });
  const env = {
    THREATLINT_SNOW_INSTANCE: credentials.instance,
    THREATLINT_SNOW_CLIENT_ID: credentials.clientId,
    THREATLINT_SNOW_CLIENT_SECRET: credentials.clientSecret,
  };
  // Each provider's key reaches only its own variable; a provider without one here passes no key.
  if (settings.key && Object.hasOwn(FP_KEY_VARIABLES, provider))
    env[FP_KEY_VARIABLES[provider]] = settings.key;
  const args = [
    'run',
    'fp-review',
    '--provider',
    provider,
    '--avit',
    avit,
    '--resolve-avits',
    '--yes',
  ];
  if (settings.model) {
    if (!/^[A-Za-z0-9._:/@][A-Za-z0-9._:/@-]{0,119}$/.test(settings.model))
      fail('Invalid model name');
    args.push('--model', settings.model);
  }
  if (body.awsProfile) {
    if (!/^[\w.@+][\w.@+-]{0,127}$/.test(body.awsProfile)) fail('Invalid AWS profile name');
    args.push('--aws-profile', body.awsProfile);
  }
  const printed = await (integrations.threatlintCli || runCli)(args, { env });
  const clean = text =>
    settings.key ? String(text ?? '').replaceAll(settings.key, '[REDACTED]') : text;
  const result = { ...printed, stdout: clean(printed.stdout), stderr: clean(printed.stderr) };
  let summary;
  try {
    summary = JSON.parse(String(result.stdout).trim().split(/\r?\n/).at(-1));
  } catch {
    /* verified below */
  }
  const actual =
    Array.isArray(summary?.outcomes) &&
    summary.outcomes.length === 1 &&
    summary.outcomes[0]?.avit === avit
      ? summary.outcomes[0]
      : null;
  const outcome = resolveOutcome(result.stdout);
  if (result.code !== 0) {
    if (
      result.code === 1 &&
      summary?.type === 'finding_review_result' &&
      actual?.status === 'semgrep_error' &&
      actual.closed === true &&
      actual.disposition === 'FALSE POSITIVE' &&
      outcome.attached &&
      outcome.closed === true &&
      typeof actual.reason === 'string'
    ) {
      return {
        avit,
        disposition: actual.disposition,
        closed: true,
        leftOpen: false,
        action: 'closed',
        attachments: [],
        error: actual.reason,
        detail: `PDF report attached. Closed as false positive. ${actual.reason}`,
        tuned: outcome.tuned,
      };
    }
    if (
      result.code === 1 &&
      summary?.type === 'finding_review_result' &&
      summary.completed === 0 &&
      summary.blocked === 1 &&
      summary.failed === 0 &&
      actual?.completed === false &&
      actual.status === 'blocked' &&
      actual.disposition === 'FALSE POSITIVE' &&
      typeof actual.reason === 'string' &&
      actual.reason.trim()
    ) {
      const error = new HttpError(`${avit} · FALSE POSITIVE · ${actual.reason}`, 409);
      error.code = 'avit_review_blocked';
      throw error;
    }
    if (summary?.type === 'finding_review_result' && !actual)
      throw new HttpError(`Shared Finding Review returned inconsistent outcomes for ${avit}.`, 502);
    throw new HttpError(
      `Shared Finding Review did not complete: ${errorOf(result)}. No additional ServiceNow update was attempted.`,
      502,
    );
  }
  if (!actual?.completed || !['TRUE POSITIVE', 'FALSE POSITIVE'].includes(actual.disposition))
    throw new HttpError(
      'Shared Finding Review returned no complete binary outcome; inspect its ServiceNow and Semgrep results before retrying.',
      502,
    );
  const fp = actual.disposition === 'FALSE POSITIVE';
  if (fp && (!outcome.attached || outcome.closed !== true))
    throw new HttpError(
      'The shared review did not confirm both report attachment and false-positive closure. Inspect the tracker receipt before retrying.',
      502,
    );
  const details = fp
    ? ['PDF report attached. Closed as false positive.']
    : ['Report attached. True positive left open.'];
  if (fp && actual.kind !== 'sca') {
    const reason = (actual.status === 'rule_not_tuned' && actual.reason) || outcome.tuningReason;
    details.push(
      outcome.tuned
        ? 'Semgrep rule tuning verified.'
        : `Rule not tuned. ${reason || 'Semgrep did not confirm that tuning was applied.'}`,
    );
  }
  const triage =
    actual.triage_reason ||
    (actual.status === 'triage_blocked' && actual.reason) ||
    outcome.triageReason;
  if (triage) details.push(triage);
  const followUp =
    actual.status === 'semgrep_followup' && typeof actual.reason === 'string' ? actual.reason : '';
  if (followUp) details.push(`Semgrep follow-up logged for repair later: ${followUp}`);
  // A true positive's fix PR is optional once its report is attached: a skipped one (a Secrets finding) is a note,
  // and one blocked without unverified evidence (no validated patch after the follow-ups) is a warning.
  const fix =
    !fp && typeof actual.pull_request?.reason === 'string' && actual.pull_request.reason.trim()
      ? actual.pull_request
      : null;
  const fixWarning = fix?.status === 'blocked' && !actual.unverified;
  if (fix?.status === 'blocked')
    details.push(
      actual.unverified
        ? `Fix PR blocked pending evidence: ${fix.reason}`
        : `Fix PR not prepared: ${fix.reason}`,
    );
  else if (fix?.status === 'skipped') details.push(`Fix PR: ${fix.reason}`);
  return {
    avit,
    disposition: actual.disposition,
    unverified: actual.unverified || false,
    closed: actual.disposition === 'FALSE POSITIVE',
    leftOpen: actual.disposition === 'TRUE POSITIVE',
    action: actual.disposition === 'FALSE POSITIVE' ? 'closed' : 'noted',
    attachments: [],
    detail: details.join(' '),
    tuned: outcome.tuned,
    scannerWarning: Boolean(triage || followUp || (fp && actual.kind !== 'sca' && !outcome.tuned)),
    ...(fixWarning ? { fixPrWarning: true } : {}),
  };
}

/**
 * What a ServiceNow post of a finished import does, decided before anything is read or sent. It refuses,
 * in this order: an unconfirmed body (400), an unfinished job (409), a body with both a ticket number and
 * an AVIT mapping (400), a post with neither a ticket nor a mapping (400), and one to AVITs when the
 * verdicts are only in the report (409: it would post none of them). Otherwise number is the
 * ticket (from the body, else the job's, null when the body maps AVITs), attachmentOnly says it is an
 * ISST or SCTASK ticket that only gets the report attached, and mapping is the body's AVIT mapping, the
 * AVIT number, or the job's mapping.
 */
function planServiceNowPost(job, body) {
  if (body.confirm !== true)
    fail(
      'Posting to ServiceNow needs confirmation: send {"confirm": true} after the user confirms',
    );
  if (job.status !== 'done') fail(`The import is ${job.status}; post once triage is done`, 409);
  if (body.number && body.avit) fail('Supply either a ServiceNow ticket number or an AVIT mapping');
  const explicitAvit = body.avit != null && body.avit !== '';
  const number =
    body.number == null || body.number === ''
      ? explicitAvit
        ? null
        : job.number
      : servicenow.parseReviewTicket(body.number);
  const attachmentOnly = Boolean(number && !servicenow.AVIT_PATTERN.test(number));
  const mapping = explicitAvit
    ? parseAvitMapping(body.avit)
    : number && !attachmentOnly
      ? number
      : job.avit;
  if (!attachmentOnly && !mapping)
    fail(
      'Posting to ServiceNow is disabled: enter an AVIT, ISST, or SCTASK number (or finding-id=AVIT pairs) to post.',
    );
  if (!attachmentOnly && onlyInReport(job)) fail(ONLY_IN_REPORT, 409);
  return { number, attachmentOnly, mapping };
}

/**
 * Where a SonarQube comment says the full report lives. A given location must be an https:// URL
 * without user or password (400 otherwise), so the comment never points at plain HTTP or carries a
 * credential. A falsy location, the empty string included, names the Workbench report by the first 200
 * characters of String(title) (sliced, not clipped) and the PDF's file name, or "unavailable".
 */
function sonarReportLocation(reportUrl, title, document) {
  if (!reportUrl)
    return `Threatlint Workbench report "${String(title).slice(0, 200)}" (Findings; PDF ${document ? path.basename(document.path) : 'unavailable'})`;
  let url;
  try {
    url = new URL(String(reportUrl));
  } catch {
    fail('The report location must be an https:// URL');
  }
  if (url.protocol !== 'https:' || url.username || url.password)
    fail('The report location must be an https:// URL');
  return url.href;
}

/**
 * The explicit, confirmed posts of a finished import to ServiceNow, DefectDojo or SonarQube.
 * createScanImports builds them once, with the first post: jobFor(id) returns the job or refuses with
 * 404, update(job, changes) persists the job and tells its listeners, reports finds the saved report,
 * integrations.fetchImpl is the tracker transport, and manualWrites (manual-writes.cjs) is the Workbench's; without
 * it the posts get a lane and claims of their own. organizationModel (organization-model.cjs) is asked again when the
 * job ran with it.
 */
function createPosting({
  jobFor,
  update,
  reports,
  integrations,
  manualWrites = createManualWrites(),
  organizationModel,
}) {
  /**
   * Attach the report after confirmation. AVITs retain the reviewed verdict workflow. Once the body is
   * planned and its mapping checked, job.upload records the attempt, and its outcome per record (an
   * error included) before the answer or the error goes back.
   */
  async function post(id, body = {}) {
    const job = jobFor(id);
    const { number, attachmentOnly, mapping } = planServiceNowPost(job, body);
    if (isLiveUpload(job.upload))
      fail(
        `The report is still being uploaded to ${listOf(uploadRecords(job))}; post once that upload finishes`,
        409,
      );
    const attachmentNumber = attachmentOnly
      ? number
      : !job.findings.length && typeof mapping === 'string'
        ? mapping
        : null;
    const targets = attachmentNumber ? null : avitTargets(mapping, job.findings);
    const numbers = attachmentNumber ? [attachmentNumber] : targets.map(target => target.avit);
    // A verdict post (AVIT targets) is marked: a retry only attaches, so it is posted again from here,
    // and one of a finding-id=AVIT mapping as well: it is posted again the way it was (the API or an
    // MCP client), since the dialog posts one AVIT and would regroup every finding under it.
    const tracker = trackUpload(job, update, {
      trigger: 'manual',
      numbers,
      verdict: !!targets,
      mapping: Boolean(mapping) && typeof mapping === 'object',
    });
    try {
      const located = job.reportId && reports.find(job.reportId);
      if (!located) fail('The triage report is no longer available', 404);
      const { report } = located;
      const document = reportDocument(report);
      if (!attachmentNumber && !document) fail(DOCUMENT_UNAVAILABLE, 409);
      const credentials = servicenow.validateCredentials(body.servicenow, {
        record: listOf(numbers),
      });
      // A refusal (a review set holds one of the records) fails every record of the post in the catch below.
      const records = numbers.map(item => serviceNowRecord(credentials.instance, item));
      if (attachmentNumber) {
        const action = await manualWrites.run(records, () => {
          tracker.uploading(attachmentNumber);
          return servicenow.attachReview(credentials, attachmentNumber, report, {
            fetchImpl: integrations.fetchImpl,
            source: job.source,
          });
        });
        tracker.succeeded(attachmentNumber, action);
        tracker.finish({
          number: attachmentNumber,
          servicenow: { postedAt: Date.now(), ok: true, actions: [action] },
        });
        return { ok: true, actions: [action] };
      }
      const content = fs.readFileSync(document.path);
      const actions = await manualWrites.run(records, signal =>
        postAvits(targets, { job, body, report, document, content, credentials, tracker, signal }),
      );
      const ok = actions.every(
        action => !action.error && (action.disposition !== 'FALSE POSITIVE' || action.closed),
      );
      tracker.finish({
        avit: mapping,
        number: null,
        servicenow: {
          postedAt: Date.now(),
          ok,
          actions: actions.map(({ sysId, ...action }) => action),
        },
      });
      return { ok, actions };
    } catch (error) {
      tracker.failRemaining(error);
      tracker.finish();
      throw error;
    }
  }

  /** Each AVIT target in turn: its report and one-page summary attached, then its verdict applied. */
  async function postAvits(
    targets,
    { job, body, report, document, content, credentials, tracker, signal },
  ) {
    const actions = [];
    for (const target of targets) {
      const name = `${target.avit}-threatlint-fp-review.${document.ext}`;
      tracker.uploading(target.avit);
      try {
        checkAccess(signal);
        let summary;
        try {
          summary = await onePager.attachment(report.mdPath, name, {
            avit: target.avit,
            findingId: target.findings[0],
          });
        } catch (error) {
          // The remedy follows the cause: Python, a missing Markdown file, no structured finding, or the renderer's reason.
          throw summaryRenderFailure(error, target.avit, onePager.failureKind(error));
        }
        const files = [{ name, content, type: document.type }, summary];
        const result = await servicenow.resolveAvit(
          credentials,
          target.avit,
          { disposition: target.disposition, unverified: target.unverified, files },
          {
            fetchImpl: integrations.fetchImpl,
            source: job.source,
            reviewSemgrep: avit =>
              reviewSemgrepAvit(avit, {
                ...{ job, body, credentials, integrations, organizationModel },
              }),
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
        // A false positive ServiceNow did not close: the report is on the AVIT, but the post did not
        // do what it was confirmed for, so its outcome warns instead of reading as a full success.
        const unclosed = result.action === 'close not applied';
        tracker.succeeded(target.avit, {
          ...result,
          detail,
          ...(unclosed
            ? {
                warning: `the false-positive closure was not applied: ServiceNow kept state ${result.state ?? 'unknown'} / ${result.substate ?? 'unknown'} (pending approval?). Check the AVIT in ServiceNow, then post again if it is still open.`,
              }
            : {}),
        });
      } catch (error) {
        tracker.failed(target.avit, error);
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
    return actions;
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
    if (onlyInReport(job)) fail(ONLY_IN_REPORT, 409);
    let mapping =
      body.references != null && body.references !== ''
        ? parseReferenceMapping(spec.id, body.references)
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
    const where =
      spec.id === 'sonar' ? sonarReportLocation(body.reportUrl, job.title, document) : '';
    const targets = groupTargets(mapping, job.findings);
    const connection = scanners.connection(spec.id);
    const content = spec.attachments ? fs.readFileSync(document.path) : null;
    const records = targets.map(target => scannerRecord(spec.id, connection.url, target.reference));
    const actions = await manualWrites.run(records, signal =>
      postFindings(spec, targets, { job, report, document, content, connection, where, signal }),
    );
    const ok = actions.every(
      action => !action.error && (action.disposition !== 'FALSE POSITIVE' || action.closed),
    );
    update(job, {
      scanners: {
        [spec.id]: {
          postedAt: Date.now(),
          ok,
          actions: actions.map(({ note, ...action }) => action),
        },
      },
    });
    return { ok, tool: spec.id, actions };
  }

  /** Each DefectDojo or SonarQube target in turn, with the report attached or located, then its verdict. */
  async function postFindings(
    spec,
    targets,
    { job, report, document, content, connection, where, signal },
  ) {
    const actions = [];
    for (const target of targets) {
      try {
        checkAccess(signal);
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
    return actions;
  }

  return { post, postScanner };
}

module.exports = {
  parseAvitMapping,
  avitTargets,
  parseReferenceMapping,
  groupTargets,
  reviewSemgrepAvit,
  planServiceNowPost,
  sonarReportLocation,
  createPosting,
};
