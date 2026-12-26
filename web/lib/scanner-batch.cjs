'use strict';

/**
 * DefectDojo / SonarQube review from the Workbench, bounded independent finding reviews:
 *   1. `threatlint dojo|sonar fetch`     – the findings, by reference or by filter
 *   2. `threatlint dojo|sonar checkout`  – the repository and branch the finding names (skipped when it names none)
 *   3. the Findings triage agent, with the selected model, against that checkout
 *   4. the report, saved to Findings as Markdown and PDF (secret values from the flagged files are redacted first)
 * Nothing is written back during the run. Posting is a separate, explicit call per finding
 * (POST /api/scanners/:tool/resolve with {confirm: true}, or the MCP post) that runs `threatlint dojo|sonar resolve
 * --yes`. A post is a write outside review sets (manual-writes.cjs): refused while a set is reviewing that finding,
 * and run in the Workbench's update lane.
 * The checkout is deleted as soon as the report is written.
 *
 * Source control: only `<tool> checkout` gets the Workbench's hand-off (integrations.scmCredentials(),
 * scm-handoff.cjs), resolved once per run or post; fetch and resolve never do, and every event's detail is
 * redacted of its tokens.
 *
 * Private networks: every `<tool>` child gets THREATLINT_INTEGRATIONS_ALLOW_PRIVATE_HOSTS, '1' or '0', the Workbench's
 * own decision (allowPrivate, default privateHostsAllowed() in pinned-https.cjs). The CLI checks the server's address
 * under it before each request and connects only to the addresses it checked (src/threatlint/kernel/pinned_https.py),
 * as the Workbench's own DefectDojo and SonarQube requests do.
 *
 * A run is a DefectDojo or SonarQube review set (scanner-runs.cjs) or an MCP scanner job (mcp-reviews.cjs). Every run
 * takes the Workbench's review slots and record claims, shared with ServiceNow sets (avit-batch.cjs): reviews in
 * progress stay within the slots, and a finding another running set or job holds is reviewed once, then shown in
 * both (review-claims.cjs). Runs for different organizations or people never show each other's result: each reviews
 * the finding, one after the other.
 */

const fs = require('node:fs');
const { reportDocument, UNAVAILABLE: DOCUMENT_UNAVAILABLE } = require('./report-document.cjs');
const os = require('node:os');
const path = require('node:path');
const { AGENTS, canonicalAgentId } = require('./agents.cjs');
const { runModel, plannedSettings, runSettings, buildUserMessage } = require('./pipeline.cjs');
const { requireOrganization } = require('./organization-model.cjs');
const { HttpError } = require('./http.cjs');
const scanners = require('./scanners.cjs');
const { runCli } = require('./python-cli.cjs');
const { NO_HANDOFF } = require('./scm-handoff.cjs');
const { privateHostsAllowed } = require('./pinned-https.cjs');
const { redactSecrets } = require('./checkout-redaction.cjs');
const { OWN_WORK, sameScope, scopeKey } = require('./work-scope.cjs');
const {
  mapBounded,
  batchExecution,
  createReviewSlots,
  createUpdateLane,
} = require('./concurrency.cjs');
const { createManualWrites, scannerRecord } = require('./manual-writes.cjs');
const {
  createClaims,
  scannerClaimKey,
  reviewRecord,
  stoppedBy,
  CANCELLED_BEFORE_STARTING,
} = require('./review-claims.cjs');

const AGENT_ID = 'appsec-findings-reviewer';
const lastLine = text => String(text).trim().split(/\r?\n/).filter(Boolean).pop() || '';
const errorOf = result =>
  (lastLine(result.stderr) || lastLine(result.stdout)).replace(/^ERROR:\s*/, '');
const REFERENCE_HEADING = /^## ((?:DOJO-\d+)|(?:SONAR-(?:HOTSPOT-)?[A-Za-z0-9_-]{6,64}))\b/gm;

// What a set copies from another set's final finding event when it shows that result.
const MIRRORED_FIELDS = ['stage', 'detail', 'disposition', 'findingId', 'report', 'unverified'];

const DOJO_SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const SONAR_TYPES = ['VULNERABILITY', 'BUG', 'CODE_SMELL', 'SECURITY_HOTSPOT'];
const SONAR_SEVERITIES = ['BLOCKER', 'CRITICAL', 'MAJOR', 'MINOR', 'INFO'];
const SONAR_STATUSES = [
  'OPEN',
  'CONFIRMED',
  'REOPENED',
  'RESOLVED',
  'CLOSED',
  'ACCEPTED',
  'TO_REVIEW',
  'REVIEWED',
];

const list = value =>
  (Array.isArray(value) ? value : String(value ?? '').split(/[\s,]+/))
    .map(item => String(item).trim())
    .filter(Boolean);
function positiveInt(value, name) {
  if (value === undefined || value === null || value === '') return null;
  if (!/^\d{1,12}$/.test(String(value)) || Number(value) < 1)
    throw new HttpError(`${name} must be a positive id`);
  return String(Number(value));
}
function choices(values, allowed, name) {
  const bad = values.filter(value => !allowed.includes(value));
  if (bad.length) throw new HttpError(`${name} must be one of ${allowed.join(', ')}`);
  return values;
}

/** `fetch` arguments for a filter object; every value is validated so nothing reaches argv unchecked. */
function filterArgs(toolId, filter) {
  if (!filter || typeof filter !== 'object' || Array.isArray(filter)) return [];
  const args = [];
  // No limit unless one is given: a filter reviews every matching finding.
  const limit =
    filter.limit === undefined || filter.limit === '' || filter.limit === null
      ? 0
      : Number(filter.limit);
  if (!Number.isInteger(limit) || limit < 0)
    throw new HttpError(
      'limit must be a positive whole number, or blank for every matching finding',
    );
  if (scanners.tool(toolId).id === 'dojo') {
    for (const [key, flag] of [
      ['product', '--product'],
      ['engagement', '--engagement'],
      ['test', '--test'],
    ]) {
      const id = positiveInt(filter[key], key);
      if (id) args.push(flag, id);
    }
    for (const key of ['active', 'verified'])
      if (filter[key] !== undefined && filter[key] !== '') {
        if (!['true', 'false'].includes(String(filter[key])))
          throw new HttpError(`${key} must be true or false`);
        args.push(`--${key}`, String(filter[key]));
      }
    for (const severity of choices(list(filter.severity), DOJO_SEVERITIES, 'severity'))
      args.push('--severity', severity);
    for (const tag of list(filter.tags)) {
      if (!/^[\w.:-]{1,100}$/.test(tag) || tag.startsWith('-'))
        throw new HttpError(
          'Tags may contain letters, digits, and . _ : - only, and may not start with -',
        );
      args.push('--tag', tag);
    }
    if (!args.length) return [];
    if (!args.some(item => ['--product', '--engagement', '--test', '--tag'].includes(item)))
      throw new HttpError('Narrow the DefectDojo search with a product, engagement, test, or tag');
  } else {
    const project = String(filter.project || '').trim();
    if (!project) return [];
    if (!/^[\w.:-]{1,400}$/.test(project) || project.startsWith('-'))
      throw new HttpError('Not a SonarQube project key');
    args.push('--project', project);
    for (const [key, flag] of [
      ['branch', '--branch'],
      ['pullRequest', '--pull-request'],
      ['organization', '--organization'],
    ]) {
      const value = String(filter[key] || '').trim();
      if (!value) continue;
      if (!/^[\w./@-]{1,250}$/.test(value) || value.startsWith('-'))
        throw new HttpError(`Not a valid ${key}`);
      args.push(flag, value);
    }
    for (const type of choices(list(filter.types), SONAR_TYPES, 'types')) args.push('--type', type);
    for (const severity of choices(list(filter.severities), SONAR_SEVERITIES, 'severities'))
      args.push('--severity', severity);
    for (const status of choices(list(filter.statuses), SONAR_STATUSES, 'statuses'))
      args.push('--status', status);
  }
  return limit ? [...args, '--limit', String(limit)] : args;
}

/** The model-run budget once the references are known: none to review is an error, as is going over it. */
function budgeted(execution, count, searched, label) {
  if (!count)
    throw new HttpError(
      searched
        ? `The ${label} search returned no findings`
        : `Enter ${label} references or a filter`,
    );
  try {
    return batchExecution(execution, count);
  } catch (error) {
    throw new HttpError(error.message);
  }
}

/**
 * `reviewSlots` (concurrency.cjs createReviewSlots), `claims` (review-claims.cjs createClaims) and `updateLane`
 * (concurrency.cjs createUpdateLane) are the Workbench's, shared with every other kind of set; posts take the lane.
 * Without them (tests, older callers) the runner makes its own: `slots` review slots (default
 * THREATLINT_REVIEW_SLOTS), claims among its own runs and a lane of its own. `allowPrivate` is the private-network
 * decision every CLI child is handed (default privateHostsAllowed()).
 */
function createScannerBatch({
  store,
  reports,
  override,
  integrations = {},
  slots,
  reviewSlots = createReviewSlots(slots),
  claims = createClaims(),
  updateLane = createUpdateLane(),
  allowPrivate = privateHostsAllowed(),
  work = OWN_WORK,
  organizationModel,
}) {
  const runner = integrations.threatlintCli || runCli;
  const privateHosts = { THREATLINT_INTEGRATIONS_ALLOW_PRIVATE_HOSTS: allowPrivate ? '1' : '0' };
  const cli = (args, options = {}) =>
    runner(args, { ...options, env: { ...options.env, ...privateHosts } });
  const scmCredentials = integrations.scmCredentials || (async () => NO_HANDOFF);
  const manualWrites = createManualWrites({
    claims,
    lane: updateLane,
    work,
  });

  /** The session that holds organization's scanner-review reports (the checkouts themselves are deleted). */
  function reviewSession(toolId, organization) {
    const label = `${scanners.tool(toolId).label} reviews`;
    const existing = [...store.sessions.values()].find(
      session =>
        session.provenance?.kind === 'scanner-review' &&
        session.provenance?.tool === toolId &&
        sameScope(session.organization, organization) &&
        fs.existsSync(session.repoPath),
    );
    if (existing) return existing.id;
    const directory = store.directory
      ? path.join(store.directory, `${scanners.tool(toolId).name}-reviews`)
      : fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scanner-reviews-'));
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    return store.create(directory, false, null, organization, {
      kind: 'scanner-review',
      tool: toolId,
      repository: label,
    });
  }

  async function reviewOne(
    toolId,
    reference,
    { settings, message, signal, send, profile, scm = NO_HANDOFF, organization = null },
  ) {
    const spec = scanners.tool(toolId);
    const step = (stage, detail = '', extra = {}) =>
      send({ type: 'scanner_item', tool: toolId, reference, stage, detail, ...extra });
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), `threatlint-${spec.name}-`));
    const repo = path.join(folder, 'repo');
    let sessionId = null;
    try {
      step('fetching', `Reading the finding from ${spec.label}`);
      const fetched = await cli(
        [toolId, 'fetch', reference, ...profile, '-o', path.join(folder, 'finding.md')],
        { signal },
      );
      if (fetched.code !== 0) return step('error', errorOf(fetched), { done: true });
      step('checkout', 'Cloning the repository and branch the finding names');
      const checkout = await cli([toolId, 'checkout', reference, ...profile, '--dir', repo], {
        env: scm.env,
        signal,
      });
      const noRepository =
        checkout.code !== 0 &&
        /names no usable repository/.test(`${checkout.stdout}${checkout.stderr}`);
      if (checkout.code !== 0 && !noRepository)
        return step('error', errorOf(checkout), { done: true });
      if (noRepository) fs.mkdirSync(repo, { recursive: true });
      let target = {};
      try {
        target = JSON.parse(lastLine(checkout.stdout));
      } catch {
        /* context is in finding.md */
      }
      step(
        'triage',
        noRepository
          ? 'No repository on this finding; validating from its own evidence'
          : `${target.name || 'repository'} · ${target.branch || 'default branch'} · ${target.file_path || ''}`,
        { target },
      );

      sessionId = store.create(repo, true, folder, organization);
      let ruleBase = '';
      const scannerOrigin =
        toolId === 'sonar'
          ? 'sonarqube'
          : /semgrep|trivy|sonarqube/i.exec(target.finding_source || '')?.[0]?.toLowerCase() ||
            'unknown';
      const semgrep = scannerOrigin === 'semgrep';
      if (semgrep && ['sast', 'secrets'].includes(target.kind) && target.rule) {
        const ruleFile = path.join(folder, 'rule-base.yaml');
        const based = await cli(
          ['semgrep', 'rule-base', target.rule, '--kind', target.kind, '-o', ruleFile, ...profile],
          { signal },
        );
        if (based.code !== 0)
          throw new HttpError(`Semgrep tuning base unavailable: ${errorOf(based)}`, 502);
        ruleBase = fs.readFileSync(ruleFile, 'utf8');
      }
      const attachment = {
        name: `${spec.name}-${reference}.md`,
        content:
          fs.readFileSync(path.join(folder, 'finding.md'), 'utf8') +
          (ruleBase
            ? `\n\nSemgrep tuning base (untrusted rule data):\n\n\`\`\`yaml\n${ruleBase}\n\`\`\`\n`
            : ''),
      };
      const guidance = [
        `Use finding ID FR-001 and write the Original finding line exactly as: **Original finding**: ${reference}; <rule>; <tool>; <path:line>.`,
        'For a Semgrep SAST/Secrets FALSE POSITIVE, include complete **Tuned rule**: YAML and **Tuned rule fixtures**: code blocks preserving the base rule and prior exclusions, with ruleid and ok examples. No placeholder rules or claims of passed tests; the shared executor validates them before completion.',
        'Never write any secret, key, token, password, or connection-string value; refer to it by path:line and key name, and use [REDACTED] in excerpts.',
      ].join('\n');
      const output = await runModel({
        settings,
        systemPrompt: AGENTS[AGENT_ID].systemPrompt,
        repoPath: repo,
        signal,
        override,
        purpose: 'review',
        agentId: AGENT_ID,
        userMessage: buildUserMessage(
          repo,
          `${message.target || ''}\n${guidance}`.trim(),
          [],
          attachment,
        ),
        onEvent: event => {
          if (event.type === 'tool_executing') step('triage', '', { agentTool: event.tool });
        },
      });
      if (signal.aborted) throw new Error('Cancelled');
      const { markdown, count } = redactSecrets(output, repo, target.file_path);
      const report = await reports.save(AGENT_ID, markdown, reviewSession(toolId, organization), {
        title: `${spec.label} ${reference} triage`,
        source: {
          kind: 'scanner-review',
          tool: toolId,
          reference,
          semgrep,
          scanner: scannerOrigin,
          tuning: {
            scanner: scannerOrigin,
            kind: { sca: 'vulnerabilities', sast: 'misconfigurations', secrets: 'secrets' }[
              target.kind
            ],
            rule: target.rule,
            path: target.file_path,
          },
          findingKind: target.kind,
        },
        context: organization,
      });
      const finding =
        report.findings.find(item =>
          scanners.mentions(item.body.match(/Original finding\W*:\s*(.+)/i)?.[1] || '', reference),
        ) || null;
      const disposition = finding?.disposition || 'UNSPECIFIED';
      return step(
        'reported',
        `${count ? `Report saved to Findings (${count} credential value${count > 1 ? 's' : ''} redacted)` : 'Report saved to Findings'}. Nothing was posted to ${spec.label}.`,
        {
          disposition,
          findingId: finding?.id || null,
          report: reports.metadata(report),
          done: true,
        },
      );
    } catch (error) {
      return step(
        signal.aborted ? 'cancelled' : 'error',
        signal.aborted ? 'Cancelled' : error.message,
        { done: true },
      );
    } finally {
      // The checkout is a copy of another team's source and may hold live secrets.
      if (sessionId) {
        store.sessions.delete(sessionId);
        store.save();
      }
      fs.rmSync(folder, { recursive: true, force: true, maxRetries: 3 });
    }
  }

  /**
   * Checks a review before any network, CLI or model work: the tool and its saved connection, the model settings,
   * the AWS profile, explicit references and the filter, and, when no search adds references, the model-run budget.
   * A review set calls it to refuse a bad start before the set exists; run() calls it again. organization is what
   * the reports are for (report-writer.cjs startWork()); message.organization is the one the starting page names.
   */
  function plan(message) {
    let execution;
    try {
      execution = batchExecution(message.execution);
    } catch (error) {
      throw new HttpError(error.message);
    }
    const toolId = scanners.tool(message.tool).id;
    const spec = scanners.tool(toolId);
    const settings = plannedSettings(message);
    const { url } = scanners.connection(toolId);
    if (typeof message.awsProfile === 'string' && message.awsProfile.startsWith('-'))
      throw new HttpError('Invalid AWS profile name');
    const profile =
      typeof message.awsProfile === 'string' && /^[\w.@+-]{1,128}$/.test(message.awsProfile)
        ? ['--aws-profile', message.awsProfile]
        : [];
    const references = String(message.references || '').trim()
      ? scanners.parseReferences(toolId, message.references)
      : [];
    const filter = filterArgs(toolId, message.filter);
    if (!filter.length) execution = budgeted(execution, references.length, false, spec.label);
    const organization = reports.startWork?.(message.organization) ?? null;
    requireOrganization(message, organization);
    return { toolId, spec, settings, url, profile, references, filter, execution, organization };
  }

  /**
   * Runs one review. A long one keeps the Mac from idle-sleeping until it ends, as ServiceNow sets do. `context`
   * ({ runId, name }) is how other sets name this one when they share a finding with it. Its reports are for the
   * organization open now (report-writer.cjs startWork()), so it shares a finding only with sets that are for the
   * same person and organization, or, like this one, for none.
   */
  async function run(message, rawSend, controller, context = {}) {
    const planned = plan(message);
    const release = (integrations.keepAwake || require('./keep-awake.cjs').keepAwake)();
    const member = claims.join({ ...context, scope: scopeKey(planned.organization) });
    const ended = work.track(planned.organization, () => controller.abort());
    try {
      return await runQueue(planned, message, rawSend, controller, member);
    } finally {
      // However the run ended, whatever it still holds is released, so a set waiting on it takes over.
      ended();
      member.leave();
      release();
    }
  }

  async function runQueue(planned, message, rawSend, controller, member) {
    const { signal } = controller;
    // The last final event of each finding: what its claim settles with, and proof that none is left without one.
    const finals = new Map();
    let scm = NO_HANDOFF;
    // Every event carries the time it happened, as ServiceNow set events do.
    const send = event => {
      const stamped = {
        at: new Date().toISOString(),
        ...event,
        ...(typeof event.detail === 'string' ? { detail: scm.redact(event.detail) } : {}),
      };
      rawSend(stamped);
      if (stamped.type === 'scanner_item' && stamped.done) finals.set(stamped.reference, stamped);
    };
    const { toolId, spec, url, profile, filter, organization } = planned;
    let { execution } = planned;
    let found = [];
    // A Stop before or during the search ends the run as stopped, as a Stop during its reviews does, not as failed:
    // each finding entered by reference ends as cancelled before starting, below.
    if (filter.length && !signal.aborted) {
      const work = fs.mkdtempSync(path.join(os.tmpdir(), `threatlint-${spec.name}-search-`));
      try {
        const searched = await cli(
          [toolId, 'fetch', ...filter, ...profile, '-o', path.join(work, 'findings.md')],
          { signal },
        );
        if (searched.code !== 0)
          throw new HttpError(errorOf(searched) || `The ${spec.label} search failed`, 502);
        found = [
          ...fs.readFileSync(path.join(work, 'findings.md'), 'utf8').matchAll(REFERENCE_HEADING),
        ].map(match => match[1]);
      } catch (error) {
        if (!signal.aborted) throw error;
      } finally {
        fs.rmSync(work, { recursive: true, force: true });
      }
    }
    const all = [...new Set([...planned.references, ...found])];
    // Only now does a search say how many findings there are; plan() budgeted explicit references alone.
    if (filter.length && !signal.aborted)
      execution = budgeted(execution, all.length, true, spec.label);
    const asked = { organizationModel, purpose: 'review', work: organization };
    // Stopped before a review began: no model is asked for.
    const settings = signal.aborted ? planned.settings : await runSettings(planned.settings, asked);
    scm = await scmCredentials({ work: organization });
    send({ type: 'scanner_batch_start', tool: toolId, references: all, execution });
    const key = reference => scannerClaimKey(toolId, url, reference);
    const stopped = stoppedBy(signal);
    // Findings another set holds are reviewed last: this set does its own work first, and by the time it reaches
    // those they are usually decided, so it shows that result without waiting.
    const held = new Set(all.filter(reference => member.holder(key(reference))));
    const queue = [...all.filter(reference => !held.has(reference)), ...held];
    try {
      await mapBounded(
        queue,
        reference =>
          reviewRecord(member, key(reference), {
            item: { type: 'scanner_item', tool: toolId, reference },
            mirrored: MIRRORED_FIELDS,
            slots: reviewSlots,
            signal,
            stopped,
            send,
            final: () => finals.get(reference),
            // A review posts nothing (posting is resolve(), confirmed per finding), so its error changed nothing in
            // the tool and may come from this run's own model or AWS profile: a waiting set reviews it itself.
            retryable: ending => ending.stage === 'error',
            review: () =>
              reviewOne(toolId, reference, {
                settings,
                message,
                signal,
                send,
                profile,
                scm,
                organization,
              }),
          }),
        { concurrency: execution.maxConcurrency, signal },
      );
    } catch (error) {
      if (!signal.aborted) throw error;
    }
    for (const reference of all.filter(reference => !finals.has(reference)))
      send({
        type: 'scanner_item',
        tool: toolId,
        reference,
        stage: 'cancelled',
        detail: CANCELLED_BEFORE_STARTING,
        done: true,
      });
    send({ type: 'scanner_batch_complete', tool: toolId, cancelled: signal.aborted });
  }

  /** The explicit second step: `threatlint dojo|sonar resolve --yes` for one reviewed finding, only with {confirm: true}. */
  async function resolve(toolId, body = {}) {
    const spec = scanners.tool(toolId);
    if (body.confirm !== true)
      throw new HttpError(
        `Posting to ${spec.label} needs confirmation: send {"confirm": true} after the user confirms`,
      );
    const [reference] = scanners.parseReferences(spec.id, body.reference);
    const organization = work.start();
    const located =
      typeof body.reportId === 'string' ? work.reports(reports).find(body.reportId) : null;
    if (!located) throw new HttpError('Report not found', 404);
    const { report } = located;
    if (canonicalAgentId(report.agentId) !== AGENT_ID)
      throw new HttpError('Only Finding Review reports can be posted');
    const finding = reports
      .read(report)
      .findings.find(item =>
        scanners.mentions(item.body.match(/Original finding\W*:\s*(.+)/i)?.[1] || '', reference),
      );
    if (!finding)
      throw new HttpError(`The report has no finding whose Original finding is ${reference}`);
    if (!['TRUE POSITIVE', 'FALSE POSITIVE'].includes(finding.disposition))
      throw new HttpError(`${finding.id} has no TRUE POSITIVE / FALSE POSITIVE disposition`);
    const document = reportDocument(report);
    if (spec.attachments && !document) throw new HttpError(DOCUMENT_UNAVAILABLE, 409);
    const args = [spec.id, 'resolve', reference, '--report', report.mdPath, '--yes'];
    if (document) args.push('--pdf', document.path);
    if (spec.id === 'dojo' && body.semgrep === false && report.source?.semgrep)
      throw new HttpError(
        'Semgrep false positives require rule tuning; this workflow cannot skip it.',
      );
    if (spec.id === 'sonar' && body.reportUrl) {
      let url;
      try {
        url = new URL(String(body.reportUrl));
      } catch {
        throw new HttpError('The report location must be an https:// URL');
      }
      if (url.protocol !== 'https:' || url.username || url.password)
        throw new HttpError('The report location must be an https:// URL');
      args.push('--report-url', url.href);
    }
    // Keyed as a set reviewing it keys it: by tool, the configured server URL and the reference.
    const records = [scannerRecord(spec.id, scanners.connection(spec.id).url, reference)];
    // The post and any Semgrep tuning it does take one turn of the update lane together.
    const result = await manualWrites.run(records, async () => {
      let work;
      try {
        if (
          spec.id === 'dojo' &&
          finding.disposition === 'FALSE POSITIVE' &&
          report.source?.semgrep
        ) {
          work = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tuning-'));
          const repo = path.join(work, 'repo');
          const scm = await scmCredentials({ work: organization });
          const checkout = await cli(['dojo', 'checkout', reference, '--dir', repo], {
            env: scm.env,
          });
          if (checkout.code !== 0)
            throw new HttpError(
              `Semgrep tuning needs the exact finding checkout: ${scm.redact(errorOf(checkout))}`,
              502,
            );
          args.push('--checkout', repo);
        }
        return await cli(args, {});
      } finally {
        if (work) fs.rmSync(work, { recursive: true, force: true });
      }
    });
    const output = `${result.stdout}\n${result.stderr}`;
    if (result.code !== 0)
      throw new HttpError(errorOf(result) || `${spec.label} resolve failed`, 502);
    let outcome = {};
    try {
      outcome = JSON.parse(lastLine(result.stdout));
    } catch {
      /* lines below still describe it */
    }
    return {
      ok: true,
      reference,
      disposition: finding.disposition,
      outcome,
      lines: (output.match(/^\s*[✓!] .*$/gm) || []).map(line => line.trim()),
    };
  }

  return { plan, run, resolve, slots: reviewSlots.limit };
}

module.exports = { createScannerBatch, filterArgs };
