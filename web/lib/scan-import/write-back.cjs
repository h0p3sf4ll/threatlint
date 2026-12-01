'use strict';

/**
 * Write-back of an imported report: the AVIT and scanner-reference mappings a user gives, the targets
 * they group findings into with their conservative combined disposition, and the bridge that hands a
 * Semgrep AVIT to the Python CLI's shared Finding Review. Nothing here posts without the explicit,
 * confirmed call that createScanImports makes.
 */

const { providerRequest } = require('../pipeline.cjs');
const { HttpError } = require('../http.cjs');
const servicenow = require('../servicenow.cjs');
const scanners = require('../scanners.cjs');
const { dispositionState } = require('../finding-disposition.cjs');
const { runCli, errorOf, resolveOutcome } = require('../avit-batch.cjs');
const { fail } = require('./vocabulary.cjs');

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
          'Several AVITs need a mapping: give finding-id=AVIT pairs (e.g. FP-001=AVIT0042599), or one AVIT for the whole upload',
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

/** Scanner reference (DOJO-…, SONAR-…) for the whole upload, or finding id/original id -> reference ("FP-001=DOJO-12" lines or JSON). */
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
          `Several references need a mapping: give finding-id=reference pairs (e.g. FP-001=${scanners.tool(toolId).example}), or one reference for the whole upload`,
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
        fail(`No finding ${key} in this upload (use an FP-NNN id or the scanner's original id)`);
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
    copilot: 'COPILOT_GITHUB_TOKEN',
  }),
);

async function reviewSemgrepAvit(avit, { job = {}, body = {}, credentials, integrations = {} }) {
  const provider = body.provider || job.model?.provider;
  if (!['claude', 'claude-code', 'codex', 'copilot'].includes(provider))
    fail(
      'Semgrep false positives require a configured Claude, Codex, or Copilot provider for the shared Finding Review and rule-tuning workflow.',
      412,
    );
  const settings = providerRequest({ ...job.model, ...body, provider });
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
  const result = await (integrations.threatlintCli || runCli)(args, { env });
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
  };
}

module.exports = {
  parseAvitMapping,
  avitTargets,
  parseReferenceMapping,
  groupTargets,
  reviewSemgrepAvit,
};
