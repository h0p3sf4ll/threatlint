'use strict';

/**
 * The Finding Review report an import is saved as: its title with the target, date and tally, and the
 * Markdown the AVIT flow and the report parser read. Model prose is kept out of report structure and
 * scanner text is fenced. It needs only the fallback verdict from model triage, for a finding the
 * model gave no verdict.
 */

const { dispositionState } = require('../finding-disposition.cjs');
const { AGENT_ID, NOT_TRIAGED, entryFor, SEVERITY_RANK } = require('./vocabulary.cjs');
const { fallbackVerdict } = require('./model-triage.cjs');

// ── Report ───────────────────────────────────────────────────────────────────

const fence = (text, info = 'text') =>
  `~~~~${info}\n${String(text).replaceAll('~~~~', '~ ~ ~ ~')}\n~~~~`;
const cell = value =>
  String(value ?? '')
    .replaceAll('|', '\\|')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 300);
/** Model prose in the report: no headings or report field lines of its own, and balanced code fences. */
function prose(text) {
  let open = null;
  const lines = String(text || '')
    .split('\n')
    .map(line => {
      const marker = /^\s*(`{3,}|~{3,})/.exec(line);
      if (marker) {
        if (!open) open = marker[1];
        else if (marker[1].startsWith(open)) open = null;
        return line;
      }
      if (open) return line;
      return line
        .replace(/^(\s*)#/, '$1\\#')
        .replace(
          /^(\s*)\*\*(Original finding|Disposition|Verdict|Severity|Confidence)\*\*/i,
          '$1$2',
        );
    });
  if (open) lines.push(open);
  return lines.join('\n').trim();
}

function counts(findings, verdicts) {
  const result = { total: findings.length, tp: 0, fp: 0, unverified: 0 };
  for (const finding of findings) {
    const verdict = verdicts.get(finding.id);
    const state = dispositionState(verdict?.disposition, verdict?.unverified);
    if (state.disposition === 'FALSE POSITIVE') result.fp++;
    else result.tp++;
    if (state.unverified) result.unverified++;
  }
  return result;
}

function reportTitle(parsed, summary, uploadedAt = new Date()) {
  const entry = entryFor(parsed.source);
  const date = parsed.scanDate || uploadedAt.toISOString().slice(0, 10);
  const tally = summary
    ? `(${summary.total} finding${summary.total === 1 ? '' : 's'}: ${summary.tp} TP / ${summary.fp} FP; ${summary.unverified || 0} unverified TP)`
    : `(${parsed.findings.length} finding${parsed.findings.length === 1 ? '' : 's'})`;
  const subject =
    entry.subject === 'app'
      ? `${parsed.app.name}${parsed.app.version ? ` ${parsed.app.version}` : ''} (${parsed.app.platform})`
      : entry.subject === 'host'
        ? parsed.host || 'unknown target'
        : parsed.target || 'unknown target';
  return `Finding Review: ${entry.titleLabel} — ${subject} — ${date} ${tally}`;
}

function findingSection(finding, verdict, entry) {
  const scanner = entry.label;
  verdict = { ...verdict, ...dispositionState(verdict.disposition, verdict.unverified) };
  const scannerLine = [
    finding.scannerSeverity,
    finding.certainty && `certainty ${finding.certainty}`,
    entry.reportsScannerConfirmation || finding.url
      ? finding.confirmed
        ? 'confirmed by the scanner'
        : 'not confirmed by the scanner'
      : '',
  ]
    .filter(Boolean)
    .join('; ');
  const classification = [
    finding.cwe,
    finding.owasp && `OWASP ${finding.owasp.replace(/^owasp\s*/i, '')}`,
    finding.masvs && `MASVS ${finding.masvs}`,
  ]
    .filter(Boolean)
    .join('; ');
  const lines = [
    `#### [${finding.id}] — ${finding.title.replace(/\n/g, ' ')}`,
    '',
    `**Original finding**: ${finding.originalId}; ${finding.rule.replace(/[\n;]/g, ' ')}; ${scanner}; ${finding.location.replace(/\n/g, ' ')}`,
    `**Scanner origin**: ${finding.scanner || scanner}`,
    `**Scanner rule**: ${finding.rule}`,
    ...(finding.tuning ? [`**Scanner target**: ${JSON.stringify(finding.tuning)}`] : []),
    `**Disposition**: ${verdict.disposition}`,
    `**Severity**: ${verdict.severity}`,
    `**Confidence**: ${verdict.confidence}`,
    `**Scanner severity**: ${scannerLine || 'not stated'}`,
    ...(classification ? [`**Classification**: ${classification}`] : []),
    ...(verdict.owner ? [`**Owner**: ${prose(verdict.owner)} (suggested)`] : []),
    ...(verdict.effort ? [`**Effort**: ${prose(verdict.effort)}`] : []),
    '',
    `**Rationale**: ${prose(verdict.rationale)}`,
    '',
    '**Evidence**:',
    '',
    `- Location: \`${finding.location.replaceAll('`', "'")}\``,
  ];
  if (verdict.unverified)
    lines.splice(
      6,
      0,
      '**Decision basis**: CONSERVATIVE DEFAULT',
      `**Decision rationale**: ${prose(verdict.blockingEvidence) || 'Evidence is incomplete; retained as TRUE POSITIVE (unverified), not a verified vulnerability.'}`,
    );
  for (const file of finding.files.slice(0, 10))
    lines.push(
      `- ${
        file.lines.length
          ? file.lines
              .slice(0, 5)
              .map(line => `${file.path}:${line}`)
              .join(', ')
          : file.path
      }`,
    );
  if (finding.method || finding.parameter)
    lines.push(
      `- Request: ${[finding.method, finding.parameter && `parameter \`${finding.parameter.replaceAll('`', "'")}\``].filter(Boolean).join(', ')}`,
    );
  for (const item of finding.passive)
    lines.push(
      `- Passive observation ${item.rule} (${item.severity}): ${item.title} — a hardening signal, not a vulnerability by itself`,
    );
  if (verdict.evidence) lines.push('', prose(verdict.evidence));
  if (verdict.impact) lines.push('', `**Impact**: ${prose(verdict.impact)}`);
  if (finding.description)
    lines.push(
      '',
      'Scanner description (untrusted, as imported):',
      '',
      fence(finding.description, 'scan-prose'),
    );
  if (finding.request)
    lines.push('', 'Scanner request (redacted, truncated):', '', fence(finding.request, 'http'));
  if (finding.response)
    lines.push('', 'Scanner response (redacted, truncated):', '', fence(finding.response, 'http'));
  if (verdict.disposition === 'TRUE POSITIVE') {
    if (verdict.unverified)
      lines.push(
        '',
        `**Blocking evidence**: ${prose(verdict.blockingEvidence) || 'Evidence sufficient to verify or disprove the finding was not supplied.'}`,
        `**Resolution plan**: ${prose(verdict.resolutionPlan) || 'Inspect the actual source and relevant controls before choosing a root-cause fix.'}`,
      );
    if (verdict.originalCode)
      lines.push(
        '',
        `**Vulnerable code**: \`${verdict.originalCodeSource}\``,
        '',
        fence(verdict.originalCode),
      );
    if (verdict.fixedCode)
      lines.push(
        '',
        '**Proposed fixed code**: PROPOSED — NOT APPLIED',
        '',
        fence(verdict.fixedCode),
      );
    lines.push(
      '',
      `**Proposed fix**: ${prose(verdict.proposedFix) || (verdict.unverified ? 'Establish the actual path and missing evidence before selecting a code change. Keep this finding open as TRUE POSITIVE (unverified). PROPOSED — NOT APPLIED.' : 'Not provided by the model; derive it from the evidence and the scanner remediation below. PROPOSED — NOT APPLIED.')}`,
    );
    if (finding.remediation)
      lines.push(
        '',
        'Scanner remediation (untrusted, as imported):',
        '',
        fence(finding.remediation, 'scan-prose'),
      );
    lines.push(
      '',
      '**Acceptance criteria**:',
      ...(verdict.acceptanceCriteria.length
        ? verdict.acceptanceCriteria.map(item => `- ${prose(item).replace(/\n/g, ' ')}`)
        : verdict.unverified
          ? [
              '- Obtain the missing source, control, and deployment evidence; verify the finding or disprove it beyond reasonable doubt.',
            ]
          : [
              '- A regression test exercises the supported security boundary and confirms the proposed remediation.',
            ]),
      '',
      '**Regression assertions**: NOT RUN — proposed only; no tests or requests were executed by Threatlint.',
    );
  } else if (verdict.disposition === 'FALSE POSITIVE') {
    lines.push(
      '',
      `**Verified safe behavior**: ${prose(verdict.verifiedSafeBehavior)}`,
      `**Suppression impact**: Blast radius: ${prose(verdict.blastRadius) || `this finding only (${finding.originalId})`}. This verdict does not suppress the scanner rule; the exact rule required for any suppression must be reviewed separately with coverage evidence.`,
    );
  }
  lines.push(
    '',
    `**Validation status**: ${!verdict.triaged ? 'NOT REVIEWED' : verdict.unverified ? 'UNVERIFIED — precautionary TRUE POSITIVE' : 'REVIEWED — conclusion based on the cited evidence'}. Threatlint sent no requests to the target.`,
  );
  return lines.join('\n');
}

function reportMarkdown(
  parsed,
  verdicts,
  { filename, workspace, model, warning, uploadedAt = new Date() },
) {
  const entry = entryFor(parsed.source);
  verdicts = new Map(
    parsed.findings.map(finding => [
      finding.id,
      verdicts.get(finding.id) || fallbackVerdict(finding, 'No review result was supplied.'),
    ]),
  );
  const scanner = entry.label;
  const summary = counts(parsed.findings, verdicts);
  const reviewed = [...verdicts.values()].filter(verdict => verdict.triaged).length;
  const untriaged = parsed.findings.length - reviewed;
  const status = reviewed
    ? `Triaged by ${model}`
    : untriaged
      ? `NOT TRIAGED — ${warning || [...verdicts.values()][0]?.rationale || NOT_TRIAGED}`
      : 'No findings to review';
  const priorities = parsed.findings
    .filter(
      finding =>
        dispositionState(verdicts.get(finding.id).disposition).disposition === 'TRUE POSITIVE',
    )
    .sort(
      (a, b) =>
        SEVERITY_RANK[verdicts.get(a.id).severity] - SEVERITY_RANK[verdicts.get(b.id).severity],
    )
    .slice(0, 15);
  const target =
    entry.subject === 'app'
      ? `${parsed.app.name}${parsed.app.version ? ` ${parsed.app.version}` : ''} (${parsed.app.identifier || 'identifier not recorded'}, ${parsed.app.platform})`
      : parsed.target || 'not recorded';
  const scope =
    entry.subject === 'app'
      ? `scan of ${parsed.app.name}`
      : entry.subject === 'host'
        ? `scan of ${parsed.host || 'unknown target'}`
        : `findings for ${parsed.target || 'unknown target'}`;
  const lines = [
    `# Finding Review: ${scanner} ${scope}`,
    '',
    `**Status**: ${status.replace(/\s+/g, ' ')}`,
    `**Date**: ${uploadedAt.toISOString().slice(0, 10)}`,
    `**Input**: ${filename.replace(/[\n|]/g, ' ')} (${entry.scannerNeutral ? scanner : `${scanner} ${parsed.format.toUpperCase()}`} report, uploaded to the Workbench)`,
    `**Scanner**: ${entry.scannerLine}`,
    `**Target**: ${target}`,
    `**Scan date**: ${parsed.scanDate || 'not recorded'}`,
    `**Source context**: ${workspace ? workspace.repoPath : 'no repository selected'}`,
    `**Findings reviewed**: ${reviewed}`,
    `**Reviewed by**: ${AGENT_ID}`,
    '',
    '## TIER 1 — EXECUTIVE SUMMARY',
    '',
    reviewed
      ? `Threatlint reviewed ${reviewed} of ${parsed.findings.length} ${scanner} finding(s) for ${target}: ${summary.tp} true positive and ${summary.fp} false positive. ${summary.unverified} true-positive finding(s) remain unverified.${untriaged ? ` ${untriaged} finding(s) could not be reviewed and defaulted to TRUE POSITIVE (unverified).` : ''} A precautionary classification is not a verified vulnerability.`
      : untriaged
        ? `No model verdicts were available. All ${untriaged} ${scanner} finding(s) default to TRUE POSITIVE (unverified).`
        : 'The report contained no findings to review.',
    'Report content is redacted scanner evidence: authorization headers, cookies, and secret values keep only their name, length, and character class. No requests were sent to the target and no code was changed.',
    '',
    '### Finding Summary',
    '',
    '| Disposition | Count |',
    '| --- | --- |',
    `| TRUE POSITIVE | ${summary.tp} |`,
    `| FALSE POSITIVE | ${summary.fp} |`,
    '',
    `Unverified true positives (included above): ${summary.unverified}.`,
    '',
    `Input: ${parsed.total}; reviewed: ${reviewed}${untriaged ? `; not triaged: ${untriaged}` : ''}.`,
  ];
  if (priorities.length) {
    lines.push(
      '',
      '### Priority Actions',
      '',
      '| Priority | Finding / original ID | Action | Severity | Acceptance |',
      '| --- | --- | --- | --- | --- |',
    );
    priorities.forEach((finding, index) => {
      const verdict = verdicts.get(finding.id);
      lines.push(
        `| P${index < 3 ? 1 : 2} | ${finding.id} / ${cell(finding.originalId)} | ${cell(verdict.proposedFix || finding.title)} | ${verdict.severity} | ${cell(verdict.acceptanceCriteria[0] || 'Rescan is clean and a regression test passes')} |`,
      );
    });
  }
  lines.push('', '## TIER 2 — DETAILED FINDINGS', '');
  if (!parsed.findings.length)
    lines.push('The report contains no findings to triage (no findings).');
  for (const finding of parsed.findings)
    lines.push(findingSection(finding, verdicts.get(finding.id), entry), '');
  lines.push(
    '## Residual Risk',
    '',
    `${entry.residualRisk || `${scanner} results are static findings as exported; the reviewed source may differ from the scanned revision, and runtime behaviour was not observed.`} Verdicts are advisory and need human confirmation before closing tickets.`,
  );
  return `${lines.join('\n')}\n`;
}

module.exports = { counts, reportTitle, reportMarkdown };
