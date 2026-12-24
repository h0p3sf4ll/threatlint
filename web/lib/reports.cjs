'use strict';

const crypto = require('node:crypto');
const {
  dispositionState,
  normalizeReviewMarkdown,
  structure,
} = require('./finding-disposition.cjs');
const { NO_MATERIAL, reviewKind } = require('./one-pager.cjs');
const { canonicalAgentId, fingerprintAgentId } = require('./agents.cjs');

function plain(text) {
  return text.replaceAll(/[*_`]/g, '').trim();
}

const fieldLines = body => structure(body).split('\n');
// With { verbatim: true } only the label is read as Markdown; the value keeps its *, _ and backticks (JSON, paths, rule IDs).
// A caller that reads many fields of one body passes its fieldLines.
function field(body, name, { verbatim = false, lines = fieldLines(body) } = {}) {
  const names = new Set(name.toLowerCase().split('|'));
  for (const raw of lines) {
    if (/^(?: {4}| {0,3}\t)/.test(raw)) continue;
    const item = raw.replace(/^[ \t]*[-*+][ \t]+/, '');
    const line = plain(item);
    const colon = line.indexOf(':');
    if (colon > 0 && names.has(line.slice(0, colon).trim().toLowerCase())) {
      return verbatim
        ? item
            .slice(item.indexOf(':') + 1)
            .replace(/^[ \t]*[*_]+(?=[ \t])/, '')
            .trim()
        : line.slice(colon + 1).trim();
    }
    if (line.startsWith('|')) {
      const cells = line.split('|').map(cell => cell.trim());
      if (names.has(cells[1]?.toLowerCase()))
        return (
          (verbatim
            ? item
                .trim()
                .split('|')
                .map(cell => cell.trim())[2]
            : cells[2]) || ''
        );
    }
  }
  return '';
}

function scanHeadings(text) {
  const headings = [];
  let fence = null;
  let offset = 0;
  for (const line of text.split('\n')) {
    const marker = /^\s*(`{3,}|~{3,})/.exec(line);
    if (marker) {
      if (!fence) fence = marker[1];
      else if (marker[1].startsWith(fence)) fence = null;
    } else if (!fence && line.startsWith('#')) {
      const match = /^(#{1,6})[ \t]/.exec(line);
      if (match)
        headings.push({
          level: match[1].length,
          title: line.slice(match[0].length).trim(),
          offset,
          after: offset + line.length + 1,
        });
    }
    offset += line.length + 1;
  }
  return headings;
}

function evidenceLocations(body) {
  const locations = new Set();
  for (const token of body.split(/[\s`|<>"'()[\]]+/)) {
    let candidate = token;
    while (candidate.endsWith(',') || candidate.endsWith(';')) candidate = candidate.slice(0, -1);
    if (candidate.length > 500) continue;
    const match = /^([\w.@/-]+\.[a-zA-Z0-9]+):(\d+)(?:[-–](\d+))?$/.exec(candidate);
    if (match) locations.add(candidate);
  }
  return [...locations];
}

/**
 * The text without the blank lines at its start and end. Leading indentation stays: stripping it can turn a code
 * example into metadata. The end is searched backwards: a pattern tries each earlier run of line breaks in full.
 */
function withoutBlankEnds(text) {
  const body = text.replace(/^(?:[ \t]*\n)+/, '');
  let end = body.length;
  while (end > 0 && ' \t\n'.includes(body[end - 1])) end -= 1;
  const blank = body.indexOf('\n', end);
  return blank < 0 ? body : body.slice(0, blank);
}

/** The heading that ends a finding: another finding's, or one of a section of the report. */
const endsFinding = heading =>
  /^\[[A-Z][A-Z0-9]*-\d+\]/.test(heading.title) ||
  heading.level <= 2 ||
  (heading.level === 3 &&
    /^(?:TIER\s+[123]|Suppression Impact Assessment|(?:Prioritized )?Remediation Roadmap|Patterns and Systemic|Residual Risk|Security-Positive Changes)/i.test(
      heading.title,
    ));

function findingFromHeading(heading, index, text, headings, agentId) {
  const match = /^\[([A-Z][A-Z0-9]*-\d+)\]/.exec(heading.title);
  if (!match) return null;
  // Only the headings after this one: a search from the first takes quadratic time over all findings.
  let next = index + 1;
  while (next < headings.length && !endsFinding(headings[next])) next += 1;
  const following = headings[next];
  const body = withoutBlankEnds(text.slice(heading.after, following?.offset ?? text.length));
  const lines = fieldLines(body);
  const valueOf = name => field(body, name, { lines });
  const severity =
    /\b(CRITICAL|HIGH|MEDIUM|LOW|INFO(?:RMATIONAL)?)\b/i
      .exec(valueOf('Severity'))?.[1]
      ?.toUpperCase()
      .replace('INFORMATIONAL', 'INFO') || 'UNSPECIFIED';
  const confidence =
    /\b(CONFIRMED|PLAUSIBLE|THEORETICAL)\b/i.exec(valueOf('Confidence'))?.[1]?.toUpperCase() ||
    'UNSPECIFIED';
  let disposition =
    /TRUE POSITIVE|FALSE POSITIVE|AMBIGUOUS|PARTIALLY FIXED|STILL PRESENT|REMEDIATED|REGRESSED|RESOLVED|NEW|CANT ASSESS|WONT FIX/i
      .exec(valueOf('Disposition|Verdict'))?.[0]
      ?.toUpperCase() || '';
  const rawDisposition = valueOf('Disposition|Verdict');
  const reviewState =
    agentId === 'appsec-findings-reviewer'
      ? dispositionState(
          rawDisposition,
          /CONSERVATIVE DEFAULT|UNVERIFIED/i.test(valueOf('Decision basis|Validation status')),
        )
      : {};
  if (agentId === 'appsec-findings-reviewer') disposition = reviewState.disposition;
  const evidence = evidenceLocations(body);
  // Runtime and mobile scanner findings locate by URL or manifest/config file rather than path:line.
  const located = evidence.length > 0 || /^- Location: `[^`\n]+`/m.test(body);
  const title = plain(
    heading.title
      .slice(match[0].length)
      .trim()
      .replace(/^[—–:-][ \t]*/, ''),
  );
  const id = match[1];
  return {
    id,
    title,
    severity,
    confidence,
    disposition,
    ...reviewState,
    evidence,
    located,
    body,
    rule: valueOf('Scanner rule|Rule ID|Rule'),
    cwe: valueOf('CWE|Classification'),
    scanner: valueOf('Scanner origin'),
    fingerprint: crypto
      .createHash('sha256')
      .update(`${fingerprintAgentId(agentId)}|${id}|${title}|${evidence.join('|')}`)
      .digest('hex')
      .slice(0, 20),
  };
}

function findingIssues(finding, agentId) {
  const issues = [];
  const add = message => issues.push(`${finding.id}: ${message}`);
  if (!finding.evidence.length && !finding.located) add('no path:line evidence was detected.');
  if (finding.severity === 'UNSPECIFIED') add('severity was not explicitly reported.');
  if (finding.confidence === 'UNSPECIFIED') add('confidence was not explicitly reported.');
  // A THEORETICAL threat or design finding gives the runtime evidence that would confirm it instead of a fix.
  const actionable =
    finding.disposition === 'TRUE POSITIVE' ||
    (!finding.disposition &&
      !['INFO', 'UNSPECIFIED'].includes(finding.severity) &&
      !(finding.confidence === 'THEORETICAL' && reviewKind(agentId)));
  if (actionable && !/proposed fix|remediation|mitigation/i.test(finding.body))
    add('proposed remediation was not detected.');
  if (agentId !== 'appsec-findings-reviewer') return issues;
  if (!finding.disposition) add('a triage disposition is missing.');
  if (finding.disposition === 'TRUE POSITIVE' && !/acceptance|regression/i.test(finding.body))
    add('acceptance or regression criteria were not detected.');
  if (
    finding.disposition === 'FALSE POSITIVE' &&
    !/blast radius|coverage|exact rule required/i.test(finding.body)
  )
    add('suppression impact needs review.');
  if (finding.unverified && !/blocking|resolution plan|evidence gap/i.test(finding.body))
    add('the blocking evidence or resolution plan is missing.');
  return issues;
}

function parseReport(markdown, storedAgentId = '') {
  // A stored report may name a retired agent id; it is read as the current agent.
  const agentId = canonicalAgentId(storedAgentId);
  const raw = String(markdown || '').replaceAll('\r\n', '\n');
  const text =
    agentId === 'appsec-findings-reviewer' && raw.trim() ? normalizeReviewMarkdown(raw) : raw;
  const headings = scanHeadings(text);
  const findings = headings
    .map((heading, index) => findingFromHeading(heading, index, text, headings, agentId))
    .filter(Boolean);
  const executive = headings.find(heading => /^TIER\s*1\b|^EXECUTIVE SUMMARY/i.test(heading.title));
  const nextTier =
    executive &&
    headings.find(heading => heading.offset > executive.offset && heading.level <= executive.level);
  const firstFinding = headings.find(heading => /^\[[A-Z]/.test(heading.title));
  const summary = (
    executive
      ? text.slice(executive.offset, nextTier?.offset ?? text.length)
      : text.slice(0, firstFinding?.offset ?? 3000)
  ).slice(0, 8000);
  const issues = findings.flatMap(finding => findingIssues(finding, agentId));
  if (!text.trim()) issues.unshift('The agent returned an empty report.');
  // The whole report says it found nothing material: the reader offers its one-page summary.
  const noMaterial = !findings.length && NO_MATERIAL.test(text);
  if (
    text.trim() &&
    !findings.length &&
    !noMaterial &&
    !/no (?:material |actionable |security )?findings|zero findings|no (?:material )?security (?:regressions|issues|threats)/i.test(
      text,
    )
  )
    issues.push(
      'No structured findings or explicit no-findings conclusion was detected; review the complete report.',
    );
  if (new Set(findings.map(finding => finding.id)).size !== findings.length)
    issues.push('Duplicate finding IDs need review.');
  return {
    markdown: text,
    summary,
    findings,
    noMaterial,
    quality: {
      status: issues.length ? 'needs-review' : 'format-checked',
      issues,
      note: 'Automated format checks only. Evidence, proposed fixes, and scanner coverage require human verification.',
    },
  };
}

module.exports = { parseReport, field, scanHeadings, evidenceLocations };
