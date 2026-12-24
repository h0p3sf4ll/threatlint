'use strict';

const CONSERVATIVE_NOTE =
  'True positive (unverified): false positive was not proven beyond reasonable doubt. Left open pending the evidence the report names; this is not a claim of verified exploitation.';

/** Review outcomes are binary; uncertainty never closes or confirms a finding. */
function dispositionState(value, unverified = false) {
  const supplied = String(value || '')
    .trim()
    .toUpperCase();
  const valid = supplied === 'TRUE POSITIVE' || supplied === 'FALSE POSITIVE';
  return {
    disposition:
      valid && !(supplied === 'FALSE POSITIVE' && unverified) ? supplied : 'TRUE POSITIVE',
    unverified: Boolean(unverified || !valid),
  };
}

/** The Markdown with its fenced code as spaces, so every offset stays the same. */
function structure(body) {
  let fence = null;
  return body
    .split(/(?<=\n)/)
    .map(line => {
      const marker = /^\s*(`{3,}|~{3,})/.exec(line);
      const masked = fence !== null || marker !== null;
      if (marker) {
        if (!fence) fence = marker[1];
        else if (marker[1].startsWith(fence)) fence = null;
      }
      // A run at a time: a replacement for each character takes about 25 bytes of memory.
      return masked ? line.replace(/[^\r\n]+/g, run => ' '.repeat(run.length)) : line;
    })
    .join('');
}

function hasFpEvidence(body) {
  const structural = structure(body);
  const fieldStart = String.raw` {0,3}(?:[-*+][ \t]+)?`;
  const ending = String.raw`(?:[ \t]*:[ \t]*\*\*|\*\*[ \t]*:|\*\*(?=[ \t]*\r?$))`;
  const section = name => {
    const match = new RegExp(
      String.raw`^${fieldStart}(?:\*\*${name}${ending}|#{2,6}[ \t]+${name}[ \t]*:?[ \t]*(?:#+[ \t]*)?\r?$)`,
      'im',
    ).exec(structural);
    if (!match) return false;
    const start = match.index + match[0].length;
    const following = new RegExp(
      String.raw`^${fieldStart}(?:\*\*[^*\r\n]+?${ending}|#{1,6}[ \t])`,
      'm',
    ).exec(structural.slice(start));
    const value = body.slice(start, following ? start + following.index : body.length).trim();
    return (
      value &&
      !/^(?:none|n\/a|unknown|not available|not inspected|unverified|tbd)[.!]?$/i.test(value)
    );
  };
  return Boolean(section('Evidence') && section('Verified Safe Behavior'));
}

/** The sections of a report that start with a finding's heading, each up to the next one. */
function findingBodies(text) {
  const boundaries = [
    0,
    ...[...structure(text).matchAll(/^#{2,6}\s+\[?[A-Z][A-Z0-9]*-\d+\b/gm)].map(
      match => match.index,
    ),
    text.length,
  ];
  return boundaries
    .slice(0, -1)
    .map((start, index) => text.slice(start, boundaries[index + 1]))
    .filter(section => /^#{2,6}\s+\[?[A-Z][A-Z0-9]*-\d+\b/.test(section));
}

/** A large report is copied only when a line of it changes. */
function normalizeReviewMarkdown(markdown) {
  const text = String(markdown || '');
  let renamed = false,
    changed = false,
    fence = null;
  // Evidence from a different finding must not justify closing this one.
  let bodies = null;
  let finding = -1;
  const findingBody = () => (bodies ??= findingBodies(text))[finding] || '';
  const normalized = line => {
    const marker = /^\s*(`{3,}|~{3,})/.exec(line);
    if (marker) {
      if (!fence) fence = marker[1];
      else if (marker[1].startsWith(fence)) fence = null;
      return line;
    }
    if (fence) return line;
    if (/^#{2,6}\s+\[?[A-Z][A-Z0-9]*-\d+\b/.test(line)) finding += 1;
    if (
      /^#\s+(?:false[ -]+positive review|fp review|findings? triage|finding review)\b/i.test(line)
    ) {
      renamed = true;
      return line.replace(
        /^(#\s+)(?:false[ -]+positive review|fp review|findings? triage|finding review)\b/i,
        '$1Finding Review',
      );
    }
    const match =
      /^( {0,3}(?:[-*+][ \t]+)?(?:\*\*(?:Disposition|Verdict)(?:\*\*[ \t]*:|[ \t]*:\*\*)|(?:Disposition|Verdict)[ \t]*:)[ \t]*)(.+)$/i.exec(
        line,
      );
    if (!match) return line;
    const raw = match[2].replaceAll('*', '').trim();
    if (
      raw.toUpperCase() !== 'AMBIGUOUS' &&
      !(raw.toUpperCase() === 'FALSE POSITIVE' && !hasFpEvidence(findingBody() || text))
    )
      return line;
    return `${match[1]}TRUE POSITIVE\n**Decision basis**: CONSERVATIVE DEFAULT\n**Decision rationale**: ${CONSERVATIVE_NOTE}`;
  };
  const lines = text.split('\n');
  lines.forEach((line, index) => {
    const result = normalized(line);
    if (result === line) return;
    lines[index] = result;
    changed = true;
  });
  const result = changed ? lines.join('\n') : text;
  return renamed ? result : `# Finding Review\n\n${result}`;
}

module.exports = {
  dispositionState,
  normalizeReviewMarkdown,
  CONSERVATIVE_NOTE,
  hasFpEvidence,
  structure,
};
