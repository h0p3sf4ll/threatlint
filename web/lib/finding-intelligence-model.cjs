'use strict';

/** Ledger primitives: priority weights, canonical hashing, bounded text, timestamps and evidence. */
const crypto = require('node:crypto');

const WEIGHTS = Object.freeze({
  CRITICAL: 10,
  HIGH: 6,
  MEDIUM: 3,
  LOW: 1,
  INFO: 0,
  UNSPECIFIED: 0,
  UNKNOWN: 0,
});
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map(key => [key, canonical(value[key])]),
    );
  return value;
}
const hash = value =>
  crypto
    .createHash('sha256')
    .update(JSON.stringify(canonical(value)))
    .digest('hex')
    .slice(0, 32);
function text(value, name, max = 1000, required = false) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new Error(`${name} is required`);
    return '';
  }
  if (typeof value !== 'string' || value.length > max || /\u0000/.test(value))
    throw new Error(`Invalid ${name}`);
  const normalized = value.trim();
  if (required && !normalized) throw new Error(`${name} is required`);
  return normalized;
}
function timestamp(value, fallback = Date.now()) {
  const time =
    value === undefined ? fallback : typeof value === 'number' ? value : Date.parse(value);
  if (!Number.isFinite(time) || time < 0 || time > 8640000000000000)
    throw new Error('Invalid observation timestamp');
  return time;
}
function normalizeEvidence(input, provenance, { allowVerified = false } = {}) {
  if (typeof input === 'string') {
    const match = /^(.*?):(\d+)(?:[-–]\d+)?$/.exec(input);
    input = match
      ? { path: match[1], line: Number(match[2]), reference: input }
      : { reference: input };
  }
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new Error('Invalid evidence');
  const file = text(input.path, 'evidence path', 2000).replaceAll('\\', '/').replace(/^\.\//, '');
  const reference = text(input.reference || input.ref, 'evidence reference', 3000);
  if (!file && !reference) throw new Error('Evidence needs a path or reference');
  const line = input.line == null ? null : Number(input.line);
  if (line !== null && (!Number.isInteger(line) || line < 1 || line > 100000000))
    throw new Error('Invalid evidence line');
  const evidence = {
    path: file,
    line,
    reference,
    quote: text(input.quote || input.snippet, 'evidence quote', 12000),
    kind: text(input.kind || 'source', 'evidence kind', 60),
    verification: allowVerified && input.verification === 'verified' ? 'verified' : 'reported',
    verificationMethod: allowVerified
      ? text(input.verificationMethod, 'verification method', 2000)
      : '',
    refutes: text(input.refutes, 'refuted decision basis', 100),
    provenance,
  };
  if (evidence.verification === 'verified' && (!evidence.verificationMethod || !evidence.quote))
    throw new Error('Verified evidence needs a quote and verification method');
  return { id: `ev_${hash(evidence)}`, ...evidence };
}
/** What a finding is whose decisions could not be read (shared-decisions.cjs): neither open nor closed. */
const NOT_READ = 'DECISION NOT READ';
function effectiveDisposition(finding, at = Infinity) {
  if (finding.decisionUnread) return NOT_READ;
  const newest = ({ reviewHistory }) =>
    reviewHistory.findLast(event => event.at <= at)?.disposition || 'UNREVIEWED';
  // Findings that look alike as one, decided differently: closed only when all of them are.
  const [first, ...others] = (finding.lookAlikes ?? [finding]).map(newest);
  return others.every(each => each === first) ? first : 'UNREVIEWED';
}
function observedSeverity(finding, at = Infinity) {
  const values = [
    ...new Set(
      (finding.observations || []).filter(item => item.at <= at).map(item => item.severity),
    ),
  ];
  const observedSeverities = values.length ? values : [finding.severity];
  return {
    severity: [...observedSeverities].sort(
      (a, b) => WEIGHTS[b] - WEIGHTS[a] || a.localeCompare(b),
    )[0],
    observedSeverities,
    severityConflict: observedSeverities.length > 1,
  };
}
module.exports = {
  WEIGHTS,
  hash,
  text,
  timestamp,
  normalizeEvidence,
  NOT_READ,
  effectiveDisposition,
  observedSeverity,
};
