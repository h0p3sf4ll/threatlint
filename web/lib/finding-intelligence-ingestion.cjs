'use strict';

/** Ingestion: an untrusted scan, report or import becomes one normalised, revision-bound record. */
const path = require('node:path');
const { parseReport } = require('./reports.cjs');
const { canonicalAgentId, fingerprintAgentId } = require('./agents.cjs');
const {
  WEIGHTS,
  hash,
  text,
  timestamp,
  normalizeEvidence,
  observedSeverity,
} = require('./finding-intelligence-model.cjs');

/**
 * A copy of a ledger value with every agent id it carries as a source or coverage scope mapped to
 * the current id. Ledger records written before a rename keep the retired id on disk; they are
 * shown through this, and hashes never see its output.
 */
function currentAgentIds(value) {
  if (Array.isArray(value)) return value.map(currentAgentIds);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [
      key,
      (key === 'source' || key === 'scope') && typeof item === 'string'
        ? canonicalAgentId(item)
        : currentAgentIds(item),
    ]),
  );
}
/** The repository, revision, source and origin an ingestion is bound to, in a fixed key order. */
function normalizeProvenance(input) {
  const repo = {
    id: text(
      typeof input.repo === 'string' ? input.repo : input.repo?.id,
      'repository id',
      2000,
      true,
    ),
    name: text(input.repo?.name, 'repository name', 200),
  };
  repo.name ||= path.basename(repo.id) || repo.id;
  return {
    repo,
    branch: text(input.branch, 'branch', 500) || 'unknown',
    commit: text(input.commit, 'commit', 200) || 'unknown',
    contentDigest: text(input.contentDigest, 'content digest', 200) || 'unknown',
    source: text(input.source, 'source', 200, true),
    sourceId: text(input.sourceId, 'source id', 200, true),
    sessionId: text(input.sessionId, 'session id', 200),
    origin:
      input.origin === 'local-scan'
        ? 'local-scan'
        : input.origin === 'saved-report'
          ? 'saved-report'
          : 'imported',
  };
}
/** The lineage of a finding. source is an agent's retired id when it has one (fingerprintAgentId). */
const lineageOf = ({ repoId, source, ruleId, identity }) =>
  `fl_${hash([repoId, source, ruleId, identity])}`;
/** One raw finding as a revision-bound ledger finding; its id and lineage hash inputs are fixed. */
function normalizeFinding(raw, provenance, observedAt) {
  if (!raw || typeof raw !== 'object') throw new Error('Invalid finding');
  const title = text(raw.title, 'finding title', 1000, true);
  const ruleId = text(raw.ruleId || raw.rule || raw.id, 'rule id', 300, true);
  const source = text(raw.source || provenance.source, 'finding source', 200, true);
  const items =
    raw.evidence || (raw.path ? [{ path: raw.path, line: raw.line, quote: raw.snippet }] : []);
  if (!Array.isArray(items) || items.length > 100)
    throw new Error('A finding accepts at most 100 evidence references');
  const evidence = items.map(item => normalizeEvidence(item, provenance));
  // A provider fingerprint is namespaced, not a global cross-tool or cross-repository identity.
  const identity =
    text(raw.fingerprint, 'fingerprint', 1000) ||
    hash({
      ruleId,
      title,
      locations: evidence.map(item => `${item.path || item.reference}:${item.line || ''}`).sort(),
    });
  const lineageId = lineageOf({ repoId: provenance.repo.id, source, ruleId, identity });
  // Unknown revisions are source-bound: an old report cannot inherit today's checkout identity.
  const revision =
    provenance.commit === 'unknown' || provenance.contentDigest === 'unknown'
      ? [provenance.commit, provenance.contentDigest, provenance.sourceId]
      : [provenance.commit, provenance.contentDigest];
  const id = `fi_${hash([lineageId, provenance.branch, revision])}`;
  const severity = String(raw.severity || 'UNSPECIFIED')
    .toUpperCase()
    .replace('INFORMATIONAL', 'INFO');
  if (!Object.hasOwn(WEIGHTS, severity)) throw new Error('Invalid finding severity');
  return {
    id,
    lineageId,
    sourceFindingId: text(raw.id, 'source finding id', 300),
    ruleId,
    source,
    title,
    severity,
    confidence: text(raw.confidence || 'UNSPECIFIED', 'confidence', 100),
    category: text(raw.category || 'analysis', 'category', 100),
    reportedDisposition: text(raw.disposition || raw.status, 'reported disposition', 100) || 'OPEN',
    provenance,
    evidence,
    recommendation: text(raw.recommendation || raw.remediation, 'recommendation', 12000),
    firstObservedAt: observedAt,
    lastObservedAt: observedAt,
    observationIds: [],
    reviewHistory: [],
  };
}
function normalizeIngestion(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new Error('An ingestion object is required');
  // Every id and digest below hashes an agent's retired id (fingerprintAgentId), so a report
  // ingested before a rename is the same ingestion, lineage and finding when it is synced again,
  // and a finding keeps one lineage across the rename. The record then carries the current id.
  const provenance = normalizeProvenance({
    ...input,
    source: fingerprintAgentId(input.source),
  });
  const observedAt = timestamp(input.observedAt);
  if (!Array.isArray(input.findings) || input.findings.length > 10000)
    throw new Error('An ingestion accepts at most 10000 findings');
  const coverage = {
    status: ['complete', 'partial', 'unknown', 'failed'].includes(input.coverage?.status)
      ? input.coverage.status
      : 'unknown',
    scope:
      fingerprintAgentId(text(input.coverage?.scope, 'coverage scope', 3000)) || 'Not recorded',
    limitations: Array.isArray(input.coverage?.limitations)
      ? input.coverage.limitations.slice(0, 50).map(item => text(item, 'coverage limitation', 2000))
      : [],
  };
  const findings = input.findings.map(raw =>
    normalizeFinding(
      raw && typeof raw === 'object' && raw.source
        ? { ...raw, source: fingerprintAgentId(raw.source) }
        : raw,
      provenance,
      observedAt,
    ),
  );
  const id = `in_${hash([provenance.repo.id, provenance.branch, provenance.commit, provenance.contentDigest, provenance.source, provenance.sourceId])}`;
  const payloadDigest = hash({
    provenance,
    coverage,
    findings: findings.map(({ firstObservedAt, lastObservedAt, ...finding }) => finding),
  });
  return currentAgentIds({ id, payloadDigest, provenance, observedAt, coverage, findings });
}

function ingestionFromScan(scan, session) {
  if (!scan || !session || !['completed', 'partial', 'failed', 'cancelled'].includes(scan.status))
    throw new Error('A finished scan and session are required');
  return {
    repo: { id: session.repoPath, name: path.basename(session.repoPath) },
    sessionId: session.id,
    branch: scan.binding?.branch,
    commit: scan.binding?.commit,
    contentDigest: scan.binding?.contentDigest,
    source: 'security-scan',
    sourceId: scan.id,
    origin: 'local-scan',
    observedAt: scan.observedAt || scan.finishedAt || scan.completedAt || scan.startedAt,
    coverage: {
      status:
        scan.coverage?.status ||
        (scan.status === 'completed'
          ? 'complete'
          : scan.status === 'partial'
            ? 'partial'
            : 'failed'),
      scope: [
        scan.coverage?.scope,
        `Engines with results: ${
          (scan.engines || [])
            .filter(engine => ['completed', 'partial'].includes(engine.status))
            .map(engine => engine.id)
            .join(', ') || 'none'
        }`,
      ]
        .filter(Boolean)
        .join('. '),
      limitations: [
        ...(scan.coverage?.limitations || []),
        ...(scan.engines || [])
          .filter(engine => engine.status !== 'completed')
          .map(
            engine => `${engine.id}: ${engine.status}${engine.detail ? ` — ${engine.detail}` : ''}`,
          ),
      ],
    },
    findings: scan.findings || [],
  };
}
function ingestionFromReport(report, session) {
  // A stored report may name a retired agent id; the ingestion carries the current one.
  const agentId = canonicalAgentId(report.agentId);
  const findings = Array.isArray(report.findings)
    ? report.findings
    : parseReport(report.markdown || '', agentId).findings;
  return {
    repo: { id: session.repoPath, name: path.basename(session.repoPath) },
    sessionId: session.id,
    branch: report.provenance?.branch,
    commit: report.provenance?.commit,
    contentDigest: report.provenance?.contentDigest,
    source: agentId || 'saved-report',
    sourceId: report.id,
    origin: 'saved-report',
    observedAt: report.timestamp,
    coverage: {
      status: 'unknown',
      scope: report.label || agentId || 'Saved report',
      limitations: [
        'Historical reports may not record the reviewed branch, commit, or complete scanner coverage.',
      ],
    },
    findings,
  };
}
/**
 * An imported body bound to the selected workspace: the session's repository, session id and the
 * 'imported' origin are set last, so a forged identity or origin in the body never survives. It never
 * validates or throws; normalizeIngestion reports what is wrong with the body.
 */
function ingestionFromImport(input, session) {
  return {
    ...input,
    repo: { id: session.repoPath, name: path.basename(session.repoPath) },
    sessionId: session.id,
    origin: 'imported',
  };
}
/**
 * The ledger state after one new, normalised ingestion record: each finding merges into the stored record
 * with the same id or is added, and the ingestion is saved without its findings. The input state is not
 * changed; the next state may share objects with the record.
 */
function applyIngestion(state, record) {
  const next = structuredClone(state);
  for (const finding of record.findings) {
    const observation = {
      ingestionId: record.id,
      at: record.observedAt,
      severity: finding.severity,
      confidence: finding.confidence,
      reportedDisposition: finding.reportedDisposition,
    };
    const prior = next.findings.find(item => item.id === finding.id);
    if (prior) {
      prior.firstObservedAt = Math.min(prior.firstObservedAt, record.observedAt);
      prior.lastObservedAt = Math.max(prior.lastObservedAt, record.observedAt);
      prior.observationIds = [...new Set([...prior.observationIds, record.id])];
      prior.evidence = [
        ...new Map([...prior.evidence, ...finding.evidence].map(item => [item.id, item])).values(),
      ];
      prior.observations = [
        ...(prior.observations || [
          {
            ingestionId: prior.observationIds[0],
            at: prior.firstObservedAt,
            severity: prior.severity,
            confidence: prior.confidence,
            reportedDisposition: prior.reportedDisposition,
          },
        ]),
        observation,
      ];
      Object.assign(prior, observedSeverity(prior));
    } else
      next.findings.push({
        ...finding,
        observationIds: [record.id],
        observations: [observation],
      });
  }
  const { findings, ...saved } = record;
  saved.findingIds = [...new Set(findings.map(item => item.id))];
  next.ingestions.push(saved);
  return next;
}
module.exports = {
  normalizeProvenance,
  lineageOf,
  normalizeFinding,
  normalizeIngestion,
  applyIngestion,
  currentAgentIds,
  ingestionFromScan,
  ingestionFromReport,
  ingestionFromImport,
};
