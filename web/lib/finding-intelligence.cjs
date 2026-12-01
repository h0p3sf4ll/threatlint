'use strict';

/** Local, revision-bound evidence ledger. Scanner observations are not verified decisions. */
const { writeFileAtomic } = require('./atomic-file.cjs');
const fs = require('node:fs');
const path = require('node:path');
const { parseReport } = require('./reports.cjs');
const {
  WEIGHTS,
  hash,
  text,
  timestamp,
  normalizeEvidence,
  effectiveDisposition,
  observedSeverity,
} = require('./finding-intelligence-model.cjs');
const { overview } = require('./finding-intelligence-overview.cjs');

const clone = value => structuredClone(value);
function normalizeIngestion(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new Error('An ingestion object is required');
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
  const provenance = {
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
  const observedAt = timestamp(input.observedAt);
  if (!Array.isArray(input.findings) || input.findings.length > 10000)
    throw new Error('An ingestion accepts at most 10000 findings');
  const coverage = {
    status: ['complete', 'partial', 'unknown', 'failed'].includes(input.coverage?.status)
      ? input.coverage.status
      : 'unknown',
    scope: text(input.coverage?.scope, 'coverage scope', 3000) || 'Not recorded',
    limitations: Array.isArray(input.coverage?.limitations)
      ? input.coverage.limitations.slice(0, 50).map(item => text(item, 'coverage limitation', 2000))
      : [],
  };
  const findings = input.findings.map(raw => {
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
    const lineageId = `fl_${hash([repo.id, source, ruleId, identity])}`;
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
      reportedDisposition:
        text(raw.disposition || raw.status, 'reported disposition', 100) || 'OPEN',
      provenance,
      evidence,
      recommendation: text(raw.recommendation || raw.remediation, 'recommendation', 12000),
      firstObservedAt: observedAt,
      lastObservedAt: observedAt,
      observationIds: [],
      reviewHistory: [],
    };
  });
  const id = `in_${hash([repo.id, provenance.branch, provenance.commit, provenance.contentDigest, provenance.source, provenance.sourceId])}`;
  const payloadDigest = hash({
    provenance,
    coverage,
    findings: findings.map(({ firstObservedAt, lastObservedAt, ...finding }) => finding),
  });
  return { id, payloadDigest, provenance, observedAt, coverage, findings };
}

function createFindingIntelligenceStore({ directory } = {}) {
  const file = directory ? path.join(directory, 'finding-intelligence.json') : null;
  let state = { version: 1, ingestions: [], findings: [], composites: [] };
  if (file && fs.existsSync(file)) {
    const loaded = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (
      loaded.version !== 1 ||
      !['ingestions', 'findings', 'composites'].every(key => Array.isArray(loaded[key]))
    )
      throw new Error('Invalid finding intelligence ledger');
    state = loaded;
  }
  function save(next) {
    if (file) {
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
      writeFileAtomic(file, JSON.stringify(next), { ifModeRefused: 'continue' });
    }
    state = next;
  }
  return {
    snapshot: () => clone(state),
    overview: filters => clone(overview(state, filters)),
    getFinding: id => clone(state.findings.find(item => item.id === id)),
    getComposite: id => clone(state.composites.find(item => item.id === id)),
    ingest(input) {
      const record = normalizeIngestion(input);
      const existing = state.ingestions.find(item => item.id === record.id);
      if (existing) {
        if (existing.payloadDigest !== record.payloadDigest)
          throw new Error(
            'This source revision was already ingested with different content; use a new source id',
          );
        return { ingestion: clone(existing), duplicate: true };
      }
      if (
        state.ingestions.length >= 10000 ||
        state.findings.length + record.findings.length > 50000
      )
        throw new Error('Local evidence ledger capacity reached');
      const next = clone(state);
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
            ...new Map(
              [...prior.evidence, ...finding.evidence].map(item => [item.id, item]),
            ).values(),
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
      save(next);
      return { ingestion: clone(saved), duplicate: false };
    },
    review(id, input) {
      const { reviewFinding } = require('./finding-intelligence-graph.cjs');
      const next = clone(state),
        finding = next.findings.find(item => item.id === id);
      if (!finding) throw new Error('Finding not found');
      const reviewed = reviewFinding(finding, input);
      next.findings[next.findings.indexOf(finding)] = reviewed;
      save(next);
      return clone(reviewed);
    },
    resolveMany(ids, input) {
      if (
        !Array.isArray(ids) ||
        !ids.length ||
        ids.length > 100 ||
        ids.some(id => typeof id !== 'string') ||
        new Set(ids).size !== ids.length
      )
        throw new Error('Select between 1 and 100 unique findings');
      const { reviewFinding } = require('./finding-intelligence-graph.cjs');
      const next = clone(state),
        resolved = [];
      for (const id of ids) {
        const index = next.findings.findIndex(item => item.id === id);
        if (index < 0) throw new Error('Finding not found');
        const reviewed = reviewFinding(next.findings[index], {
          ...input,
          disposition: 'REMEDIATED',
        });
        next.findings[index] = reviewed;
        resolved.push(reviewed);
      }
      save(next);
      return clone(resolved);
    },
    correlate(input) {
      const { buildComposite } = require('./finding-intelligence-graph.cjs');
      const composite = buildComposite(state.findings, input);
      const previous = state.composites.find(item => item.id === composite.id);
      if (previous) return clone(previous);
      const next = clone(state);
      next.composites.push(composite);
      save(next);
      return clone(composite);
    },
  };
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
  const findings = Array.isArray(report.findings)
    ? report.findings
    : parseReport(report.markdown || '', report.agentId).findings;
  return {
    repo: { id: session.repoPath, name: path.basename(session.repoPath) },
    sessionId: session.id,
    branch: report.provenance?.branch,
    commit: report.provenance?.commit,
    contentDigest: report.provenance?.contentDigest,
    source: report.agentId || 'saved-report',
    sourceId: report.id,
    origin: 'saved-report',
    observedAt: report.timestamp,
    coverage: {
      status: 'unknown',
      scope: report.label || report.agentId || 'Saved report',
      limitations: [
        'Historical reports may not record the reviewed branch, commit, or complete scanner coverage.',
      ],
    },
    findings,
  };
}
module.exports = {
  createFindingIntelligenceStore,
  normalizeIngestion,
  normalizeEvidence,
  ingestionFromScan,
  ingestionFromReport,
  effectiveDisposition,
  overview,
  WEIGHTS,
  hash,
  text,
  timestamp,
};
