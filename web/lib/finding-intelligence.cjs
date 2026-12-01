'use strict';

/** Local, revision-bound evidence ledger. Scanner observations are not verified decisions. */
const { writeFileAtomic } = require('./atomic-file.cjs');
const fs = require('node:fs');
const path = require('node:path');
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
const {
  normalizeIngestion,
  ingestionFromScan,
  ingestionFromReport,
} = require('./finding-intelligence-ingestion.cjs');

const clone = value => structuredClone(value);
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
    // Reviews and chains load the graph on first use, which keeps it out of start-up.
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
