'use strict';

/**
 * A deterministic finding-intelligence ledger for golden overview pins. Every ingestion, review and chain has
 * an explicit timestamp, so nothing depends on Date.now(). It covers two repositories, two branches, three
 * revisions, two scans that share an observedAt and report the same lineage (the later one in ledger order
 * wins), a finding observed twice with conflicting severities, a remediation and a false positive, a chain
 * on an older revision (historical-revision), a chain reviewed again after correlation (needs-reassessment),
 * a hand-written legacy finding with no observations whose observationId names no ingestion and whose review
 * happens before the first scan, and a hand-edited duplicate ingestion record.
 */
const fs = require('node:fs');
const path = require('node:path');
const { createFindingIntelligenceStore } = require('../../lib/finding-intelligence.cjs');

const SHOP = { id: '/repos/shop', name: 'shop' };
const API = { id: '/repos/api', name: 'api' };

function raw(id, severity, line, extra = {}) {
  return {
    id,
    ruleId: `rule-${id}`,
    fingerprint: `stable-${id}`,
    title: `Finding ${id}`,
    severity,
    confidence: 'PATTERN_MATCH',
    path: `src/${id}.js`,
    line,
    snippet: `call_${id}()`,
    recommendation: `Fix ${id}.`,
    ...extra,
  };
}

function scan(repo, branch, commit, sourceId, observedAt, status, findings, extra = {}) {
  return {
    repo,
    branch,
    commit,
    contentDigest: commit === 'unknown' ? 'unknown' : `digest-${commit}`,
    source: 'guard',
    sourceId,
    observedAt,
    coverage: { status, scope: `Scan ${sourceId}`, limitations: [`Limit of ${sourceId}`] },
    findings,
    ...extra,
  };
}

function verified(id, quote, kind = 'source') {
  return {
    path: `src/${id}.js`,
    line: 1,
    quote,
    kind,
    verification: 'verified',
    verificationMethod: 'Manual source review in the bound revision',
  };
}

function truePositive(store, finding, at, reason = 'Source shows the missing control.') {
  return store.review(finding.id, {
    disposition: 'TRUE POSITIVE',
    reason,
    newEvidence: [
      verified(finding.sourceFindingId, `Verified ${finding.sourceFindingId} at ${at}.`),
      verified(finding.sourceFindingId, `Impact of ${finding.sourceFindingId}.`, 'impact'),
    ],
    basis: [{ claim: `Reachable ${finding.sourceFindingId}.`, evidenceIds: [0] }],
    at,
  });
}

function chain(store, [first, second], at, title) {
  const source = first.evidence.find(
    item => item.verification === 'verified' && item.kind === 'source',
  );
  return store.correlate({
    title,
    contributors: [first, second].map(finding => ({
      findingId: finding.id,
      role: 'vulnerability',
      rationale: 'Enables the next step.',
    })),
    links: [
      {
        prerequisite: first.id,
        effect: second.id,
        rationale: 'The first step reaches the second.',
        evidenceIds: [source.id],
      },
    ],
    impact: {
      severity: 'HIGH',
      description: 'Read one object.',
      evidenceIds: [second.evidence.find(item => item.kind === 'impact').id],
    },
    complexity: { level: 'moderate', rationale: 'Two requests.' },
    riskRationale: 'Scoped disclosure.',
    coverage: 'Both steps reviewed.',
    uncertainty: [],
    at,
  });
}

/** Writes the ledger to `directory` and returns a store loaded from it. */
function buildGoldenLedger(directory) {
  const store = createFindingIntelligenceStore();
  const find = (sourceId, commit) =>
    store
      .snapshot()
      .findings.find(
        item => item.sourceFindingId === sourceId && item.provenance.commit === commit,
      );
  store.ingest(
    scan(SHOP, 'main', 'c1', 's1', 1000, 'partial', [
      raw('a', 'MEDIUM', 10),
      raw('b', 'HIGH', 20),
      raw('c', 'LOW', 30),
    ]),
  );
  store.ingest(
    scan(API, 'main', 'c9', 's6', 1500, 'complete', [raw('x', 'UNKNOWN', 5), raw('y', 'INFO', 6)]),
  );
  store.ingest(
    scan(SHOP, 'main', 'c2', 's2', 2000, 'complete', [
      raw('a', 'HIGH', 10),
      raw('b', 'HIGH', 20),
      raw('d', 'CRITICAL', 40),
    ]),
  );
  store.ingest(
    scan(SHOP, 'dev', 'c3', 's5', 2500, 'failed', [raw('a', 'MEDIUM', 10), raw('e', 'LOW', 50)]),
  );
  // Two unknown-revision scans at the same time report the same lineage under different finding ids.
  store.ingest(scan(SHOP, 'main', 'unknown', 's3a', 3000, 'unknown', [raw('a', 'LOW', 10)]));
  store.ingest(scan(SHOP, 'main', 'unknown', 's3b', 3000, 'partial', [raw('a', 'MEDIUM', 10)]));
  // The same revision observed again later with a higher severity.
  store.ingest(
    scan(SHOP, 'main', 'c2', 's4', 4000, 'complete', [
      raw('d', 'CRITICAL', 40),
      raw('b', 'CRITICAL', 20),
    ]),
  );

  const a1 = truePositive(store, find('a', 'c1'), 1100);
  const b1 = truePositive(store, find('b', 'c1'), 1200);
  chain(store, [a1, b1], 1300, 'Historical chain on c1');
  const x = truePositive(store, find('x', 'c9'), 1550);
  const y = truePositive(store, find('y', 'c9'), 1560);
  chain(store, [x, y], 1570, 'Chain reviewed again later');
  truePositive(store, find('x', 'c9'), 1700, 'A second reviewer confirmed the control is missing.');
  const d2 = find('d', 'c2');
  store.review(d2.id, {
    disposition: 'REMEDIATED',
    reason: 'The fix adds the ownership check.',
    newEvidence: [verified('d', 'Ownership check added.', 'remediation')],
    basis: [{ claim: 'The check now precedes the read.', evidenceIds: [0] }],
    at: 2600,
  });
  const e = find('e', 'c3');
  store.review(e.id, {
    disposition: 'FALSE POSITIVE',
    reason: 'The value is a constant.',
    newEvidence: [verified('e', 'Only a constant reaches the sink.')],
    basis: [{ claim: 'No input reaches the sink.', evidenceIds: [0] }],
    safeBehavior: 'The sink receives a compile-time constant.',
    at: 2700,
  });

  const state = store.snapshot();
  state.findings.push({
    id: 'fi_legacy',
    lineageId: 'fl_legacy',
    sourceFindingId: 'legacy',
    ruleId: 'legacy-rule',
    source: 'guard',
    title: 'Legacy finding without observations',
    severity: 'HIGH',
    confidence: 'UNSPECIFIED',
    category: 'analysis',
    reportedDisposition: 'OPEN',
    provenance: {
      repo: SHOP,
      branch: 'main',
      commit: 'c0',
      contentDigest: 'digest-c0',
      source: 'guard',
      sourceId: 's0',
      sessionId: '',
      origin: 'imported',
    },
    evidence: [],
    recommendation: '',
    firstObservedAt: 500,
    lastObservedAt: 500,
    observationIds: ['in_missing'],
    reviewHistory: [
      {
        id: 'rv_legacy',
        at: 600,
        disposition: 'TRUE POSITIVE',
        reason: 'Recorded before observations were kept.',
        basis: [],
        evidenceIds: [],
        safeBehavior: '',
        verificationNote: 'Legacy review.',
      },
    ],
  });
  const apiScan = state.ingestions.find(item => item.provenance.sourceId === 's6');
  state.ingestions.push({ ...structuredClone(apiScan), observedAt: 1400 });
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(directory, 'finding-intelligence.json'), JSON.stringify(state));
  return createFindingIntelligenceStore({ directory });
}

const GOLDEN_FILTERS = Object.freeze({
  all: {},
  shop: { repoId: '/repos/shop' },
  shopMain: { repoId: '/repos/shop', branch: 'main' },
  commitC1: { commit: 'c1' },
  shopCommitC1: { repoId: '/repos/shop', commit: 'c1' },
});

/**
 * Verified evidence for the api.js:10 fixture finding, as a review's newEvidence entry. Shared by
 * finding-intelligence and intelligence-service-invariants.
 */
function verifiedEvidence(quote, extra = {}) {
  return {
    path: 'api.js',
    line: 10,
    quote,
    verification: 'verified',
    verificationMethod: 'Manual source and caller review in the bound revision',
    ...extra,
  };
}

module.exports = { buildGoldenLedger, GOLDEN_FILTERS, verifiedEvidence };
