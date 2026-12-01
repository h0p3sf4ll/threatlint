'use strict';

/*
 * Feature: the finding-intelligence ledger is built from named, pure stages.
 *
 * Each stage is specified on synthetic records: normalising provenance and findings, binding an import to
 * its workspace, applying an ingestion to the ledger state, and the overview's repository, trend,
 * composite and chain stages.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  applyIngestion,
  normalizeIngestion,
  normalizeProvenance,
  normalizeFinding,
  ingestionFromImport,
} = require('../lib/finding-intelligence-ingestion.cjs');
const {
  repositorySummaries,
  trendPoints,
  assessComposites,
  summarizeChains,
} = require('../lib/finding-intelligence-overview.cjs');

const empty = () => ({ version: 1, ingestions: [], findings: [], composites: [] });
function ingestion(overrides = {}) {
  return {
    repo: { id: '/repos/shop', name: 'shop' },
    branch: 'main',
    commit: 'abc123',
    contentDigest: 'clean-digest',
    source: 'guard',
    sourceId: 'scan-1',
    observedAt: 1000,
    coverage: { status: 'partial', scope: 'SAST baseline' },
    findings: [
      {
        id: 'a',
        ruleId: 'missing-auth',
        fingerprint: 'stable-a',
        title: 'Missing authorization',
        severity: 'MEDIUM',
        path: 'api.js',
        line: 10,
      },
    ],
    ...overrides,
  };
}
const second = {
  id: 'b',
  ruleId: 'leaked-id',
  fingerprint: 'stable-b',
  title: 'Identifier disclosed',
  severity: 'LOW',
  path: 'api.js',
  line: 20,
};

describe('Feature: applyIngestion merges one normalised record into the ledger state', () => {
  it('Scenario: Given an empty state and a record with two findings when applied then both are stored and the input state is unchanged', () => {
    const state = empty();
    const before = structuredClone(state);
    const record = normalizeIngestion(ingestion({ findings: [ingestion().findings[0], second] }));
    const next = applyIngestion(state, record);
    assert.deepEqual(state, before);
    assert.equal(next.findings.length, 2);
    for (const finding of next.findings) {
      assert.deepEqual(finding.observationIds, [record.id]);
      assert.equal(finding.observations.length, 1);
    }
    assert.equal(next.ingestions.length, 1);
    const [saved] = next.ingestions;
    assert.equal(Object.hasOwn(saved, 'findings'), false);
    assert.equal(saved.id, record.id);
    assert.deepEqual(
      saved.findingIds,
      record.findings.map(item => item.id),
    );
  });

  it('Scenario: Given a stored finding observed at 2000 when a record at 1000 observes it with a new severity then times widen and the highest severity wins', () => {
    const later = normalizeIngestion(ingestion({ sourceId: 'scan-2', observedAt: 2000 }));
    const state = applyIngestion(empty(), later);
    const before = structuredClone(state);
    const raw = { ...ingestion().findings[0], severity: 'HIGH' };
    const earlier = normalizeIngestion(ingestion({ findings: [raw, raw] }));
    const next = applyIngestion(state, earlier);
    assert.deepEqual(state, before);
    const [finding] = next.findings;
    assert.equal(next.findings.length, 1);
    assert.equal(finding.firstObservedAt, 1000);
    assert.equal(finding.lastObservedAt, 2000);
    assert.deepEqual(finding.observationIds, [later.id, earlier.id]);
    assert.deepEqual(
      finding.observations.map(item => [item.ingestionId, item.at, item.severity]),
      [
        [later.id, 2000, 'MEDIUM'],
        [earlier.id, 1000, 'HIGH'],
        [earlier.id, 1000, 'HIGH'],
      ],
    );
    assert.equal(finding.severityConflict, true);
    assert.equal(finding.severity, 'HIGH');
    assert.deepEqual(finding.observedSeverities, ['MEDIUM', 'HIGH']);
  });

  it('Scenario: Given a stored finding without observations when it is observed again then its first observation is synthesised before the new one', () => {
    const first = normalizeIngestion(ingestion());
    const state = applyIngestion(empty(), first);
    delete state.findings[0].observations;
    const again = normalizeIngestion(ingestion({ sourceId: 'scan-2', observedAt: 3000 }));
    const next = applyIngestion(state, again);
    assert.deepEqual(
      next.findings[0].observations.map(item => [item.ingestionId, item.at]),
      [
        [first.id, 1000],
        [again.id, 3000],
      ],
    );
  });

  it('Scenario: Given a stored finding without observations when an earlier record observes it then the synthesised entry takes the widened first time, as today', () => {
    const first = normalizeIngestion(ingestion({ observedAt: 5000 }));
    const state = applyIngestion(empty(), first);
    delete state.findings[0].observations;
    const earlier = normalizeIngestion(ingestion({ sourceId: 'scan-0', observedAt: 500 }));
    const next = applyIngestion(state, earlier);
    assert.deepEqual(
      next.findings[0].observations.map(item => [item.ingestionId, item.at]),
      [
        [first.id, 500],
        [earlier.id, 500],
      ],
    );
  });
});

describe('Feature: normalizeProvenance binds an ingestion to its repository and revision', () => {
  it('Scenario: Given each origin when normalised then only local-scan and saved-report are kept and anything else is imported', () => {
    const origin = value => normalizeProvenance(ingestion({ origin: value })).origin;
    assert.equal(origin('local-scan'), 'local-scan');
    assert.equal(origin('saved-report'), 'saved-report');
    assert.equal(origin('verified'), 'imported');
    assert.equal(origin(undefined), 'imported');
  });

  it('Scenario: Given no branch, commit, digest or repository name when normalised then each is unknown and the name is the folder', () => {
    const provenance = normalizeProvenance({
      repo: '/a/shop',
      source: 'guard',
      sourceId: 'scan-1',
    });
    assert.deepEqual(provenance, {
      repo: { id: '/a/shop', name: 'shop' },
      branch: 'unknown',
      commit: 'unknown',
      contentDigest: 'unknown',
      source: 'guard',
      sourceId: 'scan-1',
      sessionId: '',
      origin: 'imported',
    });
    assert.deepEqual(Object.keys(provenance), [
      'repo',
      'branch',
      'commit',
      'contentDigest',
      'source',
      'sourceId',
      'sessionId',
      'origin',
    ]);
  });
});

describe('Feature: normalizeFinding keys a raw finding by lineage, branch and revision', () => {
  const raw = { ...ingestion().findings[0], snippet: 'readObject(id)' };
  const provenanceOf = overrides => normalizeProvenance(ingestion(overrides));

  it('Scenario: Given the recorded raw finding when normalised then its ids equal the recorded literals', () => {
    const finding = normalizeFinding(raw, provenanceOf(), 1000);
    assert.equal(finding.id, 'fi_701d271ac400f168c82e9587ac0f07af');
    assert.equal(finding.lineageId, 'fl_03f029321a1dc6b54a0c9f3ae3abf3d0');
    assert.deepEqual(
      finding.evidence.map(item => item.id),
      ['ev_853f47ee68ebdc682a9f8702fceb560e'],
    );
    assert.equal(finding.firstObservedAt, 1000);
    const record = normalizeIngestion(ingestion({ findings: [raw] }));
    assert.equal(record.id, 'in_9b30591e75e05766cb72bdf4b4114be7');
    assert.equal(record.payloadDigest, '2513c68c0014cda60b5b806f0f02bfcf');
    assert.deepEqual(record.findings[0], finding);
  });

  it('Scenario: Given an unknown commit when normalised then the id changes with the source id', () => {
    const one = normalizeFinding(raw, provenanceOf({ commit: undefined }), 1000);
    const two = normalizeFinding(raw, provenanceOf({ commit: undefined, sourceId: 's2' }), 1000);
    assert.notEqual(one.id, two.id);
    assert.equal(one.lineageId, two.lineageId);
  });

  it('Scenario: Given an informational, invalid or over-evidenced finding when normalised then it is INFO or refused', () => {
    const provenance = provenanceOf();
    assert.equal(
      normalizeFinding({ ...raw, severity: 'informational' }, provenance, 1000).severity,
      'INFO',
    );
    assert.throws(() => normalizeFinding({ ...raw, severity: 'severe' }, provenance, 1000), {
      message: 'Invalid finding severity',
    });
    const evidence = Array.from({ length: 101 }, (_, index) => `api.js:${index + 1}`);
    assert.throws(() => normalizeFinding({ ...raw, evidence }, provenance, 1000), {
      message: 'A finding accepts at most 100 evidence references',
    });
  });
});

describe('Feature: the overview is assembled from named stages', () => {
  const scan = (repo, branch, commit, observedAt, status) => ({
    id: `in_${repo}_${branch}_${commit}`,
    provenance: { repo: { id: repo, name: repo }, branch, commit },
    observedAt,
    coverage: { status, scope: 'Synthetic' },
  });
  const latest = (repo, branch, observedAt, severity = 'HIGH') => ({
    provenance: { repo: { id: repo }, branch },
    observedAt,
    severity,
    disposition: 'UNREVIEWED',
  });

  it('Scenario: Given scans of one repository on two branches when summarised then repositories and branches keep first-seen order and the latest scan sets coverage', () => {
    const ingestions = [
      scan('A', 'main', 'c2', 2000, 'complete'),
      scan('A', 'release', 'r1', 1500, 'partial'),
      scan('A', 'main', 'c1', 1000, 'failed'),
      scan('B', 'main', 'b1', 500, 'unknown'),
    ];
    const findings = [latest('A', 'main', 1000), latest('A', 'main', 2000, 'MEDIUM')];
    const repositories = repositorySummaries(ingestions, findings);
    assert.deepEqual(
      repositories.map(item => [item.repo.id, item.branches.map(branch => branch.branch)]),
      [
        ['A', ['main', 'release']],
        ['B', ['main']],
      ],
    );
    const main = repositories[0].branches[0];
    assert.deepEqual(main.commits, ['c1', 'c2']);
    assert.deepEqual(main.coverage, { status: 'complete', scope: 'Synthetic' });
    assert.equal(main.lastObservedAt, 2000);
    assert.equal(main.findings, 2);
    assert.equal(main.high, 1);
    assert.equal(main.notReobserved, 1);
    assert.equal(repositories[0].branches[1].findings, 0);
  });

  function trendFixture(reviewAt) {
    const finding = {
      firstObservedAt: 1000,
      severity: 'MEDIUM',
      observations: [{ at: 1000, severity: 'MEDIUM' }],
      reviewHistory: [{ at: reviewAt, disposition: 'FALSE POSITIVE' }],
    };
    return {
      entries: [{ finding, key: 'fl_a|main', times: [1000, 3000] }],
      ingestions: [
        { observedAt: 3000, coverage: { status: 'complete' } },
        { observedAt: 1000, coverage: { status: 'partial' } },
      ],
      selected: [finding],
    };
  }

  it('Scenario: Given scans at 1000 and 3000 and a review at 2000 when trends are built then each point takes coverage from the last scan at or before it', () => {
    const { entries, ingestions, selected } = trendFixture(2000);
    const trends = trendPoints(entries, ingestions, selected);
    assert.deepEqual(
      trends.map(point => [point.at, point.coverage, point.open]),
      [
        [1000, 'partial', 1],
        [2000, 'partial', 0],
        [3000, 'complete', 0],
      ],
    );
  });

  it('Scenario: Given a review before the first scan when trends are built then that point has unknown coverage', () => {
    const { entries, ingestions, selected } = trendFixture(500);
    const [first] = trendPoints(entries, ingestions, selected);
    assert.equal(first.at, 500);
    assert.equal(first.coverage, 'unknown');
    assert.equal(first.findings, 0);
  });

  function compositeState() {
    let state = empty();
    const raw = ingestion().findings[0];
    const old = normalizeIngestion(ingestion({ findings: [raw, second] }));
    state = applyIngestion(state, old);
    const newer = normalizeIngestion(
      ingestion({ sourceId: 'scan-2', commit: 'def456', observedAt: 2000, findings: [raw] }),
    );
    state = applyIngestion(state, newer);
    for (const finding of state.findings) finding.reviewHistory = [{ id: `rv_${finding.id}` }];
    const [historic, other, current] = state.findings;
    const node = (finding, reviewId = `rv_${finding.id}`) => ({ findingId: finding.id, reviewId });
    state.composites = [
      { id: 'c_current', contributors: [node(other), node(current)] },
      { id: 'c_historic', contributors: [node(historic), node(other)] },
      { id: 'c_stale', contributors: [node(historic, 'rv_older'), node(other)] },
    ];
    const times = new Map(state.ingestions.map(item => [item.id, [item.observedAt]]));
    return { state, historic, other, current, times };
  }

  it('Scenario: Given current, historical and stale chains when assessed then a stale review wins over a historical revision', () => {
    const { state, times } = compositeState();
    const assessed = assessComposites(state, {}, state.findings, times);
    assert.deepEqual(
      assessed.map(item => [item.id, item.assessmentStatus]),
      [
        ['c_current', 'current'],
        ['c_historic', 'historical-revision'],
        ['c_stale', 'needs-reassessment'],
      ],
    );
  });

  it('Scenario: Given a chain with a contributor outside the selected findings when assessed then it is omitted', () => {
    const { state, historic, other, times } = compositeState();
    const assessed = assessComposites(state, {}, [historic, other], times);
    assert.deepEqual(
      assessed.map(item => item.id),
      ['c_historic', 'c_stale'],
    );
  });

  it('Scenario: Given no current chain when chains are summarised then every count and the highest priority are 0', () => {
    const summary = summarizeChains([
      {
        assessmentStatus: 'historical-revision',
        severity: 'CRITICAL',
        riskAssessment: { points: 9 },
      },
    ]);
    assert.equal(summary.current, 0);
    assert.equal(summary.criticalImpact, 0);
    assert.equal(summary.highImpact, 0);
    assert.equal(summary.provisional, 0);
    assert.equal(summary.maxContextualPriorityPoints, 0);
  });

  it('Scenario: Given current chains when chains are summarised then only they count and provisional follows the risk assessment', () => {
    const summary = summarizeChains([
      { assessmentStatus: 'current', severity: 'CRITICAL', riskAssessment: { points: 8 } },
      {
        assessmentStatus: 'current',
        severity: 'HIGH',
        riskAssessment: { points: 5, provisional: true },
      },
      { assessmentStatus: 'needs-reassessment', severity: 'HIGH', riskAssessment: { points: 10 } },
    ]);
    assert.deepEqual(
      [summary.current, summary.criticalImpact, summary.highImpact, summary.provisional],
      [2, 1, 1, 1],
    );
    assert.equal(summary.maxContextualPriorityPoints, 8);
  });
});

describe('Feature: ingestionFromImport binds an imported body to the selected workspace', () => {
  const session = { id: 'shop', repoPath: '/repos/shop' };

  it('Scenario: Given a forged repository, session and origin when bound then the workspace identity replaces them and the rest is kept', () => {
    const bound = ingestionFromImport(
      { repo: { id: '/forged' }, sessionId: 'x', origin: 'local-scan', source: 's' },
      session,
    );
    assert.deepEqual(bound, {
      repo: { id: '/repos/shop', name: 'shop' },
      sessionId: 'shop',
      origin: 'imported',
      source: 's',
    });
  });

  it('Scenario: Given no body or an array body when bound then nothing is validated or thrown', () => {
    const identity = {
      repo: { id: '/repos/shop', name: 'shop' },
      sessionId: 'shop',
      origin: 'imported',
    };
    assert.deepEqual(ingestionFromImport(undefined, session), identity);
    assert.deepEqual(ingestionFromImport(['a'], session), { 0: 'a', ...identity });
  });
});
