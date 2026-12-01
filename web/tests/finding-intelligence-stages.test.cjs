'use strict';

/*
 * Feature: the finding-intelligence ledger is built from named, pure stages.
 *
 * Each stage is specified on synthetic records: normalising provenance and findings, and applying an
 * ingestion to the ledger state.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  applyIngestion,
  normalizeIngestion,
  normalizeProvenance,
  normalizeFinding,
} = require('../lib/finding-intelligence-ingestion.cjs');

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
