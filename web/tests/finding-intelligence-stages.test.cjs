'use strict';

/*
 * Feature: the finding-intelligence ledger is built from named, pure stages.
 *
 * Each stage is specified on synthetic records: applying an ingestion to the ledger state.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { applyIngestion, normalizeIngestion } = require('../lib/finding-intelligence-ingestion.cjs');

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
