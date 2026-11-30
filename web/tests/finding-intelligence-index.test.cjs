'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createFindingIntelligenceStore } = require('../lib/finding-intelligence.cjs');

function scan(sourceId, observedAt, findings) {
  return {
    repo: { id: '/repos/shop', name: 'shop' },
    branch: 'main',
    commit: 'c1',
    contentDigest: 'digest-c1',
    source: 'guard',
    sourceId,
    observedAt,
    coverage: { status: 'complete', scope: 'All' },
    findings,
  };
}
const raw = (id, severity = 'HIGH') => ({
  id,
  ruleId: `rule-${id}`,
  fingerprint: `stable-${id}`,
  title: `Finding ${id}`,
  severity,
  path: `src/${id}.js`,
  line: 1,
});

/** Writes an edited ledger and loads a store from it, as a hand-edited file would be loaded. */
function edited(t, edit) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-intelligence-index-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const store = createFindingIntelligenceStore();
  store.ingest(scan('s1', 1000, [raw('a'), raw('b', 'LOW')]));
  const state = store.snapshot();
  edit(state);
  fs.writeFileSync(path.join(directory, 'finding-intelligence.json'), JSON.stringify(state));
  return createFindingIntelligenceStore({ directory });
}

describe('Feature: the overview indexes each finding once', () => {
  it('Scenario: Given two ingestion records with the same id and different times, when the overview is built, then a finding citing that id uses the larger time at or before each point', t => {
    const store = edited(t, state => {
      state.ingestions.push({ ...structuredClone(state.ingestions[0]), observedAt: 3000 });
    });
    const overview = store.overview();
    assert.deepEqual(
      overview.findings.map(item => item.observedAt),
      [3000, 3000],
    );
    assert.deepEqual(
      overview.trends.map(item => [item.at, item.findings]),
      [
        [1000, 2],
        [3000, 2],
      ],
    );
    assert.equal(overview.repositories[0].branches[0].notReobserved, 0);
  });

  it('Scenario: Given a finding whose observationIds name no stored ingestion, when the overview is built, then its observedAt is -Infinity and it still counts', t => {
    const store = edited(t, state => {
      state.findings[1].observationIds = ['in_missing'];
    });
    const overview = store.overview();
    const orphan = overview.findings.find(item => item.sourceFindingId === 'b');
    assert.equal(orphan.observedAt, -Infinity);
    assert.equal(overview.summary.findings, 2);
    assert.equal(overview.repositories[0].branches[0].notReobserved, 1);
  });

  it('Scenario: Given a finding observed by two ingestions, when trends are built, then each point uses the latest observation at that time', () => {
    const store = createFindingIntelligenceStore();
    store.ingest(scan('s1', 1000, [raw('a', 'LOW')]));
    store.ingest({ ...scan('s2', 2000, [raw('a', 'CRITICAL')]), commit: 'c2' });
    store.ingest(scan('s3', 3000, [raw('a', 'CRITICAL')]));
    const overview = store.overview();
    assert.deepEqual(
      overview.trends.map(item => [item.at, item.findings, item.critical, item.openRiskPoints]),
      [
        [1000, 1, 0, 1],
        [2000, 1, 1, 10],
        [3000, 1, 1, 10],
      ],
    );
    assert.deepEqual(
      overview.findings.map(item => [item.provenance.commit, item.observedAt]),
      [['c1', 3000]],
    );
  });

  it('Scenario: Given two findings of one lineage and branch, one with a single observation later than its firstObservedAt, when trends are built, then a point between the two times uses the finding observed by then', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-intelligence-index-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const store = createFindingIntelligenceStore();
    store.ingest(scan('s1', 1000, [raw('a', 'LOW')]));
    store.ingest({ ...scan('s2', 2000, [raw('z', 'INFO')]), commit: 'c3' });
    store.ingest({ ...scan('s3', 3000, [raw('a', 'CRITICAL')]), commit: 'c2' });
    const state = store.snapshot();
    // A hand-edited ledger: the c2 revision claims a first observation before its only scan.
    const later = state.findings.find(item => item.provenance.commit === 'c2');
    later.firstObservedAt = 1000;
    fs.writeFileSync(path.join(directory, 'finding-intelligence.json'), JSON.stringify(state));
    const overview = createFindingIntelligenceStore({ directory }).overview();
    assert.deepEqual(
      overview.trends.map(item => [item.at, item.findings, item.critical, item.openRiskPoints]),
      [
        [1000, 1, 0, 1],
        [2000, 2, 0, 1],
        [3000, 2, 1, 10],
      ],
    );
  });
});
