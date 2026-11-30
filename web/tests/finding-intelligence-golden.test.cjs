'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { buildGoldenLedger, GOLDEN_FILTERS } = require('./helpers/intelligence-ledger.cjs');

const GOLDEN = path.join(__dirname, 'fixtures', 'finding-intelligence-overview.golden.json');

describe('Feature: the finding-intelligence overview is pinned by a golden file', () => {
  let directory, store, golden;
  before(() => {
    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-intelligence-golden-'));
    store = buildGoldenLedger(directory);
    golden = JSON.parse(fs.readFileSync(GOLDEN, 'utf8'));
  });
  after(() =>
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }),
  );

  for (const [name, filters] of Object.entries(GOLDEN_FILTERS)) {
    it(`Scenario: Given the golden ledger, when the overview is built for the "${name}" filters, then its JSON, key order included, equals the recorded overview`, () => {
      assert.equal(
        JSON.stringify(store.overview(filters), null, 2),
        JSON.stringify(golden[name], null, 2),
      );
    });
  }

  it('Scenario: Given two scans of one lineage at the same time, when the latest findings are chosen, then the later scan in ledger order wins', () => {
    const latest = store
      .overview(GOLDEN_FILTERS.shopMain)
      .findings.filter(item => item.sourceFindingId === 'a');
    assert.equal(latest.length, 1);
    assert.equal(latest[0].provenance.sourceId, 's3b');
    assert.equal(latest[0].observedAt, 3000);
  });

  it('Scenario: Given a legacy finding whose observationId names no ingestion and a review before the first scan, when trends are built, then it has no observation time and the first trend point has unknown coverage', () => {
    const overview = store.overview(GOLDEN_FILTERS.shopMain);
    const legacy = overview.findings.find(item => item.id === 'fi_legacy');
    assert.equal(legacy.observedAt, -Infinity);
    assert.equal(overview.trends[0].at, 600);
    assert.equal(overview.trends[0].coverage, 'unknown');
    assert.equal(overview.trends[0].findings, 1);
  });

  it('Scenario: Given a chain on an older revision, when the request filters by that commit, then the chain is historical-revision; a chain reviewed again after correlation needs reassessment', () => {
    assert.deepEqual(
      store.overview(GOLDEN_FILTERS.commitC1).composites.map(item => item.assessmentStatus),
      ['historical-revision'],
    );
    assert.deepEqual(
      store
        .overview(GOLDEN_FILTERS.all)
        .composites.map(item => [item.title, item.assessmentStatus]),
      [
        ['Historical chain on c1', 'historical-revision'],
        ['Chain reviewed again later', 'needs-reassessment'],
      ],
    );
  });
});
