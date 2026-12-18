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

  it('Scenario: Given a legacy finding whose observationId names no ingestion and a review before the first scan, when trends are built, then it has no observation time and the first trend point has unknown coverage', () => {
    const overview = store.overview(GOLDEN_FILTERS.shopMain);
    const legacy = overview.findings.find(item => item.id === 'fi_legacy');
    assert.equal(legacy.observedAt, -Infinity);
    assert.equal(overview.trends[0].at, 600);
    assert.equal(overview.trends[0].coverage, 'unknown');
    assert.equal(overview.trends[0].findings, 1);
  });
});
