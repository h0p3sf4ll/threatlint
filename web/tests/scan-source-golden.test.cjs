'use strict';
// Never read the developer's saved ~/.threatlint config.
process.env.THREATLINT_HOME = require('node:fs').mkdtempSync(
  require('node:path').join(require('node:os').tmpdir(), 'threatlint-home-'),
);
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const scan = require('../lib/scan-import.cjs');
const {
  PAIRS,
  pairKey,
  observe,
  capturePrompt,
  GOLDEN_FILE,
} = require('./helpers/scan-source-fixtures.cjs');

// Read as bytes: the goldens are compared in full, never by pattern.
const GOLDEN = JSON.parse(fs.readFileSync(GOLDEN_FILE).toString('utf8'));
const EXTRACT_GOLDEN = JSON.parse(
  fs
    .readFileSync(
      require('node:path').join(__dirname, 'fixtures', 'scan-import', 'extract-goldens.json'),
    )
    .toString('utf8'),
);

describe('Feature: every scan-report source renders exactly as recorded', () => {
  it('Scenario: Given the render and extract goldens, when they are listed, then each has exactly one per supported source:format pair', () => {
    // PAIRS itself is pinned to the parsers by scan-source-catalog.test.cjs (one fixture per parser), so no count.
    assert.deepEqual(Object.keys(GOLDEN.pairs), PAIRS.map(pairKey));
    // The extract goldens are compared field by field in scan-source-extract-golden.test.cjs.
    assert.deepEqual(Object.keys(EXTRACT_GOLDEN.pairs), PAIRS.map(pairKey));
  });

  for (const pair of PAIRS) {
    const key = pairKey(pair);
    it(`Scenario: Given the synthetic ${key} upload, when it is detected, extracted, titled, rendered, prompted and imported, then every output is byte for byte the golden`, async () => {
      const observed = await observe(scan, pair);
      const golden = GOLDEN.pairs[key];
      assert.deepEqual(observed.detected, { source: pair.source, format: pair.format });
      assert.deepEqual(observed.extract, golden.extract);
      assert.equal(observed.title, golden.title);
      assert.equal(observed.markdown, golden.markdown);
      assert.equal(observed.promptFirstLine, golden.promptFirstLine);
      assert.deepEqual(observed.job, golden.job);
      assert.deepEqual(observed, golden);
    });
  }

  it('Scenario: Given the recorded outputs, when the source-dependent lines are read, then none names an undefined scanner', () => {
    for (const [key, golden] of Object.entries(GOLDEN.pairs)) {
      assert.ok(!golden.markdown.includes('**Scanner**: undefined'), key);
      assert.ok(!golden.markdown.includes('# Finding Review: undefined'), key);
      assert.ok(!golden.promptFirstLine.includes('from a undefined'), key);
      assert.ok(!golden.job.queuedTitle.startsWith('undefined'), key);
      assert.notEqual(golden.job.reportScanner, undefined, key);
    }
  });

  it('Scenario: Given the first pair, when its triage prompt is captured, then the whole prompt is byte for byte the golden', async () => {
    const pair = PAIRS.find(item => pairKey(item) === GOLDEN.fullPrompt.pair);
    const parsed = scan.extract(await scan.readReport(await pair.build(), 'auto'));
    assert.equal(await capturePrompt(scan, parsed, pair.filename), GOLDEN.fullPrompt.userMessage);
  });
});
