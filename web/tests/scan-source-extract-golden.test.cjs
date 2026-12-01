'use strict';

/**
 * Feature: every field extract() returns for every scan-report source stays as recorded.
 *
 * scan-source-golden.test.cjs records only the ids and scanner of each finding; the extract goldens
 * record the whole parsed report (every finding field, including files, cwe, request and response,
 * description, tuning fingerprint and classification), so moving or changing a parser cannot change a
 * field unnoticed. A new source:format pair records its golden with extractGolden(scan, pair) from
 * helpers/scan-source-fixtures.cjs, the same expression this test compares.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.THREATLINT_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const scan = require('../lib/scan-import.cjs');
const { PAIRS, pairKey, extractGolden } = require('./helpers/scan-source-fixtures.cjs');

const GOLDEN = JSON.parse(
  fs
    .readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'extract-goldens.json'))
    .toString('utf8'),
);

describe('Feature: every scan-report source extracts exactly as recorded', () => {
  it('Scenario: Given the extract goldens, when they are listed, then there is exactly one per supported source:format pair', () => {
    assert.deepEqual(Object.keys(GOLDEN.pairs), PAIRS.map(pairKey));
  });

  for (const pair of PAIRS) {
    const key = pairKey(pair);
    it(`Scenario: Given the synthetic ${key} upload, when it is extracted, then every field of the parsed report is the golden`, async () => {
      assert.deepEqual(await extractGolden(scan, pair), GOLDEN.pairs[key]);
    });
  }
});
