'use strict';

/**
 * Feature: every field extract() returns for every scan-report source, recorded from the code as it was
 * before scan-import.cjs was split.
 *
 * scan-source-golden.test.cjs records only the ids and scanner of each finding; this records the whole
 * parsed report (every finding field, including files, cwe, request and response, description, tuning
 * fingerprint and classification), so moving a parser cannot change a field unnoticed.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.THREATLINT_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const scan = require('../lib/scan-import.cjs');
const { PAIRS, pairKey } = require('./helpers/scan-source-fixtures.cjs');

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
      const parsed = scan.extract(await scan.readReport(await pair.build(), 'auto'));
      assert.deepEqual(JSON.parse(JSON.stringify(parsed)), GOLDEN.pairs[key]);
    });
  }
});
