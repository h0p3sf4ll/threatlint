'use strict';

/**
 * Feature: ServiceNow decisions are pure functions over their inputs.
 *
 * The record vocabulary decides which codes mean "closed as a false positive". No request is sent
 * and no CLI can run in this file.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { installExecFileFake } = require('./helpers/exec-file-fake.cjs');

installExecFileFake(async file => assert.fail(`no CLI runs in this file (${file})`));
const { falsePositiveCodes } = require('../lib/servicenow-records.cjs');

describe('Feature: the false-positive codes come from the environment at call time', () => {
  it('Scenario: Given no configured codes, when falsePositiveCodes runs, then state and substate are 3', () => {
    assert.deepEqual(falsePositiveCodes({}), { state: '3', substate: '3' });
  });

  it('Scenario: Given only THREATLINT_SNOW_FP_STATE, when falsePositiveCodes runs, then it overrides the state alone', () => {
    assert.deepEqual(falsePositiveCodes({ THREATLINT_SNOW_FP_STATE: '7' }), {
      state: '7',
      substate: '3',
    });
  });

  it('Scenario: Given empty configured codes, when falsePositiveCodes runs, then the defaults apply', () => {
    const env = { THREATLINT_SNOW_FP_STATE: '', THREATLINT_SNOW_FP_SUBSTATE: '' };
    assert.deepEqual(falsePositiveCodes(env), { state: '3', substate: '3' });
  });

  it('Scenario: Given the process environment changes between calls, when falsePositiveCodes runs without an argument, then it reads the new values', t => {
    const saved = process.env.THREATLINT_SNOW_FP_SUBSTATE;
    t.after(() => {
      if (saved === undefined) delete process.env.THREATLINT_SNOW_FP_SUBSTATE;
      else process.env.THREATLINT_SNOW_FP_SUBSTATE = saved;
    });
    process.env.THREATLINT_SNOW_FP_SUBSTATE = '5';
    assert.equal(falsePositiveCodes().substate, '5');
    process.env.THREATLINT_SNOW_FP_SUBSTATE = '6';
    assert.equal(falsePositiveCodes().substate, '6');
  });
});
