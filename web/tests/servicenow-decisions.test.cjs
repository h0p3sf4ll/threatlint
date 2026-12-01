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
const { falsePositiveCodes, paginationState } = require('../lib/servicenow-records.cjs');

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

const headers = values => ({ get: name => values[name] ?? null });
const NEXT = '<https://fixture.service-now.com/api/now/table/x?sysparm_offset=100>;rel="next"';

describe('Feature: a Table API page says whether another page follows', () => {
  it('Scenario: Given a quoted or unquoted next link, when paginationState runs, then another page follows and the total is unknown', () => {
    assert.deepEqual(paginationState(headers({ link: NEXT }), 0), {
      link: NEXT,
      total: null,
      hasNext: true,
    });
    const unquoted = NEXT.replace('"next"', 'next');
    assert.equal(paginationState(headers({ link: unquoted }), 0).hasNext, true);
  });

  it('Scenario: Given a total of 250 and pages of 100, when paginationState runs, then a page follows offset 100 and none follows offset 200', () => {
    const page = headers({ 'x-total-count': '250' });
    assert.deepEqual(paginationState(page, 100), { link: '', total: 250, hasNext: true });
    assert.deepEqual(paginationState(page, 200), { link: '', total: 250, hasNext: false });
    assert.equal(paginationState(page, 200, 25).hasNext, true);
  });

  it('Scenario: Given a total that is not a whole number, or headers without get, when paginationState runs, then nothing is known', () => {
    assert.deepEqual(paginationState(headers({ 'x-total-count': 'abc' }), 0), {
      link: '',
      total: null,
      hasNext: false,
    });
    assert.deepEqual(paginationState({}, 0), { link: '', total: null, hasNext: false });
    assert.deepEqual(paginationState(undefined, 0), { link: '', total: null, hasNext: false });
  });
});

describe('Feature: a context filter needs its instance column', () => {
  const { requireContextColumns } = require('../lib/servicenow-queries.cjs');
  const refusal = label => error => {
    assert.equal(
      error.message,
      `This ServiceNow instance did not expose a column for "${label}"; that filter is unavailable here`,
    );
    assert.equal(error.status, 422);
    return true;
  };

  it('Scenario: Given a DAST finding type and no finding-source column, when the columns are checked, then nothing is refused', () => {
    assert.equal(requireContextColumns({ findingType: 'dast' }, {}), undefined);
  });

  it('Scenario: Given a repository or SCM filter without its column, when the columns are checked, then it is refused with 422 naming the label', () => {
    assert.throws(() => requireContextColumns({ repository: 'r' }, {}), refusal('Repository'));
    assert.throws(() => requireContextColumns({ scm: 'github' }, {}), refusal('SCM Tool'));
    assert.throws(
      () => requireContextColumns({ findingType: 'sast' }, {}),
      refusal('Security Finding Source'),
    );
  });

  it('Scenario: Given filters whose columns all resolve, when the columns are checked, then nothing is refused', () => {
    const columns = { scm_tool: 'u_scm_tool', repository: 'u_repository', branch: 'u_branch' };
    const selected = { scm: 'ado', repository: 'r', branch: 'main', state: '3' };
    assert.equal(requireContextColumns(selected, columns), undefined);
  });
});
