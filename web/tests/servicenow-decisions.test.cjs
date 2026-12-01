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

describe('Feature: the metrics sync is named stages over its state', () => {
  const metrics = require('../lib/servicenow-metrics.cjs');
  const SYS_ID = 'A'.repeat(32);
  const row = (number, sysId, created = '2026-01-01 00:00:00', extra = {}) => ({
    number: { value: number, display_value: number },
    sys_id: { value: sysId },
    sys_created_on: { value: created },
    ...extra,
  });
  const sync = () => ({
    cutoff: new Date('2026-01-01T12:00:00Z'),
    fields: ['sys_id', 'number', 'sys_created_on', 'state'],
    items: new Map(),
    numbers: new Set(),
  });
  const status = (code, pattern) => error => {
    assert.equal(error.status, code);
    assert.match(error.message, pattern);
    return true;
  };

  it('Scenario: Given a time, when metricsCutoff runs, then the cutoff is one minute earlier in whole seconds', () => {
    const { cutoff, date, time } = metrics.metricsCutoff(Date.UTC(2026, 0, 2, 0, 0, 30, 500));
    assert.equal(cutoff.toISOString(), '2026-01-01T23:59:30.000Z');
    assert.equal(date, '2026-01-01');
    assert.equal(time, '23:59:30');
  });

  it('Scenario: Given 120 AVIT numbers or a filter, when scopeQueries runs, then numbers become numberIN chunks of 50, 50 and 20 and a filter stays one query', () => {
    const avits = Array.from({ length: 120 }, (_, index) => `AVIT${8000000 + index}`);
    const queries = metrics.scopeQueries({ type: 'avits', avits });
    assert.deepEqual(
      queries.map(query => query.replace(/^numberIN/, '').split(',').length),
      [50, 50, 20],
    );
    assert.equal(queries[0].split(',')[0], 'numberINAVIT8000000');
    assert.deepEqual(metrics.scopeQueries({ type: 'query', query: 'u_repository=a/b' }), [
      'u_repository=a/b',
    ]);
  });

  it('Scenario: Given a readable row, when acceptMetricsRows runs, then it is kept by sys_id with an upper-case number and only its present fields', () => {
    const state = sync();
    metrics.acceptMetricsRows(state, [row('avit0000001', SYS_ID)]);
    assert.deepEqual(
      [...state.items.values()],
      [
        {
          id: 'AVIT0000001',
          sysId: SYS_ID,
          fields: {
            sys_id: { value: SYS_ID },
            number: { value: 'avit0000001', display_value: 'avit0000001' },
            sys_created_on: { value: '2026-01-01 00:00:00' },
          },
        },
      ],
    );
    assert.deepEqual([...state.numbers], ['AVIT0000001']);
  });

  it('Scenario: Given an unreadable, late or repeated row, when acceptMetricsRows runs, then it is refused with 502 or 409', () => {
    assert.throws(
      () => metrics.acceptMetricsRows(sync(), [row('AVIT0000001', 'not-a-sys-id')]),
      status(502, /readable AVIT number and sys_id for every row/),
    );
    assert.throws(
      () => metrics.acceptMetricsRows(sync(), [row('AVIT0000001', SYS_ID, '2026-01-01 12:00:01')]),
      status(502, /did not apply the AVIT creation cutoff/),
    );
    assert.throws(
      () =>
        metrics.acceptMetricsRows(sync(), [
          { ...row('AVIT0000001', SYS_ID), sys_created_on: undefined },
        ]),
      status(502, /did not apply the AVIT creation cutoff/),
    );
    const repeated = sync();
    metrics.acceptMetricsRows(repeated, [row('AVIT0000001', SYS_ID)]);
    assert.throws(
      () => metrics.acceptMetricsRows(repeated, [row('AVIT0000001', 'b'.repeat(32))]),
      status(409, /^ServiceNow AVIT pages changed during metrics sync; retry$/),
    );
  });

  it('Scenario: Given page headers for one scope query, when nextMetricsPage runs, then it refuses missing headers and a changed total and says whether a page follows', () => {
    const page = values => ({ get: name => values[name] ?? null });
    assert.throws(
      () => metrics.nextMetricsPage({ firstTotal: null }, page({}), 0),
      status(
        502,
        /^ServiceNow did not return AVIT pagination headers; metrics were not updated\.$/,
      ),
    );
    const cursor = { firstTotal: null };
    assert.equal(metrics.nextMetricsPage(cursor, page({ 'x-total-count': '250' }), 0), true);
    assert.equal(cursor.firstTotal, 250);
    assert.throws(
      () => metrics.nextMetricsPage(cursor, page({ 'x-total-count': '251' }), 100),
      status(409, /^ServiceNow AVIT count changed during metrics sync; retry$/),
    );
    const link = '<https://x/api?sysparm_offset=100>;rel="next"';
    assert.equal(metrics.nextMetricsPage({ firstTotal: null }, page({ link }), 0), true);
    const single = { firstTotal: null };
    assert.equal(metrics.nextMetricsPage(single, page({ 'x-total-count': '100' }), 0), false);
    assert.equal(single.firstTotal, 100);
  });

  it('Scenario: Given a sync state built like fetchAvitMetrics builds it, holding the frozen METRICS_FIELDS, when code pushes to or splices its field list, then each change throws, and the next real sync requests the same fields', async () => {
    const requested = [];
    const fetchImpl = async url => {
      const body = url.endsWith('/oauth_token.do')
        ? { access_token: 'fixture-token' }
        : { result: [row('AVIT0000001', SYS_ID)] };
      if (!url.endsWith('/oauth_token.do'))
        requested.push(new URL(url).searchParams.get('sysparm_fields'));
      return {
        ok: true,
        status: 200,
        headers: { get: name => (name === 'x-total-count' ? '1' : null) },
        json: async () => body,
        text: async () => JSON.stringify(body),
      };
    };
    const syncOnce = () =>
      metrics.fetchAvitMetrics(
        { instance: 'https://example.service-now.com', clientId: 'id', clientSecret: 'secret' },
        {
          scope: { type: 'avits', avits: ['AVIT0000001'] },
          fetchImpl,
          now: Date.parse('2026-01-02T00:00:00Z'),
        },
      );
    // The literal names, in order, so that removing, adding or reordering a field fails here.
    const original = [
      'sys_id',
      'number',
      'short_description',
      'severity',
      'risk_rating',
      'priority',
      'state',
      'substate',
      'source',
      'scanner',
      'rule',
      'sys_created_on',
      'sys_updated_on',
      'first_found',
      'last_found',
      'location',
      'source_file',
      'line_number',
      'application_release',
      'cmdb_ci',
      'u_repository',
      'repository',
      'u_security_finding_source',
    ];
    assert.deepEqual(metrics.METRICS_FIELDS, original);
    await syncOnce();
    const state = { ...sync(), fields: metrics.METRICS_FIELDS };
    assert.throws(() => state.fields.push('password'), TypeError);
    assert.throws(() => state.fields.splice(0, 1), TypeError);
    await syncOnce();
    assert.deepEqual(metrics.METRICS_FIELDS, original);
    assert.deepEqual(requested, [original.join(','), original.join(',')]);
  });
});
