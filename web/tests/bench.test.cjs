'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const bench = require('../scripts/bench.cjs');

describe('Feature: benchmark baselines that prove an optimization', () => {
  it('Scenario: Given timing samples, when they are summarized, then the median and spread are reported', () => {
    assert.deepEqual(
      bench.summarize('workbench-load', 'ms', [12, 10, 50, 11, 13], { modules: 830 }),
      {
        name: 'workbench-load',
        unit: 'ms',
        samples: [12, 10, 50, 11, 13],
        median: 12,
        min: 10,
        max: 50,
        extra: { modules: 830 },
      },
    );
    assert.equal(bench.median([4, 2]), 3, 'an even number of samples averages the middle pair');
    assert.throws(() => bench.summarize('empty', 'ms', []), /at least one sample/);
  });

  it('Scenario: Given a baseline, when a later run is slower than the tolerance allows, then the regression is named', () => {
    const baseline = {
      schema: bench.SCHEMA,
      results: [
        { name: 'a', unit: 'ms', median: 100 },
        { name: 'b', unit: 'ms', median: 50 },
        { name: 'gone', unit: 'ms', median: 5 },
      ],
    };
    const current = {
      schema: bench.SCHEMA,
      results: [
        { name: 'a', unit: 'ms', median: 124 },
        { name: 'b', unit: 'ms', median: 80 },
        { name: 'new', unit: 'ms', median: 1 },
      ],
    };
    const report = bench.compare(baseline, current, { tolerance: 0.25 });
    assert.deepEqual(report.regressions, [
      { name: 'b', unit: 'ms', baseline: 50, current: 80, change: 0.6 },
    ]);
    assert.deepEqual(
      report.unchanged.map(item => item.name),
      ['a'],
      'within tolerance is not a regression',
    );
    assert.deepEqual(report.missing, ['gone']);
    assert.deepEqual(report.added, ['new']);
  });

  it('Scenario: Given a faster run, when it is compared, then the improvement is reported with its size', () => {
    const baseline = {
      schema: bench.SCHEMA,
      results: [{ name: 'load', unit: 'ms', median: 1350 }],
    };
    const current = { schema: bench.SCHEMA, results: [{ name: 'load', unit: 'ms', median: 540 }] };
    assert.deepEqual(bench.compare(baseline, current).improvements, [
      { name: 'load', unit: 'ms', baseline: 1350, current: 540, change: -0.6 },
    ]);
  });

  it('Scenario: Given a report in another format, when it is compared, then it is refused', () => {
    assert.throws(
      () => bench.compare({ schema: 'other', results: [] }, { schema: bench.SCHEMA, results: [] }),
      /not a Threatlint benchmark report/,
    );
    assert.throws(
      () => bench.compare({ schema: bench.SCHEMA, results: [] }, { schema: bench.SCHEMA }),
      /not a Threatlint benchmark report/,
    );
  });

  it('Scenario: Given the benchmark table, then every entry has a unique name, a unit, a description and a run function', () => {
    const names = bench.BENCHES.map(entry => entry.name);
    assert.equal(new Set(names).size, names.length);
    for (const entry of bench.BENCHES) {
      assert.match(entry.name, /^[a-z][a-z0-9-]+$/);
      assert.ok(entry.unit && entry.about && typeof entry.run === 'function', entry.name);
    }
    assert.ok(names.includes('workbench-load'));
  });

  it('Scenario: Given the benchmark table, then each start-up benchmark says which start-up path it measures', () => {
    const about = Object.fromEntries(bench.BENCHES.map(entry => [entry.name, entry.about]));
    assert.match(about['workbench-load'], /build its default Workbench/);
    assert.match(about['workbench-load'], /profile worker/);
    assert.match(about['workbench-create'], /createWorkbench/);
    assert.match(about['workbench-create'], /desktop launch/);
    assert.match(about['claude-first-call'], /first Claude run/);
    assert.match(about['mcp-first-post'], /first MCP request/);
  });

  it('Scenario: Given a fresh process and a private home, when the desktop start-up and the first Claude and MCP calls are measured once, then each records a time, a module count and heavy packages', async t => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-bench-test-'));
    t.after(() => fs.rmSync(home, { recursive: true, force: true }));
    const only = ['workbench-create', 'claude-first-call', 'mcp-first-post'];
    const results = await bench.runBenches({ only, runs: 1, home });
    assert.deepEqual(
      results.map(result => result.name),
      only,
    );
    for (const result of results) {
      assert.equal(result.samples.length, 1, result.name);
      assert.ok(result.median > 0 && result.extra.modules > 1, result.name);
      assert.equal(typeof result.extra.heavy.anthropic, 'boolean', result.name);
    }
    const [, claude, mcp] = results;
    assert.equal(claude.extra.heavy.anthropic, true, 'the first Claude run loads the SDK');
    assert.equal(mcp.extra.heavy.mcp, true, 'the first MCP request loads the MCP SDK');
    assert.equal(mcp.extra.heavy.zod, true);
  });

  it('Scenario: Given a fresh process and a private home, when the Workbench is loaded once, then the time, module count and heavy packages are recorded', async t => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-bench-test-'));
    t.after(() => fs.rmSync(home, { recursive: true, force: true }));
    const [result] = await bench.runBenches({ only: ['workbench-load'], runs: 1, home });
    assert.equal(result.name, 'workbench-load');
    assert.equal(result.samples.length, 1);
    assert.ok(result.median > 0 && result.extra.modules > 50, 'a real load was measured');
    assert.deepEqual(Object.keys(result.extra.heavy).sort(), [
      'anthropic',
      'auth0',
      'jszip',
      'mcp',
      'pdfjs',
      'zod',
    ]);
    assert.equal(typeof result.extra.heavy.anthropic, 'boolean');
  });

  it('Scenario: Given results, when a report is built, then it names the format and the machine it was measured on', () => {
    const report = bench.report(
      [bench.summarize('a', 'ms', [1])],
      new Date('2026-11-29T00:00:00Z'),
    );
    assert.equal(report.schema, bench.SCHEMA);
    assert.equal(report.recordedAt, '2026-11-29T00:00:00.000Z');
    assert.deepEqual(Object.keys(report.machine).sort(), ['arch', 'cpus', 'node', 'platform']);
    assert.equal(report.results[0].name, 'a');
  });

  it('Scenario: Given the committed hot-path baseline and result, when they are compared, then every hot-path entry is recorded on the same fixtures and none regressed', () => {
    const read = name =>
      JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'benchmarks', name), 'utf8'));
    const baseline = read('baseline-2026-11-30-win32-node-hot-paths.json');
    const result = read('result-2026-11-30-win32-node-hot-paths.json');
    const hotPaths = require('../scripts/bench-hot-paths.cjs')
      .hotPathBenches(bench.summarize)
      .map(entry => entry.name);
    assert.equal(hotPaths.length, 7);
    for (const report of [baseline, result]) {
      assert.equal(report.schema, bench.SCHEMA);
      assert.deepEqual(
        report.results.map(item => item.name),
        hotPaths,
      );
      for (const item of report.results) {
        assert.equal(item.samples.length, 7, item.name);
        assert.equal(item.median, bench.median(item.samples), item.name);
      }
    }
    assert.deepEqual(baseline.machine, result.machine);
    for (const [index, item] of baseline.results.entries())
      assert.deepEqual(result.results[index].extra, item.extra, item.name);
    const outcome = bench.compare(baseline, result);
    assert.deepEqual(outcome.regressions, []);
    assert.deepEqual(outcome.missing, []);
  });
});
