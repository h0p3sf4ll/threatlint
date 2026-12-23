'use strict';

/**
 * Feature: Metrics, dashboards and trackers over HTTP while an organization is open
 * (lib/routes/metrics.cjs registerOrganizationMetricsRoutes), and today's answers with none open.
 * First the routes on their own, over local stores that fail as soon as they are touched; then the
 * whole Workbench over the 0004 project in memory.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const {
  registerMetricsRoutes,
  registerOrganizationMetricsRoutes,
} = require('../lib/routes/metrics.cjs');
const { reportFacts, DEFAULT_DASHBOARD } = require('../lib/metrics.cjs');
const { SOURCE_META } = require('../lib/tracker-metrics.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const { callName } = require('./helpers/supabase-orgs-fake.cjs');
const { startOrganizationsLibrary } = require('./helpers/supabase-orgs-library-fake.cjs');

const ACME = Object.freeze({ id: 'org_acme', name: 'Acme' });
const NOON = Date.parse('2026-12-01T12:00:00Z');

const finding = (id, more = {}) => ({
  id,
  title: `Title ${id}`,
  severity: 'HIGH',
  confidence: 'CONFIRMED',
  hasEvidence: true,
  ...more,
});
const FACTS = Object.freeze(
  [
    { id: 'r1', workspace: 'shop', findings: [finding('AR-001'), finding('AR-002')] },
    { id: 'r2', workspace: 'shop', findings: [finding('AR-003', { title: '=cmd()' })] },
    { id: 'r3', workspace: 'api', findings: [] },
  ].flatMap(report =>
    reportFacts(
      { agentId: 'appsec-code-reviewer', label: 'Code review', timestamp: NOON, ...report },
      { workspace: report.workspace },
    ),
  ),
);
const NUMBERS = Object.freeze({ facts: FACTS, change: 7, at: NOON, current: true });

/** Anything read of it fails the request: the person's own work must not even be looked at. */
const untouchable = name =>
  new Proxy(
    {},
    {
      get(_target, key) {
        throw new Error(`${name}.${String(key)} was read`);
      },
    },
  );

/** Both registrations as server.js makes them; organizationFor decides. */
async function serve(t, organizationFor, local = {}) {
  const app = express();
  app.use(express.json());
  registerOrganizationMetricsRoutes(app, { organizationFor });
  registerMetricsRoutes(app, {
    store: { directory: null, sessions: untouchable('the store') },
    history: untouchable('runtime scans'),
    dashboards: untouchable('dashboards'),
    trackerMetrics: untouchable('trackers'),
    avitAggregate: untouchable('the AVIT summary'),
    trackerConnections: untouchable('connections'),
    ...local,
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return async (method, route, payload) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
    });
    const text = await response.text();
    const json = response.headers.get('content-type')?.includes('json');
    return { status: response.status, body: json ? JSON.parse(text) : text, response };
  };
}

const inAcme = (numbers = NUMBERS) => ({
  ...ACME,
  metricFacts: async () => numbers,
  changes: async () => ({ library: 7, members: 2 }),
});

describe('Feature: with an organization open, Metrics answers from its facts alone', () => {
  it('Scenario: Given Acme’s reports, when the numbers are asked for, then they count its reports and repositories, and say whose they are', async t => {
    const ask = await serve(t, () => inAcme());
    const overview = (await ask('GET', '/api/metrics/overview')).body;
    assert.deepEqual(overview.organization, ACME);
    assert.equal(overview.change, 7);
    assert.equal(Object.hasOwn(overview, 'completeAt'), false);
    assert.deepEqual(
      [overview.workspaces, overview.reports, overview.findings, overview.riskScore],
      [2, 3, 3, 18],
      'the two repositories that the reports name, one of them without a finding',
    );
    assert.equal(overview.runtimeScans, null, 'not yet available is not zero');
    const byRepository = await ask('POST', '/api/metrics/query', {
      chart: 'table',
      metric: 'riskScore',
      groupBy: 'workspace',
    });
    assert.deepEqual(byRepository.body.rows, [
      { key: 'shop', value: 18 },
      { key: 'api', value: 0 },
    ]);
    assert.deepEqual(byRepository.body.organization, ACME);
    const heat = await ask('POST', '/api/metrics/query', {
      chart: 'heatmap',
      groupBy: 'workspace',
      columns: 'severity',
      filters: { source: ['report'] },
    });
    assert.deepEqual(heat.body.cells, { 'shop\u0000HIGH': 3 });
  });

  it('Scenario: Given what an organization does not have yet, when it is asked for, then the answer says so, and neither zero nor the person’s own', async t => {
    const ask = await serve(t, () => inAcme());
    const { sources } = (await ask('GET', '/api/metrics/sources')).body;
    assert.deepEqual(
      sources.filter(source => source.available).map(({ id, count }) => [id, count]),
      [
        ['all', 3],
        ['report', 3],
      ],
    );
    const later = sources.filter(source => !source.available);
    assert.deepEqual(
      later.map(source => source.id),
      ['runtime', ...Object.keys(SOURCE_META)],
    );
    for (const source of later)
      assert.deepEqual(
        [source.count, source.status, source.description],
        [null, 'not-yet-available', 'Not yet available in Acme.'],
      );
    for (const route of ['/api/trackers', '/api/metrics/trackers']) {
      const { body } = await ask('GET', route);
      assert.deepEqual(body.organization, ACME);
      assert.ok(body.trackers.every(tracker => tracker.available === false));
    }
    for (const [method, route, payload] of [
      ['GET', '/api/metrics/overview?source=runtime'],
      ['GET', '/api/metrics/export?source=report,github'],
      ['POST', '/api/metrics/query', { metric: 'findings', filters: { source: ['github'] } }],
      ['GET', '/api/trackers/servicenow-avit/aggregate'],
      ['POST', '/api/trackers/servicenow-avit/aggregate', { filters: {} }],
      ['POST', '/api/trackers/github/sync', {}],
      ['POST', '/api/dashboards', { name: 'Mine', widgets: [] }],
      ['PUT', '/api/dashboards/one', { name: 'Mine', widgets: [] }],
      ['DELETE', '/api/dashboards/one'],
    ]) {
      const { status, body } = await ask(method, route, payload);
      assert.deepEqual([status, body.code], [409, 'not_yet_available'], `${method} ${route}`);
      assert.match(body.error, /not yet available in Acme/i);
    }
    assert.deepEqual((await ask('GET', '/api/dashboards')).body, [
      JSON.parse(JSON.stringify(DEFAULT_DASHBOARD)),
    ]);
  });

  it('Scenario: Given a wrong question, when it is asked, then it is refused as without an organization', async t => {
    const ask = await serve(t, () => inAcme());
    for (const payload of [
      { metric: 'nonsense' },
      { metric: 'findings', groupBy: '__proto__' },
      { metric: 'findings', filters: { source: ['nowhere'] } },
    ])
      assert.equal((await ask('POST', '/api/metrics/query', payload)).status, 400);
  });

  it('Scenario: Given an export, when it is downloaded, then a cell that would be a formula is text', async t => {
    const ask = await serve(t, () => inAcme());
    const { body, response } = await ask('GET', '/api/metrics/export');
    assert.equal(
      response.headers.get('content-disposition'),
      'attachment; filename="threatlint-findings-acme.csv"',
    );
    assert.equal(body.split('\n').length, 4);
    assert.ok(body.includes(`"'=cmd()"`));
  });

  it('Scenario: Given an organization with any name, when its findings are exported, then the file is named after it, in letters that every disk and header takes', async t => {
    let name;
    const ask = await serve(t, () => ({ ...inAcme(), name }));
    for (const [called, part] of [
      ['Acme & Beta, Inc.', 'acme-beta-inc'],
      ['x"; filename=../evil\\', 'x-filename-evil'],
      ['株式会社', 'org_acme'],
    ]) {
      name = called;
      assert.equal(
        (await ask('GET', '/api/metrics/export')).response.headers.get('content-disposition'),
        `attachment; filename="threatlint-findings-${part}.csv"`,
      );
    }
  });

  it('Scenario: Given a computer set to another language, when rows have the same value, then an organization’s order is the same as everywhere, and the person’s own is as on that computer', async t => {
    const rules = ['zoo', 'äpfel', 'apfel'].map(rule => finding(rule, { rule }));
    const report = { id: 'r1', timestamp: NOON, agentId: 'appsec-code-reviewer', findings: rules };
    const facts = reportFacts(report, { workspace: 'shop' });
    const session = { id: 's1', repoPath: '/work/shop', reports: [report] };
    let open = inAcme({ ...NUMBERS, facts });
    const ask = await serve(t, () => open, {
      store: { directory: null, sessions: new Map([[session.id, session]]) },
      history: { finished: () => [] },
      trackerMetrics: { facts: () => [] },
    });
    // Swedish sorts ä after z.
    t.mock.method(String.prototype, 'localeCompare', function (other, locale = 'sv') {
      return new Intl.Collator(locale).compare(this, other);
    });
    const order = async () => {
      const byRule = { chart: 'hbar', metric: 'findings', groupBy: 'rule' };
      const { body: chart } = await ask('POST', '/api/metrics/query', byRule);
      const { body: overview } = await ask('GET', '/api/metrics/overview');
      return [chart.rows, overview.topRules].map(rows => rows.map(({ key }) => key).join(' '));
    };
    assert.deepEqual(await order(), ['apfel äpfel zoo', 'apfel äpfel zoo']);
    open = null;
    assert.deepEqual(await order(), ['apfel zoo äpfel', 'apfel zoo äpfel']);
  });

  it('Scenario: Given numbers that could not be confirmed, when they are shown or exported, then they say when they were complete; given none, 503', async t => {
    let numbers = async () => ({ ...NUMBERS, current: false });
    const ask = await serve(t, () => ({ ...ACME, metricFacts: () => numbers() }));
    for (const [method, route, payload] of [
      ['GET', '/api/metrics/overview'],
      ['GET', '/api/metrics/sources'],
      ['POST', '/api/metrics/query', { metric: 'findings' }],
    ])
      assert.equal((await ask(method, route, payload)).body.completeAt, NOON, route);
    assert.equal(
      (await ask('GET', '/api/metrics/export')).response.headers.get('content-disposition'),
      'attachment; filename="threatlint-findings-acme-as-of-2026-12-01T1200Z.csv"',
    );
    numbers = async () => {
      throw Object.assign(new Error('Needs a connection'), {
        status: 503,
        code: 'needs_connection',
      });
    };
    const { status, body } = await ask('GET', '/api/metrics/overview');
    assert.deepEqual(
      [status, body],
      [503, { error: 'Needs a connection', code: 'needs_connection' }],
    );
    const github = await ask('POST', '/api/metrics/query', { filters: { source: ['github'] } });
    assert.equal(github.body.code, 'needs_connection', 'also for a source that is not there yet');
  });

  it('Scenario: Given a page that shows another organization, or none, when it asks, then 409, and nothing is read or written for the wrong one', async t => {
    let open = { ...ACME, metricFacts: () => assert.fail('it was read') };
    const ask = await serve(t, async () => open);
    const refused = async named => {
      for (const [method, route, payload] of [
        ['GET', '/api/metrics/overview'],
        ['GET', '/api/metrics/export'],
        ['GET', '/api/organization/changes'],
        ['POST', '/api/metrics/query', {}],
        ['POST', '/api/dashboards', {}],
        ['DELETE', '/api/dashboards/one'],
        ['POST', '/api/trackers/github/sync', {}],
      ]) {
        const { status, body } = await ask(method, `${route}?organization=${named}`, payload);
        assert.deepEqual([status, body.code], [409, 'organization_changed'], `${named} ${route}`);
      }
    };
    await refused('org_beta');
    await refused('none');
    await refused('org_acme&organization=org_beta');
    open = null;
    await refused('org_acme');
  });

  it('Scenario: Given nobody can say which organization is open, when a page asks, then the request ends there, and the person’s own work does not answer', async t => {
    const ask = await serve(t, async () => {
      throw Object.assign(new Error('Sign in again.'), { status: 401 });
    });
    for (const route of ['/api/metrics/overview', '/api/dashboards', '/api/organization/changes'])
      assert.deepEqual(
        [(await ask('GET', route)).status, (await ask('GET', route)).body.error],
        [401, 'Sign in again.'],
      );
  });

  it('Scenario: Given a change number each minute, when the page asks, then it gets them, and nulls with none open', async t => {
    let open = inAcme();
    const ask = await serve(t, () => open);
    assert.deepEqual((await ask('GET', '/api/organization/changes?organization=org_acme')).body, {
      organization: ACME,
      changes: { library: 7, members: 2 },
    });
    open = null;
    assert.deepEqual((await ask('GET', '/api/organization/changes?organization=none')).body, {
      organization: null,
      changes: null,
    });
  });
});

describe('Feature: the whole Workbench with and without an organization', () => {
  async function start(t) {
    const project = await startOrganizationsLibrary(t);
    const { stub } = project;
    const acme = project.organization({ name: 'Acme' });
    project.member(acme, OCTOCAT, 'analyst');
    t.mock.method(console, 'error', () => {});
    const { api, request } = await startWorkbench(t, {
      env: { ...stub.env, THREATLINT_PROFILE_WORKER: undefined },
      integrations: {
        sharedLibrary: {
          fetchImpl: stub.fetchImpl,
          timings: { debounceMs: 3_600_000, intervalMs: 3_600_000 },
        },
      },
    });
    const post = async (route, body) => {
      const answer = await api(`/api/shared-library/${route}`, body);
      assert.equal(answer.status, 200, JSON.stringify(answer.body));
      return answer.body;
    };
    const { signIn } = await post('sign-in', {});
    await stub.browse(signIn.link, { user: OCTOCAT });
    await post('sign-in/confirm', { accept: true });
    await post('organizations/not-now', {});
    return { project, stub, acme, api, request, post };
  }

  it('Scenario: Given a dashboard of the person’s own, when Acme is opened and left, then it is theirs before and after, and never Acme’s', async t => {
    const { project, acme, api, post } = await start(t);
    const widgets = [{ title: 'All', chart: 'kpi', metric: 'findings' }];
    assert.equal((await api('/api/dashboards', { name: 'Mine', widgets })).status, 201);
    const before = await api('/api/metrics/overview');
    assert.equal(Object.hasOwn(before.body, 'organization'), false);
    assert.deepEqual([before.body.findings, before.body.runtimeScans], [0, 0]);

    project.publish(ALICE_GITHUB, acme);
    await post('organizations/open', { organization: acme.id });
    const names = async () => (await api('/api/dashboards')).body.map(({ name }) => name);
    assert.deepEqual(await names(), ['Security posture']);
    const during = await api(`/api/metrics/overview?organization=${acme.id}`);
    assert.deepEqual([during.body.organization.name, during.body.findings], ['Acme', 2]);

    await post('organizations/not-now', {});
    assert.deepEqual(await names(), ['Security posture', 'Mine']);
    assert.deepEqual((await api('/api/metrics/overview')).body, before.body);
  });

  it('Scenario: Given the project goes away, when Metrics is opened, then the last complete numbers come with their time, and after a start without a connection none do', async t => {
    const { project, stub, acme, api, post } = await start(t);
    project.publish(ALICE_GITHUB, acme);
    await post('organizations/open', { organization: acme.id });
    const down = () => ({ status: 503, body: { message: 'down' } });
    for (const name of ['organization_state', 'metric_reports', 'metric_facts'])
      stub.failures[callName(`threatlint_${name}`)] = down;
    const none = await api('/api/metrics/overview');
    assert.deepEqual([none.status, none.body.code], [503, 'needs_connection']);
    for (const name of Object.keys(stub.failures)) delete stub.failures[name];
    assert.equal((await api('/api/metrics/overview')).body.findings, 2);
    stub.failures[callName('threatlint_organization_state')] = down;
    const old = (await api('/api/metrics/overview')).body;
    assert.equal(old.findings, 2);
    assert.ok(Number.isSafeInteger(old.completeAt));
  });
});
