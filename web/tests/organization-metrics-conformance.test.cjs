'use strict';

/**
 * Feature: everybody sees the same numbers of an organization. Two members' desktops (the real shared
 * library, each with its own sign-in and storage) and the web gateway's entrance (one
 * organization-data for all, threatlint_gw_* on PostgreSQL) answer the Metrics routes byte for byte
 * alike, over the project in memory and, with THREATLINT_TEST_DATABASE_URL, the real migrations. The
 * project in memory has no gateway functions, so there the entrance asks the person's.
 *
 * And 20,000 findings load in reasonable time.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const { createStore } = require('../lib/store.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');
const { createLocalReportLibrary } = require('../lib/report-library.cjs');
const { createSharedLibrary } = require('../lib/shared-library/index.cjs');
const { callbackQuery } = require('../lib/shared-library/github-sign-in.cjs');
const { createOrganizationData } = require('../lib/organization-data/index.cjs');
const { registerOrganizationMetricsRoutes } = require('../lib/routes/metrics.cjs');
const { publishedReport, finding } = require('./helpers/library-conformance.cjs');
const { workingInAcme } = require('./helpers/organization-library.cjs');
const { asGateway } = require('./helpers/supabase-pg.cjs');
const {
  MEMORY,
  POSTGRES,
  OCTOCAT,
  ALICE_GITHUB,
} = require('./helpers/organizations-conformance.cjs');

const PORT = 41234;
const TYPES = Object.freeze({ p_org: 'text', p_after: 'text', p_reports: 'jsonb' });

/** person's desktop, signed in, with nothing of its own. */
async function desktop(t, side, person) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-org-metrics-'));
  const store = createStore(directory);
  const localLibrary = createLocalReportLibrary({ store, reports: createReportWriter(store, {}) });
  const shared = createSharedLibrary({
    storageDir: directory,
    localLibrary,
    config: side.config,
    env: {},
    integrations: {
      sharedLibrary: {
        now: side.now,
        fetchImpl: side.fetchImpl,
        timers: { setTimeout: () => ({ unref() {} }), clearTimeout() {} },
        timings: { debounceMs: 3_600_000, intervalMs: 3_600_000 },
      },
    },
    log: () => {},
  });
  t.after(async () => {
    await shared.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  await shared.start();
  const started = await shared.startGitHubSignIn(PORT);
  const url = shared.takeStart(new URL(started.signIn.link).pathname.split('/').pop());
  const back = new URL((await side.authorize(url, { user: person })).location);
  const handed = shared.takeAttempt(back.pathname.split('/').pop());
  const done = await shared.completeGitHubSignIn(handed, callbackQuery(back.search));
  assert.equal(done.ok, true, JSON.stringify(done));
  await shared.confirmGitHubSignIn(true);
  return shared;
}

/** How the gateway asks the project for person: by its own role, naming them. */
async function gatewayCall(side, person) {
  if (side.kind === 'memory') {
    const actor = await side.as(person);
    return async (name, args) => {
      const { status, body } = await actor.rpc(name, args, { note: false });
      if (status !== 200) throw raised(body.message);
      return body;
    };
  }
  return async (name, args) => {
    const names = Object.keys(args);
    const list = names.map((key, n) => `, ${key} => $${n + 2}::${TYPES[key]}`).join('');
    const values = names.map(key =>
      TYPES[key] === 'jsonb' ? JSON.stringify(args[key]) : args[key],
    );
    try {
      const { rows } = await asGateway(
        side.project.db,
        `SELECT public.threatlint_gw_${name}(p_actor => $1::bigint${list}) AS answer`,
        [person.githubId, ...values],
      );
      return rows[0].answer;
    } catch (error) {
      throw raised(error.message);
    }
  };
}
const raised = message =>
  Object.assign(new Error(message), { code: /^([a-z_]+): /.exec(message)?.[1] ?? '' });

/** The Metrics routes over an entrance: ask(method, route, payload) -> the bytes of the answer. */
async function served(t, organizationFor) {
  const app = express();
  app.use(express.json());
  registerOrganizationMetricsRoutes(app, { organizationFor });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return async (route, payload) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`, {
      headers: { 'Content-Type': 'application/json' },
      ...(payload ? { method: 'POST', body: JSON.stringify(payload) } : {}),
    });
    const text = await response.text();
    assert.equal(response.status, 200, `${route}: ${text}`);
    return text;
  };
}

/** Everything that Metrics shows and exports. */
const QUESTIONS = Object.freeze([
  ['/api/metrics/sources'],
  ['/api/metrics/overview'],
  ['/api/metrics/export'],
  ['/api/trackers'],
  ['/api/dashboards'],
  ['/api/organization/changes'],
  ...['severity', 'agent', 'category', 'workspace', 'day', 'week', 'disposition', 'rule'].map(
    groupBy => ['/api/metrics/query', { chart: 'hbar', metric: 'riskScore', groupBy }],
  ),
  ['/api/metrics/query', { chart: 'heatmap', groupBy: 'findingType', columns: 'severity' }],
  ['/api/metrics/query', { chart: 'kpi', metric: 'uniqueFindings' }],
]);

/** Reports that differ in all that Metrics counts by, with ties and texts that sort by language. */
const REPORTS = Object.freeze([
  {
    id: 'r-2',
    workspace: 'zebra',
    findings: [
      finding('AR-001', { severity: 'CRITICAL', rule: 'äpfel.rule', evidence: ['a.py:1'] }),
      finding('AR-002', { severity: 'LOW', rule: 'zoo.rule', disposition: 'FALSE POSITIVE' }),
    ],
  },
  {
    id: 'R-1',
    agentId: 'appsec-threat-modeler',
    workspace: 'Äpfel',
    createdAt: 1_700_600_000_000,
    findings: [finding('TM-001', { severity: 'MEDIUM', rule: 'Apfel.rule', evidence: [] })],
  },
  { id: 'r-10', workspace: 'empty', findings: [] },
]);

describe('Feature: everybody sees the same numbers of an organization', () => {
  for (const { name, skip, start } of [MEMORY, POSTGRES])
    it(
      `Scenario: Given reports of two members, when each reads Metrics on their desktop, and both through the gateway, then every answer is the same, byte for byte, also after a report is replaced and one deleted; and looking wrote nothing (${name})`,
      { skip },
      async t => {
        const side = await start(t);
        const alices = await desktop(t, side, ALICE_GITHUB);
        await alices.organizations.create({ name: 'Acme', request: crypto.randomUUID() });
        const acme = alices.status().organization.active;
        const [alice, octocat] = [await side.as(ALICE_GITHUB), await side.as(OCTOCAT)];
        await alice.ask('add_member', {
          p_org: acme.id,
          p_github_id: Number(OCTOCAT.githubId),
          p_login: OCTOCAT.login,
          p_name: OCTOCAT.name,
          p_role: 'analyst',
        });
        await octocat.ask('sync_me');
        await octocat.ask('accept_organization', { p_org: acme.id });
        const octocats = await desktop(t, side, OCTOCAT);
        await octocats.organizations.open(acme.id);

        const publish = async (actor, fields) => {
          const answer = await actor.publish(
            acme,
            publishedReport({ version: crypto.randomBytes(12).toString('hex'), ...fields }),
          );
          assert.equal(answer.status, 200, JSON.stringify(answer.body));
        };
        await publish(alice, REPORTS[0]);
        for (const fields of REPORTS.slice(1)) await publish(octocat, fields);

        const web = createOrganizationData({ log: () => {} });
        const throughGateway = async person => {
          const call = await gatewayCall(side, person);
          const place = { org: acme.id, name: 'Acme', reader: person.githubId };
          return served(t, () => web.of({ ...place, call, isOpen: () => true }));
        };
        const entrances = [
          await served(t, () => alices.openOrganization()),
          await served(t, () => octocats.openOrganization()),
          await throughGateway(ALICE_GITHUB),
          await throughGateway(OCTOCAT),
        ];
        const sameForAll = async () => {
          const said = [];
          for (const question of QUESTIONS) {
            const [first, ...others] = await Promise.all(entrances.map(ask => ask(...question)));
            for (const other of others) assert.equal(other, first, JSON.stringify(question));
            said.push(first);
          }
          return JSON.parse(said[1]);
        };

        const { events: before } = await side.counts();
        const overview = await sameForAll();
        assert.deepEqual(
          [overview.workspaces, overview.reports, overview.findings, overview.riskScore],
          [3, 3, 3, 13],
        );
        // One of the three has no evidence, and one is a false positive.
        assert.deepEqual([overview.evidenceCoverage, overview.falsePositiveRate], [67, 33]);
        await sameForAll();
        assert.equal((await side.counts()).events, before, 'looking writes no event');

        await publish(alice, {
          ...REPORTS[0],
          findings: [finding('AR-009', { severity: 'HIGH' })],
        });
        await octocat.ask('delete_report', { p_org: acme.id, p_id: 'r-10' });
        const later = await sameForAll();
        assert.deepEqual(
          [later.workspaces, later.reports, later.findings, later.riskScore],
          [2, 2, 2, 9],
        );

        // A member who is removed: neither entrance shows the numbers it still keeps for others.
        await alice.ask('remove_member', {
          p_org: acme.id,
          p_github_id: Number(OCTOCAT.githubId),
        });
        const call = await gatewayCall(side, OCTOCAT);
        const place = { org: acme.id, name: 'Acme', reader: OCTOCAT.githubId, isOpen: () => true };
        await assert.rejects(web.of({ ...place, call }).metricFacts(), { status: 503 });
        await assert.rejects(call('metric_reports', { p_org: acme.id }), { code: 'not_member' });
        await assert.rejects(octocats.openOrganization().metricFacts(), { code: 'not_member' });
        assert.equal(octocats.openOrganization(), null);
      },
    );
});

describe('Feature: a large organization loads in reasonable time', () => {
  it('Scenario: Given 20,000 findings in 40 reports, when Metrics loads, then its numbers are there within seconds, and again at once', async t => {
    const here = await workingInAcme(t);
    const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
    for (let n = 0; n < 40; n++)
      here.project.publish(ALICE_GITHUB, here.acme, {
        id: `report-${n}`,
        workspace: `repository-${n % 20}`,
        findings: Array.from({ length: 500 }, (_, i) =>
          finding(`AR-${i}`, { severity: severities[i % 4], rule: `rule-${i % 25}` }),
        ),
      });
    const ask = await served(t, () => here.shared.openOrganization());
    const dashboard = JSON.parse(await ask('/api/dashboards'))[0];
    const load = async () => {
      const started = performance.now();
      const answers = await Promise.all([
        ask('/api/metrics/overview'),
        ...dashboard.widgets.map(widget => ask('/api/metrics/query', widget)),
      ]);
      return { ms: performance.now() - started, overview: JSON.parse(answers[0]) };
    };
    const first = await load();
    assert.deepEqual([first.overview.findings, first.overview.workspaces], [20_000, 20]);
    assert.equal(here.callsOf('threatlint_metric_facts').length, 4, '5,000 findings an answer');
    const second = await load();
    t.diagnostic(`first ${Math.round(first.ms)} ms, again ${Math.round(second.ms)} ms`);
    assert.ok(first.ms < 10_000, `${first.ms} ms`);
    assert.ok(second.ms < 5_000, `${second.ms} ms`);
    assert.equal(here.callsOf('threatlint_metric_facts').length, 4, 'nothing was read again');
  });
});
