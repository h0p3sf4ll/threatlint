'use strict';

/*
 * The Issue-management tracker adapter conformance suite: every adapter in web/lib/trackers/registry.cjs
 * that has operations must pass the same contract checks, run against the adapter itself through
 * transport.contextFor and a recording fake fetch, before any facade function is switched to it.
 * Nothing reaches a network.
 *
 * The contract proven here: requests go only to hosts the adapter's static policy allows (and that no
 * other credential family's policy allows), with the adapter's own Authorization; stored rows and save
 * input outside the scope and host rules are refused; a row outside the connection's scope is refused
 * with an HttpError and returns no issues; normalized tickets have the shared shape with clipped,
 * control-free text (ticket text stays untrusted data); reviewReference is the golden closure proof.
 * Facade behaviour (identity re-check, create retry safety, onCreated order, closure readback) is
 * specified in tracker-adapters-characterization.test.cjs, not here.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { HttpError } = require('../lib/http.cjs');
const registry = require('../lib/trackers/registry.cjs');
const { contextFor } = require('../lib/trackers/transport.cjs');
const { recorder } = require('./helpers/fetch-recorder.cjs');
const { MANAGED, NOT_LOGINS } = require('./helpers/github-logins.cjs');

const FAMILY_SAMPLES = {
  atlassian: 'https://example.atlassian.net/rest/api/3/myself',
  github: 'https://api.github.com/user',
  azure: 'https://dev.azure.com/example/_apis/projects',
  gitlab: 'https://gitlab.com/api/v4/user',
  bitbucket: 'https://api.bitbucket.org/2.0/user',
  defectdojo: 'https://defectdojo.example.test/api/v2/findings/',
};
/**
 * The connections every other family's policy is asked with: none, as a cloud row is, and the self-hosted
 * DefectDojo one, so a policy that reads its row is asked about another family's server too.
 */
const DOJO_CONNECTION = Object.freeze({ baseUrl: 'https://defectdojo.example.test' });
const FOREIGN_CONNECTIONS = Object.freeze([undefined, DOJO_CONNECTION]);
/** Minted credentials stand in for Microsoft Entra and the GitHub App: nothing signs in. */
const AUTH = Object.freeze({
  mintEntra: async row => ({ token: `entra-for-${row.username}` }),
  mintInstallation: async row => ({ token: `installation-for-${row.appId}` }),
});
/** A context on the recording fetch; a custom host is looked up first, here a public address. */
const context = (adapter, connection, fetchImpl) =>
  contextFor(adapter, connection, {
    fetchImpl,
    auth: AUTH,
    lookup: async () => [{ address: '140.82.112.4', family: 4 }],
  });
const basic = value => `Basic ${Buffer.from(value).toString('base64')}`;
const CONTROL = String.fromCharCode(7);

function json(value, init) {
  return Response.json(value, init);
}

const jiraRow = (key, overrides = {}) => ({
  key,
  fields: {
    summary: 'A finding',
    issuetype: { name: 'Security finding', id: '10042' },
    status: { name: 'Open', statusCategory: { key: 'new' } },
    ...overrides,
  },
});

const githubRow = (number, overrides = {}) => ({
  number: Number(number),
  title: 'A finding',
  state: 'open',
  repository_url: 'https://api.github.com/repos/example/app',
  body: 'Untrusted issue body',
  ...overrides,
});

const azureRow = (id, type = 'Security finding', overrides = {}) => ({
  id: Number(id),
  rev: 3,
  fields: {
    'System.TeamProject': 'Application',
    'System.Title': 'A finding',
    'System.State': 'New',
    'System.WorkItemType': type,
    ...overrides,
  },
});
const dojoRow = (id, overrides = {}) => ({
  id: Number(String(id).replace('DOJO-', '')),
  test: 42,
  title: 'A finding',
  active: true,
  severity: 'High',
  description: 'Untrusted finding description',
  ...overrides,
});
const range = (from, to) => Array.from({ length: to - from + 1 }, (_, index) => from + index);

/** One fixture per ticket adapter. Values are synthetic. A page is an answer body or a Response factory. */
const TICKET_FIXTURES = {
  jira: {
    connection: {
      id: 'c-jira',
      provider: 'jira',
      kind: 'tracker',
      name: 'Jira',
      baseUrl: 'https://example.atlassian.net',
      username: 'qa@example.test',
      project: 'SEC',
      issueType: 'Security finding',
      closeTransitionId: '31',
      token: 'jira-token',
    },
    authorization: basic('qa@example.test:jira-token'),
    extraHeaders: {},
    probeUrl: 'https://example.atlassian.net/rest/api/3/project/SEC',
    save: { baseUrl: 'https://example.atlassian.net', project: 'SEC', closeTransitionId: '' },
    saveRefusals: [
      [{ baseUrl: 'https://evil.example' }, /Jira Cloud site origin/],
      [{ baseUrl: 'http://example.atlassian.net' }, /Jira Cloud site origin/],
      [{ baseUrl: 'https://example.atlassian.net:8443' }, /Jira Cloud site origin/],
      [{ baseUrl: 'not a url' }, /Jira Cloud HTTPS site URL/],
      [{ project: 'sec' }, /Jira project key/],
      [{ closeTransitionId: 'x' }, /numeric Jira close transition/],
    ],
    storedRefusals: [
      { baseUrl: 'https://evil.example' },
      { baseUrl: 'https://example.atlassian.net/' },
      { baseUrl: 7 },
      { project: 'SEC|.*' },
    ],
    goodId: 'SEC-4',
    badIds: ['0', '-1', '1e3', '', 'OTHER-4', 'SEC-0', 'sec-4'],
    row: id => jiraRow(id),
    rowUrl: 'https://example.atlassian.net/browse/SEC-4',
    clipRow: (id, title, body) =>
      jiraRow(id, {
        summary: title,
        description: { type: 'doc', content: [{ type: 'text', text: body }] },
      }),
    foreignRow: () => jiraRow('OTHER-4'),
    createdResponse: { key: 'SEC-4' },
    reviewReference: 'https://example.atlassian.net/browse/SEC-4',
    selected: { state: 'all', issueType: 'Security finding' },
    firstPosition: null,
    pages: [
      { issues: [jiraRow('SEC-1')], isLast: false, nextPageToken: 'token-2' },
      { issues: [jiraRow('SEC-2')], isLast: true },
    ],
    outOfScopePage: {
      issues: [jiraRow('SEC-3', { issuetype: { name: 'Epic', id: '1' } })],
      isLast: true,
    },
    closeAnswer: (url, options) =>
      options.method === 'GET'
        ? json({ transitions: [{ id: '31', to: { statusCategory: { key: 'done' } } }] })
        : new Response(null, { status: 204 }),
  },
  'github-issues': {
    connection: {
      id: 'c-github',
      provider: 'github-issues',
      kind: 'tracker',
      name: 'Issues',
      repository: 'example/app',
      token: 'github-token',
    },
    authorization: 'Bearer github-token',
    extraHeaders: { 'X-GitHub-Api-Version': '2022-11-28' },
    probeUrl: 'https://api.github.com/repos/example/app',
    save: { repository: 'example/app' },
    saveRefusals: [
      [{ repository: '../escape' }, /owner\/repository/],
      [{ repository: 'example/app/extra' }, /owner\/repository/],
      [{ repository: 'https://evil.example/x' }, /owner\/repository/],
    ],
    storedRefusals: [
      { repository: 'example/app/extra' },
      { repository: 'evil.example/x/y' },
      { repository: undefined },
    ],
    goodId: '7',
    badIds: ['0', '-1', '1e3', '', 'SEC-4', '007', '1'.repeat(16)],
    row: id => githubRow(id),
    rowUrl: 'https://github.com/example/app/issues/7',
    clipRow: (id, title, body) => githubRow(id, { title, body }),
    foreignRow: () => githubRow('7', { repository_url: 'https://api.github.com/repos/other/app' }),
    createdResponse: { number: 7 },
    reviewReference: 'example/app#7',
    selected: { state: 'all' },
    firstPosition: null,
    pages: [
      () =>
        json([githubRow('1')], {
          headers: { link: '<https://api.github.com/repositories/1/issues?page=2>; rel="next"' },
        }),
      [githubRow('2')],
    ],
    outOfScopePage: [githubRow('3', { repository_url: 'https://api.github.com/repos/other/app' })],
    closeAnswer: () => json({}),
  },
  'azure-boards': {
    connection: {
      id: 'c-azure',
      provider: 'azure-boards',
      kind: 'tracker',
      name: 'Azure',
      organization: 'example',
      project: 'Application',
      issueType: 'Security finding',
      closeState: 'Closed',
      token: 'azure-token',
    },
    authorization: basic(':azure-token'),
    extraHeaders: {},
    probeUrl: 'https://dev.azure.com/example/_apis/projects/Application?api-version=7.1',
    save: { organization: 'example', project: 'Application', issueType: '', closeState: '' },
    // The organization slug rule is the facade's, shared by every provider with an organization.
    saveRefusals: [],
    storedRefusals: [
      { organization: 'evil.example' },
      { organization: 'example/x' },
      { organization: undefined },
    ],
    goodId: '9',
    badIds: ['0', '-1', '1e3', '', 'SEC-4', '007', 'ADO-9'],
    row: id => azureRow(id),
    rowUrl: 'https://dev.azure.com/example/Application/_workitems/edit/9',
    clipRow: (id, title, body) =>
      azureRow(id, 'Security finding', { 'System.Title': title, 'System.Description': body }),
    foreignRow: () => azureRow('9', 'Security finding', { 'System.TeamProject': 'Other' }),
    createdResponse: { id: 9 },
    reviewReference: 'example/Application#9',
    selected: { state: 'all', issueType: 'Security finding' },
    firstPosition: null,
    pages: [
      { workItems: range(1, 101).map(id => ({ id })) },
      { value: range(1, 100).map(id => azureRow(id)) },
      { workItems: [{ id: 101 }] },
      { value: [azureRow(101)] },
    ],
    outOfScopePage: url =>
      url.includes('/wiql')
        ? json({ workItems: [{ id: 3 }] })
        : json({ value: [azureRow(3, 'Epic')] }),
    closeAnswer: () => json({}),
  },
  defectdojo: {
    connection: {
      id: 'c-dojo',
      provider: 'defectdojo',
      kind: 'tracker',
      name: 'DefectDojo',
      baseUrl: 'https://defectdojo.example.test',
      test: '42',
      token: 'dojo-token',
    },
    authorization: 'Token dojo-token',
    extraHeaders: {},
    probeUrl: 'https://defectdojo.example.test/api/v2/tests/42/',
    save: { baseUrl: 'https://defectdojo.example.test', test: '42' },
    saveRefusals: [
      [{ baseUrl: 'http://defectdojo.example.test' }, /HTTPS DefectDojo URL/],
      [{ baseUrl: 'https://user:pass@defectdojo.example.test' }, /HTTPS DefectDojo URL/],
      [{ baseUrl: 'https://example.atlassian.net' }, /HTTPS DefectDojo URL/],
      [{ baseUrl: 'https://api.github.com.' }, /HTTPS DefectDojo URL/],
      [{ baseUrl: 'https://127.0.0.1' }, /not a loopback, link-local or unspecified/],
      [{ baseUrl: 'https://[::1]' }, /not a loopback, link-local or unspecified/],
      [{ baseUrl: 'https://169.254.169.254' }, /not a loopback, link-local or unspecified/],
      [{ baseUrl: 'not a url' }, /Enter the HTTPS DefectDojo URL/],
      [{ test: 'x' }, /numeric DefectDojo test ID/],
    ],
    storedRefusals: [
      { baseUrl: 'https://evil.example/' },
      { baseUrl: 'http://defectdojo.example.test' },
      { baseUrl: 7 },
      { test: '42/../1' },
      { test: undefined },
    ],
    goodId: 'DOJO-12',
    badIds: ['0', '-1', '1e3', '', 'SEC-4', '007', 'DOJO-0', 'DOJO-12x'],
    row: id => dojoRow(id),
    rowUrl: 'https://defectdojo.example.test/finding/12',
    clipRow: (id, title, body) => dojoRow(id, { title, description: body }),
    foreignRow: () => dojoRow('DOJO-12', { test: 43 }),
    createdResponse: { id: 12 },
    reviewReference: 'https://defectdojo.example.test/finding/12',
    selected: { state: 'all' },
    firstPosition: null,
    pages: [
      {
        next: 'https://defectdojo.example.test/api/v2/findings/?offset=1',
        results: [dojoRow(1)],
      },
      { next: null, results: [dojoRow(2)] },
    ],
    outOfScopePage: { next: null, results: [dojoRow(3, { test: { id: 43 } })] },
    closeAnswer: () => json({}),
  },
};

function otherFamilies(adapter) {
  return Object.values(registry.ADAPTERS).filter(
    item => item.hosts.family !== adapter.hosts.family,
  );
}
function assertOwnRequests(adapter, fixture, calls) {
  assert.ok(calls.length > 0);
  for (const call of calls) {
    const url = new URL(call.url);
    assert.equal(adapter.hosts.allows(url, fixture.connection), true, call.url);
    for (const other of otherFamilies(adapter))
      for (const connection of FOREIGN_CONNECTIONS)
        assert.equal(other.hosts.allows(url, connection), false, `${other.id} accepts ${call.url}`);
    assert.equal(call.options.headers.Authorization, fixture.authorization, call.url);
    assert.equal(call.options.redirect, 'error');
  }
}

/** The fixture row passes checkStored and each fixture.storedRefusals change is refused with 400. */
function assertStoredRefusals(adapter, connection, fixture) {
  adapter.checkStored(connection);
  for (const change of fixture.storedRefusals)
    assert.throws(
      () => adapter.checkStored({ ...connection, ...change }),
      error => error instanceof HttpError && error.status === 400,
      JSON.stringify(change),
    );
}

/** reviewReference for fixture.goodId equals the golden closure proof and never holds undefined. */
function assertReviewReference(adapter, connection, fixture) {
  const reference = adapter.reviewReference(connection, fixture.goodId);
  assert.equal(reference, fixture.reviewReference);
  assert.equal(reference.includes('undefined'), false);
}

describe('Feature: Every adapter with operations has a conformance fixture', () => {
  it('Scenario: Given the registry, when adapters with ticket operations are listed, then each ticket adapter has a ticket fixture and each pull-only one a pull-only fixture', () => {
    const ids = predicate =>
      Object.values(registry.ADAPTERS)
        .filter(adapter => adapter.operations.includes('getIssue') && predicate(adapter))
        .map(adapter => adapter.id)
        .sort();
    assert.deepEqual(
      ids(adapter => !adapter.refusals),
      Object.keys(TICKET_FIXTURES).sort(),
    );
    assert.deepEqual(
      ids(adapter => !!adapter.refusals),
      Object.keys(PULL_ONLY_FIXTURES).sort(),
    );
    assert.deepEqual(
      Object.values(registry.ADAPTERS)
        .filter(adapter => !adapter.operations.includes('getIssue'))
        .map(adapter => adapter.id)
        .sort(),
      [...new Set(Object.entries(PROBE_FIXTURES).map(([name, item]) => item.id || name))].sort(),
    );
  });
});

for (const [id, fixture] of Object.entries(TICKET_FIXTURES)) {
  const adapter = registry.ADAPTERS[id];
  const connection = fixture.connection;

  describe(`Feature: Tracker adapter conformance for ${id}`, () => {
    it('Scenario: Given the adapter, when its operations are listed, then it supports every ticket operation and has no refusals', () => {
      assert.deepEqual([...adapter.operations].sort(), [
        'closeIssue',
        'createIssue',
        'externalId',
        'getIssue',
        'pullFilters',
        'pullIssues',
        'reviewReference',
        'testConnection',
      ]);
      assert.equal(adapter.refusals, undefined);
    });

    it('Scenario: Given the fixture connection, when the probe runs through its context, then one GET reaches its own host with its own Authorization and extra headers', async () => {
      const { fetchImpl, calls } = recorder(() => json({}));
      await context(adapter, connection, fetchImpl).request(adapter.probeSuffix(connection));
      assert.deepEqual(
        calls.map(call => call.url),
        [fixture.probeUrl],
      );
      assertOwnRequests(adapter, fixture, calls);
      for (const [name, value] of Object.entries(fixture.extraHeaders))
        assert.equal(calls[0].options.headers[name], value);
      assert.equal(await adapter.authorization(connection, AUTH), fixture.authorization);
    });

    it('Scenario: Given every request the adapter builds for a ticket, when the URLs are checked, then each is inside its own host policy and outside every other family', () => {
      const urls = [
        adapter.url(connection, adapter.probeSuffix(connection)),
        adapter.url(connection, adapter.issueSuffix(connection, fixture.goodId)),
        adapter.url(connection, adapter.createRequest(connection, 'T', 'B').suffix),
      ];
      for (const url of urls) {
        assert.equal(adapter.hosts.allows(new URL(url), connection), true, url);
        for (const other of otherFamilies(adapter))
          for (const foreign of FOREIGN_CONNECTIONS)
            assert.equal(other.hosts.allows(new URL(url), foreign), false, url);
      }
      for (const [family, sample] of Object.entries(FAMILY_SAMPLES))
        assert.equal(
          adapter.hosts.allows(new URL(sample), connection),
          family === adapter.hosts.family,
        );
    });

    it('Scenario: Given the fixture row and a stored row changed outside the scope and host rules, when checkStored runs, then the fixture passes and each change is refused with 400', () => {
      assertStoredRefusals(adapter, connection, fixture);
    });

    it('Scenario: Given save input outside the scope and host rules, when validate runs, then it is refused with the save message', () => {
      adapter.validate({ ...fixture.save });
      for (const [change, message] of fixture.saveRefusals)
        assert.throws(
          () => adapter.validate({ ...fixture.save, ...change }),
          error =>
            error instanceof HttpError && error.status === 400 && message.test(error.message),
          JSON.stringify(change),
        );
    });

    it('Scenario: Given ids that are zero, negative, exponent, empty or from another scope, when externalId runs, then each is refused and the good id passes', () => {
      assert.equal(adapter.externalId(connection, fixture.goodId), fixture.goodId);
      for (const value of fixture.badIds)
        assert.throws(
          () => adapter.externalId(connection, value),
          error => error instanceof HttpError && error.status === 400,
          JSON.stringify(value),
        );
    });

    it('Scenario: Given a valid row with oversized text and control characters, when normalize runs, then the ticket has the shared shape with clipped, control-free text and a URL built from the saved scope', () => {
      const issue = adapter.normalize(
        connection,
        fixture.clipRow(
          fixture.goodId,
          'T' + CONTROL + 'x'.repeat(400),
          'B' + CONTROL + 'y'.repeat(200_000),
        ),
      );
      for (const key of ['externalId', 'title', 'state', 'closed', 'url', 'body', 'severity'])
        assert.ok(Object.hasOwn(issue, key), key);
      assert.equal(issue.externalId, fixture.goodId);
      assert.equal(issue.url, fixture.rowUrl);
      assert.ok(issue.title.length <= 300);
      assert.ok(issue.body.length <= 100_000);
      assert.equal(issue.title.includes(CONTROL), false);
      assert.equal(issue.body.includes(CONTROL), false);
      assert.equal(typeof issue.closed, 'boolean');
      assert.throws(() => adapter.normalize(connection, null), { status: 502 });
    });

    it('Scenario: Given a row outside the connection scope, when normalize runs, then it is refused with an HttpError', () => {
      assert.throws(
        () => adapter.normalize(connection, fixture.foreignRow()),
        error => error instanceof HttpError,
      );
    });

    it('Scenario: Given a create answer, when createdId runs, then the id it returns passes externalId', () => {
      assert.equal(
        adapter.externalId(connection, adapter.createdId(fixture.createdResponse)),
        fixture.goodId,
      );
    });

    it('Scenario: Given a first page and a next page, when pullPage runs twice, then each page has at most 100 issues, the position advances and every request stays on its own host', async () => {
      const pages = [...fixture.pages];
      const { fetchImpl, calls } = recorder(() => {
        const next = pages.shift();
        return typeof next === 'function' ? next() : json(next);
      });
      const ctx = context(adapter, connection, fetchImpl);
      const first = await adapter.pullPage(ctx, connection, {
        selected: fixture.selected,
        position: fixture.firstPosition,
      });
      assert.ok(first.issues.length > 0 && first.issues.length <= 100);
      assert.notEqual(first.nextPosition, null);
      assert.deepEqual(first.filters, fixture.selected);
      const second = await adapter.pullPage(ctx, connection, {
        selected: fixture.selected,
        position: first.nextPosition,
      });
      assert.ok(second.issues.length <= 100);
      assert.equal(second.nextPosition, null);
      assertOwnRequests(adapter, fixture, calls);
    });

    it('Scenario: Given a page holding a row outside the selected scope, when pullPage runs, then it throws an HttpError and returns no issues', async () => {
      const { fetchImpl } = recorder((url, options) =>
        typeof fixture.outOfScopePage === 'function'
          ? fixture.outOfScopePage(url, options)
          : json(fixture.outOfScopePage),
      );
      await assert.rejects(
        adapter.pullPage(context(adapter, connection, fetchImpl), connection, {
          selected: fixture.selected,
          position: fixture.firstPosition,
        }),
        error => error instanceof HttpError,
      );
    });

    it('Scenario: Given an open ticket, when close runs through its context, then every mutation stays on its own host with its own Authorization', async () => {
      const { fetchImpl, calls } = recorder(fixture.closeAnswer);
      const before = adapter.normalize(connection, fixture.row(fixture.goodId));
      await adapter.close(
        context(adapter, connection, fetchImpl),
        connection,
        fixture.goodId,
        'Review evidence',
        before,
      );
      assertOwnRequests(adapter, fixture, calls);
    });

    it('Scenario: Given the fixture, when reviewReference runs, then it equals the golden closure proof and never contains undefined', () => {
      assertReviewReference(adapter, connection, fixture);
    });
  });
}

const SYS_ID = 'a'.repeat(32);
const INSTANCE = 'https://example.service-now.com';
const avitRow = (overrides = {}) => ({
  id: SYS_ID,
  number: 'AVIT0000001',
  url: INSTANCE + '/nav_to.do?uri=sn_vul_app_vulnerable_item.do%3Fsys_id%3D' + SYS_ID,
  title: 'Fixture finding',
  state: 'Open',
  riskRating: 'High',
  ...overrides,
});

/** One fixture per pull-only adapter. Values are synthetic. */
const PULL_ONLY_FIXTURES = {
  'servicenow-avit': {
    connection: {
      id: 'servicenow-avit-fixture',
      provider: 'servicenow-avit',
      kind: 'tracker',
      credentialSource: 'servicenow-settings',
      instance: INSTANCE,
    },
    refusals: {
      getIssue: 'Use Pull issues to refresh ServiceNow AVIT records',
      testConnection: 'Check the current profile’s ServiceNow connection in Settings',
      createIssue: 'ServiceNow AVR is a read-only issue source; use the dedicated AVIT workflow',
      closeIssue: 'Use the dedicated AVIT review workflow to update ServiceNow',
    },
    row: avitRow,
    goodId: 'AVIT0000001',
    reviewReference: INSTANCE + '#AVIT0000001',
    badRows: [
      avitRow({ number: 'INC0000001' }),
      avitRow({ id: 'not-a-sys-id' }),
      avitRow({ url: 'https://evil.example/nav_to.do' }),
      avitRow({ url: INSTANCE + '/nav_to.do?uri=sn_vul_app_vulnerable_item.do?sys_id=' + SYS_ID }),
      null,
    ],
  },
};

for (const [id, fixture] of Object.entries(PULL_ONLY_FIXTURES)) {
  const adapter = registry.ADAPTERS[id];
  const connection = fixture.connection;
  const page = items => async () => ({ items, nextOffset: null });

  describe(`Feature: Pull-only adapter conformance for ${id}`, () => {
    it('Scenario: Given the adapter, when its refusals are read, then reads, probes, creates and closes are refused with the exact 409 messages', () => {
      assert.equal(adapter.descriptor.pullOnly, true);
      assert.deepEqual({ ...adapter.refusals }, fixture.refusals);
      for (const operation of Object.keys(fixture.refusals))
        assert.throws(() => registry.adapterFor(connection, operation), {
          status: 409,
          message: fixture.refusals[operation],
        });
    });

    it('Scenario: Given the adapter, when its host policy is asked about any family sample, then it allows nothing through the tracker transport', () => {
      for (const sample of [...Object.values(FAMILY_SAMPLES), INSTANCE + '/api/now/table'])
        for (const foreign of FOREIGN_CONNECTIONS)
          assert.equal(adapter.hosts.allows(new URL(sample), foreign), false, sample);
    });

    it('Scenario: Given a page source, when pullPage runs, then the rows are normalized, the cursor is kept and no request goes through the tracker transport', async () => {
      const { fetchImpl, calls } = recorder(() => json({}));
      const seen = [];
      const result = await adapter.pullPage(context(adapter, connection, fetchImpl), connection, {
        filters: {},
        position: null,
        serviceNowPage: async (selected, input) => {
          seen.push(input.offset);
          return { items: [fixture.row()], nextOffset: 100 };
        },
      });
      assert.deepEqual(seen, [0]);
      assert.equal(result.issues.length, 1);
      assert.equal(result.issues[0].externalId, fixture.goodId);
      assert.equal(result.nextPosition, 100);
      assert.equal(calls.length, 0);
    });

    it('Scenario: Given no page source, a bad cursor or an invalid page, when pullPage runs, then each is refused', async () => {
      const ctx = context(adapter, connection, async () => json({}));
      const run = options =>
        adapter.pullPage(ctx, connection, { filters: {}, position: null, ...options });
      await assert.rejects(run({}), { status: 503 });
      await assert.rejects(run({ position: -1, serviceNowPage: page([]) }), {
        message: 'Invalid ServiceNow issue cursor',
      });
      await assert.rejects(run({ serviceNowPage: async () => ({ items: [], nextOffset: 0 }) }), {
        status: 502,
        message: 'ServiceNow returned an invalid issue page',
      });
      await assert.rejects(run({ serviceNowPage: page(Array(101).fill(fixture.row())) }), {
        status: 502,
      });
    });

    it('Scenario: Given rows with a foreign identity or destination, when normalize runs, then each is refused with 502; a valid row has the shared shape with clipped, control-free text', () => {
      for (const row of fixture.badRows)
        assert.throws(
          () => adapter.normalize(connection, row),
          { status: 502 },
          JSON.stringify(row),
        );
      const issue = adapter.normalize(
        connection,
        fixture.row({ title: 'T' + CONTROL + 'x'.repeat(400) }),
      );
      for (const key of ['externalId', 'title', 'state', 'closed', 'url', 'body', 'severity'])
        assert.ok(Object.hasOwn(issue, key), key);
      assert.ok(issue.title.length <= 300);
      assert.equal(issue.title.includes(CONTROL), false);
    });

    it('Scenario: Given the fixture, when reviewReference runs, then it equals the golden closure proof and never contains undefined', () => {
      assertReviewReference(adapter, connection, fixture);
    });
  });
}

/** One fixture per source-control probe entry. Values are synthetic. */
const PROBE_FIXTURES = {
  github: {
    connection: {
      id: 'c-github-scm',
      provider: 'github',
      kind: 'scm',
      name: 'GitHub source',
      organization: '',
      token: 'github-scm-token',
    },
    authorization: 'Bearer github-scm-token',
    extraHeaders: { 'X-GitHub-Api-Version': '2022-11-28' },
    probeUrl: 'https://api.github.com/user',
    storedRefusals: [],
  },
  'github-enterprise-cloud': {
    connection: {
      id: 'c-ghec',
      provider: 'github-enterprise-cloud',
      kind: 'scm',
      name: 'GHE.com source',
      baseUrl: 'https://api.example.ghe.com',
      organization: 'example',
      token: 'ghec-token',
    },
    authorization: 'Bearer ghec-token',
    extraHeaders: { 'X-GitHub-Api-Version': '2022-11-28' },
    probeUrl: 'https://api.example.ghe.com/user',
    storedRefusals: [
      { baseUrl: 'https://example.ghe.com' },
      { baseUrl: 'https://api.evil.example' },
    ],
    saveRefusals: [[{ baseUrl: 'https://evil.example' }, /GHE\.com address/]],
  },
  'github-enterprise-server': {
    connection: {
      id: 'c-ghes',
      provider: 'github-enterprise-server',
      kind: 'scm',
      name: 'Server source',
      baseUrl: 'https://git.example.com/api/v3',
      organization: '',
      token: 'ghes-token',
    },
    authorization: 'Bearer ghes-token',
    extraHeaders: { 'X-GitHub-Api-Version': '2022-11-28' },
    probeUrl: 'https://git.example.com/api/v3/user',
    storedRefusals: [
      { baseUrl: 'http://git.example.com/api/v3' },
      { baseUrl: 'https://git.example.com:8443/api/v3' },
      { baseUrl: undefined },
    ],
    saveRefusals: [
      [{ baseUrl: 'http://git.example.com' }, /GitHub Enterprise Server address/],
      [{ baseUrl: 'https://api.github.com' }, /GitHub Enterprise Server address/],
    ],
  },
  'github-app': {
    connection: {
      id: 'c-app',
      provider: 'github-app',
      kind: 'scm',
      name: 'App source',
      appId: '12345',
      installationId: '678',
      baseUrl: '',
      privateKey: 'never sent',
    },
    authorization: 'Bearer installation-for-12345',
    extraHeaders: { 'X-GitHub-Api-Version': '2022-11-28' },
    probeUrl: 'https://api.github.com/installation/repositories?per_page=1',
    storedRefusals: [{ appId: 'app id' }, { installationId: '0' }, { appId: undefined }],
    saveRefusals: [],
  },
  'azure-devops': {
    connection: {
      id: 'c-azure-scm',
      provider: 'azure-devops',
      kind: 'scm',
      name: 'Azure source',
      organization: 'example',
      signIn: 'pat',
      token: 'azure-scm-token',
    },
    authorization: basic(':azure-scm-token'),
    extraHeaders: {},
    probeUrl: 'https://dev.azure.com/example/_apis/projects?$top=1&api-version=7.1',
    storedRefusals: [
      { organization: 'evil.example' },
      { organization: undefined },
      { signIn: 'device-code' },
    ],
    saveRefusals: [],
  },
  'azure-devops (Microsoft Entra)': {
    id: 'azure-devops',
    connection: {
      id: 'c-azure-entra',
      provider: 'azure-devops',
      kind: 'scm',
      name: 'Azure source (Entra)',
      organization: 'example',
      signIn: 'entra-password',
      username: 'svc@example.com',
      tenantId: 'example.com',
      clientId: '00000000-0000-4000-8000-000000000001',
      password: 'never sent',
    },
    authorization: 'Bearer entra-for-svc@example.com',
    extraHeaders: {},
    probeUrl: 'https://dev.azure.com/example/_apis/projects?$top=1&api-version=7.1',
    storedRefusals: [],
    saveRefusals: [],
  },
  gitlab: {
    connection: {
      id: 'c-gitlab',
      provider: 'gitlab',
      kind: 'scm',
      name: 'GitLab source',
      baseUrl: '',
      organization: 'group/sub',
      token: 'gitlab-token',
    },
    authorization: 'Bearer gitlab-token',
    extraHeaders: {},
    probeUrl: 'https://gitlab.com/api/v4/groups/group%2Fsub',
    storedRefusals: [{ baseUrl: 'http://gitlab.example.com' }, { organization: '../x' }],
    saveRefusals: [[{ baseUrl: 'https://gitlab.com:8443' }, /GitLab|address/]],
  },
  'gitlab (Self-Managed)': {
    id: 'gitlab',
    connection: {
      id: 'c-gitlab-server',
      provider: 'gitlab',
      kind: 'scm',
      name: 'GitLab server',
      baseUrl: 'https://gitlab.example.com',
      organization: '',
      token: 'gitlab-server-token',
    },
    authorization: 'Bearer gitlab-server-token',
    extraHeaders: {},
    probeUrl: 'https://gitlab.example.com/api/v4/user',
    storedRefusals: [],
    saveRefusals: [],
  },
  bitbucket: {
    connection: {
      id: 'c-bitbucket',
      provider: 'bitbucket',
      kind: 'scm',
      name: 'Bitbucket source',
      organization: 'workspace',
      email: 'dev@example.com',
      token: 'bitbucket-token',
    },
    authorization: basic('dev@example.com:bitbucket-token'),
    extraHeaders: {},
    probeUrl: 'https://api.bitbucket.org/2.0/repositories/workspace?pagelen=1',
    storedRefusals: [{ organization: 'work/space' }, { organization: undefined }],
    saveRefusals: [],
  },
  'bitbucket-server': {
    connection: {
      id: 'c-bitbucket-server',
      provider: 'bitbucket-server',
      kind: 'scm',
      name: 'Bitbucket Data Center',
      baseUrl: 'https://bitbucket.example.com',
      token: 'bitbucket-server-token',
    },
    authorization: 'Bearer bitbucket-server-token',
    extraHeaders: {},
    probeUrl: 'https://bitbucket.example.com/rest/api/1.0/repos?limit=1',
    storedRefusals: [{ baseUrl: 'http://bitbucket.example.com' }, { baseUrl: undefined }],
    saveRefusals: [[{ baseUrl: 'not a url' }, /address|URL/]],
  },
};

for (const [name, fixture] of Object.entries(PROBE_FIXTURES)) {
  const adapter = registry.ADAPTERS[fixture.id || name];
  const connection = fixture.connection;

  describe(`Feature: Source-control probe conformance for ${name}`, () => {
    it('Scenario: Given the probe entry, when a ticket operation is asked for, then it is refused with Choose a supported issue source and only testConnection is listed', () => {
      assert.deepEqual([...adapter.operations], ['testConnection']);
      for (const operation of [
        'getIssue',
        'createIssue',
        'closeIssue',
        'pullIssues',
        'pullFilters',
        'externalId',
        'reviewReference',
      ])
        assert.throws(() => registry.adapterFor(connection, operation), {
          status: 400,
          message: 'Choose a supported issue source',
        });
    });

    it('Scenario: Given the fixture connection, when the probe runs through its context, then one GET reaches its own host with its own Authorization and extra headers', async () => {
      const { fetchImpl, calls } = recorder(() => json({}));
      const probe = registry.adapterFor(connection, 'testConnection');
      await context(probe, connection, fetchImpl).request(probe.probeSuffix(connection));
      assert.deepEqual(
        calls.map(call => call.url),
        [fixture.probeUrl],
      );
      assertOwnRequests(adapter, fixture, calls);
      assert.equal(
        JSON.stringify(Object.keys(calls[0].options.headers)),
        JSON.stringify([
          'Accept',
          'User-Agent',
          'Authorization',
          ...Object.keys(fixture.extraHeaders),
        ]),
      );
    });

    it('Scenario: Given a stored row changed outside the scope rules, when checkStored runs, then each change is refused with 400', () => {
      assertStoredRefusals(adapter, connection, fixture);
    });

    it('Scenario: Given save input outside the scope and host rules, when validate runs, then it is refused with the save message', () => {
      for (const [change, message] of fixture.saveRefusals || [])
        assert.throws(
          () => adapter.validate({ ...connection, ...change }),
          error =>
            error instanceof HttpError && error.status === 400 && message.test(error.message),
          JSON.stringify(change),
        );
    });
  });
}

describe('Feature: Issue management accepts company-managed GitHub accounts', () => {
  const {
    validateConnection,
    testConnection,
    getIssue,
    createIssue,
    pullIssues,
  } = require('../lib/issue-trackers.cjs');
  const repository = `${MANAGED}/app`;
  const saved = { ...TICKET_FIXTURES['github-issues'].connection, repository };
  const issue = { ...githubRow('7'), repository_url: `https://api.github.com/repos/${repository}` };

  it('Scenario: Given a repository of such an account, when GitHub Issues tests, reads, pulls and creates, then each request names that repository', async () => {
    const { id: _id, ...input } = saved;
    assert.equal(validateConnection(input).repository, repository);
    const requests = [];
    const fetchImpl = async (url, options = {}) => {
      const { pathname } = new URL(url);
      requests.push(pathname);
      if (options.method === 'POST') return json({ number: 7 });
      return json(pathname.endsWith('/issues') ? [issue] : issue);
    };
    await testConnection(saved, { fetchImpl });
    assert.equal((await getIssue(saved, '7', { fetchImpl })).externalId, '7');
    assert.equal((await pullIssues(saved, { fetchImpl })).issues.length, 1);
    await createIssue(saved, { title: 'T', body: 'B' }, { fetchImpl });
    const root = `/repos/${repository}`;
    // Creating an issue reads it back.
    assert.deepEqual(requests, [
      root,
      `${root}/issues/7`,
      `${root}/issues`,
      `${root}/issues`,
      `${root}/issues/7`,
    ]);
  });

  for (const provider of ['github', 'github-enterprise-cloud', 'github-enterprise-server'])
    it(`Scenario: Given the ${provider} organization filter, when it is validated, then such an account passes and a name GitHub does not give is refused`, () => {
      const row = organization => ({
        provider,
        kind: 'scm',
        name: 'Filter',
        token: 't'.repeat(20),
        ...(provider === 'github-enterprise-server'
          ? { baseUrl: 'https://github.example.com' }
          : {}),
        organization,
      });
      assert.equal(validateConnection(row(MANAGED)).organization, MANAGED);
      for (const login of NOT_LOGINS)
        assert.throws(() => validateConnection(row(login)), { status: 400 }, JSON.stringify(login));
    });

  it('Scenario: Given an owner GitHub does not give, when a GitHub Issues repository is saved or used, then it is refused before any request', async () => {
    const fetchImpl = async () => assert.fail('no request may be made');
    for (const login of NOT_LOGINS) {
      const connection = { ...saved, repository: `${login}/app` };
      assert.throws(() => validateConnection(connection), { status: 400 }, JSON.stringify(login));
      await assert.rejects(
        testConnection(connection, { fetchImpl }),
        { status: 400, message: 'Use owner/repository for GitHub Issues' },
        JSON.stringify(login),
      );
    }
  });

  it('Scenario: Given Azure Boards and Azure DevOps, when the organization has an underscore, then it is still refused', () => {
    const { id: _id, ...boards } = TICKET_FIXTURES['azure-boards'].connection;
    for (const provider of ['azure-boards', 'azure-devops'])
      assert.throws(
        () =>
          validateConnection({
            ...boards,
            provider,
            kind: provider === 'azure-boards' ? 'tracker' : 'scm',
            organization: MANAGED,
          }),
        /Use an organization slug, not a URL/,
      );
  });
});

describe('Feature: Each field pattern refuses what its provider does not accept', () => {
  const { validateConnection } = require('../lib/issue-trackers.cjs');
  const base = (provider, fields) => ({
    provider,
    kind: 'scm',
    name: 'Pattern sample',
    ...fields,
  });
  for (const [label, input, message] of [
    [
      'a GitHub organization filter with two underscores',
      base('github', { organization: 'a_b_c', token: 't'.repeat(20) }),
      /GitHub organization or user name/,
    ],
    [
      'an Azure DevOps organization URL',
      base('azure-devops', { organization: 'https://dev.azure.com/x', token: 't'.repeat(20) }),
      /organization/,
    ],
    [
      'a Bitbucket workspace with a slash',
      base('bitbucket', { organization: 'a/b', token: 't'.repeat(20) }),
      /workspace/,
    ],
    [
      'a Bitbucket email without a domain',
      base('bitbucket', { organization: 'ws', email: 'dev', token: 't'.repeat(20) }),
      /email/,
    ],
    [
      'a GitLab group with a dot segment',
      base('gitlab', { organization: 'a/../b', token: 't'.repeat(20) }),
      /GitLab group/,
    ],
    [
      'an Entra tenant that is neither a GUID nor a domain',
      base('azure-devops', {
        organization: 'example',
        signIn: 'entra-password',
        username: 'svc@example.com',
        tenantId: 'not a tenant',
        clientId: '00000000-0000-4000-8000-000000000001',
        password: 'secret',
      }),
      /tenant/,
    ],
    [
      'an Entra client ID that is not a GUID',
      base('azure-devops', {
        organization: 'example',
        signIn: 'entra-password',
        username: 'svc@example.com',
        tenantId: 'organizations',
        clientId: 'app',
        password: 'secret',
      }),
      /client ID|application/i,
    ],
    [
      'a GitHub App ID with a space',
      base('github-app', { appId: '1 2', installationId: '5', privateKey: 'pem' }),
      /App ID/,
    ],
    [
      'a GitHub App installation ID with a leading zero',
      base('github-app', { appId: '12', installationId: '05', privateKey: 'pem' }),
      /installation ID/,
    ],
  ])
    it(`Scenario: Given ${label}, when it is validated, then it is refused with its pattern message`, () => {
      assert.throws(
        () => validateConnection(input),
        error => error instanceof HttpError && error.status === 400 && message.test(error.message),
      );
    });
});

describe('Feature: No credential crosses to another family', () => {
  it('Scenario: Given one connection of every probe-capable adapter in one test, when each probe runs, then each Authorization reaches only hosts of its own credential family', async () => {
    const fixtures = Object.entries({ ...TICKET_FIXTURES, ...PROBE_FIXTURES }).map(
      ([name, fixture]) => ({ ...fixture, id: fixture.id || name }),
    );
    const { fetchImpl, calls } = recorder(() => json({}));
    for (const fixture of fixtures) {
      const adapter = registry.adapterFor(fixture.connection, 'testConnection');
      assert.equal(adapter.id, fixture.id);
      await context(adapter, fixture.connection, fetchImpl).request(
        adapter.probeSuffix(fixture.connection),
      );
    }
    assert.equal(calls.length, fixtures.length);
    for (const call of calls) {
      const url = new URL(call.url);
      const owners = fixtures.filter(
        fixture => fixture.authorization === call.options.headers.Authorization,
      );
      assert.equal(owners.length, 1, call.url);
      const owner = registry.ADAPTERS[owners[0].id];
      assert.equal(owner.hosts.allows(url, owners[0].connection), true, call.url);
      for (const other of fixtures) {
        const adapter = registry.ADAPTERS[other.id];
        if (adapter.hosts.family === owner.hosts.family) continue;
        for (const connection of [undefined, other.connection])
          assert.equal(
            adapter.hosts.allows(url, connection),
            false,
            `${other.id} on ${call.url} carrying ${owner.id}'s credential`,
          );
      }
    }
  });
});
