'use strict';

/*
 * The Issue-management tracker surface (web/lib/issue-trackers.cjs, reviewReference and the store in
 * web/lib/integration-management.cjs, and the management routes), pinned on the code as it is before
 * the trackers move into adapters. Every transport is a recording fake fetch; nothing reaches a network.
 *
 * Scenarios named 'Defect, pinned as it is today:' record behaviour that is wrong and is meant to
 * change in its own [behaviour] commit; that commit flips them to the new expectation.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const trackers = require('../lib/issue-trackers.cjs');
const { createManagementStore, reviewReference } = require('../lib/integration-management.cjs');
const { registerManagementRoutes } = require('../lib/routes/management.cjs');
const { recorder } = require('./helpers/fetch-recorder.cjs');

const RAW = Object.freeze({
  jira: {
    provider: 'jira',
    kind: 'tracker',
    name: 'Jira security',
    baseUrl: 'https://example.atlassian.net',
    username: 'security@example.test',
    project: 'SEC',
    closeTransitionId: '31',
    issueType: 'Task',
    token: 'jira-token',
  },
  'azure-boards': {
    provider: 'azure-boards',
    kind: 'tracker',
    name: 'Azure security',
    organization: 'example',
    project: 'Web App',
    issueType: 'Bug',
    token: 'azure-token',
  },
  'github-issues': {
    provider: 'github-issues',
    kind: 'tracker',
    name: 'Engineering issues',
    repository: 'example/application',
    token: 'github-token',
  },
  github: { provider: 'github', kind: 'scm', name: 'GitHub source', token: 'github-scm-token' },
  'azure-devops': {
    provider: 'azure-devops',
    kind: 'scm',
    name: 'Azure source',
    organization: 'example',
    token: 'azure-scm-token',
  },
  defectdojo: {
    provider: 'defectdojo',
    kind: 'tracker',
    name: 'DefectDojo security',
    baseUrl: 'https://defectdojo.example.test',
    test: '42',
    token: 'dojo-token',
  },
});
const SERVICENOW = Object.freeze({
  id: 'servicenow-avit-fixture',
  provider: 'servicenow-avit',
  kind: 'tracker',
  credentialSource: 'servicenow-settings',
  instance: 'https://example.service-now.com',
});
const basic = value => `Basic ${Buffer.from(value).toString('base64')}`;
const URL_MESSAGE = 'Use the HTTPS DefectDojo URL, e.g. https://defectdojo.example.test';
const connectionFor = provider => trackers.validateConnection(RAW[provider]);
/**
 * DefectDojo is a server a user typed, so the transport looks its host up before any request, also behind an
 * injected fetch; this lookup answers a public address, so nothing here reaches DNS. A fixed provider host
 * never uses it.
 */
const lookup = async () => [{ address: '140.82.112.4', family: 4 }];

const GOLDEN_PROVIDERS = [
  {
    id: 'servicenow-avit',
    label: 'ServiceNow AVR',
    kind: 'tracker',
    credentialSource: 'servicenow-settings',
    pullOnly: true,
    fields: [],
    secrets: [],
  },
  {
    id: 'jira',
    label: 'Jira Cloud',
    kind: 'tracker',
    fields: [
      {
        name: 'baseUrl',
        label: 'Jira site URL',
        type: 'url',
        required: true,
        placeholder: 'https://company.atlassian.net',
      },
      { name: 'username', label: 'Account email', required: true },
      { name: 'project', label: 'Project key', required: true },
      { name: 'issueType', label: 'Issue type', required: true, placeholder: 'Task' },
      {
        name: 'closeTransitionId',
        label: 'False-positive close transition ID',
        placeholder: 'Workflow transition to a Done status',
      },
      {
        name: 'triageQuery',
        label: 'Security findings JQL',
        placeholder: 'project = SEC AND labels = security',
        maxLength: 1000,
      },
    ],
    secrets: [{ name: 'token', label: 'API token', format: 'token' }],
  },
  {
    id: 'azure-boards',
    label: 'Azure Boards',
    kind: 'tracker',
    fields: [
      { name: 'organization', label: 'Organization slug', required: true },
      { name: 'project', label: 'Project', required: true },
      { name: 'issueType', label: 'Work item type', required: true, placeholder: 'Bug' },
      { name: 'closeState', label: 'Closed state', placeholder: 'Closed' },
    ],
    secrets: [{ name: 'token', label: 'API token', format: 'token' }],
  },
  {
    id: 'github-issues',
    label: 'GitHub Issues',
    kind: 'tracker',
    fields: [
      {
        name: 'repository',
        label: 'Repository',
        required: true,
        placeholder: 'owner/repository',
      },
    ],
    secrets: [{ name: 'token', label: 'API token', format: 'token' }],
  },
  {
    id: 'github',
    label: 'GitHub',
    kind: 'scm',
    fields: [
      { name: 'organization', label: 'Organization filter (optional)', pattern: 'githubOwner' },
    ],
    secrets: [{ name: 'token', label: 'Personal access token', format: 'token' }],
  },
  {
    id: 'github-enterprise-cloud',
    label: 'GitHub Enterprise Cloud',
    kind: 'scm',
    fields: [
      {
        name: 'baseUrl',
        label: 'Data residency URL (optional)',
        type: 'url',
        placeholder: 'https://your-subdomain.ghe.com',
        note: 'Leave it empty for GitHub Enterprise Cloud on github.com.',
      },
      {
        name: 'organization',
        label: 'Organization filter (optional)',
        pattern: 'githubOwner',
      },
    ],
    secrets: [{ name: 'token', label: 'Personal access token', format: 'token' }],
  },
  {
    id: 'github-enterprise-server',
    label: 'GitHub Enterprise Server',
    kind: 'scm',
    fields: [
      {
        name: 'baseUrl',
        label: 'Server URL',
        type: 'url',
        required: true,
        placeholder: 'https://github.example.com',
        note: 'The https:// address of your server; its API is at /api/v3.',
      },
      {
        name: 'organization',
        label: 'Organization filter (optional)',
        pattern: 'githubOwner',
      },
    ],
    secrets: [{ name: 'token', label: 'Personal access token', format: 'token' }],
  },
  {
    id: 'github-app',
    label: 'GitHub App',
    kind: 'scm',
    fields: [
      { name: 'appId', label: 'App ID', required: true, pattern: 'appId', maxLength: 64 },
      {
        name: 'installationId',
        label: 'Installation ID',
        required: true,
        pattern: 'digits',
        maxLength: 20,
      },
      {
        name: 'baseUrl',
        label: 'GitHub API URL (optional)',
        type: 'url',
        placeholder: 'https://api.github.com',
        note: 'Leave it empty for github.com. For GitHub Enterprise use https://api.your-subdomain.ghe.com or https://github.example.com/api/v3.',
      },
    ],
    secrets: [{ name: 'privateKey', label: 'Private key (.pem)', format: 'pem' }],
    authNote:
      'Install the App with Metadata and Contents read; add Pull requests and Issues write only for PR comments and issues.',
  },
  {
    id: 'azure-devops',
    label: 'Azure DevOps',
    kind: 'scm',
    fields: [
      {
        name: 'organization',
        label: 'Organization',
        required: true,
        pattern: 'slug',
        placeholder: 'your-organization',
      },
      {
        name: 'signIn',
        label: 'Sign-in type',
        type: 'select',
        required: true,
        default: 'pat',
        options: [
          { value: 'pat', label: 'Personal access token' },
          { value: 'entra-password', label: 'Username and password (Microsoft Entra ID)' },
        ],
      },
      {
        name: 'username',
        label: 'Username',
        type: 'email',
        required: true,
        pattern: 'email',
        placeholder: 'name@example.com',
        showWhen: { field: 'signIn', equals: 'entra-password' },
      },
      {
        name: 'tenantId',
        label: 'Directory (tenant) ID',
        required: true,
        pattern: 'tenant',
        placeholder: '00000000-0000-0000-0000-000000000000',
        showWhen: { field: 'signIn', equals: 'entra-password' },
      },
      {
        name: 'clientId',
        label: 'Application (client) ID',
        required: true,
        pattern: 'guid',
        placeholder: '00000000-0000-0000-0000-000000000000',
        showWhen: { field: 'signIn', equals: 'entra-password' },
        note: 'A public client app registration in your tenant with Azure DevOps delegated access and public client flows allowed.',
      },
    ],
    secrets: [
      {
        name: 'token',
        label: 'Personal access token',
        format: 'token',
        showWhen: { field: 'signIn', equals: 'pat' },
      },
      {
        name: 'password',
        label: 'Password',
        format: 'password',
        showWhen: { field: 'signIn', equals: 'entra-password' },
        warning:
          'Password sign-in does not work for accounts that require multi-factor authentication or a federated sign-in, and Conditional Access can block it. Use a personal access token for those accounts.',
      },
    ],
    authNote:
      'Add one connection per organization. Use an identity with Code read; pull requests need Code read & write.',
  },
  {
    id: 'gitlab',
    label: 'GitLab',
    kind: 'scm',
    fields: [
      {
        name: 'baseUrl',
        label: 'GitLab URL (optional)',
        type: 'url',
        placeholder: 'https://gitlab.com',
        note: 'Leave it empty for gitlab.com. For GitLab Self-Managed or Dedicated, the https:// address you open GitLab at.',
      },
      {
        name: 'organization',
        label: 'Group (optional)',
        pattern: 'gitlabGroup',
        placeholder: 'group/subgroup',
        maxLength: 255,
      },
    ],
    secrets: [
      {
        name: 'token',
        label: 'Personal, group or project access token',
        format: 'token',
        note: 'It needs read_api and read_repository.',
      },
    ],
  },
  {
    id: 'bitbucket',
    label: 'Bitbucket Cloud',
    kind: 'scm',
    fields: [
      {
        name: 'organization',
        label: 'Workspace',
        required: true,
        pattern: 'bitbucketWorkspace',
        placeholder: 'your-workspace',
        maxLength: 63,
      },
      {
        name: 'email',
        label: 'Atlassian account email (optional)',
        type: 'email',
        pattern: 'email',
        note: 'Enter it for an API token; leave it empty for a workspace, project or repository access token.',
      },
    ],
    secrets: [{ name: 'token', label: 'API token or access token', format: 'token' }],
  },
  {
    id: 'bitbucket-server',
    label: 'Bitbucket Data Center',
    kind: 'scm',
    fields: [
      {
        name: 'baseUrl',
        label: 'Server URL',
        type: 'url',
        required: true,
        placeholder: 'https://bitbucket.example.com',
      },
    ],
    secrets: [{ name: 'token', label: 'HTTP access token', format: 'token' }],
  },
  {
    id: 'defectdojo',
    label: 'DefectDojo',
    kind: 'tracker',
    fields: [
      {
        name: 'baseUrl',
        label: 'DefectDojo URL',
        type: 'url',
        required: true,
        placeholder: 'https://defectdojo.example.test',
      },
      { name: 'test', label: 'Test ID', required: true, placeholder: 'Test new findings go into' },
    ],
    secrets: [{ name: 'token', label: 'API token', format: 'token' }],
  },
];

async function routes(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tracker-pins-'));
  const provider = recorder();
  const app = express();
  app.use(express.json());
  const management = registerManagementRoutes(app, {
    directory,
    serviceNowSource: async () => ({ available: false }),
    integrations: { fetchImpl: provider.fetchImpl, lookup },
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  async function call(route, body) {
    const response = await fetch(
      `http://127.0.0.1:${server.address().port}/api/management${route}`,
      {
        method: body === undefined ? 'GET' : 'POST',
        headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      },
    );
    return { status: response.status, body: await response.json() };
  }
  const store = () => management.stores.get(directory);
  return { call, store, calls: provider.calls };
}

describe('Feature: Published tracker provider list', () => {
  it('Scenario: Given the tracker module, when PROVIDERS is serialized, then it equals the golden JSON in order, keys and key order', () => {
    assert.equal(JSON.stringify(trackers.PROVIDERS), JSON.stringify(GOLDEN_PROVIDERS));
    assert.equal(Object.isFrozen(trackers.PROVIDERS), true);
  });

  it('Scenario: Given the management routes, when connections and issue sources are listed, then both publish the same golden provider list', async t => {
    const { call } = await routes(t);
    const connections = await call('/connections');
    const sources = await call('/issue-sources');
    assert.equal(JSON.stringify(connections.body.providers), JSON.stringify(GOLDEN_PROVIDERS));
    assert.equal(JSON.stringify(sources.body.providers), JSON.stringify(GOLDEN_PROVIDERS));
  });
});

describe('Feature: Tracker connection validation order and defaults', () => {
  it('Scenario: Given a connection with a bad token and a bad organization slug, when it is validated, then the field error comes first and the token error once the fields pass', () => {
    assert.throws(
      () =>
        trackers.validateConnection({
          ...RAW['azure-boards'],
          token: 'has space',
          organization: 'https://evil.test',
        }),
      { message: 'Use an organization slug, not a URL' },
    );
    assert.throws(
      () => trackers.validateConnection({ ...RAW['azure-boards'], token: 'has space' }),
      { message: 'Enter an API token without whitespace' },
    );
  });

  it('Scenario: Given a Jira connection with a bad token and a bad site URL, when it is validated, then the token error comes before the Jira error', () => {
    assert.throws(
      () =>
        trackers.validateConnection({
          ...RAW.jira,
          token: 'has space',
          baseUrl: 'https://evil.test',
        }),
      { message: 'Enter an API token without whitespace' },
    );
    assert.throws(
      () => trackers.validateConnection({ ...RAW.jira, baseUrl: 'https://evil.test' }),
      {
        message: 'Use a Jira Cloud site origin such as https://company.atlassian.net',
      },
    );
  });

  for (const [provider, label] of [
    ['jira', 'Issue type'],
    ['azure-boards', 'Work item type'],
  ])
    it(`Scenario: Given a ${provider} connection without a type, when validated, then it is refused with Enter a valid ${label} and no type is chosen for the user`, () => {
      for (const issueType of [undefined, '', '   '])
        assert.throws(() => trackers.validateConnection({ ...RAW[provider], issueType }), {
          status: 400,
          message: `Enter a valid ${label}`,
        });
    });

  it('Scenario: Given Jira and Azure Boards connections with a type, when validated, then the type is kept and Azure closes to Closed by default', () => {
    const { closeTransitionId, ...jira } = RAW.jira;
    assert.equal(trackers.validateConnection({ ...jira, issueType: 'Bug' }).issueType, 'Bug');
    const azure = trackers.validateConnection(RAW['azure-boards']);
    assert.equal(azure.issueType, 'Bug');
    assert.equal(azure.closeState, 'Closed');
  });

  it('Scenario: Given a Jira row saved before the type was required (with the Task default it was saved with), when the store loads it, then it is used and edited with its saved type', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tracker-legacy-type-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const first = createManagementStore(directory);
    const saved = first.upsert(RAW.jira);
    first.save();
    const store = createManagementStore(directory);
    const loaded = store.connection(saved.id);
    assert.equal(loaded.issueType, 'Task');
    assert.deepEqual(trackers.pullFilters(loaded, {}), { state: 'all', issueType: 'Task' });
    const edited = store.upsert({ ...store.listConnections()[0], name: 'Renamed', token: '' });
    assert.deepEqual([edited.name, edited.issueType], ['Renamed', 'Task']);
  });

  it('Scenario: Given a DefectDojo connection, when validated, then a pasted API URL is trimmed to its base and the test must be numeric', () => {
    assert.equal(
      trackers.validateConnection({
        ...RAW.defectdojo,
        baseUrl: 'https://defectdojo.example.test:8443/dojo/api/v2/findings/',
      }).baseUrl,
      'https://defectdojo.example.test:8443/dojo',
    );
    for (const [change, message] of [
      [{ test: 'DOJO-4' }, 'Use the numeric DefectDojo test ID'],
      [{ test: '' }, 'Enter a valid Test ID'],
      [{ baseUrl: 'http://defectdojo.example.test' }, URL_MESSAGE],
      [{ baseUrl: 'https://user:pass@defectdojo.example.test' }, URL_MESSAGE],
      [{ baseUrl: 'ftp://defectdojo.example.test' }, URL_MESSAGE],
      [{ baseUrl: 'https://defectdojo.example.test/?next=x' }, URL_MESSAGE],
      [{ baseUrl: 'https://example.atlassian.net' }, URL_MESSAGE],
      [{ baseUrl: 'https://api.github.com' }, URL_MESSAGE],
      [{ baseUrl: 'https://dev.azure.com' }, URL_MESSAGE],
      [{ baseUrl: 'https://example.service-now.com' }, URL_MESSAGE],
      [{ baseUrl: 'not a url' }, 'Enter the HTTPS DefectDojo URL'],
    ])
      assert.throws(() => trackers.validateConnection({ ...RAW.defectdojo, ...change }), {
        status: 400,
        message,
      });
  });
});

describe('Feature: Probe request shape per provider', () => {
  const expected = {
    jira: {
      url: 'https://example.atlassian.net/rest/api/3/project/SEC',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'ThreatLint',
        Authorization: basic('security@example.test:jira-token'),
      },
    },
    'azure-boards': {
      url: 'https://dev.azure.com/example/_apis/projects/Web%20App?api-version=7.1',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'ThreatLint',
        Authorization: basic(':azure-token'),
      },
    },
    'github-issues': {
      url: 'https://api.github.com/repos/example/application',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'ThreatLint',
        Authorization: 'Bearer github-token',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    },
    github: {
      url: 'https://api.github.com/user',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'ThreatLint',
        Authorization: 'Bearer github-scm-token',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    },
    'azure-devops': {
      url: 'https://dev.azure.com/example/_apis/projects?$top=1&api-version=7.1',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'ThreatLint',
        Authorization: basic(':azure-scm-token'),
      },
    },
    defectdojo: {
      url: 'https://defectdojo.example.test/api/v2/tests/42/',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'ThreatLint',
        Authorization: 'Token dojo-token',
      },
    },
  };
  for (const [provider, shape] of Object.entries(expected)) {
    it(`Scenario: Given a ${provider} connection, when testConnection runs, then one GET goes to its probe URL with exactly the pinned headers and no Content-Type`, async () => {
      const { fetchImpl, calls } = recorder(() => Response.json({}));
      assert.deepEqual(
        await trackers.testConnection(connectionFor(provider), { fetchImpl, lookup }),
        {
          ok: true,
        },
      );
      assert.equal(calls.length, 1);
      const [{ url, options }] = calls;
      assert.equal(url, shape.url);
      assert.equal(options.method, 'GET');
      assert.equal(JSON.stringify(options.headers), JSON.stringify(shape.headers));
      assert.equal(options.redirect, 'error');
      assert.ok(options.signal instanceof AbortSignal);
      assert.equal(options.body, undefined);
    });
  }

  it('Scenario: Given the ServiceNow AVR source, when testConnection runs, then it is refused with 409 before any request', async () => {
    const { fetchImpl, calls } = recorder();
    await assert.rejects(trackers.testConnection(SERVICENOW, { fetchImpl, lookup }), {
      status: 409,
      message: 'Check the current profile’s ServiceNow connection in Settings',
    });
    assert.equal(calls.length, 0);
  });
});

describe('Feature: Ticket read URL per provider', () => {
  const cases = [
    [
      'jira',
      'SEC-4',
      'https://example.atlassian.net/rest/api/3/issue/SEC-4?fields=summary,status,description,priority,labels,issuetype',
    ],
    ['github-issues', '7', 'https://api.github.com/repos/example/application/issues/7'],
    [
      'azure-boards',
      '9',
      'https://dev.azure.com/example/Web%20App/_apis/wit/workitems/9?api-version=7.1',
    ],
    ['defectdojo', 'DOJO-12', 'https://defectdojo.example.test/api/v2/findings/12/'],
  ];
  for (const [provider, id, url] of cases) {
    it(`Scenario: Given a ${provider} connection, when getIssue runs, then it reads ${url}`, async () => {
      const { fetchImpl, calls } = recorder();
      await assert.rejects(trackers.getIssue(connectionFor(provider), id, { fetchImpl, lookup }), {
        status: 502,
      });
      assert.deepEqual(
        calls.map(call => [call.url, call.options.method]),
        [[url, 'GET']],
      );
    });
  }
});

describe('Feature: Closure proof reference per provider', () => {
  it('Scenario: Given each tracker connection, when reviewReference runs, then it equals the golden closure proof', () => {
    assert.equal(
      reviewReference(SERVICENOW, 'AVIT0000001'),
      'https://example.service-now.com#AVIT0000001',
    );
    assert.equal(
      reviewReference(connectionFor('jira'), 'SEC-4'),
      'https://example.atlassian.net/browse/SEC-4',
    );
    assert.equal(reviewReference(connectionFor('github-issues'), '7'), 'example/application#7');
    assert.equal(reviewReference(connectionFor('azure-boards'), '9'), 'example/Web App#9');
    assert.equal(
      reviewReference(connectionFor('defectdojo'), 'DOJO-12'),
      'https://defectdojo.example.test/finding/12',
    );
  });

  it('Scenario: Given an unknown provider, when reviewReference runs, then it is refused instead of returning an undefined closure proof', () => {
    assert.throws(() => reviewReference({ provider: 'gitlab-issues', kind: 'tracker' }, '5'), {
      status: 400,
      message: 'Choose a supported connection type and provider',
    });
  });
});

describe('Feature: Pull filters per provider', () => {
  it('Scenario: Given the ServiceNow AVR source, when pullFilters runs with an issue type, then only the state is returned', () => {
    assert.deepEqual(trackers.pullFilters(SERVICENOW, {}), { state: 'all' });
    assert.deepEqual(trackers.pullFilters(SERVICENOW, { state: 'open', issueType: 'Bug' }), {
      state: 'open',
    });
  });

  it('Scenario: Given an unknown provider, when pullFilters runs, then it is refused', () => {
    assert.throws(() => trackers.pullFilters({ provider: 'gitlab-issues', kind: 'tracker' }, {}), {
      status: 400,
      message: 'Choose a supported connection type and provider',
    });
  });
});

describe('Feature: Create reads the new id and records it before readback', () => {
  // severity: what a HIGH finding is labelled with in the create request; plain: an UNSPECIFIED one.
  const cases = {
    jira: {
      severity: body => body.fields.labels,
      high: ['threatlint', 'severity-high'],
      plain: ['threatlint'],
      created: { key: 'SEC-4' },
      row: {
        key: 'SEC-4',
        fields: { summary: 'A finding', status: { name: 'Open', statusCategory: { key: 'new' } } },
      },
      id: 'SEC-4',
    },
    'github-issues': {
      severity: body => body.labels,
      high: ['threatlint', 'severity:high'],
      plain: ['threatlint'],
      created: { number: 7 },
      row: { number: 7, title: 'A finding', state: 'open', body: '' },
      id: '7',
    },
    'azure-boards': {
      severity: body => body.find(item => item.path === '/fields/System.Tags').value,
      high: 'ThreatLint; severity-high',
      plain: 'ThreatLint',
      created: { id: 9 },
      row: {
        id: 9,
        rev: 1,
        fields: {
          'System.TeamProject': 'Web App',
          'System.Title': 'A finding',
          'System.State': 'New',
        },
      },
      id: '9',
    },
    // DefectDojo reads its test's type first: found_by is required and is that type.
    defectdojo: {
      before: ['GET'],
      test: { id: 42, test_type: 3 },
      severity: body => [body.severity, body.numerical_severity, body.found_by, body.test],
      high: ['High', 'S1', [3], 42],
      plain: ['Info', 'S4', [3], 42],
      created: { id: 12 },
      row: { id: 12, test: 42, title: 'A finding', active: true, description: 'Evidence' },
      id: 'DOJO-12',
    },
  };
  for (const [provider, fixture] of Object.entries(cases)) {
    for (const [severity, expected] of [
      ['HIGH', fixture.high],
      ['UNSPECIFIED', fixture.plain],
    ])
      it(`Scenario: Given a ${provider} create of a ${severity} finding answered with its id field, when createIssue runs, then the request carries ${JSON.stringify(expected)} and onCreated receives ${fixture.id} before the readback request`, async () => {
        const events = [];
        const { fetchImpl, calls } = recorder((url, options) => {
          events.push(options.method);
          if (options.method === 'POST') return Response.json(fixture.created);
          return Response.json(url.includes('/tests/') ? fixture.test : fixture.row);
        });
        const issue = await trackers.createIssue(
          connectionFor(provider),
          { title: 'A finding', body: 'Evidence', severity: severity.toLowerCase() },
          { fetchImpl, lookup, onCreated: id => events.push('created:' + id) },
        );
        assert.deepEqual(events, [
          ...(fixture.before || []),
          'POST',
          'created:' + fixture.id,
          'GET',
        ]);
        assert.equal(issue.externalId, fixture.id);
        assert.equal(calls.length, events.length - 1);
        const post = calls.find(call => call.options.method === 'POST');
        assert.deepEqual(fixture.severity(JSON.parse(post.options.body)), expected);
      });
  }

  it('Scenario: Given a DefectDojo test whose type cannot be read, when createIssue runs, then nothing is posted and the error is safe to retry', async () => {
    for (const answer of [
      () => new Response('{}', { status: 404 }),
      () => Response.json({ id: 42 }),
      () => Response.json({ id: 43, test_type: 3 }),
    ]) {
      const { fetchImpl, calls } = recorder(answer);
      await assert.rejects(
        trackers.createIssue(
          connectionFor('defectdojo'),
          { title: 'T', body: 'B' },
          { fetchImpl, lookup },
        ),
        error => error.safeToRetry === true,
      );
      assert.deepEqual(
        calls.map(call => call.options.method),
        ['GET'],
      );
    }
  });
});

describe('Feature: Per-provider identity and scope checks as they are today', () => {
  it('Scenario: Defect, pinned as it is today: Given a GitHub issue row without repository_url, when getIssue runs, then it is accepted', async () => {
    const { fetchImpl } = recorder(() =>
      Response.json({ number: 7, title: 'A finding', state: 'open', body: '' }),
    );
    const issue = await trackers.getIssue(connectionFor('github-issues'), '7', {
      fetchImpl,
      lookup,
    });
    assert.equal(issue.externalId, '7');
  });

  it('Scenario: Defect, pinned as it is today: Given a Jira issue of another issue type, when getIssue runs, then it is accepted', async () => {
    const { fetchImpl } = recorder(() =>
      Response.json({
        key: 'SEC-4',
        fields: {
          summary: 'A finding',
          issuetype: { name: 'Epic' },
          status: { name: 'Open', statusCategory: { key: 'new' } },
        },
      }),
    );
    const issue = await trackers.getIssue(connectionFor('jira'), 'SEC-4', { fetchImpl, lookup });
    assert.equal(issue.issueType, 'Epic');
  });

  it('Scenario: Defect, pinned as it is today: Given a Jira answer with a key from another project, when getIssue runs, then it is refused with 400, not 502', async () => {
    const { fetchImpl } = recorder(() => Response.json({ key: 'OTHER-4', fields: {} }));
    await assert.rejects(trackers.getIssue(connectionFor('jira'), 'SEC-4', { fetchImpl, lookup }), {
      status: 400,
      message: 'Use Jira issue keys in this connection’s project',
    });
  });
});

describe('Feature: Unknown, misspelled, mismatched or tampered tracker connections', () => {
  const unknown = {
    id: 'unknown-fixture',
    provider: 'gitlab-issues',
    kind: 'tracker',
    name: 'Unknown',
    token: 'unknown-token',
  };

  const REFUSED = {
    status: 400,
    message: 'Choose a supported connection type and provider',
  };
  const operations = {
    testConnection: (connection, options) => trackers.testConnection(connection, options),
    getIssue: (connection, options) => trackers.getIssue(connection, '5', options),
    createIssue: (connection, options) =>
      trackers.createIssue(connection, { title: 'T', body: 'B' }, options),
    closeIssue: (connection, options) => trackers.closeIssue(connection, '5', 'note', options),
    pullIssues: (connection, options) => trackers.pullIssues(connection, options),
    pullFilters: async connection => trackers.pullFilters(connection, {}),
    externalId: async connection => trackers.externalId(connection, '5'),
    reviewReference: async connection => reviewReference(connection, '5'),
  };
  const refusedConnections = [
    ['unknown', unknown],
    ['misspelled Jira', { ...unknown, provider: 'Jira' }],
    ['misspelled github-issue', { ...unknown, provider: 'github-issue' }],
    ['__proto__', { ...unknown, provider: '__proto__' }],
    ['constructor', { ...unknown, provider: 'constructor' }],
    ['toString', { ...unknown, provider: 'toString' }],
    ['non-string', { ...unknown, provider: 7 }],
    ['jira with kind scm', { ...connectionFor('jira'), kind: 'scm' }],
    ['github with kind tracker', { ...connectionFor('github'), kind: 'tracker' }],
  ];
  for (const [label, connection] of refusedConnections)
    it(`Scenario: Given a ${label} provider carrying a token, when any tracker operation runs, then it is refused with 400 and the spy fetch is never called`, async () => {
      const { fetchImpl, calls } = recorder();
      for (const [name, run] of Object.entries(operations))
        await assert.rejects(run(connection, { fetchImpl, lookup }), REFUSED, name);
      assert.equal(calls.length, 0);
    });

  for (const provider of ['github', 'azure-devops'])
    it(`Scenario: Given the ${provider} source-control probe entry, when a ticket operation runs, then it is refused with Choose a supported issue source before any request`, async () => {
      const { fetchImpl, calls } = recorder();
      const connection = connectionFor(provider);
      for (const [name, run] of Object.entries(operations)) {
        if (name === 'testConnection') continue;
        await assert.rejects(
          run(connection, { fetchImpl, lookup }),
          name === 'reviewReference'
            ? REFUSED
            : { status: 400, message: 'Choose a supported issue source' },
          name,
        );
      }
      assert.equal(calls.length, 0);
    });

  // The operation refusal comes before the stored-row check, so a tampered organization is never looked at for an
  // operation the probe does not support. No route reaches this: the ticket routes load only kind 'tracker' rows.
  it('Scenario: Given an azure-devops probe row whose organization was tampered with, when getIssue runs, then it answers Choose a supported issue source before the organization check and any request', async () => {
    const { fetchImpl, calls } = recorder();
    for (const organization of ['https://evil.example', 'not a slug', undefined])
      await assert.rejects(
        trackers.getIssue({ ...connectionFor('azure-devops'), organization }, '5', {
          fetchImpl,
          lookup,
        }),
        { status: 400, message: 'Choose a supported issue source' },
        String(organization),
      );
    // The same row is refused by the organization check for the one operation it supports.
    await assert.rejects(
      trackers.testConnection(
        { ...connectionFor('azure-devops'), organization: 'https://evil.example' },
        { fetchImpl, lookup },
      ),
      { status: 400, message: 'Use an organization slug, not a URL' },
    );
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given a jira connection whose kind is scm, when testConnection runs, then it is refused before its Basic credential is sent', async () => {
    const { fetchImpl, calls } = recorder(() => Response.json({}));
    await assert.rejects(
      trackers.testConnection({ ...connectionFor('jira'), kind: 'scm' }, { fetchImpl, lookup }),
      REFUSED,
    );
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given a saved row whose provider is not a string, when testConnection runs, then no request is made and the caller gets 400 instead of the generic 502', async () => {
    const { fetchImpl, calls } = recorder();
    await assert.rejects(
      trackers.testConnection({ ...unknown, provider: 7 }, { fetchImpl, lookup }),
      REFUSED,
    );
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given a saved Jira row whose baseUrl was edited on disk to another origin, when testConnection, getIssue and createIssue run, then each is refused before the Basic credential is sent', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tracker-tamper-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const store = createManagementStore(directory);
    const saved = store.upsert(RAW.jira);
    store.state.connections[0].baseUrl = 'https://evil.example';
    store.save();
    const connection = createManagementStore(directory).connection(saved.id);
    const { fetchImpl, calls } = recorder();
    const refused = {
      status: 400,
      message: 'Use a Jira Cloud site origin such as https://company.atlassian.net',
    };
    await assert.rejects(trackers.testConnection(connection, { fetchImpl, lookup }), refused);
    await assert.rejects(trackers.getIssue(connection, 'SEC-4', { fetchImpl, lookup }), refused);
    await assert.rejects(
      trackers.createIssue(connection, { title: 'T', body: 'B' }, { fetchImpl, lookup }),
      refused,
    );
    assert.equal(calls.length, 0);
  });

  const JIRA_SITE = 'Use a Jira Cloud site origin such as https://company.atlassian.net';
  const tampered = [
    ['jira', { baseUrl: 'https://evil.example' }, JIRA_SITE],
    ['jira', { baseUrl: 'http://example.atlassian.net' }, JIRA_SITE],
    ['jira', { baseUrl: 'https://example.atlassian.net:8443' }, JIRA_SITE],
    ['jira', { baseUrl: 'https://user:pass@example.atlassian.net' }, JIRA_SITE],
    ['jira', { baseUrl: 'https://example.atlassian.net/jira' }, JIRA_SITE],
    ['jira', { baseUrl: 'https://example.atlassian.net/' }, JIRA_SITE],
    ['jira', { baseUrl: 'https://example.atlassian.net.evil.example' }, JIRA_SITE],
    ['jira', { baseUrl: 7 }, JIRA_SITE],
    ['jira', { baseUrl: undefined }, JIRA_SITE],
    ['jira', { project: 'SEC|.*' }, 'Use the Jira project key'],
    [
      'github-issues',
      { repository: 'example/app/extra' },
      'Use owner/repository for GitHub Issues',
    ],
    ['github-issues', { repository: undefined }, 'Use owner/repository for GitHub Issues'],
    ['azure-boards', { organization: 'evil.example' }, 'Use an organization slug, not a URL'],
    ['azure-devops', { organization: 'evil.example/x' }, 'Use an organization slug, not a URL'],
    ['defectdojo', { baseUrl: 'https://evil.example/' }, URL_MESSAGE],
    ['defectdojo', { baseUrl: 'http://defectdojo.example.test' }, URL_MESSAGE],
    ['defectdojo', { baseUrl: 'https://user:pass@defectdojo.example.test' }, URL_MESSAGE],
    ['defectdojo', { baseUrl: 'https://example.atlassian.net' }, URL_MESSAGE],
    ['defectdojo', { baseUrl: undefined }, URL_MESSAGE],
    ['defectdojo', { test: '42 OR 1' }, 'Use the numeric DefectDojo test ID'],
  ];
  for (const [provider, change, message] of tampered)
    it(`Scenario: Given a stored ${provider} row changed to ${JSON.stringify(change)}, when it is used, then the save-time rule refuses it before any request`, async () => {
      const { fetchImpl, calls } = recorder(() => Response.json({}));
      const connection = { ...connectionFor(provider), ...change };
      await assert.rejects(trackers.testConnection(connection, { fetchImpl, lookup }), {
        status: 400,
        message,
      });
      if (provider !== 'azure-devops') {
        await assert.rejects(trackers.getIssue(connection, '5', { fetchImpl, lookup }), {
          status: 400,
        });
        await assert.rejects(trackers.pullIssues(connection, { fetchImpl, lookup }), {
          status: 400,
          message,
        });
      }
      assert.equal(calls.length, 0);
    });

  it('Scenario: Given an unknown-provider tracker row, when its tickets are imported, then the whole request is refused with 400 and no request is made', async t => {
    const { call, store, calls } = await routes(t);
    const saved = await call('/connections', RAW['github-issues']);
    store().state.connections[0].provider = 'gitlab-issues';
    const imported = await call('/findings/import', {
      connectionId: saved.body.connection.id,
      ids: ['5', '6'],
    });
    assert.equal(imported.status, 400);
    assert.equal(imported.body.error, 'Choose a supported connection type and provider');
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given an unknown-provider tracker row, when it is pulled, then its source result says Choose a supported connection type and provider and no request is made', async t => {
    const { call, store, calls } = await routes(t);
    const saved = await call('/connections', RAW['github-issues']);
    store().state.connections[0].provider = 'gitlab-issues';
    const pulled = await call('/findings/pull', {
      sources: [{ connectionId: saved.body.connection.id }],
    });
    assert.equal(pulled.status, 200);
    assert.deepEqual(pulled.body.sources, [
      {
        connectionId: saved.body.connection.id,
        provider: 'gitlab-issues',
        imported: 0,
        nextCursor: null,
        error: 'Choose a supported connection type and provider',
      },
    ]);
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given an unknown-provider row in the store, when connections are listed, then it is listed without throwing and without field keys', async t => {
    const { call, store } = await routes(t);
    await call('/connections', RAW['github-issues']);
    store().state.connections[0].provider = 'gitlab-issues';
    const listed = await call('/connections');
    assert.equal(listed.status, 200);
    assert.deepEqual(Object.keys(listed.body.connections[0]), [
      'id',
      'name',
      'kind',
      'provider',
      'enabled',
      'isDefault',
      'hasToken',
      'hasPassword',
      'hasPrivateKey',
      'updatedAt',
    ]);
    assert.equal(listed.body.connections[0].provider, 'gitlab-issues');
  });
});

describe('Feature: Destination lock for connections with ticket history', () => {
  const moves = [
    ['jira', 'baseUrl', 'https://other.atlassian.net'],
    ['jira', 'project', 'OPS'],
    ['github-issues', 'repository', 'example/other'],
    ['azure-boards', 'organization', 'other'],
    ['azure-boards', 'project', 'Other'],
    ['defectdojo', 'baseUrl', 'https://other.example.test'],
    ['defectdojo', 'test', '43'],
  ];
  for (const [provider, field, value] of moves) {
    it(`Scenario: Given a ${provider} connection with ticket history, when its ${field} changes, then the save is refused with 409`, () => {
      const store = createManagementStore(null);
      const saved = store.upsert(RAW[provider]);
      store.state.findings.push({ id: 'row', connectionId: saved.id });
      assert.throws(() => store.upsert({ ...RAW[provider], id: saved.id, [field]: value }), {
        status: 409,
        message:
          'This connection has ticket history. Add a new named connection to change its destination.',
      });
      assert.equal(
        store.upsert({ ...RAW[provider], id: saved.id, name: 'Renamed' }).name,
        'Renamed',
      );
    });
  }
});

describe('Feature: Pull cursors are bound to the source scope', () => {
  it('Scenario: Given a connection and filters, when a pull cursor is made, then its scope is the SHA-256 of the literal field list in today order', () => {
    const store = createManagementStore(null);
    const connection = {
      id: 'c1',
      provider: 'azure-boards',
      kind: 'tracker',
      instance: 'i',
      baseUrl: 'b',
      organization: 'o',
      project: 'p',
      repository: 'r',
      issueType: 't',
      closeState: 's',
      test: 'd',
      username: 'not-in-scope',
    };
    const filters = { state: 'open', issueType: 't' };
    const [payload] = store.pullCursor(connection, filters, 5).split('.');
    const scope = require('node:crypto')
      .createHash('sha256')
      .update(
        JSON.stringify(['c1', 'azure-boards', 'i', 'b', 'o', 'p', 'r', 't', 's', 'd', filters]),
      )
      .digest('hex');
    assert.deepEqual(JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')), {
      version: 1,
      scope,
      position: 5,
    });
  });

  for (const field of [
    'instance',
    'baseUrl',
    'organization',
    'project',
    'repository',
    'issueType',
    'closeState',
    'test',
  ]) {
    it(`Scenario: Given a pull cursor, when the connection's ${field} changes, then the cursor is refused`, () => {
      const store = createManagementStore(null);
      const connection = { id: 'c1', provider: 'jira', kind: 'tracker' };
      const filters = { state: 'all' };
      const cursor = store.pullCursor(connection, filters, 'next');
      assert.equal(store.readPullCursor(connection, filters, cursor), 'next');
      assert.throws(
        () => store.readPullCursor({ ...connection, [field]: 'changed' }, filters, cursor),
        {
          message: 'Issue pull filters or source changed; start this source again',
        },
      );
    });
  }
});
