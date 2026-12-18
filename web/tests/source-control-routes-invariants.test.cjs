'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { z } = require('zod');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { SOURCE_MANAGER_CAPABILITIES } = require('../lib/scm.cjs');
const { registerSourceTools } = require('../lib/mcp-sources.cjs');
const { createSavedSourceActivator } = require('../lib/saved-sources.cjs');

// Saved credentials, CLI output and source connections below are synthetic.
const FIXTURES = path.join(__dirname, 'fixtures', 'js-source-control');
const GITHUB_APP_ENV = {
  THREATLINT_GITHUB_APP_ID: undefined,
  THREATLINT_GITHUB_APP_INSTALLATION_ID: undefined,
  THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE: undefined,
  THREATLINT_GITHUB_APP_PRIVATE_KEY: undefined,
  THREATLINT_GITHUB_API_URL: undefined,
};
const LIVE = {
  id: '11111111-1111-4111-8111-111111111111',
  provider: 'github',
  account: 'octocat',
  label: 'GitHub · octocat',
  host: 'github.com',
};
const BITBUCKET_SERVER = 'https://bb.corp.example:7990/bb';
// Each saved token makes the fake source manager fail with one error code.
const FAILING_TOKENS = {
  ['r'.repeat(40)]: 'SCM_AUTHORIZATION_FAILED',
  ['s'.repeat(40)]: 'SCM_TIMEOUT',
  ['l'.repeat(40)]: 'SCM_LIMIT',
  ['p'.repeat(40)]: 'SCM_PRIVATE_HOST',
  ['u'.repeat(40)]: 'SOMETHING_ELSE',
};

const ok = stdout => ({ code: 0, stdout, stderr: '' });
const missing = () => ({ code: 1, stdout: '', stderr: 'ERROR: no saved token' });

function savedCli(commands, { adoStatus } = {}) {
  return async args => {
    const command = args.join(' ');
    commands.push(command);
    if (command === 'ado status --json') {
      return (
        adoStatus ||
        ok(
          JSON.stringify({
            organizations: [{ name: 'Unreadable' }, { name: 'Rejected' }, { name: 'Slow' }],
            serviceAccount: {},
          }),
        )
      );
    }
    if (command === 'ado token --organization Rejected') return ok('r'.repeat(40));
    if (command === 'ado token --organization Slow') return ok('s'.repeat(40));
    if (command === 'bitbucket status --json') {
      return ok(
        JSON.stringify({
          targets: [
            { provider: 'bitbucket', workspace: 'Acme', email: 'dev@example.test' },
            { provider: 'bitbucket-server', baseUrl: BITBUCKET_SERVER },
          ],
        }),
      );
    }
    if (command === 'bitbucket token --workspace Acme') return ok('l'.repeat(40));
    if (command === `bitbucket token --base-url ${BITBUCKET_SERVER}`) return ok('p'.repeat(40));
    if (command === 'gitlab status --json') {
      return ok(
        JSON.stringify({
          targets: [
            { provider: 'gitlab', baseUrl: 'https://gl.corp.example' },
            { provider: 'gitlab', baseUrl: 'https://gl2.corp.example' },
          ],
        }),
      );
    }
    if (command === 'gitlab token --base-url https://gl2.corp.example') return ok('u'.repeat(40));
    return missing();
  };
}

function failingScm(connects, live = [LIVE]) {
  return {
    list: () => live.map(item => ({ ...item })),
    connect: async input => {
      connects.push(input);
      const code = FAILING_TOKENS[input.token] || 'SCM_PROVIDER_FAILED';
      throw Object.assign(new Error(`provider said ${input.token}`), { code });
    },
    disconnect: () => true,
  };
}

const failingApp = {
  installationToken: async () => {
    throw new Error('the issuer said no');
  },
  clearTokens() {},
  publicStatus: () => ({ configured: true }),
};

async function savedSourcesWorkbench(t, options = {}) {
  const commands = [];
  const connects = [];
  const harness = await startWorkbench(t, {
    env: GITHUB_APP_ENV,
    sourceManagers: failingScm(connects, options.live),
    integrations: { threatlintCli: savedCli(commands, options), githubApp: failingApp },
  });
  const appConfig = {
    appId: '12345',
    installationId: '67890',
    privateKeyFile: path.join(harness.home, 'app.pem'),
  };
  fs.writeFileSync(path.join(harness.home, 'github-app.json'), JSON.stringify(appConfig));
  return { harness, commands, connects };
}

describe('Feature: Saved sources that cannot connect stay visible with fixed reasons', () => {
  it(
    'Scenario: Given saved ADO, Bitbucket, GitLab and GitHub App credentials that all fail, ' +
      'when listing connections, then each appears as a fixed degraded row',
    async t => {
      const { harness, connects } = await savedSourcesWorkbench(t);
      const response = await fetch(`${harness.base}/api/scm/connections`);
      const text = await response.text();
      assert.equal(response.status, 200);
      const degraded = (account, fields) => ({ account, connected: false, ...fields });
      const ado = (account, reason) =>
        degraded(account, {
          id: `saved:azure-devops:${account}`,
          provider: 'azure-devops',
          label: `Azure DevOps · ${account}`,
          host: 'dev.azure.com',
          source: 'Saved PAT',
          reason,
        });
      const token = (provider, account, label, host, reason) =>
        degraded(account, {
          id: `saved:${provider}:${account}`,
          provider,
          label,
          host,
          source: 'Saved token',
          reason,
        });
      const privateReason = 'server is on a private network this deployment does not allow';
      assert.deepEqual(JSON.parse(text), [
        { ...LIVE, connected: true },
        ado('unreadable', 'saved PAT could not be read'),
        ado('rejected', 'credential rejected or expired'),
        ado('slow', 'provider timed out'),
        token('bitbucket', 'acme', 'Bitbucket · acme', 'bitbucket.org', 'connection limit reached'),
        token(
          'bitbucket-server',
          'bb.corp.example:7990',
          'Bitbucket Data Center · bb.corp.example:7990',
          'bb.corp.example:7990',
          privateReason,
        ),
        token(
          'gitlab',
          'gl.corp.example',
          'GitLab · gl.corp.example',
          'gl.corp.example',
          'saved token could not be read',
        ),
        token(
          'gitlab',
          'gl2.corp.example',
          'GitLab · gl2.corp.example',
          'gl2.corp.example',
          'provider unreachable',
        ),
        degraded('GitHub App', {
          id: 'saved:github-app',
          provider: 'github',
          label: 'GitHub App',
          host: 'github.com',
          source: 'GitHub App',
          reason: 'installation token could not be minted',
        }),
      ]);
      for (const secret of Object.keys(FAILING_TOKENS)) assert.equal(text.includes(secret), false);
      assert.equal(text.includes('provider said'), false);
      assert.equal(text.includes('the issuer said no'), false);
      assert.deepEqual(
        connects.map(({ token: _token, ...input }) => input),
        [
          { provider: 'azure-devops', organization: 'Rejected' },
          { provider: 'azure-devops', organization: 'Slow' },
          { provider: 'bitbucket', organization: 'Acme', email: 'dev@example.test' },
          { provider: 'bitbucket-server', baseUrl: BITBUCKET_SERVER },
          { provider: 'gitlab', baseUrl: 'https://gl2.corp.example' },
        ],
      );
    },
  );

  it(
    'Scenario: Given saved credentials that failed, when listing again within 60 s and then ' +
      'after it, then the failed sources are retried only after the window',
    async t => {
      let now = Date.parse('2026-01-01T00:00:00Z');
      t.mock.method(Date, 'now', () => now);
      const { harness, commands } = await savedSourcesWorkbench(t);
      const tokenReads = () => commands.filter(command => / token /.test(command)).length;
      await harness.api('/api/scm/connections');
      const first = tokenReads();
      assert.equal(first, 7);
      now += 59_999;
      await harness.api('/api/scm/connections');
      assert.equal(tokenReads(), first);
      now += 2;
      await harness.api('/api/scm/connections');
      assert.equal(tokenReads(), first * 2);
    },
  );

  it(
    'Scenario: Given the ADO status command fails, when listing connections, then the whole ' +
      'list fails with 503 although a GitHub session is live',
    async t => {
      const adoStatus = { code: 1, stdout: '', stderr: 'Traceback: secret detail' };
      const { harness, commands } = await savedSourcesWorkbench(t, { adoStatus });
      const response = await harness.api('/api/scm/connections');
      assert.equal(response.status, 503);
      const error = 'Azure DevOps credential settings could not be read.';
      assert.deepEqual(response.body, { error });
      assert.equal(
        commands.some(command => command.startsWith('bitbucket')),
        false,
      );
    },
  );

  it(
    'Scenario: Given the ADO status command fails, when connecting Azure DevOps by hand, ' +
      'then 503 is returned and the source manager is never called',
    async t => {
      const adoStatus = { code: 1, stdout: '', stderr: '' };
      const { harness, connects } = await savedSourcesWorkbench(t, { adoStatus });
      const input = { provider: 'azure-devops', organization: 'contoso', token: 'q'.repeat(52) };
      const response = await harness.api('/api/scm/connections', input);
      assert.equal(response.status, 503);
      assert.equal(response.body.error, 'Azure DevOps credential settings could not be read.');
      assert.deepEqual(connects, []);
    },
  );

  it(
    'Scenario: Given the providers route, when requested, then it serves the capability ' +
      'catalog verbatim',
    async t => {
      const { harness } = await savedSourcesWorkbench(t);
      const text = await (await fetch(`${harness.base}/api/scm/providers`)).text();
      assert.equal(text, JSON.stringify(SOURCE_MANAGER_CAPABILITIES));
    },
  );
});

describe('Feature: Management activation of saved sources', () => {
  function recordingScm() {
    const connects = [];
    const live = [];
    return {
      connects,
      list: () => live.map(item => ({ ...item })),
      connect: async input => {
        connects.push(input);
        const summary = { id: `id-${connects.length}`, provider: input.provider };
        live.push(summary);
        return summary;
      },
    };
  }

  // Activation forwards only provider, token and organization: a Bitbucket email or a custom base
  // URL is dropped and is not part of the reuse fingerprint.
  it(
    'Scenario: Given records with an email or base URL, when activated, then only provider, ' +
      'token and organization reach the manager and both share one connection',
    async t => {
      const scm = recordingScm();
      const activate = createSavedSourceActivator(scm);
      const token = 'synthetic-saved-token-0001';
      const first = await activate({
        provider: 'bitbucket',
        token,
        organization: 'acme',
        email: 'dev@example.test',
        baseUrl: 'https://one.example.test',
      });
      const second = await activate({
        provider: 'bitbucket',
        token,
        organization: 'acme',
        email: 'other@example.test',
        baseUrl: 'https://two.example.test',
      });
      assert.deepEqual(scm.connects, [{ provider: 'bitbucket', token, organization: 'acme' }]);
      assert.equal(second.id, first.id);
    },
  );

  it('Scenario: Given an empty organization, when activated, then it is sent as undefined', async () => {
    const scm = recordingScm();
    const activate = createSavedSourceActivator(scm);
    await activate({ provider: 'github', token: 'synthetic-saved-token-0002', organization: '' });
    assert.equal(scm.connects[0].organization, undefined);
  });
});

describe('Feature: MCP source tools are a published contract', () => {
  function registered() {
    const tools = [];
    const shapes = new Map();
    const tool = (name, description, shape, _action, options = {}) => {
      shapes.set(name, shape);
      const fields = Object.fromEntries(
        Object.entries(shape).map(([key, schema]) => [key, schema.description ?? null]),
      );
      tools.push({ name, description, fields, options });
    };
    registerSourceTools({ tool, z, id: z.string(), sources: {} });
    return { tools, shapes };
  }

  it(
    'Scenario: Given the source tools, when registered, then names, order, descriptions, field ' +
      'descriptions and annotations match the published catalog',
    () => {
      const file = path.join(FIXTURES, 'mcp-source-tools.json');
      const published = JSON.parse(fs.readFileSync(file, 'utf8'));
      assert.deepEqual(registered().tools, published);
    },
  );

  it(
    'Scenario: Given connect_source, when inspected, then the provider enum keeps its order ' +
      'and every mutating tool demands confirm: true',
    () => {
      const { shapes } = registered();
      const providers = ['github', 'azure-devops', 'bitbucket', 'bitbucket-server', 'gitlab'];
      assert.deepEqual(shapes.get('connect_source').provider.options, providers);
      // GitHub Enterprise sessions start from a saved Integrations connection, never from connect_source.
      assert.deepEqual(Object.keys(SOURCE_MANAGER_CAPABILITIES.providers), [
        ...providers,
        'github-enterprise-cloud',
        'github-enterprise-server',
      ]);
      const mutating = [
        'connect_source',
        'reconnect_source',
        'disconnect_source',
        'checkout_repository',
      ];
      for (const name of mutating) {
        const confirm = shapes.get(name).confirm;
        assert.equal(confirm.safeParse(true).success, true, name);
        assert.equal(confirm.safeParse(false).success, false, name);
      }
      assert.deepEqual(shapes.get('reconnect_source').provider.safeParse('gitlab').success, false);
    },
  );
});
