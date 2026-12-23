'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { savedTokenRoutes } = require('./helpers/saved-token-routes.cjs');

// Connections, organizations and tokens below are synthetic.
const row = (organization, overrides = {}) => ({
  id: `00000000-0000-4000-8000-${String(organization.length).padStart(12, '0')}`,
  provider: 'azure-devops',
  kind: 'scm',
  name: `Azure DevOps · ${organization}`,
  organization,
  signIn: 'pat',
  enabled: true,
  token: `${organization[0]}`.repeat(52),
  ...overrides,
});

describe('Feature: Azure DevOps connections in Integrations connect themselves on a local Workbench', () => {
  it('Scenario: Given an enabled, a failing, a disabled and a deleted Azure DevOps row, when sources are listed, then only the enabled rows are activated, the failing one stays listed as not connected with a fixed reason, the CLI is never asked and no PAT is returned', async t => {
    const rows = [
      row('Contoso'),
      row('broken', { id: '00000000-0000-4000-8000-0000000000bb' }),
      row('idle', { id: '00000000-0000-4000-8000-0000000000cc', enabled: false }),
      row('gone', { id: '00000000-0000-4000-8000-0000000000dd', deletedAt: 1 }),
    ];
    const routes = savedTokenRoutes(t, {
      managedSources: () => rows,
      connect: input =>
        input.organization === 'broken'
          ? Promise.reject(Object.assign(new Error('401'), { code: 'SCM_AUTHORIZATION_FAILED' }))
          : {
              id: 'session-1',
              provider: 'azure-devops',
              account: 'contoso',
              host: 'dev.azure.com',
            },
    });
    const listed = await routes.facade.list();
    assert.deepEqual(
      routes.connects.map(input => [input.provider, input.organization, input.token]),
      [
        ['azure-devops', 'Contoso', 'C'.repeat(52)],
        ['azure-devops', 'broken', 'b'.repeat(52)],
      ],
    );
    assert.equal(
      routes.commands.some(command => command.startsWith('ado ')),
      false,
    );
    assert.deepEqual(
      listed.map(item => [item.account, item.connected, item.reason]),
      [
        ['contoso', true, undefined],
        ['broken', false, 'credential rejected or expired'],
      ],
    );
    assert.equal(JSON.stringify(listed).includes('C'.repeat(20)), false);
    await routes.facade.list();
    assert.equal(routes.connects.length, 2, 'a live session is reused; a failure waits to retry');
  });

  for (const [change, edit] of [
    ['deleted', { deletedAt: 1, enabled: false }],
    ['disabled', { enabled: false }],
  ])
    it(`Scenario: Given an auto-connected Azure DevOps row, when it is ${change} in Integrations, then its session is disconnected and a repository read with it is refused`, async t => {
      const rows = [row('Contoso')];
      const routes = savedTokenRoutes(t, {
        managedSources: () => rows,
        connect: () => ({
          id: 'session-1',
          provider: 'azure-devops',
          account: 'contoso',
          host: 'dev.azure.com',
        }),
      });
      assert.equal((await routes.facade.list()).length, 1);
      rows[0] = { ...rows[0], ...edit };
      await assert.rejects(routes.facade.repositories('session-1', {}), {
        status: 409,
        message: /removed or disabled in Integrations/,
      });
      assert.deepEqual(await routes.facade.list(), []);
      assert.equal(routes.connects.length, 1);
    });
});

describe('Feature: nothing saved on this computer connects while an organization is open', () => {
  /** Everything a person can save here, and one token they entered for the session. */
  async function everythingSaved(t, mint = async () => {}) {
    const state = { own: true };
    let sessions = 0;
    const routes = savedTokenRoutes(t, {
      ownSources: () => state.own,
      managedSources: () => [row('Contoso')],
      status: {
        bitbucket: [{ provider: 'bitbucket', workspace: 'acme' }],
        gitlab: [{ provider: 'gitlab', baseUrl: 'https://gitlab.example' }],
      },
      tokens: {
        'bitbucket token --workspace acme': 'b'.repeat(40),
        'gitlab token --base-url https://gitlab.example': 'g'.repeat(40),
      },
      githubApp: {
        async installationToken() {
          await mint(state);
          return { token: 'installation', expiresAt: Date.now() + 3_600_000 };
        },
        clearTokens() {},
      },
      connect: ({ provider, organization, baseUrl }) => ({
        id: `session-${++sessions}`,
        provider,
        account: (organization || (baseUrl && new URL(baseUrl).host) || 'app').toLowerCase(),
        host: 'source.example',
      }),
    });
    fs.writeFileSync(
      path.join(process.env.THREATLINT_HOME, 'github-app.json'),
      JSON.stringify({ appId: '123', installationId: '456', privateKeyFile: 'fixture.pem' }),
    );
    await routes.facade.connect({ provider: 'github', token: 'typed', organization: 'typed' });
    const accounts = async () => (await routes.facade.list()).map(item => item.account).sort();
    return { ...routes, state, accounts };
  }
  const ALL = ['acme', 'app', 'contoso', 'gitlab.example', 'typed'];

  it('Scenario: Given a GitHub App, an Azure DevOps row and saved Bitbucket and GitLab tokens, when an organization is opened, then all of them are disconnected and none connects, only a token entered for the session stays, and without it they are back', async t => {
    const { facade, state, accounts, connects } = await everythingSaved(t);
    assert.deepEqual(await accounts(), ALL);
    state.own = false;
    const before = connects.length;
    assert.deepEqual(await accounts(), ['typed']);
    assert.deepEqual((await facade.reconnect({ provider: 'github' })).length, 1);
    assert.equal(connects.length, before);
    state.own = true;
    assert.deepEqual(await accounts(), ALL);
  });

  it('Scenario: Given saved sources that are connecting, when an organization is opened meanwhile, then none stays connected', async t => {
    const { accounts } = await everythingSaved(t, state => {
      state.own = false;
    });
    assert.deepEqual(await accounts(), ['typed']);
  });
});
