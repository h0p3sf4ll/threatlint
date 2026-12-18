'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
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
