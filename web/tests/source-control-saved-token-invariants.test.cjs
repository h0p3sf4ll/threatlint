'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { loadPatched } = require('./helpers/patched-module.cjs');
const { savedTokenRoutes } = require('./helpers/saved-token-routes.cjs');

// Saved logins, CLI output and tokens below are synthetic.
const tokenCommands = commands => commands.filter(command => / token /.test(command));
const statusCommands = commands => commands.filter(command => / status /.test(command));
const savedRows = rows => rows.filter(row => row.source === 'Saved token').map(row => row.id);

describe('Feature: Saved-token CLI commands own their providers', () => {
  it(
    'Scenario: Given bitbucket status interleaving Cloud and Data Center targets, when listing, ' +
      'then each command runs its status once, bitbucket before gitlab, and the CLI order is kept',
    async t => {
      const routes = savedTokenRoutes(t, {
        status: {
          bitbucket: [
            { provider: 'bitbucket', workspace: 'Alpha' },
            { provider: 'bitbucket-server', baseUrl: 'https://bb1.example' },
            { provider: 'bitbucket', workspace: 'beta', email: 'dev@example.test' },
            { provider: 'bitbucket-server', baseUrl: 'https://bb2.example/ctx' },
          ],
          gitlab: [{ provider: 'gitlab', baseUrl: 'https://gl.example' }],
        },
        tokens: {
          'bitbucket token --workspace Alpha': 'a'.repeat(40),
          'bitbucket token --base-url https://bb1.example': 'b'.repeat(40),
          'bitbucket token --workspace beta': 'c'.repeat(40),
          'bitbucket token --base-url https://bb2.example/ctx': 'd'.repeat(40),
          'gitlab token --base-url https://gl.example': 'e'.repeat(40),
        },
      });
      const rows = await routes.facade.list();
      assert.deepEqual(statusCommands(routes.commands), [
        'ado status --json',
        'bitbucket status --json',
        'gitlab status --json',
      ]);
      assert.deepEqual(tokenCommands(routes.commands), [
        'bitbucket token --workspace Alpha',
        'bitbucket token --base-url https://bb1.example',
        'bitbucket token --workspace beta',
        'bitbucket token --base-url https://bb2.example/ctx',
        'gitlab token --base-url https://gl.example',
      ]);
      assert.deepEqual(routes.connects, [
        { provider: 'bitbucket', token: 'a'.repeat(40), organization: 'Alpha' },
        { provider: 'bitbucket-server', token: 'b'.repeat(40), baseUrl: 'https://bb1.example' },
        {
          provider: 'bitbucket',
          token: 'c'.repeat(40),
          organization: 'beta',
          email: 'dev@example.test',
        },
        {
          provider: 'bitbucket-server',
          token: 'd'.repeat(40),
          baseUrl: 'https://bb2.example/ctx',
        },
        { provider: 'gitlab', token: 'e'.repeat(40), baseUrl: 'https://gl.example' },
      ]);
      assert.deepEqual(savedRows(rows), [
        'saved:bitbucket:alpha',
        'saved:bitbucket-server:bb1.example',
        'saved:bitbucket:beta',
        'saved:bitbucket-server:bb2.example',
        'saved:gitlab:gl.example',
      ]);
      assert.deepEqual(
        rows.filter(row => row.source === 'Saved token').map(row => row.label),
        [
          'Bitbucket · alpha',
          'Bitbucket Data Center · bb1.example',
          'Bitbucket · beta',
          'Bitbucket Data Center · bb2.example',
          'GitLab · gl.example',
        ],
      );
    },
  );

  it(
    'Scenario: Given each status command listing the other command targets, when listing, then ' +
      'those targets are ignored and no token is read for them',
    async t => {
      const routes = savedTokenRoutes(t, {
        status: {
          bitbucket: [{ provider: 'gitlab', baseUrl: 'https://gl.example' }],
          gitlab: [
            { provider: 'bitbucket', workspace: 'acme' },
            { provider: 'bitbucket-server', baseUrl: 'https://bb.example' },
          ],
        },
      });
      const rows = await routes.facade.list();
      assert.deepEqual(tokenCommands(routes.commands), []);
      assert.deepEqual(routes.connects, []);
      assert.deepEqual(savedRows(rows), []);
    },
  );

  it(
    'Scenario: Given status rows whose provider is unknown, misspelled or a prototype key, when ' +
      'listing, then they are skipped and no token command or connect runs',
    async t => {
      const odd = ['gitea', 'GitLab', ' gitlab', 'Bitbucket', '__proto__', 'constructor', 7, null];
      const targets = odd.map(provider => ({
        provider,
        workspace: 'acme',
        baseUrl: 'https://odd.example',
      }));
      const routes = savedTokenRoutes(t, { status: { bitbucket: targets, gitlab: targets } });
      const rows = await routes.facade.list();
      assert.deepEqual(tokenCommands(routes.commands), []);
      assert.deepEqual(routes.connects, []);
      assert.deepEqual(savedRows(rows), []);
    },
  );

  it(
    'Scenario: Given a status listing 16 targets of the other command before its own, when ' +
      'listing, then only the first 16 rows are read, so its own target is dropped',
    async t => {
      const foreign = Array.from({ length: 16 }, (_, index) => ({
        provider: 'gitlab',
        baseUrl: `https://gl${index}.example`,
      }));
      const routes = savedTokenRoutes(t, {
        status: { bitbucket: [...foreign, { provider: 'bitbucket', workspace: 'late' }] },
      });
      const rows = await routes.facade.list();
      assert.deepEqual(tokenCommands(routes.commands), []);
      assert.deepEqual(savedRows(rows), []);
    },
  );
});

const SOURCES = path.join(__dirname, '..', 'lib', 'routes', 'sources.cjs');
/** sources.cjs with a `gitea` saved-token CLI half added: its status is read and its rows parse, nothing else. */
function halfAddedCommand(edits = []) {
  return loadPatched(SOURCES, [
    [
      "return ['bitbucket-server', 'gitlab'].includes(item?.provider)",
      "return ['bitbucket-server', 'gitlab', 'gitea'].includes(item?.provider)",
    ],
    [
      "...(await savedStatus('gitlab'))]",
      "...(await savedStatus('gitlab')), ...(await savedStatus('gitea'))]",
    ],
    ...edits,
  ]).registerSourceRoutes;
}

describe('Feature: A saved-token command or provider sources.cjs does not know fails closed', () => {
  it(
    'Scenario: Given a status command with no ownership entry that lists gitea, Bitbucket Cloud ' +
      'and Data Center targets, when listing, then none of its rows is used and no token is read',
    async t => {
      const routes = savedTokenRoutes(t, {
        registerSourceRoutes: halfAddedCommand(),
        status: {
          gitea: [
            { provider: 'gitea', baseUrl: 'https://gitea.example' },
            { provider: 'bitbucket', workspace: 'acme' },
            { provider: 'bitbucket-server', baseUrl: 'https://bb.example' },
          ],
        },
        tokens: {
          'bitbucket token --workspace acme': 'a'.repeat(40),
          'bitbucket token --base-url https://bb.example': 'b'.repeat(40),
          'bitbucket token --base-url https://gitea.example': 'c'.repeat(40),
        },
      });
      const rows = await routes.facade.list();
      assert.equal(routes.commands.includes('gitea status --json'), true);
      assert.deepEqual(tokenCommands(routes.commands), []);
      assert.deepEqual(routes.connects, []);
      assert.deepEqual(savedRows(rows), []);
    },
  );
});

describe('Feature: A saved-token provider without its own token wiring fails closed', () => {
  it(
    'Scenario: Given a gitea provider its command owns but whose token command and connect input ' +
      'were never wired, when listing, then no token is read for it and no connect is attempted',
    async t => {
      const routes = savedTokenRoutes(t, {
        registerSourceRoutes: halfAddedCommand([
          [
            "  gitlab: Object.freeze(['gitlab']),\n",
            "  gitlab: Object.freeze(['gitlab']),\n  gitea: Object.freeze(['gitea']),\n",
          ],
        ]),
        status: { gitea: [{ provider: 'gitea', baseUrl: 'https://gitea.example' }] },
        tokens: {
          'bitbucket token --base-url https://gitea.example': 'c'.repeat(40),
          'gitlab token --base-url https://gitea.example': 'd'.repeat(40),
          'gitea token --base-url https://gitea.example': 'e'.repeat(40),
        },
      });
      const rows = await routes.facade.list();
      assert.deepEqual(tokenCommands(routes.commands), []);
      assert.deepEqual(routes.connects, []);
      assert.deepEqual(savedRows(rows), []);
    },
  );
});

describe('Feature: Managed source activation forwards only provider, token and organization', () => {
  it(
    'Scenario: Given the managed integration catalog, when its scm kinds are listed, then they ' +
      'are github and azure-devops only, the providers whose connect needs no base URL',
    () => {
      const { PROVIDERS } = require('../lib/issue-trackers.cjs');
      assert.deepEqual(
        PROVIDERS.filter(item => item.kind === 'scm').map(item => item.id),
        ['github', 'azure-devops'],
      );
    },
  );

  it(
    'Scenario: Given a managed connection carrying extra fields, when activated, then the source ' +
      'manager receives exactly provider, token and organization',
    async () => {
      const { createSavedSourceActivator } = require('../lib/saved-sources.cjs');
      const inputs = [];
      const activate = createSavedSourceActivator({
        list: () => [],
        connect: async input => {
          inputs.push(input);
          return { id: `c${inputs.length}` };
        },
      });
      const extra = { baseUrl: 'https://elsewhere.example', email: 'dev@example.test' };
      await activate({ provider: 'github', token: 'g'.repeat(40), ...extra });
      await activate({
        provider: 'azure-devops',
        token: 'a'.repeat(40),
        organization: 'contoso',
        ...extra,
      });
      assert.deepEqual(inputs, [
        { provider: 'github', token: 'g'.repeat(40), organization: undefined },
        { provider: 'azure-devops', token: 'a'.repeat(40), organization: 'contoso' },
      ]);
    },
  );
});
