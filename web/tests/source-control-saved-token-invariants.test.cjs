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

describe('Feature: Saved-token status rows are parsed per provider', () => {
  const savedRowsFull = rows => rows.filter(row => row.source === 'Saved token');

  it(
    'Scenario: Given bitbucket status rows with valid and invalid workspaces and long emails, when ' +
      'listing, then only valid workspaces read a token, an email over 254 characters is dropped ' +
      'and each row shows bitbucket.org with the lowercased workspace',
    async t => {
      const long = `${'d'.repeat(242)}@example.test`;
      const routes = savedTokenRoutes(t, {
        status: {
          bitbucket: [
            { provider: 'bitbucket', workspace: '' },
            { provider: 'bitbucket', workspace: '-acme' },
            { provider: 'bitbucket', workspace: 'a/b' },
            { provider: 'bitbucket', workspace: 'w'.repeat(64) },
            { provider: 'bitbucket', workspace: 7 },
            { provider: 'bitbucket', baseUrl: 'https://bb.example' },
            { provider: 'bitbucket', workspace: 'Fit_Ws-1', email: long.slice(1) },
            { provider: 'bitbucket', workspace: 'Wide', email: `d${long}` },
            { provider: 'bitbucket', workspace: 'Odd', email: 42 },
          ],
        },
      });
      const rows = await routes.facade.list();
      assert.deepEqual(tokenCommands(routes.commands), [
        'bitbucket token --workspace Fit_Ws-1',
        'bitbucket token --workspace Wide',
        'bitbucket token --workspace Odd',
      ]);
      assert.deepEqual(savedRowsFull(rows), [
        {
          id: 'saved:bitbucket:fit_ws-1',
          provider: 'bitbucket',
          account: 'fit_ws-1',
          label: 'Bitbucket · fit_ws-1',
          host: 'bitbucket.org',
          source: 'Saved token',
          connected: false,
          reason: 'saved token could not be read',
        },
        {
          id: 'saved:bitbucket:wide',
          provider: 'bitbucket',
          account: 'wide',
          label: 'Bitbucket · wide',
          host: 'bitbucket.org',
          source: 'Saved token',
          connected: false,
          reason: 'saved token could not be read',
        },
        {
          id: 'saved:bitbucket:odd',
          provider: 'bitbucket',
          account: 'odd',
          label: 'Bitbucket · odd',
          host: 'bitbucket.org',
          source: 'Saved token',
          connected: false,
          reason: 'saved token could not be read',
        },
      ]);
    },
  );

  it(
    'Scenario: Given an email of 254 characters and one of 255, when their tokens are read and ' +
      'connected, then the first is forwarded and the second connects without an email',
    async t => {
      const fits = `${'d'.repeat(241)}@example.test`;
      const routes = savedTokenRoutes(t, {
        status: {
          bitbucket: [
            { provider: 'bitbucket', workspace: 'fit', email: fits },
            { provider: 'bitbucket', workspace: 'wide', email: `d${fits}` },
          ],
        },
        tokens: {
          'bitbucket token --workspace fit': 'a'.repeat(40),
          'bitbucket token --workspace wide': 'b'.repeat(40),
        },
      });
      await routes.facade.list();
      assert.equal(fits.length, 254);
      assert.deepEqual(routes.connects, [
        { provider: 'bitbucket', token: 'a'.repeat(40), organization: 'fit', email: fits },
        { provider: 'bitbucket', token: 'b'.repeat(40), organization: 'wide' },
      ]);
    },
  );

  it(
    'Scenario: Given Data Center and GitLab rows with http, malformed, oversized, non-string and ' +
      'https base URLs, when listing, then only the https rows read a token, with the base URL ' +
      'as saved and the lowercased host as account and host',
    async t => {
      const oversized = `https://big.example/${'p'.repeat(493)}`;
      const odd = ['http://plain.example', 'not a url', oversized, 42, null, 'ftp://files.example'];
      const routes = savedTokenRoutes(t, {
        status: {
          bitbucket: [
            ...odd.map(baseUrl => ({ provider: 'bitbucket-server', baseUrl })),
            {
              provider: 'bitbucket-server',
              baseUrl: 'https://BB.Example:8443/ctx',
              workspace: 'x',
            },
          ],
          gitlab: [
            ...odd.map(baseUrl => ({ provider: 'gitlab', baseUrl })),
            { provider: 'gitlab', baseUrl: 'https://GL.example/' },
          ],
        },
      });
      const rows = await routes.facade.list();
      assert.equal(oversized.length, 513);
      assert.deepEqual(tokenCommands(routes.commands), [
        'bitbucket token --base-url https://BB.Example:8443/ctx',
        'gitlab token --base-url https://GL.example/',
      ]);
      assert.deepEqual(savedRowsFull(rows), [
        {
          id: 'saved:bitbucket-server:bb.example:8443',
          provider: 'bitbucket-server',
          account: 'bb.example:8443',
          label: 'Bitbucket Data Center · bb.example:8443',
          host: 'bb.example:8443',
          source: 'Saved token',
          connected: false,
          reason: 'saved token could not be read',
        },
        {
          id: 'saved:gitlab:gl.example',
          provider: 'gitlab',
          account: 'gl.example',
          label: 'GitLab · gl.example',
          host: 'gl.example',
          source: 'Saved token',
          connected: false,
          reason: 'saved token could not be read',
        },
      ]);
    },
  );

  it(
    'Scenario: Given a bitbucket status that fails or prints no JSON and a gitlab status that ' +
      'works, when listing, then the gitlab rows are still read',
    async t => {
      const routes = savedTokenRoutes(t, {
        status: { gitlab: [{ provider: 'gitlab', baseUrl: 'https://gl.example' }] },
      });
      const rows = await routes.facade.list();
      assert.deepEqual(statusCommands(routes.commands), [
        'bitbucket status --json',
        'gitlab status --json',
      ]);
      assert.deepEqual(savedRows(rows), ['saved:gitlab:gl.example']);
    },
  );
});

const SOURCES = path.join(__dirname, '..', 'lib', 'routes', 'sources.cjs');
const { SAVED_TOKEN_COMMANDS, SAVED_TOKEN_NAMES } = require('../lib/routes/sources.cjs');
const GITLAB_ENTRY_END =
  "connectInput: (target, token) => ({ provider: 'gitlab', token, baseUrl: target.baseUrl }),\n" +
  '    }),\n  }),\n';
/** sources.cjs with edits applied to its saved-token tables, to model a half-made or a whole new command. */
const patchedRoutes = edits => loadPatched(SOURCES, edits).registerSourceRoutes;

describe('Feature: One saved-token table keyed by CLI command', () => {
  const entries = () =>
    Object.entries(SAVED_TOKEN_COMMANDS).flatMap(([command, providers]) =>
      Object.entries(providers).map(([provider, source]) => ({ command, provider, source })),
    );

  it(
    'Scenario: Given the saved-token table, when inspected, then it and every command and ' +
      'provider entry are frozen with no prototype, and each provider entry has exactly target, ' +
      'tokenArgs and connectInput',
    () => {
      for (const table of [SAVED_TOKEN_COMMANDS, ...Object.values(SAVED_TOKEN_COMMANDS)]) {
        assert.equal(Object.isFrozen(table), true);
        assert.equal(Object.getPrototypeOf(table), null);
      }
      assert.ok(entries().length > 0);
      for (const { provider, source } of entries()) {
        assert.equal(Object.isFrozen(source), true, provider);
        assert.deepEqual(Object.keys(source), ['target', 'tokenArgs', 'connectInput'], provider);
        for (const member of Object.values(source)) assert.equal(typeof member, 'function');
      }
    },
  );

  it(
    'Scenario: Given the saved-token table and SAVED_TOKEN_NAMES, when compared, then every ' +
      'provider has exactly one owning command and one label, and no label lacks a provider',
    () => {
      const providers = entries().map(entry => entry.provider);
      assert.equal(new Set(providers).size, providers.length, 'a provider has one command');
      assert.deepEqual([...providers].sort(), Object.keys(SAVED_TOKEN_NAMES).sort());
    },
  );

  it(
    'Scenario: Given each provider entry, when it connects a synthetic target, then the source ' +
      'manager input names that provider and carries the token it was given',
    () => {
      const target = {
        workspace: 'acme',
        baseUrl: 'https://scm.example',
        email: 'dev@example.test',
      };
      for (const { provider, source } of entries()) {
        const input = source.connectInput(target, 'synthetic-token');
        assert.equal(input.provider, provider);
        assert.equal(input.token, 'synthetic-token');
      }
    },
  );

  it(
    'Scenario: Given no saved logins, when listing, then each command in the table runs its ' +
      'status once, in table order, and Azure DevOps is never read from the CLI',
    async t => {
      const routes = savedTokenRoutes(t, {});
      await routes.facade.list();
      assert.deepEqual(
        statusCommands(routes.commands),
        Object.keys(SAVED_TOKEN_COMMANDS).map(command => `${command} status --json`),
      );
      assert.deepEqual(Object.keys(SAVED_TOKEN_COMMANDS), ['bitbucket', 'gitlab']);
    },
  );

  it(
    'Scenario: Given a gitea command added as one table entry, when listing, then its status ' +
      'runs after gitlab, its own token command is read and its connect names gitea',
    async t => {
      const routes = savedTokenRoutes(t, {
        registerSourceRoutes: patchedRoutes([
          [
            GITLAB_ENTRY_END,
            `${GITLAB_ENTRY_END}  gitea: Object.freeze({\n    __proto__: null,\n` +
              "    gitea: Object.freeze({\n      target: item => httpsTarget('gitea', item.baseUrl),\n" +
              "      tokenArgs: target => ['--base-url', target.baseUrl],\n" +
              "      connectInput: (target, token) => ({ provider: 'gitea', token, baseUrl: target.baseUrl }),\n" +
              '    }),\n  }),\n',
          ],
          ["  gitlab: 'GitLab',\n};", "  gitlab: 'GitLab',\n  gitea: 'Gitea',\n};"],
        ]),
        status: { gitea: [{ provider: 'gitea', baseUrl: 'https://gitea.example' }] },
        tokens: { 'gitea token --base-url https://gitea.example': 'e'.repeat(40) },
      });
      const rows = await routes.facade.list();
      assert.deepEqual(statusCommands(routes.commands), [
        'bitbucket status --json',
        'gitlab status --json',
        'gitea status --json',
      ]);
      assert.deepEqual(tokenCommands(routes.commands), [
        'gitea token --base-url https://gitea.example',
      ]);
      assert.deepEqual(routes.connects, [
        { provider: 'gitea', token: 'e'.repeat(40), baseUrl: 'https://gitea.example' },
      ]);
      assert.deepEqual(
        rows.filter(row => row.source === 'Saved token').map(row => [row.id, row.label]),
        [['saved:gitea:gitea.example', 'Gitea · gitea.example']],
      );
    },
  );
});

describe('Feature: A saved-token command or provider sources.cjs does not know fails closed', () => {
  it(
    'Scenario: Given a status command whose table entry owns no provider and lists gitea, ' +
      'Bitbucket Cloud and Data Center targets, when listing, then its status runs but none of ' +
      'its rows is used and no token is read',
    async t => {
      const routes = savedTokenRoutes(t, {
        registerSourceRoutes: patchedRoutes([
          [GITLAB_ENTRY_END, `${GITLAB_ENTRY_END}  gitea: Object.freeze({ __proto__: null }),\n`],
        ]),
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
          'gitea token --base-url https://gitea.example': 'c'.repeat(40),
        },
      });
      const rows = await routes.facade.list();
      assert.equal(routes.commands.includes('gitea status --json'), true);
      assert.deepEqual(tokenCommands(routes.commands), []);
      assert.deepEqual(routes.connects, []);
      assert.deepEqual(savedRows(rows), []);
    },
  );

  it(
    'Scenario: Given a gitea label added to SAVED_TOKEN_NAMES alone and both commands listing a ' +
      'gitea target, when listing, then no token is read for it and no connect is attempted',
    async t => {
      const routes = savedTokenRoutes(t, {
        registerSourceRoutes: patchedRoutes([
          ["  gitlab: 'GitLab',\n};", "  gitlab: 'GitLab',\n  gitea: 'Gitea',\n};"],
        ]),
        status: {
          bitbucket: [{ provider: 'gitea', baseUrl: 'https://gitea.example' }],
          gitlab: [{ provider: 'gitea', baseUrl: 'https://gitea.example' }],
        },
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
      'are the eight source-control providers in registry order',
    () => {
      const { PROVIDERS } = require('../lib/issue-trackers.cjs');
      assert.deepEqual(
        PROVIDERS.filter(item => item.kind === 'scm').map(item => item.id),
        [
          'github',
          'github-enterprise-cloud',
          'github-enterprise-server',
          'github-app',
          'azure-devops',
          'gitlab',
          'bitbucket',
          'bitbucket-server',
        ],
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
