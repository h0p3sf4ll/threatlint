'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { loadPatched } = require('./helpers/patched-module.cjs');
const { TOKEN, SERVER, json, world } = require('./helpers/scm-fixture.cjs');

// Every credential, provider answer and Git run here is synthetic (see helpers/scm-fixture.cjs).
const SCM = path.join(__dirname, '..', 'lib', 'scm.cjs');
const GITHUB = path.join(__dirname, '..', 'lib', 'scm-providers', 'github.cjs');
const SERVER_ADAPTER = path.join(__dirname, '..', 'lib', 'scm-providers', 'bitbucket-server.cjs');
/** scm.cjs whose GitHub adapter is a copy of github.cjs with these edits. */
const withGithub = edits =>
  loadPatched(SCM, [], { requires: { [GITHUB]: loadPatched(GITHUB, edits) } });
/** scm.cjs whose Bitbucket Data Center normalizer builds this clone URL (a JS expression over base). */
const SERVER_CLONE_URL =
  'const cloneUrl = `${base}/scm/${encode(projectKey.toLowerCase())}/${encode(slug)}.git`;';
const withServerCloneUrl = expression =>
  loadPatched(SCM, [], {
    requires: {
      [SERVER_ADAPTER]: loadPatched(SERVER_ADAPTER, [
        [SERVER_CLONE_URL, `const cloneUrl = ${expression};`],
      ]),
    },
  });

/** scm.cjs with a provider added to its capability table and nowhere else: a half-added provider. */
function halfAddedScm() {
  return loadPatched(SCM, [
    [
      '  providers: Object.freeze({\n',
      '  providers: Object.freeze({\n' +
        "    gitea: Object.freeze({ apiOrigin: 'https://gitea.example', gitOrigin: 'https://gitea.example', tokenPermissions: 'read' }),\n",
    ],
  ]);
}

describe('Feature: A provider the source manager does not implement fails closed', () => {
  it(
    'Scenario: Given a provider added only to the capability table, when it connects with or ' +
      'without an organization, then SCM_PROVIDER_FAILED is thrown and no lookup, request or Git ' +
      'run happens, so no other provider host or credential form is used',
    async t => {
      const { createSourceManagers } = halfAddedScm();
      for (const organization of [undefined, 'acme']) {
        // The fake answers like Azure DevOps for any host, so a fall-through to the Azure arm would connect.
        const { manager, requests, executions, lookups } = world(t, {
          createSourceManagers,
          handle: url =>
            url.pathname.endsWith('/_apis/git/repositories')
              ? json({
                  value: [{ id: 'r1', name: 'svc', project: { id: 'p1', name: 'Platform' } }],
                })
              : undefined,
        });
        await assert.rejects(
          manager.connect({ provider: 'gitea', token: TOKEN, organization }),
          error => {
            assert.deepEqual(
              { code: error.code, status: error.status, name: error.name },
              { code: 'SCM_PROVIDER_FAILED', status: 502, name: 'SourceManagerError' },
            );
            return true;
          },
        );
        assert.deepEqual(requests, []);
        assert.deepEqual(executions, []);
        assert.deepEqual(lookups, []);
        assert.deepEqual(manager.list(), []);
      }
    },
  );
});

/** scm.cjs whose GitHub normalizer builds a web or clone URL on a host GitHub does not own (a forging adapter). */
function forgingScm(field) {
  return withGithub([
    field === 'webUrl'
      ? [
          'const webUrl = `https://github.com/${encode(owner)}/${encode(name)}`;',
          'const webUrl = `https://evil.example/${encode(owner)}/${encode(name)}`;',
        ]
      : [
          '    cloneUrl: `${webUrl}.git`,\n    owner,',
          '    cloneUrl: `https://evil.example/${name}.git`,\n    owner,',
        ],
  ]);
}

describe('Feature: Repository URLs stay on the origin their connection owns', () => {
  for (const field of ['webUrl', 'cloneUrl']) {
    it(
      `Scenario: Given a normalizer that builds a ${field} on a foreign host, when repositories ` +
        'are listed, then SCM_INVALID_RESPONSE is thrown and Git never runs',
      async t => {
        const { manager, executions } = world(t, {
          createSourceManagers: forgingScm(field).createSourceManagers,
        });
        await assert.rejects(
          manager
            .connect({ provider: 'github', token: TOKEN })
            .then(({ id }) => manager.repositories(id)),
          {
            code: 'SCM_INVALID_RESPONSE',
          },
        );
        assert.deepEqual(executions, []);
      },
    );
  }

  it(
    'Scenario: Given a foreign URL on a disabled repository, when listed, then the exclusion comes ' +
      'first and the kept repository is listed as before',
    async t => {
      const { manager } = world(t, {
        createSourceManagers: withGithub([
          [
            'const webUrl = `https://github.com/${encode(owner)}/${encode(name)}`;',
            "const webUrl = `https://${raw.disabled ? 'evil.example' : 'github.com'}/${encode(owner)}/${encode(name)}`;",
          ],
        ]).createSourceManagers,
        handle: url =>
          url.pathname === '/user/repos'
            ? json([
                { id: 101, name: 'svc', owner: { login: 'octocat' }, default_branch: 'main' },
                { id: 102, name: 'old', owner: { login: 'octocat' }, disabled: true },
              ])
            : undefined,
      });
      const { id } = await manager.connect({ provider: 'github', token: TOKEN });
      const listed = await manager.repositories(id);
      assert.deepEqual(
        listed.repositories.map(repo => repo.name),
        ['svc'],
      );
    },
  );
});

describe('Feature: A custom host clone URL stays under the base URL and its context path', () => {
  // SERVER is https://bb.corp.example/bitbucket. Each clone URL below is refused at listing, so no repository is kept.
  const refused = {
    'outside the context path': "'https://bb.corp.example/other/x.git'",
    'beside the context path': "'https://bb.corp.example/bitbucketx/scm/prj/x.git'",
    'with its host in upper case':
      "`${base.replace('bb.corp.example', 'BB.CORP.EXAMPLE')}/scm/prj/x.git`",
    'with an explicit default port':
      "`${base.replace('bb.corp.example', 'bb.corp.example:443')}/scm/prj/x.git`",
    // The raw text starts with the base URL, but the URL parser, like Git's own URL matching, resolves the path
    // to /other/x.git, outside the context path, where the scoped Authorization header must never go.
    'whose dot segments leave the context path': '`${base}/scm/../../other/x.git`',
    'whose encoded dot segments leave the context path': '`${base}/scm/%2e%2e/%2E%2e/other/x.git`',
    'whose backslashes and dots leave the context path': '`${base}/scm\\\\..\\\\..\\\\other/x.git`',
    // A path the parser had to change is refused even when it would still resolve under the context path.
    'with a dot segment that stays under the context path': '`${base}/scm/./prj/x.git`',
  };
  for (const [name, expression] of Object.entries(refused)) {
    it(
      `Scenario: Given a Data Center normalizer that builds a clone URL ${name}, when the ` +
        'connection lists its repositories, then SCM_INVALID_RESPONSE is thrown and Git never runs',
      async t => {
        const { manager, executions } = world(t, {
          createSourceManagers: withServerCloneUrl(expression).createSourceManagers,
        });
        await assert.rejects(
          manager.connect({ provider: 'bitbucket-server', token: TOKEN, baseUrl: SERVER }),
          { code: 'SCM_INVALID_RESPONSE' },
        );
        assert.deepEqual(executions, []);
        assert.deepEqual(manager.list(), []);
      },
    );
  }
});
