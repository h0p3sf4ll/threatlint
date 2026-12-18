'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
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
        "    'unregistered-example': Object.freeze({ apiOrigin: 'https://unregistered.example', gitOrigin: 'https://unregistered.example', tokenPermissions: 'read' }),\n",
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
          manager.connect({ provider: 'unregistered-example', token: TOKEN, organization }),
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

/**
 * scm.cjs whose GitHub normalizer builds a web or clone URL on a host GitHub does not own (a forging adapter). Only
 * the named field is foreign: the clone URL is otherwise derived from the web URL, so the web URL variant keeps
 * the clone URL on github.com and only the web URL check can refuse it.
 */
function forgingScm(field) {
  return withGithub(
    field === 'webUrl'
      ? [
          [
            'const webUrl = `${connection.webBase || GITHUB_WEB}/${encode(owner)}/${encode(name)}`;',
            'const webUrl = `https://evil.example/${encode(owner)}/${encode(name)}`;',
          ],
          [
            '    cloneUrl: `${webUrl}.git`,\n    owner,',
            '    cloneUrl: `https://github.com/${encode(owner)}/${encode(name)}.git`,\n    owner,',
          ],
        ]
      : [
          [
            '    cloneUrl: `${webUrl}.git`,\n    owner,',
            '    cloneUrl: `https://evil.example/${name}.git`,\n    owner,',
          ],
        ],
  );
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
            'const webUrl = `${connection.webBase || GITHUB_WEB}/${encode(owner)}/${encode(name)}`;',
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
    // The parser reports an empty search and hash for a bare delimiter, so the raw text itself is checked.
    'ending in an empty query delimiter': '`${base}/scm/prj/x.git?`',
    'ending in an empty fragment delimiter': '`${base}/scm/prj/x.git#`',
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

describe('Feature: A Data Center personal project key that is a dot segment is refused', () => {
  // A personal repository lives under ~USER, and its web URL is built as users/USER/repos/...
  for (const key of ['~.', '~..']) {
    it(
      `Scenario: Given a Data Center listing whose repository has the personal project key ${key}, ` +
        'when the connection is made, then SCM_INVALID_RESPONSE is thrown, nothing is listed and ' +
        'Git never runs',
      async t => {
        const { manager, executions } = world(t, {
          handle: url =>
            url.pathname === '/bitbucket/rest/api/1.0/repos'
              ? json({
                  values: [{ id: 5, slug: 'svc', name: 'svc', project: { key } }],
                  isLastPage: true,
                })
              : undefined,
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

  it(
    'Scenario: Given the Data Center adapter, when it normalizes a record whose personal project ' +
      'key is ~. or ~.., then the adapter itself throws SCM_INVALID_RESPONSE, while ~alice is kept',
    () => {
      const adapter = require(SERVER_ADAPTER);
      const record = key => ({ id: 5, slug: 'svc', name: 'svc', project: { key } });
      const connection = { apiBase: SERVER };
      for (const key of ['~.', '~..'])
        assert.throws(() => adapter.normalize(connection, record(key)), {
          code: 'SCM_INVALID_RESPONSE',
        });
      assert.equal(
        adapter.normalize(connection, record('~alice')).webUrl,
        `${SERVER}/users/alice/repos/svc/browse`,
      );
    },
  );
});

/**
 * scm.cjs whose listing skips the clone URL check and whose GitHub normalizer builds its clone URL on a foreign host,
 * so only the check repeated in checkout stands between that URL and Git. allocations counts repository directories.
 */
function checkoutOnlyScm() {
  const scm = loadPatched(
    SCM,
    [
      [
        '  assertOwned(connection, repo.cloneUrl);\n  return Object.freeze(repo);',
        '  return Object.freeze(repo);',
      ],
    ],
    {
      requires: {
        [GITHUB]: loadPatched(GITHUB, [
          [
            '    cloneUrl: `${webUrl}.git`,\n    owner,',
            '    cloneUrl: `https://evil.example/${name}.git`,\n    owner,',
          ],
        ]),
      },
    },
  );
  const counted = { allocations: 0 };
  counted.createSourceManagers = options =>
    scm.createSourceManagers({
      ...options,
      createRepositoryDirectory: prefix => {
        counted.allocations++;
        return options.createRepositoryDirectory(prefix);
      },
    });
  return counted;
}

describe('Feature: Checkout refuses a foreign clone URL before any lookup or directory', () => {
  it(
    'Scenario: Given a repository whose clone URL is on a foreign host, when it is checked out, ' +
      'then SCM_INVALID_RESPONSE is thrown before any name lookup, directory or Git run',
    async t => {
      const scm = checkoutOnlyScm();
      const { manager, executions, lookups, root } = world(t, {
        createSourceManagers: scm.createSourceManagers,
      });
      const { id } = await manager.connect({ provider: 'github', token: TOKEN });
      const [repo] = (await manager.repositories(id)).repositories;
      await assert.rejects(manager.checkout(id, { repositoryId: repo.id }), {
        code: 'SCM_INVALID_RESPONSE',
      });
      assert.deepEqual(lookups, []);
      assert.equal(scm.allocations, 0);
      assert.deepEqual(fs.readdirSync(root), []);
      assert.deepEqual(executions, []);
    },
  );
});

describe('Feature: Only an adapter allowed the inventory budget gets the inventory deadline', () => {
  /** scm.cjs whose Data Center adapter forces paging.budget to 'inventory', optionally with inventoryBudget. */
  const forcedInventory = inventoryBudget =>
    loadPatched(SCM, [], {
      requires: {
        [SERVER_ADAPTER]: loadPatched(SERVER_ADAPTER, [
          [
            'connection.paging ||= { start: 0 };',
            "connection.paging ||= { start: 0, budget: 'inventory' };",
          ],
          ...(inventoryBudget ? [['  inventoryBudget: false,', '  inventoryBudget: true,']] : []),
        ]),
      },
    });
  /** The setTimeout delays one repositories() call asks for. */
  async function listingDelays(t, createSourceManagers) {
    const { manager } = world(t, { createSourceManagers });
    const { id } = await manager.connect({
      provider: 'bitbucket-server',
      token: TOKEN,
      baseUrl: SERVER,
    });
    const timers = t.mock.method(globalThis, 'setTimeout');
    await manager.repositories(id);
    const delays = timers.mock.calls.map(call => call.arguments[1]);
    timers.mock.restore();
    return delays;
  }

  it(
    'Scenario: Given a Data Center connection whose paging.budget is forced to inventory, when ' +
      'repositories are listed, then the listing gets LIST_TIMEOUT_MS and never the inventory deadline',
    async t => {
      const delays = await listingDelays(t, forcedInventory(false).createSourceManagers);
      assert.ok(delays.includes(30_000), String(delays));
      assert.equal(delays.includes(120_000), false, String(delays));
    },
  );

  it(
    'Scenario: Given the same connection on an adapter with inventoryBudget, when repositories ' +
      'are listed, then the listing gets the 120 s inventory deadline',
    async t => {
      const delays = await listingDelays(t, forcedInventory(true).createSourceManagers);
      assert.ok(delays.includes(120_000), String(delays));
    },
  );
});
