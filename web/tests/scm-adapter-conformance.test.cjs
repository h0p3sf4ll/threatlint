'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { SOURCE_MANAGER_CAPABILITIES } = require('../lib/scm.cjs');
const { loadPatched } = require('./helpers/patched-module.cjs');
const {
  TOKEN,
  FOREIGN,
  SETUPS,
  json,
  respond,
  gitHeader,
  basicUser,
  transcript,
  world,
} = require('./helpers/scm-fixture.cjs');

/*
 * The source-provider conformance suite: every way of connecting (helpers/scm-fixture.cjs SETUPS) must pass the
 * same black-box checks through createSourceManagers, so a provider moved into its own adapter is proven by the
 * suite before any caller relies on the move. The provider answers are hostile: their web, clone and next URLs
 * point at another host, and excluded records carry the token.
 *
 * The expected values come from the setups and from scm-transcripts.json, recorded on the code before any move;
 * credential() is compared with scm-collector-credentials.json, the fields the Python collector reads.
 */
const FIXTURES = path.join(__dirname, 'fixtures', 'js-source-control');
const TRANSCRIPTS = JSON.parse(
  fs.readFileSync(path.join(FIXTURES, 'scm-transcripts.json'), 'utf8'),
);
const COLLECTOR = JSON.parse(
  fs.readFileSync(path.join(FIXTURES, 'scm-collector-credentials.json'), 'utf8'),
);
const provider = item => item.input.provider;
/** A GitHub-family setup with a user token: connect proves it on /user and loads no repository page. */
const userToken = item => item.expect.listPath.endsWith('/user/repos');
const githubFamily = item => provider(item).startsWith('github');

describe('Feature: Every source provider is run through the conformance suite', () => {
  it(
    'Scenario: Given the capability table and the fixtures, when compared, then every provider ' +
      'has a setup and every setup has its recorded transcript and collector fields',
    () => {
      assert.deepEqual(
        [...new Set(SETUPS.map(provider))].sort(),
        Object.keys(SOURCE_MANAGER_CAPABILITIES.providers).sort(),
        'Add a setup to SETUPS in helpers/scm-fixture.cjs for each provider in ' +
          'SOURCE_MANAGER_CAPABILITIES (web/lib/scm.cjs), and no setup for any other provider',
      );
      const names = SETUPS.map(item => item.name).sort();
      assert.deepEqual(
        Object.keys(TRANSCRIPTS).sort(),
        names,
        'Record one entry per setup name in fixtures/js-source-control/scm-transcripts.json',
      );
      assert.deepEqual(
        Object.keys(COLLECTOR).sort(),
        names,
        'Add one entry per setup name to fixtures/js-source-control/scm-collector-credentials.json',
      );
    },
  );
});

async function rejectsWith(action, code, status, message) {
  await assert.rejects(
    action,
    error => {
      assert.deepEqual(Object.keys(error).sort(), ['code', 'name', 'status', 'statusCode']);
      assert.equal(error.code, code);
      if (status !== undefined) assert.equal(error.status, status);
      assert.equal(String(error.message).includes('provider says'), false);
      return true;
    },
    message,
  );
}

/**
 * A world handler that answers the setup's repository listing (expect.listPath) with every record passed through
 * map. handler.served counts the listings it forged, so a setup whose listPath is wrong is named, not passed.
 */
const forgedListing = (item, map) => {
  const handler = async url => {
    if (url.pathname !== item.expect.listPath) return undefined;
    const response = respond(url, item);
    const nextPage = response.headers.get('x-next-page');
    const body = await response.json();
    const field = ['repositories', 'value', 'values'].find(key => Array.isArray(body[key]));
    if (!field && !Array.isArray(body))
      throw new Error(`${item.name}: no record array in the listing at ${item.expect.listPath}`);
    handler.served++;
    const forgedBody = field ? { ...body, [field]: body[field].map(map) } : body.map(map);
    return json(forgedBody, nextPage === null ? {} : { 'x-next-page': nextPage });
  };
  handler.served = 0;
  return handler;
};
/** Assert that the setup's listing was forged at least once. */
const assertServed = (item, handler) =>
  assert.ok(
    handler.served > 0,
    `${item.name}: no repository listing at expect.listPath ${item.expect.listPath} in ` +
      'helpers/scm-fixture.cjs',
  );
/** Connect and list the first repository page; a refusal from either step rejects. */
async function listWith(t, item, handle, createSourceManagers) {
  const { manager } = world(t, { installation: item.installation, handle, createSourceManagers });
  const { id } = await manager.connect(item.input);
  return manager.repositories(id);
}
/** The setup's Git credential without its scheme word, built with this token. */
const gitCredential = (item, token = TOKEN) =>
  item.expect.gitAuthorization
    ? item.expect.gitAuthorization.replace(TOKEN, token).replace(/^\S+ /, '')
    : Buffer.from(`${item.expect.gitUser}:${token}`).toString('base64');
/** Each record with value in a field its adapter keeps verbatim (a GitHub name cannot hold Base64 padding). */
const carrying = value => record =>
  'owner' in record ? { ...record, default_branch: value } : { ...record, name: value };
/** A value of the same shape as the setup's Git credential that holds no secret. */
const harmless = item => gitCredential(item, 'n'.repeat(TOKEN.length));

for (const item of SETUPS) {
  describe(`Feature: Source provider conformance for ${item.name}`, () => {
    it(
      'Scenario: Given the setup, when connect, repositories, branches and checkout run, then ' +
        'the request transcript, summaries, Git clone and credential equal the recorded golden',
      async t => {
        const { golden } = await transcript(t, item);
        assert.deepEqual(golden, TRANSCRIPTS[item.name]);
      },
    );

    it(
      'Scenario: Given the setup, when connecting, then the summary has exactly id, provider, ' +
        'label, account and host',
      async t => {
        const { summary } = await transcript(t, item);
        assert.deepEqual(Object.keys(summary), ['id', 'provider', 'label', 'account', 'host']);
        assert.match(summary.id, /^[0-9a-f-]{36}$/);
        assert.deepEqual(
          { label: summary.label, account: summary.account, host: summary.host },
          { label: item.expect.label, account: item.expect.account, host: item.expect.host },
        );
      },
    );

    it(
      'Scenario: Given the setup, when it runs, then every API request is a credential-free GET ' +
        'with manual redirects to its own origin and scope, with its own Authorization',
      async t => {
        const { requests } = await transcript(t, item);
        assert.ok(requests.length >= 4);
        for (const { url, init } of requests) {
          const parsed = new URL(url);
          assert.equal(parsed.origin, item.expect.apiOrigin, url);
          if (item.expect.apiScope)
            assert.ok(parsed.pathname.startsWith(item.expect.apiScope), url);
          assert.equal(url.includes(new URL(FOREIGN).host), false);
          assert.equal(init.method, 'GET');
          assert.equal(init.redirect, 'manual');
          assert.equal(init.credentials, 'omit');
          assert.equal(init.headers.Authorization, item.expect.apiAuthorization);
          assert.equal(init.customHost === true, item.expect.customHost === true);
        }
      },
    );

    it(
      'Scenario: Given hostile repository records, when listed, then each DTO has exactly id, ' +
        'name, fullName, defaultBranch and webUrl, built on the owned origin, and excluded ' +
        'records are absent',
      async t => {
        const { golden } = await transcript(t, item);
        const { repositories, hasMore, page } = golden.repositories;
        assert.equal(page, 1);
        assert.equal(hasMore, false);
        assert.equal(repositories.length, 1);
        assert.deepEqual(Object.keys(repositories[0]), [
          'id',
          'name',
          'fullName',
          'defaultBranch',
          'webUrl',
        ]);
        assert.equal(repositories[0].fullName, item.expect.fullName);
        assert.equal(repositories[0].webUrl, item.expect.webUrl);
        assert.equal(new URL(repositories[0].webUrl).origin, item.expect.gitOrigin);
        assert.equal(JSON.stringify(golden).includes(TOKEN), false);
      },
    );

    it(
      `Scenario: Given branch page 2 asked first, when listed, then ${item.expect.branchPaging} ` +
        'paging fetches only what it must and both pages hold their own names',
      async t => {
        const { golden } = await transcript(t, item);
        assert.deepEqual(golden.branches.page2.branches, [{ name: 'dev' }]);
        assert.deepEqual(golden.branches.page1, {
          branches: [{ name: 'main' }],
          page: 1,
          hasMore: true,
        });
        const branchRequests = golden.requests.filter(line =>
          /branches\?(?!filterText)|\/refs\?[^ ]*filter=heads%2F(?:&|\s)/.test(line),
        );
        // direct: page 2, then page 1; chained: page 1, then page 2, and page 1 is then served from memory.
        assert.equal(branchRequests.length, 2, branchRequests.join('\n'));
      },
    );

    it(
      'Scenario: Given a checkout, when Git clones, then the clone URL is on the owned origin, ' +
        'the one Authorization header is scoped to it with an allowed scheme, and argv has no token',
      async t => {
        const { executions, checkout } = await transcript(t, item);
        const clone = executions.find(run => run.args.includes('clone'));
        const cloneUrl = clone.args.at(-2);
        assert.equal(cloneUrl, item.expect.cloneUrl);
        assert.equal(new URL(cloneUrl).origin, item.expect.gitOrigin);
        const [key, value] = gitHeader(clone.env);
        assert.equal(key, `http.${cloneUrl}.extraHeader`);
        const authorization = value.replace(/^Authorization: /, '');
        if (item.expect.gitAuthorization) assert.equal(authorization, item.expect.gitAuthorization);
        else assert.equal(basicUser(authorization), item.expect.gitUser);
        for (const run of executions) assert.equal(run.args.join(' ').includes(TOKEN), false);
        assert.equal(checkout.provenance.provider, provider(item));
      },
    );

    it(
      'Scenario: Given a connection, when credential() is read, then it is frozen and holds the ' +
        'collector fields; after disconnect it throws SCM_CONNECTION_NOT_FOUND',
      async t => {
        const { manager, summary, credential } = await transcript(t, item);
        assert.equal(Object.isFrozen(credential), true);
        assert.deepEqual({ ...credential }, { ...COLLECTOR[item.name], token: TOKEN });
        manager.disconnect(summary.id);
        assert.throws(() => manager.credential(summary.id), { code: 'SCM_CONNECTION_NOT_FOUND' });
      },
    );

    for (const [label, answer, code, status] of [
      [
        '401',
        () => json({ message: 'provider says no' }, {}, 401),
        'SCM_AUTHORIZATION_FAILED',
        401,
      ],
      [
        '403 with an HTML body',
        () =>
          new Response('<html>provider says no</html>', {
            status: 403,
            headers: { 'Content-Type': 'text/html' },
          }),
        'SCM_AUTHORIZATION_FAILED',
        403,
      ],
      ['500', () => json({ message: 'provider says no' }, {}, 500), 'SCM_PROVIDER_FAILED', 502],
      [
        '200 with an HTML body',
        () =>
          new Response('<html>provider says no</html>', {
            status: 200,
            headers: { 'Content-Type': 'text/html' },
          }),
        'SCM_INVALID_RESPONSE',
        502,
      ],
    ]) {
      // A GitHub 403 on /user means an installation token, so the GitHub setups refuse on their listing instead.
      it(`Scenario: Given every answer is ${label}, when connecting, then ${code} ${status} with no provider text`, async t => {
        const { manager } = world(t, {
          installation: item.installation || (userToken(item) && label.startsWith('403')),
          handle: url =>
            label.startsWith('403') && url.pathname === '/user' ? undefined : answer(),
        });
        await rejectsWith(manager.connect(item.input), code, status);
        assert.deepEqual(manager.list(), []);
      });
    }

    it(
      'Scenario: Given a repository record with a traversal or slash segment, when listed, then ' +
        'SCM_INVALID_RESPONSE',
      async t => {
        const forge = record =>
          'path_with_namespace' in record
            ? { ...record, path_with_namespace: 'acme/../svc' }
            : 'slug' in record
              ? { ...record, slug: 'acme/svc' }
              : { ...record, name: '..' };
        const handler = forgedListing(item, forge);
        const { manager } = world(t, { installation: item.installation, handle: handler });
        const connecting = manager.connect(item.input);
        // A user-token GitHub setup connects on /user and loads no repository page; every other setup loads its
        // first page during connect, so connect itself must refuse the record.
        if (userToken(item)) {
          const { id } = await connecting;
          assert.equal(
            handler.served,
            0,
            `${item.name}: connect loaded its listing at ${item.expect.listPath}`,
          );
          await rejectsWith(
            manager.repositories(id),
            'SCM_INVALID_RESPONSE',
            502,
            `${item.name}: a traversal record in its listing at ${item.expect.listPath} was listed`,
          );
        } else
          await rejectsWith(
            connecting,
            'SCM_INVALID_RESPONSE',
            502,
            `${item.name}: connect accepted a traversal record in its listing at ` +
              item.expect.listPath,
          );
        assertServed(item, handler);
      },
    );

    it(
      'Scenario: Given a kept repository whose name (on GitHub, its default branch) embeds the ' +
        'setup own Git credential, when listed, then SCM_INVALID_RESPONSE, while the same shape ' +
        'without the token is listed',
      async t => {
        const control = `x${harmless(item)}`;
        const listed = await listWith(t, item, forgedListing(item, carrying(control)));
        assert.equal(
          JSON.stringify(listed.repositories).includes(control),
          true,
          `${item.name}: the harmless value was not listed from ${item.expect.listPath}`,
        );
        const handler = forgedListing(item, carrying(`x${gitCredential(item)}`));
        await rejectsWith(
          listWith(t, item, handler),
          'SCM_INVALID_RESPONSE',
          502,
          `${item.name}: a kept repository carrying its Git credential was listed`,
        );
        assertServed(item, handler);
      },
    );

    if (item.expect.customHost)
      it(
        'Scenario: Given a custom host resolving to a private address where private hosts are not ' +
          'allowed, or to loopback in any IPv6 spelling where they are, when connecting, then it ' +
          'is refused before a socket opens',
        async t => {
          const privateHost = world(t, {
            nativeFetch: true,
            lookup: () => [{ address: '10.0.0.7', family: 4 }],
          });
          await rejectsWith(privateHost.manager.connect(item.input), 'SCM_PRIVATE_HOST', 400);
          for (const address of ['::1', '::ffff:127.0.0.1', '0:0:0:0:0:0:0:1', 'fe80::1%eth0']) {
            const loopback = world(t, {
              nativeFetch: true,
              allowPrivateHosts: true,
              lookup: () => [{ address, family: 6 }],
            });
            await rejectsWith(loopback.manager.connect(item.input), 'SCM_PROVIDER_FAILED', 502);
          }
        },
      );
  });
}

describe('Feature: The core refuses an echo of any adapter own credential', () => {
  it(
    'Scenario: Given a test-only adapter whose Git Basic username is alice, when a kept repository ' +
      'name embeds its Git credential, then SCM_INVALID_RESPONSE, while the same shape without ' +
      'the token is listed',
    async t => {
      const gitlab = path.join(__dirname, '..', 'lib', 'scm-providers', 'gitlab.cjs');
      const { createSourceManagers } = loadPatched(
        path.join(__dirname, '..', 'lib', 'scm.cjs'),
        [],
        {
          requires: {
            [gitlab]: loadPatched(gitlab, [
              [
                "basicAuthorization('oauth2', connection.token)",
                "basicAuthorization('alice', connection.token)",
              ],
            ]),
          },
        },
      );
      const item = SETUPS.find(entry => entry.name === 'gitlab-com');
      const alice = { ...item, expect: { ...item.expect, gitUser: 'alice' } };
      const control = `x${harmless(alice)}`;
      const listed = await listWith(
        t,
        alice,
        forgedListing(alice, carrying(control)),
        createSourceManagers,
      );
      assert.equal(
        JSON.stringify(listed.repositories).includes(control),
        true,
        `alice on ${alice.name}: the harmless value was not listed from ${alice.expect.listPath}`,
      );
      await rejectsWith(
        listWith(
          t,
          alice,
          forgedListing(alice, carrying(`x${gitCredential(alice)}`)),
          createSourceManagers,
        ),
        'SCM_INVALID_RESPONSE',
        502,
      );
    },
  );

  it(
    'Scenario: Given a test-only adapter whose apiAuthorization returns undefined, when a ' +
      'repository named undefined-service is listed, then it is kept',
    async t => {
      const gitlab = path.join(__dirname, '..', 'lib', 'scm-providers', 'gitlab.cjs');
      const { createSourceManagers } = loadPatched(
        path.join(__dirname, '..', 'lib', 'scm.cjs'),
        [],
        {
          requires: {
            [gitlab]: loadPatched(gitlab, [
              ['  apiAuthorization: bearer,\n', '  apiAuthorization: () => undefined,\n'],
            ]),
          },
        },
      );
      const item = SETUPS.find(entry => entry.name === 'gitlab-com');
      const listed = await listWith(
        t,
        item,
        forgedListing(item, carrying('undefined-service')),
        createSourceManagers,
      );
      assert.deepEqual(
        listed.repositories.map(repository => repository.name),
        ['undefined-service'],
        `${item.name}: a repository whose name holds the word undefined was refused`,
      );
    },
  );
});

describe('Feature: No source provider reaches another provider origin or credential form', () => {
  it(
    'Scenario: Given every pair of providers A and B, when A runs end to end, then no request and ' +
      'no Git header of A goes to an origin B owns, and A uses none of B Basic usernames',
    async t => {
      const runs = [];
      for (const item of SETUPS) {
        const run = await transcript(t, item);
        const clone = run.executions.find(entry => entry.args.includes('clone'));
        const header = gitHeader(clone.env)[1].replace(/^Authorization: /, '');
        runs.push({
          item,
          origins: new Set([
            ...run.requests.map(request => new URL(request.url).origin),
            new URL(clone.args.at(-2)).origin,
          ]),
          users: new Set(
            [
              ...run.requests.map(request => basicUser(request.init.headers.Authorization)),
              basicUser(header),
            ].filter(user => user !== null),
          ),
          owned: new Set([item.expect.apiOrigin, item.expect.gitOrigin]),
        });
      }
      for (const a of runs)
        for (const b of runs) {
          if (provider(a.item) === provider(b.item)) continue;
          for (const origin of a.origins)
            assert.equal(
              b.owned.has(origin),
              false,
              `${a.item.name} reached ${b.item.name} ${origin}`,
            );
          // The GitHub products (github.com, GHE.com, Enterprise Server) share GitHub's Git username, each on its
          // own origin, which the check above holds apart.
          if (githubFamily(a.item) && githubFamily(b.item)) continue;
          for (const user of a.users)
            assert.equal(
              b.users.has(user),
              false,
              `${a.item.name} used ${b.item.name} user "${user}"`,
            );
        }
    },
  );

  it(
    'Scenario: Given the capability table, when its fixed origins are compared, then no two ' +
      'providers share an API or Git origin',
    () => {
      const origins = Object.values(SOURCE_MANAGER_CAPABILITIES.providers)
        .flatMap(entry => [...new Set([entry.apiOrigin, entry.gitOrigin])])
        .filter(Boolean);
      assert.equal(new Set(origins).size, origins.length);
    },
  );
});
