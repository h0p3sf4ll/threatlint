'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  TOKEN,
  EMAIL,
  SERVER,
  SETUPS,
  json,
  world,
  gitHeader,
} = require('./helpers/scm-fixture.cjs');

// Characterization of web/lib/scm.cjs per provider, on synthetic answers only (helpers/scm-fixture.cjs).
const setup = name => SETUPS.find(item => item.name === name);

async function rejectsWith(action, code, status) {
  await assert.rejects(action, error => {
    assert.deepEqual(Object.keys(error).sort(), ['code', 'name', 'status', 'statusCode']);
    assert.equal(error.name, 'SourceManagerError');
    assert.equal(error.code, code);
    assert.equal(error.statusCode, error.status);
    if (status !== undefined) assert.equal(error.status, status);
    return true;
  });
}

describe('Feature: Connect validation order per provider', () => {
  const BAD_TOKEN = 'short';
  const cases = [
    ['github', { token: BAD_TOKEN, organization: 'not a slug!' }, 'SCM_INVALID_TOKEN'],
    ['github', { organization: 'not a slug!', email: EMAIL }, 'SCM_INVALID_ORGANIZATION'],
    ['github', { organization: 'a'.repeat(40) }, 'SCM_INVALID_ORGANIZATION'],
    ['github', { organization: '' }, 'SCM_INVALID_ORGANIZATION'],
    ['github', { email: EMAIL, baseUrl: SERVER }, 'SCM_INVALID_EMAIL'],
    ['github', { baseUrl: SERVER }, 'SCM_INVALID_INPUT'],
    ['azure-devops', { token: BAD_TOKEN }, 'SCM_INVALID_TOKEN'],
    ['azure-devops', {}, 'SCM_INVALID_ORGANIZATION'],
    ['azure-devops', { organization: '', email: EMAIL }, 'SCM_INVALID_ORGANIZATION'],
    ['azure-devops', { organization: 'contoso', email: EMAIL }, 'SCM_INVALID_EMAIL'],
    ['azure-devops', { organization: 'contoso', baseUrl: SERVER }, 'SCM_INVALID_INPUT'],
    ['bitbucket', { token: BAD_TOKEN }, 'SCM_INVALID_TOKEN'],
    ['bitbucket', { email: 'not-an-email' }, 'SCM_INVALID_ORGANIZATION'],
    ['bitbucket', { organization: 'acme', email: 'not-an-email' }, 'SCM_INVALID_EMAIL'],
    ['bitbucket', { organization: 'acme', email: 'a:b@example.test' }, 'SCM_INVALID_EMAIL'],
    ['bitbucket', { organization: 'acme', baseUrl: SERVER }, 'SCM_INVALID_INPUT'],
    ['bitbucket-server', { token: BAD_TOKEN }, 'SCM_INVALID_TOKEN'],
    ['bitbucket-server', { organization: '' }, 'SCM_INVALID_ORGANIZATION'],
    ['bitbucket-server', { organization: 'x', email: EMAIL }, 'SCM_INVALID_ORGANIZATION'],
    ['bitbucket-server', { email: EMAIL }, 'SCM_INVALID_EMAIL'],
    ['bitbucket-server', {}, 'SCM_INVALID_HOST'],
    ['bitbucket-server', { baseUrl: '' }, 'SCM_INVALID_HOST'],
    ['bitbucket-server', { baseUrl: 'http://bb.corp.example' }, 'SCM_INVALID_HOST'],
    ['bitbucket-server', { baseUrl: 'https://u:p@bb.corp.example' }, 'SCM_INVALID_HOST'],
    ['gitlab', { token: BAD_TOKEN, organization: 'a/../b' }, 'SCM_INVALID_TOKEN'],
    ['gitlab', { organization: 'a/../b', email: EMAIL }, 'SCM_INVALID_ORGANIZATION'],
    ['gitlab', { email: EMAIL, baseUrl: 'http://x' }, 'SCM_INVALID_EMAIL'],
    ['gitlab', { baseUrl: 'http://gitlab.corp.example' }, 'SCM_INVALID_HOST'],
    ['gitlab', { baseUrl: 'https://gitlab.com/sub' }, 'SCM_INVALID_HOST'],
    ['gitlab', { baseUrl: 'https://gitlab.com:8443' }, 'SCM_INVALID_HOST'],
  ];
  for (const [provider, fields, code] of cases) {
    it(`Scenario: Given ${provider} with ${JSON.stringify(fields)}, when connecting, then ${code} and no request`, async t => {
      const { manager, requests, lookups } = world(t);
      await rejectsWith(manager.connect({ provider, token: TOKEN, ...fields }), code, 400);
      assert.deepEqual(requests, []);
      assert.deepEqual(lookups, []);
    });
  }

  it(
    'Scenario: Given GitLab with a blank group and a blank base URL, when connecting, then both ' +
      'mean none: gitlab.com and every member project',
    async t => {
      const { manager, requests } = world(t);
      const summary = await manager.connect({
        provider: 'gitlab',
        token: TOKEN,
        organization: '',
        baseUrl: '',
      });
      assert.equal(summary.label, 'GitLab · gitlab.com');
      assert.equal(new URL(requests[0].url).pathname, '/api/v4/projects');
      assert.equal(new URL(requests[0].url).searchParams.get('membership'), 'true');
    },
  );

  it('Scenario: Given a blank email with any provider, when connecting, then it means none', async t => {
    const { manager, requests } = world(t);
    await manager.connect({ provider: 'bitbucket', token: TOKEN, organization: 'acme', email: '' });
    assert.equal(requests[0].init.headers.Authorization, `Bearer ${TOKEN}`);
    await manager.connect({ provider: 'github', token: TOKEN, email: '' });
  });
});

describe('Feature: Token echoes are refused for every provider', () => {
  // Distinct from its own encodings: RFC 3986 encodes ( ) and !. Every form is a valid branch name, so a refusal
  // can only come from the echo check.
  const ECHO = 'synthetic(echo)token!0001';
  const encode = value =>
    encodeURIComponent(value).replace(
      /[!'()*]/g,
      char => `%${char.codePointAt(0).toString(16).toUpperCase()}`,
    );
  const basic = user => Buffer.from(`${user}:${ECHO}`).toString('base64');
  // 'x-token-auth' and 'oauth2' are multiples of three bytes, so their Basic forms contain the ':' form and add
  // nothing observable; they are listed so the matrix names every form a source sends.
  const FORMS = {
    raw: ECHO,
    'RFC 3986': encode(ECHO),
    "':' Basic": basic(''),
    'x-access-token Basic': basic('x-access-token'),
    'x-token-auth Basic': basic('x-token-auth'),
    'x-bitbucket-api-token-auth Basic': basic('x-bitbucket-api-token-auth'),
    'oauth2 Basic': basic('oauth2'),
  };
  const branchList = (name, form) => url => {
    const path = url.pathname;
    if (name.startsWith('github') && path.endsWith('/repos/octocat/svc/branches'))
      return json([{ name: form }]);
    if (name === 'azure-devops' && path.endsWith('/refs'))
      return json({ value: [{ name: `refs/heads/${form}` }] });
    if (name.startsWith('bitbucket-') && path.endsWith('/svc/refs/branches'))
      return json({ values: [{ name: form }] });
    if (name === 'bitbucket-server' && path.endsWith('/svc/branches'))
      return json({ values: [{ displayId: form }], isLastPage: true });
    if (name.startsWith('gitlab') && path.endsWith('/projects/7/repository/branches'))
      return json([{ name: form }], { 'x-next-page': '' });
    return undefined;
  };
  for (const item of SETUPS) {
    const forms = {
      ...FORMS,
      ...(item.input.email ? { 'email Basic': basic(item.input.email) } : {}),
    };
    it(
      `Scenario: Given a ${item.name} branch list echoing the token in each form ` +
        `(${Object.keys(forms).join(', ')}), when listed, then SCM_INVALID_RESPONSE`,
      async t => {
        for (const form of Object.values(forms)) {
          const { manager } = world(t, {
            installation: item.installation,
            handle: branchList(item.name, form),
          });
          const { id } = await manager.connect({ ...item.input, token: ECHO });
          const [repo] = (await manager.repositories(id)).repositories;
          await rejectsWith(manager.branches(id, repo.id), 'SCM_INVALID_RESPONSE', 502);
        }
        const { manager } = world(t, {
          installation: item.installation,
          handle: branchList(item.name, 'main'),
        });
        const { id } = await manager.connect({ ...item.input, token: ECHO });
        const [repo] = (await manager.repositories(id)).repositories;
        assert.deepEqual((await manager.branches(id, repo.id)).branches, [{ name: 'main' }]);
      },
    );
  }

  it('Scenario: Given a GitHub login equal to the token, when connecting, then SCM_INVALID_RESPONSE', async t => {
    const { manager } = world(t, {
      handle: url => (url.pathname === '/user' ? json({ login: TOKEN }) : undefined),
    });
    await rejectsWith(manager.connect(setup('github-user').input), 'SCM_INVALID_RESPONSE', 502);
    assert.deepEqual(manager.list(), []);
  });

  it(
    'Scenario: Given an Azure DevOps continuation token carrying the RFC 3986 token form, when ' +
      'branches are listed, then SCM_INVALID_RESPONSE',
    async t => {
      const { manager } = world(t, {
        handle: url =>
          url.pathname.endsWith('/refs')
            ? json(
                { value: [{ name: 'refs/heads/main' }] },
                { 'x-ms-continuationtoken': `c${encode(ECHO)}` },
              )
            : undefined,
      });
      const { id } = await manager.connect({ ...setup('azure-devops').input, token: ECHO });
      const [repo] = (await manager.repositories(id)).repositories;
      await rejectsWith(manager.branches(id, repo.id), 'SCM_INVALID_RESPONSE', 502);
    },
  );

  it(
    'Scenario: Given disabled or archived repositories whose name is the token, when listed, then ' +
      'they are skipped silently and the kept repository is listed',
    async t => {
      for (const name of ['github-user', 'azure-devops', 'gitlab-com']) {
        const { manager } = world(t);
        const { id } = await manager.connect(setup(name).input);
        const listed = (await manager.repositories(id)).repositories;
        assert.deepEqual(
          listed.map(repo => repo.name),
          ['svc'],
          name,
        );
      }
    },
  );
});

describe('Feature: Credential refresh is for GitHub App installations only', () => {
  for (const item of SETUPS.filter(entry => !entry.installation)) {
    it(
      `Scenario: Given a ${item.name} connection, when refreshed with a malformed or a valid ` +
        'token, then SCM_INVALID_INPUT comes before any token check or request',
      async t => {
        const { manager, requests } = world(t);
        const { id } = await manager.connect(item.input);
        const before = requests.length;
        await rejectsWith(
          manager.refreshCredential(id, { token: 'bad token' }),
          'SCM_INVALID_INPUT',
          400,
        );
        await rejectsWith(
          manager.refreshCredential(id, { token: 'v'.repeat(40) }),
          'SCM_INVALID_INPUT',
          400,
        );
        assert.equal(requests.length, before);
        assert.equal(manager.credential(id).token, TOKEN);
      },
    );
  }
});

describe('Feature: Provider fallbacks happen only on their own status', () => {
  it(
    'Scenario: Given GitHub answering /user with 401, when connecting, then the connection fails ' +
      'with 401 and no installation listing is tried',
    async t => {
      const { manager, requests } = world(t, {
        handle: url =>
          url.pathname === '/user' ? json({ message: 'Bad credentials' }, {}, 401) : undefined,
      });
      await rejectsWith(
        manager.connect(setup('github-user').input),
        'SCM_AUTHORIZATION_FAILED',
        401,
      );
      assert.deepEqual(
        requests.map(request => new URL(request.url).pathname),
        ['/user'],
      );
    },
  );

  it(
    'Scenario: Given an installation token that reaches no repository, when connecting with and ' +
      'without an organization, then the account is "GitHub App installation" and the label ' +
      'uses the organization first',
    async t => {
      const empty = url =>
        url.pathname === '/installation/repositories'
          ? json({ repositories: [], total_count: 0 })
          : undefined;
      const plain = world(t, { installation: true, handle: empty });
      const summary = await plain.manager.connect({ provider: 'github', token: TOKEN });
      assert.equal(summary.account, 'GitHub App installation');
      assert.equal(summary.label, 'GitHub · GitHub App installation');
      const filtered = world(t, { installation: true });
      const scoped = await filtered.manager.connect({
        provider: 'github',
        token: TOKEN,
        organization: 'Acme',
      });
      assert.equal(scoped.account, 'GitHub App installation');
      assert.equal(scoped.label, 'GitHub · acme');
    },
  );

  for (const [status, expected] of [
    [500, 'fallback'],
    [404, 'fallback'],
    [401, 'SCM_AUTHORIZATION_FAILED'],
    [403, 'SCM_AUTHORIZATION_FAILED'],
  ]) {
    it(
      `Scenario: Given a Data Center default-branch request answering ${status}, when checking ` +
        `out without a branch, then ${expected === 'fallback' ? 'the pre-7.6 /branches/default is asked' : expected}`,
      async t => {
        const { manager, requests, executions } = world(t, {
          handle: url => {
            if (url.pathname.endsWith('/svc/default-branch')) return json({}, {}, status);
            if (url.pathname.endsWith('/svc/branches/default'))
              return json({ displayId: 'main', id: 'refs/heads/main' });
            return undefined;
          },
        });
        const { id } = await manager.connect(setup('bitbucket-server').input);
        const [repo] = (await manager.repositories(id)).repositories;
        const asked = () =>
          requests.map(request => new URL(request.url).pathname).filter(p => p.includes('default'));
        if (expected === 'fallback') {
          const result = await manager.checkout(id, { repositoryId: repo.id });
          assert.equal(result.provenance.branch, 'main');
          assert.deepEqual(asked(), [
            '/bitbucket/rest/api/1.0/projects/PRJ/repos/svc/default-branch',
            '/bitbucket/rest/api/1.0/projects/PRJ/repos/svc/branches/default',
          ]);
        } else {
          await rejectsWith(manager.checkout(id, { repositoryId: repo.id }), expected, status);
          assert.deepEqual(asked(), [
            '/bitbucket/rest/api/1.0/projects/PRJ/repos/svc/default-branch',
          ]);
          assert.deepEqual(executions, []);
        }
      },
    );
  }
});

describe('Feature: Response byte budgets per request', () => {
  const API = 4 * 1024 * 1024;
  const INVENTORY = 32 * 1024 * 1024;
  for (const item of SETUPS.filter(entry => entry.name !== 'azure-devops')) {
    it(
      `Scenario: Given a ${item.name} first answer declaring ${API + 1} bytes, when connecting, ` +
        `then SCM_RESPONSE_TOO_LARGE, and ${API} bytes are accepted`,
      async t => {
        const sized = length => url => {
          const response = require('./helpers/scm-fixture.cjs').respond(url, item);
          response.headers.set('content-length', String(length));
          return response;
        };
        const over = world(t, { installation: item.installation, handle: sized(API + 1) });
        await rejectsWith(over.manager.connect(item.input), 'SCM_RESPONSE_TOO_LARGE', 502);
        const at = world(t, { installation: item.installation, handle: sized(API) });
        await at.manager.connect(item.input);
      },
    );
  }

  it(
    'Scenario: Given an Azure DevOps organization list over the API budget, when connecting, ' +
      'then it pages projects, whose repository lists may use the inventory budget and no more',
    async t => {
      const answers = within => url => {
        if (url.pathname === '/contoso/_apis/git/repositories')
          return json({ value: [] }, { 'content-length': String(API + 1) });
        if (url.pathname === '/contoso/_apis/projects') return json({ value: [{ id: 'proj-1' }] });
        if (url.pathname === '/contoso/proj-1/_apis/git/repositories')
          return json(
            { value: [{ id: 'repo-1', name: 'svc', project: { id: 'proj-1', name: 'Platform' } }] },
            { 'content-length': String(within ? INVENTORY : INVENTORY + 1) },
          );
        return undefined;
      };
      const ok = world(t, { handle: answers(true) });
      const summary = await ok.manager.connect(setup('azure-devops').input);
      assert.equal(summary.label, 'Azure DevOps · contoso');
      assert.deepEqual(
        ok.requests.map(request => new URL(request.url).pathname),
        [
          '/contoso/_apis/git/repositories',
          '/contoso/_apis/projects',
          '/contoso/proj-1/_apis/git/repositories',
        ],
      );
      const over = world(t, { handle: answers(false) });
      await rejectsWith(
        over.manager.connect(setup('azure-devops').input),
        'SCM_RESPONSE_TOO_LARGE',
        502,
      );
    },
  );
});

describe('Feature: Request and listing time budgets', () => {
  const flush = () => new Promise(resolve => setImmediate(resolve));
  // Each simulated second drains this many macrotask turns first, so pending awaits register their timers.
  const FLUSH_ROUNDS = 25;
  const stall = () => new Promise(() => {});
  const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
  /** Tracks a promise without awaiting it, so fake time can advance while it is pending. */
  function track(promise) {
    const state = { outcome: 'pending' };
    promise.then(
      value => {
        state.outcome = value;
      },
      error => {
        state.outcome = error;
      },
    );
    return state;
  }
  async function advance(t, seconds) {
    for (let second = 0; second < seconds; second++) {
      for (let round = 0; round < FLUSH_ROUNDS; round++) await flush();
      t.mock.timers.tick(1000);
    }
    for (let round = 0; round < FLUSH_ROUNDS; round++) await flush();
  }
  async function timedOutBetween(t, state, before, after) {
    await advance(t, before);
    assert.equal(state.outcome, 'pending', `still pending at ${before} s`);
    await advance(t, after - before);
    assert.equal(state.outcome?.code, 'SCM_TIMEOUT', `timed out by ${after} s`);
    assert.deepEqual(Object.keys(state.outcome).sort(), ['code', 'name', 'status', 'statusCode']);
    assert.equal(state.outcome.status, 504);
  }
  const API = 4 * 1024 * 1024;
  /** Azure DevOps whose organization list is over the API budget, so connect walks project pages. */
  const azurePaged =
    ({ projects = ['proj-1'], projectsList, projectRepositories }) =>
    async url => {
      if (url.pathname === '/contoso/_apis/git/repositories')
        return json({ value: [] }, { 'content-length': String(API + 1) });
      if (url.pathname === '/contoso/_apis/projects') {
        if (projectsList) return projectsList();
        return json({ value: projects.map(id => ({ id })) });
      }
      const project = /^\/contoso\/([^/]+)\/_apis\/git\/repositories$/.exec(url.pathname);
      if (project) {
        if (projectRepositories) await projectRepositories(project[1]);
        return json({
          value: [
            {
              id: `repo-${project[1]}`,
              name: 'svc',
              project: { id: project[1], name: 'Platform' },
            },
          ],
        });
      }
      return undefined;
    };

  it(
    'Scenario: Given an Azure DevOps project list that never answers, when connecting in paged ' +
      'mode, then it is still pending at 14 s and fails with SCM_TIMEOUT by 16 s (the api budget)',
    async t => {
      t.mock.timers.enable({ apis: ['setTimeout'] });
      const { manager } = world(t, { handle: azurePaged({ projectsList: stall }) });
      const state = track(manager.connect(setup('azure-devops').input));
      await timedOutBetween(t, state, 14, 16);
      assert.deepEqual(manager.list(), []);
    },
  );

  it(
    'Scenario: Given an Azure DevOps project repository list that never answers, when connecting ' +
      'in paged mode, then it is still pending at 119 s and fails with SCM_TIMEOUT by 121 s ' +
      '(the inventory budget)',
    async t => {
      t.mock.timers.enable({ apis: ['setTimeout'] });
      const { manager, requests } = world(t, {
        handle: azurePaged({ projectRepositories: stall }),
      });
      const state = track(manager.connect(setup('azure-devops').input));
      await timedOutBetween(t, state, 119, 121);
      assert.equal(requests.at(-1).url.includes('/contoso/proj-1/_apis/git/repositories'), true);
      assert.deepEqual(manager.list(), []);
    },
  );

  it(
    'Scenario: Given an Azure DevOps paged listing whose project batches take 50 s each, when a ' +
      'search must walk three batches, then it survives past 30 s, is pending at 119 s and fails ' +
      'with SCM_TIMEOUT by 121 s',
    async t => {
      let slow = false;
      const projects = Array.from({ length: 16 }, (_, index) => `p${index}`);
      const { manager } = world(t, {
        handle: azurePaged({
          projects,
          projectRepositories: () => (slow ? wait(50_000) : undefined),
        }),
      });
      const { id } = await manager.connect(setup('azure-devops').input);
      t.mock.timers.enable({ apis: ['setTimeout'] });
      slow = true;
      const state = track(manager.repositories(id, { search: 'no-such-repository' }));
      await advance(t, 31);
      assert.equal(state.outcome, 'pending', 'still pending past the 30 s listing budget');
      await timedOutBetween(t, state, 119 - 31, 121 - 31);
    },
  );

  it(
    'Scenario: Given a Data Center default branch that fails after 10 s and a fallback that never ' +
      'answers, when checking out without a branch, then it is pending at 14 s and fails with ' +
      'SCM_TIMEOUT by 16 s, before the fallback request reaches its own 15 s, and Git never runs',
    async t => {
      let slow = false;
      const { manager, requests, executions } = world(t, {
        handle: async url => {
          if (!slow) return undefined;
          if (url.pathname.endsWith('/svc/default-branch')) {
            await wait(10_000);
            return json({}, {}, 500);
          }
          if (url.pathname.endsWith('/svc/branches/default')) return stall();
          return undefined;
        },
      });
      const { id } = await manager.connect(setup('bitbucket-server').input);
      const [repo] = (await manager.repositories(id)).repositories;
      t.mock.timers.enable({ apis: ['setTimeout'] });
      slow = true;
      const state = track(manager.checkout(id, { repositoryId: repo.id }));
      await timedOutBetween(t, state, 14, 16);
      assert.equal(requests.at(-1).url.endsWith('/svc/branches/default'), true);
      assert.deepEqual(executions, []);
    },
  );

  it(
    'Scenario: Given a Data Center default-branch request that never answers, when checking out ' +
      'without a branch, then it is pending at 14 s and fails with SCM_TIMEOUT by 16 s',
    async t => {
      let slow = false;
      const { manager, executions } = world(t, {
        handle: url => (slow && url.pathname.endsWith('/svc/default-branch') ? stall() : undefined),
      });
      const { id } = await manager.connect(setup('bitbucket-server').input);
      const [repo] = (await manager.repositories(id)).repositories;
      t.mock.timers.enable({ apis: ['setTimeout'] });
      slow = true;
      const state = track(manager.checkout(id, { repositoryId: repo.id }));
      await timedOutBetween(t, state, 14, 16);
      assert.deepEqual(executions, []);
    },
  );
});

describe('Feature: Token types name a GitHub App installation or a Microsoft Entra access token', () => {
  for (const [provider, fields, tokenType] of [
    ['github', {}, 'bearer'],
    ['azure-devops', { organization: 'contoso' }, 'installation'],
    ['bitbucket', { organization: 'acme' }, 'bearer'],
    ['gitlab', {}, 'installation'],
    ['github', {}, 'user'],
  ])
    it(`Scenario: Given ${provider} with tokenType ${tokenType}, when connecting, then SCM_INVALID_INPUT and no request`, async t => {
      const { manager, requests } = world(t);
      await rejectsWith(
        manager.connect({ provider, token: TOKEN, tokenType, ...fields }),
        'SCM_INVALID_INPUT',
        400,
      );
      assert.deepEqual(requests, []);
    });

  for (const [tokenType, length, accepted] of [
    [undefined, 4096, true],
    [undefined, 4097, false],
    ['bearer', 8192, true],
    ['bearer', 8193, false],
  ])
    it(`Scenario: Given an Azure DevOps ${tokenType || 'PAT'} of ${length} characters, when connecting, then it is ${accepted ? 'accepted' : 'refused with SCM_INVALID_TOKEN'}`, async t => {
      const { manager } = world(t);
      const connecting = manager.connect({
        provider: 'azure-devops',
        organization: 'contoso',
        token: 'e'.repeat(length),
        ...(tokenType ? { tokenType } : {}),
      });
      if (accepted) await connecting;
      else await rejectsWith(connecting, 'SCM_INVALID_TOKEN', 400);
    });

  it(
    'Scenario: Given an Azure DevOps Entra access token, when it lists, checks out and is ' +
      'refreshed, then the API and Git use Bearer, and the refresh probes one project page and ' +
      'keeps the session',
    async t => {
      const projects = url =>
        url.pathname === '/contoso/_apis/projects' ? json({ value: [] }) : undefined;
      const { manager, requests, executions } = world(t, { handle: projects });
      const { id } = await manager.connect({ ...setup('azure-devops').input, tokenType: 'bearer' });
      const [repo] = (await manager.repositories(id)).repositories;
      await manager.checkout(id, { repositoryId: repo.id });
      for (const request of requests)
        assert.equal(request.init.headers.Authorization, `Bearer ${TOKEN}`);
      const clone = executions.find(run => run.args.includes('clone'));
      assert.equal(gitHeader(clone.env)[1], `Authorization: Bearer ${TOKEN}`);
      const fresh = 'f'.repeat(5000);
      const before = requests.length;
      assert.equal((await manager.refreshCredential(id, { token: fresh })).id, id);
      assert.deepEqual(
        requests.slice(before).map(({ url, init }) => [url, init.headers.Authorization]),
        [
          [
            'https://dev.azure.com/contoso/_apis/projects?api-version=7.1&%24top=1',
            `Bearer ${fresh}`,
          ],
        ],
      );
      assert.equal(manager.credential(id).token, fresh);
    },
  );

  for (const name of ['github-user', 'github-enterprise-server'])
    it(`Scenario: Given ${name} connected with tokenType installation, when connecting, then /user is never asked and the session is a refreshable installation`, async t => {
      const { manager, requests } = world(t, { installation: true });
      const { id } = await manager.connect({ ...setup(name).input, tokenType: 'installation' });
      assert.equal(
        requests.some(request => new URL(request.url).pathname.endsWith('/user')),
        false,
      );
      assert.equal(manager.credential(id).kind, 'installation');
      await manager.refreshCredential(id, { token: 'r'.repeat(40) });
      assert.equal(manager.credential(id).token, 'r'.repeat(40));
    });
});
