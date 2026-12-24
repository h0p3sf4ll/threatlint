'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { Readable } = require('node:stream');
const {
  createSourceManagers,
  pinnedGitEnvironment,
  SOURCE_MANAGER_CAPABILITIES,
} = require('../lib/scm.cjs');
const { git } = require('./helpers/test-git.cjs');

// Every credential, DNS answer, provider response and Git run below is synthetic.
const FIXTURES = path.join(__dirname, 'fixtures', 'js-source-control');
const ERRORS = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'scm-errors.json'), 'utf8'));
const TOKEN = 'synthetic-invariants-token-0001';
const COMMIT = 'c'.repeat(40);
const OTHER_COMMIT = 'e'.repeat(40);
const PUBLIC = '140.82.112.4';
const SELF = 'https://git.corp.example:8443/gitlab';

const json = (data, headers = {}, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
const flush = () => new Promise(resolve => setImmediate(resolve));
// Fake-time deadline tests drain this many macrotask turns before each tick, so pending awaits
// register their timers first; the budget is generous so extra awaits in a refactor still fit.
const FLUSH_ROUNDS = 25;
function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}
const githubRepo = id => ({
  id,
  name: `repo-${id}`,
  owner: { login: 'octocat' },
  default_branch: 'main',
});
const azureRepo = (id, project) => ({
  id,
  name: `Repo ${id}`,
  project: { id: project, name: project },
});
const gitlabProject = {
  id: 7,
  name: 'svc',
  path_with_namespace: 'acme/svc',
  default_branch: 'main',
};

function temporaryRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scm-invariants-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  return root;
}

function defaultResponse(url, settings) {
  if (url.hostname === 'api.github.com') {
    if (url.pathname === '/user') return json({ login: 'octocat' });
    if (url.pathname === '/user/repos') {
      const page = Number(url.searchParams.get('page'));
      return json((settings.github || [githubRepo(1)]).slice((page - 1) * 100, page * 100));
    }
    const branch = /\/branches\/([^/]+)$/.exec(url.pathname);
    if (branch) return json({ name: decodeURIComponent(branch[1]), commit: { sha: COMMIT } });
    if (url.pathname.endsWith('/branches')) return json([{ name: 'main' }]);
  }
  if (url.hostname === 'dev.azure.com') {
    if (url.pathname === '/contoso/_apis/git/repositories') {
      return json({ value: [azureRepo('repo-id', 'project-id')] });
    }
    if (url.pathname.endsWith('/refs')) {
      return json({ value: [{ name: 'refs/heads/main', objectId: COMMIT }] });
    }
  }
  if (url.pathname.endsWith('/api/v4/projects')) {
    return json([gitlabProject], { 'x-next-page': '' });
  }
  const gitlabBranch = /\/api\/v4\/projects\/7\/repository\/branches\/([^/]+)$/.exec(url.pathname);
  if (gitlabBranch) {
    return json({ name: decodeURIComponent(gitlabBranch[1]), commit: { id: COMMIT } });
  }
  if (url.pathname.endsWith('/api/v4/projects/7/repository/branches')) {
    return json([{ name: 'main' }]);
  }
  throw new Error(`Unexpected fake API request ${url}`);
}

/** GitHub answers like an App installation token: /user is forbidden, installation repos list. */
function installationOnly(url) {
  if (url.hostname !== 'api.github.com') return undefined;
  if (url.pathname === '/user') return json({ message: 'Resource not accessible' }, {}, 403);
  if (url.pathname === '/installation/repositories') {
    return json({ repositories: [githubRepo(1)], total_count: 1 });
  }
  return undefined;
}

/** A source manager over fake fetch, lookup and Git, with storage under a private temp root. */
function sandbox(t, settings = {}) {
  const root = temporaryRoot(t);
  const events = [];
  const requests = [];
  const executions = [];
  const lookups = [];
  const fetch = async (url, init) => {
    const parsed = new URL(url);
    events.push(`fetch ${parsed.pathname}`);
    requests.push({ url, init: { ...init, headers: { ...init.headers } } });
    if (settings.handle) {
      const response = await settings.handle(parsed, init, requests.length);
      if (response !== undefined) return response;
    }
    return defaultResponse(parsed, settings);
  };
  const execFile = async (file, args, options) => {
    events.push(`git ${args[2]}`);
    executions.push({ file, args: [...args], options: { ...options, env: { ...options.env } } });
    if (settings.execute) {
      const result = await settings.execute(args, options);
      if (result !== undefined) return result;
    }
    if (args.includes('clone')) {
      await fsp.mkdir(path.join(args.at(-1), '.git'), { recursive: true });
      return { stdout: '', stderr: '' };
    }
    if (args.includes('rev-parse')) return { stdout: `${settings.commit || COMMIT}\n`, stderr: '' };
    if (args.includes('symbolic-ref')) return { stdout: 'main\n', stderr: '' };
    return { stdout: '', stderr: '' };
  };
  const lookup = async (host, options) => {
    events.push(`lookup ${host}`);
    lookups.push({ host, options });
    return settings.lookup ? settings.lookup(host, options) : [{ address: PUBLIC, family: 4 }];
  };
  const managers = createSourceManagers({
    fetch,
    execFile,
    lookup,
    allowPrivateHosts: settings.allowPrivateHosts ?? false,
    createRepositoryDirectory:
      settings.createRepositoryDirectory || (prefix => fsp.mkdtemp(path.join(root, prefix))),
  });
  t.after(() => {
    for (const connection of managers.list()) managers.disconnect(connection.id);
  });
  return {
    managers,
    events,
    requests,
    executions,
    lookups,
    root,
    connect: (input = {}) => managers.connect({ provider: 'github', token: TOKEN, ...input }),
    async discovered(input = {}) {
      const connection = await this.connect(input);
      const listed = await managers.repositories(connection.id);
      return { connection, repositories: listed.repositories };
    },
  };
}

function gitConfig(env) {
  const entries = new Map();
  for (let index = 0; index < Number(env.GIT_CONFIG_COUNT); index++) {
    entries.set(env[`GIT_CONFIG_KEY_${index}`], env[`GIT_CONFIG_VALUE_${index}`]);
  }
  return entries;
}

async function rejectsWith(action, code) {
  await assert.rejects(action, error => {
    assert.equal(error.code, code);
    assert.equal(error.name, 'SourceManagerError');
    assert.equal(error.status, error.statusCode);
    assert.equal(Object.hasOwn(error, 'cause'), false);
    return true;
  });
}

/** A fake node:https whose response is chosen per call; the transport under test is scm's own. */
function fakeHttps(t, respond) {
  const calls = [];
  t.mock.method(https, 'request', (url, options, callback) => {
    const request = new EventEmitter();
    calls.push({ url: String(url), options });
    request.end = () =>
      setImmediate(() => {
        const { status = 200, headers = {}, body = {} } = respond(url, options, calls.length);
        const response = Readable.from([Buffer.from(JSON.stringify(body))]);
        response.statusCode = status;
        response.headers = { 'content-type': 'application/json', ...headers };
        callback(response);
      });
    return request;
  });
  return calls;
}
const lookupThrough = (options, host, query) =>
  new Promise(resolve => {
    options.lookup(host, query, (error, ...values) => resolve({ error, values }));
  });

describe('Feature: DNS-pinned HTTPS transport for provider APIs', () => {
  it(
    'Scenario: Given the default transport and duplicated public answers, when connecting, ' +
      'then the socket lookup is pinned to the validated list and refuses other hosts',
    async t => {
      const calls = fakeHttps(t, () => ({ body: { login: 'octocat' } }));
      const answers = [
        { address: PUBLIC, family: 4 },
        { address: '2606:50c0:8000::154', family: 6 },
        { address: PUBLIC, family: 4 },
      ];
      const lookups = [];
      const managers = createSourceManagers({
        lookup: async (host, options) => {
          lookups.push({ host, options });
          return answers;
        },
      });
      const connection = await managers.connect({ provider: 'github', token: TOKEN });
      t.after(() => managers.disconnect(connection.id));
      assert.deepEqual(lookups, [
        { host: 'api.github.com', options: { all: true, verbatim: true } },
      ]);
      assert.equal(calls.length, 1);
      const { url, options } = calls[0];
      assert.equal(new URL(url).origin, 'https://api.github.com');
      assert.equal(new URL(url).pathname, '/user');
      assert.equal(options.method, 'GET');
      assert.equal(options.agent, false);
      assert.equal(options.maxHeaderSize, 16 * 1024);
      assert.equal(options.headers.Authorization, `Bearer ${TOKEN}`);
      assert.equal(options.headers['Accept-Encoding'], 'identity');
      const all = await lookupThrough(options, 'api.github.com', { all: true });
      assert.equal(all.error, null);
      assert.deepEqual(all.values, [
        [
          { address: PUBLIC, family: 4 },
          { address: '2606:50c0:8000::154', family: 6 },
        ],
      ]);
      const single = await lookupThrough(options, 'api.github.com', {});
      assert.deepEqual(single.values, [PUBLIC, 4]);
      const foreign = await lookupThrough(options, 'evil.test', { all: true });
      assert.equal(foreign.error.code, 'SCM_PROVIDER_FAILED');
    },
  );

  it(
    'Scenario: Given the default transport answers with a redirect, when connecting, ' +
      'then the connection fails and the Location is never requested',
    async t => {
      const redirect = { status: 302, headers: { location: 'https://evil.test/x' } };
      const calls = fakeHttps(t, () => redirect);
      const managers = createSourceManagers({
        lookup: async () => [{ address: PUBLIC, family: 4 }],
      });
      const attempt = () => managers.connect({ provider: 'github', token: TOKEN });
      await rejectsWith(attempt, 'SCM_PROVIDER_FAILED');
      assert.equal(calls.length, 1);
      assert.deepEqual(managers.list(), []);
    },
  );

  it(
    'Scenario: Given a fixed cloud origin that resolves privately, when connecting, ' +
      'then no socket is opened and the generic provider error is returned',
    async t => {
      const calls = fakeHttps(t, () => ({ body: { login: 'octocat' } }));
      const managers = createSourceManagers({
        allowPrivateHosts: true,
        lookup: async () => [{ address: '10.0.0.8', family: 4 }],
      });
      const attempt = () => managers.connect({ provider: 'github', token: TOKEN });
      await rejectsWith(attempt, 'SCM_PROVIDER_FAILED');
      assert.equal(calls.length, 0);
    },
  );
});

describe('Feature: Address policy for custom hosts on private networks', () => {
  for (const address of ['10.0.0.8', '::ffff:10.0.0.8', 'fd12:3456::8', '64:ff9b::a00:8']) {
    it(
      `Scenario: Given a self-managed GitLab resolving to the private address ${address} with private hosts allowed, ` +
        'when checking out, then Git is pinned to that address',
      async t => {
        const family = address.includes(':') ? 6 : 4;
        const s = sandbox(t, {
          allowPrivateHosts: true,
          lookup: async () => [{ address, family }],
        });
        const { connection } = await s.discovered({ provider: 'gitlab', baseUrl: SELF });
        const result = await s.managers.checkout(connection.id, { repositoryId: '7' });
        assert.equal(result.provenance.commit, COMMIT);
        const resolve = gitConfig(s.executions[0].options.env).get('http.curloptResolve');
        assert.equal(
          resolve,
          family === 6 ? `git.corp.example:8443:[${address}]` : `git.corp.example:8443:${address}`,
        );
      },
    );
  }

  for (const address of [
    '::1',
    '::',
    'fe80::1',
    '127.0.0.2',
    '169.254.0.1',
    '0.0.0.0',
    // Expanded, mixed-case and zoned spellings of the IPv6 forms.
    '0:0:0:0:0:0:0:1',
    '0:0:0:0:0:0:0:0',
    '0::1',
    'FE80::1',
    'fe80:0:0:0:0:0:0:1',
    'febf::1',
    'fe80::1%eth0',
    // IPv4-mapped, IPv4-translated and IPv4-compatible forms of loopback, link-local and metadata.
    '::ffff:127.0.0.1',
    '::FFFF:127.0.0.1',
    '::ffff:7f00:1',
    '::ffff:169.254.169.254',
    '::ffff:a9fe:a9fe',
    '::ffff:0.0.0.0',
    '::ffff:0:127.0.0.1',
    '::ffff:127.0.0.1%eth0',
    '::127.0.0.1',
    '::169.254.169.254',
    // NAT64 (well-known and local-use prefixes), 6to4 and Teredo embeddings.
    '64:ff9b::7f00:1',
    '64:ff9b::a9fe:a9fe',
    '64:ff9b::127.0.0.1',
    '64:ff9b:1::a9fe:a9fe',
    '2002:7f00:1::1',
    '2002:a9fe:a9fe::1',
    '2001:0:4136:e378:8000:63bf:80ff:fffe',
  ]) {
    it(
      `Scenario: Given a self-managed GitLab resolving to ${address} with private hosts allowed, ` +
        'when checking out, then Git never runs',
      async t => {
        const family = address.includes(':') ? 6 : 4;
        const s = sandbox(t, {
          allowPrivateHosts: true,
          lookup: async () => [{ address, family }],
        });
        const { connection } = await s.discovered({ provider: 'gitlab', baseUrl: SELF });
        const attempt = () => s.managers.checkout(connection.id, { repositoryId: '7' });
        await rejectsWith(attempt, 'SCM_PROVIDER_FAILED');
        assert.equal(s.executions.length, 0);
      },
    );
  }
});

describe('Feature: Input objects and tokens are validated before any request', () => {
  const tokens = [
    ['seven characters', 'x'.repeat(7), 'SCM_INVALID_TOKEN'],
    ['eight characters', 'x'.repeat(8), null],
    ['4096 characters', 'x'.repeat(4096), null],
    ['a non-ASCII letter', `${'x'.repeat(8)}\u00e9`, 'SCM_INVALID_TOKEN'],
    ['a tab', `${'x'.repeat(8)}\t`, 'SCM_INVALID_TOKEN'],
    ['a DEL character', `${'x'.repeat(8)}\u007f`, 'SCM_INVALID_TOKEN'],
  ];
  for (const [label, token, code] of tokens) {
    it(
      `Scenario: Given a token of ${label}, when connecting, then it is ` +
        `${code ? 'refused before any request' : 'accepted'}`,
      async t => {
        const s = sandbox(t);
        if (code) {
          await rejectsWith(() => s.connect({ token }), code);
          assert.equal(s.requests.length, 0);
        } else {
          await s.connect({ token });
          assert.equal(s.requests[0].init.headers.Authorization, `Bearer ${token}`);
        }
      },
    );
  }

  it('Scenario: Given a null-prototype input, when connecting, then it is accepted', async t => {
    const s = sandbox(t);
    const input = Object.assign(Object.create(null), { provider: 'github', token: TOKEN });
    const connection = await s.managers.connect(input);
    assert.equal(connection.provider, 'github');
  });

  class Input {
    constructor() {
      this.provider = 'github';
      this.token = TOKEN;
    }
  }
  const prototypes = [
    ['a class instance', () => new Input()],
    ['an object with an inherited prototype', () => Object.assign(Object.create({}), new Input())],
    ['a Map', () => new Map([['provider', 'github']])],
  ];
  for (const [label, build] of prototypes) {
    it(`Scenario: Given ${label}, when connecting, then SCM_INVALID_INPUT, no request`, async t => {
      const s = sandbox(t);
      await rejectsWith(() => s.managers.connect(build()), 'SCM_INVALID_INPUT');
      assert.equal(s.requests.length, 0);
    });
  }

  it(
    'Scenario: Given unknown keys on discovery and checkout inputs, when called, ' +
      'then each is refused before any provider request or Git run',
    async t => {
      const s = sandbox(t);
      const { connection } = await s.discovered();
      const before = s.requests.length;
      const id = connection.id;
      const managers = s.managers;
      await rejectsWith(() => managers.repositories(id, { cursor: 'x' }), 'SCM_INVALID_INPUT');
      await rejectsWith(() => managers.branches(id, '1', { search: 'x' }), 'SCM_INVALID_INPUT');
      const clone = { repositoryId: '1', cloneUrl: 'https://evil.test/x.git' };
      await rejectsWith(() => managers.checkout(id, clone), 'SCM_INVALID_INPUT');
      assert.equal(s.requests.length, before);
      assert.equal(s.executions.length, 0);
    },
  );

  it(
    'Scenario: Given a GitHub App installation connection, when a credential refresh carries an ' +
      'unknown key, then it is refused before any request, and without the key it succeeds',
    async t => {
      const s = sandbox(t, { handle: installationOnly });
      const connection = await s.connect();
      const before = s.requests.length;
      const fresh = 'synthetic-rotated-installation-0002';
      const extra = { token: fresh, kind: 'x' };
      const refresh = () => s.managers.refreshCredential(connection.id, extra);
      await rejectsWith(refresh, 'SCM_INVALID_INPUT');
      assert.equal(s.requests.length, before);
      await s.managers.refreshCredential(connection.id, { token: fresh });
      assert.equal(s.requests.length, before + 1);
      assert.equal(s.requests.at(-1).init.headers.Authorization, `Bearer ${fresh}`);
    },
  );

  it(
    'Scenario: Given a non-boolean allowPrivateHosts option, when creating managers, ' +
      'then SCM_INVALID_INPUT is thrown',
    () => {
      const invalid = { code: 'SCM_INVALID_INPUT' };
      assert.throws(() => createSourceManagers({ allowPrivateHosts: 'yes' }), invalid);
      assert.throws(() => createSourceManagers({ lookup: {} }), invalid);
    },
  );
});

describe('Feature: Custom host base URLs', () => {
  const refused = [
    ['an IPv6 literal', 'https://[::1]'],
    ['a public IPv6 literal', 'https://[2606:4700::1]'],
    ['a decimal IPv4 literal', 'https://2130706433'],
    ['a hexadecimal IPv4 literal', 'https://0x7f.1'],
    ['a trailing-dot hostname', 'https://git.corp.example.'],
    ['an underscore hostname', 'https://git_corp.example'],
    ['five context segments', 'https://git.corp.example/a/b/c/d/e'],
    ['an encoded space in the path', 'https://git.corp.example/a%20b'],
    ['a control character', 'https://git.corp.example/\u0001'],
    ['more than 512 characters', `https://git.corp.example/${'a'.repeat(500)}`],
    ['a non-string value', 42],
  ];
  for (const [label, baseUrl] of refused) {
    it(
      `Scenario: Given a base URL with ${label}, when connecting GitLab, ` +
        'then SCM_INVALID_HOST and no request',
      async t => {
        const s = sandbox(t);
        await rejectsWith(() => s.connect({ provider: 'gitlab', baseUrl }), 'SCM_INVALID_HOST');
        assert.equal(s.requests.length, 0);
      },
    );
  }

  const normalized = [
    ['https://GIT.Corp.Example:8443/a/b/c/d///', 'https://git.corp.example:8443/a/b/c/d'],
    ['  https://git.corp.example:443/  ', 'https://git.corp.example'],
  ];
  for (const [baseUrl, apiBase] of normalized) {
    it(
      `Scenario: Given the base URL "${baseUrl.trim()}", when connecting GitLab, ` +
        `then the API base is ${apiBase}`,
      async t => {
        const s = sandbox(t);
        const connection = await s.connect({ provider: 'gitlab', baseUrl });
        assert.equal(s.managers.credential(connection.id).apiBase, apiBase);
        assert.ok(s.requests[0].url.startsWith(`${apiBase}/api/v4/`));
        assert.equal(s.requests[0].init.customHost, true);
      },
    );
  }

  for (const baseUrl of ['https://GITLAB.com/', 'https://gitlab.com:443']) {
    it(
      `Scenario: Given the base URL ${baseUrl}, when connecting GitLab, then it is gitlab.com ` +
        'and never a custom or private host',
      async t => {
        const s = sandbox(t, { allowPrivateHosts: true });
        const connection = await s.connect({ provider: 'gitlab', baseUrl });
        assert.equal(connection.host, 'gitlab.com');
        assert.equal(s.requests[0].init.customHost, undefined);
        assert.equal(s.requests[0].init.allowPrivate, undefined);
      },
    );
  }

  // This pins the paths the GitLab call sites build; apiUrl's own GitLab guard is not reachable
  // through the public API today, so a direct guard test belongs with any future adapter seam.
  it(
    'Scenario: Given a self-managed GitLab session, when discovering, listing branches and ' +
      'checking out, then every API request stays under <base>/api/v4/',
    async t => {
      const s = sandbox(t, { allowPrivateHosts: true });
      const { connection } = await s.discovered({ provider: 'gitlab', baseUrl: SELF });
      await s.managers.branches(connection.id, '7');
      await s.managers.checkout(connection.id, { repositoryId: '7' });
      assert.equal(s.requests.length, 3);
      for (const request of s.requests) {
        assert.ok(request.url.startsWith(`${SELF}/api/v4/`), request.url);
      }
    },
  );
});

describe('Feature: Resource limits and serialized work per connection', () => {
  it(
    'Scenario: Given sixteen connections still pending, when a seventeenth connects, ' +
      'then SCM_LIMIT is returned without a request',
    async t => {
      const gate = deferred();
      const s = sandbox(t, {
        handle: async url => {
          if (url.pathname !== '/user') return undefined;
          await gate.promise;
          return json({ login: 'octocat' });
        },
      });
      const pending = Array.from({ length: 16 }, () => s.connect());
      await flush();
      assert.equal(s.requests.length, 16);
      await rejectsWith(() => s.connect(), 'SCM_LIMIT');
      assert.equal(s.requests.length, 16);
      gate.resolve();
      assert.equal((await Promise.all(pending)).length, 16);
      assert.equal(s.managers.list().length, 16);
    },
  );

  it(
    'Scenario: Given four checkouts in flight, when a fifth starts, then SCM_LIMIT is returned ' +
      'before any provider request, and a slot frees when one finishes',
    async t => {
      const gate = deferred();
      const started = deferred();
      let clones = 0;
      const s = sandbox(t, {
        execute: async args => {
          if (!args.includes('clone')) return undefined;
          clones++;
          if (clones === 4) started.resolve();
          await gate.promise;
          await fsp.mkdir(path.join(args.at(-1), '.git'), { recursive: true });
          return { stdout: '', stderr: '' };
        },
      });
      const { connection } = await s.discovered();
      const id = connection.id;
      const running = Array.from({ length: 4 }, () =>
        s.managers.checkout(id, { repositoryId: '1' }),
      );
      // Wait for the fourth clone itself: temp-directory I/O makes a fixed flush count flaky.
      const early = Promise.all(running).then(() =>
        assert.fail('a checkout ended before its clone'),
      );
      await Promise.race([started.promise, early]);
      assert.equal(clones, 4);
      const requests = s.requests.length;
      const lookups = s.lookups.length;
      await rejectsWith(() => s.managers.checkout(id, { repositoryId: '1' }), 'SCM_LIMIT');
      assert.equal(s.requests.length, requests);
      assert.equal(s.lookups.length, lookups);
      gate.resolve();
      await Promise.all(running);
      const again = await s.managers.checkout(id, { repositoryId: '1' });
      assert.equal(again.provenance.commit, COMMIT);
    },
  );

  it(
    'Scenario: Given a branch page still loading, when another page of the same connection is ' +
      'requested, then its request waits until the first operation finishes',
    async t => {
      const gate = deferred();
      const s = sandbox(t, {
        handle: async url => {
          if (!url.pathname.endsWith('/branches')) return undefined;
          if (url.searchParams.get('page') === '1') await gate.promise;
          return json([{ name: `branch-${url.searchParams.get('page')}` }]);
        },
      });
      const { connection } = await s.discovered();
      const branchRequests = () => s.requests.filter(item => item.url.includes('/branches?'));
      const first = s.managers.branches(connection.id, '1', { page: 1 });
      const second = s.managers.branches(connection.id, '1', { page: 2 });
      for (let round = 0; round < 10; round++) await flush();
      assert.equal(branchRequests().length, 1);
      gate.resolve();
      assert.deepEqual((await first).branches, [{ name: 'branch-1' }]);
      assert.deepEqual((await second).branches, [{ name: 'branch-2' }]);
      const pages = branchRequests().map(item => new URL(item.url).searchParams.get('page'));
      assert.deepEqual(pages, ['1', '2']);
    },
  );

  it(
    'Scenario: Given GitHub pages that each take 12 s, when a search must load them, ' +
      'then the whole operation times out at 30 s after three pages',
    async t => {
      let slow = false;
      const s = sandbox(t, {
        handle: async url => {
          if (!slow || url.pathname !== '/user/repos') return undefined;
          await new Promise(resolve => setTimeout(resolve, 12_000));
          const page = Number(url.searchParams.get('page'));
          const first = (page - 1) * 100 + 1;
          const repos = Array.from({ length: 100 }, (_, index) => githubRepo(first + index));
          return json(repos);
        },
      });
      const connection = await s.connect();
      t.mock.timers.enable({ apis: ['setTimeout'] });
      slow = true;
      let outcome = null;
      s.managers.repositories(connection.id, { search: 'no-such-repository' }).then(
        () => {
          outcome = 'resolved';
        },
        error => {
          outcome = error;
        },
      );
      for (let second = 0; second < 40 && outcome === null; second++) {
        for (let round = 0; round < FLUSH_ROUNDS; round++) await flush();
        t.mock.timers.tick(1000);
      }
      for (let round = 0; round < FLUSH_ROUNDS; round++) await flush();
      assert.equal(outcome.code, 'SCM_TIMEOUT');
      assert.equal(outcome.message, ERRORS.SCM_TIMEOUT[1]);
      assert.equal(outcome.statusCode, ERRORS.SCM_TIMEOUT[0]);
      assert.equal(s.requests.filter(item => item.url.includes('/user/repos')).length, 3);
    },
  );

  it(
    'Scenario: Given an Azure DevOps organization in paged mode, when a search takes 100 s, ' +
      'then it completes under the 120 s Azure limit',
    async t => {
      let slow = false;
      const projects = Array.from({ length: 12 }, (_, index) => `p${index}`);
      const delay = () => slow && 50_000;
      const s = sandbox(t, { handle: azurePaged({ projects: [projects], delay }) });
      const connection = await s.connect({ provider: 'azure-devops', organization: 'contoso' });
      t.mock.timers.enable({ apis: ['setTimeout'] });
      slow = true;
      let outcome = null;
      s.managers.repositories(connection.id, { search: 'no-such-repository' }).then(
        value => {
          outcome = value;
        },
        error => {
          outcome = error;
        },
      );
      for (let second = 0; second < 130 && outcome === null; second++) {
        for (let round = 0; round < FLUSH_ROUNDS; round++) await flush();
        t.mock.timers.tick(1000);
      }
      assert.deepEqual(outcome, { repositories: [], page: 1, hasMore: false });
    },
  );
});

/** Azure DevOps fake that forces paged mode: the organization-wide list is too large. */
function azurePaged({ projects, cursors = null, delay = () => 0, fail = () => false }) {
  return async url => {
    if (url.pathname === '/contoso/_apis/git/repositories') {
      return json({ value: [] }, { 'Content-Length': String(64 * 1024 * 1024) });
    }
    if (url.pathname === '/contoso/_apis/projects') {
      const index = Number(url.searchParams.get('continuationToken') || 0);
      const next = index + 1 < projects.length ? String(index + 1) : null;
      const cursor = cursors ? cursors[index] : next;
      const headers = cursor ? { 'x-ms-continuationtoken': cursor } : {};
      return json({ value: projects[index].map(id => ({ id })) }, headers);
    }
    const project = /^\/contoso\/([^/]+)\/_apis\/git\/repositories$/.exec(url.pathname);
    if (project) {
      const wait = delay();
      if (wait) await new Promise(resolve => setTimeout(resolve, wait));
      if (fail(project[1])) return json({ message: 'unavailable' }, {}, 500);
      return json({ value: [azureRepo(`repo-${project[1]}`, project[1])] });
    }
    return undefined;
  };
}

describe('Feature: Azure DevOps paged inventory bounds', () => {
  it(
    'Scenario: Given 404 projects in paged mode, when a search misses, then more than 100 ' +
      'project batches load without the page cap',
    async t => {
      const ids = Array.from({ length: 404 }, (_, index) => `p${index}`);
      const pages = [0, 1, 2, 3, 4].map(page => ids.slice(page * 100, page * 100 + 100));
      const s = sandbox(t, { handle: azurePaged({ projects: pages }) });
      const connection = await s.connect({ provider: 'azure-devops', organization: 'contoso' });
      const result = await s.managers.repositories(connection.id, { search: 'no-such-repository' });
      assert.deepEqual(result, { repositories: [], page: 1, hasMore: false });
      const lists = s.requests.filter(item => /\/p\d+\/_apis\/git\/repositories/.test(item.url));
      assert.equal(lists.length, 404);
      const found = await s.managers.repositories(connection.id, { search: 'repo-p403' });
      assert.deepEqual(
        found.repositories.map(item => item.id),
        ['repo-p403'],
      );
    },
  );

  it(
    'Scenario: Given a later project page repeating a project, when discovering, ' +
      'then SCM_LIMIT stops the traversal',
    async t => {
      const pages = [
        ['p0', 'p1', 'p2', 'p3'],
        ['p4', 'p1'],
      ];
      const s = sandbox(t, { handle: azurePaged({ projects: pages }) });
      const connection = await s.connect({ provider: 'azure-devops', organization: 'contoso' });
      await rejectsWith(
        () => s.managers.repositories(connection.id, { search: 'zzz' }),
        'SCM_LIMIT',
      );
    },
  );

  it(
    'Scenario: Given a project page repeating an earlier continuation token, when discovering, ' +
      'then SCM_INVALID_RESPONSE stops the traversal',
    async t => {
      const pages = [['p0', 'p1', 'p2', 'p3'], ['p4', 'p5'], ['p6']];
      const s = sandbox(t, { handle: azurePaged({ projects: pages, cursors: ['1', '1', null] }) });
      const connection = await s.connect({ provider: 'azure-devops', organization: 'contoso' });
      const attempt = () => s.managers.repositories(connection.id, { search: 'zzz' });
      await rejectsWith(attempt, 'SCM_INVALID_RESPONSE');
    },
  );

  it(
    'Scenario: Given one project of a batch failing once, when discovery is retried, ' +
      'then the whole batch is requested again and the inventory completes',
    async t => {
      let failures = 1;
      const pages = [['p0', 'p1', 'p2', 'p3', 'p4', 'p5', 'p6', 'p7']];
      const fail = project => project === 'p6' && failures-- > 0;
      const s = sandbox(t, { handle: azurePaged({ projects: pages, fail }) });
      const connection = await s.connect({ provider: 'azure-devops', organization: 'contoso' });
      const attempt = () => s.managers.repositories(connection.id, { search: 'zzz' });
      await rejectsWith(attempt, 'SCM_PROVIDER_FAILED');
      await s.managers.repositories(connection.id, { search: 'zzz' });
      const all = await s.managers.repositories(connection.id);
      assert.equal(all.repositories.length, 8);
      const projectOf = item => /\/(p\d+)\/_apis/.exec(item.url)?.[1];
      const requested = s.requests.map(projectOf).filter(Boolean);
      for (const project of ['p4', 'p5', 'p6', 'p7']) {
        assert.equal(requested.filter(item => item === project).length, 2, project);
      }
    },
  );
});

describe('Feature: Checkout ordering and Git process options', () => {
  it(
    'Scenario: Given a GitHub repository, when checking out, then the branch commit is confirmed ' +
      'by API before DNS and Git, and every Git run is hidden, shell-free, killable',
    async t => {
      const s = sandbox(t);
      const { connection } = await s.discovered();
      s.events.length = 0;
      const result = await s.managers.checkout(connection.id, { repositoryId: '1' });
      assert.deepEqual(s.events, [
        'fetch /repos/octocat/repo-1/branches/main',
        'lookup github.com',
        'git clone',
        'git rev-parse',
        'git symbolic-ref',
        'git checkout',
      ]);
      for (const { file, args, options } of s.executions) {
        assert.equal(file, 'git');
        assert.deepEqual(args.slice(0, 2), ['--no-pager', '--no-optional-locks']);
        assert.equal(options.shell, false);
        assert.equal(options.windowsHide, true);
        assert.equal(options.killSignal, 'SIGKILL');
        assert.equal(options.encoding, 'utf8');
      }
      assert.equal(s.executions[0].options.cwd, result.tempDir);
      for (const { options } of s.executions.slice(1)) assert.equal(options.cwd, result.repoPath);
    },
  );

  it('Scenario: Given the config files of a checkout, when this computer’s Git reads them, then they are readable and empty', () => {
    const env = pinnedGitEnvironment(os.tmpdir(), [{ address: PUBLIC, family: 4 }], SELF);
    for (const name of ['GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM'])
      assert.equal(git(os.tmpdir(), ['config', '--file', env[name], '--list']), '');
  });

  it(
    'Scenario: Given any platform, when Git runs, then it gets a fixed PATH, null-device config ' +
      'files and only the clone carries the scoped header and DNS pin',
    async t => {
      const s = sandbox(t);
      const { connection } = await s.discovered();
      await s.managers.checkout(connection.id, { repositoryId: '1' });
      const windows = process.platform === 'win32';
      const expectedPath = windows
        ? [
            path.win32.join(process.env.SystemRoot || String.raw`C:\Windows`, 'System32'),
            path.win32.join(process.env.ProgramFiles || String.raw`C:\Program Files`, 'Git', 'cmd'),
          ].join(';')
        : '/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin';
      for (const { options } of s.executions) {
        const env = options.env;
        const entries = gitConfig(env);
        assert.equal(env.PATH, expectedPath);
        assert.equal(env.GIT_CONFIG_GLOBAL, '/dev/null');
        assert.equal(env.GIT_CONFIG_SYSTEM, '/dev/null');
        assert.equal(entries.get('core.hooksPath'), os.devNull);
        assert.equal(entries.get('core.attributesFile'), os.devNull);
        assert.equal(env.LANG, 'C');
        assert.equal(env.LC_ALL, 'C');
        assert.equal(Object.hasOwn(env, 'SystemRoot'), windows);
        assert.equal(entries.get('core.longpaths'), windows ? 'true' : undefined);
      }
      const [clone, ...after] = s.executions.map(item => gitConfig(item.options.env));
      const scoped = key => key.endsWith('.extraHeader') && key !== 'http.extraHeader';
      const header = [...clone.keys()].filter(scoped);
      assert.deepEqual(header, ['http.https://github.com/octocat/repo-1.git.extraHeader']);
      assert.equal(clone.get('http.curloptResolve'), `github.com:443:${PUBLIC}`);
      for (const entries of after) {
        assert.deepEqual([...entries.keys()].filter(scoped), []);
        assert.equal(entries.get('http.extraHeader'), '');
        assert.equal(entries.has('http.curloptResolve'), false);
      }
    },
  );
});

describe('Feature: Public source-manager contracts stay byte-identical', () => {
  it(
    'Scenario: Given the capability catalog, when serialised, then it matches the published ' +
      'JSON byte for byte and is deeply frozen',
    () => {
      const published = fs.readFileSync(path.join(FIXTURES, 'scm-capabilities.json'), 'utf8');
      assert.equal(`${JSON.stringify(SOURCE_MANAGER_CAPABILITIES, null, 2)}\n`, published);
      assert.ok(Object.isFrozen(SOURCE_MANAGER_CAPABILITIES));
      assert.ok(Object.isFrozen(SOURCE_MANAGER_CAPABILITIES.customHosts));
      for (const provider of Object.values(SOURCE_MANAGER_CAPABILITIES.providers)) {
        assert.ok(Object.isFrozen(provider));
      }
    },
  );

  const gitFailure = stderr => async args => {
    if (!args.includes('clone')) return undefined;
    throw Object.assign(new Error('git failed'), stderr);
  };
  const discoverAndCheckout =
    (settings = {}, input = {}) =>
    async t => {
      const s = sandbox(t, settings);
      const { connection } = await s.discovered();
      return s.managers.checkout(connection.id, { repositoryId: '1', ...input });
    };
  const connectWith =
    (settings, input = {}) =>
    async t =>
      sandbox(t, settings).connect(input);
  const TRIGGERS = {
    SCM_INVALID_INPUT: connectWith({}, { extra: true }),
    SCM_INVALID_PROVIDER: connectWith({}, { provider: 'gitea' }),
    SCM_INVALID_HOST: connectWith({}, { provider: 'bitbucket-server' }),
    SCM_PRIVATE_HOST: async t => {
      const s = sandbox(t, { lookup: async () => [{ address: '10.0.0.9', family: 4 }] });
      const { connection } = await s.discovered({ provider: 'gitlab', baseUrl: SELF });
      return s.managers.checkout(connection.id, { repositoryId: '7' });
    },
    SCM_INVALID_EMAIL: connectWith({}, { provider: 'bitbucket', organization: 'acme', email: 'x' }),
    SCM_INVALID_TOKEN: connectWith({}, { token: 'short' }),
    SCM_INVALID_ORGANIZATION: connectWith({}, { provider: 'azure-devops' }),
    SCM_INVALID_PAGE: async t => {
      const s = sandbox(t);
      const connection = await s.connect();
      return s.managers.repositories(connection.id, { page: 0 });
    },
    SCM_INVALID_BRANCH: discoverAndCheckout({}, { branch: 'HEAD' }),
    SCM_CONNECTION_NOT_FOUND: async t => sandbox(t).managers.repositories('not-a-connection'),
    SCM_REPOSITORY_NOT_FOUND: discoverAndCheckout({}, { repositoryId: 'missing' }),
    SCM_BRANCH_NOT_FOUND: discoverAndCheckout({
      handle: url => (url.pathname.includes('/branches/') ? json({ name: 'other' }) : undefined),
    }),
    SCM_BRANCH_MOVED: discoverAndCheckout({ commit: OTHER_COMMIT }),
    SCM_AUTHORIZATION_FAILED: connectWith({ handle: () => json({}, {}, 401) }),
    SCM_PROVIDER_FAILED: connectWith({ handle: () => json({}, {}, 500) }),
    SCM_INVALID_RESPONSE: connectWith({ handle: () => json({}, { 'Content-Type': 'text/html' }) }),
    SCM_RESPONSE_TOO_LARGE: connectWith({
      handle: () => json({}, { 'Content-Length': String(5 * 1024 * 1024) }),
    }),
    SCM_LIMIT: async t => {
      const s = sandbox(t);
      for (let index = 0; index < 16; index++) await s.connect();
      return s.connect();
    },
    SCM_CHECKOUT_FAILED: discoverAndCheckout({
      execute: gitFailure({ stderr: 'fatal: bad object' }),
    }),
    SCM_GIT_NOT_FOUND: discoverAndCheckout({ execute: gitFailure({ code: 'ENOENT' }) }),
    SCM_GIT_TLS_FAILED: discoverAndCheckout({
      execute: gitFailure({ stderr: 'SSL certificate problem: unable to get local issuer' }),
    }),
    SCM_GIT_NETWORK_FAILED: discoverAndCheckout({
      execute: gitFailure({ stderr: 'fatal: Could not resolve host: github.com' }),
    }),
    SCM_STORAGE_UNAVAILABLE: discoverAndCheckout({
      createRepositoryDirectory: async () => {
        throw Object.assign(new Error('disk full'), { code: 'ENOSPC' });
      },
    }),
  };
  // The authorization status follows the provider's own 401 or 403.
  const STATUS = { SCM_AUTHORIZATION_FAILED: 401 };

  it(
    'Scenario: Given the published error catalog, when listing it, then every code except ' +
      'the timeout (pinned with fake timers) has a trigger here',
    () => {
      const untriggered = Object.keys(ERRORS).filter(code => !Object.hasOwn(TRIGGERS, code));
      assert.deepEqual(untriggered, ['SCM_TIMEOUT']);
    },
  );

  for (const [code, trigger] of Object.entries(TRIGGERS)) {
    it(
      `Scenario: Given a request that fails with ${code}, when it rejects, then the status and ` +
        'message are the catalog entry',
      async t => {
        await assert.rejects(
          () => trigger(t),
          error => {
            assert.equal(error.code, code);
            assert.equal(error.message, ERRORS[code][1]);
            assert.equal(error.status, STATUS[code] || ERRORS[code][0]);
            assert.equal(error.statusCode, error.status);
            assert.deepEqual(Object.keys(error).sort(), ['code', 'name', 'status', 'statusCode']);
            return true;
          },
        );
      },
    );
  }

  const labels = [
    ['GitHub user', {}, 'GitHub · octocat', 'github.com'],
    ['GitHub with an owner filter', { organization: 'Acme' }, 'GitHub · acme', 'github.com'],
    [
      'Azure DevOps',
      { provider: 'azure-devops', organization: 'Contoso' },
      'Azure DevOps · contoso',
      'dev.azure.com',
    ],
    ['gitlab.com', { provider: 'gitlab' }, 'GitLab · gitlab.com', 'gitlab.com'],
    [
      'self-managed GitLab with a group',
      { provider: 'gitlab', baseUrl: SELF, organization: 'acme' },
      'GitLab · git.corp.example:8443 · acme',
      'git.corp.example:8443',
    ],
  ];
  for (const [name, input, label, host] of labels) {
    it(`Scenario: Given a ${name} connection, when summarised, then it reads ${label}`, async t => {
      const s = sandbox(t, {
        handle: url =>
          url.pathname.endsWith('/groups/acme/projects')
            ? json([gitlabProject], { 'x-next-page': '' })
            : undefined,
      });
      const summary = await s.connect(input);
      assert.equal(summary.label, label);
      assert.equal(summary.host, host);
    });
  }

  it(
    'Scenario: Given GitHub, Azure DevOps PAT and Entra connections, when the host asks for a ' +
      'credential, then only the collector fields are handed over, an Entra one with its token type',
    async t => {
      const s = sandbox(t);
      const github = await s.connect();
      const azure = await s.connect({ provider: 'azure-devops', organization: 'Contoso' });
      const entra = await s.connect({
        provider: 'azure-devops',
        organization: 'Contoso',
        tokenType: 'bearer',
      });
      assert.deepEqual(
        { ...s.managers.credential(github.id) },
        {
          provider: 'github',
          token: TOKEN,
          account: 'octocat',
          kind: 'user',
          apiBase: 'https://api.github.com',
        },
      );
      assert.deepEqual(
        { ...s.managers.credential(azure.id) },
        {
          provider: 'azure-devops',
          token: TOKEN,
          account: 'contoso',
          organization: 'contoso',
        },
      );
      assert.equal(s.managers.credential(entra.id).tokenType, 'bearer');
      assert.ok(Object.isFrozen(s.managers.credential(github.id)));
      s.managers.disconnect(github.id);
      assert.throws(() => s.managers.credential(github.id), { code: 'SCM_CONNECTION_NOT_FOUND' });
    },
  );
});
