'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const fleetModule = require('../lib/two-shell-fleet.cjs');
const { createStore } = require('../lib/store.cjs');

const { createTwoShellFleet, reviewScope, spawnCli, COLLECTION_SCHEMA } = fleetModule;
const { pythonPath } = require('../lib/avit-batch.cjs');

// Every token, key and collector run below is synthetic; no Python process or model is started.
const FIXTURES = path.join(__dirname, 'fixtures', 'js-source-control');
const MODEL = {
  provider: 'claude',
  model: 'claude-opus-5-5',
  apiKey: 'sk-ant-synthetic-key-000000000001',
};
const SOURCES = [
  { id: 'github-1', provider: 'github', label: 'GitHub · acme', account: 'acme' },
  { id: 'azure-1', provider: 'azure-devops', label: 'Azure DevOps · contoso', account: 'contoso' },
  { id: 'bitbucket-1', provider: 'bitbucket', label: 'Bitbucket · acme', account: 'acme' },
  { id: 'server-1', provider: 'bitbucket-server', label: 'Bitbucket DC', account: 'bb.example' },
  { id: 'gitlab-1', provider: 'gitlab', label: 'GitLab · gl.example', account: 'gl.example' },
];
const TOKENS = {
  'github-1': 'ghs_syntheticFleetToken000000000001',
  'azure-1': 'azure-synthetic-fleet-token-0000002',
  'bitbucket-1': 'bitbucket-synthetic-fleet-token-003',
  'server-1': 'server-synthetic-fleet-token-000004',
  'gitlab-1': 'gitlab-synthetic-fleet-token-000005',
};
const CREDENTIALS = {
  'github-1': { provider: 'github', kind: 'installation', apiBase: 'https://api.github.com' },
  'azure-1': { provider: 'azure-devops' },
  'bitbucket-1': { provider: 'bitbucket', organization: 'acme', email: 'dev@example.test' },
  'server-1': { provider: 'bitbucket-server', apiBase: 'https://bb.example/bb' },
  'gitlab-1': { provider: 'gitlab', apiBase: 'https://gl.example', organization: 'acme/platform' },
};

function sourcesFacade(credentials = CREDENTIALS, tokens = TOKENS) {
  const facade = { list: async () => SOURCES.map(item => ({ ...item, connected: true })) };
  Object.defineProperty(facade, 'credentialFor', {
    enumerable: false,
    value: async id => ({ ...credentials[id], token: tokens[id] }),
  });
  return facade;
}

function index(results, collected = 0, notes = []) {
  const counts = { notApplicable: 0, errors: 0, files: 0, bytes: 0 };
  const summary = { targets: results.length, collected, ...counts };
  return { schema: COLLECTION_SCHEMA, summary, results, notes };
}

/** A fleet whose collector is a recording fake; everything it creates lives under one temp root. */
function fleetFixture(t, collector, { pipeline, sources } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-fleet-invariants-'));
  const runs = [];
  const store = createStore(null);
  const runner = async (args, options) => {
    const value = flag => args[args.indexOf(flag) + 1];
    const targetsFile = value('--targets-file');
    const run = {
      args: [...args],
      env: { ...options.env },
      targetsFile,
      targets: fs.readFileSync(targetsFile, 'utf8'),
      mode: fs.statSync(targetsFile).mode & 0o777,
      scratch: path.dirname(targetsFile),
    };
    runs.push(run);
    const outcome = await collector({ value, options, run });
    return outcome || { code: 0, stdout: '', stderr: '' };
  };
  const fleet = createTwoShellFleet({
    sources: sources || sourcesFacade(),
    store,
    pipeline: pipeline || { run: async () => 'done' },
    integrations: { twoShellCli: runner, tmpdir: root },
  });
  t.after(async () => {
    await fleet.close();
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  return { fleet, runs, root, store };
}

async function settle(fleet, id) {
  for (let round = 0; round < 2000; round++) {
    const job = fleet.get(id);
    if (job.status !== 'running') return job;
    await new Promise(resolve => setImmediate(resolve));
  }
  throw new Error('the review did not settle');
}
const writeIndex = (value, body) => fs.writeFileSync(value('--output'), JSON.stringify(body));
const start = (fleet, connections) => fleet.start({ ...MODEL, connections });

describe('Feature: Collector hand-off of fleet credentials', () => {
  it(
    'Scenario: Given one source of every provider, when collecting, then each credential reaches ' +
      'the collector only through THREATLINT_XSHELL_CREDENTIALS with its fields',
    async t => {
      const { fleet, runs } = fleetFixture(t, ({ value }) => writeIndex(value, index([])));
      const { id } = await start(
        fleet,
        SOURCES.map(item => ({ connectionId: item.id })),
      );
      const job = await settle(fleet, id);
      assert.equal(job.status, 'completed', job.error);
      const [run] = runs;
      assert.deepEqual(Object.keys(run.env), ['THREATLINT_XSHELL_CREDENTIALS']);
      assert.deepEqual(JSON.parse(run.env.THREATLINT_XSHELL_CREDENTIALS), {
        connections: [
          {
            id: 'github-1',
            provider: 'github',
            token: TOKENS['github-1'],
            kind: 'installation',
            apiBase: 'https://api.github.com',
          },
          {
            id: 'azure-1',
            provider: 'azure-devops',
            token: TOKENS['azure-1'],
            organization: 'contoso',
          },
          {
            id: 'bitbucket-1',
            provider: 'bitbucket',
            token: TOKENS['bitbucket-1'],
            organization: 'acme',
            email: 'dev@example.test',
          },
          {
            id: 'server-1',
            provider: 'bitbucket-server',
            token: TOKENS['server-1'],
            apiBase: 'https://bb.example/bb',
          },
          {
            id: 'gitlab-1',
            provider: 'gitlab',
            token: TOKENS['gitlab-1'],
            organization: 'acme/platform',
            apiBase: 'https://gl.example',
          },
        ],
      });
      const visible = JSON.stringify([run.args, run.targets, fleet.list(), fleet.get(id)]);
      for (const token of Object.values(TOKENS)) assert.equal(visible.includes(token), false);
      assert.deepEqual(run.args, [
        'detect-xshell',
        'fleet',
        '--targets-file',
        run.targetsFile,
        '--collect-dir',
        run.args[5],
        '--format',
        'json',
        '--output',
        path.join(run.scratch, 'index.json'),
        '--progress',
        '--workers',
        '4',
      ]);
    },
  );
});

describe('Feature: Fleet reviews accept only the five source providers', () => {
  it(
    'Scenario: Given a connected source whose provider is outside the five, when a review ' +
      'starts, then it is refused with the fixed message and no collector runs',
    async t => {
      const runs = [];
      const fleet = createTwoShellFleet({
        sources: {
          list: async () => [
            { id: 'p4-1', provider: 'perforce', label: 'P4', account: 'p4', connected: true },
          ],
        },
        store: createStore(null),
        pipeline: { run: async () => 'done' },
        integrations: {
          twoShellCli: async args => runs.push(args),
          tmpdir: os.tmpdir(),
        },
      });
      t.after(() => fleet.close());
      await assert.rejects(start(fleet, [{ connectionId: 'p4-1' }]), {
        message:
          '*-Shell reviews support GitHub, Azure DevOps, Bitbucket Cloud, Bitbucket Data Center and GitLab sources',
        status: 400,
      });
      assert.deepEqual(runs, []);
      assert.deepEqual(fleet.list(), []);
    },
  );
});

describe('Feature: Fleet scratch files are private and short-lived', () => {
  it(
    'Scenario: Given a collection that succeeds or fails, when it ends, then its private ' +
      'scratch folder under the configured temp root is removed',
    async t => {
      let fail = false;
      const { fleet, runs, root } = fleetFixture(t, ({ value }) => {
        if (fail) return { code: 1, stdout: '', stderr: '' };
        writeIndex(value, index([]));
        return undefined;
      });
      const first = await start(fleet, [{ connectionId: 'github-1' }]);
      assert.equal((await settle(fleet, first.id)).status, 'completed');
      fail = true;
      const second = await start(fleet, [{ connectionId: 'github-1' }]);
      assert.equal((await settle(fleet, second.id)).status, 'failed');
      for (const run of runs) {
        assert.equal(path.dirname(run.scratch), root);
        assert.match(path.basename(run.scratch), /^threatlint-xshell-run-/);
        assert.equal(fs.existsSync(run.scratch), false);
      }
      assert.equal(runs.length, 2);
    },
  );

  it(
    'Scenario: Given a POSIX file system, when the targets file is written, then only its ' +
      'owner can read it',
    { skip: process.platform === 'win32' && 'file modes are POSIX-only' },
    async t => {
      const { fleet, runs } = fleetFixture(t, ({ value }) => writeIndex(value, index([])));
      const { id } = await start(fleet, [{ connectionId: 'github-1' }]);
      await settle(fleet, id);
      // The file is created with the open mode 0o600; only group and other bits are pinned.
      assert.equal(runs[0].mode & 0o077, 0);
    },
  );
});

describe('Feature: Collector output reaches users only when structured and redacted', () => {
  it(
    'Scenario: Given free-form and JSON stderr lines carrying a token, when the collector fails, ' +
      'then only redacted JSON events are kept and the error names the last one',
    async t => {
      const token = TOKENS['github-1'];
      const encoded = Buffer.from(`x-access-token:${token}`).toString('base64');
      const { fleet } = fleetFixture(t, ({ options }) => {
        options.onStderrLine(`Traceback: source line with ${token}`);
        options.onStderrLine(JSON.stringify({ event: 'plan', total: 2 }));
        options.onStderrLine(
          JSON.stringify({
            event: 'target',
            provider: 'github',
            repository: `acme/${encoded}`,
            branch: 'main',
            status: 'error',
          }),
        );
        options.onStderrLine(`{ not json ${token}`);
        options.onStderrLine(JSON.stringify({ event: 'error', error: `rejected ${token}` }));
        return { code: 1, stdout: '', stderr: `free-form tail ${token}` };
      });
      const { id } = await start(fleet, [{ connectionId: 'github-1' }]);
      const job = await settle(fleet, id);
      assert.equal(job.status, 'failed');
      const expected = 'Collecting review inputs failed: rejected [REDACTED]; no result is claimed';
      assert.equal(job.error, expected);
      const progress = { total: 2, done: 1, collected: 0, notApplicable: 0, errors: 1 };
      assert.deepEqual(job.progress, progress);
      assert.deepEqual(job.recent, [
        { provider: 'github', repository: 'acme/[REDACTED]', branch: 'main', status: 'error' },
      ]);
      const text = JSON.stringify(fleet.get(id));
      assert.equal(text.includes(token), false);
      assert.equal(text.includes('Traceback'), false);
      assert.equal(text.includes('free-form'), false);
      assert.equal(text.includes('not json'), false);
    },
  );

  const exits = [
    [
      'a JSON error on the last stderr line',
      { code: 1, stderr: '{"error":"tail says no"}' },
      'Collecting review inputs failed: tail says no; no result is claimed',
    ],
    [
      'exit code 2 without detail',
      { code: 2, stderr: 'usage: threatlint' },
      'Collecting review inputs failed: the Python CLI rejected the detect-xshell arguments; ' +
        'update ThreatLint so the Workbench and CLI match; no result is claimed',
    ],
    [
      'a signal without detail',
      { code: null, stderr: '' },
      'Collecting review inputs failed: the Python collector exited with a signal without an error ' +
        'message; no result is claimed',
    ],
  ];
  for (const [label, outcome, error] of exits) {
    it(
      `Scenario: Given a collector failure with ${label}, when the review ends, then the error is ` +
        'the fixed sentence for it',
      async t => {
        const { fleet } = fleetFixture(t, () => ({ stdout: '', ...outcome }));
        const { id } = await start(fleet, [{ connectionId: 'github-1' }]);
        assert.equal((await settle(fleet, id)).error, error);
      },
    );
  }

  it(
    'Scenario: Given an index whose fields carry a token, when it is read, then it is redacted ' +
      'before parsing, so even unredacted fields show [REDACTED]',
    async t => {
      const token = TOKENS['gitlab-1'];
      const oauth = Buffer.from(`oauth2:${token}`).toString('base64');
      const results = [
        {
          provider: token,
          organization: token,
          repository: 'acme/web',
          branch: 'main',
          commit: '',
          status: 'error',
          files: [],
          error: `denied ${oauth}`,
        },
      ];
      const { fleet } = fleetFixture(t, ({ value }) => {
        writeIndex(value, index(results, 0, [`note ${encodeURIComponent(token)}`]));
      });
      const { id } = await start(fleet, [{ connectionId: 'gitlab-1', repositories: ['acme/web'] }]);
      const job = await settle(fleet, id);
      assert.equal(job.status, 'completed', job.error);
      assert.equal(job.results[0].provider, '[REDACTED]');
      assert.equal(job.results[0].organization, '[REDACTED]');
      // The ":<token>" Base64 form is replaced first; its aligned "oauth2" prefix stays readable.
      assert.equal(job.results[0].error, 'denied b2F1dGgy[REDACTED]');
      assert.deepEqual(job.notes, ['note [REDACTED]']);
      assert.match(job.note, /nothing was sent to the model/);
    },
  );

  it(
    'Scenario: Given a model run failing with a non-Claude provider key in its message, when ' +
      'the review ends, then that key is redacted from the analysis error',
    async t => {
      const geminiApiKey = 'gemini-synthetic-provider-key-000000001';
      const pipeline = {
        run: async (_message, send) => {
          send({ type: 'agent_error', message: `provider refused ${geminiApiKey}` });
          return 'error';
        },
      };
      const collected = [
        {
          provider: 'github',
          repository: 'acme/web',
          branch: 'main',
          commit: '',
          status: 'collected',
          files: ['package.json'],
        },
      ];
      const collector = ({ value }) => writeIndex(value, index(collected, 1));
      const { fleet } = fleetFixture(t, collector, { pipeline });
      const connections = [{ connectionId: 'github-1' }];
      const { id } = await fleet.start({ ...MODEL, geminiApiKey, connections });
      const job = await settle(fleet, id);
      assert.equal(job.status, 'failed');
      assert.equal(job.analysis.error, 'provider refused [REDACTED]');
      assert.equal(job.error, 'provider refused [REDACTED]');
      assert.equal(JSON.stringify(fleet.get(id)).includes(geminiApiKey), false);
    },
  );
});

describe('Feature: The xshell review scope is agent prompt wording', () => {
  it(
    'Scenario: Given a fleet with two sources, when the scope is composed, then it matches the ' +
      'reviewed wording byte for byte',
    () => {
      const expected = fs.readFileSync(path.join(FIXTURES, 'xshell-review-scope.txt'), 'utf8');
      const job = {
        selection: [{ label: 'GitHub · acme' }, { label: 'GitLab · git.example.test' }],
      };
      assert.equal(reviewScope(job, { summary: { collected: 3 } }), expected);
    },
  );

  it(
    'Scenario: Given very long source labels, when the scope is composed, then it is cut to ' +
      '11,900 characters',
    () => {
      const label = n => ({ label: `S${n} ${'x'.repeat(80)}` });
      const job = { selection: Array.from({ length: 200 }, (_, n) => label(n)) };
      assert.equal(reviewScope(job, { summary: { collected: 1 } }).length, 11_900);
    },
  );
});

describe('Feature: The default collector process', () => {
  function fakeChild(calls) {
    return (executable, args, options) => {
      const child = new EventEmitter();
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      child.pid = 4242;
      child.kill = () => true;
      calls.push({ executable, args, options });
      setImmediate(() => {
        child.stderr.emit('data', 'first line\r\n{"event":');
        child.stderr.emit('data', '"plan"}\nlast');
        child.stdout.emit('data', 'out');
        child.emit('close', 0);
      });
      return child;
    };
  }

  it(
    'Scenario: Given an existing PYTHONPATH, when the collector starts, then the package path is ' +
      'joined with the platform delimiter, the window is hidden, stderr goes by line',
    async t => {
      const previous = process.env.PYTHONPATH;
      process.env.PYTHONPATH = path.join(os.tmpdir(), 'synthetic-extra-path');
      t.after(() => {
        if (previous === undefined) delete process.env.PYTHONPATH;
        else process.env.PYTHONPATH = previous;
      });
      const calls = [];
      const lines = [];
      const result = await spawnCli(['detect-xshell', 'fleet'], {
        env: { THREATLINT_XSHELL_CREDENTIALS: '{"connections":[]}' },
        onStderrLine: line => lines.push(line),
        command: ['python-fake', '-c', 'pass'],
        spawnImpl: fakeChild(calls),
      });
      assert.deepEqual(result, { code: 0, stdout: 'out', stderr: '{"event":"plan"}' });
      assert.deepEqual(lines, ['first line', '{"event":"plan"}', 'last']);
      const [{ executable, args, options }] = calls;
      assert.equal(executable, 'python-fake');
      assert.deepEqual(args, ['-c', 'pass', 'detect-xshell', 'fleet']);
      const joined = [pythonPath(), process.env.PYTHONPATH].join(path.delimiter);
      assert.equal(options.env.PYTHONPATH, joined);
      assert.equal(options.env.PYTHONIOENCODING, 'utf-8');
      assert.equal(options.env.THREATLINT_XSHELL_CREDENTIALS, '{"connections":[]}');
      assert.equal(options.windowsHide, true);
      assert.deepEqual(options.stdio, ['ignore', 'pipe', 'pipe']);
    },
  );
});

describe('Feature: Fleet redaction of every credential form a source sends', () => {
  // RFC 3986 percent-encodes !'()*, which encodeURIComponent leaves as they are.
  const token = "bitbucket!synthetic(fleet)token*'06";
  const email = 'dev@example.test';
  const rfc3986 = encodeURIComponent(token).replace(
    /[!'()*]/g,
    char => `%${char.codePointAt(0).toString(16).toUpperCase()}`,
  );
  const basic = user => Buffer.from(`${user}:${token}`).toString('base64');
  const forms = {
    rfc3986,
    'x-bitbucket-api-token-auth': basic('x-bitbucket-api-token-auth'),
    'email:token': basic(email),
  };
  const sources = () =>
    sourcesFacade({ 'bitbucket-1': CREDENTIALS['bitbucket-1'] }, { 'bitbucket-1': token });

  it(
    'Scenario: Given a Bitbucket Cloud credential with an email, when the collector echoes its ' +
      'RFC 3986, x-bitbucket-api-token-auth or email:token Basic form into the index, a note or ' +
      'stderr, then each form reaches the job as [REDACTED]',
    async t => {
      const results = Object.entries(forms).map(([name, form]) => ({
        provider: 'bitbucket',
        organization: 'acme',
        repository: `acme/${name.replace(/[^a-z0-9]/g, '')}`,
        branch: 'main',
        commit: '',
        status: 'error',
        files: [],
        error: `denied ${form}`,
      }));
      const notes = Object.values(forms).map(form => `note ${form}`);
      const { fleet } = fleetFixture(
        t,
        ({ value }) => {
          writeIndex(value, index(results, 0, notes));
        },
        { sources: sources() },
      );
      const { id } = await start(fleet, [{ connectionId: 'bitbucket-1' }]);
      const job = await settle(fleet, id);
      assert.equal(job.status, 'completed', job.error);
      assert.deepEqual(
        job.results.map(item => item.error),
        Object.values(forms).map(() => 'denied [REDACTED]'),
      );
      assert.deepEqual(
        job.notes,
        notes.map(() => 'note [REDACTED]'),
      );
      const text = JSON.stringify(fleet.get(id));
      for (const form of [...Object.values(forms), basic('x-token-auth')])
        assert.equal(text.includes(form), false);

      const failing = fleetFixture(
        t,
        ({ options }) => {
          options.onStderrLine(
            JSON.stringify({ event: 'error', error: `rejected ${forms.rfc3986}` }),
          );
          return { code: 1, stdout: '', stderr: '' };
        },
        { sources: sources() },
      ).fleet;
      const failed = await settle(
        failing,
        (await start(failing, [{ connectionId: 'bitbucket-1' }])).id,
      );
      assert.equal(
        failed.error,
        'Collecting review inputs failed: rejected [REDACTED]; no result is claimed',
      );
    },
  );
});

describe('Feature: Fleet repository names follow each provider naming rule', () => {
  const { normalizeRepositories } = fleetModule;
  const source = provider => ({ provider, account: 'contoso' });
  const hints = {
    github: 'Name GitHub repositories as owner/name',
    'azure-devops': 'Name Azure DevOps repositories as project/repository',
    bitbucket: 'Name Bitbucket Cloud repositories as workspace/repository',
    'bitbucket-server': 'Name Bitbucket Data Center repositories as PROJECT/repository',
    gitlab:
      'Name GitLab repositories by their full path, as group/project or group/subgroup/project',
  };
  const BAD = {
    'azure-devops': ['one', 'a/b/c/d', 'a/..', 'a /b'],
    gitlab: ['one', 'a/../b', 'a//b', '-a/b'],
  };
  for (const [provider, hint] of Object.entries(hints)) {
    it(
      `Scenario: Given a malformed ${provider} repository name, when normalized, then the error ` +
        'is that provider hint',
      () => {
        for (const bad of BAD[provider] || ['one', 'a/b/c', 'a/..', 'a /b', '-a/b'])
          assert.throws(() => normalizeRepositories([bad], source(provider)), {
            message: hint,
            status: 400,
          });
      },
    );
  }

  it(
    'Scenario: Given two-part names with spaces and parentheses, when normalized for GitHub, ' +
      'Bitbucket Cloud and Data Center, then they are kept sorted and deduplicated',
    () => {
      for (const provider of ['github', 'bitbucket', 'bitbucket-server'])
        assert.deepEqual(normalizeRepositories(['b/Repo (2)', 'a/x', 'a/x'], source(provider)), [
          'a/x',
          'b/Repo (2)',
        ]);
    },
  );

  it(
    'Scenario: Given Azure DevOps names, when normalized, then project/repository is kept and ' +
      'organization/project/repository drops its organization only when it is the source one',
    () => {
      assert.deepEqual(
        normalizeRepositories(['Contoso/Platform/web', 'Platform/api'], source('azure-devops')),
        ['Platform/api', 'Platform/web'],
      );
      assert.throws(() => normalizeRepositories(['fabrikam/p/web'], source('azure-devops')), {
        message: 'An Azure DevOps repository belongs to a different organization than its source',
      });
    },
  );

  it(
    'Scenario: Given GitLab paths of 2, 21 and 22 segments, when normalized, then 2 and 21 are ' +
      'kept and 22 is refused with the GitLab hint',
    () => {
      const path = count => Array.from({ length: count }, (_, index) => `g${index}`).join('/');
      assert.deepEqual(normalizeRepositories([path(21), path(2)], source('gitlab')), [
        path(2),
        path(21),
      ]);
      assert.throws(() => normalizeRepositories([path(22)], source('gitlab')), {
        message: hints.gitlab,
      });
    },
  );
});

describe('Feature: Fleet naming has no default provider rule', () => {
  it(
    'Scenario: Given a provider outside the five, when its repositories are normalized, then the ' +
      'fixed refusal is thrown instead of the Azure DevOps rule and hint',
    () => {
      const refusal =
        '*-Shell reviews support GitHub, Azure DevOps, Bitbucket Cloud, Bitbucket Data Center and GitLab sources';
      for (const provider of ['gitea', 'GitHub', '__proto__', 'constructor', undefined])
        for (const value of [['acme/web'], ['contoso/acme/web'], ['bad'], 'all', undefined])
          assert.throws(
            () => fleetModule.normalizeRepositories(value, { provider, account: 'contoso' }),
            { message: refusal, status: 400 },
          );
    },
  );
});

describe('Feature: Fleet naming covers exactly the scan providers', () => {
  it(
    'Scenario: Given SCAN_PROVIDERS in two-shell-fleet.cjs, when each is normalized with "all", ' +
      'then every one has a naming rule',
    () => {
      const source = fs.readFileSync(
        path.join(__dirname, '..', 'lib', 'two-shell-fleet.cjs'),
        'utf8',
      );
      const listed = /const SCAN_PROVIDERS = Object\.freeze\(\[([^\]]*)\]\)/
        .exec(source)[1]
        .split(',')
        .map(item => item.trim().replace(/^'|'$/g, ''))
        .filter(Boolean);
      assert.deepEqual(listed, [
        'github',
        'azure-devops',
        'bitbucket',
        'bitbucket-server',
        'gitlab',
      ]);
      for (const provider of listed)
        assert.equal(fleetModule.normalizeRepositories('all', { provider }), 'all');
    },
  );

  it(
    'Scenario: Given the exported SCAN_PROVIDERS and the FLEET_NAMING keys, when they are compared ' +
      'in both directions, then each names exactly the providers of the other',
    () => {
      const { SCAN_PROVIDERS, NAMED_PROVIDERS } = fleetModule;
      assert.ok(Object.isFrozen(SCAN_PROVIDERS) && Object.isFrozen(NAMED_PROVIDERS));
      assert.deepEqual(SCAN_PROVIDERS, [
        'github',
        'azure-devops',
        'bitbucket',
        'bitbucket-server',
        'gitlab',
      ]);
      assert.deepEqual(
        NAMED_PROVIDERS.filter(provider => !SCAN_PROVIDERS.includes(provider)),
        [],
      );
      assert.deepEqual(
        SCAN_PROVIDERS.filter(provider => !NAMED_PROVIDERS.includes(provider)),
        [],
      );
      assert.equal(NAMED_PROVIDERS.length, SCAN_PROVIDERS.length);
    },
  );
});
