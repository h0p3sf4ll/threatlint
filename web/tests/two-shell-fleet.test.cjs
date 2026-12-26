'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const {
  createTwoShellFleet,
  normalizeBranches,
  normalizeRepositories,
  reviewScope,
  AGENT_ID,
} = require('../lib/two-shell-fleet.cjs');
const { registerTwoShellRoutes } = require('../lib/routes/two-shell.cjs');
const { createMcpServer } = require('../lib/mcp.cjs');
const { createStore } = require('../lib/store.cjs');
const { createWorkScope, sameScope } = require('../lib/work-scope.cjs');

const FAKE = path.join(__dirname, 'fixtures', 'fake-xshell-cli.cjs');
const GITHUB = {
  id: '11111111-1111-4111-8111-111111111111',
  provider: 'github',
  label: 'GitHub · acme',
  account: 'acme',
  connected: true,
};
const AZURE = {
  id: '22222222-2222-4222-8222-222222222222',
  provider: 'azure-devops',
  label: 'Azure DevOps · contoso',
  account: 'contoso',
  connected: true,
};
const TOKENS = {
  [GITHUB.id]: 'ghs_synthetictoken0000000000000001',
  [AZURE.id]: 'azurepatsynthetic00000000000000002',
};
const MODEL_KEY = 'sk-ant-synthetic-provider-key-0000000001';
const MODEL = { provider: 'claude', model: 'claude-opus-5-5', apiKey: MODEL_KEY };

function sources({
  list = [GITHUB, AZURE, { id: 'saved:github-app', provider: 'github', connected: false }],
} = {}) {
  const facade = { list: async () => list };
  Object.defineProperty(facade, 'credentialFor', {
    enumerable: false,
    value: async id => ({
      provider: list.find(item => item.id === id).provider,
      token: TOKENS[id],
      ...(id === AZURE.id
        ? { organization: 'contoso' }
        : { kind: 'installation', apiBase: 'https://api.github.com' }),
    }),
  });
  return facade;
}

/** Stands in for the review pipeline: records the request and reports like a model run that saved its report. */
function fakePipeline({ outcome = 'report', calls = [] } = {}) {
  return {
    calls,
    async run(message, send, controller) {
      calls.push({
        message: structuredClone(message),
        files: fs.readdirSync(
          fs.realpathSync(
            message.sessionId ? this.store.sessions.get(message.sessionId).repoPath : '.',
          ),
          { recursive: true },
        ),
      });
      send({ type: 'agent_start', agentId: message.agentIds[0] });
      send({ type: 'tool_executing', agentId: message.agentIds[0], tool: 'read_file' });
      if (outcome === 'hang') {
        await new Promise(resolve => controller.signal.addEventListener('abort', resolve));
        return 'cancelled';
      }
      if (outcome === 'error') {
        send({
          type: 'agent_error',
          agentId: message.agentIds[0],
          message: `Provider rejected ${MODEL_KEY}`,
        });
        return 'error';
      }
      const report = {
        id: 'report-1',
        agentId: message.agentIds[0],
        title: '*-Shell fleet review',
        sessionId: message.sessionId,
        findings: [{ severity: 'CRITICAL' }, { severity: 'HIGH' }],
        previewUrl: `/api/report/${message.sessionId}/${AGENT_ID}/1/json`,
        mdUrl: `/api/report/${message.sessionId}/${AGENT_ID}/1/md`,
      };
      send({ type: 'agent_complete', ...report, report });
      return 'done';
    },
  };
}

function fixture(t, { mode = 'ok', outcome = 'report', ...options } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'two-shell-test-'));
  const record = path.join(directory, 'record.json');
  const previous = { mode: process.env.FAKE_XSHELL_MODE, record: process.env.FAKE_XSHELL_RECORD };
  process.env.FAKE_XSHELL_MODE = mode;
  process.env.FAKE_XSHELL_RECORD = record;
  const store = createStore(null);
  const pipeline = fakePipeline({ outcome });
  pipeline.store = store;
  const fleet = createTwoShellFleet({
    sources: options.sources || sources(),
    store,
    pipeline,
    integrations: { twoShellCommand: [process.execPath, FAKE], tmpdir: directory },
    ...(options.work ? { work: options.work } : {}),
    ...(options.organizationModel ? { organizationModel: options.organizationModel } : {}),
  });
  t.after(async () => {
    await fleet.close();
    for (const [key, name] of [
      ['mode', 'FAKE_XSHELL_MODE'],
      ['record', 'FAKE_XSHELL_RECORD'],
    ]) {
      if (previous[key] === undefined) delete process.env[name];
      else process.env[name] = previous[key];
    }
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return { fleet, record, directory, store, pipeline };
}
async function settle(fleet, id, timeout = 15_000) {
  const end = Date.now() + timeout;
  for (;;) {
    const job = fleet.get(id);
    if (job.status !== 'running') return job;
    if (Date.now() > end) throw new Error('review did not finish');
    await new Promise(resolve => setTimeout(resolve, 25));
  }
}

test('selection validation: live connections, repository names, safe branch patterns, bounded size and a chosen model', async t => {
  const { fleet } = fixture(t);
  const start = body => fleet.start({ ...MODEL, ...body });
  await assert.rejects(start({}), /at least one connected source/);
  await assert.rejects(
    start({ connections: [{ connectionId: 'saved:github-app' }] }),
    /not connected/,
  );
  await assert.rejects(start({ connections: [{ connectionId: 'missing' }] }), /not connected/);
  await assert.rejects(
    start({ connections: [{ connectionId: GITHUB.id }, { connectionId: GITHUB.id }] }),
    /selected once/,
  );
  await assert.rejects(
    start({ connections: [{ connectionId: GITHUB.id, repositories: ['../etc/passwd'] }] }),
    /owner\/name/,
  );
  await assert.rejects(
    start({
      connections: [
        {
          connectionId: GITHUB.id,
          repositories: Array.from({ length: 1001 }, (_, i) => `acme/r${i}`),
        },
      ],
    }),
    /1 to 1000/,
  );
  await assert.rejects(
    start({ connections: [{ connectionId: GITHUB.id, branches: ['--upload-pack=evil'] }] }),
    /Branch names/,
  );
  await assert.rejects(
    start({ connections: [{ connectionId: GITHUB.id, branches: ['a..b'] }] }),
    /Branch names/,
  );
  await assert.rejects(
    start({
      connections: [
        { connectionId: GITHUB.id, branches: Array.from({ length: 21 }, (_, i) => `b${i}`) },
      ],
    }),
    /1 to 20/,
  );
  await assert.rejects(
    start({ connections: [{ connectionId: GITHUB.id }], workers: 99 }),
    /Workers/,
  );
  await assert.rejects(
    start({ connections: [{ connectionId: GITHUB.id }], maxRepositories: 500 }),
    /Maximum repositories/,
  );
  await assert.rejects(
    start({ connections: [{ connectionId: GITHUB.id }], maxTargets: 201 }),
    /Maximum repository branches/,
  );
  // No provider, or a provider without a key: rejected before anything is collected.
  await assert.rejects(
    fleet.start({ connections: [{ connectionId: GITHUB.id }] }),
    /Choose a model provider/,
  );
  await assert.rejects(
    fleet.start({ connections: [{ connectionId: GITHUB.id }], provider: 'openai', model: 'gpt-x' }),
    /API key|Settings/,
  );
  assert.equal(fleet.list().length, 0);
  assert.deepEqual(normalizeBranches('main, release/*'), ['main', 'release/*']);
  assert.equal(normalizeBranches(undefined), 'default');
  assert.deepEqual(
    normalizeRepositories(['contoso/Payments Platform/web', 'Payments Platform/api'], AZURE),
    ['Payments Platform/api', 'Payments Platform/web'],
  );
  assert.throws(
    () => normalizeRepositories(['fabrikam/proj/web'], AZURE),
    /different organization/,
  );
});

test('collects inputs only, then appsec-xshell-detector reviews them on the selected model', async t => {
  const { fleet, record, directory, store, pipeline } = fixture(t);
  const { id } = await fleet.start({
    ...MODEL,
    connections: [
      { connectionId: GITHUB.id, repositories: 'all', branches: 'all' },
      {
        connectionId: AZURE.id,
        repositories: ['contoso/Payments/web'],
        branches: ['main', 'release/*'],
      },
    ],
    workers: 2,
  });
  const job = await settle(fleet, id);
  assert.equal(job.status, 'completed', job.error);
  assert.equal(job.phase, 'done');
  assert.deepEqual(job.model, { provider: 'claude', model: 'claude-opus-5-5' });
  assert.deepEqual(job.progress, { total: 2, done: 2, collected: 1, notApplicable: 0, errors: 1 });
  assert.deepEqual(job.summary, {
    targets: 2,
    collected: 1,
    notApplicable: 0,
    errors: 1,
    files: 2,
    bytes: 120,
  });
  assert.equal(job.results.length, 2);
  assert.deepEqual(
    job.results.map(item => [item.repository, item.status, item.files]),
    [
      ['acme/web', 'collected', 2],
      ['acme/api', 'error', 0],
    ],
  );
  assert.equal(job.reports.length, 1);
  assert.equal(job.reports[0].findingCount, 2);
  assert.equal(job.topSeverity, 'CRITICAL');
  assert.equal(job.analysis.toolCalls, 1);

  // The Workbench only ran the CLI's collect-only mode.
  const seen = JSON.parse(fs.readFileSync(record, 'utf8'));
  assert.deepEqual(seen.args.slice(0, 2), ['detect-xshell', 'fleet']);
  for (const flag of ['--targets-file', '--collect-dir', '--output', '--progress', '--workers'])
    assert.ok(seen.args.includes(flag), flag);
  assert.equal(seen.args[seen.args.indexOf('--workers') + 1], '2');
  assert.deepEqual(seen.targets, {
    connections: [
      { connection: GITHUB.id, repositories: 'all', branches: 'all' },
      { connection: AZURE.id, repositories: ['Payments/web'], branches: ['main', 'release/*'] },
    ],
    maxRepositories: 50,
    maxBranchesPerRepository: 5,
    maxTargets: 100,
  });
  const credentials = JSON.parse(seen.credentials);
  assert.deepEqual(
    credentials.connections.map(item => [item.id, item.provider, item.token, item.organization]),
    [
      [GITHUB.id, 'github', TOKENS[GITHUB.id], undefined],
      [AZURE.id, 'azure-devops', TOKENS[AZURE.id], 'contoso'],
    ],
  );

  // The model run: one specialist, the user's provider and key, a workspace holding only the collected inputs.
  assert.equal(pipeline.calls.length, 1);
  const { message, files } = pipeline.calls[0];
  assert.deepEqual(message.agentIds, [AGENT_ID]);
  assert.equal(message.provider, 'claude');
  assert.equal(message.model, 'claude-opus-5-5');
  assert.equal(message.apiKey, MODEL_KEY);
  assert.equal(message.sessionId, job.sessionId);
  assert.match(message.target, /NOT a source checkout/);
  assert.match(message.target, /index\.json/);
  assert.ok(
    files.some(file => file.replaceAll('\\', '/') === 'github/acme/web/main/package-lock.json'),
  );
  assert.ok(files.includes('index.json'));
  const session = store.sessions.get(job.sessionId);
  assert.equal(session.isTempRepo, true);
  assert.equal(session.provenance.kind, 'xshell-collection');
  assert.ok(
    fs.existsSync(path.join(session.repoPath, 'index.json')),
    'the inputs stay with the review workspace',
  );

  // Tokens and the provider key never reach argv, the targets file, job state, or responses; scratch files are removed.
  const surfaces = JSON.stringify([
    seen.args,
    seen.targets,
    fleet.list(),
    fleet.get(id),
    fleet.report(id, 'json'),
  ]);
  for (const secret of [...Object.values(TOKENS), MODEL_KEY])
    assert.equal(surfaces.includes(secret), false, secret.slice(0, 6));
  assert.equal(surfaces.includes('free-form log line'), false);
  assert.deepEqual(
    fs.readdirSync(directory).filter(name => name.startsWith('threatlint-xshell-run-')),
    [],
  );
  const summary = JSON.parse(fleet.report(id, 'json').body);
  assert.equal(summary.schema, 'threatlint.detect-xshell.collection/v1');
  assert.equal(summary.reports[0].id, 'report-1');
  assert.throws(() => fleet.report(id, 'markdown'), /saved as a workspace report/);
});

test('with the organization model the review names it alone, and it has to be there for the organization that asks', async t => {
  const ACME = { project: 'p', githubId: '1', org: 'org_acme' };
  const asked = [];
  let refusal = Object.assign(new Error('Acme has no model yet'), { status: 412 });
  const { fleet, pipeline } = fixture(t, {
    work: createWorkScope({ current: () => ACME, start: () => ACME }),
    organizationModel: {
      chosen: async ({ work }) => {
        asked.push(work);
        if (refusal) throw refusal;
        return { provider: 'claude', model: 'theirs' };
      },
      settings: async () => assert.fail('the review asks for the key when it starts'),
    },
  });
  pipeline.startWork = () => ACME;
  const start = () =>
    fleet.start({
      ...{ ...MODEL, provider: 'organization', effort: 'low' },
      connections: [{ connectionId: GITHUB.id }],
    });
  await assert.rejects(start(), refusal);
  assert.deepEqual([asked, fleet.list()], [[ACME], []]);
  refusal = null;
  const job = await settle(fleet, (await start()).id);
  assert.equal(job.status, 'completed', job.error);
  assert.deepEqual(job.model, { provider: 'claude', model: 'theirs', organization: true });
  const { provider, model, effort, apiKey } = pipeline.calls[0].message;
  assert.deepEqual(
    [provider, model, effort, apiKey],
    ['organization', ...Array(3).fill(undefined)],
  );
});

test('nothing to review: no model run and no clean claim when branches could not be read', async t => {
  const { fleet, pipeline, directory } = fixture(t, { mode: 'empty' });
  const { id } = await fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] });
  const job = await settle(fleet, id);
  assert.equal(job.status, 'completed');
  assert.equal(pipeline.calls.length, 0);
  assert.equal(job.reports.length, 0);
  assert.match(job.note, /not a clean result/);
  assert.deepEqual(
    fs.readdirSync(directory).filter(name => name.startsWith('threatlint-xshell-')),
    [],
  );
});

test('a failing collection or model run is reported without echoing tokens, keys or free-form stderr', async t => {
  const { fleet } = fixture(t, { mode: 'fail' });
  const { id } = await fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] });
  const job = await settle(fleet, id);
  assert.equal(job.status, 'failed');
  assert.match(job.error, /GitHub rejected credential \[REDACTED\]/);
  assert.equal(JSON.stringify(job).includes(TOKENS[GITHUB.id]), false);
  assert.equal(JSON.stringify(job).includes('Traceback'), false);
  assert.throws(() => fleet.report(id, 'json'), /when the review completes/);

  const failing = fixture(t, { outcome: 'error' });
  const run = await failing.fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] });
  const failed = await settle(failing.fleet, run.id);
  assert.equal(failed.status, 'failed');
  assert.match(failed.error, /Provider rejected/);
  assert.equal(JSON.stringify(failed).includes(MODEL_KEY), false);
});

test('cancel stops collection or the model run; at most two reviews run and finished reviews are retained up to 25', async t => {
  const { fleet } = fixture(t, { mode: 'hang' });
  const first = await fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] });
  const second = await fleet.start({ ...MODEL, connections: [{ connectionId: AZURE.id }] });
  await assert.rejects(
    fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] }),
    error => error.status === 429,
  );
  assert.equal(fleet.active, true);
  fleet.cancel(first.id);
  fleet.cancel(second.id);
  for (const { id } of [first, second]) {
    const job = await settle(fleet, id);
    assert.equal(job.status, 'cancelled');
    assert.match(job.error, /not reported as clean/);
  }
  assert.equal(fleet.active, false);
  assert.throws(() => fleet.get('nope'), /not found/);

  const analysing = fixture(t, { outcome: 'hang' });
  const run = await analysing.fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] });
  for (let tries = 0; analysing.fleet.get(run.id).phase !== 'analysing' && tries < 400; tries++)
    await new Promise(resolve => setTimeout(resolve, 25));
  assert.equal(analysing.fleet.get(run.id).phase, 'analysing');
  analysing.fleet.cancel(run.id);
  assert.equal((await settle(analysing.fleet, run.id)).status, 'cancelled');

  process.env.FAKE_XSHELL_MODE = 'fail';
  for (let index = 0; index < 26; index++) {
    const { id } = await fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] });
    await settle(fleet, id);
  }
  assert.equal(fleet.list().length, 25);
});

test('routes and MCP tools use the same validated service', async t => {
  const { fleet } = fixture(t);
  const app = express();
  app.use(express.json());
  registerTwoShellRoutes(app, { twoShellFleet: fleet });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}/api/detect-xshell/scans`;
  const post = (url, body) =>
    fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  assert.equal((await post(base, { ...MODEL, connections: [] })).status, 400);
  const started = await post(base, {
    ...MODEL,
    connections: [{ connectionId: GITHUB.id, branches: 'main, develop' }],
  });
  assert.equal(started.status, 202);
  const { id } = await started.json();
  await settle(fleet, id);
  const listed = await (await fetch(base)).json();
  assert.equal(listed[0].id, id);
  assert.equal(listed[0].results, undefined);
  const brief = await (await fetch(`${base}/${id}?results=false`)).json();
  assert.equal(brief.results, undefined);
  assert.equal(brief.status, 'completed');
  assert.equal(brief.reports[0].id, 'report-1');
  const summary = await fetch(`${base}/${id}/report?format=json`);
  assert.match(summary.headers.get('content-type'), /application\/json/);
  assert.match(
    summary.headers.get('content-disposition'),
    /attachment; filename="xshell-collection-/,
  );
  assert.equal((await fetch(`${base}/${id}/report?format=markdown`)).status, 400);
  assert.equal((await fetch(`${base}/missing`)).status, 404);
  assert.equal((await post(`${base}/${id}/cancel`, {})).status, 200);

  const mcp = createMcpServer({
    store: { sessions: new Map() },
    intelligence: { overview: () => ({ findings: [] }) },
    reports: { metadata: value => value, read: () => ({ findings: [] }) },
    twoShellFleet: fleet,
  });
  const client = new Client({ name: 'two-shell', version: '1' });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  t.after(async () => {
    await client.close();
    await mcp.close();
  });
  await mcp.connect(serverTransport);
  await client.connect(clientTransport);
  const names = (await client.listTools()).tools.map(tool => tool.name);
  for (const name of [
    'start_xshell_scan',
    'list_xshell_scans',
    'get_xshell_scan',
    'cancel_xshell_scan',
  ])
    assert.ok(names.includes(name), name);
  const call = async (name, args) => client.callTool({ name, arguments: args });
  assert.equal(
    (
      await call('start_xshell_scan', {
        connections: [{ connectionId: GITHUB.id }],
        provider: 'claude',
      })
    ).isError,
    true,
    'confirmation is required',
  );
  assert.equal(
    (await call('start_xshell_scan', { connections: [{ connectionId: GITHUB.id }], confirm: true }))
      .isError,
    true,
    'a provider is required',
  );
  const response = await call('start_xshell_scan', {
    connections: [{ connectionId: GITHUB.id, repositories: ['acme/web'], branches: ['main'] }],
    provider: 'claude',
    model: 'claude-opus-5-5',
    options: { apiKey: MODEL_KEY },
    confirm: true,
  });
  assert.notEqual(response.isError, true, response.content?.[0]?.text);
  const scanId = JSON.parse(response.content[0].text).id;
  await settle(fleet, scanId);
  const overview = JSON.parse((await call('get_xshell_scan', { scanId })).content[0].text);
  assert.equal(overview.resultCount, 2);
  assert.equal(overview.results, undefined);
  assert.equal(overview.reports[0].id, 'report-1');
  const errors = JSON.parse(
    (await call('get_xshell_scan', { scanId, section: 'results', status: 'error' })).content[0]
      .text,
  );
  assert.equal(errors.total, 1);
  assert.equal(errors.items[0].repository, 'acme/api');
  const page = JSON.parse((await call('list_xshell_scans', { limit: 1 })).content[0].text);
  assert.equal(page.items.length, 1);
  assert.equal(page.items[0].recent, undefined);
  for (const secret of [...Object.values(TOKENS), MODEL_KEY])
    assert.equal(JSON.stringify([overview, errors, page]).includes(secret), false);
});

test('the review scope tells the agent what the workspace holds and forbids clean claims over gaps', () => {
  const scope = reviewScope(
    { selection: [{ label: 'GitHub · acme' }] },
    { summary: { collected: 3 } },
  );
  assert.match(scope, /3 repository branch/);
  assert.match(scope, /\.threatlint-tree\.txt/);
  assert.match(scope, /no fix on this line/);
  assert.match(scope, /never claim a fleet-wide clean result/);
  assert.ok(scope.length < 12_000);
});

test('the sources facade exposes credentialFor only as a non-enumerable host accessor', async () => {
  const { registerSourceRoutes } = require('../lib/routes/sources.cjs');
  const app = express();
  const scm = {
    list: () => [{ id: GITHUB.id, provider: 'github', account: 'acme' }],
    credential: id => ({ provider: 'github', token: TOKENS[id], kind: 'user' }),
  };
  const facade = registerSourceRoutes(app, { store: {}, scm, integrations: { githubApp: {} } });
  assert.equal(Object.keys(facade).includes('credentialFor'), false);
  assert.equal(JSON.stringify(facade).includes('credentialFor'), false);
  assert.equal({ ...facade }.credentialFor, undefined);
  assert.equal((await facade.credentialFor(GITHUB.id)).token, TOKENS[GITHUB.id]);
  const legacy = registerSourceRoutes(express(), {
    store: {},
    scm: { list: () => [] },
    integrations: { githubApp: {} },
  });
  await assert.rejects(legacy.credentialFor(GITHUB.id), /cannot share credentials/);
});

test('the pre-rename /api/detect-2shell routes still work', async t => {
  const { fleet } = fixture(t);
  const app = express();
  app.use(express.json());
  registerTwoShellRoutes(app, { twoShellFleet: fleet });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const legacy = `http://127.0.0.1:${server.address().port}/api/detect-2shell/scans`;
  const started = await fetch(legacy, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...MODEL, connections: [{ connectionId: GITHUB.id }] }),
  });
  assert.equal(started.status, 202);
  const { id } = await started.json();
  await settle(fleet, id);
  assert.equal((await (await fetch(`${legacy}/${id}?results=false`)).json()).status, 'completed');
  const current = `http://127.0.0.1:${server.address().port}/api/detect-xshell/scans/${id}?results=false`;
  assert.equal((await (await fetch(current)).json()).id, id);
});

test('more reviews than are kept in one organization never push out those of another', async t => {
  let open = null;
  const work = createWorkScope({ current: () => open, start: () => open });
  const { fleet, pipeline } = fixture(t, { work });
  pipeline.startWork = () => open;
  // No source is reached: each review ends at once.
  const run = async () => {
    const { id } = await fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] });
    await fleet.cancel(id);
    await settle(fleet, id);
    return id;
  };
  const own = await run();
  open = { project: 'project-1', githubId: '1', org: 'org_acme' };
  for (let count = 0; count < 26; count += 1) await run();
  assert.equal(fleet.list().length, 25);
  open = null;
  assert.equal(fleet.get(own).id, own);
});

test('a review belongs to the organization it was started in and stops when the role there ends', async t => {
  const acme = { project: 'project-1', githubId: '1', org: 'org_acme' };
  let open = acme;
  let ended = false;
  const work = createWorkScope({
    current: () => open,
    start: () => open,
    endsWork: scope => ended && sameScope(scope, acme),
  });
  const { fleet, pipeline } = fixture(t, { outcome: 'hang', work });
  pipeline.startWork = () => open;
  const { id } = await fleet.start({ ...MODEL, connections: [{ connectionId: GITHUB.id }] });
  assert.doesNotMatch(JSON.stringify([fleet.get(id), fleet.list()]), /org_acme|githubId/);
  open = { ...acme, org: 'org_beta' };
  assert.deepEqual(fleet.list(), []);
  for (const read of [() => fleet.get(id), () => fleet.report(id), () => fleet.cancel(id)])
    assert.throws(read, { message: 'Scan not found', status: 404 });
  open = acme;
  while (!pipeline.calls.length) await new Promise(resolve => setTimeout(resolve, 5));
  ended = true;
  work.stopEnded();
  assert.equal((await settle(fleet, id)).status, 'cancelled');
});
