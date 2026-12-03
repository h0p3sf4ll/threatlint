'use strict';

/**
 * Benchmarks for three server hot paths: the gateway permission check for a company administrator, the
 * finding-intelligence overview, and how long the agent Glob and Grep tools block the event loop.
 *
 * Every fixture is synthetic and lives under the private benchmark home. The gateway runs on loopback with
 * in-memory Auth0 and Management transports, and the Grep tool gets a recording execFile, so no network,
 * scanner, model or real git process is used.
 */
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');

const ADMIN = 'github|admin';
const ORGANIZATION = 'org_Acme';
const SAVED_MEMBERS = 2000;
const REMOVED_MEMBERS = 20;
const CHECKS_PER_RUN = 10;
const TOOL_FIXTURE_FILES = 10_000;

const elapsed = started => Number(process.hrtime.bigint() - started) / 1e6;
const tenth = value => Math.round(value * 10) / 10;

function freePort() {
  return new Promise((resolve, reject) => {
    const reserve = net.createServer();
    reserve.once('error', reject);
    reserve.listen(0, '127.0.0.1', () => {
      const { port } = reserve.address();
      reserve.close(() => resolve(port));
    });
  });
}

/**
 * A loopback gateway for one company with 2,000 saved members (and 20 removed ones) in its access store, an
 * administrator signed in, and the administrator's member list already merged by one GET /api/access.
 */
async function adminGateway(home) {
  const { createWebApp } = require('../web-server.cjs');
  const { createAccessControl } = require('../lib/rbac.cjs');
  const { createAuth0Fixture } = require('../tests/helpers/auth0.cjs');
  const { createManagementFixture } = require('../tests/helpers/auth0-management.cjs');
  const directory = fs.mkdtempSync(path.join(home, 'rbac-gateway-'));
  const provider = createAuth0Fixture(),
    management = createManagementFixture();
  const issuer = provider.issuer;
  const members = Array.from({ length: SAVED_MEMBERS }, (_, index) => ({
    issuer,
    subject: `github|member${index}`,
    userId: null,
    displayName: `Member ${index}`,
    email: `member${index}@example.test`,
    role: index % 10 ? 'analyst' : 'viewer',
    source: 'administrator',
  }));
  const removed = Array.from({ length: REMOVED_MEMBERS }, (_, index) => ({
    issuer,
    subject: `github|gone${index}`,
    userId: null,
  }));
  const scope = createAccessControl({ directory, adminSubjects: [] }).scopeDirectory({
    id: crypto.randomUUID(),
    company: { organizationId: ORGANIZATION },
  });
  fs.mkdirSync(scope, { recursive: true });
  fs.writeFileSync(
    path.join(scope, 'access.json'),
    JSON.stringify({ version: 2, members, legacyMembers: [], removed }),
  );
  management.user(ADMIN, 'admin@example.test');
  for (const member of members) management.user(member.subject, member.email);
  management.organization(ORGANIZATION, 'acme', [ADMIN, ...members.map(item => item.subject)]);

  const upstream = http.createServer((req, res) => {
    req.resume();
    res.setHeader('Content-Type', 'application/json');
    res.end('{"ok":true}');
  });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  const workerPort = upstream.address().port;
  const port = await freePort();
  const origin = `http://127.0.0.1:${port}`;
  const web = createWebApp({
    directory,
    origin,
    mode: 'process',
    companies: [],
    workers: {
      acquire: async () => ({
        worker: { port: workerPort, workerPort, token: 'bench-worker-token' },
        release() {},
      }),
      close: async () => {},
    },
    adminSubjects: [ADMIN],
    auth0: provider.configuration,
    auth0Fetch: provider.fetch,
    auth0Management: management.options,
    auth0ManagementFetch: management.fetch,
  });
  await new Promise(resolve => web.server.listen(port, '127.0.0.1', resolve));
  const signIn = await fetch(`${origin}/auth/session`, {
    method: 'POST',
    headers: {
      Origin: origin,
      Authorization: `Bearer ${provider.issue({ subject: ADMIN, email: 'admin@example.test', claims: { org_id: ORGANIZATION } })}`,
    },
  });
  if (signIn.status !== 200) throw new Error(`Benchmark sign-in failed with ${signIn.status}`);
  const cookie = signIn.headers.get('set-cookie').split(';')[0];
  async function get(route) {
    const response = await fetch(`${origin}${route}`, { headers: { Cookie: cookie } });
    const body = await response.json();
    if (response.status !== 200) throw new Error(`${route} answered ${response.status}`);
    return body;
  }
  const merged = await get('/api/access');
  if (merged.role !== 'administrator' || merged.members.length !== SAVED_MEMBERS + 1)
    throw new Error('The benchmark administrator does not see the merged member list');
  async function close() {
    await web.close();
    upstream.closeAllConnections();
    await new Promise(resolve => upstream.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
  return { get, close };
}

async function gatewayBench(name, { runs, home }, measure) {
  const gateway = await adminGateway(home);
  try {
    const samples = [];
    for (let index = 0; index < runs; index++) samples.push(await measure(gateway));
    return { samples, extra: { savedMembers: SAVED_MEMBERS, removedMembers: REMOVED_MEMBERS } };
  } finally {
    await gateway.close();
  }
}

/** Mean milliseconds for one proxied GET /api request (the middleware check plus the proxy re-check). */
async function adminCheck(gateway) {
  const started = process.hrtime.bigint();
  for (let index = 0; index < CHECKS_PER_RUN; index++) await gateway.get('/api/agents');
  return tenth(elapsed(started) / CHECKS_PER_RUN);
}

/** Milliseconds for one GET /api/access: list the remote members, merge them and return the list. */
async function accessRoute(gateway) {
  const started = process.hrtime.bigint();
  await gateway.get('/api/access');
  return tenth(elapsed(started));
}

/**
 * A ledger file of `ingestions` scans of one repository and branch, each on a new commit with 100 findings.
 * `recurring` reuses the same 100 lineages on every commit (finding ids include the commit, so the ledger
 * holds ingestions x 100 findings); otherwise every scan reports 100 new lineages.
 */
function intelligenceLedger(directory, ingestions, recurring) {
  const { normalizeIngestion } = require('../lib/finding-intelligence.cjs');
  const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const state = { version: 1, ingestions: [], findings: [], composites: [] };
  for (let scan = 0; scan < ingestions; scan++) {
    const record = normalizeIngestion({
      repo: { id: '/bench/shop', name: 'shop' },
      branch: 'main',
      commit: `commit${scan}`,
      contentDigest: `digest${scan}`,
      source: 'bench',
      sourceId: `scan-${scan}`,
      observedAt: 1_000_000 + scan * 1000,
      coverage: { status: scan % 2 ? 'complete' : 'partial', scope: 'Synthetic benchmark' },
      findings: Array.from({ length: 100 }, (_, index) => ({
        id: `f${index}`,
        ruleId: `rule-${index % 25}`,
        fingerprint: recurring ? `lineage-${index}` : `lineage-${scan}-${index}`,
        title: `Synthetic finding ${index}`,
        severity: severities[(index + scan) % severities.length],
        path: `src/file${index}.js`,
        line: index + 1,
      })),
    });
    for (const finding of record.findings)
      state.findings.push({
        ...finding,
        observationIds: [record.id],
        observations: [
          {
            ingestionId: record.id,
            at: record.observedAt,
            severity: finding.severity,
            confidence: finding.confidence,
            reportedDisposition: finding.reportedDisposition,
          },
        ],
      });
    const { findings, ...saved } = record;
    saved.findingIds = findings.map(item => item.id);
    state.ingestions.push(saved);
  }
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(directory, 'finding-intelligence.json'), JSON.stringify(state));
}

function intelligenceBench(ingestions, recurring) {
  return async ({ runs, home }) => {
    const { createFindingIntelligenceStore } = require('../lib/finding-intelligence.cjs');
    const directory = fs.mkdtempSync(path.join(home, 'intelligence-'));
    try {
      intelligenceLedger(directory, ingestions, recurring);
      const store = createFindingIntelligenceStore({ directory });
      const samples = [];
      let trends = 0;
      for (let index = 0; index < runs; index++) {
        const started = process.hrtime.bigint();
        trends = store.overview({ repoId: '/bench/shop' }).trends.length;
        samples.push(Math.round(elapsed(started)));
      }
      return {
        samples,
        extra: { ingestions, findings: ingestions * 100, recurringLineages: recurring, trends },
      };
    } finally {
      fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
  };
}

/** The 10,000-file repository is generated once per benchmark home and reused by both tool benchmarks. */
function toolFixture(home) {
  const root = path.join(home, 'agent-tools-fixture');
  const marker = path.join(home, 'agent-tools-fixture.ready');
  if (fs.existsSync(marker)) return root;
  fs.rmSync(root, { recursive: true, force: true });
  for (let directory = 0; directory < TOOL_FIXTURE_FILES / 100; directory++) {
    const folder = path.join(root, 'src', `module${directory % 10}`, `part${directory}`);
    fs.mkdirSync(folder, { recursive: true });
    for (let file = 0; file < 100; file++)
      fs.writeFileSync(path.join(folder, `file${file}.js`), `const value${file} = ${file};\n`);
  }
  fs.writeFileSync(marker, '');
  return root;
}

/** A private copy of tools.cjs whose execFile answers at once, so Grep never starts a real git process. */
function toolsWithFakeGit() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  delete require.cache[modulePath];
  childProcess.execFile = (_file, _args, _options, callback) =>
    setImmediate(() => callback(null, { stdout: 'src/file.js:1:match\n', stderr: '' }));
  try {
    return require(modulePath);
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

/** One Glob over every JavaScript file and one Grep, returning the wall time and the worst loop delay. */
async function toolPass(tools, root) {
  // A 1 ms timer measures the longest gap between its runs, which is the longest event-loop block.
  let last = process.hrtime.bigint(),
    maxDelay = 0;
  const timer = setInterval(() => {
    const now = process.hrtime.bigint();
    maxDelay = Math.max(maxDelay, Number(now - last) / 1e6);
    last = now;
  }, 1);
  await new Promise(resolve => setTimeout(resolve, 5));
  maxDelay = 0;
  last = process.hrtime.bigint();
  const started = process.hrtime.bigint();
  const glob = await tools.executeTool('Glob', { pattern: '**/*.js' }, root);
  const grep = await tools.executeTool('Grep', { pattern: 'value' }, root);
  const wall = elapsed(started);
  // The timer records a blocked interval when it finally runs again.
  await new Promise(resolve => setTimeout(resolve, 5));
  clearInterval(timer);
  if (glob.split('\n').length !== 1000 || !grep.includes('match'))
    throw new Error('The agent tool benchmark did not inspect the fixture');
  return { wall, maxDelay };
}

function toolBench(pick) {
  return async ({ runs, home }) => {
    const root = toolFixture(home);
    const tools = toolsWithFakeGit();
    const samples = [];
    for (let index = 0; index < runs; index++)
      samples.push(tenth(pick(await toolPass(tools, root))));
    return { samples, extra: { files: TOOL_FIXTURE_FILES } };
  };
}

/** Entries in the shape bench.cjs expects, given its summarize function. */
function hotPathBenches(summarize) {
  const entry = (name, about, run) =>
    Object.freeze({
      name,
      unit: 'ms',
      about,
      run: async options => {
        const { samples, extra } = await run(options);
        return summarize(name, 'ms', samples, extra);
      },
    });
  return [
    entry(
      'rbac-admin-check',
      'Mean time of one proxied GET /api request from a company administrator with 2,000 saved and merged members: the gateway permission check and its re-check',
      options => gatewayBench('rbac-admin-check', options, adminCheck),
    ),
    entry(
      'rbac-access-route',
      'One GET /api/access from a company administrator with 2,000 saved members: list, merge and return the member list',
      options => gatewayBench('rbac-access-route', options, accessRoute),
    ),
    entry(
      'intel-overview',
      'One finding-intelligence overview for a repository with 200 scans of 100 recurring lineages on new commits (20,000 findings)',
      intelligenceBench(200, true),
    ),
    entry(
      'intel-overview-distinct',
      'One finding-intelligence overview for a repository with 200 scans of 100 new lineages each (20,000 findings)',
      intelligenceBench(200, false),
    ),
    entry(
      'intel-overview-400',
      'One finding-intelligence overview for a repository with 400 scans of 100 recurring lineages on new commits (40,000 findings)',
      intelligenceBench(400, true),
    ),
    entry(
      'agent-tools-loop-block',
      'Longest event-loop delay while the agent Glob and Grep tools inspect a 10,000-file repository (Grep uses a fake git)',
      toolBench(pass => pass.maxDelay),
    ),
    entry(
      'agent-tools-wall',
      'Wall time of the agent Glob and Grep tools on a 10,000-file repository (Grep uses a fake git)',
      toolBench(pass => pass.wall),
    ),
  ];
}

module.exports = { hotPathBenches };
