'use strict';

/**
 * End to end: the web gateway's report library sync (lib/gateway/library-sync.cjs) pulls the saved
 * reports of a REAL profile worker into the shared library.
 *
 * The worker is a Workbench started with THREATLINT_PROFILE_WORKER=1 and a launch token, so its
 * /internal/library/* routes answer only the gateway's private credential. The sync reaches it through
 * a workers object that leases that server, as profile-workers.cjs leases a running worker. The worker
 * holds reports made through its own flows:
 *
 * - a threat model from a pipeline run (agent-review);
 * - the Finding Review of a scan import that named an ISST record, attached to it after triage through
 *   a fake ServiceNow instance (an injected fetch; the one-page summary renderer is replaced, so no
 *   Python runs);
 * - an AVIT batch review (its session provenance names an AVIT), which must never publish.
 *
 * Each scenario syncs into a fresh repository: the file repository always, and PostgreSQL when
 * THREATLINT_TEST_DATABASE_URL names a loopback server (each scenario in its own schema, dropped
 * afterwards). The owner's answers must equal the worker's own /api/library/* answers apart from the
 * owner stamp, so the desktop Workbench and the web portal show one library; another member of the
 * company sees the same reports as someone else's.
 */
const { describe, it, before, after, mock } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startWorkbench } = require('./helpers/workbench.cjs');
const onePager = require('../lib/one-pager.cjs');
const { createLibrarySync } = require('../lib/gateway/library-sync.cjs');
const { createFileReportLibrary } = require('../lib/data/report-library-file.cjs');
const { createPgReportLibrary } = require('../lib/data/report-library-pg.cjs');
const { createDatabase } = require('../lib/data/database.cjs');
const model = require('../lib/data/library-model.cjs');

const COMPANY = Object.freeze({ slug: 'contoso', name: 'Contoso', organizationId: 'org_Contoso1' });
const SCOPE = 'org:org_Contoso1';
const ALICE = Object.freeze({
  id: '11111111-1111-4111-8111-111111111111',
  displayName: 'Alice Analyst',
  company: COMPANY,
});
const BOB = Object.freeze({
  id: '22222222-2222-4222-8222-222222222222',
  displayName: 'Bob Builder',
  company: COMPANY,
});
const ALICE_OWNER = Object.freeze({ id: ALICE.id, name: 'Alice Analyst' });

const INSTANCE = 'https://example.service-now.com';
const ISST = 'ISST0012345';
const ISST_TABLE = 'x_example_information_security_task';
const SYS_ID = 'c'.repeat(32);
const AVIT = 'AVIT0042599';

const THREAT_MODEL = `# Threat model

## EXECUTIVE SUMMARY
Two findings in the payments API.

### [TM-001] SQL injection in order search
- Severity: HIGH
- Confidence: CONFIRMED
- Rule: python.sqli
- CWE: CWE-89
Evidence: app/orders.py:42
Proposed fix: parameterize the query.

### [TM-002] Missing rate limit on login
- Severity: LOW
- Confidence: PLAUSIBLE
Evidence: app/api.py:7
Remediation: add a limiter.
`;

const AVIT_REVIEW = `# Finding review

### [FP-001] AVIT finding that stays in ServiceNow
- Severity: CRITICAL
- Disposition: TRUE POSITIVE
Evidence: src/avit.py:1
Proposed fix: fix it. Acceptance: tested.
`;

const URL_TEXT = process.env.THREATLINT_TEST_DATABASE_URL || '';
function loopbackUrl(text) {
  try {
    const url = new URL(text);
    return (
      ['postgres:', 'postgresql:'].includes(url.protocol) &&
      ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)
    );
  } catch {
    return false;
  }
}
const PG_SKIP = loopbackUrl(URL_TEXT)
  ? false
  : 'set THREATLINT_TEST_DATABASE_URL to a loopback postgres:// URL to run against PostgreSQL';

const reply = (body, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: () => null },
  json: async () => body,
});

/** A ServiceNow instance with one ISST record that accepts attachments; every call is recorded. */
function serviceNow() {
  const calls = [];
  const stored = [];
  async function fetchImpl(url, options = {}) {
    const target = new URL(url);
    const method = options.method || 'GET';
    calls.push({ method, path: target.pathname });
    if (target.pathname === '/oauth_token.do') return reply({ access_token: 'fixture-token' });
    if (target.pathname === '/api/now/attachment/file') {
      const sysId = String(stored.length + 1).padStart(32, 'd');
      stored.push({
        sys_id: sysId,
        file_name: target.searchParams.get('file_name'),
        table_name: target.searchParams.get('table_name'),
      });
      return reply({ result: { sys_id: sysId } });
    }
    if (target.pathname === '/api/now/attachment') {
      const table = /table_name=([^^]+)/.exec(target.searchParams.get('sysparm_query') || '')?.[1];
      return reply({ result: stored.filter(row => row.table_name === table) });
    }
    const number = (target.searchParams.get('sysparm_query') || '').slice('number='.length);
    if (target.pathname === '/api/now/table/task' && number === ISST)
      return reply({ result: [{ sys_id: SYS_ID, number, sys_class_name: { value: ISST_TABLE } }] });
    if (target.pathname === `/api/now/table/${ISST_TABLE}` && number === ISST)
      return reply({ result: [{ sys_id: SYS_ID, number }] });
    return reply({ result: [] });
  }
  return { fetchImpl, calls, stored };
}

/** The triage model: a verdict for every finding id the scan-import prompt names. */
function verdictsFor(message) {
  const ids = [...new Set(message.match(/"id":"FP-\d{3}"/g) || [])].map(item => item.slice(6, -1));
  return `\`\`\`json\n${JSON.stringify({
    verdicts: ids.map((id, index) => ({
      id,
      disposition: index === 0 ? 'TRUE POSITIVE' : 'FALSE POSITIVE',
      severity: index === 0 ? 'CRITICAL' : 'LOW',
      confidence: 'CONFIRMED',
      rationale: 'The reviewed evidence supports this verdict.',
      evidence: 'src/orders.js:12 and edge.conf:8 were inspected.',
      verifiedSafeBehavior: index ? 'The server banner is removed at the edge proxy.' : '',
      proposedFix: 'Fix it.',
      acceptanceCriteria: ['Rescan is clean'],
    })),
  })}\n\`\`\``;
}

let worker;

/**
 * Starts the profile worker and makes its three reports through the worker's own routes and flows.
 * Every request carries the launch token, as the gateway's private transport does.
 */
async function startWorker() {
  const token = crypto.randomBytes(16).toString('hex');
  const headers = { 'x-threatlint-worker': token };
  const snow = serviceNow();
  // The one-page summary is rendered by the Python CLI; the upload attaches this stand-in instead.
  mock.method(onePager, 'optionalAttachment', async (_mdPath, name) => ({
    name: `${onePager.PREFIX}${name}`,
    content: Buffer.from('%PDF-one-pager'),
    type: 'application/pdf',
  }));
  const harness = await startWorkbench(null, {
    env: {
      THREATLINT_PROFILE_WORKER: '1',
      THREATLINT_WORKER_TOKEN: token,
      THREATLINT_SNOW_INSTANCE: INSTANCE,
      THREATLINT_SNOW_CLIENT_ID: 'fixture-client',
      THREATLINT_SNOW_CLIENT_SECRET: 'fixture-secret',
      THREATLINT_SNOW_ISST_TABLE: undefined,
      THREATLINT_SNOW_ALLOWED_HOSTS: undefined,
    },
    runProvider: async args => {
      if (args.agentId === 'appsec-threat-modeler') {
        args.onEvent?.({ type: 'text_chunk', text: THREAT_MODEL });
        return THREAT_MODEL;
      }
      return verdictsFor(args.userMessage);
    },
    integrations: { fetchImpl: snow.fetchImpl },
  });
  try {
    const call = (method, route, payload) => harness.request(method, route, payload, headers);
    const download = async route => {
      const response = await fetch(harness.base + route, { headers });
      return {
        status: response.status,
        type: response.headers.get('content-type'),
        disposition: response.headers.get('content-disposition'),
        body: Buffer.from(await response.arrayBuffer()),
      };
    };

    // 1. A threat model from a pipeline run in a private workspace folder.
    const repoPath = path.join(harness.root, 'private-folder', 'payments-api');
    fs.mkdirSync(path.join(repoPath, 'app'), { recursive: true });
    fs.writeFileSync(path.join(repoPath, 'app', 'orders.py'), 'print("orders")\n');
    const opened = await call('POST', '/api/session/local', { repoPath });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
    const socket = await harness.connect({ headers });
    const events = await harness.run(socket, {
      action: 'run_pipeline',
      sessionId: opened.body.sessionId,
      agentIds: ['appsec-threat-modeler'],
      provider: 'lmstudio',
      model: 'test-fixture',
    });
    socket.close();
    assert.equal(events.at(-1).status, 'complete', JSON.stringify(events.at(-1)));
    const [threatModel] = harness.workbench.store.sessions.get(opened.body.sessionId).reports;
    assert.equal(threatModel.agentId, 'appsec-threat-modeler');

    // 2. A scan import that names an ISST: triage, then the report is attached to the record.
    const invicti = fs.readFileSync(
      path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'),
    );
    const accepted = await call('POST', '/api/scan-import', {
      filename: 'invicti.json',
      content: invicti.toString('base64'),
      number: ISST,
    });
    assert.equal(accepted.status, 201, JSON.stringify(accepted.body));
    await harness.workbench.scanImports.idle();
    const job = (await call('GET', `/api/scan-import/${accepted.body.id}`)).body;
    assert.equal(job.status, 'done', JSON.stringify(job));
    assert.equal(job.upload?.state, 'succeeded', JSON.stringify(job.upload));
    assert.equal(
      snow.calls.filter(item => item.path === '/api/now/attachment/file').length,
      2,
      'the report and its one-page summary were attached',
    );

    // 3. An AVIT batch review: kept only in ServiceNow, never published.
    const { store, generateReport } = harness.workbench;
    const avitSession = store.create(path.join(harness.root, 'avit-checkout'), true);
    store.sessions.get(avitSession).provenance = { repository: 'contoso/web', avit: AVIT };
    const avit = await generateReport('appsec-fp-reviewer', AVIT_REVIEW, avitSession);

    return {
      harness,
      call,
      download,
      endpoint: { port: harness.workbench.server.address().port, token },
      threatModel,
      scanReportId: job.reportId,
      job,
      avit,
      repoPath,
    };
  } catch (error) {
    await harness.close();
    throw error;
  }
}

before(async () => {
  worker = await startWorker();
});
after(async () => {
  mock.restoreAll();
  await worker?.harness.close();
});

/**
 * The gateway's view of the running worker: Alice's worker is the only one running, leased exactly as
 * profile-workers.cjs leases one (the loopback port, the internal Host and the launch token).
 */
function runningWorkers() {
  const leases = { taken: 0, released: 0 };
  const { port, token } = worker.endpoint;
  return {
    leases,
    leaseIfReady(id) {
      if (id !== ALICE.id) return null;
      leases.taken++;
      return {
        worker: { port, workerPort: port, token },
        user: ALICE,
        release: () => leases.released++,
      };
    },
    runningIds: () => [ALICE.id],
    acquire: async () => assert.fail('the library sync must never start a worker'),
  };
}

/** A fresh file repository under a private folder. */
async function fileLibrary(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-library-e2e-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return createFileReportLibrary({ directory: path.join(root, 'library') });
}

/** A fresh PostgreSQL repository in a new schema of the test database, dropped afterwards. */
async function pgLibrary(t) {
  const { Pool } = require('pg');
  const schema = `threatlint_e2e_${crypto.randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: URL_TEXT, max: 1 });
  await admin.query(`CREATE SCHEMA ${schema}`);
  const pool = new Pool({
    connectionString: URL_TEXT,
    max: 4,
    options: `-c search_path=${schema}`,
  });
  const db = createDatabase({ pool });
  t.after(async () => {
    await db.close();
    await admin.query(`DROP SCHEMA ${schema} CASCADE`);
    await admin.end();
  });
  await db.migrate();
  return createPgReportLibrary({ db });
}

/** The gateway answer for a browser query string, through the gateway's own filter parsing. */
function gatewayQuery(search) {
  return Object.fromEntries(new URLSearchParams(search));
}

/** The worker's answer with the owner stamp the gateway adds for the owner, Alice. */
function stampReport(report) {
  return { ...report, owner: ALICE_OWNER };
}
function stampFinding(finding) {
  return { ...finding, report: { ...finding.report, owner: ALICE_OWNER } };
}

const REPORT_QUERIES = [
  '',
  'q=payments',
  'source=scan-import',
  'agent=appsec-fp-reviewer',
  'mine=1',
];
const FINDING_QUERIES = [
  '',
  'severity=HIGH',
  'severity=CRITICAL',
  'disposition=NONE',
  'disposition=FALSE%20POSITIVE',
  'disposition=TRUE%20POSITIVE',
  'source=agent-review',
  'q=orders',
  'q=api.example.test',
  'mine=1',
  'offset=1&limit=2',
];

function libraryScenarios(create) {
  it('Scenario: Given a running worker with two reports and an AVIT review, when the gateway syncs it, then both reports are published once and the AVIT review never is', async t => {
    const library = await create(t);
    const workers = runningWorkers();
    const logs = [];
    const sync = createLibrarySync({ library, workers, log: line => logs.push(line) });
    t.after(() => sync.close());
    const first = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.deepEqual(first, { published: 2, unchanged: 0, refused: 0, failed: 0, deferred: 0 });
    assert.deepEqual(logs, []);
    assert.deepEqual(workers.leases, { taken: 1, released: 1 });
    const manifest = (await worker.call('GET', '/internal/library/manifest')).body.reports;
    assert.deepEqual(
      manifest.map(entry => entry.id).sort(),
      [worker.threatModel.id, worker.scanReportId].sort(),
    );
    const versions = await library.versions(SCOPE, ALICE.id);
    assert.deepEqual(
      new Map([...versions].sort()),
      new Map(manifest.map(entry => [entry.id, entry.version]).sort()),
    );
    assert.equal(versions.has(worker.avit.id), false);
    // Nothing changed in the worker: the next pass fetches nothing.
    const second = await sync.syncMember(ALICE.id, ALICE, { force: true });
    assert.deepEqual(second, { published: 0, unchanged: 2, refused: 0, failed: 0, deferred: 0 });
  });

  it("Scenario: Given the synced library, when the owner lists reports, findings and facets, then each answer is the worker's own answer with the owner stamped", async t => {
    const library = await create(t);
    const sync = createLibrarySync({ library, workers: runningWorkers(), log: () => {} });
    t.after(() => sync.close());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    for (const search of REPORT_QUERIES) {
      const local = await worker.call('GET', `/api/library/reports?${search}`);
      assert.equal(local.status, 200, search);
      // The gateway route answers the repository's list plus the sync's notice (none here).
      const shared = {
        ...(await library.list(SCOPE, ALICE.id, model.parseReportFilters(gatewayQuery(search)))),
        unpublished: sync.unpublished(ALICE),
      };
      assert.deepEqual(
        shared,
        { ...local.body, reports: local.body.reports.map(stampReport) },
        search,
      );
    }
    for (const search of FINDING_QUERIES) {
      const local = await worker.call('GET', `/api/library/findings?${search}`);
      assert.equal(local.status, 200, search);
      const shared = await library.findings(
        SCOPE,
        ALICE.id,
        model.parseFindingFilters(gatewayQuery(search)),
      );
      assert.deepEqual(
        shared,
        { ...local.body, findings: local.body.findings.map(stampFinding) },
        search,
      );
    }
    const facets = await library.facets(SCOPE, ALICE.id);
    assert.deepEqual(facets, (await worker.call('GET', '/api/library/facets')).body);
    assert.equal(facets.reports, 2);
    assert.deepEqual(facets.mine, { reports: facets.reports, findings: facets.findings });
  });

  it('Scenario: Given the synced library, when the scan-import report is listed, then it carries the ISST upload that succeeded in the worker', async t => {
    const library = await create(t);
    const sync = createLibrarySync({ library, workers: runningWorkers(), log: () => {} });
    t.after(() => sync.close());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    const { reports } = await library.list(
      SCOPE,
      BOB.id,
      model.parseReportFilters({ source: 'scan-import' }),
    );
    assert.equal(reports.length, 1);
    const [scan] = reports;
    assert.equal(scan.id, worker.scanReportId);
    assert.equal(scan.sourceLabel, 'Invicti import');
    assert.equal(scan.workspace, 'Scan imports');
    assert.deepEqual(scan.upload, {
      target: 'servicenow',
      state: 'succeeded',
      records: [
        {
          number: ISST,
          state: 'succeeded',
          url: `${INSTANCE}/nav_to.do?uri=${ISST_TABLE}.do?sys_id=${SYS_ID}`,
          message: worker.job.upload.records[0].message,
        },
      ],
      message: `Uploaded to ${ISST}.`,
      finishedAt: worker.job.upload.finishedAt,
    });
  });

  it("Scenario: Given the synced library, when another member of the company lists and reads, then the reports are someone else's and open from the library copy", async t => {
    const library = await create(t);
    const sync = createLibrarySync({ library, workers: runningWorkers(), log: () => {} });
    t.after(() => sync.close());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    const own = await library.list(SCOPE, ALICE.id, model.parseReportFilters({}));
    const other = await library.list(SCOPE, BOB.id, model.parseReportFilters({}));
    assert.deepEqual(
      other.reports,
      own.reports.map(report => ({
        ...report,
        mine: false,
        previewUrl: `/api/library/reports/${report.id}`,
        sessionId: null,
      })),
    );
    const threat = own.reports.find(report => report.id === worker.threatModel.id);
    assert.equal(
      threat.previewUrl,
      `/api/report/${worker.threatModel.sessionId}/appsec-threat-modeler/${worker.threatModel.timestamp}/json`,
    );
    assert.equal(threat.workspace, 'payments-api');
    const findings = await library.findings(SCOPE, BOB.id, model.parseFindingFilters({}));
    assert.ok(findings.total > 0);
    assert.ok(findings.findings.every(finding => finding.report.mine === false));
    assert.ok(findings.findings.every(finding => finding.report.owner.id === ALICE.id));
    assert.deepEqual(
      (await library.list(SCOPE, BOB.id, model.parseReportFilters({ mine: '1' }))).reports,
      [],
    );
    const facets = await library.facets(SCOPE, BOB.id);
    assert.deepEqual(facets.mine, { reports: 0, findings: 0 });
    assert.equal(facets.reports, own.total);

    // Bob's reader: the library copy, with every finding and body the worker's reader shows.
    for (const report of own.reports) {
      const read = await library.get(SCOPE, report.id, BOB.id);
      const local = (await worker.call('GET', `/api/library/reports/${report.id}`)).body;
      assert.equal(read.mine, false);
      assert.equal(read.markdown, local.markdown, report.title);
      assert.equal(read.summary, local.summary, report.title);
      assert.deepEqual(read.quality, local.quality, report.title);
      assert.deepEqual(
        read.findings.map(finding => [
          finding.id,
          finding.title,
          finding.severity,
          finding.disposition,
          finding.body,
          finding.evidence,
          finding.location,
        ]),
        local.findings.map(finding => [
          finding.id,
          finding.title,
          finding.severity,
          finding.disposition,
          finding.body,
          finding.evidence,
          finding.location,
        ]),
        report.title,
      );
      // Every LibraryReport field is Bob's list entry; quality adds the issues and note.
      const listed = other.reports.find(item => item.id === report.id);
      for (const key of Object.keys(listed).filter(key => key !== 'quality'))
        assert.deepEqual(read[key], listed[key], `${report.title}: ${key}`);
      assert.equal(read.quality.issueCount, listed.quality.issueCount);
    }
  });

  it("Scenario: Given the synced library, when each file is downloaded, then the bytes, the type and the file name are the worker's", async t => {
    const library = await create(t);
    const sync = createLibrarySync({ library, workers: runningWorkers(), log: () => {} });
    t.after(() => sync.close());
    await sync.syncMember(ALICE.id, ALICE, { force: true });
    for (const id of [worker.threatModel.id, worker.scanReportId]) {
      for (const format of ['md', 'pdf']) {
        const local = await worker.download(`/api/library/reports/${id}/${format}`);
        assert.equal(local.status, 200, `${id} ${format}`);
        const internal = await worker.download(`/internal/library/report/${id}/${format}`);
        assert.deepEqual(internal.body, local.body);
        const shared = await library.artifact(SCOPE, id, format);
        assert.deepEqual(shared.content, local.body, `${id} ${format}`);
        assert.equal(shared.contentType, local.type, `${id} ${format}`);
        assert.equal(
          /^attachment; filename="?([^";]+)"?$/.exec(local.disposition)?.[1],
          shared.filename,
          `${id} ${format}`,
        );
      }
      assert.equal(await library.artifact(SCOPE, id, 'docx'), null);
    }
    assert.equal(await library.artifact(SCOPE, worker.avit.id, 'md'), null);
    assert.equal(await library.get(SCOPE, worker.avit.id, ALICE.id), null);
  });
}

describe('Feature: the gateway publishes a real worker library into the file repository', () => {
  libraryScenarios(fileLibrary);
});

describe(
  'Feature: the gateway publishes a real worker library into PostgreSQL',
  { skip: PG_SKIP },
  () => {
    libraryScenarios(pgLibrary);
  },
);
