'use strict';

/**
 * Feature: the scan-import job lifecycle, pinned as it is today.
 *
 * What createScanImports does with the job index it finds after a restart, the exact keys of a job it
 * persists in scan-imports.json (a public file format), how an import goes on while that file cannot be
 * written, and the order and wording of the refusals create() gives before any job exists. Every scenario
 * uses a private store directory and a fake report store; no model, network or Python is used.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-jobs-'));
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const scan = require('../lib/scan-import.cjs');
const servicenow = require('../lib/servicenow.cjs');
const { createStore } = require('../lib/store.cjs');
const { withEnvironment } = require('./helpers/fs-env.cjs');

after(() => {
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const INVICTI = fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'));
const INTERRUPTED =
  'Interrupted: the Workbench restarted before this import finished; upload it again.';
const STOPPED = 'Stopped before triage finished. Nothing was posted.';
const UNRECOGNISED =
  'Threatlint could not recognize this scan report. Upload a PDF with selectable text or a supported XML or JSON findings export. Use Finding Review for SARIF or rule-based scan results.';

/** A private store directory, optionally seeded with a scan-imports.json text. */
function storeDirectory(t, indexText) {
  const root = fs.mkdtempSync(path.join(SANDBOX, 'store-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  if (indexText !== undefined) fs.writeFileSync(path.join(root, 'scan-imports.json'), indexText);
  return root;
}

const fakeReports = () => ({
  save: async () => ({ id: 'report-1', pdfPath: null }),
  find: () => null,
  metadata: () => null,
});

function imports(t, root, integrations = {}, options = {}) {
  const store = createStore(root);
  const created = scan.createScanImports({
    store,
    reports: fakeReports(),
    integrations,
    ...options,
  });
  t.after(() => created.close());
  return { store, imports: created };
}

/** The status and message of a rejection, so a scenario can compare both at once. */
const refusal = promise =>
  promise.then(
    () => null,
    error => ({ status: error.status, message: error.message }),
  );

describe('Feature: the job index after a Workbench restart', () => {
  it('Scenario: Given queued, parsing and triaging jobs in scan-imports.json, when the imports are created, then each becomes an error saying the import was interrupted', t => {
    const rows = ['queued', 'parsing', 'triaging'].map((status, index) => ({
      id: `job-${status}`,
      status,
      detail: 'Working',
      createdAt: index + 1,
    }));
    const root = storeDirectory(t, JSON.stringify(rows));
    const { imports: loaded } = imports(t, root);
    for (const row of rows) {
      const job = loaded.get(row.id);
      assert.equal(job.status, 'error');
      assert.equal(job.error, INTERRUPTED);
      assert.equal(job.detail, 'Working');
    }
  });

  it('Scenario: Given done, error and cancelled jobs in scan-imports.json, when the imports are created, then they are kept exactly as they were', t => {
    const rows = [
      { id: 'job-done', status: 'done', detail: 'Report saved', createdAt: 1 },
      { id: 'job-error', status: 'error', error: 'boom', detail: '', createdAt: 2 },
      { id: 'job-cancelled', status: 'cancelled', error: STOPPED, detail: '', createdAt: 3 },
    ];
    const root = storeDirectory(t, JSON.stringify(rows));
    const { imports: loaded } = imports(t, root);
    assert.equal(loaded.get('job-done').status, 'done');
    assert.equal(loaded.get('job-done').error, undefined);
    assert.equal(loaded.get('job-error').status, 'error');
    assert.equal(loaded.get('job-error').error, 'boom');
    assert.equal(loaded.get('job-cancelled').status, 'cancelled');
    assert.equal(loaded.get('job-cancelled').error, STOPPED);
    assert.deepEqual(loaded.cancel('job-cancelled'), { id: 'job-cancelled', accepted: false });
  });

  it('Scenario: Given rows without an id in scan-imports.json, when the imports are created, then those rows are dropped', t => {
    const rows = [
      null,
      { status: 'done' },
      { id: '', status: 'done' },
      { id: 'kept', status: 'done' },
    ];
    const root = storeDirectory(t, JSON.stringify(rows));
    const { imports: loaded } = imports(t, root);
    assert.deepEqual(
      loaded.list().map(job => job.id),
      ['kept'],
    );
  });

  const UPLOAD_INTERRUPTED =
    'Interrupted: the Workbench restarted before the upload finished. Retry the upload.';

  for (const state of ['pending', 'uploading'])
    it(`Scenario: Given a done job whose upload was ${state} in scan-imports.json, when the imports are created, then the upload and its live records failed as interrupted, a finished record keeps its outcome, and the import stays done`, t => {
      const upload = {
        trigger: 'auto',
        state,
        records: [
          { number: 'AVIT0042599', state: 'succeeded', url: 'https://example.service-now.com/x' },
          { number: 'AVIT0042600', state: 'uploading' },
          { number: 'AVIT0042601', state: 'pending' },
        ],
        message: 'Uploading the report to AVIT0042599, AVIT0042600 and AVIT0042601.',
        attempts: 2,
        startedAt: 5,
        finishedAt: null,
      };
      // The automatic upload of the import's own AVIT mapping, so a retry redoes it.
      const avit = { 'FR-001': 'AVIT0042599', 'FR-002': 'AVIT0042600', 'FR-003': 'AVIT0042601' };
      const root = storeDirectory(
        t,
        JSON.stringify([{ id: 'job-up', status: 'done', avit, upload, createdAt: 1 }]),
      );
      const { imports: loaded } = imports(t, root);
      const job = loaded.get('job-up');
      assert.equal(job.status, 'done');
      assert.equal(job.error, undefined);
      assert.equal(job.upload.state, 'failed');
      assert.equal(job.upload.message, `Uploaded to AVIT0042599. ${UPLOAD_INTERRUPTED}`);
      assert.equal(job.upload.trigger, 'auto');
      assert.equal(job.upload.attempts, 2);
      assert.equal(job.upload.startedAt, 5);
      assert.ok(Number.isInteger(job.upload.finishedAt));
      assert.deepEqual(job.upload.records[0], upload.records[0]);
      for (const record of job.upload.records.slice(1)) {
        assert.deepEqual(Object.keys(record), ['number', 'state', 'message', 'finishedAt']);
        assert.equal(record.state, 'failed');
        assert.equal(record.message, UPLOAD_INTERRUPTED);
      }
    });

  const POST_INTERRUPTED =
    'Interrupted: the Workbench restarted before the post finished. Post it again with Post to ServiceNow…';
  const live = (extra, records) => ({
    trigger: 'manual',
    state: 'uploading',
    records,
    message: 'Uploading the report.',
    attempts: 1,
    startedAt: 5,
    finishedAt: null,
    ...extra,
  });
  const savedReports = () => ({
    save: async () => ({ id: 'report-1', pdfPath: null }),
    find: id => (id === 'report-1' ? { report: { id } } : null),
    metadata: () => null,
  });

  it('Scenario: Given live posts in scan-imports.json that Retry upload cannot redo (a verdict post, a dialog post to another record), when the imports are created, then each says to post again with Post to ServiceNow… and is not retryable, while the import’s own upload still says to retry', t => {
    const own = 'ISST0012345';
    const rows = [
      {
        id: 'job-verdict',
        avit: 'AVIT0042599',
        upload: live({ verdict: true }, [{ number: 'AVIT0042599', state: 'uploading' }]),
      },
      {
        id: 'job-other',
        number: own,
        upload: live({}, [{ number: 'SCTASK0012345', state: 'uploading' }]),
      },
      {
        id: 'job-own',
        number: own,
        upload: live({}, [{ number: own, state: 'uploading' }]),
      },
      {
        id: 'job-last',
        number: own,
        upload: live({ trigger: 'auto' }, [{ number: own, state: 'succeeded' }]),
      },
    ].map(row => ({ ...row, status: 'done', reportId: 'report-1', createdAt: 1, updatedAt: 9 }));
    const root = storeDirectory(t, JSON.stringify(rows));
    const loaded = scan.createScanImports({ store: createStore(root), reports: savedReports() });
    t.after(() => loaded.close());
    const read = id => {
      const { upload } = loaded.get(id);
      return [upload.state, upload.message, upload.retryable];
    };
    assert.deepEqual(read('job-verdict'), ['failed', POST_INTERRUPTED, false]);
    assert.deepEqual(read('job-other'), ['failed', POST_INTERRUPTED, false]);
    assert.deepEqual(read('job-own'), ['failed', UPLOAD_INTERRUPTED, true]);
    // Stopped after its last record: every record has the report, and a retry redoes the upload.
    assert.deepEqual(read('job-last'), [
      'failed',
      `Uploaded to ${own}. ${UPLOAD_INTERRUPTED}`,
      true,
    ]);
    assert.equal(loaded.get('job-verdict').upload.records[0].message, POST_INTERRUPTED);
  });

  it('Scenario: Given a live post of a finding-id=AVIT mapping in scan-imports.json (made through the API or an MCP client), when the imports are created, then it says to post the mapping again the way it was posted, not from Post to ServiceNow…, which posts to one record', t => {
    const MAPPING_INTERRUPTED =
      'Interrupted: the Workbench restarted before the post finished. Post the finding-id=AVIT mapping again through the API or MCP client that posted it.';
    const rows = [
      {
        id: 'job-mapping',
        avit: 'AVIT0042599',
        upload: live({ verdict: true, mapping: true }, [
          { number: 'AVIT0042600', state: 'uploading' },
        ]),
      },
    ].map(row => ({ ...row, status: 'done', reportId: 'report-1', createdAt: 1, updatedAt: 9 }));
    const root = storeDirectory(t, JSON.stringify(rows));
    const loaded = scan.createScanImports({ store: createStore(root), reports: savedReports() });
    t.after(() => loaded.close());
    const { upload } = loaded.get('job-mapping');
    assert.deepEqual(
      [upload.state, upload.message, upload.records[0].message, upload.retryable, upload.mapping],
      ['failed', MAPPING_INTERRUPTED, MAPPING_INTERRUPTED, false, true],
    );
  });

  it('Scenario: Given finished and absent uploads in scan-imports.json, when the imports are created, then they are kept as they were and an absent one reads as null', t => {
    const failed = {
      trigger: 'retry',
      state: 'failed',
      records: [{ number: 'ISST0012345', state: 'failed', message: 'x', finishedAt: 3 }],
      message: 'Not uploaded to ISST0012345: x',
      attempts: 1,
      startedAt: 2,
      finishedAt: 3,
    };
    const root = storeDirectory(
      t,
      JSON.stringify([
        { id: 'job-failed', status: 'done', upload: failed, createdAt: 1 },
        { id: 'job-old', status: 'done', createdAt: 2 },
      ]),
    );
    const { imports: loaded } = imports(t, root);
    // The answer adds retryable and completable (computed, never persisted): this report is no longer saved.
    assert.deepEqual(loaded.get('job-failed').upload, {
      ...failed,
      retryable: false,
      completable: false,
    });
    assert.equal(loaded.get('job-old').upload, null);
    assert.equal(
      loaded.list().find(job => job.id === 'job-old').upload,
      null,
      'list summaries carry upload too',
    );
  });

  it('Scenario: Given a live upload in scan-imports.json, when the imports are created twice, then the interrupted upload is saved at once and reads the same finishedAt each time (the job’s last update)', t => {
    const upload = {
      trigger: 'auto',
      state: 'uploading',
      records: [{ number: 'ISST0012345', state: 'uploading' }],
      message: 'Uploading the report to ISST0012345.',
      attempts: 1,
      startedAt: 5,
      finishedAt: null,
    };
    const root = storeDirectory(
      t,
      JSON.stringify([
        { id: 'job-up', status: 'done', number: 'ISST0012345', upload, createdAt: 1, updatedAt: 9 },
        { id: 'job-run', status: 'triaging', createdAt: 2, updatedAt: 3 },
      ]),
    );
    const first = imports(t, root).imports.get('job-up').upload;
    const saved = JSON.parse(fs.readFileSync(path.join(root, 'scan-imports.json'), 'utf8'));
    assert.deepEqual(
      saved.map(job => [
        job.id,
        job.status,
        job.upload?.state ?? null,
        job.upload?.finishedAt ?? null,
      ]),
      [
        ['job-up', 'done', 'failed', 9],
        ['job-run', 'error', null, null],
      ],
      'scan-imports.json holds the recovered jobs',
    );
    const second = imports(t, root).imports.get('job-up').upload;
    assert.equal(first.finishedAt, 9);
    assert.deepEqual(second, first, 'every start reads the same upload');
    assert.equal(first.records[0].finishedAt, 9);
  });

  it('Scenario: Given an unreadable scan-imports.json, when the imports are created, then the list starts empty', t => {
    for (const text of ['not json', '{"id":"not-a-list"}']) {
      const root = storeDirectory(t, text);
      const { imports: loaded } = imports(t, root);
      assert.deepEqual(loaded.list(), [], text);
    }
  });
});

describe('Feature: a scan-imports.json that has no room for more', () => {
  const EARLIER = { id: 'earlier', status: 'done', findings: [], createdAt: 1 };

  /** What an upload does when scan-imports.json can hold `indexLimit` bytes, and the jobs saved after it. */
  async function uploadWithin(t, indexLimit) {
    const root = storeDirectory(t, JSON.stringify([EARLIER]));
    const { imports: running } = imports(t, root, {}, { indexLimit });
    const upload = running.create({ filename: 'invicti.json', content: INVICTI });
    const refused = await refusal(upload.then(({ done }) => done));
    const saved = JSON.parse(fs.readFileSync(path.join(root, 'scan-imports.json'), 'utf8'));
    assert.deepEqual(saved[0], EARLIER);
    assert.equal(running.list().length, saved.length);
    return { refused, saved: saved.slice(1) };
  }

  it('Scenario: Given findings that do not fit, when they are imported, then the import fails without them, and later saves work', async t => {
    const { refused, saved } = await uploadWithin(t, 1500);
    assert.equal(refused, null);
    assert.equal(saved.length, 1);
    assert.equal(saved[0].status, 'error');
    assert.match(saved[0].error, /no room for the findings of this report/);
    assert.deepEqual(saved[0].findings, []);
  });

  it('Scenario: Given findings that no longer fit when the report is saved, when they are imported, then the import is done without them, and a warning says so', async t => {
    const { saved: whole } = await uploadWithin(t);
    const size = Buffer.byteLength(JSON.stringify([EARLIER, ...whole], null, 2));
    const { refused, saved } = await uploadWithin(t, size - 1);
    assert.equal(refused, null);
    const { status, reportId, findings, warning, counts } = saved[0];
    assert.deepEqual([status, reportId, findings], ['done', 'report-1', []]);
    assert.deepEqual(counts, whole[0].counts);
    assert.equal(
      warning,
      `${whole[0].warning} The saved list of imports has no room for these findings: they are only in the report.`,
    );
  });

  it('Scenario: Given no room for another import, when a report is uploaded, then it is refused and the list stays as it was', async t => {
    const { refused, saved } = await uploadWithin(t, 200);
    assert.equal(refused.status, 413);
    assert.match(refused.message, /no room/);
    assert.deepEqual(saved, []);
  });
});

describe('Feature: an import goes on while its state cannot be saved', () => {
  const NUMBER = 'ISST0012345';
  const FIELDS = { provider: 'lmstudio', model: 'stub', number: NUMBER };
  const ATTACHED = { attachments: [{ name: 'review.md' }] };

  /** A model that reads source twice, then confirms every finding. */
  async function reviewed({ userMessage, onEvent }) {
    for (const tool of ['Read', 'Grep']) onEvent({ type: 'tool_executing', tool });
    const ids = new Set([...userMessage.matchAll(/"id":"(FR-\d{3,})"/g)].map(match => match[1]));
    const supported = { unverified: false, evidence: 'app.js:1', rationale: 'It is reachable.' };
    const verdicts = [...ids].map(id => ({ id, disposition: 'TRUE POSITIVE', ...supported }));
    return JSON.stringify({ verdicts });
  }

  /**
   * Imports with ServiceNow connected, on a disk that refuses `disk.refusals` saves of the list from the
   * first one whose last job `from` matches. saved() is that job as the file has it, in root.
   */
  function onFullDisk(t, { from, refusals = Infinity, index, attach, reports, ...options }) {
    withEnvironment(t, {
      THREATLINT_SNOW_INSTANCE: 'https://example.service-now.com',
      THREATLINT_SNOW_CLIENT_ID: 'fixture-client',
      THREATLINT_SNOW_CLIENT_SECRET: 'fixture-secret',
    });
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const root = storeDirectory(t, index);
    const file = path.join(root, 'scan-imports.json');
    const lastJob = name => JSON.parse(fs.readFileSync(name, 'utf8')).at(-1);
    const disk = { refusals };
    let begun = false;
    const { renameSync } = fs;
    t.mock.method(fs, 'renameSync', (temporary, target) => {
      if (target === file) begun ||= from(lastJob(temporary));
      if (target === file && begun && disk.refusals-- > 0)
        throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' });
      return renameSync.call(fs, temporary, target);
    });
    const sent = t.mock.method(servicenow, 'attachReview', attach ?? (async () => ATTACHED));
    const report = { id: 'report-1' };
    const found = { ...fakeReports(), find: () => ({ report }), ...reports };
    const { imports: running } = imports(t, root, {}, { reports: found, ...options });
    const upload = (fields = FIELDS) =>
      running.create({ filename: 'invicti.json', content: INVICTI, fields });
    return { root, running, upload, disk, sent, saved: () => lastJob(file) };
  }

  const outcome = job => [job.status, job.error, job.reportId, job.counts, job.upload?.state];

  // An upload that no other process could see is not begun.
  for (const [stage, from, state = 'succeeded'] of [
    ['it starts', job => job.status === 'parsing'],
    ['its findings are listed', job => job.findings.length > 0],
    ['triage starts', job => job.status === 'triaging'],
    ['a batch starts', job => job.detail.startsWith('Triaging findings')],
    ['the model reads source', job => job.detail.startsWith('Reading source')],
    ['its report is saved', job => job.status === 'done'],
    ['its upload starts', job => job.upload !== null, 'failed'],
    ['ServiceNow took the report', job => job.upload?.records[0].state === 'succeeded'],
  ])
    for (const [times, refusals] of [
      ['one save', 1],
      ['several saves', 3],
      ['every save', Infinity],
    ])
      it(`Scenario: Given a disk that refuses ${times} from when ${stage}, when the import goes on, then it ends done with its verdicts and ${state === 'failed' ? 'nothing is sent' : 'its upload'}, and that is saved with the next change or a little later`, async t => {
        const { running, upload, disk, sent, saved } = onFullDisk(t, {
          ...{ from, refusals, override: reviewed },
        });
        const { job, done } = await upload();
        await done;
        const ended = running.get(job.id);
        const { total } = ended.counts;
        assert.ok(total > 0);
        const counts = { total, tp: total, fp: 0, unverified: 0 };
        assert.deepEqual(outcome(ended), ['done', undefined, 'report-1', counts, state]);
        assert.equal(sent.mock.callCount(), state === 'failed' ? 0 : 1);
        if (refusals === 1) assert.deepEqual(outcome(saved()), outcome(ended));
        disk.refusals = 0;
        t.mock.timers.tick(5000);
        assert.deepEqual(outcome(saved()), outcome(ended));
        assert.deepEqual(saved().findings, ended.findings);
      });

  for (const [end, status, error] of [
    ['is stopped', 'cancelled', STOPPED],
    ['cannot save its report', 'error', 'No report'],
  ])
    it(`Scenario: Given a disk that refuses every save, when an import that reads source ${end}, then it ends so, and close() saves that once there is room`, async t => {
      const { running, upload, disk, saved } = onFullDisk(t, {
        from: job => job.detail.startsWith('Reading source'),
        override: async call => {
          const verdicts = await reviewed(call);
          if (status === 'cancelled') running.cancel(running.list()[0].id);
          return verdicts;
        },
        reports: { save: () => Promise.reject(new Error('No report')) },
      });
      const { job, done } = await upload();
      await done;
      const ended = running.get(job.id);
      assert.deepEqual([ended.status, ended.error], [status, error]);
      assert.equal(saved().status, 'triaging');
      disk.refusals = 0;
      await running.close();
      assert.deepEqual(outcome(saved()), outcome(ended));
    });

  it('Scenario: Given a finished import that is uploaded again, when the disk refuses every save from then on and the runner closes meanwhile, then close() ends the upload as interrupted, and so does the next runner that reads the file', async t => {
    const attach = (_to, _number, _report, { signal }) =>
      new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
    const finished = { id: 'job-1', status: 'done', number: NUMBER, reportId: 'report-1' };
    const index = JSON.stringify([{ ...finished, findings: [], createdAt: 1 }]);
    const { root, running, disk, sent, saved } = onFullDisk(t, {
      ...{ from: () => true, refusals: 0, index, attach },
    });
    const { upload } = await running.upload('job-1', { confirm: true });
    assert.equal(upload.state, 'pending');
    assert.equal(sent.mock.callCount(), 1);
    disk.refusals = Infinity;
    await running.close();
    assert.equal(saved().upload.state, 'uploading');
    for (const runner of [running, imports(t, root).imports]) {
      const { state, message } = runner.get('job-1').upload;
      assert.deepEqual([state, /^Interrupted: /.test(message)], ['failed', true]);
    }
  });

  it('Scenario: Given a full list of imports, when a new one cannot be saved, then it is refused and the oldest stays', async t => {
    const list = Array.from({ length: 200 }, (_, n) => ({ id: `i${n}`, status: 'done' }));
    const { running, upload } = onFullDisk(t, { from: () => true, index: JSON.stringify(list) });
    await assert.rejects(upload(), { code: 'ENOSPC' });
    assert.deepEqual(
      running.list().map(({ id }) => id),
      list.map(({ id }) => id),
    );
  });

  it('Scenario: Given a list with no room to record an upload, when a finished import begins one after triage or on request, then the import stays done, and nothing is sent', async t => {
    const id = 'r'.repeat(5000); // so that the finished import needs more room than the one under way
    const reports = { save: async () => ({ id, pdfPath: null }) };
    const from = () => false;
    const fields = { number: NUMBER };
    const measured = onFullDisk(t, { from, reports });
    await (
      await measured.upload(fields)
    ).done;
    t.mock.timers.reset();
    t.mock.restoreAll();
    const warning = `${measured.saved().warning} The saved list of imports has no room for these findings: they are only in the report.`;
    const job = { ...measured.saved(), findings: [], upload: null, warning };
    const indexLimit = Buffer.byteLength(JSON.stringify([job], null, 2)) + 50;
    const { running, upload, sent, saved } = onFullDisk(t, { from, reports, indexLimit });
    const created = await upload(fields);
    await created.done;
    const ended = running.get(created.job.id);
    assert.deepEqual(
      [ended.status, ended.warning, ended.upload.state],
      ['done', warning, 'failed'],
    );
    assert.match(ended.upload.message, /^Not uploaded: The saved list of imports has no room/);
    for (const ask of [running.upload, running.post])
      await assert.rejects(ask(ended.id, { confirm: true }), { status: 413, message: /no room/ });
    assert.deepEqual(running.get(ended.id), ended);
    assert.equal(sent.mock.callCount(), 0);
    assert.deepEqual([saved().status, saved().upload], ['done', null]);
  });
});

describe('Feature: the persisted job format in scan-imports.json', () => {
  const JOB_KEYS = [
    'id',
    'execution',
    'status',
    'source',
    'format',
    'filename',
    'title',
    'target',
    'counts',
    'findings',
    'reportId',
    'sessionId',
    'workspaceId',
    'avit',
    'model',
    'warning',
    'detail',
    'servicenow',
    'upload',
    'scanners',
    'createdAt',
    'updatedAt',
    'reviewedCount',
  ];
  const FINDING_KEYS = [
    'id',
    'originalId',
    'title',
    'severity',
    'disposition',
    'unverified',
    'confidence',
    'location',
  ];

  async function persistedAfter(t, fields) {
    const root = storeDirectory(t);
    const { imports: running } = imports(t, root);
    const created = await running.create({ filename: 'invicti.json', content: INVICTI, fields });
    await created.done;
    return JSON.parse(fs.readFileSync(path.join(root, 'scan-imports.json'), 'utf8'));
  }

  it('Scenario: Given a finished import without a ticket, when scan-imports.json is read, then the job has exactly the recorded keys in the recorded order', async t => {
    const [job] = await persistedAfter(t, {});
    assert.equal(job.status, 'done');
    assert.deepEqual(Object.keys(job), JOB_KEYS);
    assert.deepEqual(Object.keys(job.findings[0]), FINDING_KEYS);
    assert.deepEqual(Object.keys(job.counts), ['total', 'tp', 'fp', 'unverified']);
  });

  it('Scenario: Given a finished import with an ISST ticket number, when scan-imports.json is read, then number follows avit and every other key is unchanged', async t => {
    const [job] = await persistedAfter(t, { number: 'ISST0012345' });
    assert.equal(job.number, 'ISST0012345');
    assert.equal(job.avit, null);
    const expected = [...JOB_KEYS];
    expected.splice(expected.indexOf('avit') + 1, 0, 'number');
    assert.deepEqual(Object.keys(job), expected);
  });

  it('Scenario: Given a finished import with an ISST ticket number whose report the store cannot find, when scan-imports.json is read, then upload records the failed automatic attempt in the recorded keys', async t => {
    const [job] = await persistedAfter(t, { number: 'ISST0012345' });
    assert.equal(job.status, 'done');
    assert.equal(job.upload.trigger, 'auto');
    assert.equal(job.upload.state, 'failed');
    assert.deepEqual(Object.keys(job.upload), [
      'trigger',
      'state',
      'records',
      'message',
      'attempts',
      'startedAt',
      'finishedAt',
    ]);
    assert.deepEqual(Object.keys(job.upload.records[0]), [
      'number',
      'state',
      'step',
      'code',
      'message',
      'finishedAt',
    ]);
    assert.deepEqual(
      [job.upload.records[0].step, job.upload.records[0].code],
      ['upload-report', 'report_unavailable'],
    );
    assert.equal(
      job.upload.message,
      'Not uploaded to ISST0012345: the triage report is no longer saved, so there is nothing to attach. Upload the scan report again to recreate it.',
    );
  });

  it('Scenario: Given the ScanImportJob typedef in jobs.cjs, when its properties are read, then they are the recorded keys in order, with number after avit, an organization’s and the owner of a live one after updatedAt, and error last', () => {
    const source = fs.readFileSync(
      path.join(__dirname, '..', 'lib', 'scan-import', 'jobs.cjs'),
      'utf8',
    );
    const typedef = /@typedef \{object\} ScanImportJob\n([\s\S]*?)\*\//.exec(source)?.[1] ?? '';
    const properties = [...typedef.matchAll(/@property \{[^\n]*\} \[?(\w+)\]?/g)].map(m => m[1]);
    const expected = [...JOB_KEYS, 'error'];
    expected.splice(expected.indexOf('avit') + 1, 0, 'number');
    expected.splice(expected.indexOf('updatedAt') + 1, 0, 'organization', 'owner');
    assert.deepEqual(properties, expected);
  });
});

describe('Feature: create() refuses a bad upload before any job exists', () => {
  async function refused(t, { fields = {}, content = INVICTI, close = false, workspace = false }) {
    const root = storeDirectory(t);
    const { store, imports: running } = imports(t, root);
    if (workspace) {
      const repo = fs.mkdtempSync(path.join(SANDBOX, 'repo-'));
      fields = { ...fields, workspaceId: store.create(repo) };
    }
    if (close) await running.close();
    const outcome = await refusal(running.create({ filename: 'scan.json', content, fields }));
    assert.deepEqual(running.list(), [], 'no job is recorded for a refused upload');
    assert.equal(fs.existsSync(path.join(root, 'scan-imports.json')), false);
    return outcome;
  }

  const SHUTTING_DOWN = { status: 503, message: 'The import runner is shutting down' };
  const BAD_EXECUTION = { status: 400, message: 'Batch execution must be a JSON object' };
  const BAD_EVIDENCE = {
    status: 400,
    message: 'Supporting evidence must be text of at most 16,000 characters',
  };
  const BOTH_TICKETS = {
    status: 400,
    message: 'Supply either a ServiceNow ticket number or an AVIT mapping',
  };
  const NO_WORKSPACE = {
    status: 404,
    message: 'Workspace not found; open the repository in the Workbench first',
  };
  const BOTH_SOURCES = {
    status: 400,
    message: 'Choose either a workspace or a source link, so the reviewed revision is unambiguous',
  };
  const NO_CHECKOUT = { status: 503, message: 'Source checkout is unavailable' };
  const LINK = 'https://github.com/example/repository';

  // A row naming two faults pins create()'s order: the first fault's refusal wins, which also
  // pins that fault's own status and message.
  for (const [name, options, expected] of [
    [
      'supporting evidence one character over 16,000',
      { fields: { supportingEvidence: 'x'.repeat(16_001) } },
      BAD_EVIDENCE,
    ],
    [
      'a workspace and a source link',
      { workspace: true, fields: { sourceUrl: LINK } },
      BOTH_SOURCES,
    ],
    ['a source link and no checkout integration', { fields: { sourceUrl: LINK } }, NO_CHECKOUT],
    [
      'a closed runner and an execution that is not JSON',
      { close: true, fields: { execution: 'not json' } },
      SHUTTING_DOWN,
    ],
    [
      'an execution that is not JSON and evidence that is not text',
      { fields: { execution: 'not json', supportingEvidence: 7 } },
      BAD_EXECUTION,
    ],
    [
      'evidence that is not text and content that is no scan report',
      { content: Buffer.from('garbage'), fields: { supportingEvidence: 7 } },
      BAD_EVIDENCE,
    ],
    [
      'content that is no scan report and both a ticket number and an AVIT mapping',
      { content: Buffer.from('garbage'), fields: { number: 'ISST0012345', avit: 'AVIT0042599' } },
      { status: 400, message: UNRECOGNISED },
    ],
    [
      'both a ticket number and an AVIT mapping and an unknown workspace',
      { fields: { number: 'ISST0012345', avit: 'AVIT0042599', workspaceId: 'missing' } },
      BOTH_TICKETS,
    ],
    [
      'an unknown workspace and a source link',
      { fields: { workspaceId: 'missing', sourceUrl: LINK } },
      NO_WORKSPACE,
    ],
    [
      'a workspace and a plain-HTTP source link',
      { workspace: true, fields: { sourceUrl: 'http://github.com/example/repository' } },
      {
        status: 400,
        message: 'Source links must use HTTPS without credentials, queries, or fragments',
      },
    ],
  ])
    it(`Scenario: Given ${name}, when the upload is created, then it is refused with the first refusal in create() order`, async t => {
      assert.deepEqual(await refused(t, options), expected);
    });

  it('Scenario: Given supporting evidence of exactly 16,000 characters, when the upload is created, then it is accepted', async t => {
    const root = storeDirectory(t);
    const { imports: running } = imports(t, root);
    const created = await running.create({
      filename: 'scan.json',
      content: INVICTI,
      fields: { supportingEvidence: 'x'.repeat(16_000) },
    });
    await created.done;
    assert.equal(running.get(created.job.id).status, 'done');
  });
});

describe('Feature: a scan-import stage loads on first use and a failed load says nothing about the install', () => {
  const { onFirstUse, ScanImportError } = require('../lib/scan-import/vocabulary.cjs');
  const STAGE_UNAVAILABLE =
    'The scan import could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';

  it('Scenario: Given a load that fails with a path and a require stack, when the loader is called twice, then each call throws the generic 500 and tries the load again', () => {
    let attempts = 0;
    const load = onFirstUse(() => {
      attempts++;
      throw new Error(
        "Cannot find module '/opt/threatlint/web/lib/x.cjs'\nRequire stack:\n- /opt/a.cjs",
      );
    });
    for (let index = 0; index < 2; index++)
      assert.throws(load, error => {
        assert.ok(error instanceof ScanImportError);
        assert.equal(error.status, 500);
        assert.equal(error.message, STAGE_UNAVAILABLE);
        return true;
      });
    assert.equal(attempts, 2);
  });

  it('Scenario: Given a load that succeeds, when the loader is called twice, then it loads once and returns the same exports', () => {
    let attempts = 0;
    const exports = { ready: true };
    const load = onFirstUse(() => {
      attempts++;
      return exports;
    });
    assert.equal(load(), exports);
    assert.equal(load(), exports);
    assert.equal(attempts, 1);
  });
});
