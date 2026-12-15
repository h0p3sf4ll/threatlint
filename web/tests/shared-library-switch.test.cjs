'use strict';

/**
 * Feature: /api/library/* on the desktop Workbench answers from the team library while the member is
 * signed in, and from this computer otherwise (lib/shared-library/switch.cjs): the gateway's answers,
 * a bounded catch-up before a list and an urgent one for a report not published yet, the local
 * reports stamped as the member's own when the project cannot be reached, and deletes that only the
 * owner may make.
 *
 * The first scenarios drive the switch with a fake local library and a fake shared side; the rest run
 * a Workbench against the fake project behind integrations.sharedLibrary.fetchImpl
 * (helpers/supabase-fake.cjs). No scenario reaches the network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { HttpError } = require('../lib/http.cjs');
const { SupabaseError } = require('../lib/shared-library/client.cjs');
const { createLibrarySwitch, OFFLINE_NOTICE } = require('../lib/shared-library/switch.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { fakeSupabase, ALICE, BOB, CODE, PROJECT_ENV } = require('./helpers/supabase-fake.cjs');

const ORIGIN = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const REPORT_ID = 'report-1';
const TOKEN = 'access-secret-token';

async function failure(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail('expected an error');
}

/** A local library fake answering the local shapes; calls lists what was asked. */
function fakeLocal() {
  const calls = [];
  const report = { id: REPORT_ID, title: 'Local model', owner: null, mine: true };
  return {
    calls,
    list: query => {
      calls.push(['list', query]);
      return { reports: [report], total: 1, offset: 0, limit: 50, unpublished: [] };
    },
    findings: query => {
      calls.push(['findings', query]);
      const finding = { reportId: REPORT_ID, id: 'TM-001', report: { ...report } };
      return { findings: [finding], total: 1, offset: 0, limit: 50 };
    },
    facets: () => {
      calls.push(['facets']);
      return { sources: {}, yours: 1 };
    },
    get: id => {
      calls.push(['get', id]);
      if (id !== REPORT_ID) throw new HttpError('Report not found in the library', 404);
      return { ...report, markdown: '# Local\n' };
    },
    file: (id, format) => {
      calls.push(['file', id, format]);
      return { path: '/saved/report.md', contentType: 'text/markdown', filename: 'Local.md' };
    },
    remove: id => {
      calls.push(['remove', id]);
      if (id !== REPORT_ID) throw new HttpError('Report not found in the library', 404);
      return { ok: true };
    },
  };
}

/** The shared side: answers[name] is a value or a function; a thrown error is thrown. */
function fakeShared({ active = true, answers = {} } = {}) {
  const calls = [];
  const answer = async (name, ...args) => {
    calls.push([name, ...args]);
    const value = answers[name];
    return typeof value === 'function' ? value(...args) : value;
  };
  return {
    calls,
    active: () => active,
    user: () => ({ id: ALICE.id, name: ALICE.name, email: ALICE.email }),
    viewer: () => ({ id: ALICE.id, origin: ORIGIN }),
    repository: {
      list: (viewer, filters) => answer('list', filters),
      findings: (viewer, filters) => answer('findings', filters),
      facets: () => answer('facets'),
      get: (viewer, id) => answer('get', id),
      artifact: (viewer, id, format) => answer('artifact', id, format),
      remove: (viewer, id) => answer('remove', id),
    },
    refresh: async (options = {}) => {
      calls.push(['refresh', options.urgent === true]);
    },
    holds: id => answer('holds', id),
    unpublished: () => [{ id: 'refused-1', title: 'Big', reason: 'Not published: too large' }],
    released: () => calls.push(['released']),
  };
}

function setup(options) {
  const local = fakeLocal();
  const shared = fakeShared(options);
  const logs = [];
  const library = createLibrarySwitch({ local, shared, log: line => logs.push(line) });
  return { local, shared, library, logs };
}

const offline = () =>
  new SupabaseError('unavailable', 'network', 'The shared library could not be reached');

describe('Feature: the switch answers from this computer unless the member is active', () => {
  it('Scenario: Given a member who is not active, when every method is called, then the local library answers and the shared side is never asked', async () => {
    const { local, shared, library } = setup({ active: false });
    assert.equal((await library.list({})).reports[0].owner, null);
    await library.findings({ severity: 'HIGH' });
    await library.facets();
    await library.get(REPORT_ID);
    assert.equal((await library.file(REPORT_ID, 'md')).path, '/saved/report.md');
    assert.deepEqual(await library.remove(REPORT_ID), { ok: true });
    assert.deepEqual(
      local.calls.map(([name]) => name),
      ['list', 'findings', 'facets', 'get', 'file', 'remove'],
    );
    assert.deepEqual(shared.calls, []);
  });

  it('Scenario: Given an active member, when the reports are listed, then the shared list comes after a catch-up, with the unpublished reports', async () => {
    const shared = { reports: [{ id: 'shared-1' }], total: 1, offset: 0, limit: 50 };
    const { local, library } = setup({ answers: { list: shared } });
    const answer = await library.list({ mine: '1' });
    assert.deepEqual(answer, {
      ...shared,
      unpublished: [{ id: 'refused-1', title: 'Big', reason: 'Not published: too large' }],
    });
    assert.deepEqual(local.calls, []);
  });

  it('Scenario: Given an active member, when the filters are bad, then the 400 comes before anything is asked', async () => {
    const { shared, library } = setup();
    const error = await failure(library.list({ limit: '500' }));
    assert.equal(error.status, 400);
    assert.match(error.message, /^limit must be a whole number/);
    assert.deepEqual(shared.calls, []);
  });

  it('Scenario: Given findings of a report, when the library does not hold it yet, then the catch-up is urgent; when it does, it is not', async () => {
    const held = new Set(['held-report']);
    const { shared, library } = setup({
      answers: { holds: id => held.has(id), findings: { findings: [], total: 0 } },
    });
    await library.findings({ report: 'new-report' });
    await library.findings({ report: 'held-report' });
    await library.findings({});
    assert.deepEqual(
      shared.calls.filter(([name]) => name === 'refresh'),
      [
        ['refresh', true],
        ['refresh', false],
        ['refresh', false],
      ],
    );
  });

  it('Scenario: Given a report the shared library lacks, when the reader asks for it, then one urgent catch-up runs before the 404', async () => {
    let gets = 0;
    const { shared, library } = setup({
      answers: { get: () => (++gets === 2 ? { id: 'late', title: 'Late' } : null) },
    });
    assert.deepEqual(await library.get('late'), { id: 'late', title: 'Late' });
    assert.deepEqual(
      shared.calls.map(([name, value]) => [name, value]),
      [
        ['get', 'late'],
        ['refresh', true],
        ['get', 'late'],
      ],
    );
    gets = 5;
    const missing = await failure(library.get('late'));
    assert.equal(missing.status, 404);
    assert.equal(missing.message, 'Report not found in the library');
  });

  it('Scenario: Given downloads the shared library cannot serve, when each is asked, then each answers the gateway 404', async () => {
    const { library } = setup({
      answers: { artifact: null, holds: id => id === 'held' },
    });
    const gone = await failure(library.file('missing', 'md'));
    assert.deepEqual([gone.status, gone.message], [404, 'Report not found in the library']);
    const noWord = await failure(library.file('held', 'docx'));
    assert.deepEqual([noWord.status, noWord.message], [404, 'This report has no Word version']);
    const format = await failure(library.file('held', 'html'));
    assert.equal(format.status, 404);
    assert.match(format.message, /^Unknown report format 'html'/);
  });
});

describe('Feature: an unreachable project falls back to this computer', () => {
  it('Scenario: Given the project cannot be reached, when list, findings, facets, the reader and a download are asked, then the local answers come stamped as the member’s own with a notice', async () => {
    const answers = Object.fromEntries(
      ['list', 'findings', 'facets', 'get', 'artifact'].map(name => [
        name,
        () => {
          throw offline();
        },
      ]),
    );
    const { library, logs } = setup({ answers });
    const owner = { id: ALICE.id, name: ALICE.name };
    const listed = await library.list({});
    assert.equal(listed.notice, OFFLINE_NOTICE);
    assert.deepEqual(
      listed.reports.map(report => [report.id, report.owner, report.mine]),
      [[REPORT_ID, owner, true]],
    );
    assert.equal(listed.unpublished.length, 1);
    const findings = await library.findings({});
    assert.equal(findings.notice, OFFLINE_NOTICE);
    assert.deepEqual(findings.findings[0].report.owner, owner);
    assert.equal(findings.findings[0].report.mine, true);
    assert.equal((await library.facets()).notice, OFFLINE_NOTICE);
    const reader = await library.get(REPORT_ID);
    assert.deepEqual([reader.owner, reader.mine, reader.notice], [owner, true, OFFLINE_NOTICE]);
    assert.equal((await library.file(REPORT_ID, 'md')).path, '/saved/report.md');
    assert.ok(logs.length >= 5);
    assert.equal(logs.join('\n').includes(TOKEN), false);
  });

  it('Scenario: Given the project cannot be reached, when a report is deleted, then it answers 503 library_unavailable and this computer keeps its copy', async () => {
    const { local, library } = setup({
      answers: {
        remove: () => {
          throw offline();
        },
      },
    });
    const error = await failure(library.remove(REPORT_ID));
    assert.equal(error.status, 503);
    assert.equal(error.code, 'library_unavailable');
    assert.deepEqual(local.calls, []);
  });

  it('Scenario: Given a refusal the project answered, when the reports are listed, then it is 503 library_unavailable, logged without its text', async () => {
    const { local, library, logs } = setup({
      answers: {
        list: () => {
          throw new SupabaseError('refused', '57014', `canceling statement ${TOKEN}`);
        },
      },
    });
    const error = await failure(library.list({}));
    assert.equal(error.status, 503);
    assert.equal(error.code, 'library_unavailable');
    assert.deepEqual(local.calls, []);
    assert.deepEqual(logs, ['Shared library: a library request failed (refused 57014).']);
  });
});

describe('Feature: only the owner deletes a shared report', () => {
  it('Scenario: Given another member’s report, when it is deleted, then the 403 passes through', async () => {
    const { local, library } = setup({
      answers: {
        remove: () => {
          throw Object.assign(new HttpError('Only Bob can delete this report', 403), {
            code: 'library_delete_forbidden',
          });
        },
      },
    });
    const error = await failure(library.remove('bobs-report'));
    assert.deepEqual(
      [error.status, error.code, error.message],
      [403, 'library_delete_forbidden', 'Only Bob can delete this report'],
    );
    assert.deepEqual(local.calls, []);
  });

  it('Scenario: Given the member’s own report, when it is deleted, then the shared copy goes, then this computer’s, and quotas are released', async () => {
    const { local, shared, library } = setup({
      answers: { remove: id => ({ id, ownerId: ALICE.id }) },
    });
    assert.deepEqual(await library.remove(REPORT_ID), { ok: true });
    assert.deepEqual(local.calls, [['remove', REPORT_ID]]);
    assert.deepEqual(shared.calls.at(-1), ['released']);
    // Published from another computer: there is no copy here, and that is fine.
    assert.deepEqual(await library.remove('elsewhere'), { ok: true });
    const missing = setup({ answers: { remove: null } });
    const error = await failure(missing.library.remove('gone'));
    assert.equal(error.status, 404);
  });
});

// ── Through a Workbench and the fake project ─────────────────────────────────

const THREAT_MODEL = `# Threat model

### [TM-001] SQL injection in order search
- Severity: HIGH
- Confidence: CONFIRMED
Evidence: app/orders.py:42
Proposed fix: parameterize the query.
`;

/** A Workbench signed in as Alice (sharing only new reports) whose debounced pass never comes. */
async function signedInWorkbench(t) {
  const project = fakeSupabase();
  const harness = await startWorkbench(t, {
    env: { ...PROJECT_ENV, THREATLINT_PROFILE_WORKER: undefined },
    integrations: {
      sharedLibrary: { fetchImpl: project.fetchImpl, timings: { debounceMs: 600_000 } },
    },
  });
  await harness.api('/api/shared-library/code', { email: ALICE.email });
  await harness.api('/api/shared-library/verify', { email: ALICE.email, code: CODE });
  const consented = await harness.api('/api/shared-library/consent', { shareExisting: false });
  assert.equal(consented.body.active, true);
  return { harness, project };
}

async function saveReport(harness, title) {
  const { store, generateReport } = harness.workbench;
  const folder = path.join(harness.root, 'workspaces', title.replace(/\W+/g, '-'));
  fs.mkdirSync(folder, { recursive: true });
  return generateReport('appsec-threat-modeler', THREAT_MODEL, store.create(folder), {
    title,
    source: { kind: 'agent-review' },
  });
}

describe('Feature: a signed-in Workbench answers the library from the team library', () => {
  it('Scenario: Given a report just saved, when the reports are listed, then the catch-up publishes it before the answer, next to another member’s report', async t => {
    const { harness, project } = await signedInWorkbench(t);
    project.addReport(BOB, { id: 'bob-model', title: 'Billing threat model' });
    const report = await saveReport(harness, 'Payments threat model');
    const listed = await harness.api('/api/library/reports');
    assert.equal(listed.status, 200);
    assert.deepEqual(
      listed.body.reports.map(item => [item.id, item.owner?.name, item.mine]).sort(),
      [
        ['bob-model', 'Bob', false],
        [report.id, 'Alice', true],
      ].sort(),
    );
    assert.deepEqual(listed.body.unpublished, []);
    assert.equal(listed.body.notice, undefined);
    const facets = await harness.api('/api/library/facets');
    assert.equal(facets.status, 200);
  });

  it('Scenario: Given a report saved after the last pass, when its findings and its reader are asked, then an urgent pass publishes it first', async t => {
    const { harness, project } = await signedInWorkbench(t);
    // A first pass: nothing to publish, and the next ordinary refresh is throttled.
    await harness.api('/api/library/reports');
    const report = await saveReport(harness, 'Urgent threat model');
    const findings = await harness.api(`/api/library/findings?report=${report.id}`);
    assert.equal(findings.status, 200);
    assert.deepEqual(
      findings.body.findings.map(item => [item.reportId, item.id, item.report.mine]),
      [[report.id, 'TM-001', true]],
    );
    assert.ok(project.published.some(({ report: sent }) => sent.id === report.id));
    const reader = await harness.api(`/api/library/reports/${report.id}`);
    assert.equal(reader.status, 200);
    assert.equal(reader.body.markdown, THREAT_MODEL);
  });

  it('Scenario: Given another member’s report, when it is downloaded and deleted, then the Markdown comes from the library and the delete is refused', async t => {
    const { harness, project } = await signedInWorkbench(t);
    project.addReport(BOB, {
      id: 'bob-model',
      title: 'Billing threat model',
      markdown: '# Billing\n',
    });
    const md = await fetch(`${harness.base}/api/library/reports/bob-model/md`);
    assert.equal(md.status, 200);
    assert.match(md.headers.get('content-type'), /^text\/markdown/);
    assert.match(md.headers.get('content-disposition'), /^attachment; filename="?Billing/);
    assert.equal(await md.text(), '# Billing\n');
    const word = await harness.api('/api/library/reports/bob-model/docx');
    assert.equal(word.status, 404);
    assert.equal(word.body.error, 'This report has no Word version');
    const refused = await harness.request('DELETE', '/api/library/reports/bob-model');
    assert.equal(refused.status, 403);
    assert.equal(refused.body.code, 'library_delete_forbidden');
    assert.match(refused.body.error, /Only Bob can delete this report/);
    assert.equal(project.reports.get('bob-model').deleted_at, null);
  });

  it('Scenario: Given the member’s own published report, when it is deleted, then the shared copy is tombstoned and this computer’s copy goes too', async t => {
    const { harness, project } = await signedInWorkbench(t);
    const report = await saveReport(harness, 'Doomed threat model');
    await harness.api('/api/library/reports');
    assert.ok(project.reports.has(report.id));
    const deleted = await harness.request('DELETE', `/api/library/reports/${report.id}`);
    assert.equal(deleted.status, 200);
    assert.deepEqual(deleted.body, { ok: true });
    assert.ok(project.reports.get(report.id).deleted_at);
    assert.equal(fs.existsSync(report.mdPath), false);
    const listed = await harness.api('/api/library/reports');
    assert.equal(listed.body.total, 0);
  });

  it('Scenario: Given the project goes offline, when the library is read and a report deleted, then this computer’s reports answer with the notice and the delete is 503', async t => {
    const { harness, project } = await signedInWorkbench(t);
    const report = await saveReport(harness, 'Offline threat model');
    project.offline = true;
    const listed = await harness.api('/api/library/reports');
    assert.equal(listed.status, 200);
    assert.equal(listed.body.notice, OFFLINE_NOTICE);
    assert.deepEqual(
      listed.body.reports.map(item => [item.id, item.owner, item.mine]),
      [[report.id, { id: ALICE.id, name: ALICE.name }, true]],
    );
    const reader = await harness.api(`/api/library/reports/${report.id}`);
    assert.equal(reader.status, 200);
    assert.equal(reader.body.notice, OFFLINE_NOTICE);
    const md = await fetch(`${harness.base}/api/library/reports/${report.id}/md`);
    assert.equal(md.status, 200);
    assert.equal(await md.text(), THREAT_MODEL);
    const refused = await harness.request('DELETE', `/api/library/reports/${report.id}`);
    assert.equal(refused.status, 503);
    assert.equal(refused.body.code, 'library_unavailable');
    assert.equal(fs.existsSync(report.mdPath), true);
  });
});
