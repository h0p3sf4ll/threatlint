'use strict';

/**
 * Feature: everything the desktop keeps belongs to the person and organization it was made for
 * (lib/work-scope.cjs), and the role in the open organization decides what the person may do
 * (lib/desktop-access.cjs), through the whole Workbench: every list, every read of one item and every
 * socket subscription. Two people and two organizations share one computer here.
 *
 * The Workbench and its people are helpers/organizations-computer.cjs; no scenario reaches the network,
 * runs a scanner or calls a model. The other surfaces are in work-scope-surfaces.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  computer,
  until,
  endless,
  REVIEW,
  MODEL,
  INVICTI,
  RUNTIME_SCOPE,
  OCTOCAT,
  ALICE_GITHUB,
} = require('./helpers/organizations-computer.cjs');
const { viewerText } = require('../lib/permissions.cjs');
const { createPendingWritebacks } = require('../lib/pending-writebacks.cjs');

const ENDED = ['done', 'error', 'cancelled'];

/** One of every kind of item, made for the organization that is open. Answers their ids. */
async function makeEverything({ harness }, organization, folder) {
  const { sessionId } = await harness.createWorkspace(folder);
  const socket = await harness.connect();
  const named = { organization };
  const run = await harness.run(socket, {
    action: 'run_pipeline',
    sessionId,
    agentIds: ['appsec-code-reviewer'],
    ...MODEL,
    ...named,
  });
  assert.equal(run.at(-1).status, 'complete', JSON.stringify(run.at(-1)));
  const chat = await harness.run(socket, {
    action: 'chat',
    sessionId,
    question: 'What did you find?',
    ...MODEL,
    ...named,
  });
  assert.equal(chat.at(-1).type, 'chat_complete', JSON.stringify(chat.at(-1)));
  const scannerSet = await harness.run(socket, {
    action: 'run_scanner_batch',
    tool: 'dojo',
    references: 'DOJO-1',
    ...MODEL,
    ...named,
  });
  const ticketSet = await harness.run(
    socket,
    { action: 'run_avit_batch', avits: 'AVIT0000001', ...MODEL, ...named },
    { terminal: ['avit_batch_complete', 'avit_batch_error'] },
  );
  const accepted = async (route, body) => {
    const answer = await harness.api(route, { ...body, ...named });
    assert.ok(answer.status < 300, `${route}: ${JSON.stringify(answer.body)}`);
    return answer.body.id;
  };
  const imported = await accepted('/api/scan-import', {
    filename: 'invicti.json',
    content: INVICTI,
  });
  await until(
    async () => (await harness.api(`/api/scan-import/${imported}`)).body.status === 'done',
    'the import',
  );
  const security = await accepted('/api/security-scanner/scans', { sessionId });
  const runtime = await accepted('/api/runtime/scans', RUNTIME_SCOPE);
  const [report] = (await harness.api(`/api/session/${sessionId}/reports`)).body;
  socket.terminate();
  return {
    sessionId,
    report,
    imported,
    security,
    runtime,
    conversation: chat[0].conversation.id,
    scannerSet: scannerSet.at(-1).runId,
    ticketSet: ticketSet.at(-1).runId,
  };
}

/** Every list, and every read of one item, that made is in. */
async function shown({ harness }, made) {
  const get = async route => harness.api(route);
  const ids = async route => (await get(route)).body.map(item => item.id ?? item.sessionId);
  const readable = async route => (await get(route)).status === 200;
  const { sessionId, report } = made;
  const file = `/api/report/${sessionId}/${report.agentId}/${report.timestamp}`;
  const socket = await harness.connect();
  const ask = (message, terminal) => harness.run(socket, message, { terminal: [terminal] });
  const listed = async (action, answer) =>
    (await ask({ action }, answer)).at(-1).runs.map(run => run.runId);
  const replayed = async (action, answer, runId) =>
    (await ask({ action, runId }, answer)).at(-1).missing !== true;
  const found = {
    sessions: (await ids('/api/sessions')).includes(sessionId),
    session: await readable(`/api/session/${sessionId}`),
    reports: await readable(`/api/session/${sessionId}/reports`),
    reportJson: await readable(`${file}/json`),
    reportMarkdown: await readable(`${file}/md`),
    conversations: (await ids('/api/conversations')).includes(made.conversation),
    conversation: await readable(`/api/conversations/${made.conversation}`),
    imports: (await ids('/api/scan-import')).includes(made.imported),
    import: await readable(`/api/scan-import/${made.imported}`),
    runtimeScans: (await ids('/api/runtime/scans')).includes(made.runtime),
    runtimeScan: await readable(`/api/runtime/scans/${made.runtime}`),
    runtimeExport: await readable(`/api/runtime/scans/${made.runtime}/export`),
    securityScans: (await ids('/api/security-scanner/scans')).includes(made.security),
    securityScan: await readable(`/api/security-scanner/scans/${made.security}`),
    ledger: await readable(`/api/intelligence/overview?sessionId=${sessionId}`),
    ticketSets: (await listed('avit_runs_attach', 'avit_runs')).includes(made.ticketSet),
    ticketSet: await replayed('avit_batch_attach', 'avit_batch_replay', made.ticketSet),
    scannerSets: (await listed('scanner_runs_attach', 'scanner_runs')).includes(made.scannerSet),
    scannerSet: await replayed('scanner_batch_attach', 'scanner_batch_replay', made.scannerSet),
  };
  socket.terminate();
  return found;
}
const allOf = (found, value) =>
  assert.deepEqual(found, Object.fromEntries(Object.keys(found).map(key => [key, value])));

describe('Feature: every item shows only in the scope it was made for', () => {
  it('Scenario: Given everything made in Acme, when Beta is open, none is, another person opens Acme, or nobody is signed in, then nothing of it is listed or read by its id; back in Acme all of it is', async t => {
    const c = await computer(t);
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const made = await makeEverything(c, c.acme.id, 'api');
    allOf(await shown(c, made), true);
    await c.open(c.beta);
    allOf(await shown(c, made), false);
    await c.closeOrganization();
    allOf(await shown(c, made), false);
    await c.open(c.acme);
    allOf(await shown(c, made), true);
    await c.signOut();
    allOf(await shown(c, made), false);
    await c.signIn(ALICE_GITHUB);
    await c.open(c.acme);
    allOf(await shown(c, made), false);
  });

  it('Scenario: Given own work made with no organization open, when Acme opens, then none of it shows there, and all of it does after signing out', async t => {
    const c = await computer(t);
    const made = await makeEverything(c, 'none', 'own');
    allOf(await shown(c, made), true);
    await c.signIn(OCTOCAT);
    await c.closeOrganization();
    allOf(await shown(c, made), true);
    await c.open(c.acme);
    allOf(await shown(c, made), false);
    await c.signOut();
    allOf(await shown(c, made), true);
  });

  it('Scenario: Given what is saved on disk, when it is read, then only what was made in an organization carries one, and no answer shows it', async t => {
    const c = await computer(t);
    const own = await makeEverything(c, 'none', 'own');
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const made = await makeEverything(c, c.acme.id, 'api');
    const { sessions } = c.harness.workbench.store;
    assert.equal('organization' in sessions.get(own.sessionId), false);
    const { project, ...scope } = sessions.get(made.sessionId).organization;
    assert.deepEqual(scope, { githubId: OCTOCAT.githubId, org: c.acme.id });
    assert.equal(typeof project, 'string');
    for (const route of [
      '/api/sessions',
      `/api/session/${made.sessionId}`,
      '/api/conversations',
      `/api/conversations/${made.conversation}`,
      '/api/scan-import',
      `/api/scan-import/${made.imported}`,
      `/api/security-scanner/scans/${made.security}`,
      '/api/runtime/scans',
    ])
      assert.doesNotMatch(
        JSON.stringify((await c.harness.api(route)).body),
        /"organization"|githubId/,
        route,
      );
  });

  it('Scenario: Given an import that runs on for Acme, when Beta opens, then the page there hears nothing of it', async t => {
    const reached = Promise.withResolvers();
    const answer = Promise.withResolvers();
    const c = await computer(t, {
      runProvider: () => {
        reached.resolve();
        return answer.promise;
      },
    });
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const socket = await c.harness.connect();
    const heard = [];
    socket.on('message', data => heard.push(JSON.parse(data)));
    const { body } = await c.harness.api('/api/scan-import', {
      filename: 'invicti.json',
      content: INVICTI,
      organization: c.acme.id,
      ...MODEL,
      review: true,
    });
    await reached.promise;
    await until(() => heard.length > 0, 'its progress in Acme');
    await c.open(c.beta);
    heard.length = 0;
    answer.resolve(REVIEW);
    const { scanImports } = c.harness.workbench;
    await until(() => scanImports.listAll().every(job => ENDED.includes(job.status)), 'its end');
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.deepEqual(heard, []);
    await c.open(c.acme);
    assert.ok(ENDED.includes((await c.harness.api(`/api/scan-import/${body.id}`)).body.status));
  });

  it('Scenario: Given the same folder in Acme and as own work, when each opens it, then each has a workspace of its own', async t => {
    const c = await computer(t);
    const { sessionId, repoPath } = await c.harness.createWorkspace('api');
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const theirs = await c.harness.api('/api/session/local', { repoPath });
    assert.equal(theirs.status, 200);
    assert.notEqual(theirs.body.sessionId, sessionId);
  });

  it('Scenario: Given kept ServiceNow reviews of Acme, when Beta is open, then they are not listed, not retried and not discarded', async t => {
    const c = await computer(t);
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const { sessionId } = await c.harness.createWorkspace('api');
    const { organization } = c.harness.workbench.store.sessions.get(sessionId);
    const file = name => {
      const target = path.join(c.harness.root, name);
      fs.writeFileSync(target, 'synthetic');
      return target;
    };
    const pending = createPendingWritebacks({ directory: c.harness.storage });
    const kept = pending.keep({
      avit: 'AVIT0000001',
      mdPath: file('r.md'),
      pdfPath: file('r.pdf'),
      disposition: 'TRUE POSITIVE',
      url: '',
      plan: {},
      error: 'refused',
      instance: 'https://acme.service-now.com',
      attachmentName: 'AVIT0000001-threatlint-fp-review-20261201T090000000000Z.pdf',
      organization,
    });
    const socket = await c.harness.connect();
    const ask = async (message, terminal) =>
      (await c.harness.run(socket, message, { terminal: [terminal] })).at(-1);
    const list = async () =>
      (await ask({ action: 'avit_writeback_list' }, 'avit_writeback_pending')).items;
    assert.deepEqual(
      (await list()).map(item => [item.id, 'organization' in item]),
      [[kept.id, false]],
    );
    await c.open(c.beta);
    assert.deepEqual(await list(), []);
    for (const action of ['retry_avit_writeback', 'discard_avit_writeback']) {
      const refused = await ask(
        { action, id: kept.id, organization: c.beta.id },
        'avit_writeback_error',
      );
      assert.equal(refused.code, 'writeback_missing', action);
    }
    assert.ok(pending.get(kept.id), 'it is still kept');
  });
});

/**
 * Every kind of work is refused with code and message over HTTP and the socket. MCP too while nobody
 * is signed in: with a role, its tools are refused one by one (permission-routes.test.cjs).
 */
async function refusesWork({ harness }, { sessionId, ...named }, code, message) {
  for (const [method, route, body] of [
    ['POST', '/api/session/local', { repoPath: harness.root }],
    ['POST', '/api/scan-import', { filename: 'invicti.json', content: INVICTI }],
    ['POST', '/api/security-scanner/scans', { sessionId }],
    ['POST', '/api/runtime/scans', RUNTIME_SCOPE],
    ['POST', '/api/detect-xshell/scans', { connections: [] }],
    ['POST', '/api/issue-trackers/jira/triage', { references: 'SEC-7' }],
    ['POST', '/api/sidekick/jobs', { kind: 'find', names: 'app' }],
    ...(code === 'sign_in_required' ? [['POST', '/api/mcp', {}]] : []),
    ['POST', '/api/management/findings/x/issue', {}],
    ['POST', '/api/management/connections', {}],
    ['POST', '/api/servicenow/settings', {}],
    ['DELETE', `/api/session/${sessionId}/reports/x`, undefined],
  ]) {
    const answer = await harness.request(method, route, body);
    assert.deepEqual([answer.status, answer.body.code], [403, code], route);
    assert.equal(answer.body.error, message, route);
  }
  const socket = await harness.connect();
  for (const [action, refusedAs] of Object.entries({
    run_pipeline: 'error',
    chat: 'chat_error',
    run_avit_batch: 'avit_batch_error',
    avit_batch_cancel: 'error',
    avit_run_dismiss: 'error',
    retry_avit_writeback: 'avit_writeback_error',
    discard_avit_writeback: 'avit_writeback_error',
    run_scanner_batch: 'scanner_batch_error',
    scanner_batch_cancel: 'error',
    scanner_run_dismiss: 'error',
  })) {
    const [event] = await harness.run(
      socket,
      { action, requestId: 'r-1', sessionId, ...named },
      { terminal: [refusedAs] },
    );
    assert.deepEqual([event.type, event.code, event.requestId], [refusedAs, code, 'r-1'], action);
    assert.equal(event.message, message);
  }
}

describe('Feature: the role in the open organization decides on the desktop', () => {
  it('Scenario: Given a viewer, when each kind of work is started over HTTP or the socket, then it is refused with one plain sentence and nothing runs', async t => {
    let calls = 0;
    const c = await computer(t, {
      runProvider: async () => {
        calls += 1;
        return REVIEW;
      },
    });
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const { sessionId } = await c.harness.createWorkspace('api');
    c.project.member(c.acme, OCTOCAT, 'viewer');
    await c.refresh();
    const access = await c.harness.api('/api/access');
    assert.equal(access.body.role, 'viewer');
    assert.deepEqual(access.body.permissions, {
      read: true,
      review: false,
      manageFindings: false,
      manageSettings: false,
      manageMembers: false,
    });
    const sentence = viewerText('Acme');
    assert.equal(access.body.explanation, sentence);
    assert.equal(
      (await c.harness.api('/api/shared-library')).body.organization.startRefused,
      sentence,
    );
    await refusesWork(c, { sessionId, organization: c.acme.id }, 'role_forbidden', sentence);
    // These read with a credential, or change what others share.
    for (const route of ['/api/scm/connections', '/api/aws/login']) {
      const answer = await c.harness.api(route);
      assert.deepEqual([answer.status, answer.body.code], [403, 'role_forbidden'], route);
    }
    assert.equal(calls, 0);
    assert.deepEqual(c.harness.workbench.reviewSets.list(), []);
    assert.equal(c.runtime.scans.size, 0);
  });

  it('Scenario: Given a review and a chat answer of Acme, where the person is an analyst, when Beta, where they are a viewer, is opened and Stop is chosen, then both stop', async t => {
    const { calls, provider } = endless();
    const c = await computer(t, { runProvider: provider });
    c.project.member(c.beta, OCTOCAT, 'viewer');
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const { sessionId } = await c.harness.createWorkspace('api');
    const work = { sessionId, organization: c.acme.id, ...MODEL };
    for (const [start, stop, terminal] of [
      [
        { action: 'run_pipeline', agentIds: ['appsec-code-reviewer'], ...work },
        'cancel',
        ['pipeline_complete', 'error'],
      ],
      [
        { action: 'chat', question: 'What did you find?', ...work },
        'chat_cancel',
        ['chat_error', 'chat_cancelled', 'error'],
      ],
    ]) {
      await c.open(c.acme);
      const before = calls.started;
      const socket = await c.harness.connect();
      const ended = c.harness.run(socket, start, { terminal });
      await until(() => calls.started > before, `${start.action} runs`);
      await c.open(c.beta);
      assert.equal(calls.stopped, before);
      socket.send(JSON.stringify({ action: stop }));
      const last = (await ended).at(-1);
      assert.notEqual(last.code, 'role_forbidden', JSON.stringify(last));
      await until(() => calls.stopped === calls.started, `${start.action} stopped`);
    }
  });

  it('Scenario: Given an Azure DevOps connection of this computer in use, when Acme is opened, then it is disconnected at once and not offered or used, and it is back without an organization', async t => {
    const live = [];
    let connects = 0;
    const c = await computer(t, {
      sourceManagers: {
        list: () => [...live],
        connect: async ({ provider, organization }) => {
          const session = { id: `s-${++connects}`, provider, account: organization, host: 'x' };
          live.push(session);
          return session;
        },
        disconnect: id => live.splice(0, live.length, ...live.filter(item => item.id !== id)),
      },
      integrations: { fetchImpl: async () => Response.json({}) },
    });
    const { api } = c.harness;
    const accounts = async () => (await api('/api/scm/connections')).body.map(item => item.account);
    const saved = await api('/api/management/connections/connect', {
      ...{ provider: 'azure-devops', kind: 'scm', name: 'Azure', organization: 'contoso' },
      ...{ signIn: 'pat', token: 'fixture-pat' },
    });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    assert.deepEqual(await accounts(), ['contoso']);
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    assert.deepEqual(live, [], 'nothing else can use it either');
    assert.deepEqual(await accounts(), []);
    assert.equal(connects, 1);
    await c.closeOrganization();
    assert.deepEqual(await accounts(), ['contoso']);
  });

  it('Scenario: Given a viewer, when they read, change a preference, close the organization or sign out, then they may, and then they are the administrator of their own work', async t => {
    const c = await computer(t);
    c.project.member(c.acme, OCTOCAT, 'viewer');
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const { api, request } = c.harness;
    assert.equal((await api('/api/sessions')).status, 200);
    assert.equal((await api('/api/metrics/overview')).status, 200);
    const preferences = await request('PUT', '/api/ui-preferences', { theme: 'dark' });
    assert.notEqual(preferences.status, 403);
    await c.open(c.beta);
    const analyst = (await api('/api/access')).body;
    assert.deepEqual([analyst.role, analyst.explanation], ['analyst', null]);
    await c.open(c.acme);
    await c.closeOrganization();
    assert.equal((await api('/api/access')).body.role, 'administrator');
    await c.open(c.acme);
    await c.signOut();
    assert.equal((await api('/api/access')).body.role, 'administrator');
    await c.harness.createWorkspace('own');
  });

  it('Scenario: Given an analyst, when they change a shared connection, then only an administrator may; they start work as before', async t => {
    const c = await computer(t);
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const refused = await c.harness.api('/api/management/connections', {});
    assert.deepEqual(
      [refused.status, refused.body],
      [403, { error: 'Only an administrator of Acme can do this.', code: 'role_forbidden' }],
    );
    await c.harness.createWorkspace('api');
  });
});

describe('Feature: the desktop starts nothing while nobody is signed in', () => {
  it('Scenario: Given the desktop before a sign-in, when each kind of work is started over HTTP, the socket or MCP, then it is refused, while the page can load, and a sign-in is all it takes', async t => {
    const c = await computer(t, { requireSignIn: true });
    const { api, request } = c.harness;
    await refusesWork(c, { sessionId: 'x' }, 'sign_in_required', 'Sign in to Threatlint first.');
    const access = (await api('/api/access')).body;
    assert.deepEqual([access.role, access.permissions.review], ['viewer', false]);
    for (const route of [
      '/api/config',
      '/api/agents',
      '/api/sessions',
      '/api/library/reports',
      '/api/shared-library',
    ])
      assert.equal((await api(route)).status, 200, route);
    for (const route of [
      '/api/scm/connections',
      '/api/trackers/servicenow-avit/context-values?field=x',
    ]) {
      const { status, body } = await api(route);
      assert.deepEqual([status, body.code], [403, 'sign_in_required'], route);
    }
    const preferences = await request('PUT', '/api/ui-preferences', { theme: 'dark' });
    assert.notEqual(preferences.status, 403);
    await c.signIn(OCTOCAT);
    await c.harness.createWorkspace('own');
  });

  it('Scenario: Given a saved Azure DevOps token, when the Sidekick page loads signed out, then it gets the names, and the token is not handed to the CLI', async t => {
    const handed = [];
    const c = await computer(t, {
      requireSignIn: true,
      sourceManagers: { list: () => [], connect: async () => ({ id: 's-1' }), disconnect() {} },
      integrations: {
        fetchImpl: async () => Response.json({}),
        sidekickCli: async (_args, _input, _onLine, { env }) => {
          handed.push(env);
          return { code: 0, json: { organizations: [], default: '' } };
        },
      },
    });
    await c.signIn(OCTOCAT);
    const saved = await c.harness.api('/api/management/connections/connect', {
      ...{ provider: 'azure-devops', kind: 'scm', name: 'Azure', organization: 'contoso' },
      ...{ signIn: 'pat', token: 'fixture-pat' },
    });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    await c.signOut();
    const { status, body } = await c.harness.api('/api/sidekick/orgs');
    assert.deepEqual([status, body], [200, { organizations: ['contoso'], default: 'contoso' }]);
    assert.equal(handed.length, 1);
    assert.doesNotMatch(JSON.stringify(handed), /fixture-pat/);
  });

  it('Scenario: Given a review that runs, when its person signs out, then it goes on and can be stopped, and nothing new starts until they sign in again', async t => {
    const { calls, provider } = endless();
    const c = await computer(t, { requireSignIn: true, runProvider: provider });
    await c.signIn(OCTOCAT);
    const { sessionId } = await c.harness.createWorkspace('own');
    const work = { sessionId, organization: 'none', agentIds: ['appsec-code-reviewer'], ...MODEL };
    const socket = await c.harness.connect();
    const ended = c.harness.run(
      socket,
      { action: 'run_pipeline', ...work },
      { terminal: ['pipeline_complete', 'error'] },
    );
    await until(() => calls.started > 0, 'the review runs');
    await c.signOut();
    await refusesWork(c, { sessionId }, 'sign_in_required', 'Sign in to Threatlint first.');
    assert.equal(calls.stopped, 0);
    socket.send(JSON.stringify({ action: 'cancel' }));
    await ended;
    assert.equal(calls.stopped, calls.started);
    await c.signIn(OCTOCAT);
    await c.harness.createWorkspace('again');
  });
});

describe('Feature: work stops when its person may not work in its organization any more', () => {
  /**
   * One of each kind of work, all in Acme, that would never end: a run, a conversation's answer, a
   * DefectDojo and a ServiceNow set, a security scan and a runtime scan.
   */
  async function working(t) {
    const { calls, provider } = endless();
    const c = await computer(t, {
      runProvider: provider,
      integrations: { threatlintCli: provider, securityScannerCli: provider },
    });
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const { sessionId } = await c.harness.createWorkspace('api');
    const { sessionId: other } = await c.harness.createWorkspace('web');
    const named = { organization: c.acme.id };
    const socket = await c.harness.connect();
    const { sessionId: third } = await c.harness.createWorkspace('jobs');
    const ends = Promise.all([
      c.harness.run(socket, {
        action: 'run_pipeline',
        sessionId,
        agentIds: ['appsec-code-reviewer'],
        ...MODEL,
        ...named,
      }),
      c.harness.run(await c.harness.connect(), {
        action: 'chat',
        sessionId: other,
        question: 'What is this?',
        ...MODEL,
        ...named,
      }),
      c.harness.run(await c.harness.connect(), {
        action: 'run_scanner_batch',
        tool: 'dojo',
        references: 'DOJO-1',
        ...MODEL,
        ...named,
      }),
      c.harness.run(await c.harness.connect(), {
        action: 'run_avit_batch',
        avits: 'AVIT0000001',
        ...MODEL,
        ...named,
      }),
    ]);
    ends.catch(() => {}); // sets that run on when the test ends never answer
    const scan = await c.harness.api('/api/security-scanner/scans', { sessionId: third, ...named });
    assert.ok(scan.status < 300, JSON.stringify(scan.body));
    await c.harness.api('/api/runtime/scans', { ...RUNTIME_SCOPE, ...named });
    await until(() => calls.started === ALL, 'every call');
    const running = () => [calls.stopped, [...c.runtime.scans.values()][0].status];
    return { ...c, ends, running };
  }
  const ALL = 5;
  const STOPPED = [ALL, 'cancelled'];

  for (const [what, change] of Object.entries({
    'becomes a viewer': ({ project, acme }) => project.member(acme, OCTOCAT, 'viewer'),
    'is removed': ({ project, acme }) => project.end(acme, OCTOCAT, 'removed'),
    'sees Acme suspended': ({ project, acme }) => project.suspend(acme),
  }))
    it(`Scenario: Given work running in Acme, when its person ${what}, then all of it stops`, async t => {
      const c = await working(t);
      await change(c);
      await c.refresh();
      await until(() => c.running()[0] === ALL, 'every call stops');
      assert.deepEqual(c.running(), STOPPED);
      await until(
        () => c.harness.workbench.reviewSets.list().every(set => set.status === 'cancelled'),
        'both sets end as stopped',
      );
      assert.equal(c.harness.workbench.reviewSets.list().length, 2);
    });

  it('Scenario: Given work running in Acme, when its person opens Beta, closes both, or signs out, then it runs on', async t => {
    const c = await working(t);
    for (const step of [() => c.open(c.beta), c.closeOrganization, c.signOut]) {
      await step();
      await new Promise(resolve => setTimeout(resolve, 20));
      assert.deepEqual(c.running(), [0, 'running']);
    }
  });

  it('Scenario: Given work running in Acme, when its person becomes a viewer in Beta, then it runs on', async t => {
    const c = await working(t);
    c.project.member(c.beta, OCTOCAT, 'viewer');
    await c.refresh();
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.deepEqual(c.running(), [0, 'running']);
  });
});
