'use strict';

/**
 * Feature: the surfaces beside the lists keep to the open organization too (lib/work-scope.cjs): the MCP
 * tools, Metrics, the Findings actions, Integrations, conversations, runtime scans, *-Shell scans and
 * Sidekick. Work that a switch overtakes ends in the organization it was started for, and a post to a
 * tracker stops with the role. work-scope-desktop.test.cjs has the lists and the starts.
 *
 * Every scenario drives a whole Workbench (helpers/organizations-computer.cjs).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const {
  computer,
  until,
  MODEL,
  INVICTI,
  OCTOCAT,
  ALICE_GITHUB,
} = require('./helpers/organizations-computer.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const onePager = require('../lib/one-pager.cjs');
const { connectionsNotUsed } = require('../lib/routes/organization-integrations.cjs');
const { ACCESS_ENDED } = require('../lib/work-scope.cjs');
const { SCOPE_UNKNOWN } = require('../lib/desktop-access.cjs');
const { viewerText } = require('../lib/permissions.cjs');

const REVIEWER = 'appsec-findings-reviewer';
const FALSE_POSITIVE =
  '# Finding Review\n\n## [FR-001] Synthetic finding\n**Original finding**: DOJO-1; rule.x; fixture; file.js:1\n**Disposition**: FALSE POSITIVE\n**Severity**: LOW\n**Confidence**: CONFIRMED\n**Evidence**: file.js:1 passes the value as a bound parameter.\n**Verified Safe Behavior**: The value is parameterized on every path.\n';
const SERVICENOW = {
  instance: 'https://acme.service-now.com',
  clientId: 'synthetic-client',
  clientSecret: 'synthetic-secret',
};
const REPOSITORY = {
  id: '1',
  name: 'shop',
  fullName: 'octo/shop',
  defaultBranch: 'main',
  webUrl: 'https://github.com/octo/shop',
};

/** Sends one MCP request over HTTP; answers its result or its error. */
const protocol = c => async (method, params) => {
  const { status, body } = await c.harness.request(
    'POST',
    '/api/mcp',
    { jsonrpc: '2.0', id: 1, method, params },
    { Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-11-25' },
  );
  assert.equal(status, 200, JSON.stringify(body));
  return body.result ?? body.error;
};
/** Calls one MCP tool; answers its result, or the text it was refused with. */
const mcp = c => async (name, args) => {
  const { isError, content, structuredContent } = await protocol(c)('tools/call', {
    name,
    arguments: args,
  });
  return isError ? { refused: content[0].text } : { result: structuredContent.result };
};

/** A call that says when it began and waits until it is let go. */
function held() {
  const reached = Promise.withResolvers();
  const gate = Promise.withResolvers();
  return {
    reached: reached.promise,
    release: gate.resolve,
    async wait() {
      reached.resolve();
      await gate.promise;
    },
  };
}

/** The connected GitHub account of octo; checkout() answers a new folder of root once `wait` has. */
function github(root, wait = async () => {}) {
  const account = { id: 'c1', provider: 'github', account: 'octo', label: 'GitHub · octo' };
  return {
    list: () => [account],
    repositories: async () => ({ repositories: [REPOSITORY], hasMore: false }),
    checkout: async () => {
      await wait();
      const tempDir = fs.mkdtempSync(path.join(root(), 'checkout-'));
      const repoPath = path.join(tempDir, 'repo');
      fs.mkdirSync(repoPath);
      return { repoPath, tempDir, provenance: { provider: 'github', repository: 'octo/shop' } };
    },
  };
}

/** The one-page summary that goes with a report is rendered by Python. */
function fakeSummaries(t) {
  for (const render of ['attachment', 'optionalAttachment'])
    t.mock.method(onePager, render, async (_report, name) => ({
      name: `summary-${name}`,
      content: Buffer.from('Synthetic summary'),
      type: 'application/pdf',
    }));
}

/** Acme is open on this computer, with a workspace of its own. */
async function inAcme(t, { integrations, ...options } = {}, user = OCTOCAT) {
  const c = await computer(t, {
    ...options,
    integrations: { semgrepVersion: async () => '1.99.0', ...integrations },
  });
  await c.signIn(user);
  await c.open(c.acme);
  const { sessionId } = await c.harness.createWorkspace('api');
  return { ...c, sessionId, named: { organization: c.acme.id } };
}

/** A false-positive Finding Review of Acme. */
async function reviewed(c) {
  const events = await c.harness.run(await c.harness.connect(), {
    action: 'run_pipeline',
    sessionId: c.sessionId,
    agentIds: [REVIEWER],
    ...MODEL,
    ...c.named,
  });
  assert.equal(events.at(-1).status, 'complete', JSON.stringify(events.at(-1)));
  return (await c.harness.api(`/api/session/${c.sessionId}/reports`)).body[0];
}

const refusedAs = (answer, status, pattern, what) => {
  assert.equal(answer.status, status, `${what}: ${JSON.stringify(answer.body)}`);
  assert.match(answer.body.error, pattern, what);
};

describe('Feature: what is asked of Acme’s work while Beta is open finds nothing', () => {
  it('Scenario: Given a workspace, a review job and a report of Acme, when an MCP client asks from Beta, then no tool finds the workspace', async t => {
    const c = await inAcme(t);
    const call = mcp(c);
    const report = await reviewed(c);
    const started = await call('start_review', {
      sessionId: c.sessionId,
      agentIds: ['appsec-code-reviewer'],
      ...MODEL,
      confirm: true,
    });
    const asks = [
      ['get_workspace', { sessionId: c.sessionId }],
      ['list_reports', { sessionId: c.sessionId }],
      ['get_report', { sessionId: c.sessionId, reportId: report.id }],
      ['list_reviews', { sessionId: c.sessionId }],
      ['get_review', { sessionId: c.sessionId, reviewId: started.result.id }],
    ];
    for (const [name, args] of asks) assert.ok((await call(name, args)).result, name);
    await c.open(c.beta);
    for (const [name, args] of asks)
      assert.match((await call(name, args)).refused, /^(?:Workspace|Session) not found/, name);
    for (const elsewhere of [c.beta, null]) {
      await (elsewhere ? c.open(elsewhere) : c.closeOrganization());
      assert.deepEqual((await call('list_workspaces', {})).result, []);
    }
  });

  it('Scenario: Given an MCP client, when it opens a folder, starts an import and saves a report with Acme open, then all of it is Acme’s, and what it does without an organization is the person’s own', async t => {
    const c = await inAcme(t);
    const call = mcp(c);
    const work = async () => {
      const { sessionId } = (
        await call('open_workspace', { repoPath: c.harness.root, confirm: true })
      ).result;
      const args = { filename: 'invicti.json', content: INVICTI, confirm: true };
      const { id } = (await call('import_scan_report', args)).result;
      await until(
        async () => (await call('get_import', { importId: id })).result.status === 'done',
        'the import',
      );
      const saved = await call('save_report', {
        ...{ sessionId, agentId: 'appsec-code-reviewer', markdown: '# Review\n', confirm: true },
      });
      assert.ok(saved.result, saved.refused);
      return sessionId;
    };
    const acme = await work();
    await c.closeOrganization();
    assert.deepEqual((await call('list_imports', {})).result.items, []);
    const own = await work();
    const sessions = c.harness.workbench.store.sessions;
    for (const [id, org] of [
      [acme, c.acme.id],
      [own, undefined],
    ]) {
      assert.equal(sessions.get(id).organization?.org, org);
      assert.equal(sessions.get(id).reports[0].organization?.org, org);
    }
    assert.equal((await call('list_imports', {})).result.total, 1);
  });

  it('Scenario: Given a report made as own work, when Metrics is opened in an organization, then it counts nothing of it', async t => {
    const c = await inAcme(t);
    const counted = async () => {
      const { workspaces, reports, findings } = (await c.harness.api('/api/metrics/overview')).body;
      return { workspaces, reports, findings };
    };
    await c.closeOrganization();
    const { sessionId } = await c.harness.createWorkspace('own');
    await reviewed({ ...c, sessionId, named: { organization: 'none' } });
    assert.deepEqual(await counted(), { workspaces: 1, reports: 1, findings: 1 });
    await c.open(c.beta);
    assert.deepEqual(await counted(), { workspaces: 0, reports: 0, findings: 0 });
  });

  it('Scenario: Given a reviewed finding of Acme, when it is attached to a ticket, posted to DefectDojo or filed as an issue from elsewhere, then the report is not found; in Acme the first two go on, and no ticket is filed with a connection of this computer', async t => {
    fakeSummaries(t);
    const reached = [];
    const c = await inAcme(
      t,
      {
        runProvider: async () => FALSE_POSITIVE,
        integrations: {
          fetchImpl: async url => {
            reached.push(new URL(url).host);
            return Response.json({ error: 'synthetic' }, { status: 500 });
          },
          threatlintCli: async () => {
            reached.push('dojo');
            return { code: 1, stdout: '', stderr: 'synthetic' };
          },
          lookup: async () => [{ address: '203.0.113.7', family: 4 }],
        },
      },
      ALICE_GITHUB,
    );
    const report = await reviewed(c);
    await c.closeOrganization();
    const saved = await c.harness.api('/api/management/connections', {
      provider: 'github-issues',
      kind: 'tracker',
      name: 'Issues',
      repository: 'octo/shop',
      token: 'synthetic-github-token',
    });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    const posts = [
      [
        '/api/servicenow/attach-review',
        { reportId: report.id, number: 'ISST0012345', confirm: true, servicenow: SERVICENOW },
      ],
      ['/api/scanners/dojo/resolve', { reportId: report.id, reference: 'DOJO-1', confirm: true }],
    ];
    const issue = [
      '/api/management/findings/create',
      {
        reportId: report.id,
        findingId: 'FR-001',
        connectionId: saved.body.connection.id,
        confirm: true,
      },
    ];
    for (const ask of [...posts, issue])
      refusedAs(await c.harness.api(...ask), 404, /^Report not found/, ask[0]);
    await c.open(c.beta);
    for (const ask of posts)
      refusedAs(await c.harness.api(...ask), 404, /^Report not found/, ask[0]);
    assert.deepEqual(reached, []);
    await c.open(c.acme);
    for (const ask of posts) await c.harness.api(...ask);
    assert.equal((await c.harness.api(...issue)).body.code, 'not_available');
    assert.deepEqual(new Set(reached), new Set(['acme.service-now.com', 'dojo']));
  });

  it('Scenario: Given a person’s own Jira, saved in Integrations and by an older build, when they triage a ticket with Acme open, then it is refused with the reason and Jira is not asked, and without an organization it is', async t => {
    const asked = [];
    const c = await computer(t, {
      integrations: {
        semgrepVersion: async () => '1.99.0',
        fetchImpl: async url => {
          asked.push(new URL(url).pathname);
          return Response.json({ key: 'SEC-7', fields: { summary: 'Injection' } });
        },
      },
    });
    await c.signIn(OCTOCAT);
    const own = { url: 'https://own.atlassian.net', email: 'me@example.test' };
    fs.writeFileSync(
      path.join(c.harness.home, 'tracker-jira.json'),
      JSON.stringify({ ...own, query: 'project = SEC', token: 'synthetic-old-token' }),
    );
    const saved = await c.harness.api('/api/management/connections', {
      ...{ provider: 'jira', kind: 'tracker', name: 'Mine', isDefault: true },
      ...{ baseUrl: own.url, username: own.email, project: 'SEC', issueType: 'Task' },
      token: 'synthetic-jira-token',
    });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    const connected = async () =>
      (await c.harness.api('/api/issue-trackers/jira/settings')).body.hasToken;
    const triage = organization =>
      c.harness.api('/api/issue-trackers/jira/triage', {
        ...{ ...MODEL, references: 'SEC-7', organization },
      });
    asked.length = 0;
    await c.open(c.acme);
    assert.equal(await connected(), false);
    const { message } = connectionsNotUsed({ name: 'Acme' });
    refusedAs(await triage(c.acme.id), 409, new RegExp(`^${message}$`), 'triage');
    const tool = await mcp(c)('triage_tickets', {
      ...{ tracker: 'jira', references: 'SEC-7', ...MODEL, confirm: true },
    });
    assert.match(tool.refused, /^Threatlint cannot use the connections of Acme/);
    // A review with tickets reads the older file by itself (pipeline.cjs).
    const tickets = { tracker: 'jira', references: 'SEC-7' };
    const review = async organization => {
      const { sessionId } = await c.harness.createWorkspace(`shop-${organization}`);
      const events = await c.harness.run(await c.harness.connect(), {
        ...{ action: 'run_pipeline', sessionId, agentIds: [REVIEWER], tickets, organization },
        ...MODEL,
      });
      return events.at(-1);
    };
    assert.equal((await review(c.acme.id)).message, message);
    assert.deepEqual(asked, []);
    await c.closeOrganization();
    assert.equal(await connected(), true);
    assert.equal((await triage('none')).status, 201);
    assert.deepEqual(asked, ['/rest/api/3/issue/SEC-7']);
    const alone = await review('none');
    assert.equal(alone.status, 'complete', JSON.stringify(alone));
    assert.equal(asked.length, 2);
  });

  it('Scenario: Given a workspace of Acme, when Beta asks about it or builds it for a runtime scan, then it is not there', async t => {
    const c = await inAcme(t);
    await c.open(c.beta);
    const named = { organization: c.beta.id };
    const [asked] = await c.harness.run(
      await c.harness.connect(),
      { action: 'chat', sessionId: c.sessionId, question: 'What is this?', ...MODEL, ...named },
      { terminal: ['chat_error'] },
    );
    assert.match(asked.message, /^Open a repository before/);
    const scan = await c.harness.api('/api/runtime/scans', {
      ...named,
      paths: ['/'],
      authorization: { confirmed: true, reason: 'Owned fixture' },
      source: { workspaceId: c.sessionId, confirmBuild: true, anonymousConfirmed: true },
    });
    refusedAs(scan, 404, /^Source workspace not found/, 'runtime scan');
  });

  it('Scenario: Given a *-Shell scan and a Sidekick job of Acme, when Beta is open, then neither is there, and Sidekick starts only for the organization its page shows', async t => {
    const c = await inAcme(t, {
      sourceManagers: { ...github(() => ''), credentialFor: async () => null },
      integrations: { sidekickCli: async () => ({ code: 0, json: {} }) },
    });
    const fleet = await c.harness.api('/api/detect-xshell/scans', {
      connections: [{ connectionId: 'c1' }],
      ...MODEL,
      ...c.named,
    });
    assert.ok(fleet.status < 300, JSON.stringify(fleet.body));
    const find = organization =>
      c.harness.api('/api/sidekick/jobs', { kind: 'find', names: 'app', organization });
    for (const [other, why] of [
      [undefined, /^This request does not say which organization/],
      [c.beta.id, /^The open organization has changed\. Nothing was started\./],
    ]) {
      const refused = await find(other);
      refusedAs(refused, 409, why, other);
      assert.equal(refused.body.code, 'organization_changed');
    }
    const job = await find(c.acme.id);
    assert.equal(job.status, 200, JSON.stringify(job.body));
    const reads = [
      `/api/detect-xshell/scans/${fleet.body.id}`,
      `/api/sidekick/jobs/${job.body.jobId}`,
    ];
    for (const route of reads) assert.equal((await c.harness.api(route)).status, 200, route);
    await c.open(c.beta);
    for (const route of reads) assert.equal((await c.harness.api(route)).status, 404, route);
  });

  it('Scenario: Given imports in Acme and in Beta, when each is read, then each has its report in a workspace of its own, and Beta cannot import into Acme’s', async t => {
    const c = await inAcme(t);
    const imported = async (body = {}) => {
      const answer = await c.harness.api('/api/scan-import', {
        filename: 'invicti.json',
        content: INVICTI,
        ...body,
      });
      if (answer.status >= 300) return answer;
      let job;
      await until(async () => {
        job = (await c.harness.api(`/api/scan-import/${answer.body.id}`)).body;
        return job.status === 'done';
      }, 'the import');
      return job;
    };
    const acme = await imported(c.named);
    await c.open(c.beta);
    const named = { organization: c.beta.id };
    const beta = await imported(named);
    assert.notEqual(beta.sessionId, acme.sessionId);
    for (const job of [acme, beta]) assert.equal(job.reportUnavailable, false);
    refusedAs(
      await imported({ ...named, workspaceId: c.sessionId }),
      404,
      /^Workspace not found/,
      'workspaceId',
    );
  });
});

describe('Feature: an MCP client may do what the person may do in the open organization', () => {
  it('Scenario: Given a person who becomes a viewer of Acme, when their MCP client reads, then it may; when it starts, changes or asks a service, then it is refused in the words of the Workbench and nothing happens', async t => {
    let calls = 0;
    const c = await inAcme(t, {
      runProvider: async () => {
        calls += 1;
        return FALSE_POSITIVE;
      },
    });
    const call = mcp(c);
    const { id: reportId } = await reviewed(c);
    const { sessionId } = c;
    c.project.member(c.acme, OCTOCAT, 'viewer');
    await c.refresh();
    calls = 0;
    const listed = await protocol(c)('tools/list', {});
    assert.ok(listed.tools.length > 60, 'a client can connect');
    for (const [name, args] of [
      ['list_workspaces', {}],
      ['read_file', { sessionId, path: 'README.md' }],
      ['list_findings', { sessionId }],
      ['list_reports', { sessionId }],
      ['get_report', { sessionId, reportId }],
      ['list_reviews', { sessionId }],
      ['list_scans', { sessionId }],
      ['list_imports', {}],
      ['list_avit_reviews', {}],
    ])
      assert.ok((await call(name, args)).result, name);
    const confirm = true;
    for (const [name, args] of [
      ['open_workspace', { repoPath: c.harness.root, confirm }],
      ['start_review', { sessionId, agentIds: [REVIEWER], ...MODEL, confirm }],
      ['start_scan', { sessionId, confirm }],
      ['delete_report', { sessionId, reportId, confirm }],
      ['sync_reports', { sessionId, confirm }],
      ['list_sources', {}],
    ])
      assert.equal((await call(name, args)).refused, viewerText('Acme'), name);
    assert.equal(calls, 0);
    assert.equal(c.harness.workbench.store.sessions.size, 1);
    assert.equal((await call('list_reports', { sessionId })).result.length, 1);
    await c.closeOrganization();
    const own = await call('open_workspace', { repoPath: c.harness.root, confirm });
    assert.ok(own.result, 'their own work is theirs');
  });

  it('Scenario: Given Acme is suspended, when an MCP client saves a report there, then it is refused with the reason, and what is there can be read', async t => {
    const c = await inAcme(t);
    const { sessionId } = c;
    c.project.suspend(c.acme);
    await c.refresh();
    const saved = await mcp(c)('save_report', {
      ...{ sessionId, agentId: 'appsec-code-reviewer', markdown: '# Review\n', confirm: true },
    });
    assert.match(saved.refused, /^Acme is suspended by the library owner\./);
    assert.deepEqual((await mcp(c)('list_reports', { sessionId })).result, []);
  });

  it('Scenario: Given a viewer of Acme, when the library ends their sign-in, then their MCP client is refused and starts no own work, until they choose to work signed out', async t => {
    const c = await inAcme(t);
    c.project.member(c.acme, OCTOCAT, 'viewer');
    await c.refresh();
    const args = { filename: 'invicti.json', content: INVICTI, confirm: true };
    assert.equal((await mcp(c)('import_scan_report', args)).refused, viewerText('Acme'));
    c.project.stub.refreshTokens.clear();
    c.project.stub.tokens.clear();
    await c.harness.api(`/api/shared-library/members?organization=${c.acme.id}`);
    assert.equal((await c.harness.api('/api/shared-library')).body.state, 'signed_out');
    for (const [name, given] of [
      ['import_scan_report', args],
      ['list_workspaces', {}],
      ['list_sources', {}],
    ])
      assert.equal((await mcp(c)(name, given)).refused, SCOPE_UNKNOWN, name);
    await c.harness.api('/api/shared-library/welcome', {});
    assert.deepEqual((await mcp(c)('list_imports', {})).result.items, [], 'nothing was queued');
  });

  it('Scenario: Given settings of the team library that are not valid, when an MCP client asks the running Workbench, then it is refused; the stdio server, which never has an organization, is not', async t => {
    const harness = await startWorkbench(t, {
      env: { THREATLINT_SUPABASE_URL: 'https://example.com' },
    });
    assert.equal((await mcp({ harness })('list_workspaces', {})).refused, SCOPE_UNKNOWN);
    await harness.close();
    const { isError } = await harness.workbench
      .createMcpServer()
      ._registeredTools.list_workspaces.handler({}, {});
    assert.equal(isError, undefined);
  });

  it('Scenario: Given a sign-in whose project has not said yet whether it has organizations, when an MCP client asks, then it is refused, and does not get the person’s own work', async t => {
    const c = await computer(t);
    const { sessionId } = await c.harness.createWorkspace('own');
    assert.equal((await mcp(c)('list_workspaces', {})).result.length, 1);
    c.project.stub.syncMe = 'down';
    await c.signIn(OCTOCAT);
    for (const [name, args] of [
      ['list_workspaces', {}],
      ['save_report', { sessionId, agentId: REVIEWER, markdown: '# Review\n', confirm: true }],
    ])
      assert.equal((await mcp(c)(name, args)).refused, SCOPE_UNKNOWN, name);
    const resource = await protocol(c)('resources/read', { uri: 'threatlint://workspaces' });
    assert.ok(resource.message.includes(SCOPE_UNKNOWN), JSON.stringify(resource));
    const prompt = await protocol(c)('prompts/get', {
      name: 'security_review',
      arguments: { agentId: REVIEWER, sessionId },
    });
    assert.ok(prompt.message.includes(SCOPE_UNKNOWN), JSON.stringify(prompt));
  });
});

describe('Feature: work that a switch overtakes ends in the organization it was started for', () => {
  /** Whether id is a workspace in the organization that is open now. */
  const isHere = async (c, id) => (await c.harness.api(`/api/session/${id}`)).status === 200;

  it('Scenario: Given a clone or a checkout that runs, when Beta opens before it ends, then the workspace is Acme’s', async t => {
    for (const [what, start] of Object.entries({
      clone: c => c.harness.api('/api/session/clone', { url: 'https://github.com/octo/shop.git' }),
      checkout: c => c.harness.api('/api/scm/checkout', { connectionId: 'c1', repositoryId: '1' }),
    })) {
      const hold = held();
      let root = '';
      const c = await inAcme(t, {
        sourceManagers: github(() => root, hold.wait),
        integrations: { execFile: hold.wait },
      });
      root = c.harness.root;
      const answer = start(c);
      await Promise.race([
        hold.reached,
        answer.then(({ body }) => assert.fail(`${what}: ${body.error}`)),
      ]);
      await c.open(c.beta);
      hold.release();
      const { status, body } = await answer;
      assert.ok(status < 300, `${what}: ${JSON.stringify(body)}`);
      assert.equal(await isHere(c, body.sessionId), false, what);
      await c.open(c.acme);
      assert.equal(await isHere(c, body.sessionId), true, what);
    }
  });

  it('Scenario: Given an import or a runtime scan whose source link is being checked out, when Beta opens before that ends, then the workspace is Acme’s', async t => {
    for (const [what, route, request] of [
      [
        'import',
        '/api/scan-import',
        { filename: 'invicti.json', content: INVICTI, sourceUrl: REPOSITORY.webUrl },
      ],
      [
        'runtime scan',
        '/api/runtime/scans',
        {
          paths: ['/'],
          authorization: { confirmed: true, reason: 'Owned fixture' },
          source: { url: REPOSITORY.webUrl, confirmBuild: true, anonymousConfirmed: true },
        },
      ],
    ]) {
      const hold = held();
      let root = '';
      const child = Object.assign(new EventEmitter(), {
        stdin: { end() {}, on() {}, write() {} },
        stdout: new EventEmitter(),
        stderr: new EventEmitter(),
        kill: () => child.emit('close', 1),
      });
      const c = await inAcme(t, {
        sourceManagers: github(() => root, hold.wait),
        env: { THREATLINT_PYTHON: 'python3' },
        integrations: { runtimeSpawn: () => child },
      });
      root = c.harness.root;
      const sessions = async () => (await c.harness.api('/api/sessions')).body.length;
      const before = await sessions();
      const answer = c.harness.api(route, { ...request, ...c.named });
      await Promise.race([
        hold.reached,
        answer.then(({ body }) => assert.fail(`${what}: ${body.error}`)),
      ]);
      await c.open(c.beta);
      hold.release();
      const { status, body } = await answer;
      assert.ok(status < 300, `${what}: ${JSON.stringify(body)}`);
      assert.equal(await sessions(), 0, what);
      await c.open(c.acme);
      await until(async () => (await sessions()) > before, `${what}: its workspace in Acme`);
    }
  });

  it('Scenario: Given a security scan that runs, when Beta opens before it ends, then its findings are in Acme’s ledger only', async t => {
    const hold = held();
    const c = await inAcme(t, {
      integrations: {
        securityScannerCli: async () => {
          await hold.wait();
          return {
            code: 0,
            stdout: JSON.stringify({
              status: 'completed',
              findings: [
                {
                  id: 'F-1',
                  ruleId: 'rule.x',
                  severity: 'HIGH',
                  title: 'Injection',
                  path: 'app.js',
                  line: 1,
                },
              ],
              coverage: { status: 'complete' },
              engines: [],
              binding: {
                repository: fs.realpathSync(path.join(c.harness.root, 'workspaces', 'api')),
                branch: 'main',
                commit: 'a'.repeat(40),
                contentDigest: 'b'.repeat(64),
              },
            }),
            stderr: '',
          };
        },
      },
    });
    const observed = async sessionId =>
      (await c.harness.api(`/api/intelligence/overview?sessionId=${sessionId}`)).body;
    const empty = await observed(c.sessionId);
    const scan = await c.harness.api('/api/security-scanner/scans', {
      sessionId: c.sessionId,
      ...c.named,
    });
    await hold.reached;
    await c.open(c.beta);
    hold.release();
    await c.open(c.acme);
    await until(
      async () =>
        (await c.harness.api(`/api/security-scanner/scans/${scan.body.id}`)).body.status !==
        'running',
      'the scan',
    );
    assert.notDeepEqual(await observed(c.sessionId), empty);
  });
});

describe('Feature: a post to a tracker stops with the role', () => {
  /** An import of Acme with its findings mapped to references, and a tracker that holds its first request. */
  async function posting(t) {
    const hold = held();
    const requests = [];
    fakeSummaries(t);
    const c = await inAcme(t, {
      env: {
        THREATLINT_SONAR_URL: 'https://sonar.example.test',
        THREATLINT_SONAR_TOKEN: 'synthetic',
        THREATLINT_SNOW_CLIENT_ID: SERVICENOW.clientId,
        THREATLINT_SNOW_CLIENT_SECRET: SERVICENOW.clientSecret,
      },
      integrations: {
        lookup: async () => [{ address: '203.0.113.7', family: 4 }],
        fetchImpl: async (url, options) => {
          requests.push(`${url} ${options?.body ?? ''}`);
          await hold.wait();
          return Response.json({});
        },
      },
    });
    const { id } = (
      await c.harness.api('/api/scan-import', {
        filename: 'invicti.json',
        content: INVICTI,
        ...c.named,
      })
    ).body;
    let job;
    await until(async () => {
      job = (await c.harness.api(`/api/scan-import/${id}`)).body;
      return job.status === 'done';
    }, 'the import');
    assert.ok(job.findings.length > 1);
    const mapped = reference =>
      job.findings.map((finding, index) => `${finding.id}=${reference(index)}`).join('\n');
    return { ...c, id, hold, requests, mapped };
  }
  const demote = async c => {
    c.project.member(c.acme, OCTOCAT, 'viewer');
    await c.refresh();
  };

  for (const [tool, route, body, reference] of [
    [
      'SonarQube',
      'scanner',
      { tool: 'sonar', reportUrl: 'https://reports.example.test/r' },
      index => `SONAR-AAAAAAAAAAAAAAAAAAA${index}`,
    ],
    ['ServiceNow', 'servicenow', { servicenow: SERVICENOW }, index => `AVIT000000${index}`],
  ])
    it(`Scenario: Given an import that is posted to several ${tool} records, when its person becomes a viewer during the first, then no other is touched and each says why`, async t => {
      const c = await posting(t);
      const field = tool === 'SonarQube' ? 'references' : 'avit';
      const answer = c.harness.api(`/api/scan-import/${c.id}/${route}`, {
        ...body,
        confirm: true,
        [field]: c.mapped(reference),
      });
      await Promise.race([
        c.hold.reached,
        answer.then(({ body: early }) => assert.fail(JSON.stringify(early))),
      ]);
      await demote(c);
      c.hold.release();
      const { status, body: result } = await answer;
      assert.equal(status, 200, JSON.stringify(result));
      const [first, ...others] = result.actions;
      assert.notEqual(first.error, ACCESS_ENDED);
      assert.ok(others.length > 0);
      for (const action of others)
        assert.deepEqual([action.error, action.code], [ACCESS_ENDED, 'role_forbidden']);
      const touched = c.requests.join('\n');
      for (const action of others)
        assert.equal(touched.includes(action.number.replace('SONAR-', '')), false, action.number);
    });

  it('Scenario: Given a report that is being attached to a ticket, when its person becomes a viewer, then the upload ends and says why', async t => {
    const c = await posting(t);
    const accepted = await c.harness.api(`/api/scan-import/${c.id}/upload`, {
      number: 'ISST0012345',
      servicenow: SERVICENOW,
      confirm: true,
    });
    assert.ok(accepted.status < 300, JSON.stringify(accepted.body));
    await until(() => c.requests.length > 0, 'the first request');
    await demote(c);
    c.hold.release();
    let upload;
    await until(async () => {
      ({ upload } = (await c.harness.api(`/api/scan-import/${c.id}`)).body);
      return !['pending', 'uploading'].includes(upload.state);
    }, 'the upload');
    assert.deepEqual([upload.state, upload.message], ['failed', ACCESS_ENDED]);
  });

  it('Scenario: Given Acme is suspended, when finished work there is posted, tried again or fixed, then each is refused before anything is sent', async t => {
    const c = await posting(t);
    c.project.suspend(c.acme);
    await c.refresh();
    const confirm = true;
    for (const [route, body] of [
      [
        `/api/scan-import/${c.id}/upload`,
        { number: 'ISST0012345', servicenow: SERVICENOW, confirm },
      ],
      [
        `/api/scan-import/${c.id}/servicenow`,
        { number: 'ISST0012345', servicenow: SERVICENOW, confirm },
      ],
      [`/api/scan-import/${c.id}/scanner`, { tool: 'sonar', references: 'x', confirm }],
      ['/api/scanners/dojo/resolve', { reference: 'DOJO-1', reportId: 'x', confirm }],
      ['/api/security-scanner/scans/x/fixes', { findingId: 'x' }],
      ['/api/security-scanner/fixes/x/apply', { confirm }],
    ])
      refusedAs(
        await c.harness.api(route, body),
        409,
        /^Acme is suspended by the library owner\./,
        route,
      );
    assert.deepEqual(c.requests, []);
  });
});

describe('Feature: one organization never pushes out the work of another', () => {
  it('Scenario: Given a security scan of Acme, when more scans than are kept run in Beta, then Acme’s is still there', async t => {
    const c = await inAcme(t);
    const scan = async (sessionId, organization) => {
      const { status, body } = await c.harness.api('/api/security-scanner/scans', {
        sessionId,
        organization,
      });
      assert.ok(status < 300, JSON.stringify(body));
      const route = `/api/security-scanner/scans/${body.id}`;
      await until(async () => (await c.harness.api(route)).body.status !== 'running', 'a scan');
      return route;
    };
    const acme = await scan(c.sessionId, c.acme.id);
    await c.open(c.beta);
    const { sessionId } = await c.harness.createWorkspace('web');
    for (let count = 0; count < 26; count += 1) await scan(sessionId, c.beta.id);
    assert.equal((await c.harness.api('/api/security-scanner/scans')).body.length, 25);
    await c.open(c.acme);
    assert.equal((await c.harness.api(acme)).status, 200);
  });
});
