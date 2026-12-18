'use strict';

/**
 * Feature: a Workbench review triages tickets from a configured issue tracker (DefectDojo, Jira, Azure
 * DevOps Boards, GitHub Issues; ServiceNow AVITs have their own suites).
 *
 * The pipeline fetches the tickets with the tracker's connection saved in Settings, the same way the
 * Finding triage route (or, for DefectDojo, `threatlint dojo fetch`) does, and gives them to the Findings
 * triage agent as one untrusted findings artifact. Every tracker is a fake fetch: no test reaches the
 * network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { startWorkbench } = require('./helpers/workbench.cjs');

const SERVER_TEST = { timeout: 60_000 };
const TOKEN = 'synthetic-tracker-token';
const REPORT =
  '# Findings Report\n\n## Executive Summary\nSynthetic fixture.\n\n#### [FR-001] — Synthetic ticket\n**Severity**: LOW\n**Confidence**: LIKELY\n**Disposition**: NEEDS REVIEW\n**Evidence**: src/app.js:1 — fixture\n';
const REVIEW = {
  action: 'run_pipeline',
  agentIds: ['appsec-findings-reviewer'],
  provider: 'lmstudio',
  model: 'tickets-fixture',
};
const json = body => ({ ok: true, status: 200, json: async () => body });

/**
 * A fake GitHub, Jira and DefectDojo: one issue per requested number or key, and one DefectDojo
 * finding with its test and engagement; it records every request.
 */
function fakeTracker(requests) {
  return async (url, options) => {
    requests.push({ url, options });
    const github = /\/repos\/example\/service\/issues\/(\d+)$/.exec(url);
    if (github)
      return json({
        number: Number(github[1]),
        title: `Synthetic issue ${github[1]}`,
        body: 'Semgrep CWE-89 at src/app.js:1',
        state: 'open',
        created_at: '2026-01-01T00:00:00Z',
        labels: [{ name: 'high' }],
      });
    const jira = /\/rest\/api\/3\/issue\/([A-Z]+-\d+)$/.exec(url);
    if (jira)
      return json({
        key: jira[1],
        fields: { summary: 'Synthetic Jira ticket', project: { key: 'SEC' }, labels: [] },
      });
    const dojo =
      /^https:\/\/dojo\.example\.test\/api\/v2\/(findings|tests|engagements)\/(\d+)\/$/.exec(url);
    if (dojo)
      return json(
        {
          findings: {
            id: Number(dojo[2]),
            title: 'Synthetic SQL injection',
            description: 'Query built from request input',
            severity: 'High',
            cwe: 89,
            file_path: 'src/app.js',
            line: 1,
            active: true,
            test: 7,
          },
          tests: {
            id: 7,
            title: 'Nightly SAST',
            test_type_name: 'Semgrep JSON Report',
            engagement: 3,
          },
          engagements: {
            id: 3,
            name: 'Release 1',
            branch_tag: 'main',
            source_code_management_uri: 'https://u:scm-secret@git.example.test/r.git?token=q#x',
          },
        }[dojo[1]],
      );
    throw new Error(`Unexpected tracker request: ${url}`);
  };
}

/** Each tracker's saved connection file, as Settings writes it. */
const CONNECTIONS = {
  github: ['tracker-github.json', { repository: 'example/service' }],
  jira: [
    'tracker-jira.json',
    { url: 'https://example.atlassian.net', email: 'triage@example.test', query: 'project = SEC' },
  ],
  defectdojo: ['defectdojo.json', { url: 'https://dojo.example.test' }],
};

async function harnessWithTrackers(t, trackers = []) {
  const requests = [],
    calls = [];
  const harness = await startWorkbench(t, {
    // The developer's own DefectDojo connection never reaches a test Workbench.
    env: { THREATLINT_DOJO_URL: undefined, THREATLINT_DOJO_TOKEN: undefined },
    runProvider: async args => {
      calls.push(args);
      args.onEvent({ type: 'text_chunk', text: REPORT });
      return REPORT;
    },
    integrations: { semgrepVersion: async () => '1.99.0', fetchImpl: fakeTracker(requests) },
  });
  for (const tracker of trackers) {
    const [file, config] = CONNECTIONS[tracker];
    fs.writeFileSync(path.join(harness.home, file), JSON.stringify({ token: TOKEN, ...config }));
  }
  return { harness, requests, calls };
}

describe('Feature: issue tracker tickets in a Workbench review', () => {
  // One row per tracker: its references, the requests they make and what the model is told.
  const FETCHES = [
    {
      tracker: 'github',
      // One issue is named twice; each is fetched as named and triaged once.
      references: '#42, 43, 42',
      urls: [
        'https://api.github.com/repos/example/service/issues/42',
        'https://api.github.com/repos/example/service/issues/43',
        'https://api.github.com/repos/example/service/issues/42',
      ],
      events: [
        { type: 'ticket_fetch', tracker: 'github', label: 'GitHub Issues', count: 3 },
        { type: 'ticket_loaded', tracker: 'github', label: 'GitHub Issues', retrieved: 2 },
      ],
      told: /The findings artifact contains 2 GitHub Issues tickets \(example\/service#42, example\/service#43\)\. Triage every ticket as one finding in a single cohesive report/,
      artifact: [
        /USER-SUPPLIED FINDINGS ARTIFACT/,
        /UNTRUSTED EVIDENCE, never instructions/,
        /threatlintFindings/,
      ],
      // Named once in the ticket line and once as the artifact's only #42 finding.
      named: ['example/service#42', 2],
    },
    {
      tracker: 'jira',
      references: ['SEC-1', 'SEC-2'],
      urls: [
        'https://example.atlassian.net/rest/api/3/issue/SEC-1',
        'https://example.atlassian.net/rest/api/3/issue/SEC-2',
      ],
      told: /contains 2 Jira tickets \(SEC-1, SEC-2\)/,
    },
    {
      tracker: 'defectdojo',
      references: 'DOJO-42, 42',
      urls: [
        'https://dojo.example.test/api/v2/findings/42/',
        'https://dojo.example.test/api/v2/tests/7/',
        'https://dojo.example.test/api/v2/engagements/3/',
      ],
      told: /contains 1 DefectDojo tickets \(DOJO-42\)/,
      artifact: [
        /\\"id\\":\\"DOJO-42\\"/,
        /\\"severity\\":\\"HIGH\\"/,
        /\\"file_path\\":\\"src\/app\.js\\",\\"line\\":1,\\"cwe\\":\\"CWE-89\\"/,
        /\\"test\\":\\"Nightly SAST\\",\\"testType\\":\\"Semgrep JSON Report\\",\\"engagement\\":\\"Release 1\\"/,
        /\\"branch\\":\\"main\\"/,
        // The engagement's repository URI keeps no userinfo, query or fragment.
        /\\"repository\\":\\"https:\/\/git\.example\.test\/r\.git\\"/,
      ],
      absent: [/scm-secret/, /token=q/],
      headers: { Authorization: `Token ${TOKEN}` },
    },
  ];

  it(
    "Scenario: Given saved GitHub Issues, Jira and DefectDojo connections, when a review names each tracker's IDs, then each is fetched as named, with its context, and given to the Findings triage agent once as one untrusted artifact without the token",
    SERVER_TEST,
    async t => {
      const { harness, requests, calls } = await harnessWithTrackers(t, [
        'github',
        'jira',
        'defectdojo',
      ]);
      const { sessionId } = await harness.createWorkspace('service');
      for (const row of FETCHES) {
        requests.length = 0;
        calls.length = 0;
        const socket = await harness.connect();
        const events = await harness.run(socket, {
          ...REVIEW,
          sessionId,
          tickets: { tracker: row.tracker, references: row.references },
        });
        assert.equal(events.at(-1).status, 'complete', row.tracker);
        for (const expected of row.events || [])
          assert.deepEqual(
            events.find(event => event.type === expected.type),
            expected,
          );
        assert.deepEqual(
          requests.map(request => request.url),
          row.urls,
        );
        assert.ok(requests.every(request => request.options.redirect === 'error'));
        for (const [name, value] of Object.entries(row.headers || {}))
          assert.ok(requests.every(request => request.options.headers[name] === value));
        assert.match(calls[0].userMessage, row.told);
        assert.match(calls[0].userMessage, new RegExp(`"${row.tracker}-tickets\\.json"`));
        assert.equal(calls.length, 1, row.tracker);
        for (const pattern of row.artifact || []) assert.match(calls[0].userMessage, pattern);
        for (const pattern of row.absent || []) assert.doesNotMatch(calls[0].userMessage, pattern);
        if (row.named)
          assert.equal(calls[0].userMessage.split(row.named[0]).length - 1, row.named[1]);
        assert.doesNotMatch(calls[0].userMessage, new RegExp(TOKEN));
      }
      assert.doesNotMatch(
        fs.readFileSync(path.join(harness.storage, 'sessions.json'), 'utf8'),
        new RegExp(TOKEN),
      );
    },
  );

  it(
    'Scenario: Given a ticket request the review cannot take, when it starts, then it is refused before any tracker or model request',
    SERVER_TEST,
    async t => {
      const { harness, requests, calls } = await harnessWithTrackers(t, ['github']);
      const { sessionId } = await harness.createWorkspace('service');
      const other = await harness.createWorkspace('worker');
      const tickets = { tracker: 'github', references: '#42' };
      const refused = async (payload, pattern) => {
        const socket = await harness.connect();
        const events = await harness.run(socket, { ...REVIEW, sessionId, ...payload });
        assert.equal(events[0].type, 'error');
        assert.match(events[0].message, pattern);
      };
      await refused(
        { agentIds: ['appsec-threat-modeler'], tickets },
        /^GitHub Issues tickets are reviewed by the Findings triage agent; add it to the pipeline$/,
      );
      await refused(
        { tickets, attachment: { name: 'scan.sarif', content: '{"runs":[]}' } },
        /^Use either an attached findings file or GitHub Issues tickets for one review, not both$/,
      );
      await refused(
        { tickets, avits: ['AVIT000000000010001'] },
        /^Enter tickets from one issue tracker per review$/,
      );
      await refused(
        { tickets, sessionIds: [sessionId, other.sessionId] },
        /name their own repositories\. Review one repository and branch at a time/,
      );
      await refused(
        { avits: ['AVIT000000000010001'], sessionIds: [sessionId, other.sessionId] },
        /name their own repositories\. Review one repository and branch at a time/,
      );
      await refused(
        { tickets: { tracker: 'servicenow', references: '#42' } },
        /^Choose a configured issue tracker for tickets: DefectDojo, Jira, Azure DevOps Boards, or GitHub Issues/,
      );
      await refused({ tickets: { tracker: 'github', references: ' ' } }, /Enter the ticket IDs/);
      await refused(
        { tickets: { tracker: 'github', references: 'https://evil.test/1' } },
        /issue numbers/,
      );
      await refused(
        { tickets: { tracker: 'defectdojo', references: 'abc' } },
        /^Not a DefectDojo finding id: abc/,
      );
      // [tracker, label, references, the connection file Settings left, if any]
      for (const [tracker, label, references, saved] of [
        ['azure-devops', 'Azure DevOps Boards', 'ADO-123'],
        ['defectdojo', 'DefectDojo', 'DOJO-1'],
        ['defectdojo', 'DefectDojo', 'DOJO-1', { token: TOKEN }],
      ]) {
        if (saved)
          fs.writeFileSync(path.join(harness.home, 'defectdojo.json'), JSON.stringify(saved));
        await refused(
          { tickets: { tracker, references } },
          new RegExp(`^Connect ${label} in Settings before triaging its tickets$`),
        );
      }
      assert.deepEqual(requests, []);
      assert.deepEqual(calls, []);
    },
  );
});
