'use strict';

/**
 * Six MCP tools take the model choice twice: a top-level `provider` that the zod enum checks, and an
 * open `options` record that the handler spreads under the explicit fields ({ ...options, ...input }).
 * A provider id sent inside `options` therefore never meets the enum. These scenarios pin that the
 * shared service still refuses it with 'Unknown model provider' (providerRequest in lib/pipeline.cjs,
 * through the frozen registry in lib/model-providers.cjs) and that no model runs. They drive a real
 * Workbench with a private home and a counting runProvider, so the services behind the tools are the
 * production ones.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const { startWorkbench } = require('./helpers/workbench.cjs');

const pause = () => new Promise(resolve => setTimeout(resolve, 10));
// A case variant, a padded id, a source-control id, an id inside an array, inherited property names and a
// number: none is a model provider.
const UNKNOWN = [
  'Claude',
  'claude ',
  'gitlab',
  ['claude'],
  'constructor',
  '__proto__',
  'toString',
  1,
];
const SARIF = JSON.stringify({
  version: '2.1.0',
  runs: [
    {
      tool: { driver: { name: 'Semgrep', rules: [{ id: 'synthetic.rule' }] } },
      results: [
        {
          ruleId: 'synthetic.rule',
          level: 'error',
          message: { text: 'Synthetic finding' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'app.py' },
                region: { startLine: 1 },
              },
            },
          ],
        },
      ],
    },
  ],
});

async function fixture(t) {
  const modelRuns = [];
  const harness = await startWorkbench(t, {
    runProvider: async args => {
      modelRuns.push(args);
      return '# Synthetic report\n';
    },
    integrations: {
      keepAwake: () => () => {},
      fetchImpl: async () => ({
        ok: true,
        json: async () => ({
          value: [
            {
              id: 123,
              fields: {
                'System.Title': 'Synthetic scanner finding',
                'System.Description': 'Review app.py:1',
                'System.State': 'Active',
                'System.CreatedDate': '2026-01-01T00:00:00Z',
              },
            },
          ],
        }),
      }),
    },
  });
  fs.writeFileSync(
    path.join(harness.home, 'tracker-azure-devops.json'),
    JSON.stringify({
      organization: 'synthetic',
      project: 'Security',
      token: 'synthetic-not-a-real-token',
    }),
  );
  const { sessionId } = await harness.createWorkspace('repo', { 'app.py': 'print(1)\n' });
  const server = harness.workbench.createMcpServer(),
    client = new Client({ name: 'provider-refusal', version: '1' });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  t.after(async () => {
    await client.close();
    await server.close();
  });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  const call = async (name, args) => {
    const response = await client.callTool({ name, arguments: args });
    assert.notEqual(response.isError, true, `${name}: ${response.content?.[0]?.text}`);
    return JSON.parse(response.content[0].text);
  };
  const settle = async (name, args, done) => {
    let value;
    for (let n = 0; n < 1000; n++) {
      value = await call(name, args);
      if (done(value)) return value;
      await pause();
    }
    assert.fail(`${name} did not settle: ${JSON.stringify(value)}`);
  };
  return { sessionId, call, settle, modelRuns };
}

const review = async ({ call, settle, sessionId }, name, args) => {
  const job = await call(name, { sessionId, ...args, confirm: true });
  const settled = await settle('get_review', { sessionId, reviewId: job.id }, value => {
    return value.finishedAt !== null;
  });
  return { status: settled.status, message: settled.error };
};
const imported = async ({ call, settle }, accepted) => {
  const settled = await settle('get_import', { importId: accepted.id }, value =>
    ['done', 'error'].includes(value.status),
  );
  return { status: settled.status, message: settled.warning || settled.error };
};

const TOOLS = {
  start_avit_review: async (context, options) => {
    const { runId } = await context.call('start_avit_review', {
      references: 'AVIT0012345',
      options,
      confirmWriteback: true,
      confirm: true,
    });
    const run = await context.settle('get_avit_review', { runId }, value => !value.active);
    const error = run.items.find(event => event.type === 'avit_batch_error');
    return { status: error ? 'failed' : 'completed', message: error?.message };
  },
  start_review: (context, options) =>
    review(context, 'start_review', { agentIds: ['appsec-code-reviewer'], options }),
  start_scanner_review: (context, options) =>
    review(context, 'start_scanner_review', {
      tool: 'dojo',
      references: 'Finding 1',
      options,
    }),
  ask_question: (context, options) =>
    review(context, 'ask_question', { question: 'Which provider runs?', options }),
  import_scan_report: async (context, options) =>
    imported(
      context,
      await context.call('import_scan_report', {
        filename: 'results.sarif',
        content: Buffer.from(SARIF).toString('base64'),
        sessionId: context.sessionId,
        options,
        confirm: true,
      }),
    ),
  triage_tickets: async (context, options) =>
    imported(
      context,
      await context.call('triage_tickets', {
        tracker: 'azure-devops',
        references: 'ADO-123',
        sessionId: context.sessionId,
        options,
        confirm: true,
      }),
    ),
};

// Reviews fail the job. An import keeps the findings and saves them without model review, as it does
// for any provider setting it cannot resolve, so the refusal is its warning.
const REFUSED = { status: 'failed', message: 'Unknown model provider' };
const UNTRIAGED = { status: 'done', message: 'not triaged: Unknown model provider' };
const EXPECTED = {
  start_avit_review: REFUSED,
  start_review: REFUSED,
  start_scanner_review: REFUSED,
  ask_question: REFUSED,
  import_scan_report: UNTRIAGED,
  triage_tickets: UNTRIAGED,
};

describe('Feature: MCP tools that spread model options refuse an unknown provider', () => {
  it('Scenario: Given lib/mcp-workflows.cjs when its tools are read then every tool that spreads the model options has a row here', () => {
    const source = fs.readFileSync(path.join(__dirname, '..', 'lib', 'mcp-workflows.cjs'), 'utf8');
    // Each registration runs from `tool(` to the next one; a `...model` spread appears only in a schema.
    const spreading = source
      .split(/\btool\(\s*/)
      .slice(1)
      .filter(chunk => /\.\.\.model\b/.test(chunk))
      .map(chunk => chunk.match(/^'([a-z_]+)'/)[1])
      .sort();
    assert.deepEqual(Object.keys(TOOLS).sort(), spreading);
    assert.deepEqual(Object.keys(EXPECTED).sort(), spreading);
  });

  for (const [tool, start] of Object.entries(TOOLS)) {
    const ending =
      EXPECTED[tool] === UNTRIAGED
        ? "it finishes untriaged with the warning 'not triaged: Unknown model provider'"
        : 'it fails with Unknown model provider';
    it(`Scenario: Given ${tool} with options.provider outside MODEL_PROVIDERS when it runs then ${ending} and no model runs`, async t => {
      const context = await fixture(t);
      for (const provider of UNKNOWN) {
        const outcome = await start(context, { provider, model: 'synthetic-model' });
        assert.deepEqual(outcome, EXPECTED[tool], `${tool} ${JSON.stringify(provider)}`);
      }
      assert.equal(context.modelRuns.length, 0);
    });
  }
});
