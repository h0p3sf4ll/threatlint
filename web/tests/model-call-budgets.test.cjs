'use strict';

// Characterization of the budgets the Workbench sends to model providers today: the output cap of
// each HTTP adapter's request body, the turns an adapter takes when its caller names none, and the
// command-line adapters, which carry no budget at all. The expected values are the workbench block
// of tests/fixtures/model-call-budgets.json, which tests/test_model_call_budgets.py reads for the
// Python CLI, so the two runtimes stand side by side in one file. Every request goes to a stubbed
// global fetch: nothing reaches a network or a model.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { runClaude, runOpenAi, runResponses } = require('../lib/providers.cjs');
const claudeCode = require('../lib/claude-code.cjs');
const codex = require('../lib/codex.cjs');

const FIXTURES = path.join(__dirname, '..', '..', 'tests', 'fixtures');
const BUDGETS = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'model-call-budgets.json'), 'utf8'));
const WORKBENCH = BUDGETS.workbench;
const OPENAI_BUDGET =
  'Inspection budget reached; analysis is incomplete and was not saved as a final report';

/** Replaces global fetch for one test; `respond(request, index)` returns a Response. */
function stubFetch(t, respond) {
  const original = global.fetch;
  const requests = [];
  global.fetch = async (url, init = {}) => {
    const request = { url: String(url), body: init.body ? JSON.parse(init.body) : null };
    requests.push(request);
    return respond(request, requests.length - 1);
  };
  t.after(() => {
    global.fetch = original;
  });
  return requests;
}

const SSE_HEADERS = { 'content-type': 'text/event-stream' };
const sse = text => new Response(text, { status: 200, headers: SSE_HEADERS });
const dataFrames = frames =>
  sse(frames.map(frame => `data: ${JSON.stringify(frame)}\n\n`).join(''));

const chatAnswer = () =>
  dataFrames([{ choices: [{ delta: { content: '# Report' }, finish_reason: 'stop' }] }]);
const chatToolCall = index =>
  dataFrames([
    {
      choices: [
        {
          delta: {
            tool_calls: [
              {
                index: 0,
                id: `call_${index}`,
                function: { name: 'Read', arguments: '{"file_path":"a.js"}' },
              },
            ],
          },
          finish_reason: 'tool_calls',
        },
      ],
    },
  ]);
const responsesCompleted = output =>
  dataFrames([{ type: 'response.completed', response: { status: 'completed', output } }]);
const responsesAnswer = () =>
  responsesCompleted([{ type: 'message', content: [{ type: 'output_text', text: '# Report' }] }]);

/** An Anthropic Messages stream of one text block or one Read call. */
function claudeStream(index, toolUse) {
  const block = toolUse
    ? { type: 'tool_use', id: `t${index}`, name: 'Read', input: {} }
    : { type: 'text', text: '' };
  const chunks = [
    {
      type: 'message_start',
      message: {
        id: 'msg_budget',
        type: 'message',
        role: 'assistant',
        model: 'fixture',
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: { input_tokens: 1, output_tokens: 0 },
      },
    },
    { type: 'content_block_start', index: 0, content_block: block },
    {
      type: 'content_block_delta',
      index: 0,
      delta: toolUse
        ? { type: 'input_json_delta', partial_json: '{"file_path":"a.js"}' }
        : { type: 'text_delta', text: '# Report' },
    },
    { type: 'content_block_stop', index: 0 },
    {
      type: 'message_delta',
      delta: { stop_reason: toolUse ? 'tool_use' : 'end_turn', stop_sequence: null },
      usage: { output_tokens: 1 },
    },
    { type: 'message_stop' },
  ];
  return sse(
    chunks.map(chunk => `event: ${chunk.type}\ndata: ${JSON.stringify(chunk)}\n\n`).join(''),
  );
}

const base = {
  systemPrompt: 'skills',
  userMessage: 'inspect',
  model: 'fixture',
  key: 'k-fixture',
  onEvent: () => {},
  execute: async () => 'x',
};

/** Each HTTP protocol: how to run its adapter, answer it once, and keep it calling tools. */
const ADAPTERS = {
  'chat-completions': {
    run: args => runOpenAi({ ...base, baseUrl: 'https://openai.example/v1', ...args }),
    answer: () => chatAnswer(),
    busy: index => chatToolCall(index),
    spent: OPENAI_BUDGET,
  },
  responses: {
    run: args => runResponses({ ...base, baseUrl: 'https://openai.example/v1', ...args }),
    answer: () => responsesAnswer(),
    // A turn that only reasons never ends the run, so each one spends a turn of the budget.
    busy: () => responsesCompleted([{ type: 'reasoning', id: 'rs' }]),
    spent: OPENAI_BUDGET,
  },
  messages: {
    run: args => runClaude({ ...base, baseUrl: 'https://gateway.example', ...args }),
    answer: index => claudeStream(index, false),
    busy: index => claudeStream(index, true),
    spent: 'Inspection budget reached; analysis remains incomplete',
  },
};

describe('Feature: the budgets each Workbench model adapter sends today', () => {
  for (const [protocol, adapter] of Object.entries(ADAPTERS)) {
    const expected = WORKBENCH[protocol];

    it(`Scenario: Given the ${protocol} adapter and no effort, when it sends a request, then the body has exactly the recorded keys and output cap`, async t => {
      const requests = stubFetch(t, (_request, index) => adapter.answer(index));
      assert.equal(await adapter.run({}), '# Report');
      assert.equal(requests.length, 1);
      const { body } = requests[0];
      assert.deepEqual(Object.keys(body), expected.bodyKeys);
      assert.equal(body[expected.outputField], expected.outputTokens);
    });

    it(`Scenario: Given the ${protocol} adapter and an effort, when it sends a request, then only the recorded effort keys are added`, async t => {
      const requests = stubFetch(t, (_request, index) => adapter.answer(index));
      await adapter.run({ effort: 'high' });
      const keys = Object.keys(requests[0].body);
      assert.deepEqual(
        keys.filter(key => !expected.bodyKeys.includes(key)),
        expected.effortKeys,
      );
      assert.equal(requests[0].body[expected.outputField], expected.outputTokens);
    });

    it(`Scenario: Given the ${protocol} adapter, a model that never finishes and no maxIterations, when it runs, then it stops after the recorded number of turns`, async t => {
      const requests = stubFetch(t, (_request, index) => adapter.busy(index));
      const turns = [];
      await assert.rejects(
        adapter.run({ onEvent: event => event.type === 'iteration' && turns.push(event.n) }),
        { message: adapter.spent },
      );
      assert.equal(requests.length, expected.defaultTurns);
      assert.deepEqual(
        turns,
        Array.from({ length: expected.defaultTurns }, (_, n) => n + 1),
      );
    });
  }

  it('Scenario: Given the Claude Code and Codex adapters and no effort, when their command lines are built, then neither carries an output or turn budget', () => {
    assert.equal(WORKBENCH['claude-code'].outputTokens, null);
    assert.equal(WORKBENCH['claude-code'].defaultTurns, null);
    assert.equal(WORKBENCH.codex.outputTokens, null);
    assert.equal(WORKBENCH.codex.defaultTurns, null);
    const budgetWords = /max|turn|token|budget|limit/i;
    const claudeArgs = claudeCode.command('claude-opus-5-5', '/tmp/prompt.md');
    const codexArgs = codex.command({ repoPath: '/repo', model: 'gpt-6-sol' });
    assert.deepEqual(
      claudeArgs.filter(arg => budgetWords.test(arg)),
      [],
    );
    assert.deepEqual(
      codexArgs.filter(arg => budgetWords.test(arg)),
      [],
    );
    assert.ok(!claudeArgs.includes(WORKBENCH['claude-code'].effortFlag));
    assert.ok(!codexArgs.some(arg => arg.includes(WORKBENCH.codex.effortFlag)));
    assert.ok(claudeCode.command('m', '/tmp/p.md', [], 'high').includes('--effort'));
    assert.ok(
      codex
        .command({ repoPath: '/repo', effort: 'high' })
        .some(arg => arg.includes(WORKBENCH.codex.effortFlag)),
    );
  });

  it('Scenario: Given the recorded review runs, when their turn budgets are read, then the assessment and challenge stages pass the recorded turns', () => {
    const ensemble = fs.readFileSync(
      path.join(FIXTURES, 'prompts', 'js.review-run', 'ensemble.txt'),
      'utf8',
    );
    const turns = [...ensemble.matchAll(/"maxIterations":(\d+|null)/g)].map(match => match[1]);
    const { assessment, challenge } = WORKBENCH.callerTurns;
    assert.deepEqual(turns, [assessment, assessment, challenge, challenge].map(String));
  });
});
