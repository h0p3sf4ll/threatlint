'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  runClaude,
  runOpenAi,
  runResponses,
  responsesTurn,
  validateBaseUrl,
  TOOL_SCHEMAS,
} = require('../lib/providers.cjs');
const { anthropicBaseUrl } = require('../lib/model-catalog.cjs');
const { withoutMarkers, countMarkers } = require('./helpers/prompt-cache.cjs');
const { BadRequestError } = require('@anthropic-ai/sdk');
const { Messages } = require('@anthropic-ai/sdk/resources/messages');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const GATEWAY = 'https://gateway.example';
const RATE_LIMITED =
  'The model provider rate-limited this request or the plan quota is used up ' +
  '(HTTP 429). Wait, or choose another model or provider.';
const OPENAI_BUDGET =
  'Inspection budget reached; analysis is incomplete and was not saved as a ' + 'final report';

/** Replaces global fetch for one test; `respond(request, index)` returns a Response. */
function stubFetch(t, respond) {
  const original = global.fetch;
  const requests = [];
  global.fetch = async (url, init = {}) => {
    const request = { url: String(url), init, body: init.body ? JSON.parse(init.body) : null };
    requests.push(request);
    return respond(request, requests.length - 1);
  };
  t.after(() => {
    global.fetch = original;
  });
  return requests;
}

const SSE_HEADERS = { 'content-type': 'text/event-stream' };
const sse = frames =>
  new Response(frames.map(frame => `data: ${JSON.stringify(frame)}\n\n`).join(''), {
    status: 200,
    headers: SSE_HEADERS,
  });
const openAiFrames = (choice, done = true) => {
  const frame = `data: ${JSON.stringify({ choices: [choice] })}\n\n`;
  const body = `${frame}${done ? 'data: [DONE]\n\n' : ''}`;
  return new Response(body, { status: 200, headers: SSE_HEADERS });
};
const openAiToolCall = id =>
  openAiFrames({
    delta: {
      tool_calls: [{ index: 0, id, function: { name: 'Read', arguments: '{"file_path":"a.js"}' } }],
    },
    finish_reason: 'tool_calls',
  });
const completed = output =>
  sse([{ type: 'response.completed', response: { status: 'completed', output } }]);
const errorResponse = (status, headers = {}) =>
  new Response(JSON.stringify({ error: { type: 'x' } }), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

/** Anthropic Messages stream for the given content blocks. */
function claudeStream(blocks, stopReason = 'end_turn') {
  const chunks = [
    {
      type: 'message_start',
      message: {
        id: 'msg_pin',
        type: 'message',
        role: 'assistant',
        model: 'fixture',
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: { input_tokens: 1, output_tokens: 0 },
      },
    },
  ];
  blocks.forEach((block, index) => {
    const start = value =>
      chunks.push({ type: 'content_block_start', index, content_block: value });
    const delta = value => chunks.push({ type: 'content_block_delta', index, delta: value });
    if (block.type === 'text') {
      start({ type: 'text', text: '' });
      delta({ type: 'text_delta', text: block.text });
    } else if (block.type === 'thinking') {
      start({ type: 'thinking', thinking: '', signature: '' });
      delta({ type: 'thinking_delta', thinking: block.thinking });
      delta({ type: 'signature_delta', signature: block.signature });
    } else if (block.type === 'redacted_thinking') {
      start({ type: 'redacted_thinking', data: block.data });
    } else {
      start({ type: 'tool_use', id: block.id, name: block.name, input: {} });
      delta({ type: 'input_json_delta', partial_json: JSON.stringify(block.input) });
    }
    chunks.push({ type: 'content_block_stop', index });
  });
  chunks.push(
    {
      type: 'message_delta',
      delta: { stop_reason: stopReason, stop_sequence: null },
      usage: { output_tokens: 1 },
    },
    { type: 'message_stop' },
  );
  const body = chunks
    .map(chunk => `event: ${chunk.type}\ndata: ${JSON.stringify(chunk)}\n\n`)
    .join('');
  return new Response(body, { status: 200, headers: SSE_HEADERS });
}

const base = {
  systemPrompt: 'skills',
  userMessage: 'inspect',
  model: 'fixture',
  key: 'k-fixture',
  onEvent: () => {},
};
const claudeArgs = { ...base, baseUrl: GATEWAY };
const readTool = id => ({ type: 'tool_use', id, name: 'Read', input: { file_path: `${id}.js` } });

describe('Feature: model-server URLs and redirects', () => {
  for (const [input, expected] of [
    ['', 'http://localhost:1234/v1'],
    ['http://localhost:1234/v1/', 'http://localhost:1234/v1'],
    ['http://LOCALHOST:1234/v1', 'http://localhost:1234/v1'],
    ['http://127.0.0.1:8080', 'http://127.0.0.1:8080'],
    ['http://[::1]:1234/v1', 'http://[::1]:1234/v1'],
    ['https://models.example/v1', 'https://models.example/v1'],
  ]) {
    it(`Scenario: Given ${JSON.stringify(input)} when validated then it is accepted`, () => {
      assert.equal(validateBaseUrl(input), expected);
    });
  }

  for (const [input, message] of [
    ['https://models.example/v1?key=secret', /without credentials or query parameters/],
    ['https://models.example/v1#fragment', /without credentials or query parameters/],
    ['https://:password@models.example/v1', /without credentials or query parameters/],
    ['https://user@models.example/v1', /without credentials or query parameters/],
    ['ftp://models.example/v1', /without credentials or query parameters/],
    ['file:///etc/passwd', /without credentials or query parameters/],
    ['http://127.0.0.2:1234/v1', /: Remote model servers must use HTTPS$/],
    ['http://0.0.0.0:1234/v1', /: Remote model servers must use HTTPS$/],
    ['http://localhost.example.com/v1', /: Remote model servers must use HTTPS$/],
  ]) {
    it(`Scenario: Given ${input} when validated then it is refused`, () => {
      assert.throws(() => validateBaseUrl(input), message);
    });
  }

  it(
    'Scenario: Given ANTHROPIC_BASE_URL variants when resolved then only HTTPS or loopback ' +
      'HTTP without credentials, query or fragment is accepted',
    t => {
      const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-pin-home-'));
      t.after(() =>
        fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
      );
      const resolve = value => anthropicBaseUrl({ env: { ANTHROPIC_BASE_URL: value }, home });
      assert.equal(anthropicBaseUrl({ env: {}, home }), 'https://api.anthropic.com');
      assert.equal(resolve('http://127.0.0.1:4000/'), 'http://127.0.0.1:4000');
      assert.equal(resolve('https://gateway.example/llm/'), 'https://gateway.example/llm');
      for (const value of [
        'http://gateway.example',
        'https://user:pw@gateway.example',
        'https://user@gateway.example',
        'https://:pw@gateway.example',
        'https://gateway.example/?token=x',
        'https://gateway.example/#x',
        'ftp://gateway.example',
      ]) {
        assert.throws(
          () => resolve(value),
          error =>
            error.status === 500 &&
            /must be HTTPS \(or loopback HTTP\) without credentials/.test(error.message),
          value,
        );
      }
      fs.mkdirSync(path.join(home, '.claude'));
      fs.writeFileSync(
        path.join(home, '.claude', 'settings.json'),
        JSON.stringify({ env: { ANTHROPIC_BASE_URL: 'http://settings-gateway.example' } }),
      );
      assert.throws(() => anthropicBaseUrl({ env: {}, home }), /must be HTTPS/);
    },
  );

  it('Scenario: Given each HTTP adapter when it calls the provider then fetch refuses redirects', async t => {
    const requests = stubFetch(t, request => {
      if (request.url.endsWith('/chat/completions')) {
        return openAiFrames({ delta: { content: 'r' }, finish_reason: 'stop' });
      }
      if (request.url.endsWith('/responses')) {
        return completed([{ type: 'message', content: [{ type: 'output_text', text: 'r' }] }]);
      }
      return claudeStream([{ type: 'text', text: 'r' }]);
    });
    const execute = async () => '';
    await runOpenAi({ ...base, baseUrl: 'https://openai.example/v1', execute });
    await runResponses({ ...base, baseUrl: 'https://openai.example/v1', execute });
    await runClaude({ ...claudeArgs, execute });
    await runClaude({ ...claudeArgs, bearer: true, execute });
    assert.equal(requests.length, 4);
    assert.deepEqual(
      requests.map(request => request.init.redirect),
      ['error', 'error', 'error', 'error'],
    );
    assert.ok(requests[2].url.startsWith(`${GATEWAY}/v1/messages`));
  });
});

describe('Feature: only a completed final turn becomes a report', () => {
  it(
    'Scenario: Given a Chat Completions model that keeps calling tools when the budget is spent ' +
      'then the run throws and no report is returned',
    async t => {
      const requests = stubFetch(t, (_request, index) => openAiToolCall(`call_${index}`));
      let executed = 0;
      await assert.rejects(
        runOpenAi({
          ...base,
          baseUrl: 'https://openai.example/v1',
          maxIterations: 2,
          execute: async () => {
            executed++;
            return 'x';
          },
        }),
        { message: OPENAI_BUDGET },
      );
      assert.equal(requests.length, 2);
      assert.equal(executed, 2);
    },
  );

  it(
    'Scenario: Given a Chat Completions stream when it stops for content_filter then the run ' +
      'throws',
    async t => {
      stubFetch(t, () =>
        openAiFrames({ delta: { content: 'partial' }, finish_reason: 'content_filter' }),
      );
      await assert.rejects(
        runOpenAi({ ...base, baseUrl: 'https://openai.example/v1', execute: async () => '' }),
        /stopped before completing the report \(content_filter\)/,
      );
    },
  );

  it(
    'Scenario: Given a Chat Completions stream with no finish reason or [DONE] when it ends then ' +
      'the run throws',
    async t => {
      stubFetch(t, () => openAiFrames({ delta: { content: 'partial report' } }, false));
      await assert.rejects(
        runOpenAi({ ...base, baseUrl: 'https://openai.example/v1', execute: async () => '' }),
        {
          message: 'The model stream ended unexpectedly; no complete report was saved',
        },
      );
    },
  );

  it(
    'Scenario: Given a Chat Completions error frame followed by [DONE] when the stream ends then ' +
      'the run throws instead of returning an empty report',
    async t => {
      stubFetch(
        t,
        () =>
          new Response(
            `data: ${JSON.stringify({ error: { message: 'overloaded' } })}

data: [DONE]

`,
            { status: 200, headers: SSE_HEADERS },
          ),
      );
      await assert.rejects(
        runOpenAi({ ...base, baseUrl: 'https://openai.example/v1', execute: async () => '' }),
        /The model provider returned an error while generating the report$/,
      );
    },
  );

  for (const type of ['response.failed', 'error']) {
    it(`Scenario: Given a Responses stream when it reports ${type} then the run throws`, async t => {
      stubFetch(t, () =>
        sse([
          { type: 'response.output_text.delta', delta: 'partial' },
          { type, response: { status: 'failed' } },
          {
            type: 'response.completed',
            response: {
              status: 'completed',
              output: [{ type: 'message', content: [{ type: 'output_text', text: 'late' }] }],
            },
          },
        ]),
      );
      await assert.rejects(
        runResponses({ ...base, baseUrl: 'https://openai.example/v1', execute: async () => '' }),
        /The model stopped before completing the report\. Check Daybreak Blue access/,
      );
    });
  }

  it('Scenario: Given a Responses stream when it reports response.incomplete then the run throws', async t => {
    stubFetch(t, () =>
      sse([
        { type: 'response.output_text.delta', delta: 'partial' },
        { type: 'response.incomplete', response: { status: 'incomplete' } },
      ]),
    );
    await assert.rejects(
      runResponses({ ...base, baseUrl: 'https://openai.example/v1', execute: async () => '' }),
      /stopped before completing the report/,
    );
  });

  it(
    'Scenario: Given a Responses stream without response.completed when it ends then the run ' +
      'throws',
    async t => {
      stubFetch(t, () => sse([{ type: 'response.output_text.delta', delta: 'partial' }]));
      await assert.rejects(
        runResponses({ ...base, baseUrl: 'https://openai.example/v1', execute: async () => '' }),
        {
          message: 'The model stream ended before a complete response was received',
        },
      );
    },
  );

  it(
    'Scenario: Given a reasoning-only Responses turn when it completes then its items are ' +
      'replayed and the next turn supplies the report',
    async t => {
      const reasoning = { type: 'reasoning', id: 'rs_1', encrypted_content: 'opaque-state' };
      const requests = stubFetch(t, (_request, index) =>
        index === 0
          ? completed([reasoning])
          : completed([{ type: 'message', content: [{ type: 'output_text', text: '# Final' }] }]),
      );
      const report = await runResponses({
        ...base,
        baseUrl: 'https://openai.example/v1',
        execute: async () => '',
      });
      assert.equal(report, '# Final');
      assert.equal(requests.length, 2);
      assert.deepEqual(requests[1].body.input.at(-1), reasoning);
    },
  );

  it(
    'Scenario: Given only reasoning-only Responses turns when the budget is spent then the run ' +
      'throws',
    async t => {
      const requests = stubFetch(t, () => completed([{ type: 'reasoning', id: 'rs' }]));
      await assert.rejects(
        runResponses({
          ...base,
          baseUrl: 'https://openai.example/v1',
          maxIterations: 1,
          execute: async () => '',
        }),
        { message: OPENAI_BUDGET },
      );
      assert.equal(requests.length, 1);
    },
  );

  it(
    'Scenario: Given a Claude model that keeps calling tools when the budget is spent then the ' +
      'run throws',
    async t => {
      const requests = stubFetch(t, (_request, index) =>
        claudeStream([readTool(`t${index}`)], 'tool_use'),
      );
      await assert.rejects(
        runClaude({ ...claudeArgs, maxIterations: 2, execute: async () => 'x' }),
        { message: 'Inspection budget reached; analysis remains incomplete' },
      );
      assert.equal(requests.length, 2);
    },
  );

  for (const stopReason of ['refusal', 'pause_turn', null]) {
    it(
      `Scenario: Given a Claude turn that stops with ${stopReason} when it ends then the run ` +
        'throws',
      async t => {
        stubFetch(t, () => claudeStream([{ type: 'text', text: 'partial' }], stopReason));
        await assert.rejects(runClaude({ ...claudeArgs, execute: async () => '' }), {
          message:
            'The model stopped before completing the report. Check the selected model and ' +
            'provider.',
        });
      },
    );
  }

  it(
    'Scenario: Given a Claude turn cut off at max_tokens when the next turn ends then the parts ' +
      'are joined and the cut-off tool call is not replayed',
    async t => {
      const requests = stubFetch(t, (_request, index) =>
        index === 0
          ? claudeStream([{ type: 'text', text: 'Part one, ' }, readTool('t9')], 'max_tokens')
          : claudeStream([{ type: 'text', text: 'part two.' }]),
      );
      let executed = 0;
      const execute = async () => {
        executed++;
        return '';
      };
      const report = await runClaude({ ...claudeArgs, execute });
      assert.equal(report, 'Part one, part two.');
      assert.equal(executed, 0);
      const messages = requests[1].body.messages;
      assert.equal(messages.length, 3);
      assert.deepEqual(messages[1], {
        role: 'assistant',
        content: [{ type: 'text', text: 'Part one, ' }],
      });
      // The continuation prompt is the newest user message, so it goes out as one marked text block.
      assert.deepEqual(messages[2], {
        role: 'user',
        content: [
          {
            type: 'text',
            text:
              'Your response was cut off at the ' +
              'output limit. Continue exactly where it stopped, without repeating anything ' +
              'already written.',
            cache_control: { type: 'ephemeral' },
          },
        ],
      });
    },
  );

  it(
    'Scenario: Given Claude turns that always hit max_tokens when three continuations are used ' +
      'then the fourth cut-off throws',
    async t => {
      const requests = stubFetch(t, () =>
        claudeStream([{ type: 'text', text: 'more' }], 'max_tokens'),
      );
      await assert.rejects(runClaude({ ...claudeArgs, execute: async () => '' }), {
        message: 'Model output limit reached; the report is incomplete',
      });
      assert.equal(requests.length, 4);
    },
  );

  it(
    'Scenario: Given a two-turn budget and Claude turns that always hit max_tokens when it runs ' +
      'then each continuation spends a turn and the budget ends the run before the fourth cut-off',
    async t => {
      const requests = stubFetch(t, () =>
        claudeStream([{ type: 'text', text: 'more' }], 'max_tokens'),
      );
      const turns = [];
      const onEvent = event => event.type === 'iteration' && turns.push(event.n);
      await assert.rejects(
        runClaude({ ...claudeArgs, maxIterations: 2, onEvent, execute: async () => '' }),
        { message: 'Inspection budget reached; analysis remains incomplete' },
      );
      assert.equal(requests.length, 2);
      assert.deepEqual(turns, [1, 2]);
    },
  );
});

describe('Feature: Claude tool-loop message shape', () => {
  it(
    'Scenario: Given a Claude turn with thinking and two tool calls when tools return then the ' +
      'assistant blocks are replayed unchanged and both results go in one user message',
    async t => {
      const blocks = [
        { type: 'thinking', thinking: 'plan the inspection', signature: 'sig-1' },
        { type: 'redacted_thinking', data: 'opaque-redacted' },
        { type: 'text', text: 'Checking.' },
        readTool('t1'),
        readTool('t2'),
      ];
      const requests = stubFetch(t, (_request, index) =>
        index === 0
          ? claudeStream(blocks, 'tool_use')
          : claudeStream([{ type: 'text', text: '# Report' }]),
      );
      const report = await runClaude({
        ...claudeArgs,
        execute: async (name, input) => `${name}:${input.file_path}`,
      });
      assert.equal(report, '# Report');
      const messages = requests[1].body.messages;
      assert.equal(messages.length, 3);
      assert.deepEqual(messages[1], { role: 'assistant', content: blocks });
      assert.deepEqual(messages[2], {
        role: 'user',
        content: [
          { type: 'tool_result', tool_use_id: 't1', content: 'Read:t1.js' },
          {
            type: 'tool_result',
            tool_use_id: 't2',
            content: 'Read:t2.js',
            cache_control: { type: 'ephemeral' },
          },
        ],
      });
    },
  );
});

describe('Feature: retry policy differs by transport', () => {
  for (const status of [429, 500]) {
    it(
      `Scenario: Given the Claude SDK path when the provider answers ${status} then the SDK ` +
        'retries twice before the run fails',
      async t => {
        const requests = stubFetch(t, () => errorResponse(status, { 'retry-after-ms': '1' }));
        await assert.rejects(
          runClaude({ ...claudeArgs, execute: async () => '' }),
          status === 429 ? { message: RATE_LIMITED } : /: Model request failed \(HTTP 500\)\./,
        );
        assert.equal(requests.length, 3);
      },
    );
  }

  it('Scenario: Given the Claude SDK path on a gateway when the provider answers 400 then the SDK does not retry it and only the uncached fallback is sent', async t => {
    const requests = stubFetch(t, () => errorResponse(400));
    await assert.rejects(
      runClaude({ ...claudeArgs, execute: async () => '' }),
      /: Model request failed \(HTTP 400\)\./,
    );
    assert.equal(requests.length, 2);
  });

  for (const [name, run] of [
    ['Chat Completions', runOpenAi],
    ['Responses', runResponses],
  ]) {
    it(
      `Scenario: Given the ${name} adapter when the provider answers 429 then it fails once ` +
        'without a retry',
      async t => {
        const requests = stubFetch(t, () => errorResponse(429, { 'retry-after-ms': '1' }));
        await assert.rejects(
          run({ ...base, baseUrl: 'https://openai.example/v1', execute: async () => '' }),
          { message: RATE_LIMITED },
        );
        assert.equal(requests.length, 1);
      },
    );

    it(
      `Scenario: Given the ${name} adapter when the provider answers 503 then it fails once ` +
        'without a retry',
      async t => {
        const requests = stubFetch(t, () => errorResponse(503, { 'retry-after-ms': '1' }));
        await assert.rejects(
          run({ ...base, baseUrl: 'https://openai.example/v1', execute: async () => '' }),
          /: Model request failed \(HTTP 503\)\./,
        );
        assert.equal(requests.length, 1);
      },
    );
  }
});

const DIRECT = 'https://api.anthropic.com';
const MODEL_400 =
  'Model request failed (HTTP 400). Check the model, credentials, region, and provider ' +
  'availability.';
const MODEL_422 = MODEL_400.replace('HTTP 400', 'HTTP 422');

function deepFreeze(value) {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

/** Sets process environment variables for one test and restores them afterwards. */
function withEnvironment(t, values) {
  const previous = {};
  for (const [name, value] of Object.entries(values)) {
    previous[name] = process.env[name];
    if (value == null) delete process.env[name];
    else process.env[name] = value;
  }
  t.after(() => {
    for (const [name, value] of Object.entries(previous)) {
      if (value == null) delete process.env[name];
      else process.env[name] = value;
    }
  });
}

/** Three Claude requests: two tool turns, then the report. */
const threeTurnLoop = (_request, index) =>
  index < 2
    ? claudeStream([{ type: 'text', text: `Turn ${index}.` }, readTool(`t${index}`)], 'tool_use')
    : claudeStream([{ type: 'text', text: '# Report' }]);

describe('Feature: Claude request prefix stays stable from one loop step to the next', () => {
  for (const baseUrl of [DIRECT, GATEWAY]) {
    it(
      `Scenario: Given a three-turn Claude tool loop on ${baseUrl} when it completes then every ` +
        'request carries byte-identical system and tools, and each earlier message is replayed ' +
        'unchanged in the next request',
      async t => {
        const requests = stubFetch(t, threeTurnLoop);
        const report = await runClaude({
          ...claudeArgs,
          baseUrl,
          execute: async (name, input) => `${name}:${input.file_path}`,
        });
        assert.equal(report, '# Report');
        assert.equal(requests.length, 3);
        const system = JSON.stringify(requests[0].body.system);
        const tools = JSON.stringify(requests[0].body.tools);
        for (const request of requests) {
          assert.equal(JSON.stringify(request.body.system), system);
          assert.equal(JSON.stringify(request.body.tools), tools);
        }
        for (let n = 0; n + 1 < requests.length; n++) {
          const earlier = requests[n].body.messages;
          const later = requests[n + 1].body.messages;
          assert.equal(later.length, earlier.length + 2);
          assert.deepEqual(later.slice(0, earlier.length - 1), earlier.slice(0, -1));
        }
      },
    );
  }

  it(
    'Scenario: Given a deep-frozen caller history when a Claude tool loop completes then the ' +
      'history array and its messages are unchanged',
    async t => {
      stubFetch(t, threeTurnLoop);
      const history = deepFreeze([
        { role: 'user', content: 'Earlier question' },
        { role: 'assistant', content: [{ type: 'text', text: 'Earlier answer' }] },
      ]);
      const snapshot = structuredClone(history);
      const report = await runClaude({ ...claudeArgs, history, execute: async () => 'x' });
      assert.equal(report, '# Report');
      assert.deepEqual(history, snapshot);
    },
  );
});

describe('Feature: a failed first Claude request is reported once', () => {
  for (const [baseUrl, sent] of [
    [DIRECT, 1],
    [GATEWAY, 2],
  ]) {
    it(
      `Scenario: Given ${baseUrl} when the first request answers 400 then ${sent} request(s) ` +
        'are made and only one iteration event is emitted',
      async t => {
        const requests = stubFetch(t, () => errorResponse(400));
        const events = [];
        await assert.rejects(
          runClaude({
            ...claudeArgs,
            baseUrl,
            onEvent: event => events.push(event),
            execute: async () => '',
          }),
          { message: MODEL_400 },
        );
        assert.equal(requests.length, sent);
        assert.ok(requests[0].url.startsWith(`${baseUrl}/v1/messages`));
        assert.deepEqual(events, [{ type: 'iteration', n: 1 }]);
      },
    );
  }

  for (const [label, envBase, host] of [
    [
      'ANTHROPIC_BASE_URL set to a gateway',
      'https://env-gateway.example',
      'https://env-gateway.example',
    ],
    ['ANTHROPIC_BASE_URL unset', null, DIRECT],
  ]) {
    it(
      `Scenario: Given no baseUrl and ${label} when the first request answers 400 then the ` +
        'request goes to the host the SDK chose and, the host being unknown, one uncached ' +
        'fallback follows',
      async t => {
        withEnvironment(t, { ANTHROPIC_BASE_URL: envBase });
        const requests = stubFetch(t, () => errorResponse(400));
        await assert.rejects(runClaude({ ...base, baseUrl: undefined, execute: async () => '' }), {
          message: MODEL_400,
        });
        assert.equal(requests.length, 2);
        for (const request of requests) assert.ok(request.url.startsWith(`${host}/v1/messages`));
      },
    );
  }

  // CACHE_REJECTED in lib/providers.cjs is 400 and 422: no other client error starts the uncached retry.
  for (const status of [401, 403, 404, 413]) {
    it(
      `Scenario: Given a gateway when the first request answers ${status} then one request is ` +
        'made',
      async t => {
        const requests = stubFetch(t, () => errorResponse(status));
        await assert.rejects(runClaude({ ...claudeArgs, execute: async () => '' }), {
          message: `Model request failed (HTTP ${status}). Check the model, credentials, region, and provider availability.`,
        });
        assert.equal(requests.length, 1);
      },
    );
  }

  it(
    'Scenario: Given a gateway when a 400 arrives after a tool already ran then no further ' +
      'request is made and the tool ran once',
    async t => {
      const requests = stubFetch(t, (_request, index) =>
        index === 0 ? claudeStream([readTool('t0')], 'tool_use') : errorResponse(400),
      );
      let executed = 0;
      const events = [];
      await assert.rejects(
        runClaude({
          ...claudeArgs,
          onEvent: event => events.push(event),
          execute: async () => {
            executed++;
            return 'x';
          },
        }),
        { message: MODEL_400 },
      );
      assert.equal(requests.length, 2);
      assert.equal(executed, 1);
      assert.deepEqual(
        events.filter(event => event.type === 'iteration'),
        [
          { type: 'iteration', n: 1 },
          { type: 'iteration', n: 2 },
        ],
      );
    },
  );

  it(
    'Scenario: Given a gateway when the run is cancelled while the first request fails then ' +
      'Cancelled is thrown after one request',
    async t => {
      const controller = new AbortController();
      const requests = stubFetch(t, () => {
        controller.abort();
        return errorResponse(400);
      });
      await assert.rejects(
        runClaude({ ...claudeArgs, signal: controller.signal, execute: async () => '' }),
        { message: 'Cancelled' },
      );
      assert.equal(requests.length, 1);
    },
  );
});

const EPHEMERAL = { type: 'ephemeral' };

describe('Feature: Claude requests carry prompt-cache breakpoints', () => {
  it(
    'Scenario: Given a three-turn Claude tool loop on the direct Anthropic API when it ' +
      'completes then each request marks the system block and the last block of the newest ' +
      'user message, and nothing else',
    async t => {
      const requests = stubFetch(t, threeTurnLoop);
      const report = await runClaude({
        ...claudeArgs,
        systemPrompt: 'Agent skills\r\nwith Unicode é  ',
        baseUrl: DIRECT,
        execute: async (name, input) => `${name}:${input.file_path}`,
      });
      assert.equal(report, '# Report');
      assert.equal(requests.length, 3);
      for (const [n, { body }] of requests.entries()) {
        assert.deepEqual(body.system, [
          { type: 'text', text: 'Agent skills\r\nwith Unicode é  ', cache_control: EPHEMERAL },
        ]);
        assert.deepEqual(body.tools, TOOL_SCHEMAS);
        assert.equal(countMarkers(body.tools), 0);
        assert.equal(countMarkers(body), 2, `request ${n + 1}`);
        const last = body.messages.at(-1);
        assert.equal(last.role, 'user');
        assert.deepEqual(last.content.at(-1).cache_control, EPHEMERAL);
        assert.equal(countMarkers(body.messages.slice(0, -1)), 0);
      }
      assert.deepEqual(requests[0].body.messages, [
        { role: 'user', content: [{ type: 'text', text: 'inspect', cache_control: EPHEMERAL }] },
      ]);
      // The message marked in request N is replayed in request N+1 with only the marker removed.
      for (let n = 0; n + 1 < requests.length; n++) {
        const marked = requests[n].body.messages.at(-1);
        const index = requests[n].body.messages.length - 1;
        assert.deepEqual(requests[n + 1].body.messages[index], withoutMarkers([marked])[0]);
      }
      assert.deepEqual(requests[2].body.messages[2], {
        role: 'user',
        content: [{ type: 'tool_result', tool_use_id: 't0', content: 'Read:t0.js' }],
      });
    },
  );

  for (const baseUrl of [DIRECT, GATEWAY]) {
    it(
      `Scenario: Given two tool calls on ${baseUrl} where the second tool returns an empty ` +
        'string when the next request is sent then the non-empty tool result carries the ' +
        'marker and the empty one carries none',
      async t => {
        const requests = stubFetch(t, (_request, index) =>
          index === 0
            ? claudeStream([readTool('t0'), readTool('t1')], 'tool_use')
            : claudeStream([{ type: 'text', text: '# Report' }]),
        );
        const report = await runClaude({
          ...claudeArgs,
          baseUrl,
          execute: async (name, input) => (input.file_path === 't1.js' ? '' : `${name}:t0`),
        });
        assert.equal(report, '# Report');
        assert.equal(requests.length, 2);
        const { body } = requests[1];
        assert.equal(countMarkers(body), 2);
        assert.deepEqual(body.messages.at(-1), {
          role: 'user',
          content: [
            {
              type: 'tool_result',
              tool_use_id: 't0',
              content: 'Read:t0',
              cache_control: EPHEMERAL,
            },
            { type: 'tool_result', tool_use_id: 't1', content: '' },
          ],
        });
      },
    );
  }

  it(
    'Scenario: Given a chat history with an assistant string turn and an empty user turn when ' +
      'a cached tool loop runs then every request carries both exactly as history holds them, ' +
      'unmarked',
    async t => {
      const requests = stubFetch(t, threeTurnLoop);
      const history = deepFreeze([
        { role: 'user', content: [{ type: 'text', text: 'Earlier question' }] },
        { role: 'assistant', content: 'Earlier answer' },
        { role: 'user', content: '' },
        { role: 'assistant', content: [{ type: 'text', text: 'Noted.' }] },
      ]);
      const report = await runClaude({
        ...claudeArgs,
        baseUrl: DIRECT,
        history,
        execute: async () => 'x',
      });
      assert.equal(report, '# Report');
      assert.equal(requests.length, 3);
      for (const { body } of requests) {
        assert.deepEqual(body.messages.slice(0, 4), history);
        assert.equal(countMarkers(body), 2);
      }
    },
  );

  it(
    'Scenario: Given one tool call on the direct Anthropic API whose tool returns an empty ' +
      'string when the next request is sent then only the system block carries a marker',
    async t => {
      const requests = stubFetch(t, (_request, index) =>
        index === 0
          ? claudeStream([readTool('t0')], 'tool_use')
          : claudeStream([{ type: 'text', text: '# Report' }]),
      );
      const report = await runClaude({ ...claudeArgs, baseUrl: DIRECT, execute: async () => '' });
      assert.equal(report, '# Report');
      assert.equal(requests.length, 2);
      const { body } = requests[1];
      assert.equal(countMarkers(body), 1);
      assert.deepEqual(body.system[0].cache_control, EPHEMERAL);
      assert.deepEqual(body.messages.at(-1), {
        role: 'user',
        content: [{ type: 'tool_result', tool_use_id: 't0', content: '' }],
      });
    },
  );
});

/**
 * For every pair of consecutive requests, the earlier request's messages without markers are the
 * first messages of the later one without markers; no user message goes out as a non-empty string,
 * and no request carries more than two markers.
 */
function assertStablePrefixes(requests) {
  assert.ok(requests.length >= 3);
  for (const [n, { body }] of requests.entries()) {
    assert.ok(countMarkers(body) <= 2, `request ${n + 1}`);
    for (const message of body.messages) {
      if (message.role === 'user')
        assert.ok(typeof message.content !== 'string' || !message.content);
    }
  }
  for (let n = 0; n + 1 < requests.length; n++) {
    const earlier = withoutMarkers(requests[n].body.messages);
    const later = withoutMarkers(requests[n + 1].body.messages);
    assert.ok(later.length > earlier.length);
    assert.deepEqual(later.slice(0, earlier.length), earlier, `requests ${n + 1} and ${n + 2}`);
  }
}

describe('Feature: each cached Claude request starts with the previous request, markers aside', () => {
  it(
    'Scenario: Given a first user message that is a string when a cached three-turn tool loop ' +
      'runs then each request without markers starts with the previous one without markers',
    async t => {
      const requests = stubFetch(t, threeTurnLoop);
      const report = await runClaude({ ...claudeArgs, baseUrl: DIRECT, execute: async () => 'x' });
      assert.equal(report, '# Report');
      assertStablePrefixes(requests);
      assert.deepEqual(requests[1].body.messages[0], {
        role: 'user',
        content: [{ type: 'text', text: 'inspect' }],
      });
    },
  );

  it(
    'Scenario: Given a first user message with an image when a cached three-turn tool loop ' +
      'runs then each request without markers starts with the previous one without markers',
    async t => {
      const requests = stubFetch(t, threeTurnLoop);
      const report = await runClaude({
        ...claudeArgs,
        baseUrl: DIRECT,
        images: [{ mediaType: 'image/png', data: 'cG5n' }],
        execute: async () => 'x',
      });
      assert.equal(report, '# Report');
      assertStablePrefixes(requests);
    },
  );

  it(
    'Scenario: Given a turn cut off at max_tokens when the continuation prompt and a tool turn ' +
      'follow then each request without markers starts with the previous one without markers',
    async t => {
      const requests = stubFetch(t, (_request, index) => {
        if (index === 0) return claudeStream([{ type: 'text', text: 'Part one, ' }], 'max_tokens');
        if (index === 1) return claudeStream([readTool('t1')], 'tool_use');
        return claudeStream([{ type: 'text', text: 'part two.' }]);
      });
      const report = await runClaude({ ...claudeArgs, baseUrl: DIRECT, execute: async () => 'x' });
      assert.equal(report, 'Part one, part two.');
      assertStablePrefixes(requests);
      assert.equal(requests[1].body.messages.at(-1).content[0].cache_control.type, 'ephemeral');
    },
  );

  it(
    'Scenario: Given tool turns that return an empty result when the cached loop continues then ' +
      'each request without markers starts with the previous one without markers',
    async t => {
      const requests = stubFetch(t, (_request, index) => {
        if (index === 0) return claudeStream([readTool('t0'), readTool('t1')], 'tool_use');
        if (index === 1) return claudeStream([readTool('t2')], 'tool_use');
        return claudeStream([{ type: 'text', text: '# Report' }]);
      });
      const report = await runClaude({
        ...claudeArgs,
        baseUrl: DIRECT,
        execute: async (_name, input) => (input.file_path === 't0.js' ? 'zero' : ''),
      });
      assert.equal(report, '# Report');
      assertStablePrefixes(requests);
      assert.equal(countMarkers(requests[2].body), 1);
    },
  );

  it(
    'Scenario: Given a chat history with earlier string turns when a cached three-turn tool loop ' +
      'runs then each request without markers starts with the previous one without markers',
    async t => {
      const requests = stubFetch(t, threeTurnLoop);
      const history = deepFreeze([
        { role: 'user', content: 'Earlier question' },
        { role: 'assistant', content: 'Earlier answer' },
        { role: 'user', content: 'Follow-up' },
        { role: 'assistant', content: [{ type: 'text', text: 'Noted.' }] },
      ]);
      const report = await runClaude({
        ...claudeArgs,
        baseUrl: DIRECT,
        history,
        execute: async () => 'x',
      });
      assert.equal(report, '# Report');
      assertStablePrefixes(requests);
      assert.deepEqual(requests[0].body.messages.slice(0, 4), [
        { role: 'user', content: [{ type: 'text', text: 'Earlier question' }] },
        history[1],
        { role: 'user', content: [{ type: 'text', text: 'Follow-up' }] },
        history[3],
      ]);
    },
  );
});

describe('Feature: a gateway or Bedrock that rejects cache_control gets one uncached retry', () => {
  for (const [label, args] of [
    ['a gateway', { baseUrl: GATEWAY }],
    ['the Bedrock route', { baseUrl: 'https://bedrock.example/anthropic', bedrock: true }],
    ['no baseUrl', { baseUrl: undefined }],
  ]) {
    it(
      `Scenario: Given ${label} that accepts cache_control when a three-turn loop runs then ` +
        'every request carries exactly two markers',
      async t => {
        withEnvironment(t, { ANTHROPIC_BASE_URL: null });
        const requests = stubFetch(t, threeTurnLoop);
        const report = await runClaude({ ...base, ...args, execute: async () => 'x' });
        assert.equal(report, '# Report');
        assert.equal(requests.length, 3);
        for (const request of requests) assert.equal(countMarkers(request.body), 2);
      },
    );
  }

  it(
    'Scenario: Given a gateway that answers the first request with 400 and then streams ' +
      'normally when the run proceeds then turn 1 is resent once without markers to the same ' +
      'host and headers, later turns stay uncached, and the events and report are unchanged',
    async t => {
      const requests = stubFetch(t, (_request, index) =>
        index === 0 ? errorResponse(400) : threeTurnLoop(_request, index - 1),
      );
      const events = [];
      const report = await runClaude({
        ...claudeArgs,
        onEvent: event => events.push(event),
        execute: async () => 'x',
      });
      assert.equal(report, '# Report');
      assert.equal(requests.length, 4);
      assert.equal(countMarkers(requests[0].body), 2);
      for (const request of requests.slice(1)) {
        assert.ok(!request.init.body.includes('cache_control'));
        assert.equal(request.body.system, 'skills');
      }
      assert.deepEqual(requests[1].body.messages, [{ role: 'user', content: 'inspect' }]);
      const sameRoute = request => {
        const headers = new Headers(request.init.headers);
        return {
          url: request.url,
          redirect: request.init.redirect,
          authorization: headers.get('authorization'),
          apiKey: headers.get('x-api-key'),
          version: headers.get('anthropic-version'),
        };
      };
      for (const request of requests.slice(1))
        assert.deepEqual(sameRoute(request), sameRoute(requests[0]));
      assert.equal(requests[0].init.redirect, 'error');
      assert.deepEqual(
        events.filter(event => event.type === 'iteration'),
        [1, 2, 3].map(n => ({ type: 'iteration', n })),
      );
    },
  );

  it(
    'Scenario: Given a gateway that answers the first request with 400 and a chat history with ' +
      'string turns when the uncached run loops then every uncached request carries the ' +
      'messages exactly as the loop built them, string turns as strings',
    async t => {
      const requests = stubFetch(t, (_request, index) =>
        index === 0 ? errorResponse(400) : threeTurnLoop(_request, index - 1),
      );
      const history = [
        { role: 'user', content: 'Earlier question' },
        { role: 'assistant', content: 'Earlier answer' },
        { role: 'user', content: '' },
        { role: 'assistant', content: [{ type: 'text', text: 'Noted.' }] },
      ];
      const report = await runClaude({ ...claudeArgs, history, execute: async () => 'x' });
      assert.equal(report, '# Report');
      assert.equal(requests.length, 4);
      const turn = n => [
        { role: 'assistant', content: [{ type: 'text', text: `Turn ${n}.` }, readTool(`t${n}`)] },
        { role: 'user', content: [{ type: 'tool_result', tool_use_id: `t${n}`, content: 'x' }] },
      ];
      const first = [...history, { role: 'user', content: 'inspect' }];
      assert.deepEqual(requests[1].body.messages, first);
      assert.deepEqual(requests[2].body.messages, [...first, ...turn(0)]);
      assert.deepEqual(requests[3].body.messages, [...first, ...turn(0), ...turn(1)]);
      for (const request of requests.slice(1))
        assert.ok(!request.init.body.includes('cache_control'));
    },
  );

  it(
    'Scenario: Given a gateway that answers 400 twice when the run starts then two requests ' +
      'are made, the generic error is thrown and no text is streamed',
    async t => {
      const requests = stubFetch(t, () => errorResponse(400));
      const events = [];
      await assert.rejects(
        runClaude({
          ...claudeArgs,
          onEvent: event => events.push(event),
          execute: async () => '',
        }),
        { message: MODEL_400 },
      );
      assert.equal(requests.length, 2);
      assert.equal(countMarkers(requests[0].body), 2);
      assert.ok(!requests[1].init.body.includes('cache_control'));
      assert.deepEqual(events, [{ type: 'iteration', n: 1 }]);
    },
  );

  // A gateway built on a strict request model (a FastAPI-style proxy) rejects an unknown field with 422.
  it(
    'Scenario: Given a gateway that answers the first request with 422 and then streams ' +
      'normally when the run proceeds then two requests are made and the second carries no ' +
      'cache_control anywhere',
    async t => {
      const requests = stubFetch(t, (_request, index) =>
        index === 0 ? errorResponse(422) : claudeStream([{ type: 'text', text: '# Report' }]),
      );
      const report = await runClaude({ ...claudeArgs, execute: async () => '' });
      assert.equal(report, '# Report');
      assert.equal(requests.length, 2);
      assert.equal(countMarkers(requests[0].body), 2);
      assert.ok(!requests[1].init.body.includes('cache_control'));
      assert.equal(requests[1].body.system, 'skills');
      assert.deepEqual(requests[1].body.messages, [{ role: 'user', content: 'inspect' }]);
    },
  );

  it(
    'Scenario: Given a gateway that answers 422 twice when the run starts then two requests ' +
      'are made and the generic error is thrown',
    async t => {
      const requests = stubFetch(t, () => errorResponse(422));
      const events = [];
      await assert.rejects(
        runClaude({
          ...claudeArgs,
          onEvent: event => events.push(event),
          execute: async () => '',
        }),
        { message: MODEL_422 },
      );
      assert.equal(requests.length, 2);
      assert.ok(!requests[1].init.body.includes('cache_control'));
      assert.deepEqual(events, [{ type: 'iteration', n: 1 }]);
    },
  );

  it(
    'Scenario: Given the direct Anthropic API when the first request answers 422 then one ' +
      'request is made and the generic error is thrown',
    async t => {
      const requests = stubFetch(t, () => errorResponse(422));
      await assert.rejects(runClaude({ ...claudeArgs, baseUrl: DIRECT, execute: async () => '' }), {
        message: MODEL_422,
      });
      assert.equal(requests.length, 1);
    },
  );

  it(
    'Scenario: Given a gateway stream that yields one text delta and then fails with status ' +
      '400 when the run starts then exactly one request is made and the generic error is thrown',
    async t => {
      const encoder = new TextEncoder();
      const frames = [
        {
          type: 'message_start',
          message: {
            id: 'msg_pin',
            type: 'message',
            role: 'assistant',
            model: 'fixture',
            content: [],
            stop_reason: null,
            stop_sequence: null,
            usage: { input_tokens: 1, output_tokens: 0 },
          },
        },
        { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
        { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'partial' } },
      ];
      // The SDK passes its own errors through the stream unchanged, so the 400 keeps its status.
      const requests = stubFetch(
        t,
        () =>
          new Response(
            new ReadableStream({
              start(controller) {
                for (const frame of frames)
                  controller.enqueue(
                    encoder.encode(`event: ${frame.type}\ndata: ${JSON.stringify(frame)}\n\n`),
                  );
              },
              pull(controller) {
                controller.error(
                  new BadRequestError(400, { type: 'error' }, 'late', new Headers()),
                );
              },
            }),
            { status: 200, headers: SSE_HEADERS },
          ),
      );
      const events = [];
      await assert.rejects(
        runClaude({
          ...claudeArgs,
          onEvent: event => events.push(event),
          execute: async () => '',
        }),
        { message: MODEL_400 },
      );
      assert.equal(requests.length, 1);
      assert.deepEqual(events, [
        { type: 'iteration', n: 1 },
        { type: 'text_chunk', text: 'partial' },
      ]);
    },
  );

  it(
    'Scenario: Given a gateway whose first request answers 400 together with an abort when the ' +
      'run starts then one request is made, no uncached retry is started and Cancelled is thrown',
    async t => {
      const controller = new AbortController();
      const requests = stubFetch(t, () => {
        controller.abort();
        return errorResponse(400);
      });
      // The SDK refuses to fetch on an aborted signal, so only its call count shows a retry.
      const streams = t.mock.method(Messages.prototype, 'stream');
      await assert.rejects(
        runClaude({ ...claudeArgs, signal: controller.signal, execute: async () => '' }),
        { message: 'Cancelled' },
      );
      assert.equal(requests.length, 1);
      assert.equal(streams.mock.callCount(), 1);
    },
  );
});

describe('Feature: OpenAI-compatible request bodies never carry cache_control', () => {
  const urls = [
    'http://localhost:1234/v1',
    'https://api.openai.com/v1',
    'https://bedrock-mantle.us-east-2.api.aws/openai/v1',
  ];
  for (const [name, run] of [
    ['Chat Completions', runOpenAi],
    ['Responses', runResponses],
  ]) {
    for (const baseUrl of urls) {
      it(
        `Scenario: Given the ${name} adapter on ${baseUrl} when a tool loop runs then no ` +
          'serialized request body contains cache_control',
        async t => {
          const requests = stubFetch(t, (request, index) => {
            if (request.url.endsWith('/chat/completions'))
              return index === 0
                ? openAiToolCall('call_0')
                : openAiFrames({ delta: { content: '# Report' }, finish_reason: 'stop' });
            return index === 0
              ? completed([
                  {
                    type: 'function_call',
                    call_id: 'call_0',
                    name: 'Read',
                    arguments: '{"file_path":"a.js"}',
                  },
                ])
              : completed([
                  { type: 'message', content: [{ type: 'output_text', text: '# Report' }] },
                ]);
          });
          const report = await run({
            ...base,
            systemPrompt: 'S'.repeat(5000),
            baseUrl,
            execute: async () => 'x',
          });
          assert.equal(report, '# Report');
          assert.equal(requests.length, 2);
          for (const request of requests) assert.ok(!request.init.body.includes('cache_control'));
        },
      );
    }
  }
});

describe('Feature: the Daybreak access program is sent only when a caller asks for it', () => {
  it(
    'Scenario: Given runResponses called without accessProgram against a stubbed fetch when it ' +
      'calls the provider then no request body carries access_programs',
    async t => {
      const requests = stubFetch(t, (_request, index) =>
        index === 0
          ? completed([{ type: 'reasoning', id: 'rs_1' }])
          : completed([{ type: 'message', content: [{ type: 'output_text', text: '# Final' }] }]),
      );
      const report = await runResponses({
        ...base,
        baseUrl: 'https://openai.example/v1',
        execute: async () => '',
      });
      assert.equal(report, '# Final');
      assert.equal(requests.length, 2);
      for (const request of requests)
        assert.equal(Object.hasOwn(request.body, 'access_programs'), false);
    },
  );

  it(
    'Scenario: Given responsesTurn called without accessProgram against a stubbed fetch when it ' +
      'calls the provider then its body carries no access_programs',
    async t => {
      const requests = stubFetch(t, () =>
        completed([{ type: 'message', content: [{ type: 'output_text', text: 'r' }] }]),
      );
      await responsesTurn({
        ...base,
        baseUrl: 'https://openai.example/v1',
        input: [{ role: 'user', content: 'inspect' }],
      });
      assert.equal(requests.length, 1);
      assert.equal(Object.hasOwn(requests[0].body, 'access_programs'), false);
    },
  );
});
