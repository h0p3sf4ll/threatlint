'use strict';

/**
 * Copilot serves some models (GPT-6 Sol, Grok, and others on paid plans) only through its Responses API. A Copilot
 * run looks the model up in Copilot's model list and reaches /responses for those, with Copilot's editor headers and
 * no Daybreak access program. Global fetch is stubbed, so nothing leaves the process.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { runModel, providerRequest } = require('../lib/pipeline.cjs');
const { COPILOT_API, COPILOT_HEADERS } = require('../lib/model-catalog.cjs');

const TOKEN = 'gho_copilot-responses-test-token';
const REPO = path.resolve(__dirname, '../..');

const stream = output =>
  new Response(
    `data: ${JSON.stringify({ type: 'response.completed', response: { status: 'completed', output } })}\n\n`,
    { status: 200, headers: { 'content-type': 'text/event-stream' } },
  );

/** Stubs global fetch with a Copilot that lists `model` as /responses-only and answers each /responses turn with respond(n). */
function stubCopilot(t, model, respond) {
  const original = global.fetch;
  t.after(() => {
    global.fetch = original;
  });
  const requests = [];
  global.fetch = async (url, init = {}) => {
    const request = {
      url: String(url),
      method: init.method || 'GET',
      headers: new Headers(init.headers),
      body: init.body ? JSON.parse(init.body) : null,
    };
    requests.push(request);
    if (request.url === `${COPILOT_API}/models`)
      return new Response(
        JSON.stringify({
          data: [
            {
              id: model,
              model_picker_enabled: true,
              supported_endpoints: ['/responses'],
              capabilities: { type: 'chat', supports: { tool_calls: true } },
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    return respond(requests.filter(seen => seen.url === `${COPILOT_API}/responses`).length);
  };
  return requests;
}

const run = settings =>
  runModel({
    settings,
    systemPrompt: 'Specialist instructions',
    userMessage: 'Review the code',
    repoPath: REPO,
    onEvent: () => {},
    maxIterations: 3,
  });

describe('Feature: Copilot models served only through the Responses API', () => {
  it('Scenario: Given a Copilot model served only through Responses and no model list loaded yet when a review runs then Copilot is listed once with the run token and each turn goes to /responses with Copilot headers, the tool round trip replayed and no access program', async t => {
    const model = 'copilot-responses-only';
    const reasoning = { type: 'reasoning', id: 'rs_1', encrypted_content: 'opaque', summary: [] };
    const requests = stubCopilot(t, model, turn =>
      turn === 1
        ? stream([
            reasoning,
            {
              type: 'function_call',
              name: 'Read',
              call_id: 'call_1',
              arguments: '{"file_path":"README.md"}',
            },
          ])
        : stream([
            {
              type: 'message',
              role: 'assistant',
              content: [{ type: 'output_text', text: '# Copilot report' }],
            },
          ]),
    );
    const settings = providerRequest({
      provider: 'copilot',
      copilotToken: TOKEN,
      model,
      effort: 'high',
    });
    assert.equal(await run(settings), '# Copilot report');
    assert.deepEqual(
      requests.map(request => `${request.method} ${request.url}`),
      [
        `GET ${COPILOT_API}/models`,
        `POST ${COPILOT_API}/responses`,
        `POST ${COPILOT_API}/responses`,
      ],
    );
    for (const request of requests) {
      assert.equal(request.headers.get('authorization'), `Bearer ${TOKEN}`);
      for (const [name, value] of Object.entries(COPILOT_HEADERS))
        assert.equal(request.headers.get(name), value, name);
    }
    const [first, second] = requests.slice(1).map(request => request.body);
    for (const body of [first, second]) {
      assert.equal(body.model, model);
      assert.equal(body.store, false);
      assert.equal(body.stream, true);
      assert.deepEqual(body.reasoning, { effort: 'high' });
      assert.equal(body.access_programs, undefined, 'only daybreak sends an access program');
      assert.ok(body.tools.some(tool => tool.name === 'Read'));
    }
    assert.deepEqual(second.input.slice(-3, -1), [
      reasoning,
      {
        type: 'function_call',
        name: 'Read',
        call_id: 'call_1',
        arguments: '{"file_path":"README.md"}',
      },
    ]);
    assert.equal(second.input.at(-1).type, 'function_call_output');
    assert.equal(second.input.at(-1).call_id, 'call_1');

    requests.length = 0;
    assert.equal(await run(settings), '# Copilot report');
    assert.equal(
      requests.filter(request => request.url === `${COPILOT_API}/models`).length,
      0,
      'a model Copilot has listed is not looked up again',
    );
  });

  it('Scenario: Given Copilot refuses a Responses request when a review runs then the error names Copilot, not Daybreak, and never the token', async t => {
    const model = 'copilot-responses-refused';
    stubCopilot(t, model, () => new Response('{}', { status: 403 }));
    const settings = providerRequest({ provider: 'copilot', copilotToken: TOKEN, model });
    await assert.rejects(run(settings), error => {
      assert.match(error.message, /^Model request failed \(HTTP 403\)\. Check Copilot access/);
      assert.doesNotMatch(error.message, /Daybreak/);
      assert.doesNotMatch(error.message, new RegExp(TOKEN));
      return true;
    });
  });
});
