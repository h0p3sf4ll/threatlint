'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  DIRECT_ANTHROPIC_API,
  cachedSystem,
  cachedMessages,
  cacheFallbackAllowed,
} = require('../lib/prompt-cache.cjs');
const { anthropicBaseUrl } = require('../lib/model-catalog.cjs');

const EPHEMERAL = { type: 'ephemeral' };

function deepFreeze(value) {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

const markers = value => JSON.stringify(value).split('"cache_control"').length - 1;

describe('Feature: the system prompt becomes one cached text block', () => {
  it('Scenario: Given system text with CRLF, Unicode and trailing spaces when cachedSystem is called then it returns one ephemeral text block whose text is byte-identical', () => {
    const text = 'Line one\r\nZweite Zeile: é中\u{1F512}  \n  trailing   ';
    const blocks = cachedSystem(text);
    assert.deepEqual(blocks, [{ type: 'text', text, cache_control: EPHEMERAL }]);
    assert.equal(blocks.length, 1);
    assert.equal(blocks[0].text, text);
    assert.equal(Buffer.compare(Buffer.from(blocks[0].text), Buffer.from(text)), 0);
  });

  it('Scenario: Given two calls when their results are compared then each has its own cache_control object', () => {
    const [first] = cachedSystem('s');
    const [second] = cachedSystem('s');
    assert.notEqual(first.cache_control, second.cache_control);
  });

  for (const value of ['', undefined]) {
    it(`Scenario: Given system text ${JSON.stringify(value)} when cachedSystem is called then it is returned unchanged`, () => {
      assert.equal(cachedSystem(value), value);
    });
  }
});

describe('Feature: one breakpoint moves to the newest user message', () => {
  it('Scenario: Given deep-frozen history ending in a user message with two tool results when the breakpoint is added then only the last result copy is marked, the first user string becomes one text block, and nothing else changes', () => {
    const r1 = { type: 'tool_result', tool_use_id: 't1', content: 'one' };
    const r2 = { type: 'tool_result', tool_use_id: 't2', content: 'two' };
    const messages = deepFreeze([
      { role: 'user', content: 'inspect' },
      {
        role: 'assistant',
        content: [
          { type: 'thinking', thinking: 'plan', signature: 'sig' },
          { type: 'tool_use', id: 't1', name: 'Read', input: {} },
          { type: 'tool_use', id: 't2', name: 'Read', input: {} },
        ],
      },
      { role: 'user', content: [r1, r2] },
    ]);
    const snapshot = structuredClone(messages);
    const result = cachedMessages(messages);
    assert.notEqual(result, messages);
    assert.equal(result.length, 3);
    assert.deepEqual(result[0], { role: 'user', content: [{ type: 'text', text: 'inspect' }] });
    assert.equal(result[1], messages[1]);
    assert.notEqual(result[2], messages[2]);
    assert.equal(result[2].content[0], r1);
    assert.deepEqual(result[2].content[1], { ...r2, cache_control: EPHEMERAL });
    assert.equal(markers(result), 1);
    assert.deepEqual(messages, snapshot);
  });

  it('Scenario: Given a last user message whose content is a string when the breakpoint is added then its copy holds one marked text block', () => {
    const messages = deepFreeze([{ role: 'user', content: 'Continue...' }]);
    assert.deepEqual(cachedMessages(messages), [
      { role: 'user', content: [{ type: 'text', text: 'Continue...', cache_control: EPHEMERAL }] },
    ]);
    assert.deepEqual(messages, [{ role: 'user', content: 'Continue...' }]);
  });

  it('Scenario: Given a last user message ending in an image block when the breakpoint is added then the image copy is marked and its source is unchanged', () => {
    const source = { type: 'base64', media_type: 'image/png', data: 'cG5n' };
    const messages = deepFreeze([
      {
        role: 'user',
        content: [
          { type: 'text', text: 'look' },
          { type: 'image', source },
        ],
      },
    ]);
    const [message] = cachedMessages(messages);
    assert.deepEqual(message.content[1], { type: 'image', source, cache_control: EPHEMERAL });
    assert.equal(message.content[1].source, source);
    assert.equal(message.content[0], messages[0].content[0]);
  });

  it('Scenario: Given a last tool result whose content is a list of non-empty text and image blocks when the breakpoint is added then the tool result itself is marked and its inner blocks are unchanged', () => {
    const inner = [
      { type: 'text', text: 'listing' },
      { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'cG5n' } },
    ];
    const messages = deepFreeze([
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: inner }] },
    ]);
    const [message] = cachedMessages(messages);
    assert.deepEqual(message.content, [
      { type: 'tool_result', tool_use_id: 't1', content: inner, cache_control: EPHEMERAL },
    ]);
    assert.equal(message.content[0].content, messages[0].content[0].content);
    assert.equal(markers(message), 1);
  });

  for (const [label, empty] of [
    [
      'a tool result with empty string content',
      { type: 'tool_result', tool_use_id: 't2', content: '' },
    ],
    [
      'a tool result with an empty content list',
      { type: 'tool_result', tool_use_id: 't2', content: [] },
    ],
    ['a tool result with no content', { type: 'tool_result', tool_use_id: 't2' }],
    [
      'a tool result holding only an empty text block',
      { type: 'tool_result', tool_use_id: 't2', content: [{ type: 'text', text: '' }] },
    ],
    ['a text block with empty text', { type: 'text', text: '' }],
  ]) {
    it(`Scenario: Given a last user message ending in ${label} after a non-empty tool result when the breakpoint is added then the non-empty result copy is marked and the empty block is the same reference`, () => {
      const r1 = { type: 'tool_result', tool_use_id: 't1', content: 'one' };
      const messages = deepFreeze([{ role: 'user', content: [r1, empty] }]);
      const snapshot = structuredClone(messages);
      const [message] = cachedMessages(messages);
      assert.deepEqual(message.content[0], { ...r1, cache_control: EPHEMERAL });
      assert.equal(message.content[1], empty);
      assert.equal(markers(message), 1);
      assert.deepEqual(messages, snapshot);
    });

    it(`Scenario: Given a last user message whose only block is ${label} when the breakpoint is added then the earlier string is one text block, the last message is the same reference, and nothing is marked`, () => {
      const messages = deepFreeze([
        { role: 'user', content: 'q' },
        { role: 'user', content: [empty] },
      ]);
      const result = cachedMessages(messages);
      assert.deepEqual(result, [
        { role: 'user', content: [{ type: 'text', text: 'q' }] },
        messages[1],
      ]);
      assert.equal(result[1], messages[1]);
      assert.equal(markers(result), 0);
    });
  }

  for (const [label, last] of [
    ['an assistant message', { role: 'assistant', content: [{ type: 'text', text: 'a' }] }],
    ['a user message with empty string content', { role: 'user', content: '' }],
    ['a user message with an empty block list', { role: 'user', content: [] }],
  ]) {
    it(`Scenario: Given history ending in ${label} when the breakpoint is added then the earlier string is one text block, the last message is the same reference, and nothing is marked`, () => {
      const messages = deepFreeze([{ role: 'user', content: 'q' }, last]);
      const result = cachedMessages(messages);
      assert.deepEqual(result, [{ role: 'user', content: [{ type: 'text', text: 'q' }] }, last]);
      assert.equal(result[1], last);
      assert.equal(markers(result), 0);
    });
  }

  it('Scenario: Given deep-frozen history with an empty user string, assistant string and block turns and a user block turn when the breakpoint is added then those earlier messages are the same references and unmarked', () => {
    const messages = deepFreeze([
      { role: 'user', content: '' },
      { role: 'assistant', content: 'answer' },
      { role: 'user', content: [{ type: 'text', text: 'question' }] },
      { role: 'assistant', content: [{ type: 'text', text: 'a' }] },
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'x' }] },
    ]);
    const snapshot = structuredClone(messages);
    const result = cachedMessages(messages);
    for (const index of [0, 1, 2, 3]) assert.equal(result[index], messages[index]);
    assert.equal(markers(result.slice(0, -1)), 0);
    assert.equal(markers(result), 1);
    assert.deepEqual(messages, snapshot);
  });

  it('Scenario: Given an empty history when the breakpoint is added then an empty array is returned', () => {
    assert.deepEqual(cachedMessages([]), []);
  });

  it('Scenario: Given the breakpoint for turn N when the original history grows and the breakpoint is added for turn N+1 then exactly one message is marked, so with the system block the request holds two', () => {
    const history = [{ role: 'user', content: 'inspect' }];
    const turnN = cachedMessages(history);
    history.push(
      { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'Read', input: {} }] },
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'x' }] },
    );
    const turnNext = cachedMessages(history);
    assert.equal(markers(turnN), 1);
    assert.equal(markers(turnNext), 1);
    assert.equal(markers(history), 0);
    assert.equal(markers(cachedSystem('s')) + markers(turnNext), 2);
    assert.deepEqual(turnNext[0].content, [{ type: 'text', text: 'inspect' }]);
    assert.deepEqual(history[0], { role: 'user', content: 'inspect' });
  });
});

describe('Feature: a user message is spelled the same way on every turn of a cached request', () => {
  it('Scenario: Given deep-frozen history with several non-empty user strings when the messages are prepared then each becomes one text block copy, only the newest is marked, and the history is unchanged', () => {
    const assistant = { role: 'assistant', content: 'answer' };
    const messages = deepFreeze([
      { role: 'user', content: 'first' },
      assistant,
      { role: 'user', content: '' },
      { role: 'user', content: 'Line\r\nUnicode é中  ' },
    ]);
    const snapshot = structuredClone(messages);
    const result = cachedMessages(messages);
    assert.deepEqual(result, [
      { role: 'user', content: [{ type: 'text', text: 'first' }] },
      assistant,
      { role: 'user', content: '' },
      {
        role: 'user',
        content: [{ type: 'text', text: 'Line\r\nUnicode é中  ', cache_control: EPHEMERAL }],
      },
    ]);
    assert.equal(result[1], assistant);
    assert.equal(result[2], messages[2]);
    assert.equal(markers(result), 1);
    assert.deepEqual(messages, snapshot);
  });

  it('Scenario: Given a string turn prepared as the newest message and again once history grows when the two results are compared without markers then the earlier one is the start of the later one', () => {
    const history = [{ role: 'user', content: 'inspect' }];
    const unmark = list =>
      list.map(message =>
        Array.isArray(message.content)
          ? { ...message, content: message.content.map(({ cache_control: _c, ...block }) => block) }
          : message,
      );
    const turnN = unmark(cachedMessages(history));
    history.push(
      { role: 'assistant', content: [{ type: 'text', text: 'cut' }] },
      { role: 'user', content: 'Continue.' },
    );
    const turnNext = unmark(cachedMessages(history));
    assert.deepEqual(turnNext.slice(0, turnN.length), turnN);
  });
});

describe('Feature: the uncached retry is allowed only where the host is not known to be the Anthropic API', () => {
  for (const options of [
    { bedrock: true },
    { bedrock: true, baseUrl: DIRECT_ANTHROPIC_API },
    { baseUrl: 'https://gateway.example' },
    { baseUrl: 'http://127.0.0.1:4000' },
    { baseUrl: undefined },
    {},
  ]) {
    it(`Scenario: Given ${JSON.stringify(options)} when the fallback is checked then it is allowed`, () => {
      assert.equal(cacheFallbackAllowed(options), true);
    });
  }

  it('Scenario: Given the direct Anthropic API URL when the fallback is checked then it is not allowed', () => {
    assert.equal(cacheFallbackAllowed({ baseUrl: DIRECT_ANTHROPIC_API }), false);
    assert.equal(
      cacheFallbackAllowed({ baseUrl: 'https://api.anthropic.com', bedrock: false }),
      false,
    );
  });

  it('Scenario: Given no ANTHROPIC_BASE_URL when model-catalog resolves the Claude base URL then it equals the direct URL the fallback check uses', t => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-prompt-cache-'));
    t.after(() =>
      fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
    );
    assert.equal(anthropicBaseUrl({ env: {}, home }), DIRECT_ANTHROPIC_API);
    assert.equal(cacheFallbackAllowed({ baseUrl: anthropicBaseUrl({ env: {}, home }) }), false);
  });
});
