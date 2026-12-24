'use strict';

/** One MCP tool over HTTP: callMcp(harness)(name, args) answers { result }, or { refused: text }. */
const assert = require('node:assert/strict');

const callMcp = harness => async (name, args) => {
  const { status, body } = await harness.request(
    'POST',
    '/api/mcp',
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } },
    { Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-11-25' },
  );
  assert.equal(status, 200, JSON.stringify(body));
  const { isError, content, structuredContent } = body.result;
  return isError ? { refused: content[0].text } : { result: structuredContent.result };
};

module.exports = { callMcp };
