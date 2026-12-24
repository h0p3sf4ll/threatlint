'use strict';

/**
 * One MCP client over HTTP: callMcp(harness)(name, args) answers { result }, or { refused: text }. It
 * initializes first and sends back the Mcp-Session-Id it was given, as MCP clients do; isNamed: false is
 * one that does neither.
 */
const assert = require('node:assert/strict');

const PROTOCOL = '2025-11-25';

function callMcp(harness, { isNamed = true } = {}) {
  let session = null;
  const post = async (method, params) => {
    const { status, body, headers } = await harness.request(
      'POST',
      '/api/mcp',
      { jsonrpc: '2.0', id: 1, method, params },
      {
        ...{ Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': PROTOCOL },
        ...(session ? { 'Mcp-Session-Id': session } : {}),
      },
    );
    assert.equal(status, 200, JSON.stringify(body));
    return { result: body.result, headers };
  };
  return async (name, args) => {
    if (isNamed && !session) {
      const clientInfo = { name: 'test', version: '1' };
      const hello = { protocolVersion: PROTOCOL, capabilities: {}, clientInfo };
      session = (await post('initialize', hello)).headers.get('mcp-session-id');
      assert.ok(session, 'a client gets a name');
    }
    const { result } = await post('tools/call', { name, arguments: args });
    const { isError, content, structuredContent } = result;
    return isError ? { refused: content[0].text } : { result: structuredContent.result };
  };
}

module.exports = { callMcp };
