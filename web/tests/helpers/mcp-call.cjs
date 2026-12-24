'use strict';

/**
 * One MCP client over HTTP: callMcp(harness)(name, args) answers { result }, or { refused: text }. It
 * initializes first and sends back the Mcp-Session-Id it was given, as MCP clients do; isNamed: false is
 * one that does neither. callStdio(harness) is the same for an AI tool connected through stdio
 * (lib/mcp-stdio.cjs) whose calls go to the harness's app, and toolOver(parts) for a server made of
 * other parts; stdio(parts) is that server alone.
 */
const assert = require('node:assert/strict');
const { callApp, findPlace } = require('../../lib/mcp-app-client.cjs');
const { createMcpStdio } = require('../../lib/mcp-stdio.cjs');

const PROTOCOL = '2025-11-25';

const hello = {
  protocolVersion: PROTOCOL,
  capabilities: {},
  clientInfo: { name: 'test', version: '1' },
};
/** What a tool answered: { result }, or { refused: text }. */
const answerOf = ({ isError, content, structuredContent }) =>
  isError ? { refused: content[0].text } : { result: structuredContent.result };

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
      session = (await post('initialize', hello)).headers.get('mcp-session-id');
      assert.ok(session, 'a client gets a name');
    }
    return answerOf((await post('tools/call', { name, arguments: args })).result);
  };
}

/** The stdio server over a made-up AI tool: send(message), and out, what came back. */
async function stdio(parts) {
  const out = [];
  const client = { start: async () => {}, close: async () => {}, send: async m => out.push(m) };
  const server = createMcpStdio({ client, ...parts });
  await server.start();
  return { out, server, send: message => client.onmessage(message) };
}

function toolOver(parts) {
  let made = null;
  const ask = async (method, params) => {
    const { out, server, send } = await (made ??= stdio(parts));
    send({ jsonrpc: '2.0', id: 1, method, params });
    // What this process answers itself may take longer than finish() waits.
    do await server.finish();
    while (!out.length);
    return out.pop();
  };
  let started = null;
  return async (name, args) => {
    await (started ??= ask('initialize', hello));
    const { result, error } = await ask('tools/call', { name, arguments: args });
    return error ? { refused: error.message } : answerOf(result);
  };
}

function callStdio(harness) {
  harness.workbench.enableStdioMcp();
  const where = { home: harness.home, ownFolder: harness.storage, chosen: false };
  const openLocal = async () => assert.fail('the app runs, so this process answers nothing');
  return toolOver({ findPlace: () => findPlace(where), callApp, openLocal });
}

module.exports = { callMcp, callStdio, stdio, toolOver };
