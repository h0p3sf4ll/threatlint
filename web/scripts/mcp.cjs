'use strict';
// stdout belongs exclusively to the MCP protocol. While the desktop app or `npm start` runs, calls go to
// it; otherwise the Workbench services here use their existing local profile (lib/mcp-stdio.cjs).
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const { MAX_REQUEST_BYTES } = require('../lib/mcp.cjs');
const { requiresSignIn, workbenchFolder } = require('../lib/mcp-access.cjs');
const { callApp, findPlace } = require('../lib/mcp-app-client.cjs');
const { createMcpStdio } = require('../lib/mcp-stdio.cjs');
const { threatlintHome } = require('../lib/secret-box.cjs');

const ownFolder = workbenchFolder();
const chosen = Boolean(process.env.THREATLINT_STATE_DIR);

/** This process's own Workbench and MCP server, as { pass, close }. */
async function openLocal(answer) {
  // Of an app that requires a sign-in: it only names the tools then, and never opens that folder.
  if (requiresSignIn(ownFolder)) delete process.env.THREATLINT_STATE_DIR;
  const workbench = require('../server.js');
  const server = workbench.createMcpServer();
  const [here, there] = InMemoryTransport.createLinkedPair();
  here.onmessage = answer;
  await server.connect(there);
  await here.start();
  return {
    pass: message => here.send(message),
    async close() {
      await server.close();
      await workbench.close();
    },
  };
}

const stdio = createMcpStdio({
  client: new StdioServerTransport(process.stdin, process.stdout, {
    maxBufferSize: MAX_REQUEST_BYTES,
  }),
  findPlace: () => findPlace({ home: threatlintHome(), ownFolder, chosen }),
  callApp,
  openLocal,
});

let closing = null;
const close = () => (closing ??= stdio.close());
process.once('SIGINT', () => {
  void close();
});
process.once('SIGTERM', () => {
  void close();
});
process.stdin.once('end', () => {
  void stdio.finish().then(close);
});
stdio.start().catch(async () => {
  console.error('Threatlint MCP could not start');
  await close();
  process.exitCode = 1;
});
