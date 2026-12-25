'use strict';
// stdout belongs exclusively to the MCP protocol. While the desktop app or `npm start` runs, calls go to
// it; otherwise the Workbench services here use their existing local profile (lib/mcp-stdio.cjs).
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { MAX_REQUEST_BYTES } = require('../lib/mcp.cjs');
const { requiresSignIn, workbenchFolder } = require('../lib/mcp-access.cjs');
const { callApp, findPlace } = require('../lib/mcp-app-client.cjs');
const { createMcpStdio, localServer } = require('../lib/mcp-stdio.cjs');
const { threatlintHome } = require('../lib/secret-box.cjs');

const ownFolder = workbenchFolder();
const chosen = Boolean(process.env.THREATLINT_STATE_DIR);

/** Loading server.js makes its first Workbench; each later one is made anew. */
let isLoaded = false;

/** This process's own Workbench and MCP server. */
async function openLocal(answer) {
  // Of an app that requires a sign-in: it only names the tools then, and never opens that folder.
  if (requiresSignIn(ownFolder)) delete process.env.THREATLINT_STATE_DIR;
  const makeWorkbench = () => {
    const loaded = require('../server.js');
    const workbench = isLoaded ? loaded.createWorkbench() : loaded;
    isLoaded = true;
    return workbench;
  };
  return localServer(workbenchFolder(), makeWorkbench, answer);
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
