'use strict';

/**
 * The stdio MCP server between an AI tool and Threatlint: each message goes where findPlace() says it
 * belongs at that moment, to the running app, to this process's own Workbench (openLocal(), made at
 * the first message that needs it), or nowhere, because no app runs that may do the work: an organization
 * is open on this computer, it cannot be told whether one is, or this process's own folder belongs to an
 * app that requires a sign-in. An app that is signed out refuses as it does over HTTP.
 *
 * The app and this process may keep their data in the same folder, and a Workbench reads most of it only
 * when it is made. So once an app has used the folder, the own Workbench is closed and made anew at the
 * next message that needs it (localServer() isCurrent()). So is one that was made while no call belonged
 * here, only to name the tools: an app may have been at work in the folder already.
 */
const crypto = require('node:crypto');
const { SCOPE_UNKNOWN, SIGN_IN_FIRST } = require('./desktop-access.cjs');
const { lastLaunch } = require('./mcp-access.cjs');

/** Requests that name tools and prompts but read no one's data: they always get an answer. */
const DESCRIBE = new Set([
  'initialize',
  'ping',
  'tools/list',
  'prompts/list',
  'resources/templates/list',
]);
/** The same for notifications, which nobody waits for. */
const onlyDescribes = ({ id, method }) => id === undefined || DESCRIBE.has(method);
const REFUSED = -32000;

const NOT_STARTED = 'Threatlint could not start. Try again.';

/** Why no place takes a call that reads or changes something, or null when one does. */
function refusalOf({ closed, unknown, signIn }) {
  if (closed)
    return `Open Threatlint to work in ${closed}, or choose Work without an organization.`;
  if (unknown) return SCOPE_UNKNOWN;
  if (signIn) return SIGN_IN_FIRST.error;
  return null;
}

/**
 * This process's own MCP server on the data folder, for openLocal(): { pass(message), isCurrent(),
 * close() }. makeWorkbench() opens the folder; the server answers through answer(message).
 */
async function localServer(folder, makeWorkbench, answer) {
  const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
  const opened = lastLaunch(folder); // before the folder is read
  const workbench = makeWorkbench();
  const server = workbench.createMcpServer();
  const [client, transport] = InMemoryTransport.createLinkedPair();
  client.onmessage = answer;
  await server.connect(transport);
  await client.start();
  return {
    pass: message => client.send(message),
    /**
     * Whether it may take the next message: no app has used its folder since. While work that it
     * started goes on it still does, with the workspaces and reports that the app saved: only it
     * knows that work, and closing it would end it.
     */
    isCurrent() {
      if (lastLaunch(folder) === opened) return true;
      if (!workbench.working()) return false;
      workbench.store.refresh();
      return true;
    },
    async close() {
      await server.close();
      await workbench.close();
    },
  };
}

/**
 * client: the transport of the AI tool. findPlace(): { app }, { closed }, { unknown }, { signIn } or {}
 * (mcp-app-client.cjs).
 * callApp(app, message, { signal, client }): the app's answer or null. openLocal(answer): this
 * process's server, as localServer() makes it.
 */
function createMcpStdio({ client, findPlace, callApp, openLocal }) {
  /** Calls the app has not answered yet: request id -> AbortController. */
  const waiting = new Map();
  /** The answers still to come from the app. */
  const answering = new Set();
  /** This process's own: { server (a promise), onlyNames (it was made while calls were refused) }. */
  let local = null;
  /** Calls that this process's own server has not answered yet: request id -> that server. */
  const here = new Map();
  /** The AI tool's name for the app, a new one at each initialize, as over HTTP. */
  let name = crypto.randomUUID();
  /** Messages find their place one after the other, so each arrives in the order it was sent. */
  let turn = Promise.resolve();

  const answer = message => client.send(message).catch(() => {});
  /** A message without an id is a notification: nobody waits for an answer. */
  function refuse(message, text) {
    if (message.method === undefined || message.id === undefined) return undefined;
    return answer({ jsonrpc: '2.0', id: message.id, error: { code: REFUSED, message: text } });
  }

  /** An answer of this process's own server; a request of its own has a method. */
  function answerHere(message) {
    if (message.method === undefined) here.delete(message.id);
    return answer(message);
  }

  /** This process's own server, made once `before` has closed. */
  async function open(before) {
    try {
      await before?.close().catch(() => {});
      return await openLocal(answerHere);
    } catch (error) {
      local = null; // so that the next message tries again
      throw error;
    }
  }

  /** onlyNames: no call belongs here now, and the message only names the tools. */
  async function sendLocal(message, onlyNames) {
    const held = (local ??= { server: open(), onlyNames });
    const before = await held.server;
    const isStale = (held.onlyNames && !onlyNames) || !before.isCurrent();
    // Two messages may come here at once: only the first replaces it.
    if (local === held && isStale) local = { server: open(before), onlyNames };
    const server = await local.server;
    if (message.id !== undefined && message.method !== undefined) here.set(message.id, server);
    await server.pass(message);
  }

  /** To the place that took the request; nobody else knows it. */
  async function cancel(message) {
    const id = message.params?.requestId;
    waiting.get(id)?.abort();
    const server = here.get(id);
    here.delete(id); // a cancelled request gets no answer
    await server?.pass(message);
  }

  async function passToApp(app, message) {
    if (message.method === 'initialize') name = crypto.randomUUID();
    const control = new AbortController();
    waiting.set(message.id, control);
    try {
      const reply = await callApp(app, message, { signal: control.signal, client: name });
      if (reply && !control.signal.aborted) await answer(reply);
    } catch (error) {
      if (control.signal.aborted) return;
      // The app says nothing to anyone who is signed out; this process can name the tools too.
      if (error.code === SIGN_IN_FIRST.code && onlyDescribes(message))
        await sendLocal(message, true);
      else await refuse(message, error.message);
    } finally {
      if (waiting.get(message.id) === control) waiting.delete(message.id);
    }
  }

  async function place(message) {
    if (message.method === 'notifications/cancelled') return cancel(message);
    const found = await findPlace();
    if (found.app) {
      const work = passToApp(found.app, message)
        .catch(() => refuse(message, NOT_STARTED))
        .finally(() => answering.delete(work));
      answering.add(work);
      return undefined;
    }
    const refusal = refusalOf(found);
    if (refusal && !onlyDescribes(message)) return refuse(message, refusal);
    return sendLocal(message, Boolean(refusal));
  }

  return {
    async start() {
      client.onmessage = message => {
        turn = turn.then(() => place(message)).catch(() => refuse(message, NOT_STARTED));
      };
      await client.start();
    },
    /**
     * The AI tool sends nothing more: what it asked of the app is still answered, and so is what this
     * process answers at once. A longer task of its own ends with it.
     */
    async finish() {
      await turn;
      await Promise.all(answering);
      await new Promise(resolve => setImmediate(resolve));
    },
    async close() {
      for (const control of waiting.values()) control.abort();
      await client.close();
      await (await local?.server.catch(() => null))?.close();
    },
  };
}

module.exports = { createMcpStdio, localServer };
