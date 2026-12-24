'use strict';

/**
 * The stdio MCP server between an AI tool and Threatlint: each message goes where findPlace() says it
 * belongs at that moment, to the running app, to this process's own Workbench (openLocal(), made at
 * the first message that needs it), or nowhere, because no app runs that may do the work: an organization
 * is open on this computer, it cannot be told whether one is, or this process's own folder belongs to an
 * app that requires a sign-in. An app that is signed out refuses as it does over HTTP.
 */
const crypto = require('node:crypto');
const { SCOPE_UNKNOWN, SIGN_IN_FIRST } = require('./desktop-access.cjs');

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
 * client: the transport of the AI tool. findPlace(): { app }, { closed }, { unknown }, { signIn } or {}
 * (mcp-app-client.cjs).
 * callApp(app, message, { signal, client }): the app's answer or null. openLocal(answer): this
 * process's server, { pass(message), close() }, which answers through answer(message).
 */
function createMcpStdio({ client, findPlace, callApp, openLocal }) {
  /** Calls the app has not answered yet: request id -> AbortController. */
  const waiting = new Map();
  /** The answers still to come from the app. */
  const answering = new Set();
  let local = null;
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

  async function sendLocal(message) {
    local ??= openLocal(answer).catch(error => {
      local = null; // so that the next message tries again
      throw error;
    });
    await (await local).pass(message);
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
      if (error.code === SIGN_IN_FIRST.code && onlyDescribes(message)) await sendLocal(message);
      else await refuse(message, error.message);
    } finally {
      if (waiting.get(message.id) === control) waiting.delete(message.id);
    }
  }

  async function place(message) {
    if (message.method === 'notifications/cancelled')
      waiting.get(message.params?.requestId)?.abort();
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
    return sendLocal(message);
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
      await (await local?.catch(() => null))?.close();
    },
  };
}

module.exports = { createMcpStdio };
