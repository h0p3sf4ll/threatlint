'use strict';

/**
 * The stdio MCP server's way to the running app (mcp-access.cjs has the app's side): where a call
 * belongs at this moment (findPlace), and one call to the app (callApp). A stdio server lives as long
 * as the AI tool that started it, while the app opens, closes and switches organizations, so this is
 * asked again for every call.
 */
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { LAUNCH_VALUE, newLaunchValue, sameValue } = require('./launch-secret.cjs');
const { SIGN_IN_FIRST } = require('./desktop-access.cjs');
const {
  CHALLENGE_HEADER,
  FILES,
  MCP_HEADER,
  MCP_PATH,
  proofOf,
  readFolders,
  requiresSignIn,
} = require('./mcp-access.cjs');
const { openOrganizationIn } = require('./shared-library/open-organization.cjs');
const { absoluteFolder } = require('./workspaces.cjs');

/** How long an app may take to answer a challenge; something else on its port may never answer. */
const PROOF_MS = 5000;
/** The same for one that gave no proof before: enough for an app that works again. */
const PROOF_AGAIN_MS = 500;
const MAX_PROOF_BYTES = 1000;

/** { secret, port } that an app left in folder, running or crashed, or null. */
function accessIn(folder) {
  const read = name => {
    try {
      const file = path.join(folder, name);
      return fs.lstatSync(file).isFile() ? fs.readFileSync(file, 'utf8') : '';
    } catch {
      return '';
    }
  };
  const secret = read(FILES.secretFile);
  const port = read(FILES.portFile);
  if (!LAUNCH_VALUE.test(secret) || !/^[1-9]\d{0,4}$/.test(port) || port > 65535) return null;
  return { secret, port: Number(port) };
}

/**
 * One request to the port over agent. Answers { status, text, socket }. With `only`, the request goes
 * out on that connection or not at all.
 */
function request(agent, port, { method, headers, body, signal, only, limit = Infinity }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { agent, host: '127.0.0.1', port, path: MCP_PATH, method, headers, signal },
      res => {
        const { socket } = res;
        let text = '';
        res.setEncoding('utf8');
        res.on('data', chunk => {
          text += chunk;
          if (text.length > limit) res.destroy(new Error('The answer is too long'));
        });
        res.on('end', () => resolve({ status: res.statusCode, text, socket }));
        res.on('error', reject);
      },
    );
    req.on('error', reject);
    // Before anything is written: a new connection may reach another program than the proven one.
    if (only) req.on('socket', socket => socket !== only && req.destroy(new Error('Reconnected')));
    req.end(body);
  });
}

/** The connection on which the app at the port proved within waitMs that it holds the secret, or null. */
async function provenConnection(agent, { port, secret }, waitMs = PROOF_MS) {
  const challenge = newLaunchValue();
  try {
    const { status, text, socket } = await request(agent, port, {
      method: 'GET',
      headers: { [CHALLENGE_HEADER]: challenge },
      signal: AbortSignal.timeout(waitMs),
      limit: MAX_PROOF_BYTES,
    });
    if (status !== 200) return null;
    return sameValue(JSON.parse(text).proof, proofOf(secret, challenge)) ? socket : null;
  } catch {
    return null;
  }
}

/** Runs work(agent) with a single connection that ends with it. */
async function overOneConnection(work) {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  try {
    return await work(agent);
  } finally {
    agent.destroy();
  }
}

/** The secrets whose app gave no proof last time. A new launch has a new secret, so it is not in here. */
const unproven = new Set();

/** Whether the app runs. What a crash left behind delays only the first call for long. */
async function isRunning(access) {
  const waitMs = unproven.has(access.secret) ? PROOF_AGAIN_MS : PROOF_MS;
  const proven = await overOneConnection(agent => provenConnection(agent, access, waitMs));
  if (proven) unproven.delete(access.secret);
  else unproven.add(access.secret);
  return Boolean(proven);
}

/**
 * What the sign-in file in folder says: { organization } (null for none), { unknown } when it leaves
 * open whether one is open there, or { unreadable } when the file cannot be read at all.
 */
function organizationIn(folder) {
  try {
    return { organization: openOrganizationIn(folder) };
  } catch (error) {
    return error?.code ? { unreadable: true } : { unknown: true };
  }
}

/** Whether the app refuses work because nobody is signed in to it. A ping does no work. */
async function isSignedOut(access) {
  try {
    await callApp(access, { jsonrpc: '2.0', id: 0, method: 'ping' });
    return false;
  } catch (error) {
    return error.code === SIGN_IN_FIRST.code;
  }
}

/** The order in which the folders are asked: the first whose app runs gets the call. */
const rankOf = ({ unreadable, unknown, organization, signIn }) =>
  unreadable ? 3 : unknown || organization ? 2 : signIn ? 1 : 0;

/**
 * Where a call belongs now: { app } (pass it on: { secret, port }), { closed } (the name of the
 * organization that is open on this computer while no app runs), { unknown } (whether one is open
 * cannot be told, and no app runs that knows), { signIn } (this process's folder belongs to an app that
 * requires a sign-in, which does not run), or {} (this process answers).
 * ownFolder is the store this process would use, and chosen says that the user named it
 * (THREATLINT_STATE_DIR): such a separate profile stays separate from an app with no organization
 * open. An app with one open always gets the call, and so does one that requires a sign-in while nobody
 * is signed in to it: it refuses.
 */
async function findPlace({ home, ownFolder, chosen }) {
  const own = path.resolve(ownFolder);
  const folders = [...new Set([...readFolders(home), own])].map(folder => ({
    folder,
    ...organizationIn(folder),
    signIn: requiresSignIn(folder),
    access: accessIn(folder),
  }));
  folders.sort((a, b) => rankOf(b) - rankOf(a));
  for (const item of folders) {
    const { folder, signIn, access } = item;
    const separate = chosen && folder !== own && rankOf(item) < 2;
    if (access && (!separate || signIn) && (await isRunning(access)))
      if (!separate || (await isSignedOut(access))) return { app: access };
    // Not even an app there can be ruled out, so no other one gets what may be meant for it.
    if (item.unreadable) return { unknown: true };
  }
  const held = folders.find(({ unknown, organization }) => unknown || organization);
  if (held) return held.unknown ? { unknown: true } : { closed: held.organization.name };
  return requiresSignIn(own) ? { signIn: true } : {};
}

/**
 * The message with the folder of open_workspace made absolute: the AI tool means a relative one from
 * this process's folder, and the app runs in another.
 */
function withAbsoluteFolder(message) {
  const { name, arguments: input } = message.params ?? {};
  if (message.method !== 'tools/call' || name !== 'open_workspace') return message;
  if (typeof input?.repoPath !== 'string' || !input.repoPath.trim()) return message;
  const repoPath = absoluteFolder(input.repoPath);
  return { ...message, params: { ...message.params, arguments: { ...input, repoPath } } };
}

const LOST = 'Threatlint closed before it answered. Open it, check what was done, and try again.';

function parsed(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/**
 * Passes one JSON-RPC message to the app. Answers the app's message, or null for one that has none (a
 * notification). client is the name by which the app knows the AI tool (mcp-decisions-seen.cjs). Throws
 * an Error whose text is for the person when the app refused, with the app's code, or went away.
 */
function callApp(access, message, { signal, client } = {}) {
  return overOneConnection(async agent => {
    const only = await provenConnection(agent, access);
    if (!only) throw new Error(LOST);
    let answer;
    try {
      answer = await request(agent, access.port, {
        ...{ method: 'POST', only, signal, body: JSON.stringify(withAbsoluteFolder(message)) },
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          [MCP_HEADER]: access.secret,
          ...(client ? { 'Mcp-Session-Id': client } : {}),
        },
      });
    } catch {
      throw new Error(LOST);
    }
    if (answer.status === 202) return null;
    const body = parsed(answer.text);
    if (answer.status === 200 && body) return body;
    const why = typeof body?.error === 'string' ? body.error : body?.error?.message;
    throw Object.assign(new Error(why || `Threatlint answered with HTTP ${answer.status}.`), {
      code: body?.code,
    });
  });
}

module.exports = { findPlace, callApp };
