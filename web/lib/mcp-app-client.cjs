'use strict';

/**
 * The stdio MCP server's way to the running app (mcp-access.cjs has the app's side): where a call
 * belongs at this moment (findPlace), and one call to the app (callApp). A stdio server lives as long
 * as the AI tool that started it, while the app opens, closes and switches organizations, so this is
 * asked again for every call.
 */
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { LAUNCH_VALUE, SECRET_REQUIRED, newLaunchValue, sameValue } = require('./launch-secret.cjs');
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
const { FILE: SIGN_IN } = require('./shared-library/session-file.cjs');
const { absoluteFolder } = require('./workspaces.cjs');

/** How long an app may take to answer a challenge; something else on its port may never answer. */
const PROOF_MS = 5000;
/** The same for one that gave no proof before: enough for an app that works again. */
const PROOF_AGAIN_MS = 500;
const MAX_PROOF_BYTES = 1000;

/** Whether file is folder or lies in it. */
function isWithin(folder, file) {
  const relative = path.relative(folder, file);
  return !path.isAbsolute(relative) && relative.split(path.sep)[0] !== '..';
}

/** On Windows: whether real, a path without links, lies in the user's profile, where no one else writes. */
function isInProfile(real, home) {
  const { APPDATA, LOCALAPPDATA } = process.env;
  return [os.homedir(), APPDATA, LOCALAPPDATA, home].some(own => {
    try {
      return Boolean(own) && isWithin(fs.realpathSync.native(own), real);
    } catch {
      return false;
    }
  });
}

/**
 * Where a listed folder really is, or null when it is not the user's any more: one that is gone may have
 * been made again by another user of the computer, with a secret, a port and a sign-in of theirs.
 * Outside Windows, which tells node no owner, the folder and those files must be the user's, and no one
 * else's to write. The caller reads the answered path: whoever made a link could turn it elsewhere after
 * this. A folder that the user cannot look at is none that an app of theirs works in.
 */
function usersFolder(folder, home, { platform = process.platform, uid = process.getuid?.() } = {}) {
  /** others: the mode bits that let somebody else write. */
  const isOwn = (file, others) => {
    const info = fs.statSync(file, { throwIfNoEntry: false });
    return !info || (info.uid === uid && (info.mode & others) === 0);
  };
  try {
    const real = fs.realpathSync.native(folder);
    if (platform === 'win32') return isInProfile(real, home) ? real : null;
    const files = [FILES.secretFile, FILES.portFile, SIGN_IN];
    // Who may write in the folder as one of its group still cannot make a file that is the user's.
    const isTheirs = isOwn(real, 0o002) && files.every(name => isOwn(path.join(real, name), 0o022));
    return isTheirs ? real : null;
  } catch {
    return null;
  }
}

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
 * out on that connection or not at all. onConnect() is called once somebody took the connection.
 */
function request(
  agent,
  port,
  { method, headers, body, signal, only, onConnect, limit = Infinity },
) {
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
    if (onConnect) req.on('socket', socket => socket.once('connect', onConnect));
    // Before anything is written: a new connection may reach another program than the proven one.
    if (only) req.on('socket', socket => socket !== only && req.destroy(new Error('Reconnected')));
    req.end(body);
  });
}

/**
 * { socket }, the connection on which the app at the port proved within waitMs that it holds the
 * secret; { silent } when somebody took the connection and said nothing in that time, as an app does
 * that is busy; or {}: the app is not there.
 */
async function provenConnection(agent, { port, secret }, waitMs = PROOF_MS) {
  const challenge = newLaunchValue();
  const signal = AbortSignal.timeout(waitMs);
  let connected = false;
  try {
    const { status, text, socket } = await request(agent, port, {
      method: 'GET',
      headers: { [CHALLENGE_HEADER]: challenge },
      signal,
      limit: MAX_PROOF_BYTES,
      onConnect: () => (connected = true),
    });
    if (status !== 200) return {};
    return sameValue(JSON.parse(text).proof, proofOf(secret, challenge)) ? { socket } : {};
  } catch {
    return connected && signal.aborted ? { silent: true } : {};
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

/**
 * { running, silent }: whether the app proved itself, or took the connection and said nothing. What a
 * crash left behind delays only the first call for long.
 */
async function stateOf(access) {
  const waitMs = unproven.has(access.secret) ? PROOF_AGAIN_MS : PROOF_MS;
  const { socket, silent = false } = await overOneConnection(agent =>
    provenConnection(agent, access, waitMs),
  );
  if (socket) unproven.delete(access.secret);
  else unproven.add(access.secret);
  return { running: Boolean(socket), silent };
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
 * cannot be told, and no app runs that knows, or the app there does not answer in time), { signIn }
 * (this process's folder belongs to an app that requires a sign-in, which does not run), or {} (this
 * process answers).
 * ownFolder is the store this process would use, and chosen says that the user named it
 * (THREATLINT_STATE_DIR): such a separate profile stays separate from an app with no organization
 * open, whatever a folder says whose app is closed. An app with one open always gets the call, and so
 * does one that requires a sign-in while nobody is signed in to it: it refuses.
 */
async function findPlace({ home, ownFolder, chosen }) {
  const own = path.resolve(ownFolder);
  // The user names their own folder; a listed one must still be theirs.
  const listed = readFolders(home).map(folder =>
    folder === own ? own : usersFolder(folder, home),
  );
  const folders = [...new Set([...listed.filter(Boolean), own])].map(folder => ({
    folder,
    ...organizationIn(folder),
    signIn: requiresSignIn(folder),
    access: accessIn(folder),
  }));
  folders.sort((a, b) => rankOf(b) - rankOf(a));
  const held = folders.filter(({ unknown, organization }) => unknown || organization);
  /** An app of another profile runs, with no organization open. */
  let hasNone = false;
  for (const item of folders) {
    const { folder, signIn, access } = item;
    const separate = chosen && folder !== own && rankOf(item) < 2;
    if (access && (!separate || signIn || held.length)) {
      const { running, silent } = await stateOf(access);
      if (running && (!separate || (signIn && (await isSignedOut(access))))) return { app: access };
      hasNone ||= running;
      // It may only be busy, and then two processes would work on its folder.
      if (silent && !separate) return { unknown: true };
    }
    // Not even an app there can be ruled out, so no other one gets what may be meant for it.
    if (item.unreadable) return { unknown: true };
  }
  const open = held.find(({ folder }) => folder === own || !hasNone);
  if (open) return open.unknown ? { unknown: true } : { closed: open.organization.name };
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
    const { socket: only } = await provenConnection(agent, access);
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
    // It closed since the proof: its server still listens, and takes no call any more.
    if (body?.code === SECRET_REQUIRED.code) throw new Error(LOST);
    const why = typeof body?.error === 'string' ? body.error : body?.error?.message;
    throw Object.assign(new Error(why || `Threatlint answered with HTTP ${answer.status}.`), {
      code: body?.code,
    });
  });
}

module.exports = { findPlace, callApp, usersFolder };
