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
const { readRegularFile } = require('./regular-file.cjs');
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

/** The mode bits that let everybody write, let somebody else write, and let them do anything. */
const EVERYBODY_WRITES = 0o002;
const OTHERS_WRITE = 0o022;
const OTHERS = 0o077;
/** Whether it is uid's, and its mode holds none of the bits. The mode of a link itself says nothing. */
const isOwnedBy = (uid, info, bits) =>
  info.uid === uid && (info.isSymbolicLink() || (info.mode & bits) === 0);
/** Thrown for a file that somebody else may have made or changed. */
const NOT_THE_USERS = new Error("The file is not the user's");

/**
 * Where a listed folder really is, or null when it is not the user's any more: one that is gone may have
 * been made again by another user of the computer, with a secret, a port and a sign-in of theirs.
 * Outside Windows, which tells node no owner, it must be the user's. The caller reads the answered path:
 * whoever made a link could turn it elsewhere after this. A folder that the user cannot look at is none
 * that an app of theirs works in.
 */
function usersFolder(folder, home, { platform, uid }) {
  try {
    const real = fs.realpathSync.native(folder);
    if (platform === 'win32') return isInProfile(real, home) ? real : null;
    fs.accessSync(real, fs.constants.X_OK);
    return isOwnedBy(uid, fs.statSync(real), EVERYBODY_WRITES) ? real : null;
  } catch {
    return null;
  }
}

/** { secret, port } of an app, running or crashed, from the text of its two files, or null. */
function accessOf(secret, port) {
  if (!LAUNCH_VALUE.test(secret) || !/^[1-9]\d{0,4}$/.test(port) || port > 65535) return null;
  return { secret, port: Number(port) };
}

/**
 * What the sign-in file says: { organization } (null for none), { unknown } when it leaves open whether
 * one is open, or { unreadable } when the file cannot be read at all. A link is not followed, so it
 * is one that cannot be read.
 */
function organizationOf({ text = null, error }) {
  if (error && error.code !== 'ENOENT' && error.code !== 'ENOTDIR') return { unreadable: true };
  try {
    return { organization: openOrganizationIn(text) };
  } catch {
    return { unknown: true };
  }
}

/**
 * { folder, access, signIn } and what organizationOf() says, as the files in folder have it. With uid,
 * null when one of them is not that user's: each is checked as the opened file that is then read.
 * One of the folder's group may put any file of the user's at these names, also one of an earlier
 * launch, but cannot make one. So the secret must be one that nobody else could read: then only the
 * user's app can prove that it holds it, and only for the port it listens on (proofOf), whatever port
 * the other file names. An old port or sign-in file can still keep a call from the app, as taking the
 * files away does. Leaving out a folder that the group may write in would do the same, so it counts.
 */
function readFolder(folder, uid) {
  const read = (name, bits) => {
    try {
      const text = readRegularFile(path.join(folder, name), info => {
        if (uid !== undefined && !isOwnedBy(uid, info, bits)) throw NOT_THE_USERS;
      });
      return { text };
    } catch (error) {
      if (error === NOT_THE_USERS) throw error;
      return { error };
    }
  };
  try {
    const organization = organizationOf(read(SIGN_IN, OTHERS_WRITE));
    const signIn = requiresSignIn(folder);
    const secret = read(FILES.secretFile, OTHERS);
    const port = read(FILES.portFile, OTHERS_WRITE);
    return { folder, ...organization, signIn, access: accessOf(secret.text, port.text) };
  } catch (error) {
    if (error === NOT_THE_USERS) return null;
    throw error;
  }
}

/** readFolder() of a listed folder, or null when the folder or one of those files is not the user's. */
function listedFolder(
  folder,
  home,
  { platform = process.platform, uid = process.getuid?.() } = {},
) {
  const real = usersFolder(folder, home, { platform, uid });
  return real && readFolder(real, platform === 'win32' ? undefined : uid);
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
 * { socket }, the connection on which the app proved within waitMs that it holds the secret and listens
 * on this port; { silent } when somebody took the connection and said nothing in that time, as an app does
 * that is busy; or {}: the app is not there.
 */
async function provenConnection(agent, access, waitMs = PROOF_MS) {
  const challenge = newLaunchValue();
  const signal = AbortSignal.timeout(waitMs);
  let connected = false;
  try {
    const { status, text, socket } = await request(agent, access.port, {
      method: 'GET',
      headers: { [CHALLENGE_HEADER]: challenge },
      signal,
      limit: MAX_PROOF_BYTES,
      onConnect: () => (connected = true),
    });
    if (status !== 200) return {};
    return sameValue(JSON.parse(text).proof, proofOf(access, challenge)) ? { socket } : {};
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
  const folders = [];
  for (const named of [...readFolders(home), own]) {
    // The user names their own folder; a listed one must still be theirs.
    const found = named === own ? readFolder(own) : listedFolder(named, home);
    if (found && !folders.some(({ folder }) => folder === found.folder)) folders.push(found);
  }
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

module.exports = { findPlace, callApp, listedFolder };
