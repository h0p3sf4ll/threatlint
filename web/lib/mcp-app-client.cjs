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
const { secretFolder } = require('./private-folder.cjs');
const { readRegularFile } = require('./regular-file.cjs');
const { openOrganizationIn } = require('./shared-library/open-organization.cjs');
const { FILE: SIGN_IN } = require('./shared-library/session-file.cjs');
const { absoluteFolder } = require('./workspaces.cjs');

/** How long an app may take to answer a challenge; something else on its port may never answer. */
const PROOF_MS = 5000;
/** The same for one that gave no proof before: enough for an app that works again. */
const PROOF_AGAIN_MS = 500;
const MAX_PROOF_BYTES = 1000;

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
 * been made again by another user of the computer, with a secret, a port and a sign-in of theirs. The
 * caller reads the answered path: whoever made a link could turn it elsewhere after this. A folder that
 * the user cannot look at is none that an app of theirs works in. uid: whose it must be, undefined on
 * Windows, which tells node no owner.
 */
function usersFolder(folder, uid) {
  try {
    const real = fs.realpathSync.native(folder);
    if (uid === undefined) return real;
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
 * { text } of a file in folder, or { error } when it cannot be read. With uid, throws NOT_THE_USERS for one
 * that is not that user's or whose mode holds one of bits: it is checked as the opened file that is then read.
 */
function readFrom(folder, name, bits, uid) {
  try {
    const text = readRegularFile(path.join(folder, name), info => {
      if (uid !== undefined && !isOwnedBy(uid, info, bits)) throw NOT_THE_USERS;
    });
    return { text };
  } catch (error) {
    if (error === NOT_THE_USERS) throw error;
    return { error };
  }
}

/** The access that the files in folder give, or null; folder is null when no app could write them. */
function accessIn(folder, uid) {
  if (!folder) return null;
  const secret = readFrom(folder, FILES.secretFile, OTHERS, uid);
  const port = readFrom(folder, FILES.portFile, OTHERS_WRITE, uid);
  return accessOf(secret.text, port.text);
}

/**
 * { folder, access, signIn } and what organizationOf() says, as the files in folder have it, with the
 * secret and the port from secrets (secretFolder). With uid, null when one of them is not that user's.
 * One of the folder's group may put any file of the user's at these names, also one of an earlier
 * launch, but cannot make one. So the secret must be one that nobody else could read: then only the
 * user's app can prove that it holds it, and only for the port it listens on (proofOf), whatever port
 * the other file names. An old port or sign-in file can still keep a call from the app, as taking the
 * files away does. Leaving out a folder that the group may write in would do the same, so it counts.
 */
function readFolder(folder, secrets, uid) {
  try {
    const organization = organizationOf(readFrom(folder, SIGN_IN, OTHERS_WRITE, uid));
    const signIn = requiresSignIn(folder);
    return { folder, ...organization, signIn, access: accessIn(secrets, uid) };
  } catch (error) {
    if (error === NOT_THE_USERS) return null;
    throw error;
  }
}

/**
 * readFolder() of a listed folder, or null when the folder or one of those files is not the user's.
 *
 * On Windows another account may often change a folder outside the user's profile, but not the secret and
 * the port of its app, which are in the profile. So that app is found, and nothing is read from the folder
 * itself: a sign-in file there could keep calls from the user's apps, or say any name to the AI tool.
 * isOutside then says that only its app knows whether an organization is open there.
 */
function listedFolder(folder, { platform = process.platform, uid = process.getuid?.() } = {}) {
  if (platform !== 'win32') {
    const real = usersFolder(folder, uid);
    return real && readFolder(real, real, uid);
  }
  const secrets = secretFolder(folder, { platform });
  if (secrets !== folder) {
    const access = accessIn(secrets);
    return access && { folder, isOutside: true, organization: null, signIn: false, access };
  }
  const real = usersFolder(folder);
  return real && readFolder(real, real);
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
 * does one that requires a sign-in while nobody is signed in to it: it refuses. An app whose folder is
 * outside the user's profile on Windows (isOutside) is not asked for such a profile: what is open in it
 * is not known here.
 */
async function findPlace({ home, ownFolder, chosen }) {
  const own = path.resolve(ownFolder);
  const folders = [];
  for (const named of [...readFolders(home), own]) {
    // The user names their own folder; a listed one must still be theirs.
    const found = named === own ? readFolder(own, secretFolder(own)) : listedFolder(named);
    if (found && !folders.some(({ folder }) => folder === found.folder)) folders.push(found);
  }
  folders.sort((a, b) => rankOf(b) - rankOf(a));
  const held = folders.filter(({ unknown, organization }) => unknown || organization);
  /** An app of another profile runs, with no organization open. */
  let hasNone = false;
  for (const item of folders) {
    const { folder, isOutside, signIn, access } = item;
    const separate = chosen && folder !== own && rankOf(item) < 2;
    if (access && (!separate || signIn || (held.length && !isOutside))) {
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
