'use strict';

/**
 * How a stdio MCP server (scripts/mcp.cjs) reaches the app that runs for the same user, so that an AI
 * tool works in the open organization with the person's role: the app is the desktop app or
 * `npm start`; the web gateway and its workers never call open().
 *
 * The app side. open() makes a secret for this launch and writes it, with the port, to
 * <store>/mcp-secret and <store>/mcp-port, which only the user can read; close() removes both. On
 * Windows, for a store outside the user's profile, they are in a folder of the profile
 * (private-folder.cjs secretFolder). The secret opens POST /api/mcp and nothing else (launch-secret.cjs asks opens()), and it is not the
 * launch secret. The desktop and `npm start` have different stores, so <home>/workbench-folders.json
 * (home: $THREATLINT_HOME or ~/.threatlint) lists the stores an app has used, the latest first. That
 * list stays when the app closes: a store also says whether an organization is open there
 * (shared-library/open-organization.cjs) and, in <store>/mcp-sign-in, whether its app requires a
 * sign-in. Nobody is signed in to a stdio server, so it never opens such a store itself. And
 * <store>/mcp-app names the last launch that used it: a stdio server that had the store open before
 * then opens it anew (lib/mcp-stdio.cjs).
 *
 * A crash leaves both files behind, and another program may then listen on that port. So the stdio
 * server first sends a random challenge (GET /api/mcp), and only an app that holds the secret can
 * answer it (proofOf). The secret itself goes out after that proof only (mcp-app-client.cjs).
 * Anybody on the computer may send the app a challenge, so a program on another port could pass one on
 * and hand back the app's answer. The proof is therefore for one port: the app names the one it listens
 * on, and the stdio server expects the one it dialled. Both use 127.0.0.1 only. The proof says nothing
 * else, not even whether somebody is signed in: the call's own answer does.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { writeFileAtomic } = require('./atomic-file.cjs');
const {
  LAUNCH_VALUE,
  newLaunchValue,
  removeSecretAndPort,
  sameValue,
  writeSecretAndPort,
} = require('./launch-secret.cjs');
const { secretFolder } = require('./private-folder.cjs');

const MCP_PATH = '/api/mcp';
const MCP_HEADER = 'x-threatlint-mcp';
const CHALLENGE_HEADER = 'x-threatlint-mcp-challenge';
const FILES = Object.freeze({ secretFile: 'mcp-secret', portFile: 'mcp-port' });
const SIGN_IN_FILE = 'mcp-sign-in';
const APP_FILE = 'mcp-app';
const FOLDERS_FILE = 'workbench-folders.json';
const MAX_FOLDERS = 10;

/** The store of `npm start` and of a stdio server that answers calls itself. */
function workbenchFolder() {
  return process.env.THREATLINT_STATE_DIR || path.join(os.homedir(), '.threatlint', 'workbench');
}

/** Whether the app that keeps its data in folder requires a sign-in, running or not. */
const requiresSignIn = folder => fs.existsSync(path.join(folder, SIGN_IN_FILE));

/** Which launch of an app used folder last, as a random name that is no secret; '' for none. */
function lastLaunch(folder) {
  try {
    return fs.readFileSync(path.join(folder, APP_FILE), 'utf8');
  } catch {
    return '';
  }
}

/** What proves that the app listening on port holds the secret, without saying the secret. */
function proofOf({ secret, port }, challenge) {
  return crypto
    .createHmac('sha256', secret)
    .update(`threatlint-mcp-app:${port}:${challenge}`)
    .digest('base64url');
}

/** The stores in <home>/workbench-folders.json, the latest first; [] for a missing or damaged file. */
function readFolders(home) {
  let folders;
  try {
    folders = JSON.parse(fs.readFileSync(path.join(home, FOLDERS_FILE), 'utf8'));
  } catch {
    return [];
  }
  if (!Array.isArray(folders)) return [];
  return folders
    .filter(folder => typeof folder === 'string' && path.isAbsolute(folder))
    .slice(0, MAX_FOLDERS);
}

function rememberFolder(home, folder) {
  const known = readFolders(home);
  if (known[0] === folder) return;
  const folders = [folder, ...known.filter(item => item !== folder)].slice(0, MAX_FOLDERS);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  writeFileAtomic(path.join(home, FOLDERS_FILE), `${JSON.stringify(folders, null, 2)}\n`);
}

function createMcpAccess() {
  /**
   * { folder, secret, port } while this app takes calls of a stdio MCP server, else null. The secret and
   * the port are in folder.
   */
  let opened = null;

  const header = (req, name) => (typeof req.headers?.[name] === 'string' ? req.headers[name] : '');

  return {
    /**
     * Lets the user's stdio MCP servers in: this Workbench listens on port and keeps its data there.
     * signIn: it requires a sign-in, which the store says from then on. Throws when no folder is private
     * enough for the secret: the store then says who used it last all the same, and no call is let in.
     */
    open({ directory, home, port, signIn = false }) {
      const store = path.resolve(directory);
      const mark = (name, text) => writeFileAtomic(path.join(store, name), `${text}\n`);
      mark(APP_FILE, crypto.randomUUID());
      if (signIn) mark(SIGN_IN_FILE, 'required');
      const folder = secretFolder(store);
      if (!folder) throw new Error('No folder is private');
      opened = { folder, secret: newLaunchValue(), port };
      writeSecretAndPort(folder, FILES, opened);
      rememberFolder(home, store);
    },
    /** Synchronous, for process exit; never throws. */
    close() {
      if (opened) removeSecretAndPort(opened.folder, FILES, opened);
      opened = null;
    },
    /**
     * Whether a request without the launch secret may pass: a call with this secret, or a challenge.
     * The path is compared as it was sent, so no other spelling of it, and no other path, passes.
     */
    opens(req) {
      if (!opened || req.url !== MCP_PATH) return false;
      if (req.method === 'POST') return sameValue(header(req, MCP_HEADER), opened.secret);
      return req.method === 'GET' && LAUNCH_VALUE.test(header(req, CHALLENGE_HEADER));
    },
    /** GET /api/mcp: answers a challenge; without one the route answers as it always did. */
    prove(req, res, next) {
      const challenge = header(req, CHALLENGE_HEADER);
      if (!opened || !LAUNCH_VALUE.test(challenge)) return next();
      return res.json({ proof: proofOf(opened, challenge) });
    },
  };
}

module.exports = {
  createMcpAccess,
  proofOf,
  readFolders,
  requiresSignIn,
  lastLaunch,
  workbenchFolder,
  MCP_PATH,
  MCP_HEADER,
  CHALLENGE_HEADER,
  FILES,
  SIGN_IN_FILE,
  APP_FILE,
  FOLDERS_FILE,
};
