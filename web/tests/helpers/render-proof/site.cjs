'use strict';

/**
 * The rendering proof's static site: the files of one revision of web/public and the answer to each
 * request the page makes, in the order the real servers route them. No server runs: the browser's
 * requests are answered through Playwright routing (see run.cjs), and every answer comes from here.
 *
 * readRevision reads a revision once, before the browser starts: from a folder (no process at all)
 * or from a commit with three git processes (rev-parse, ls-tree, then one cat-file --batch for
 * every blob).
 * A revision that cannot be read is an error that says so; the proof never falls back to another.
 *
 * createSite routes one profile:
 * - local: the Workbench server (server.js): /vendor/marked.js and /vendor/purify.js, a static file,
 *   then /api/* from the fixtures or 404 'Unknown API route', then index.html for any other GET
 *   (including /auth/session, which is how web-profile.js tells the local server apart);
 * - hosted: the gateway in front of a signed-in profile: /auth/* from the fixtures, the gateway's
 *   own files (login page, auth0-client.js, the Auth0 SDK), then the Workbench routes as above;
 * - login: the gateway without a session: '/', /login and /c/:slug answer login.html.
 * Each profile is served with its server's Content-Security-Policy. A request for another origin is
 * aborted and recorded as foreign; an /api request without a fixture is recorded as unrouted; a
 * script or stylesheet the revision does not have is answered with index.html, as server.js does
 * (the browser refuses it under nosniff), and recorded as missing.
 */

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { parseMarkup } = require('./markup.cjs');

const WEB = path.resolve(__dirname, '..', '..', '..');
const ORIGIN = 'http://workbench.render-proof.test';
const TENANT = 'tenant.render-proof.test';

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.mp4': 'video/mp4',
  '.json': 'application/json; charset=utf-8',
};

/** The vendored scripts both servers send from node_modules, by URL path. */
const VENDOR = Object.freeze({
  '/vendor/marked.js': 'node_modules/marked/lib/marked.umd.js',
  '/vendor/purify.js': 'node_modules/dompurify/dist/purify.min.js',
  '/vendor/auth0-spa-js.js': 'node_modules/@auth0/auth0-spa-js/dist/auth0-spa-js.production.js',
});

/** The gateway's own sign-in files (lib/gateway/account-routes.cjs), by URL path. */
const GATEWAY_FILES = Object.freeze({
  '/login': 'login.html',
  '/login.html': 'login.html',
  '/login.js': 'login.js',
  '/auth0-client.js': 'auth0-client.js',
  '/login.css': 'login.css',
  '/mark.svg': 'mark.svg',
});

/** The two revisions the proof reads, and the option that replaces each with a folder. */
const SIDES = Object.freeze({ baseline: '--base-dir', head: '--head-dir' });

/** A revision that cannot be read; side ('baseline' or 'head') names which one in the message. */
class RevisionUnreadable extends Error {
  constructor(what, reason, side = 'baseline') {
    super(`The ${side} ${what} cannot be read: ${reason}`);
    this.name = 'RevisionUnreadable';
    this.side = side;
  }
}

function filesFromFolder(folder, side) {
  const root = path.resolve(folder);
  let stat;
  try {
    stat = fs.statSync(root);
  } catch (error) {
    throw new RevisionUnreadable(`folder ${root}`, error.code || error.message, side);
  }
  if (!stat.isDirectory()) {
    throw new RevisionUnreadable(`folder ${root}`, 'it is not a folder', side);
  }
  if (!fs.existsSync(path.join(root, 'index.html'))) {
    throw new RevisionUnreadable(
      `folder ${root}`,
      'it has no index.html (pass a web/public folder)',
      side,
    );
  }
  const files = new Map();
  (function walk(directory, prefix) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      const full = path.join(directory, entry.name);
      // Links are not followed: a revision is the files in the folder itself.
      if (entry.isDirectory()) walk(full, relative);
      else if (entry.isFile()) files.set(relative, fs.readFileSync(full));
    }
  })(root, '');
  return files;
}

// web/scripts/format-proof.cjs has its own git(): not shared on purpose. This one returns bytes
// (blobs are images and fonts as well as text), pipes stdin for cat-file --batch and needs a larger
// buffer; that one reads text with stdin closed. Each is one execFileSync call whose options differ
// in every field, so a shared module would add a dependency between a CI tool and the test helpers
// without removing any logic.
function git(root, args, input) {
  return execFileSync('git', ['-C', root, ...args], {
    input,
    maxBuffer: 512 * 1024 * 1024,
    stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
}

/** Parses git cat-file --batch output: '<id> blob <size>\n<bytes>\n' per object. */
function parseBatch(output, ids) {
  const blobs = new Map();
  let at = 0;
  for (const id of ids) {
    const end = output.indexOf(0x0a, at);
    const [answered, type, size] = output.subarray(at, end).toString('latin1').split(' ');
    if (answered !== id || type !== 'blob') {
      throw new Error(`git cat-file answered '${answered} ${type}' for ${id}`);
    }
    const start = end + 1;
    blobs.set(id, output.subarray(start, start + Number(size)));
    at = start + Number(size) + 1;
  }
  return blobs;
}

// The guard gives every git it allows no global configuration (git-policy.cjs), so a checkout that
// needs a safe.directory from the developer's global configuration cannot be read by the proof.
const OWNERSHIP = /dubious ownership|safe\.directory/i;
const OWNERSHIP_REASON =
  'git refuses this checkout because of who owns it (safe.directory): the proof runs git without ' +
  'your global git configuration, so a safe.directory set there does not apply here. Pass ' +
  '--base-dir and --head-dir with folders holding each revision of web/public instead';

/** Runs one git read for rev; an ownership refusal becomes a RevisionUnreadable that says why. */
function readWithGit(gitRead, root, rev, side, args, input) {
  try {
    return gitRead(root, args, input);
  } catch (error) {
    if (OWNERSHIP.test(`${error.stderr ?? ''}\n${error.message}`)) {
      throw new RevisionUnreadable(`commit '${rev}'`, OWNERSHIP_REASON, side);
    }
    throw error;
  }
}

function filesFromCommit(root, rev, gitRead, side) {
  const read = (args, input) => readWithGit(gitRead, root, rev, side, args, input);
  let commit;
  try {
    commit = read(['rev-parse', '--verify', '--quiet', `${rev}^{commit}`])
      .toString()
      .trim();
  } catch (error) {
    if (error instanceof RevisionUnreadable) throw error;
    throw new RevisionUnreadable(
      `commit '${rev}'`,
      'git does not have it here (a shallow checkout has no history: fetch it, or pass ' +
        `${SIDES[side]})`,
      side,
    );
  }
  const listing = read(['ls-tree', '-r', '-z', '--full-tree', commit, '--', 'web/public'])
    .toString('utf8')
    .split('\0')
    .filter(Boolean)
    .map(line => {
      const [meta, file] = line.split('\t');
      const [mode, type, id] = meta.split(' ');
      return { mode, type, id, file: file.slice('web/public/'.length) };
    })
    .filter(entry => entry.type === 'blob' && entry.mode !== '120000');
  if (!listing.some(entry => entry.file === 'index.html')) {
    throw new RevisionUnreadable(`commit '${rev}'`, 'it has no web/public/index.html', side);
  }
  const ids = listing.map(entry => entry.id);
  const blobs = parseBatch(read(['cat-file', '--batch'], `${ids.join('\n')}\n`), ids);
  return new Map(listing.map(entry => [entry.file, blobs.get(entry.id)]));
}

/**
 * One revision of web/public: { label, files: Map<relative path, Buffer> }. Exactly one of folder
 * or rev; root is the repository for rev, and git(root, args, input) -> Buffer is a seam for tests.
 * side ('baseline' or 'head') is the revision being read, named by any error.
 */
function readRevision({
  folder,
  rev,
  root = path.resolve(WEB, '..'),
  git: gitRead = git,
  side = 'baseline',
} = {}) {
  if ((folder === undefined) === (rev === undefined)) {
    throw new TypeError('readRevision needs exactly one of folder or rev');
  }
  if (!Object.hasOwn(SIDES, side))
    throw new TypeError("readRevision's side is 'baseline' or 'head'");
  if (folder !== undefined) {
    return { label: path.resolve(folder), files: filesFromFolder(folder, side) };
  }
  return { label: rev, files: filesFromCommit(root, rev, gitRead, side) };
}

/** The vendored scripts from this checkout's node_modules (the same for both revisions). */
function readVendor(web = WEB) {
  return new Map(
    Object.entries(VENDOR).map(([url, file]) => [url, fs.readFileSync(path.join(web, file))]),
  );
}

function typeOf(file) {
  return TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream';
}

function json(status, value, extra = {}) {
  return {
    status,
    headers: { 'content-type': TYPES['.json'], ...extra },
    body: Buffer.from(JSON.stringify(value)),
  };
}

const PROFILES = new Set(['local', 'hosted', 'login']);

// A GET for one of these that no file answers is a script or stylesheet the page cannot load.
const LOADED = new Set(['.js', '.mjs', '.css']);

/**
 * createSite({ files, vendor, fixtures, profile, csp }) -> { answer, foreign, unrouted, missing }.
 * fixtures: { api: { 'GET /api/x': value | { $status, body } }, auth: { ...same for /auth } }.
 * answer({ method, url }) returns { status, headers, body } or { abort: reason }.
 */
function createSite({ files, vendor, fixtures, profile = 'local', csp }) {
  if (!PROFILES.has(profile)) throw new TypeError(`unknown profile '${profile}'`);
  if (typeof csp !== 'string' || !csp) throw new TypeError('createSite needs the profile CSP');
  const foreign = [];
  const unrouted = [];
  const missingFiles = [];
  const security = {
    'content-security-policy': csp,
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
  };

  function file(relative) {
    const body = files.get(relative);
    if (!body) return null;
    return { status: 200, headers: { ...security, 'content-type': typeOf(relative) }, body };
  }

  function fixture(table, key) {
    if (!table || !Object.hasOwn(table, key)) return null;
    const value = table[key];
    const answer =
      value && typeof value === 'object' && Object.hasOwn(value, '$status')
        ? json(value.$status, value.body ?? {})
        : json(200, value);
    answer.headers = { ...security, ...answer.headers, 'cache-control': 'no-store' };
    return answer;
  }

  function workbench(method, pathname) {
    if (
      method === 'GET' &&
      Object.hasOwn(VENDOR, pathname) &&
      pathname !== '/vendor/auth0-spa-js.js'
    ) {
      return {
        status: 200,
        headers: { ...security, 'content-type': TYPES['.js'] },
        body: vendor.get(pathname),
      };
    }
    if (method === 'GET' && pathname !== '/') {
      const found = file(decodeURIComponent(pathname.slice(1)));
      if (found) return found;
    }
    if (pathname === '/api' || pathname.startsWith('/api/')) {
      const key = `${method} ${pathname}`;
      const answered = fixture(fixtures.api, key);
      if (answered) return answered;
      unrouted.push(key);
      const missing = json(404, { error: 'Unknown API route' });
      missing.headers = { ...security, ...missing.headers };
      return missing;
    }
    if (method === 'GET') {
      if (LOADED.has(path.extname(pathname).toLowerCase())) {
        missingFiles.push(`${method} ${pathname}`);
      }
      return file('index.html');
    }
    return {
      status: 404,
      headers: { ...security, 'content-type': 'text/html' },
      body: Buffer.from(''),
    };
  }

  function gateway(method, pathname) {
    if (pathname === '/auth' || pathname.startsWith('/auth/')) {
      const answered = fixture(fixtures.auth, `${method} ${pathname}`);
      if (answered) return answered;
      unrouted.push(`${method} ${pathname}`);
      const missing = json(404, { error: 'Unknown account route' });
      missing.headers = { ...security, ...missing.headers };
      return missing;
    }
    if (method === 'GET' && pathname === '/vendor/auth0-spa-js.js') {
      return {
        status: 200,
        headers: { ...security, 'content-type': TYPES['.js'] },
        body: vendor.get(pathname),
      };
    }
    if (method === 'GET' && Object.hasOwn(GATEWAY_FILES, pathname))
      return file(GATEWAY_FILES[pathname]);
    const signedOut = profile === 'login';
    if (
      signedOut &&
      method === 'GET' &&
      (pathname === '/' || /^\/c\/[^/]+(\/(login)?)?$/.test(pathname))
    ) {
      return file('login.html');
    }
    return null;
  }

  function answer({ method = 'GET', url }) {
    const target = new URL(url);
    if (target.origin !== ORIGIN) {
      foreign.push(`${method} ${target.origin}${target.pathname}`);
      return { abort: 'blockedbyclient' };
    }
    const pathname = target.pathname;
    if (profile !== 'local') {
      const answered = gateway(method, pathname);
      if (answered) return answered;
    }
    return workbench(method, pathname);
  }

  return {
    answer,
    get foreign() {
      return [...foreign];
    },
    get unrouted() {
      return [...unrouted];
    },
    get missing() {
      return [...missingFiles];
    },
  };
}

const EMBEDS = new Set(['script', 'iframe', 'object', 'embed', 'frame']);
// Their content never becomes elements of the page: a template's is inert, and noscript's is text
// while scripts run.
const INERT = new Set(['template', 'noscript']);

/**
 * The script, iframe, object, embed and frame elements a page's own HTML declares, one
 * 'tag source' key per element (source: src, or data for object, as getAttribute reads it, with
 * character references decoded; empty when there is none), in the form capture.injections()
 * compares with what the rendered page holds. The page is read as a tree with markup.cjs
 * parseMarkup, so tag text inside an attribute value, a script or a comment is not an element,
 * and nothing inside template or noscript is declared. Markup parseMarkup would have to repair
 * throws, naming the line.
 */
function embedsOf(html) {
  const keys = [];
  (function visit(node) {
    for (const child of node.children) {
      if (child.type !== 'element' || INERT.has(child.name)) continue;
      if (EMBEDS.has(child.name)) {
        const wanted = child.name === 'object' ? 'data' : 'src';
        const value = child.attributes.find(([name]) => name === wanted);
        keys.push(`${child.name} ${value ? value[1] : ''}`);
      }
      visit(child);
    }
  })(parseMarkup(String(html)));
  return keys;
}

/**
 * The Workbench CSP, read through lib/http.cjs's own middleware with a stand-in request, so the
 * proof serves exactly what the local server sends (the constant is not exported).
 */
function workbenchCsp() {
  const { securityHeaders } = require(path.join(WEB, 'lib', 'http.cjs'));
  const headers = {};
  const server = { address: () => ({ port: 8080 }) };
  const req = { headers: { host: '127.0.0.1:8080' }, path: '/' };
  const res = {
    setHeader: (name, value) => (headers[name.toLowerCase()] = value),
    status: () => ({ json: () => {} }),
  };
  securityHeaders(server)(req, res, () => {});
  if (!headers['content-security-policy']) {
    throw new Error('lib/http.cjs securityHeaders set no Content-Security-Policy');
  }
  return headers['content-security-policy'];
}

/**
 * The gateway CSP, read from web-server.cjs's source with the stand-in tenant: createWebApp builds
 * it inside the function, and starting the gateway is out of bounds for this proof. Fails loudly
 * when the template moves.
 */
function gatewayCsp(source = fs.readFileSync(path.join(WEB, 'web-server.cjs'), 'utf8')) {
  const match = /const csp = `(default-src [^`]*)`;/.exec(source);
  if (!match) throw new Error('web-server.cjs no longer builds its CSP as `const csp = `...``');
  const csp = match[1].replaceAll('${tenantOrigin}', `https://${TENANT}`);
  if (csp.includes('${')) throw new Error(`the gateway CSP names another value: ${csp}`);
  return csp;
}

module.exports = {
  ORIGIN,
  TENANT,
  VENDOR,
  RevisionUnreadable,
  readRevision,
  readVendor,
  createSite,
  embedsOf,
  workbenchCsp,
  gatewayCsp,
};
