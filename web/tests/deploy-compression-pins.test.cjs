'use strict';

/**
 * Pins for compression in front of the app (deploy/nginx/threatlint-web.conf), on the Workbench side.
 *
 * 1. fixtures/deploy/static-content-types.json lists every file the Workbench page (index.html) and the
 *    sign-in page (login.html) load, with the Content-Type the server answers. The Python scenarios in
 *    tests/test_tooling_misc_invariants.py read it to prove that every static text type is in nginx's
 *    gzip_types; these scenarios prove the fixture matches the pages and the live answers.
 * 2. nginx compresses every text/html response once gzip is on. That is safe from BREACH only while no
 *    HTML response carries a secret (a token, a session or CSRF value) next to text the requester
 *    controls. The inventory below lists every place the gateway or the Workbench can produce a response
 *    body that could be HTML, and why each one is safe; a new one fails here until it is classified.
 *    The scan reads web-server.cjs, server.js and every file under web/lib, and sees .send, .sendFile,
 *    .redirect, .download, .render, .format, .end, .write, .writeHead, .type, .contentType and
 *    .attachment calls, a Content-Type set by name with .setHeader, .set, .header or .append,
 *    express.static and the text text/html. It does not list .json or .jsonp bodies: they are
 *    application/json unless a call before them set another type, and that call is listed.
 *    It skips every matched call made directly on socket, ws, client, webContents, stdin, decoder,
 *    request, req, upstream or onePager, and on require('.../one-pager.cjs'), whatever the method
 *    (.send, .end, .type, .writeHead and the rest), because those are not HTTP responses: raw
 *    sockets and WebSockets, outgoing requests and clients, a child's stdin, a text decoder, an
 *    Electron window and the PDF renderer. It counts how often each line stands in its file, so a
 *    second identical call fails too.
 *    What it still cannot see: a body piped or streamed into a response (the gateway's worker relay
 *    pipes the worker's answer; the worker runs server.js, whose calls are listed); a Content-Type
 *    given only in a headers object (res.set({...})) or under a computed header name; a response
 *    reached under one of the skipped names (so client.send(html) or webContents.send(html) is not
 *    reported), through a computed method (res[name]()) or a destructured one; Express's and its
 *    middleware's own answers (the escaped "Cannot GET" page, serve-static's redirects) and any
 *    code under node_modules; and files outside the three places above (profile-worker.cjs only
 *    starts server.js; web/desktop is not behind nginx).
 *
 * The Workbench runs in the shared harness (offline integrations, a private home) and the gateway with
 * a refused identity provider and a fake worker pool, both on loopback. No browser, scanner or network.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { createWebApp } = require('../web-server.cjs');

const WEB = path.join(__dirname, '..');
const PUBLIC = path.join(WEB, 'public');
const FIXTURE = path.join(__dirname, 'fixtures', 'deploy', 'static-content-types.json');
const TYPES = JSON.parse(fs.readFileSync(FIXTURE, 'utf8'));
const ORIGIN = 'http://127.0.0.1:3000';
const ACME = { slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' };
// Every same-origin file a page names in a <link>, <script> or <img> tag.
const ASSET = /<(?:link|script|img)\b[^>]*?\b(?:href|src)="(\/[^"#?]*)"/gs;

/** The page's own URL, then each file it names, in document order and once each. */
function pageUrls(file, pageUrl) {
  const html = fs.readFileSync(path.join(PUBLIC, file), 'utf8');
  return [...new Set([pageUrl, ...[...html.matchAll(ASSET)].map(match => match[1])])];
}

function get(port, route, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.get(
      {
        host: '127.0.0.1',
        port,
        path: route,
        headers: { Host: new URL(ORIGIN).host, Accept: 'text/html', ...headers },
      },
      response => {
        const chunks = [];
        response.on('data', chunk => chunks.push(chunk));
        response.once('end', () =>
          resolve({
            status: response.statusCode,
            headers: response.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    request.on('error', reject);
  });
}

/** A signed-out visitor of a gateway whose identity provider and worker pool refuse every call. */
async function signedOutGateway(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-deploy-compression-'));
  const auth0 = {
    domain: 'tenant.auth0.test',
    clientId: 'fixture-client',
    audience: 'https://threatlint.dev/api',
  };
  const refuse = async () => {
    throw new Error('This test must not reach the identity provider or a worker');
  };
  const web = createWebApp({
    directory,
    origin: ORIGIN,
    mode: 'process',
    auth0,
    auth0Fetch: refuse,
    companies: [ACME],
    workers: { acquire: refuse, close: async () => {} },
  });
  t.after(async () => {
    await web.close();
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  await new Promise(resolve => web.server.listen(0, '127.0.0.1', resolve));
  const { port } = web.server.address();
  return (route, headers) => get(port, route, headers);
}

describe('Feature: the static Content-Types that nginx compresses are pinned', () => {
  it('Scenario: Given index.html and login.html when their tags are read then the fixture lists exactly the files each page loads', () => {
    assert.deepEqual(Object.keys(TYPES).sort(), ['signIn', 'workbench']);
    assert.deepEqual(Object.keys(TYPES.workbench), pageUrls('index.html', '/'));
    assert.deepEqual(Object.keys(TYPES.signIn), pageUrls('login.html', '/login'));
  });

  it('Scenario: Given the Workbench harness when each file of the Workbench page is fetched then it answers 200 with the pinned Content-Type', async t => {
    const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
    for (const [route, type] of Object.entries(TYPES.workbench)) {
      const response = await fetch(harness.base + route);
      await response.arrayBuffer();
      assert.equal(response.status, 200, route);
      assert.equal(response.headers.get('content-type'), type, route);
    }
  });

  it('Scenario: Given a signed-out gateway when each file of the sign-in page is fetched then it answers 200 with the pinned Content-Type', async t => {
    const call = await signedOutGateway(t);
    for (const [route, type] of Object.entries(TYPES.signIn)) {
      const response = await call(route);
      assert.equal(response.status, 200, route);
      assert.equal(response.headers['content-type'], type, route);
    }
  });
});

/**
 * Every call in the gateway, the Workbench and web/lib that can send a response body Express would label
 * text/html, or set a response's type, and why it carries no secret next to requester-controlled text.
 * A call that sets its own non-HTML type is listed as well, so that dropping the type shows up here.
 * Keyed by file, then by the trimmed source line of the call, which is pinned as it is today. A line
 * that stands more than once in its file says how often: { times, why }.
 */
const RESPONSE_CALLS = {
  'web-server.cjs': {
    "return res.redirect('/login');":
      'redirect: a fixed location, Express escapes it into a fixed body',
  },
  'lib/http.cjs': {
    'if (payload === undefined) res.status(204).end();': 'empty body: 204',
  },
  'lib/gateway/library-routes.cjs': {
    'res.attachment(file.filename);':
      'download: a shared library report (md, pdf or docx) with a sanitized file name; the type ' +
      'below replaces the one attachment() derives from the extension',
    'res.type(file.contentType);':
      'own type: text/markdown, application/pdf or the Word type, fixed by format in ' +
      'lib/data/library-model.cjs CONTENT_TYPES (never HTML, never a worker-supplied type)',
    'res.send(file.content);': 'own type: the CONTENT_TYPES type set above, a Buffer body',
  },
  'lib/gateway/worker-proxy.cjs': {
    'res.writeHead(response.statusCode, relayedHeaders(response.headers, securityHeaders));':
      "relay: a signed-in profile's worker answer, whose body is piped as it is. The worker is " +
      'profile-worker.cjs running server.js, so its HTML answers are the ones listed here; the ' +
      'gateway adds only its fixed security headers',
  },
  'server.js': {
    "res.sendFile(path.join(__dirname, 'node_modules/marked/lib/marked.umd.js'), SEND_FILE),":
      'static file (script)',
    "res.sendFile(path.join(__dirname, 'node_modules/dompurify/dist/purify.min.js'), SEND_FILE),":
      'static file (script)',
    "app.use(express.static(path.join(__dirname, 'public')));":
      'static files: index.html, login.html and their assets',
    "res.sendFile(path.join(__dirname, 'public/index.html'), SEND_FILE),":
      'static file: index.html',
  },
  'lib/gateway/account-routes.cjs': {
    'res.sendFile(': 'static file: the Auth0 SPA SDK',
    'res.sendFile(path.join(PUBLIC, file), SEND_FILE);':
      'static files: the sign-in page and its assets',
    "return res.sendFile(path.join(PUBLIC, 'login.html'), SEND_FILE);": {
      times: 2,
      why: 'static file: login.html (the Auth0 callback on / and a company sign-in page)',
    },
    "if (!company) return res.status(404).send('Company workspace not found');": 'fixed text',
    "if (req.path.endsWith('/login')) return res.redirect(`/c/${company.slug}/`);":
      'redirect: the slug comes from the company registry, Express escapes it',
  },
  'lib/invitation-service.cjs': {
    'await mailer.send({':
      'not a response: the invitation email goes to the mail provider (lib/mailer.cjs), never to a browser',
  },
  'lib/organization-sign-in/library.cjs': {
    'async () => ({ ...(await signIn.download(target)), contentType }),':
      "download: the organization library's report file read from the gateway, served by " +
      'lib/routes/library.cjs with the library-model CONTENT_TYPES type for its format (the ' +
      "gateway's header is dropped, never HTML)",
  },
  'lib/organization-sign-in/session.cjs': {
    "'Content-Type': 'text/html; charset=utf-8',":
      'fixed page: the loopback sign-in callback page, served by its own listener on 127.0.0.1, ' +
      'never through nginx',
    'res.writeHead(status, PAGE_HEADERS);':
      'fixed page: the loopback callback page headers (CSP default-src none, no-store)',
    'res.end(`<!doctype html><meta charset="utf-8"><title>Threatlint</title><p>${text}</p>\\n`);':
      'fixed page: text is one of the PAGES constants (done, stale, missing), on 127.0.0.1 only',
    'gateway.download(target, { token, headers: profileHeaders(profile) }),':
      'not a response: the GET of an organization library file from the gateway (gateway-client.cjs)',
  },
  'lib/routes/insights.cjs': {
    "res.setHeader('Content-Type', 'text/csv; charset=utf-8');":
      'own type: text/csv, for the send below',
    "res.send([CSV_COLUMNS.join(','), ...rows].join('\\n'));": 'own type: text/csv',
    'res.status(dashboards.remove(req.params.id) ? 204 : 404).end(),': 'empty body: 204 or 404',
    'res.status(conversations.remove(req.params.id) ? 204 : 404).end(),': 'empty body: 204 or 404',
  },
  'lib/routes/sources.cjs': {
    'res.status(disconnect(req.params.id) ? 204 : 404).end(),': 'empty body: 204 or 404',
  },
  'lib/routes/runtime.cjs': {
    "res.setHeader('Content-Type', contentType);":
      "the export's own type from runtime.exportScan, for the send below",
    'res.send(body);':
      'own type: json, markdown, or an HTML report of a scan the user ran, with no credential ' +
      'in it (web/tests/runtime.test.cjs pins that) and no request input',
  },
  'lib/routes/two-shell.cjs': {
    "res.setHeader('Content-Type', report.contentType);":
      'own type: application/json, the only format two-shell-fleet.cjs report() accepts',
    'res.status(200).send(report.body);': 'own type: application/json',
  },
  'lib/routes/workspace.cjs': {
    ".type('application/pdf')": 'own type: application/pdf, for the send below',
    '.attachment(`${onePager.PREFIX}${name}-threatlint-review.pdf`)':
      'own type: application/pdf, for the send below',
    '.send(pdf);': 'own type: application/pdf',
    'return res.download(filePath, `${name || `threatlint-${agentId}-${ts}`}.${fmt}`, {':
      'download: md, pdf or docx by extension',
  },
  'lib/routes/library.cjs': {
    'return res.download(file.path, file.filename, SEND_FILE, error => fileFailed(res, error));':
      'download: a library report as md, pdf or docx by extension',
    'res.attachment(file.filename);':
      'download: a team library report (md, pdf or docx; lib/shared-library/switch.cjs) with a ' +
      'sanitized file name; the type below replaces the one attachment() derives from the extension',
    'res.type(file.contentType);':
      'own type: text/markdown, application/pdf or the Word type, fixed by format in ' +
      'lib/data/library-model.cjs CONTENT_TYPES (never HTML, never a type the project stored)',
    'return res.send(file.content);': 'own type: the CONTENT_TYPES type set above, a Buffer body',
    '.type(file.contentType)':
      'own type: text/markdown, application/pdf or the Word type from LIBRARY_FORMATS by format ' +
      '(never HTML), for the worker-only artifact sendFile below',
    '.sendFile(file.path, SEND_FILE, error => fileFailed(res, error));':
      'own type: the LIBRARY_FORMATS type set above; a saved report artifact for the gateway',
  },
  'lib/routes/sidekick.cjs': {
    "res.download(found.workbook, path.basename(found.workbook), { dotfiles: 'allow' }, error =>":
      'download: a workbook by extension',
  },
  'lib/runtime.cjs': {
    "return { contentType: 'text/html; charset=utf-8', body: htmlExport(scan) };":
      'the runtime HTML report served by lib/routes/runtime.cjs',
  },
  'lib/runtime-sandbox.cjs': {
    ": { contentType: 'text/html', body: htmlExport(scan) };":
      'the runtime HTML report served by lib/routes/runtime.cjs',
  },
};
// A response call (one that sends a body, ends or writes one, sets the type, or writes the head), a
// Content-Type set by name, an HTML type or a static mount.
const RESPONSE = new RegExp(
  [
    String.raw`\.(?:send|sendFile|redirect|download|render|format|end|write|writeHead|type|contentType|attachment)\(`,
    String.raw`\.(?:setHeader|set|header|append)\(\s*['"\x60]content-type['"\x60]`,
    String.raw`express\.static\(`,
    String.raw`text\/html`,
  ].join('|'),
  'gi',
);
// What a call is made on when it is not an HTTP response: a raw socket or a WebSocket (the upgrade and
// its 101 or refusal), an outgoing request or connection (request, req, upstream: a request body, never
// an answer), a child's stdin, a text decoder, an Electron window, the PDF renderer, the gateway's
// PostgreSQL pool (pool.end() closes its connections) and the gateway's document stores
// (documents.write() saves a JSON document to a file or the database, never to a client).
const NOT_HTTP =
  /(?:^|[^\w$])(?:socket|ws|client|webContents|stdin|decoder|request|req|upstream|onePager|pool|documents)$|one-pager\.cjs'\)$/;

function sourceFiles(root = WEB) {
  const files = ['web-server.cjs', 'server.js'];
  const walk = relative => {
    for (const entry of fs.readdirSync(path.join(root, relative), { withFileTypes: true })) {
      const child = `${relative}/${entry.name}`;
      if (entry.isDirectory()) walk(child);
      else if (/\.c?js$/.test(entry.name)) files.push(child);
    }
  };
  walk('lib');
  return files;
}

/**
 * The trimmed source line of each response call in the given files under root, per file: once for
 * each line of the file that holds one or more calls, so a line that stands twice is listed twice.
 */
function responseCalls(root = WEB, files = sourceFiles(root)) {
  const found = {};
  for (const file of files) {
    const text = fs.readFileSync(path.join(root, file), 'utf8');
    const seen = new Set();
    for (const match of text.matchAll(RESPONSE)) {
      if (NOT_HTTP.test(text.slice(Math.max(0, match.index - 40), match.index).trimEnd())) continue;
      const start = text.lastIndexOf('\n', match.index) + 1;
      if (seen.has(start)) continue;
      seen.add(start);
      const end = text.indexOf('\n', match.index);
      const line = text.slice(start, end === -1 ? undefined : end).trim();
      (found[file] ||= []).push(line);
    }
  }
  return found;
}

/** What the inventory scenario compares for each file: how many times each response call line stands. */
function compared(found) {
  const counts = {};
  for (const [file, lines] of Object.entries(found)) {
    const lineCounts = (counts[file] = {});
    for (const line of lines) lineCounts[line] = (lineCounts[line] || 0) + 1;
  }
  return counts;
}

/** Scans one throwaway file in a temporary folder of this test, as the inventory scans web/. */
function scanThrowaway(t, source) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-response-scan-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'page.cjs'), source);
  return responseCalls(root, ['page.cjs']);
}

describe('Feature: the response-call scan sees each way a body can go out', () => {
  it('Scenario: Given a throwaway file that sends a page with res.type html and end when it is scanned then the call is reported once', t => {
    const line = "app.get('/x', (req, res) => res.type('html').end(page));";
    assert.deepEqual(scanThrowaway(t, `${line}\n`), { 'page.cjs': [line] });
  });

  it('Scenario: Given a throwaway file that sets an HTML type in each other way when it is scanned then every call is reported', t => {
    const lines = [
      "res.contentType('html');",
      'res.end(page);',
      "res.setHeader('Content-Type', type);",
      'res.write(chunk);',
      "res.set('content-type', type);",
      "res.header('Content-Type', type);",
      'res.writeHead(200, headers);',
      "res.append('Content-Type', type);",
      "res.attachment('page.html');",
    ];
    assert.deepEqual(scanThrowaway(t, `${lines.join('\n')}\n`), { 'page.cjs': lines });
  });

  it('Scenario: Given a throwaway file that sets an HTML type with append or attachment and sends json when it is scanned then every call is reported', t => {
    // Express's res.append('Content-Type', ...) and res.attachment('page.html') set the type, and the
    // json body that follows keeps it, so the type-setting call is what the scan reports.
    const lines = [
      "res.append('Content-Type', type).json(req.query.q + csrfToken);",
      "res.attachment('page.html').json(req.query.q + csrfToken);",
    ];
    assert.deepEqual(scanThrowaway(t, `${lines.join('\n')}\n`), { 'page.cjs': lines });
  });

  it('Scenario: Given a throwaway file that appends the literal HTML type and sends json when it is scanned then the call is reported once', t => {
    const line = "res.append('Content-Type', 'text/html').json(x);";
    assert.deepEqual(scanThrowaway(t, `${line}\n`), { 'page.cjs': [line] });
  });

  it('Scenario: Given a throwaway file that ends a request, a socket, a child and a decoder when it is scanned then nothing is reported', t => {
    const lines = [
      'request.end(payload);',
      'req.write(body);',
      'upstream.write(head);',
      "socket.end('HTTP/1.1 403 Forbidden');",
      'child.stdin.end(input);',
      'buffer += decoder.end();',
    ];
    assert.deepEqual(scanThrowaway(t, `${lines.join('\n')}\n`), {});
  });

  it('Scenario: Given a throwaway file with one response call on two lines when it is compared then the call counts twice', t => {
    const line = 'res.sendFile(path.join(PUBLIC, file), SEND_FILE);';
    const found = scanThrowaway(t, `${line}\n${line}\n`);
    assert.deepEqual(compared(found), { 'page.cjs': { [line]: 2 } });
  });
});

describe('Feature: every response nginx would compress as text/html is a static file or a fixed page', () => {
  it('Scenario: Given the gateway, the Workbench and web/lib when every response call is listed then it is exactly the classified inventory', () => {
    const expected = Object.fromEntries(
      Object.entries(RESPONSE_CALLS).map(([file, lines]) => [
        file,
        Object.fromEntries(
          Object.entries(lines).map(([line, why]) => [
            line,
            typeof why === 'string' ? 1 : why.times,
          ]),
        ),
      ]),
    );
    assert.deepEqual(compared(responseCalls()), expected);
  });

  it('Scenario: Given the Workbench harness when the app shell is fetched with a query and a cookie then the answer is index.html byte for byte', async t => {
    const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
    const index = fs.readFileSync(path.join(PUBLIC, 'index.html'));
    for (const route of ['/', '/index.html', '/workspace/deep/link?q=%3Cprobe%3E']) {
      const response = await fetch(harness.base + route, {
        headers: { Cookie: 'probe=reflected' },
      });
      assert.equal(response.headers.get('content-type'), 'text/html; charset=utf-8', route);
      assert.ok(Buffer.from(await response.arrayBuffer()).equals(index), route);
    }
  });

  it('Scenario: Given a signed-out gateway when an unknown company, a sign-in page and a private page are asked for then each HTML answer is fixed', async t => {
    const call = await signedOutGateway(t);
    const unknown = await call('/c/nobody?q=%3Cprobe%3E');
    assert.equal(unknown.status, 404);
    assert.equal(unknown.headers['content-type'], 'text/html; charset=utf-8');
    assert.equal(unknown.body.toString(), 'Company workspace not found');
    const login = fs.readFileSync(path.join(PUBLIC, 'login.html'));
    for (const route of ['/login?q=%3Cprobe%3E', '/?state=probe&code=probe', '/c/acme/login']) {
      const page = await call(route, { Cookie: 'probe=reflected' });
      assert.equal(page.headers['content-type'], 'text/html; charset=utf-8', route);
      assert.ok(page.body.equals(login), route);
    }
    const redirect = await call('/workspace?q=%3Cprobe%3E');
    assert.equal(redirect.status, 302);
    assert.equal(redirect.headers.location, '/login');
    assert.equal(redirect.headers['content-type'], 'text/html; charset=utf-8');
    assert.equal(
      redirect.body.toString(),
      '<!DOCTYPE html><head><title>Found</title></head><body><p>Found. Redirecting to /login</p></body>',
    );
  });
});
