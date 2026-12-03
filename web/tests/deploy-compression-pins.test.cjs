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
 * text/html, and why it carries no secret next to requester-controlled text. A call that sets its own
 * non-HTML type is listed as well, so that dropping the type shows up here. Keyed by file, then by the
 * trimmed source line of the call, which is pinned as it is today.
 */
const RESPONSE_CALLS = {
  'web-server.cjs': {
    "return res.redirect('/login');":
      'redirect: a fixed location, Express escapes it into a fixed body',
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
    "return res.sendFile(path.join(PUBLIC, 'login.html'), SEND_FILE);": 'static file: login.html',
    "if (!company) return res.status(404).send('Company workspace not found');": 'fixed text',
    "if (req.path.endsWith('/login')) return res.redirect(`/c/${company.slug}/`);":
      'redirect: the slug comes from the company registry, Express escapes it',
  },
  'lib/routes/insights.cjs': {
    "res.send([CSV_COLUMNS.join(','), ...rows].join('\\n'));": 'own type: text/csv',
  },
  'lib/routes/runtime.cjs': {
    'res.send(body);':
      'own type: json, markdown, or an HTML report of a scan the user ran, with no credential ' +
      'in it (web/tests/runtime.test.cjs pins that) and no request input',
  },
  'lib/routes/two-shell.cjs': {
    'res.status(200).send(report.body);': 'own type: application/json',
  },
  'lib/routes/workspace.cjs': {
    '.send(pdf);': 'own type: application/pdf',
    'return res.download(filePath, `${name || `threatlint-${agentId}-${ts}`}.${fmt}`, {':
      'download: md, pdf or docx by extension',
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
// A response call, an HTML type or a static mount. Calls on a socket, a WebSocket or a child are not HTTP.
const RESPONSE =
  /\.(?:send|sendFile|redirect|download|render|format)\(|express\.static\(|text\/html/g;
const NOT_HTTP = /(?:socket|ws|client|webContents|stdin|onePager|one-pager\.cjs'\))$/;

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

/** The trimmed source line of each response call in the given files under root, per file. */
function responseCalls(root = WEB, files = sourceFiles(root)) {
  const found = {};
  for (const file of files) {
    const text = fs.readFileSync(path.join(root, file), 'utf8');
    for (const match of text.matchAll(RESPONSE)) {
      if (NOT_HTTP.test(text.slice(Math.max(0, match.index - 40), match.index).trimEnd())) continue;
      const start = text.lastIndexOf('\n', match.index) + 1;
      const end = text.indexOf('\n', match.index);
      const line = text.slice(start, end === -1 ? undefined : end).trim();
      (found[file] ||= []).push(line);
    }
  }
  return found;
}

/** What the inventory scenario compares for each file: its response call lines, sorted, once each. */
function compared(found) {
  return Object.fromEntries(
    Object.entries(found).map(([file, lines]) => [file, [...new Set(lines)].sort()]),
  );
}

/** Scans one throwaway file in a temporary folder of this test, as the inventory scans web/. */
function scanThrowaway(t, source) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-response-scan-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'page.cjs'), source);
  return responseCalls(root, ['page.cjs']);
}

describe('Feature: the response-call scan sees each way a body can go out', () => {
  it('Scenario: Given a throwaway file that sends a page with res.type html and end when it is scanned then no call is reported', t => {
    // Defect, pinned as it is today: the scan does not see res.type('html') or end( at all.
    const found = scanThrowaway(t, "app.get('/x', (req, res) => res.type('html').end(page));\n");
    assert.deepEqual(found, {});
  });

  it('Scenario: Given a throwaway file with one response call on two lines when it is compared then the call counts once', t => {
    // Defect, pinned as it is today: a second identical call is compared as one, so it passes unseen.
    const line = 'res.sendFile(path.join(PUBLIC, file), SEND_FILE);';
    const found = scanThrowaway(t, `${line}\n${line}\n`);
    assert.deepEqual(compared(found), { 'page.cjs': [line] });
  });
});

describe('Feature: every response nginx would compress as text/html is a static file or a fixed page', () => {
  it('Scenario: Given the gateway, the Workbench and web/lib when every response call is listed then it is exactly the classified inventory', () => {
    const expected = Object.fromEntries(
      Object.entries(RESPONSE_CALLS).map(([file, lines]) => [file, Object.keys(lines)]),
    );
    const found = compared(responseCalls());
    assert.deepEqual(
      Object.fromEntries(Object.keys(expected).map(file => [file, (found[file] || []).sort()])),
      Object.fromEntries(
        Object.entries(expected).map(([file, lines]) => [file, [...lines].sort()]),
      ),
    );
    assert.deepEqual(Object.keys(found).sort(), Object.keys(expected).sort());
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
