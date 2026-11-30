'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createRuntimeScanner, validateConfig, htmlExport, LIMITS } = require('../lib/runtime.cjs');

const PUBLIC_ADDRESS = '203.0.113.10';
const authorization = { confirmed: true, reason: 'owned synthetic target' };

function publicLookup(overrides = {}) {
  const calls = [];
  const lookup = (host, _options, callback) => {
    calls.push(host);
    const address = overrides[host] || PUBLIC_ADDRESS;
    callback(null, [{ address, family: 4 }]);
  };
  return { lookup, calls };
}

function recordingTransport(respond = () => ({})) {
  const calls = [];
  const request = async call => {
    calls.push(call);
    const reply = respond(call) || {};
    return { status: 200, headers: {}, body: '', durationMs: 1, bytes: 0, ...reply };
  };
  return { request, calls };
}

async function finished(scanner, id) {
  // Fake transports settle within a few turns; the loopback scenario waits on real sockets.
  for (let attempt = 0; attempt < 1500; attempt++) {
    const scan = scanner.get(id);
    if (scan.status !== 'running') return scan;
    if (attempt < 500) await new Promise(resolve => setImmediate(resolve));
    else await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw new Error('scan did not finish');
}

function scanConfig(overrides = {}) {
  return {
    target: 'https://app.example.com',
    paths: ['/'],
    authorization,
    limits: { delayMs: 0 },
    ...overrides,
  };
}

function fakeBrowsers(cookies = [{ name: 'sid', value: 'browser-cookie' }]) {
  const state = { launched: 0, closed: 0, cookieScopes: [], visited: [] };
  const browserFactory = async () => {
    state.launched++;
    return {
      newContext: async () => ({
        newPage: async () => ({
          goto: async url => {
            state.visited.push(url);
          },
        }),
        cookies: async scope => {
          state.cookieScopes.push(scope);
          return cookies;
        },
      }),
      close: async () => {
        state.closed++;
      },
    };
  };
  return { state, browserFactory };
}

describe('Feature: authentication material is single-line and header names are safe', () => {
  const base = { target: 'https://app.example.com', paths: ['/'], authorization };
  const cases = [
    ['bearer token', { type: 'bearer', token: 'a\nInjected: 1' }, 'token'],
    ['basic username', { type: 'basic', username: 'u\u0000', password: 'p' }, 'username'],
    ['basic password', { type: 'basic', username: 'u', password: 'p\rX' }, 'password'],
    ['cookie', { type: 'cookie', cookie: 'a=b\r\nSet-Cookie: c=d' }, 'cookie'],
    [
      'api-key value',
      { type: 'api-key', name: 'X-Key', value: 'v\n', location: 'header' },
      'value',
    ],
    [
      'oauth client secret',
      {
        type: 'oauth-client-credentials',
        tokenUrl: 'https://id.example/t',
        clientId: 'c',
        clientSecret: 's\n',
      },
      'clientSecret',
    ],
    [
      'oauth refresh token',
      {
        type: 'oauth-refresh-token',
        tokenUrl: 'https://id.example/t',
        clientId: 'c',
        refreshToken: 'r\u0000',
      },
      'refreshToken',
    ],
    [
      'form-login password',
      {
        type: 'form-login',
        loginUrl: 'https://app.example.com/login',
        username: 'u',
        password: 'p\r',
      },
      'password',
    ],
    [
      'mtls passphrase',
      {
        type: 'mtls',
        cert: '-----BEGIN CERTIFICATE-----\nx',
        key: '-----BEGIN PRIVATE KEY-----\nx',
        passphrase: 'p\n',
      },
      'passphrase',
    ],
  ];
  for (const [label, auth, field] of cases) {
    it(`Scenario: Given a ${label} with CR, LF or NUL when validated then that field is refused`, () => {
      const expected = `Authentication field ${field} is invalid`;
      assert.throws(
        () => validateConfig({ ...base, auth }),
        error => error.status === 400 && error.message === expected,
      );
    });
  }

  const forbidden = [
    'host',
    'Connection',
    'content-length',
    'Transfer-Encoding',
    'proxy-authorization',
    'Proxy-Connection',
    'upgrade',
    'TE',
    'trailer',
    'keep-alive',
  ];
  for (const name of forbidden) {
    it(`Scenario: Given the hop-by-hop header ${name} when validated then it is refused`, () => {
      const auth = { type: 'headers', headers: { [name]: 'x' } };
      assert.throws(
        () => validateConfig({ ...base, auth }),
        error => error.message === 'Headers must use valid names and single-line string values',
      );
    });
  }

  it('Scenario: Given an invalid header name or multi-line value when validated then refused', () => {
    for (const headers of [{ 'X Bad': 'v' }, { 'X:Bad': 'v' }, { 'X-Ok': 'v\nX-Evil: 1' }]) {
      assert.throws(
        () => validateConfig({ ...base, auth: { type: 'headers', headers } }),
        /Headers must use valid names and single-line string values/,
      );
    }
    const many = Object.fromEntries(Array.from({ length: 31 }, (_, i) => [`X-H${i}`, 'v']));
    assert.throws(
      () => validateConfig({ ...base, auth: { type: 'headers', headers: many } }),
      /Provide between 1 and 30 headers/,
    );
    const valid = { type: 'headers', headers: { 'X-Ok': 'v' } };
    const scope = validateConfig({ ...base, auth: valid });
    assert.deepEqual(scope.auth, { type: 'headers', headers: { 'X-Ok': 'v' } });
  });

  it('Scenario: Given browser cookies with a semicolon or bad name when validated then refused', () => {
    for (const cookie of [
      { name: 's', value: 'a;b' },
      { name: 'a b', value: 'v' },
      { name: 's', value: 'v\n' },
    ]) {
      const auth = { type: 'browser-state', storageState: { cookies: [cookie] } };
      assert.throws(
        () => validateConfig({ ...base, auth }),
        /Every browser cookie needs a valid name and value/,
      );
    }
  });
});

describe('Feature: imported browser cookies are scoped to the target host', () => {
  it('Scenario: Given cookies for several domains when scanning then only matching ones are sent', async () => {
    const { lookup } = publicLookup();
    const transport = recordingTransport();
    const scanner = createRuntimeScanner({ lookup, request: transport.request });
    const cookies = [
      { name: 'exact', value: '1', domain: 'app.example.com' },
      { name: 'parent', value: '2', domain: '.example.com' },
      { name: 'bare', value: '3', domain: 'example.com' },
      { name: 'hostless', value: '4' },
      { name: 'foreign', value: '5', domain: 'evil.example' },
      { name: 'suffix', value: '6', domain: 'pp.example.com' },
      { name: 'lookalike', value: '7', domain: 'app.example.com.evil.test' },
    ];
    const auth = { type: 'browser-state', storageState: { cookies } };
    const { id } = scanner.start(scanConfig({ auth }));
    const scan = await finished(scanner, id);
    assert.equal(scan.status, 'complete');
    assert.equal(transport.calls.length, 1);
    assert.equal(transport.calls[0].headers.Cookie, 'exact=1; parent=2; bare=3; hostless=4');
  });

  it('Scenario: Given no cookie for the target host when scanning then no request is sent', async () => {
    const { lookup } = publicLookup();
    const transport = recordingTransport();
    const scanner = createRuntimeScanner({ lookup, request: transport.request });
    const cookies = [{ name: 'foreign', value: '5', domain: 'other.example' }];
    const auth = { type: 'browser-state', storageState: { cookies } };
    const { id } = scanner.start(scanConfig({ auth }));
    const scan = await finished(scanner, id);
    assert.equal(scan.status, 'failed');
    assert.equal(transport.calls.length, 0);
    const identity = scan.nodes.find(node => node.kind === 'identity');
    assert.equal(identity.detail, 'No imported cookie applies to the target host');
  });
});

describe('Feature: manual browser sessions are bound to one origin, expire and are capped', () => {
  it('Scenario: Given a finished sign-in when scanning its origin then its cookie is sent', async () => {
    const browsers = fakeBrowsers();
    const { lookup } = publicLookup();
    const transport = recordingTransport();
    const scanner = createRuntimeScanner({
      lookup,
      request: transport.request,
      browserFactory: browsers.browserFactory,
    });
    const started = await scanner.startBrowser(scanConfig());
    assert.equal(started.mode, 'interactive');
    assert.deepEqual(browsers.state.visited, ['https://app.example.com/']);
    assert.deepEqual(await scanner.finishBrowser(started.id), {
      id: started.id,
      type: 'browser-session',
    });
    assert.deepEqual(browsers.state.cookieScopes, ['https://app.example.com']);
    assert.equal(browsers.state.closed, 1);
    const auth = { type: 'browser-session', sessionId: started.id };
    const scan = await finished(scanner, scanner.start(scanConfig({ auth })).id);
    assert.equal(scan.status, 'complete');
    assert.equal(transport.calls[0].headers.Cookie, 'sid=browser-cookie');
    assert.doesNotMatch(JSON.stringify(scan), /browser-cookie/);
  });

  it('Scenario: Given a session for one origin when scanning another origin then it is refused', async () => {
    const browsers = fakeBrowsers();
    const { lookup } = publicLookup();
    const transport = recordingTransport();
    const scanner = createRuntimeScanner({
      lookup,
      request: transport.request,
      browserFactory: browsers.browserFactory,
    });
    const { id: sessionId } = await scanner.startBrowser(scanConfig());
    await scanner.finishBrowser(sessionId);
    const auth = { type: 'browser-session', sessionId };
    for (const target of [
      'https://other.example.com',
      'http://app.example.com',
      'https://app.example.com:8443',
    ]) {
      const scan = await finished(scanner, scanner.start(scanConfig({ target, auth })).id);
      assert.equal(scan.status, 'failed', target);
      const identity = scan.nodes.find(node => node.kind === 'identity');
      assert.equal(
        identity.detail,
        'The manual browser session is missing, expired, or for another target',
      );
    }
    assert.equal(transport.calls.length, 0);
  });

  it('Scenario: Given a session older than 15 minutes when it is used then it has expired', async t => {
    t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
    const browsers = fakeBrowsers();
    const { lookup } = publicLookup();
    const transport = recordingTransport();
    const scanner = createRuntimeScanner({
      lookup,
      request: transport.request,
      browserFactory: browsers.browserFactory,
    });
    const { id: sessionId } = await scanner.startBrowser(scanConfig());
    await scanner.finishBrowser(sessionId);
    const auth = { type: 'browser-session', sessionId };
    t.mock.timers.tick(LIMITS.browserTtlMs);
    const valid = await finished(scanner, scanner.start(scanConfig({ auth })).id);
    assert.equal(valid.status, 'complete');
    t.mock.timers.tick(1);
    const expired = await finished(scanner, scanner.start(scanConfig({ auth })).id);
    assert.equal(expired.status, 'failed');
    assert.equal(transport.calls.length, 1);
    assert.equal(LIMITS.browserTtlMs, 15 * 60_000);
  });

  it('Scenario: Given an expired pending sign-in when finishing then it is not found', async t => {
    t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
    const browsers = fakeBrowsers();
    const scanner = createRuntimeScanner({ browserFactory: browsers.browserFactory });
    const { id } = await scanner.startBrowser(scanConfig());
    t.mock.timers.tick(LIMITS.browserTtlMs + 1);
    await assert.rejects(
      () => scanner.finishBrowser(id),
      error => error.status === 404 && /not found or expired/.test(error.message),
    );
    assert.deepEqual(browsers.state.cookieScopes, []);
  });

  it('Scenario: Given three pending sign-ins when a fourth starts then it is refused', async t => {
    t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
    const browsers = fakeBrowsers();
    const scanner = createRuntimeScanner({ browserFactory: browsers.browserFactory });
    for (let index = 0; index < 3; index++) await scanner.startBrowser(scanConfig());
    await assert.rejects(
      () => scanner.startBrowser(scanConfig()),
      error => error.status === 429 && error.message === 'Too many pending browser sessions',
    );
    assert.equal(browsers.state.launched, 3);
    t.mock.timers.tick(LIMITS.browserTtlMs + 1);
    await scanner.startBrowser(scanConfig());
    assert.equal(browsers.state.closed, 3, 'expired pending browsers are closed when pruned');
    assert.equal(browsers.state.launched, 4);
    await scanner.close();
  });

  it('Scenario: Given no authorization when starting browser sign-in then no browser launches', async () => {
    const browsers = fakeBrowsers();
    const scanner = createRuntimeScanner({ browserFactory: browsers.browserFactory });
    const config = scanConfig({ authorization: { confirmed: false, reason: 'r' } });
    await assert.rejects(() => scanner.startBrowser(config), /confirm authorization/);
    const loopback = scanConfig({ target: 'http://127.0.0.1:3000' });
    await assert.rejects(() => scanner.startBrowser(loopback), /private or loopback/);
    assert.equal(browsers.state.launched, 0);
  });

  it('Scenario: Given a sign-in that set no cookie when finishing then it is discarded', async () => {
    const browsers = fakeBrowsers([]);
    const scanner = createRuntimeScanner({ browserFactory: browsers.browserFactory });
    const { id } = await scanner.startBrowser(scanConfig());
    await assert.rejects(
      () => scanner.finishBrowser(id),
      error => error.status === 409,
    );
    await assert.rejects(
      () => scanner.finishBrowser(id),
      error => error.status === 404,
    );
  });

  // Defect, pinned as it is today: a browser whose newContext() throws is never closed.
  it('Scenario: Given newContext fails when starting sign-in then the browser is left open', async () => {
    let closed = 0;
    const browserFactory = async () => ({
      newContext: async () => {
        throw new Error('synthetic context failure');
      },
      close: async () => {
        closed++;
      },
    });
    const scanner = createRuntimeScanner({ browserFactory });
    await assert.rejects(() => scanner.startBrowser(scanConfig()), /synthetic context failure/);
    await scanner.close();
    assert.equal(closed, 0);
  });
});

describe('Feature: the built-in transport pins DNS, caps bodies and skips redirects', () => {
  it('Scenario: Given a named target when scanning then requests reach the pinned address', async t => {
    const seen = [];
    const server = http.createServer((req, res) => {
      res.on('error', () => {});
      seen.push({
        url: req.url,
        host: req.headers.host,
        connection: req.headers.connection,
        agent: req.headers['user-agent'],
        origin: req.headers.origin,
        method: req.method,
      });
      if (req.url === '/big') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(`${'a'.repeat(LIMITS.bodyBytes + 50_000)}Traceback (most recent call last)`);
      } else if (req.url === '/redirect') {
        res.writeHead(302, { location: '/small' });
        res.end();
      } else {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('Traceback (most recent call last)');
      }
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(
      () =>
        new Promise(resolve => {
          server.closeAllConnections();
          server.close(resolve);
        }),
    );
    const port = server.address().port;
    const { lookup, calls } = publicLookup({ 'pinned.example': '127.0.0.1' });
    const scanner = createRuntimeScanner({ lookup });
    const { id } = scanner.start(
      scanConfig({
        target: `http://pinned.example:${port}`,
        paths: ['/big', '/small', '/redirect'],
        authorization: { ...authorization, allowPrivate: true },
      }),
    );
    const scan = await finished(scanner, id);
    assert.equal(scan.status, 'complete');
    assert.deepEqual(calls, ['pinned.example', 'pinned.example', 'pinned.example']);
    assert.deepEqual(
      seen.map(item => item.url),
      ['/big', '/small', '/redirect'],
    );
    for (const item of seen) {
      assert.equal(item.host, `pinned.example:${port}`);
      assert.equal(item.method, 'GET');
      assert.equal(item.connection, 'close', 'agent:false: no pooled keep-alive connection');
      assert.equal(item.agent, 'threatlint-runtime-observer/1.0');
      assert.equal(item.origin, 'https://threatlint-cors-probe.invalid');
    }
    assert.equal(scan.requests[2].statusCode, 302);
    const leaks = scan.findings.filter(finding => finding.rule === 'RT-DEBUG-LEAK');
    assert.equal(leaks.length, 1);
    assert.equal(leaks[0].path, '/small', 'content past the 256KB cap is never analysed');
    assert.equal(LIMITS.bodyBytes, 256 * 1024);
  });
});

describe('Feature: token and login endpoints pass the same private-address checks', () => {
  it('Scenario: Given a private literal token or login URL when validated then it is refused', () => {
    const base = { target: 'https://app.example.com', paths: ['/'], authorization };
    const oauth = {
      type: 'oauth-client-credentials',
      tokenUrl: 'https://10.0.0.8/token',
      clientId: 'c',
      clientSecret: 's',
    };
    assert.throws(
      () => validateConfig({ ...base, auth: oauth }),
      /The token endpoint is private or loopback/,
    );
    const login = {
      type: 'form-login',
      loginUrl: 'https://127.0.0.1/login',
      username: 'u',
      password: 'p',
    };
    assert.throws(() => validateConfig({ ...base, auth: login }), /The login is private/);
  });

  for (const [label, auth] of [
    [
      'an OAuth token endpoint',
      {
        type: 'oauth-client-credentials',
        tokenUrl: 'https://id.example.com/token',
        clientId: 'c',
        clientSecret: 'synthetic-secret',
      },
    ],
    [
      'a form-login endpoint',
      {
        type: 'form-login',
        loginUrl: 'https://login.example.com/login',
        username: 'u',
        password: 'synthetic-pass',
      },
    ],
  ]) {
    it(`Scenario: Given ${label} resolving privately when scanning then no request is sent`, async () => {
      const { lookup } = publicLookup({
        'id.example.com': '10.0.0.8',
        'login.example.com': '192.168.1.5',
      });
      const transport = recordingTransport();
      const scanner = createRuntimeScanner({ lookup, request: transport.request });
      const scan = await finished(scanner, scanner.start(scanConfig({ auth })).id);
      assert.equal(scan.status, 'failed');
      assert.equal(transport.calls.length, 0);
      const identity = scan.nodes.find(node => node.kind === 'identity');
      assert.match(identity.detail, /^The target resolved to a private address/);
    });
  }

  it('Scenario: Given client credentials when scanning then only the token call is a POST', async () => {
    const { lookup } = publicLookup();
    const transport = recordingTransport(call =>
      call.method === 'POST' ? { body: JSON.stringify({ access_token: 'issued-token' }) } : {},
    );
    const scanner = createRuntimeScanner({ lookup, request: transport.request });
    const auth = {
      type: 'oauth-client-credentials',
      tokenUrl: 'https://id.example.com/token',
      clientId: 'client',
      clientSecret: 'synthetic-secret',
      scope: 'read',
    };
    const scan = await finished(scanner, scanner.start(scanConfig({ auth })).id);
    assert.equal(scan.status, 'complete');
    assert.deepEqual(
      transport.calls.map(call => [call.method, call.url]),
      [
        ['POST', 'https://id.example.com/token'],
        ['GET', 'https://app.example.com/'],
      ],
    );
    assert.equal(
      transport.calls[0].body,
      'grant_type=client_credentials&client_id=client&client_secret=synthetic-secret&scope=read',
    );
    assert.equal(transport.calls[1].headers.Authorization, 'Bearer issued-token');
    assert.doesNotMatch(JSON.stringify(scan), /issued-token|synthetic-secret/);
  });
});

describe('Feature: the HTML evidence export is escaped and script-free', () => {
  const payload = '<img src=x onerror="a(\'&\')">';
  const escaped = '&lt;img src=x onerror=&quot;a(&#39;&amp;&#39;)&quot;&gt;';

  it('Scenario: Given hostile values in every field when exported then each one is escaped', () => {
    const scan = {
      target: payload,
      status: payload,
      requests: [{}],
      findings: [{ severity: payload, title: payload, path: payload, fix: payload }],
      nodes: [{ kind: payload, label: payload, status: payload }],
    };
    const html = htmlExport(scan);
    assert.equal(html.split(escaped).length - 1, 9);
    assert.equal(html.includes(payload), false);
    assert.doesNotMatch(html, /<img|<script/i);
    const csp =
      '<meta http-equiv="Content-Security-Policy" ' +
      "content=\"default-src 'none'; style-src 'unsafe-inline'\">";
    assert.ok(html.includes(csp));
  });

  it('Scenario: Given a hostile Set-Cookie name when a scan is exported then markup is inert', async () => {
    const { lookup } = publicLookup();
    const transport = recordingTransport(() => ({
      headers: {
        'content-type': 'text/plain',
        'x-content-type-options': 'nosniff',
        'set-cookie': ['<script>alert(1)</script>=v; Path=/'],
      },
    }));
    const scanner = createRuntimeScanner({ lookup, request: transport.request });
    const { id } = scanner.start(scanConfig());
    await finished(scanner, id);
    const exported = scanner.exportScan(id, 'html');
    assert.equal(exported.contentType, 'text/html; charset=utf-8');
    assert.doesNotMatch(exported.body, /<script/i);
    assert.match(exported.body, /Cookie &lt;script&gt;alert\(1\)&lt;\/script&gt; is missing/);
  });
});

describe('Feature: live scan history keeps 25 scans', () => {
  // Defect, pinned as it is today: the 26th start evicts the oldest scan even while it is still
  // running, so its snapshot and cancel handle are lost and close() can no longer abort it.
  it('Scenario: Given a running oldest scan when the 26th scan starts then it is evicted', async t => {
    let releaseSlow = () => {};
    const transport = async ({ url }) => {
      if (url.endsWith('/slow'))
        await new Promise(resolve => {
          releaseSlow = resolve;
        });
      return { status: 200, headers: {}, body: '', durationMs: 1, bytes: 0 };
    };
    const scanner = createRuntimeScanner({ request: transport });
    t.after(() => releaseSlow());
    const target = `https://${PUBLIC_ADDRESS}`;
    const slow = scanner.start(scanConfig({ target, paths: ['/slow'] }));
    for (let index = 0; index < LIMITS.scans - 1; index++) {
      await finished(scanner, scanner.start(scanConfig({ target, paths: ['/fast'] })).id);
    }
    assert.equal(scanner.get(slow.id).status, 'running');
    const last = scanner.start(scanConfig({ target, paths: ['/fast'] }));
    await finished(scanner, last.id);
    assert.throws(
      () => scanner.get(slow.id),
      error => error.status === 404,
    );
    assert.throws(
      () => scanner.cancel(slow.id),
      error => error.status === 404,
    );
    assert.equal(scanner.active, false, 'the in-flight scan is no longer tracked');
    assert.equal(LIMITS.scans, 25);
  });
});
