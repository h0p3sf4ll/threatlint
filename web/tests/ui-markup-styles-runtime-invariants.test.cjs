'use strict';

/*
 * Feature: what the servers and app.js do with the static markup and stylesheets.
 *
 * Characterization pins for the web gateway's pre-sign-in asset allow-list, the image, font and
 * style sources both Content-Security-Policies allow for the stylesheets, and the deep-link
 * redirect of the retired DefectDojo and SonarQube review views. The gateway listens on loopback
 * only and its identity provider fetch refuses every call; app.js runs in the fake DOM.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { securityHeaders } = require('../lib/http.cjs');
const { createWebApp } = require('../web-server.cjs');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  loadPublicScript,
  publicSource,
  replaceOnce,
  settle,
} = require('./helpers/dom.cjs');

const PUBLIC = path.join(__dirname, '..', 'public');
const SDK = path.join(
  __dirname,
  '..',
  'node_modules',
  '@auth0',
  'auth0-spa-js',
  'dist',
  'auth0-spa-js.production.js',
);
const ACME = { slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' };
const ORIGIN = 'http://127.0.0.1:3000';

function get(port, route) {
  return new Promise((resolve, reject) => {
    const headers = { Host: new URL(ORIGIN).host, Accept: 'text/html' };
    const request = http.get({ host: '127.0.0.1', port, path: route, headers }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.once('end', () => {
        const body = Buffer.concat(chunks);
        resolve({ status: response.statusCode, headers: response.headers, body });
      });
    });
    request.on('error', reject);
  });
}

/**
 * A signed-out visitor of a private gateway with one seeded company; every identity-provider
 * call is refused. The company list is explicit, so no registry file from the environment is read.
 */
async function signedOutGateway(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-fe-markup-styles-'));
  const auth0 = {
    domain: 'tenant.auth0.test',
    clientId: 'fixture-client',
    audience: 'https://threatlint.dev/api',
  };
  const auth0Fetch = async () => {
    throw new Error('This test must not reach the identity provider');
  };
  const companies = [ACME];
  const options = { directory, origin: ORIGIN, mode: 'process', auth0, auth0Fetch, companies };
  const web = createWebApp(options);
  t.after(async () => {
    await web.close();
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  await new Promise(resolve => web.server.listen(0, '127.0.0.1', resolve));
  const { port } = web.server.address();
  return route => get(port, route);
}

function sources(policy, directive) {
  const part = String(policy)
    .split(';')
    .map(entry => entry.trim().split(/\s+/))
    .find(([name]) => name === directive);
  return part ? part.slice(1) : undefined;
}

function desktopPolicy() {
  const sent = new Map();
  const server = { address: () => ({ port: 4321 }) };
  const request = { headers: { host: '127.0.0.1:4321' }, path: '/' };
  const response = { setHeader: (name, value) => sent.set(name.toLowerCase(), value) };
  const worker = process.env.THREATLINT_PROFILE_WORKER;
  delete process.env.THREATLINT_PROFILE_WORKER;
  let passed = false;
  try {
    securityHeaders(server)(request, response, () => {
      passed = true;
    });
  } finally {
    if (worker !== undefined) process.env.THREATLINT_PROFILE_WORKER = worker;
  }
  assert.equal(passed, true);
  return sent.get('content-security-policy');
}

function assertStylesheetSources(policy) {
  assert.deepEqual(sources(policy, 'style-src'), ["'self'"]);
  // controls.css draws its select chevron from a data: SVG; nothing else needs data:.
  assert.deepEqual(sources(policy, 'img-src'), ["'self'", 'data:']);
  assert.deepEqual(sources(policy, 'font-src'), ["'self'"]);
}

describe('Feature: before sign-in the gateway serves only the login page and its assets', () => {
  const PRE_AUTH = ['login.html', 'login.js', 'auth0-client.js', 'login.css', 'mark.svg'];

  it('Scenario: Given no session when login assets are fetched then all load', async t => {
    const call = await signedOutGateway(t);
    for (const file of PRE_AUTH) {
      const response = await call(`/${file}`);
      assert.equal(response.status, 200, file);
      assert.ok(response.body.equals(fs.readFileSync(path.join(PUBLIC, file))), `${file} bytes`);
    }
    const sdk = await call('/vendor/auth0-spa-js.js');
    assert.equal(sdk.status, 200, 'the Auth0 SDK is not behind sign-in');
    assert.ok(sdk.body.length > 0);
    assert.ok(sdk.body.equals(fs.readFileSync(SDK)), 'the production SDK build, byte for byte');
  });

  it('Scenario: Given no session when entry pages are fetched then all are login', async t => {
    const call = await signedOutGateway(t);
    const login = fs.readFileSync(path.join(PUBLIC, 'login.html'));
    const company = [`/c/${ACME.slug}`, `/c/${ACME.slug}/`, `/c/${ACME.slug}/login`];
    for (const route of ['/', '/login', '/login.html', ...company]) {
      const response = await call(route);
      assert.equal(response.status, 200, route);
      assert.ok(response.body.equals(login), `${route} serves login.html byte for byte`);
    }
  });

  const GATED = [
    '/styles.css',
    '/platform.css',
    '/controls.css',
    '/index.html',
    '/web-profile.js',
    '/app.js',
    '/vendor/marked.js',
    '/vendor/purify.js',
  ];
  it('Scenario: Given no session when Workbench files are fetched then each redirects', async t => {
    const call = await signedOutGateway(t);
    for (const route of GATED) {
      const response = await call(route);
      assert.equal(response.status, 302, route);
      assert.equal(response.headers.location, '/login', route);
    }
  });

  it('Scenario: Given login.html when its own assets are listed then each is pre-auth', () => {
    const html = fs.readFileSync(path.join(PUBLIC, 'login.html'), 'utf8');
    const assets = [...html.matchAll(/<(?:script|link|img)\b[^>]*\s(?:src|href)="([^"]+)"/g)].map(
      match => match[1],
    );
    const allowed = new Set([...PRE_AUTH.map(file => `/${file}`), '/vendor/auth0-spa-js.js']);
    assert.ok(assets.length >= 5);
    for (const asset of assets) assert.ok(allowed.has(asset), `${asset} loads before sign-in`);
  });
});

describe('Feature: both servers allow exactly the sources the stylesheets use', () => {
  it('Scenario: Given the desktop runner when it answers then only images add data:', () => {
    assertStylesheetSources(desktopPolicy());
  });

  it('Scenario: Given the web gateway when it serves login then the same sources hold', async t => {
    const call = await signedOutGateway(t);
    const response = await call('/login.css');
    assert.equal(response.status, 200);
    assertStylesheetSources(response.headers['content-security-policy']);
  });
});

class AppElement extends FakeElement {
  querySelector() {
    this.control ||= new AppElement();
    return this.control;
  }

  querySelectorAll() {
    return [];
  }
}

const VIEWS = ['workbench', 'fpreview', 'dojoreview', 'sonarreview', 'settings'];

/**
 * app.js in the fake DOM. By default its start-up is replaced by a seam that hands out showView;
 * with { boot: true } the real initialize() runs against a refused fetch and the given hash, and
 * one [data-go-view] card is offered to its binding.
 */
async function appWithViews({ boot = false, hash = '', goView = 'sonarreview' } = {}) {
  const document = createDocument({ autoCreate: true, readyState: 'loading', Element: AppElement });
  const views = VIEWS.map(name => {
    const view = document.getElementById(`view-${name}`);
    view.hidden = name !== 'workbench';
    return view;
  });
  const node = id => document.getElementById(id);
  const card = new AppElement();
  card.dataset.goView = goView;
  const lists = { '.view': views, '[data-go-view]': [card] };
  const all = selector => lists[selector] ?? [];
  Object.assign(document, { querySelector: node, querySelectorAll: all });
  const window = new EventTarget();
  window.scrollTo = () => {};
  const hashes = [];
  const history = { replaceState: (state, title, url) => hashes.push(url) };
  window.ThreatlintActivityLog = { createActivityLog: () => ({ clear() {} }) };
  window.ThreatlintPlatformControls = {
    batchControls: () => document.createElement('div'),
    reviewOptions: () => ({}),
    setLocked() {},
    workerControl: () => document.createElement('div'),
  };
  const requests = [];
  const refuse = async url => {
    requests.push(url);
    throw new Error(`No request expected: ${url}`);
  };
  const globals = {
    document,
    window,
    localStorage: createStorage(),
    fetch: refuse,
    URL,
    CustomEvent: DetailEvent,
    setTimeout: () => 0,
    clearTimeout() {},
    location: { hash },
    history,
    console,
  };
  const bootstrap =
    '  initialize().catch(error => toast(`Workbench initialization failed: ' +
    '${error.message}`, true));';
  const seam = '  window.viewFixture = { showView };';
  assert.ok(publicSource('app.js').includes(bootstrap), 'app.js still boots this way');
  const transform = source => (boot ? source : replaceOnce(source, bootstrap, seam));
  const events = [];
  for (const type of ['threatlint:triage-source', 'threatlint:view']) {
    document.addEventListener(type, event => events.push([type, { ...event.detail }]));
  }
  loadPublicScript('app.js', globals, { transform });
  // Start-up ends by showing a view; each turn lets one refused request settle.
  for (let turn = 0; turn < 100 && boot && hashes.length === 0; turn += 1) await settle();
  await settle();
  const showView = window.viewFixture?.showView;
  return { showView, node, events, hashes, card, requests };
}

describe('Feature: retired review views still open Finding triage from a deep link', () => {
  const REDIRECTS = [
    ['dojoreview', 'dojo'],
    ['sonarreview', 'sonar'],
  ];
  for (const [view, source] of REDIRECTS) {
    it(`Scenario: Given #${view} when shown then triage opens with ${source} chosen`, async () => {
      const { showView, node, events, hashes } = await appWithViews();
      showView(view);
      assert.deepEqual(hashes, ['#fpreview'], 'the address bar shows the live view');
      assert.deepEqual(events, [
        ['threatlint:triage-source', { source }],
        ['threatlint:view', { view: 'fpreview' }],
      ]);
      assert.equal(node('view-fpreview').hidden, false);
      assert.equal(node(`view-${view}`).hidden, true, 'the retired shell stays hidden');
      assert.equal(node('view-workbench').hidden, true);
      assert.equal(node('breadcrumb-title').textContent, 'Finding triage');
    });
  }

  it('Scenario: Given an unknown view name when it is shown then nothing changes', async () => {
    const { showView, node, events, hashes } = await appWithViews();
    showView('not-a-view');
    assert.deepEqual(events, []);
    assert.deepEqual(hashes, []);
    assert.equal(node('view-workbench').hidden, false);
  });

  for (const [view, source] of REDIRECTS) {
    it(`Scenario: Given #${view} in the address when app.js starts then triage opens`, async () => {
      // The real initialize(): every request is refused, and the hash view still opens last.
      const started = await appWithViews({ boot: true, hash: `#${view}` });
      const { node, events, hashes, requests } = started;
      assert.ok(requests.includes('/api/agents'), 'start-up ran past its first requests');
      assert.deepEqual(hashes, ['#fpreview']);
      assert.deepEqual(events, [
        ['threatlint:triage-source', { source }],
        ['threatlint:view', { view: 'fpreview' }],
      ]);
      assert.equal(node('view-fpreview').hidden, false);
      assert.equal(node(`view-${view}`).hidden, true, 'the retired shell stays hidden');
      assert.equal(node('view-workbench').hidden, true);
    });
  }

  it('Scenario: Given no hash when app.js starts then the Workbench view opens', async () => {
    const { node, events, hashes } = await appWithViews({ boot: true });
    assert.deepEqual(hashes, ['#workbench']);
    assert.deepEqual(events, [['threatlint:view', { view: 'workbench' }]]);
    assert.equal(node('view-workbench').hidden, false);
  });

  it('Scenario: Given a go-view card when clicked once then the view changes once', async () => {
    const { node, events, hashes, card } = await appWithViews({ boot: true });
    events.length = 0;
    card.dispatchEvent(new Event('click'));
    // A second binding of [data-go-view] would announce and rewrite the address twice.
    assert.deepEqual(hashes, ['#workbench', '#fpreview']);
    assert.deepEqual(events, [
      ['threatlint:triage-source', { source: 'sonar' }],
      ['threatlint:view', { view: 'fpreview' }],
    ]);
    assert.equal(node('view-fpreview').hidden, false);
  });
});
