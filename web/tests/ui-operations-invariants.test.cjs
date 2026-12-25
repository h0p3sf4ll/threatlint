'use strict';

// Characterization tests for the Sources page and the Runtime scans page (operations-shared.js,
// sources-page.js, runtime-request.js, runtime-scan.js and operations.js, their composition root),
// run from the real browser scripts against the fake DOM. They pin what a refactor must preserve.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  idsFromIndexHtml,
  loadWithKernel,
  plain,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { router } = require('./helpers/ui-router.cjs');
const { rowsFor } = require('./helpers/hostile-urls.cjs');
const { loadOperations } = require('./helpers/operations-scripts.cjs');

const IDS = idsFromIndexHtml();
// The server's SCM catalogue: [status, fixed sentence] by code.
const { ERRORS: SCM_ERRORS } = require(
  path.join(__dirname, '..', 'lib', 'scm-providers', 'shared.cjs'),
);
const EVENTS = ['workspace', 'runtime-evidence', 'request-context', 'settings-open'];
const GENERIC_SOURCE_ERROR = 'The local runner could not complete this operation.';
const CONNECT_REFUSED =
  'The source connection was not accepted. Check the provider, ' +
  'organization, workspace or group, token permissions, and runner availability before ' +
  'retrying.';

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

/**
 * Loads the Operations scripts on a page built from index.html's ids. `transport: 'profile'`
 * installs a profile-bound fetch and makes the global fetch throw. `before` runs before the
 * scripts load.
 * `ids` replaces the page's ids, `readyState` the document's, `twice` evaluates the scripts a
 * second time, and `resizeObserver` installs a ResizeObserver. The page records each
 * MutationObserver (`observers`), each requested animation frame (`frames`) and each element a
 * ResizeObserver observes (`resized`).
 */
function operationsPage(options = {}) {
  const { route = router([]), transport = 'global', profile = {} } = options;
  const sourcesVisible = options.sourcesVisible ?? false;
  const document = createDocument({ ids: options.ids ?? IDS, readyState: options.readyState });
  const node = id => document.getElementById(id);
  node('view-sources').hidden = !sourcesVisible;
  if (node('view-runtime')) node('view-runtime').hidden = true;
  const observers = [];
  const frames = [];
  const resized = [];
  const requests = [];
  const recorder = async (url, init = {}) => {
    const body = init.body === undefined ? undefined : JSON.parse(init.body);
    const request = { url, method: init.method, init, body };
    // What the token field held at the moment the request left the page.
    request.tokenField = node('scm-token').value;
    requests.push(request);
    return route(request);
  };
  const window = new EventTarget();
  if (transport === 'profile') window.ThreatlintProfile = { ...profile, fetch: recorder };
  else if (Object.keys(profile).length) window.ThreatlintProfile = { ...profile };
  const timers = new Map();
  let nextTimer = 1;
  const emitted = [];
  for (const name of EVENTS) {
    document.addEventListener(`threatlint:${name}`, event => emitted.push([name, event.detail]));
  }
  if (options.before) options.before({ document, node });
  // sources-page.js and runtime-scan.js order their polls and pages through poller-pager.js,
  // loaded after the kernel as on the page.
  const context = loadWithKernel('poller-pager.js', {
    document,
    window,
    fetch: transport === 'profile' ? () => assert.fail('unbound fetch used') : recorder,
    CustomEvent: DetailEvent,
    URL,
    URLSearchParams,
    AbortController,
    TextEncoder,
    MutationObserver: class {
      constructor(callback) {
        this.callback = callback;
        this.targets = [];
        observers.push(this);
      }
      observe(target, init) {
        this.targets.push([target.id, init]);
      }
    },
    ...(options.resizeObserver
      ? {
          ResizeObserver: class {
            constructor(callback) {
              this.callback = callback;
            }
            observe(target) {
              resized.push({ id: target.id, callback: this.callback });
            }
          },
        }
      : {}),
    requestAnimationFrame: callback => frames.push(callback),
    setTimeout: (callback, ms) => {
      const id = nextTimer++;
      timers.set(id, { callback, ms });
      return id;
    },
    clearTimeout: id => {
      timers.delete(id);
    },
  });
  loadOperations(context);
  if (options.twice) loadOperations(context);
  return { document, node, window, requests, timers, emitted, observers, frames, resized };
}

const named = (page, name) => page.emitted.filter(([event]) => event === name);
const statusOf = (page, id = 'runtime-status') => ({
  text: page.node(id).textContent,
  error: page.node(id).classList.contains('error'),
});
const focusedId = page => page.document.activeElement?.id;
const scanPosts = page => page.requests.filter(request => request.url === '/api/runtime/scans');

// --- Runtime scan form helpers

function authorize(page, settings = {}) {
  const { node } = page;
  const target = settings.target ?? 'https://staging.example.com';
  const reason = settings.reason ?? 'Change 42 approves this test window';
  node('runtime-target').value = target;
  node('runtime-target').dispatchEvent(new Event('input'));
  node('runtime-authorization-reason').value = reason;
  node('runtime-authorization-reason').dispatchEvent(new Event('input'));
  node('runtime-allow-private').checked = settings.allowPrivate ?? false;
  node('runtime-allow-private').dispatchEvent(new Event('change'));
  node('runtime-authorized').checked = true;
  node('runtime-authorized').dispatchEvent(new Event('change'));
}

function chooseAuth(page, type, fields = {}) {
  page.node('runtime-auth-type').value = type;
  page.node('runtime-auth-type').dispatchEvent(new Event('change'));
  for (const [key, value] of Object.entries(fields)) page.node(`runtime-auth-${key}`).value = value;
}

function configure(page, settings = {}) {
  const { node } = page;
  node('runtime-paths').value = settings.paths ?? '["/"]';
  node('runtime-assertions').value = settings.assertions ?? '';
  node('runtime-max-requests').value = '20';
  node('runtime-timeout').value = '10000';
  node('runtime-delay').value = '150';
  chooseAuth(page, settings.auth ?? 'none', settings.fields);
}

async function submitScan(page) {
  page.node('runtime-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
  await settle(6);
}

/** A runtime page whose runner accepts scan-1 and then reports `scan` for it. */
function runtimePage(scan, extra = []) {
  return operationsPage({
    route: router([
      ...extra,
      ['/api/runtime/scans', response({ id: 'scan-1' })],
      ['/api/runtime/scans/scan-1', () => response({ id: 'scan-1', status: 'completed', ...scan })],
    ]),
  });
}

/** Runs one submission with the given form settings and reports the outcome. */
async function attempt(settings = {}) {
  const page = runtimePage({});
  configure(page, settings);
  if (settings.roles) settings.roles(page);
  authorize(page, settings);
  await submitScan(page);
  const [sent] = scanPosts(page);
  return { page, sent: sent?.body, ...statusOf(page), focused: focusedId(page) };
}

describe('Feature: the runtime and source transport', () => {
  it(
    'Scenario: Given a profile-bound fetch, when the Sources page loads its connections, ' +
      'then every request uses that fetch with no-store, same-origin, no redirect and no referrer',
    async () => {
      const page = operationsPage({
        transport: 'profile',
        sourcesVisible: true,
        route: router([
          ['/api/management/connections', response({ connections: [] })],
          ['/api/scm/connections', response([])],
        ]),
      });
      await settle(6);
      assert.deepEqual(
        page.requests.map(request => request.url),
        ['/api/management/connections', '/api/scm/connections'],
      );
      for (const { init } of page.requests) {
        assert.deepEqual(plain({ ...init, signal: undefined }), {
          method: 'GET',
          cache: 'no-store',
          credentials: 'same-origin',
          redirect: 'error',
          referrerPolicy: 'no-referrer',
          headers: { Accept: 'application/json' },
        });
      }
    },
  );

  it(
    'Scenario: Given a secret-bearing POST, when it is sent, then the body is JSON and the ' +
      'request still refuses redirects',
    async () => {
      const page = operationsPage({ route: router([[/./, response({}, { status: 400 })]]) });
      page.node('scm-add-connection').click();
      page.node('scm-token').value = 'synthetic-token-value';
      page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(4);
      const [sent] = page.requests;
      assert.equal(sent.url, '/api/scm/connections');
      assert.equal(sent.init.method, 'POST');
      assert.equal(sent.init.redirect, 'error');
      assert.equal(sent.init.cache, 'no-store');
      assert.equal(sent.init.referrerPolicy, 'no-referrer');
      assert.deepEqual(plain(sent.init.headers), {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      });
      assert.deepEqual(sent.body, { provider: 'github', token: 'synthetic-token-value' });
    },
  );
});

// --- Sources page

const LIVE = [
  { id: 'c1', provider: 'github', account: 'acme' },
  { id: 'c2', provider: 'gitlab', account: 'gitlab.com' },
];

function sourcesPage(table = [], live = LIVE) {
  return operationsPage({
    sourcesVisible: true,
    route: router([
      ...table,
      ['/api/management/connections', response({ connections: [] })],
      ['/api/scm/connections', response(live)],
      [/\/repositories\?/, response({ repositories: [], hasMore: false })],
    ]),
  });
}

const repositoryNames = page =>
  [...page.node('scm-repositories').querySelectorAll('.scm-repository-select strong')].map(
    item => item.textContent,
  );
const branchNames = page => page.node('scm-branch').children.map(option => option.value);

async function openCheckout(page) {
  await settle(8);
  page.node('scm-repositories').querySelectorAll('.scm-repository-select')[0].click();
  await settle(6);
}

function checkoutPage(reply) {
  return sourcesPage([
    [
      /c1\/repositories\?/,
      response({
        repositories: [{ id: 'r1', name: 'api', fullName: 'acme/api', defaultBranch: 'main' }],
      }),
    ],
    [/c1\/branches\?/, response({ branches: [{ name: 'dev' }, { name: 'main' }] })],
    ['/api/scm/checkout', reply],
  ]);
}

describe('Feature: Sources page error catalogue and checkout handoff', () => {
  const CATALOGUE = [
    [
      'SCM_CREDENTIALS_REFRESHED',
      'The saved source credentials were refreshed. Refresh Connected ' +
        'accounts and select the repository and branch again.',
    ],
    [
      'SCM_CONNECTION_NOT_FOUND',
      'The source session expired or was disconnected. Refresh ' +
        'Connected accounts and select the repository again.',
    ],
    [
      'SCM_BRANCH_MOVED',
      'The branch changed during checkout. Select it again to pin its latest ' +
        'commit; no workspace was opened.',
    ],
  ];
  for (const [code, message] of CATALOGUE) {
    it(
      `Scenario: Given a checkout refused with ${code}, when the error is shown, ` +
        'then the fixed catalogue text replaces the server text and nothing is re-listed',
      async () => {
        const raw = { code, error: 'raw server detail token=abc' };
        const page = checkoutPage(response(raw, { status: 409 }));
        await openCheckout(page);
        page.node('scm-checkout').click();
        await settle(4);
        assert.deepEqual(statusOf(page, 'scm-status'), { text: message, error: true });
        assert.deepEqual(named(page, 'workspace'), []);
        // The cached connection list is not invalidated by these codes today.
        const listings = page.requests.filter(request => request.url === '/api/scm/connections');
        assert.equal(listings.length, 1);
      },
    );
  }

  it(
    'Scenario: Given an unknown error code with markup, when a checkout fails, ' +
      'then only the generic fallback is shown',
    async () => {
      const raw = { code: 'toString', error: '<img src=x> Raw provider failure.' };
      const page = checkoutPage(response(raw, { status: 500 }));
      await openCheckout(page);
      page.node('scm-checkout').click();
      await settle(4);
      assert.deepEqual(statusOf(page, 'scm-status'), {
        text:
          'The checkout was not acknowledged. Check repository access and the local runner ' +
          'before retrying.',
        error: true,
      });
    },
  );

  it(
    'Scenario: Given a rejected connection with raw server text, when the token is submitted, ' +
      'then the token field is empty before the request and the raw text never appears',
    async () => {
      const reply = response({ error: 'Provider said ghp_synthetic is bad.' }, { status: 401 });
      const page = operationsPage({ route: router([['/api/scm/connections', reply]]) });
      page.node('scm-add-connection').click();
      page.node('scm-token').value = '  synthetic-token  ';
      page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(4);
      const [sent] = page.requests;
      assert.equal(sent.tokenField, '', 'the field is cleared before the request leaves');
      assert.equal(sent.body.token, 'synthetic-token');
      assert.equal(page.node('scm-token').value, '');
      // Only catalogued sentences are appended; the generic transport sentence is not.
      assert.deepEqual(statusOf(page, 'scm-status'), { text: CONNECT_REFUSED, error: true });
      assert.equal(page.node('scm-status').textContent.includes(GENERIC_SOURCE_ERROR), false);
    },
  );

  const connectFailure = async payload => {
    const reply = response(payload, { status: 400 });
    const page = operationsPage({ route: router([['/api/scm/connections', reply]]) });
    page.node('scm-add-connection').click();
    page.node('scm-token').value = 'synthetic-token';
    page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(4);
    return page.node('scm-status').textContent;
  };

  it(
    'Scenario: Given a catalogued refusal, when a connection is rejected, ' +
      'then the catalogue sentence is appended',
    async () => {
      const text = await connectFailure({ code: 'SCM_AUTHORIZATION_FAILED', error: 'raw' });
      assert.equal(
        text,
        `${CONNECT_REFUSED} The source rejected access. Check this account’s ` +
          'repository-read permissions and saved credential.',
      );
    },
  );

  // The client keeps its own copy of these two sentences, equal to the server's text, and never
  // shows the server's own words.
  for (const code of ['SCM_PRIVATE_HOST', 'SCM_INVALID_HOST']) {
    it(
      `Scenario: Given a ${code} refusal, when a connection is rejected, ` +
        "then the catalogue sentence, equal to the server's, is appended",
      async () => {
        const text = await connectFailure({ code, error: 'raw server detail <b>x</b>.' });
        assert.equal(text, `${CONNECT_REFUSED} ${SCM_ERRORS[code][1]}`);
      },
    );
  }

  it(
    'Scenario: Given a checkout refused with SCM_PRIVATE_HOST, when it fails, ' +
      'then the private-network sentence is shown',
    async () => {
      const raw = { code: 'SCM_PRIVATE_HOST', error: 'raw server detail' };
      const page = checkoutPage(response(raw, { status: 400 }));
      await openCheckout(page);
      page.node('scm-checkout').click();
      await settle(4);
      assert.deepEqual(statusOf(page, 'scm-status'), {
        text: SCM_ERRORS.SCM_PRIVATE_HOST[1],
        error: true,
      });
    },
  );

  it(
    'Scenario: Given a connect answer that is not a connection, when it arrives, ' +
      'then only the refusal sentence is shown',
    async () => {
      const reply = response({ unexpected: true });
      const page = operationsPage({ route: router([['/api/scm/connections', reply]]) });
      page.node('scm-add-connection').click();
      page.node('scm-token').value = 'synthetic-token';
      page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(4);
      assert.deepEqual(statusOf(page, 'scm-status'), {
        text: CONNECT_REFUSED,
        error: true,
      });
    },
  );

  it(
    'Scenario: Given the server SCM error codes, when compared with the client catalogue, ' +
      'then exactly the listed codes are left out and the client invents none',
    () => {
      const web = path.join(__dirname, '..');
      const routes = fs.readFileSync(path.join(web, 'lib', 'routes', 'sources.cjs'), 'utf8');
      const raised = [...routes.matchAll(/code: '(SCM_[A-Z_]+)'/g)].map(match => match[1]);
      const server = new Set([...Object.keys(SCM_ERRORS), ...raised]);
      const source = fs.readFileSync(path.join(web, 'public', 'operations-shared.js'), 'utf8');
      const block = /const SOURCE_ERRORS = \{([\s\S]*?)\n {2}\};/.exec(source)[1];
      const client = [...block.matchAll(/^ {4}(SCM_[A-Z_]+):/gm)].map(match => match[1]);
      assert.equal(server.size, 26, 'the 24 catalogue codes and the 2 raised by the routes');
      assert.deepEqual(
        client.filter(code => !server.has(code)),
        [],
      );
      // The browser keeps only fixed sentences; these server codes reach it as the generic one.
      assert.deepEqual([...server].filter(code => !client.includes(code)).sort(), [
        'SCM_INVALID_BRANCH',
        'SCM_INVALID_EMAIL',
        'SCM_INVALID_INPUT',
        'SCM_INVALID_ORGANIZATION',
        'SCM_INVALID_PAGE',
        'SCM_INVALID_PROVIDER',
        'SCM_INVALID_RESPONSE',
        'SCM_INVALID_TOKEN',
        'SCM_LIMIT',
        'SCM_PROVIDER_FAILED',
        'SCM_REPOSITORY_NOT_FOUND',
        'SCM_RESPONSE_TOO_LARGE',
        'SCM_STORAGE_UNAVAILABLE',
      ]);
    },
  );

  /** Submits a token, types into the field while the POST is pending, then answers it. */
  const connectWhilePending = async reply => {
    const gate = deferred();
    const page = operationsPage({
      route: router([
        [
          '/api/scm/connections',
          request => (request.method === 'POST' ? gate.promise.then(() => reply) : response([])),
        ],
        [/\/repositories\?/, response({ repositories: [], hasMore: false })],
      ]),
    });
    page.node('scm-add-connection').click();
    page.node('scm-token').value = 'synthetic-token';
    page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(2);
    page.node('scm-token').value = 'typed-while-pending';
    gate.resolve();
    await settle(6);
    return page;
  };

  it(
    'Scenario: Given a pending connection that is refused, when text is typed into the token ' +
      'field meanwhile, then the field is empty once the refusal arrives',
    async () => {
      const page = await connectWhilePending(response({ error: 'raw' }, { status: 401 }));
      assert.equal(page.node('scm-status').classList.contains('error'), true);
      assert.equal(page.node('scm-token').value, '');
    },
  );

  it(
    'Scenario: Given a pending connection that succeeds, when text is typed into the token ' +
      'field meanwhile, then the field is empty and the new account is listed',
    async () => {
      const reply = response({ id: 'c9', provider: 'github', account: 'acme' });
      const page = await connectWhilePending(reply);
      const listing = page.requests.find(request => request.url.includes('/c9/repositories?'));
      assert.ok(listing, 'the new connection is selected and its repositories are listed');
      assert.equal(page.node('scm-token').value, '');
    },
  );

  it(
    'Scenario: Given a checkout that succeeds, when it is acknowledged, then one workspace ' +
      'handoff carries the session and the displayed path is redacted',
    async () => {
      const payload = {
        sessionId: 'sess-7',
        repoPath: '/work/https://user:pw@git.example/acme?x=1',
        provenance: { commit: 'abc123' },
      };
      const page = checkoutPage(response(payload));
      await openCheckout(page);
      assert.deepEqual(branchNames(page), ['dev', 'main']);
      assert.equal(page.node('scm-branch').value, 'main', 'the default branch is preselected');
      page.node('scm-checkout').click();
      await settle(4);
      const checkout = page.requests.find(request => request.url === '/api/scm/checkout');
      assert.deepEqual(checkout.body, { connectionId: 'c1', repositoryId: 'r1', branch: 'main' });
      assert.deepEqual(
        named(page, 'workspace').map(([, detail]) => plain(detail)),
        [{ sessionId: 'sess-7', repoPath: payload.repoPath }],
      );
      assert.equal(
        page.node('scm-checkout-detail').textContent,
        'Checkout ready · /work/https://git.example/acme · branch main · commit abc123',
      );
    },
  );
});

describe('Feature: saved Settings sources are activated on every listing', () => {
  const SAVED = [
    { id: 's-a', kind: 'scm', provider: 'github', name: 'Work GitHub', organization: 'acme' },
    { id: 's-b', kind: 'scm', provider: 'gitlab', name: 'Default GitLab', isDefault: true },
    { id: 's-off', kind: 'scm', provider: 'github', name: 'Disabled', enabled: false },
    { id: 't-1', kind: 'tracker', provider: 'jira', name: 'Tracker' },
  ];
  const activated = { connection: { id: 'live-b', provider: 'gitlab', account: 'gitlab.com' } };
  const table = [
    ['/api/management/connections', response({ connections: SAVED })],
    ['/api/management/connections/s-b/activate', response(activated)],
    ['/api/management/connections/s-a/activate', response({}, { status: 500 })],
    ['/api/scm/connections', response([])],
    [/\/repositories\?/, response({ repositories: [], hasMore: false })],
  ];
  const activations = page =>
    page.requests
      .filter(request => request.url.endsWith('/activate'))
      .map(request => [request.url.split('/')[4], request.method, request.body]);

  it(
    'Scenario: Given saved sources, when connections are refreshed twice, then each enabled ' +
      'SCM record is activated each time, default first, and a failure stays visible',
    async () => {
      const page = operationsPage({ sourcesVisible: true, route: router(table) });
      await settle(10);
      const once = [
        ['s-b', 'POST', {}],
        ['s-a', 'POST', {}],
      ];
      assert.deepEqual(activations(page), once);
      const rows = page.node('scm-connections').children;
      assert.deepEqual(
        rows.map(row => row.className),
        ['scm-connection selected', 'scm-connection saved'],
      );
      assert.equal(rows[0].querySelector('strong').textContent, 'Default GitLab');
      assert.equal(
        rows[1].querySelector('small').textContent,
        'Saved in Settings · not connected' +
          ' — Could not connect. Check this connection’s token and permissions in Settings, ' +
          'then retry.',
      );
      page.node('scm-refresh-connections').click();
      await settle(10);
      assert.deepEqual(activations(page), [...once, ...once], 'activation is never cached');
    },
  );

  it(
    'Scenario: Given the connections of the open organization, when they are listed, then each with a ' +
      'token is activated, one without is left out, and with none connected the status says what to do',
    async () => {
      const [first, second] = SAVED;
      const connections = [
        { ...first, secrets: [{ label: 'Token' }] },
        { ...second, secrets: [] },
      ];
      const acme = response({ connections, organization: { name: 'Acme' } });
      const page = operationsPage({
        sourcesVisible: true,
        profile: { organization: { id: 'org_acme', name: 'Acme' } },
        route: router([
          [table[0][0], acme],
          ['/activate', response({ error: 'synthetic' }, { status: 502 })],
          ['/api/scm/connections', response([])],
        ]),
      });
      await settle(10);
      assert.deepEqual(activations(page), [[first.id, 'POST', {}]]);
      const rows = page.node('scm-connections').children;
      assert.equal(rows.length, 1);
      assert.ok(rows[0].querySelector('button'), 'Reconnect');
      const status = page.node('scm-status');
      assert.equal(
        status.textContent,
        'No source of Acme is connected. An administrator can add one or check its token in Settings → Integrations. To connect for this session, enter a token.',
      );
      assert.equal(status.classList.contains('error'), false);
    },
  );

  it(
    'Scenario: Given another page, when it calls ThreatlintSources.activateSaved, then the ' +
      'frozen helper activates the saved records again',
    async () => {
      const page = operationsPage({ route: router(table) });
      assert.equal(Object.isFrozen(page.window.ThreatlintSources), true);
      const result = await page.window.ThreatlintSources.activateSaved();
      assert.deepEqual(activations(page), [
        ['s-b', 'POST', {}],
        ['s-a', 'POST', {}],
      ]);
      assert.deepEqual(
        plain(result.map(item => [item.id, item.connected, item.savedConnectionId])),
        [
          ['live-b', true, 's-b'],
          ['settings:s-a', false, 's-a'],
        ],
      );
    },
  );

  it(
    'Scenario: Given a listed Sources page, when source-activated arrives, then the ' +
      'connections are listed and the saved records activated again',
    async () => {
      const page = operationsPage({ sourcesVisible: true, route: router(table) });
      await settle(10);
      const listings = () =>
        page.requests.filter(request => request.url === '/api/scm/connections').length;
      const before = listings();
      page.document.dispatchEvent(
        new DetailEvent('threatlint:source-activated', { detail: { connectionId: 'live-b' } }),
      );
      await settle(10);
      assert.equal(listings(), before + 1);
      assert.equal(activations(page).length, 4);
    },
  );
});

describe('Feature: the checkout and evidence handoffs are dispatched on document and bubble', () => {
  function bubbling(page, name) {
    const flags = [];
    page.document.addEventListener(name, event =>
      flags.push([event.bubbles, event.target === page.document]),
    );
    return flags;
  }

  it(
    'Scenario: Given a checkout that succeeds, when it is acknowledged, then ' +
      'threatlint:workspace goes to document with bubbles true',
    async () => {
      const payload = { sessionId: 'sess-7', repoPath: '/work/acme-api' };
      const page = checkoutPage(response(payload));
      const flags = bubbling(page, 'threatlint:workspace');
      await openCheckout(page);
      page.node('scm-checkout').click();
      await settle(4);
      assert.deepEqual(flags, [[true, true]]);
    },
  );

  it(
    'Scenario: Given a finished runtime scan, when its evidence is handed off, then ' +
      'threatlint:runtime-evidence goes to document with bubbles true',
    async () => {
      const page = runtimePage({ events: ['a'.repeat(100)] });
      const flags = bubbling(page, 'threatlint:runtime-evidence');
      configure(page);
      authorize(page);
      await submitScan(page);
      page.node('runtime-review-evidence').click();
      assert.deepEqual(flags, [[true, true]]);
    },
  );
});

describe('Feature: repository links leave the page only as plain https', () => {
  it(
    'Scenario: Given repository web URLs of several shapes, when they are listed, then only a ' +
      'credential-free, query-free https URL becomes a no-referrer link',
    async () => {
      const urls = [
        'https://github.com/acme/ok',
        'http://github.com/acme/plain-http',
        'https://user:pw@github.com/acme/userinfo',
        'https://github.com/acme/query?x=1',
        'https://github.com/acme/fragment#top',
        'javascript:alert(1)',
      ];
      const repositories = urls.map((webUrl, index) => ({
        id: `r${index}`,
        name: `repo${index}`,
        fullName: `acme/repo${index}`,
        webUrl,
      }));
      const page = sourcesPage([[/c1\/repositories\?/, response({ repositories })]]);
      await settle(8);
      const rows = page.node('scm-repositories').children;
      const links = rows.map(row => row.querySelector('a'));
      const hrefs = links.map(link => link?.href ?? null);
      assert.deepEqual(hrefs, [urls[0], null, null, null, null, null]);
      const [link] = links;
      assert.equal(link.target, '_blank');
      assert.equal(link.rel, 'noopener noreferrer');
      assert.equal(link.referrerPolicy, 'no-referrer');
      assert.equal(link.getAttribute('aria-label'), 'Open acme/repo0 on its source provider');
    },
  );

  it(
    'Scenario: Given every string row of the hostile-URL table as a repository web URL, when ' +
      'listed, then a link appears exactly for the rows the plain column accepts, with that ' +
      'normalized href, and a web URL that is not a string or number never becomes a link',
    async () => {
      const rows = rowsFor('plain').filter(row => typeof row.value === 'string');
      const repositories = [...rows.map(row => row.value), ['https://github.com/acme/array']].map(
        (webUrl, index) => ({
          id: `r${index}`,
          name: `repo${index}`,
          fullName: `a/r${index}`,
          webUrl,
        }),
      );
      const page = sourcesPage([[/c1\/repositories\?/, response({ repositories })]]);
      await settle(8);
      const hrefs = page
        .node('scm-repositories')
        .children.map(row => row.querySelector('a')?.getAttribute('href') ?? null);
      assert.deepEqual(hrefs, [...rows.map(row => row.plain || null), null]);
    },
  );
});

describe('Feature: the latest repository or branch selection wins', () => {
  it(
    'Scenario: Given a slow repository list for the first account, when another account is ' +
      'chosen, then the late answer is dropped and its request was aborted',
    async () => {
      const slow = deferred();
      const page = sourcesPage([
        [/c1\/repositories\?/, () => slow.promise],
        [
          /c2\/repositories\?/,
          response({
            repositories: [{ id: 'w', name: 'web', fullName: 'g/web' }],
          }),
        ],
      ]);
      await settle(8);
      page.node('scm-connections').querySelectorAll('.scm-connection-select')[1].click();
      await settle(6);
      slow.resolve(
        response({ repositories: [{ id: 's', name: 'stale', fullName: 'acme/stale' }] }),
      );
      await settle(6);
      assert.deepEqual(repositoryNames(page), ['web']);
      const first = page.requests.find(request => request.url.includes('/c1/repositories'));
      assert.equal(first.init.signal.aborted, true);
      assert.equal(
        page.node('scm-status').textContent,
        'Repositories loaded. Select one to inspect its branches.',
      );
    },
  );

  it(
    'Scenario: Given a slow branch list, when another repository is chosen, ' +
      "then only the newer repository's branches are offered",
    async () => {
      const slow = deferred();
      const repositories = [
        { id: 'r1', name: 'api', fullName: 'acme/api', defaultBranch: 'main' },
        { id: 'r2', name: 'web', fullName: 'acme/web', defaultBranch: 'dev' },
      ];
      const page = sourcesPage([
        [/c1\/repositories\?/, response({ repositories })],
        [/repositoryId=r1/, () => slow.promise],
        [/repositoryId=r2/, response({ branches: [{ name: 'dev' }] })],
      ]);
      await settle(8);
      const choose = index =>
        page.node('scm-repositories').querySelectorAll('.scm-repository-select')[index].click();
      choose(0);
      await settle(2);
      choose(1);
      await settle(6);
      slow.resolve(response({ branches: [{ name: 'stale' }] }));
      await settle(6);
      assert.deepEqual(branchNames(page), ['dev']);
      assert.equal(page.node('scm-selection').textContent, 'acme/web');
    },
  );
});

// --- Runtime scans page

describe('Feature: runtime evidence is an allowlisted, redacted snapshot', () => {
  const nested = levels => (levels === 0 ? 'leaf' : { d: nested(levels - 1) });
  const scan = {
    status: 'Completed',
    target: 'https://user:pw@staging.example.com/app?token=abc#frag',
    authProfile: { token: 'synthetic-profile-secret' },
    browserHandle: 'synthetic-handle',
    events: [
      'Authorization: Bearer synthetic.jwt.value',
      'sent Basic dXNlcjpwYXNz to the target',
      'password=hunter2, next',
      'client_secret: synthetic-client-secret',
      'see https://u:p@h.example/x?q=1#f done',
      'x'.repeat(40000),
      { message: 'ok', token: 't', apiKey: 'k', headers: { a: 1 }, sessionId: 'sid', note: 'kept' },
    ],
    findings: [
      JSON.parse('{"__proto__":{"polluted":true},"constructor":"c","title":"Open admin"}'),
    ],
    nodes: [{ id: 'n1', kind: 'target', ...nested(14) }],
    edges: Array.from({ length: 2500 }, (_, index) => index),
    coverage: Object.fromEntries(Array.from({ length: 150 }, (_, index) => [`k${index}`, index])),
  };

  async function handoff() {
    const page = runtimePage(scan);
    configure(page);
    authorize(page);
    await submitScan(page);
    page.node('runtime-review-evidence').click();
    const events = named(page, 'runtime-evidence');
    assert.equal(events.length, 1);
    assert.equal(events[0][1].name, 'runtime-evidence.json');
    return JSON.parse(events[0][1].content);
  }

  it(
    'Scenario: Given a terminal scan with credentials in it, when evidence is handed off, ' +
      'then only allowlisted keys remain and secrets, userinfo and queries are redacted',
    async () => {
      const evidence = await handoff();
      assert.deepEqual(Object.keys(evidence).sort(), [
        'coverage',
        'edges',
        'events',
        'findings',
        'id',
        'nodes',
        'status',
        'target',
      ]);
      assert.equal(evidence.status, 'completed');
      assert.equal(evidence.target, 'https://staging.example.com/app');
      assert.deepEqual(evidence.events.slice(0, 5), [
        'Authorization: [redacted]',
        'sent Basic [redacted] to the target',
        'password: [redacted], next',
        'client_secret: [redacted]',
        'see https://h.example/x done',
      ]);
      assert.deepEqual(evidence.events[6], {
        message: 'ok',
        token: '[redacted]',
        apiKey: '[redacted]',
        headers: '[redacted]',
        sessionId: '[redacted]',
        note: 'kept',
      });
      assert.deepEqual(evidence.findings, [{ title: 'Open admin' }]);
      const serialized = JSON.stringify(evidence);
      for (const secret of ['synthetic', 'hunter2', 'polluted', 'u:p@', 'pw@']) {
        assert.equal(serialized.includes(secret), false, secret);
      }
    },
  );

  it(
    'Scenario: Given oversized runner values, when evidence is handed off, then strings, ' +
      'arrays, key counts and nesting depth are capped',
    async () => {
      const evidence = await handoff();
      assert.equal(evidence.events[5].length, 32000);
      assert.equal(evidence.edges.length, 2000);
      assert.equal(Object.keys(evidence.coverage).length, 100);
      let walk = evidence.nodes[0];
      let levels = 0;
      while (typeof walk === 'object') {
        walk = walk.d;
        levels += 1;
      }
      assert.equal(levels, 10);
      assert.equal(walk, '[detail omitted]');
    },
  );

  it(
    'Scenario: Given cookie, token, api key and proxy credentials in events and sensitive keys ' +
      'in an object, when evidence is handed off, then each label and key is redacted',
    async () => {
      const page = runtimePage({
        events: [
          'Set-Cookie: sid=synthetic-a',
          'Cookie: a=synthetic-b; c=d',
          'access_token=synthetic-c&x',
          'refresh-token: synthetic-d',
          'api_key=synthetic-e',
          'Proxy-Authorization: synthetic-f',
          {
            cookie: 'synthetic-g',
            credential: 'synthetic-h',
            storageState: { origins: ['synthetic-i'] },
            localStorage: 'synthetic-j',
            sessionStorage: 'synthetic-k',
            body: 'synthetic-l',
            clientSecret: 'synthetic-m',
            label: 'kept',
          },
        ],
      });
      configure(page);
      authorize(page);
      await submitScan(page);
      page.node('runtime-review-evidence').click();
      const [[, detail]] = named(page, 'runtime-evidence');
      const evidence = JSON.parse(detail.content);
      assert.deepEqual(evidence.events, [
        'Set-Cookie: [redacted]',
        'Cookie: [redacted]',
        'access_token: [redacted]',
        'refresh-token: [redacted]',
        'api_key: [redacted]',
        'Proxy-Authorization: [redacted]',
        {
          cookie: '[redacted]',
          credential: '[redacted]',
          storageState: '[redacted]',
          localStorage: '[redacted]',
          sessionStorage: '[redacted]',
          body: '[redacted]',
          clientSecret: '[redacted]',
          label: 'kept',
        },
      ]);
      assert.equal(detail.content.includes('synthetic'), false);
    },
  );
});

describe('Feature: evidence handoff is limited to real, finished scans under 5 MB', () => {
  const events = (character, count) => Array.from({ length: count }, () => character.repeat(16000));

  it(
    'Scenario: Given a snapshot over 5 MB in UTF-8 bytes, when evidence is handed off, ' +
      'then it is refused even though it has fewer than 5 million characters',
    async () => {
      const page = runtimePage({ events: events('é', 170) });
      configure(page);
      authorize(page);
      await submitScan(page);
      page.node('runtime-review-evidence').click();
      assert.deepEqual(named(page, 'runtime-evidence'), []);
      assert.deepEqual(statusOf(page), {
        text:
          'The evidence snapshot exceeds the shared attachment limit. Download the export and ' +
          'select a narrower scope for specialist review.',
        error: true,
      });
    },
  );

  it(
    'Scenario: Given the same number of ASCII characters, when evidence is handed off, ' +
      'then it is accepted',
    async () => {
      const page = runtimePage({ events: events('a', 170) });
      configure(page);
      authorize(page);
      await submitScan(page);
      page.node('runtime-review-evidence').click();
      assert.equal(named(page, 'runtime-evidence').length, 1);
    },
  );

  it(
    'Scenario: Given a running scan or a demonstration, when the handoff is triggered anyway, ' +
      'then no evidence event is emitted',
    async () => {
      const running = runtimePage({ status: 'running' });
      configure(running);
      authorize(running);
      await submitScan(running);
      running.node('runtime-review-evidence').dispatchEvent(new Event('click'));
      assert.deepEqual(named(running, 'runtime-evidence'), []);
      const demo = operationsPage({
        route: router([['/api/examples/runtime', response({ scan: { id: 'd', status: 'done' } })]]),
      });
      demo.node('runtime-demo').click();
      await settle(4);
      assert.equal(demo.node('runtime-demo-banner').hidden, false);
      demo.node('runtime-review-evidence').dispatchEvent(new Event('click'));
      assert.deepEqual(named(demo, 'runtime-evidence'), []);
    },
  );
});

describe('Feature: a poll answer is accepted only for the scan it asked about', () => {
  it(
    "Scenario: Given the runner answers a poll for scan-1 with another scan's state, when it " +
      'arrives, then nothing is rendered or handed off and polling pauses with an error',
    async () => {
      const page = runtimePage({ id: 'other', findings: [{ title: 'Leaked finding' }] });
      configure(page);
      authorize(page);
      await submitScan(page);
      assert.ok(page.requests.some(request => request.url === '/api/runtime/scans/scan-1'));
      assert.deepEqual(statusOf(page), {
        text:
          'Scan state could not be refreshed. Automatic polling is paused to avoid repeated ' +
          'requests. Use Refresh to resume; the runner may still be active.',
        error: true,
      });
      assert.equal(page.node('runtime-findings-count').textContent, '—');
      assert.equal(page.node('runtime-findings').textContent.includes('Leaked'), false);
      page.node('runtime-review-evidence').dispatchEvent(new Event('click'));
      assert.deepEqual(named(page, 'runtime-evidence'), []);
      assert.equal(page.timers.size, 0, 'a rejected answer schedules no further poll');
    },
  );
});

describe('Feature: runtime target and token endpoint URLs', () => {
  const PRIVATE_MESSAGE = 'This address requires the explicit private-network / loopback opt-in.';
  const SHAPE_MESSAGE =
    'Use an HTTP(S) URL without embedded credentials, query strings, ' + 'or fragments.';
  const PRIVATE_TARGETS = [
    'http://localhost:8080',
    'http://app.localhost',
    'http://printer.local',
    'http://intranet',
    'http://[::1]',
    'http://[::]',
    'http://[fd12::1]',
    'http://[fe80::1]',
    'http://[::ffff:10.0.0.1]',
    'http://0.0.0.0',
    'http://10.1.2.3',
    'http://127.0.0.1',
    'http://169.254.169.254',
    'http://172.16.0.1',
    'http://172.31.255.255',
    'http://192.168.0.1',
    'http://100.64.0.1',
    'http://100.127.255.255',
    'http://2130706433',
    'http://0x7f.1',
  ];
  for (const target of PRIVATE_TARGETS) {
    it(
      `Scenario: Given the private target ${target}, when it is submitted without the opt-in, ` +
        'then it is refused, and accepted once the opt-in is ticked',
      async () => {
        const refused = await attempt({ target });
        assert.equal(refused.sent, undefined);
        assert.deepEqual(
          [refused.text, refused.error, refused.focused],
          [PRIVATE_MESSAGE, true, 'runtime-allow-private'],
        );
        const allowed = await attempt({ target, allowPrivate: true });
        assert.equal(allowed.sent.target, new URL(target).href);
        assert.equal(allowed.sent.authorization.allowPrivate, true);
      },
    );
  }

  const PUBLIC_TARGETS = [
    'https://172.32.0.1',
    'https://100.128.0.1',
    'https://8.8.8.8',
    'https://example.com/app',
    'http://[2001:db8::1]',
  ];
  for (const target of PUBLIC_TARGETS) {
    it(
      `Scenario: Given the public target ${target}, when it is submitted without the opt-in, ` +
        'then it is accepted',
      async () => {
        const { sent } = await attempt({ target });
        assert.equal(sent.target, new URL(target).href);
        assert.equal(sent.authorization.allowPrivate, false);
      },
    );
  }

  const MALFORMED = [
    ['not a url', 'Enter a complete HTTP(S) URL.'],
    ['ftp://example.com/files', SHAPE_MESSAGE],
    ['https://user:pw@example.com', SHAPE_MESSAGE],
    ['https://example.com/?q=1', SHAPE_MESSAGE],
    ['https://example.com/#top', SHAPE_MESSAGE],
  ];
  for (const [target, message] of MALFORMED) {
    it(
      `Scenario: Given the target ${JSON.stringify(target)}, when it is submitted, ` +
        'then it is refused at the target field',
      async () => {
        const result = await attempt({ target });
        assert.equal(result.sent, undefined);
        assert.deepEqual([result.text, result.focused], [message, 'runtime-target']);
      },
    );
  }

  it(
    'Scenario: Given an unchecked authorization box, when a scan is submitted, ' +
      'then it is refused before any URL is read',
    async () => {
      const page = runtimePage({});
      configure(page);
      authorize(page);
      page.node('runtime-authorized').checked = false;
      await submitScan(page);
      assert.deepEqual(scanPosts(page), []);
      assert.equal(
        statusOf(page).text,
        'Explicitly authorize this target and scope before continuing.',
      );
      assert.equal(focusedId(page), 'runtime-authorized');
    },
  );

  const client = { clientId: 'test-app', clientSecret: ' secret with spaces ' };
  it(
    'Scenario: Given a remote plain-http token endpoint, when OAuth is configured, ' +
      'then it is refused while a remote http form-login endpoint is not',
    async () => {
      const fields = { ...client, tokenUrl: 'http://idp.example.com/token' };
      const refused = await attempt({ auth: 'oauth-client-credentials', fields });
      assert.equal(refused.sent, undefined);
      assert.deepEqual(
        [refused.text, refused.focused],
        ['A remote token endpoint must use HTTPS.', 'runtime-auth-tokenUrl'],
      );
      const login = { loginUrl: 'http://app.example.com/login', username: 'u', password: 'p' };
      const accepted = await attempt({ auth: 'form-login', fields: login });
      assert.equal(accepted.sent.auth.loginUrl, 'http://app.example.com/login');
    },
  );

  it(
    'Scenario: Given a loopback http token endpoint, when OAuth is configured, ' +
      "then it needs the opt-in and then keeps the secret's spaces",
    async () => {
      const fields = { ...client, tokenUrl: 'http://127.0.0.1:9000/token', scope: 'api.read' };
      const refused = await attempt({ auth: 'oauth-client-credentials', fields });
      assert.equal(refused.text, PRIVATE_MESSAGE);
      const accepted = await attempt({
        auth: 'oauth-client-credentials',
        fields,
        allowPrivate: true,
      });
      assert.deepEqual(accepted.sent.auth, {
        type: 'oauth-client-credentials',
        tokenUrl: 'http://127.0.0.1:9000/token',
        clientId: 'test-app',
        clientSecret: ' secret with spaces ',
        scope: 'api.read',
      });
    },
  );
});

describe('Feature: scan paths and assertions are origin-relative and normalized', () => {
  const SHAPE =
    'Use origin-relative paths beginning with /, without query strings, fragments, ' +
    'whitespace, or encoded separators.';
  const NORMAL = 'Use normalized paths without dot-segment traversal or URL encoding changes.';
  const COUNT = 'Provide between 1 and 100 explicit paths in a JSON array.';
  const CASES = [
    [['api'], SHAPE],
    [['//evil.example'], SHAPE],
    [['/a?b'], SHAPE],
    [['/a#b'], SHAPE],
    [['/a b'], SHAPE],
    [['/a\\b'], SHAPE],
    [['/a/%2Fb'], SHAPE],
    [['/a/%5c'], SHAPE],
    [['/a%3f'], SHAPE],
    [['/a%23'], SHAPE],
    [['/a%00'], SHAPE],
    [['/a%1f'], SHAPE],
    [['/a%7F'], SHAPE],
    [['/a\u0001'], SHAPE],
    [['/a\u007f'], SHAPE],
    [[1], SHAPE],
    [[`/${'a'.repeat(2048)}`], SHAPE],
    [['/a/../b'], NORMAL],
    [['/./a'], NORMAL],
    [['/%2e%2e/admin'], NORMAL],
    [['/ü'], NORMAL],
    [['/a<b'], NORMAL],
    [[], COUNT],
    [Array.from({ length: 101 }, (_, index) => `/p${index}`), COUNT],
    [{ path: '/' }, COUNT],
  ];
  for (const [paths, message] of CASES) {
    const label = JSON.stringify(paths).slice(0, 40);
    it(`Scenario: Given the paths ${label}, when a scan is submitted, then it is refused`, async () => {
      const result = await attempt({ paths: JSON.stringify(paths) });
      assert.equal(result.sent, undefined);
      assert.deepEqual([result.text, result.focused], [message, 'runtime-paths']);
    });
  }

  it('Scenario: Given paths that are not JSON, when a scan is submitted, then it is refused', async () => {
    const result = await attempt({ paths: '/admin' });
    assert.equal(result.text, 'Paths must be a JSON array, for example ["/", "/api/private"].');
  });

  it(
    'Scenario: Given 100 paths with duplicates, when a scan is submitted, ' +
      'then it is accepted with each path once',
    async () => {
      const paths = [...Array.from({ length: 99 }, (_, index) => `/p${index}`), '/p0'];
      const { sent } = await attempt({ paths: JSON.stringify(paths) });
      assert.equal(sent.paths.length, 99);
      assert.deepEqual(sent.limits, { maxRequests: 20, timeoutMs: 10000, delayMs: 150 });
    },
  );

  const ASSERTION =
    'Each assertion needs an in-scope path and an array of numeric HTTP ' +
    'statuses, such as [401,403].';
  const ASSERTIONS = [
    [[{ path: '/other', expectedAnonymousStatus: [401] }], ASSERTION],
    [[{ path: '/', expectedAnonymousStatus: [99] }], ASSERTION],
    [[{ path: '/', expectedAnonymousStatus: [] }], ASSERTION],
    [[{ path: '/', expectedAnonymousStatus: ['401'] }], ASSERTION],
    [
      Array.from({ length: 101 }, () => ({ path: '/', expectedAnonymousStatus: [401] })),
      'Assertions must be a JSON array with at most 100 entries.',
    ],
  ];
  for (const [assertions, message] of ASSERTIONS) {
    const label = JSON.stringify(assertions).slice(0, 50);
    it(`Scenario: Given the assertions ${label}, when a scan is submitted, then it is refused`, async () => {
      const result = await attempt({ assertions: JSON.stringify(assertions) });
      assert.equal(result.sent, undefined);
      assert.deepEqual([result.text, result.focused], [message, 'runtime-assertions']);
    });
  }

  it(
    'Scenario: Given an in-scope assertion, when a scan is submitted, then repeated statuses ' +
      'are sent once, and an authenticated scan must compare anonymously',
    async () => {
      const assertions = JSON.stringify([{ path: '/', expectedAnonymousStatus: [401, 401, 403] }]);
      const { sent } = await attempt({ assertions });
      assert.deepEqual(sent.assertions, [{ path: '/', expectedAnonymousStatus: [401, 403] }]);
      const bearer = await attempt({ assertions, auth: 'bearer', fields: { token: 'tkn' } });
      assert.equal(bearer.sent, undefined);
      assert.equal(bearer.focused, 'runtime-compare-anonymous');
    },
  );
});

describe('Feature: custom headers, cookies and imported browser state', () => {
  const HEADER =
    'Use distinct valid header names, string values without line breaks, and no ' +
    'transport or proxy headers.';
  const REFUSED = [
    '{"Host":"x"}',
    '{"content-length":"1"}',
    '{"Transfer-Encoding":"chunked"}',
    '{"Connection":"close"}',
    '{"Proxy-Authorization":"Basic x"}',
    '{"Proxy-Connection":"x"}',
    '{"__proto__":"x"}',
    '{"constructor":"x"}',
    '{"prototype":"x"}',
    '{"X-A":"1","x-a":"2"}',
    '{"X-A":"a\\r\\nInjected: 1"}',
    '{"X-A":"a\\n"}',
    '{"X-A":"a\\u0000"}',
    '{"Bad Name":"x"}',
    '{"X-A":1}',
  ];
  for (const headers of REFUSED) {
    it(`Scenario: Given the headers ${headers}, when they are submitted, then they are refused`, async () => {
      const result = await attempt({ auth: 'headers', fields: { headers } });
      assert.equal(result.sent, undefined);
      assert.deepEqual([result.text, result.focused], [HEADER, 'runtime-auth-headers']);
    });
  }

  const many = JSON.stringify(
    Object.fromEntries(Array.from({ length: 31 }, (_, index) => [`X-H${index}`, 'v'])),
  );
  const COUNTS = [
    ['{}', 'Provide between 1 and 30 explicit headers in a JSON object.'],
    ['["X-A"]', 'Provide between 1 and 30 explicit headers in a JSON object.'],
    [many, 'Provide between 1 and 30 explicit headers in a JSON object.'],
    ['X-A: 1', 'Headers must be a JSON object of header names and string values.'],
  ];
  for (const [headers, message] of COUNTS) {
    it(`Scenario: Given the headers ${headers.slice(0, 30)}, when submitted, then refused`, async () => {
      const result = await attempt({ auth: 'headers', fields: { headers } });
      assert.equal(result.text, message);
    });
  }

  it(
    'Scenario: Given an Authorization header and a tab in a value, when submitted, ' +
      'then they are sent as given',
    async () => {
      const headers = '{"Authorization":"Bearer t","X-Test":"a\\tb"}';
      const { sent } = await attempt({ auth: 'headers', fields: { headers } });
      assert.deepEqual(sent.auth, {
        type: 'headers',
        headers: { Authorization: 'Bearer t', 'X-Test': 'a\tb' },
      });
    },
  );

  it('Scenario: Given a cookie header with a line break, when submitted, then it is refused', async () => {
    const result = await attempt({ auth: 'cookie', fields: { cookie: 'a=b\nc=d' } });
    assert.equal(result.text, 'Enter a single Cookie header without line breaks.');
  });

  const cookie = index => ({ name: `c${index}`, value: 'v', domain: 'staging.example.com' });
  it(
    'Scenario: Given browser state with extra data, when submitted, then only allowlisted ' +
      'cookie fields are sent and origins are discarded',
    async () => {
      const storageState = JSON.stringify({
        cookies: [{ ...cookie(0), path: '/', secure: true, sameSite: 'Lax', evil: 'x', toJSON: 1 }],
        origins: [
          {
            origin: 'https://staging.example.com',
            localStorage: [{ name: 't', value: 'v' }],
          },
        ],
      });
      const { sent } = await attempt({ auth: 'browser-state', fields: { storageState } });
      assert.deepEqual(sent.auth, {
        type: 'browser-state',
        storageState: { cookies: [{ ...cookie(0), path: '/', secure: true, sameSite: 'Lax' }] },
      });
    },
  );

  const STATES = [
    [
      { cookies: Array.from({ length: 201 }, (_, index) => cookie(index)) },
      'Browser state must include a cookies array with at most 200 cookies.',
    ],
    [{ origins: [] }, 'Browser state must include a cookies array with at most 200 cookies.'],
    [
      { cookies: [{ name: 'a', value: 'b\nc' }] },
      'Every browser cookie needs a name and value without control characters.',
    ],
    [
      { cookies: [{ name: 'a' }] },
      'Every browser cookie needs a name and value without control characters.',
    ],
  ];
  for (const [state, message] of STATES) {
    it(
      `Scenario: Given the browser state ${JSON.stringify(state).slice(0, 40)}, when submitted, ` +
        'then it is refused',
      async () => {
        const result = await attempt({
          auth: 'browser-state',
          fields: { storageState: JSON.stringify(state) },
        });
        assert.equal(result.sent, undefined);
        assert.deepEqual([result.text, result.focused], [message, 'runtime-auth-storageState']);
      },
    );
  }

  it('Scenario: Given exactly 200 cookies, when submitted, then they are accepted', async () => {
    const cookies = Array.from({ length: 200 }, (_, index) => cookie(index));
    const storageState = JSON.stringify({ cookies });
    const { sent } = await attempt({ auth: 'browser-state', fields: { storageState } });
    assert.equal(sent.auth.storageState.cookies.length, 200);
  });
});

describe('Feature: credentials in the runtime form are ephemeral', () => {
  it(
    'Scenario: Given a bearer token and a role secret, when the scan is submitted, then both ' +
      'are sent once and their inputs are emptied',
    async () => {
      const roles = page => {
        page.node('runtime-add-role').click();
        const row = page.node('runtime-roles').children[0];
        row.querySelector('[data-role="label"]').value = 'viewer';
        row.querySelector('[data-role="secret"]').value = 'role-user:role pass';
        row.querySelector('[data-role="type"]').value = 'basic';
      };
      const result = await attempt({ auth: 'bearer', fields: { token: ' primary-token ' }, roles });
      assert.deepEqual(result.sent.auth, { type: 'bearer', token: 'primary-token' });
      assert.deepEqual(result.sent.roles, [
        { label: 'viewer', auth: { type: 'basic', username: 'role-user', password: 'role pass' } },
      ]);
      assert.equal(result.page.node('runtime-auth-token').value, '');
      const secret = result.page.node('runtime-roles').querySelector('[data-role="secret"]');
      assert.equal(secret.value, '');
      assert.equal(
        result.page.node('runtime-roles').querySelector('[data-role="label"]').value,
        'viewer',
        'only the secret is cleared',
      );
    },
  );

  it(
    'Scenario: Given a typed secret, when the authentication type changes, ' +
      'then the new fields start empty',
    () => {
      const page = operationsPage();
      chooseAuth(page, 'basic', { username: 'u', password: 'p' });
      chooseAuth(page, 'bearer');
      assert.equal(page.node('runtime-auth-token').value, '');
      assert.equal(page.node('runtime-auth-password'), null);
    },
  );

  it(
    'Scenario: Given pending source pages and a pending poll, when the page is hidden, ' +
      'then all three requests are aborted and the token and auth inputs are cleared',
    async () => {
      const hold = deferred();
      const repositories = [{ id: 'r1', name: 'api', fullName: 'acme/api', defaultBranch: 'main' }];
      let repositoryCalls = 0;
      const page = operationsPage({
        sourcesVisible: true,
        route: router([
          ['/api/management/connections', response({ connections: [] })],
          ['/api/scm/connections', response(LIVE)],
          [
            /repositories\?/,
            () => (repositoryCalls++ ? hold.promise : response({ repositories, hasMore: true })),
          ],
          [/branches\?/, () => hold.promise],
          ['/api/runtime/scans', response({ id: 'scan-1' })],
          ['/api/runtime/scans/scan-1', () => hold.promise],
        ]),
      });
      await settle(8);
      page.node('scm-repositories').querySelectorAll('.scm-repository-select')[0].click();
      page.node('scm-repositories-more').click();
      configure(page, { auth: 'bearer', fields: { token: 'tkn' } });
      authorize(page);
      await submitScan(page);
      chooseAuth(page, 'basic', { username: 'typed-user', password: 'typed-pass' });
      page.node('scm-token').value = 'typed-token';
      page.window.dispatchEvent(new Event('pagehide'));
      const pending = ['/repositories?search=&page=2', '/branches?', '/api/runtime/scans/scan-1'];
      for (const part of pending) {
        const request = page.requests.find(item => item.url.includes(part));
        assert.equal(request.init.signal.aborted, true, part);
      }
      assert.equal(page.node('scm-token').value, '');
      assert.equal(page.node('runtime-auth-username').value, '');
      assert.equal(page.node('runtime-auth-password').value, '');
      assert.equal(
        page.node('runtime-browser-status').textContent,
        'Browser session cleared from ' +
          'this form. Runner-held sessions expire separately; close any sign-in window you no ' +
          'longer need.',
      );
      hold.resolve(response({ id: 'scan-1', status: 'running' }));
      await settle(6);
      assert.equal(page.timers.size, 0, 'an aborted poll schedules nothing');
    },
  );
});

describe('Feature: a manual browser session is bound to its exact scope', () => {
  const SESSION_TYPE = 'browser-session';
  const SESSION_AUTH = { type: SESSION_TYPE, sessionId: 'sess-9' };
  function browserPage() {
    const page = operationsPage({
      route: router([
        ['/api/runtime/auth/browser/start', response({ id: 'b-1', mode: 'interactive' })],
        ['/api/runtime/auth/browser/b-1/finish', response({ id: 'sess-9', type: SESSION_TYPE })],
        ['/api/runtime/scans', response({ id: 'scan-1' })],
        ['/api/runtime/scans/scan-1', response({ id: 'scan-1', status: 'running' })],
      ]),
    });
    configure(page, { auth: 'browser-session' });
    authorize(page);
    return page;
  }
  async function signIn(page) {
    page.node('runtime-browser-start').click();
    await settle(4);
    page.node('runtime-browser-finish').click();
    await settle(4);
  }
  const edit = (page, id, value) => {
    page.node(id).value = value;
    page.node(id).dispatchEvent(new Event('input'));
  };
  const reauthorize = page => {
    page.node('runtime-authorized').checked = true;
    page.node('runtime-authorized').dispatchEvent(new Event('change'));
  };

  it(
    'Scenario: Given a finished sign-in for this scope, when the scan is submitted, ' +
      'then it carries only the runner session id',
    async () => {
      const page = browserPage();
      await signIn(page);
      const start = page.requests.find(request => request.url.endsWith('/browser/start'));
      assert.deepEqual(start.body, {
        target: 'https://staging.example.com/',
        authorization: {
          confirmed: true,
          allowPrivate: false,
          reason: 'Change 42 approves this test window',
        },
      });
      assert.equal(page.node('runtime-start').disabled, false);
      await submitScan(page);
      assert.deepEqual(scanPosts(page)[0].body.auth, SESSION_AUTH);
    },
  );

  for (const [id, value] of [
    ['runtime-target', 'https://other.example.com'],
    ['runtime-authorization-reason', 'A different approval'],
  ]) {
    it(
      `Scenario: Given a finished sign-in, when ${id} changes, then the session is dropped, ` +
        'the authorization box is unchecked and a scan is refused',
      async () => {
        const page = browserPage();
        await signIn(page);
        edit(page, id, value);
        assert.equal(page.node('runtime-authorized').checked, false);
        assert.equal(
          page.node('runtime-browser-status').textContent,
          'The target or authorization ' +
            'changed. Complete manual sign-in again for the new scope.',
        );
        reauthorize(page);
        await submitScan(page);
        assert.deepEqual(scanPosts(page), []);
        assert.equal(
          statusOf(page).text,
          'Finish manual browser sign-in for this exact target and ' + 'authorization first.',
        );
        assert.equal(focusedId(page), 'runtime-browser-start');
      },
    );
  }

  it(
    'Scenario: Given a finished sign-in, when the private-network opt-in is toggled, ' +
      'then the session is dropped',
    async () => {
      const page = browserPage();
      await signIn(page);
      page.node('runtime-allow-private').checked = true;
      page.node('runtime-allow-private').dispatchEvent(new Event('change'));
      assert.equal(page.node('runtime-authorized').checked, false);
      assert.match(page.node('runtime-browser-status').textContent, /^The target or authorization/);
    },
  );

  it(
    'Scenario: Given a finished sign-in, when only the paths change, then the authorization ' +
      'box is unchecked but the session for the same scope is kept',
    async () => {
      const page = browserPage();
      await signIn(page);
      edit(page, 'runtime-paths', '["/", "/admin"]');
      assert.equal(page.node('runtime-authorized').checked, false);
      reauthorize(page);
      await submitScan(page);
      assert.deepEqual(scanPosts(page)[0].body.auth, SESSION_AUTH);
    },
  );
});

describe('Feature: web and source-mode limits on the runtime form', () => {
  function withPicker({ document, node }) {
    const picker = node('runtime-auth-type');
    const wrapper = document.createElement('div');
    wrapper.append(picker);
    for (const value of ['none', 'browser-session', 'browser-state']) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = value;
      picker.append(option);
    }
    picker.value = 'browser-session';
  }

  it(
    'Scenario: Given the web app profile, when it is ready, then manual browser sign-in is ' +
      'disabled and the picker moves to imported browser state',
    async () => {
      const profile = { web: true, ready: Promise.resolve() };
      const page = operationsPage({ profile, before: withPicker });
      await settle(2);
      const picker = page.node('runtime-auth-type');
      const manual = picker.querySelector('option[value="browser-session"]');
      assert.equal(manual.disabled, true);
      assert.equal(manual.textContent, 'Manual browser sign-in · desktop only');
      assert.equal(picker.value, 'browser-state');
      assert.equal(picker.nextElementSibling.id, 'runtime-web-auth-note');
      assert.equal(
        picker.getAttribute('aria-describedby'),
        'runtime-auth-help runtime-web-auth-note',
      );
      assert.match(page.node('runtime-auth-help').textContent, /^Paste browser storage-state JSON/);
    },
  );

  it(
    'Scenario: Given the desktop app, when the profile is ready, ' +
      'then manual browser sign-in stays available',
    async () => {
      const page = operationsPage({ profile: { ready: Promise.resolve() }, before: withPicker });
      await settle(2);
      const picker = page.node('runtime-auth-type');
      assert.equal(picker.querySelector('option[value="browser-session"]').disabled, false);
      assert.equal(picker.value, 'browser-session');
    },
  );

  it(
    'Scenario: Given source mode, when it is chosen and submitted, then the target is pinned ' +
      'to http://127.0.0.1 with private access and the request budget is cut to 40',
    async () => {
      const page = operationsPage({
        route: router([['/api/runtime/scans', response({ id: 'scan-1' })]]),
        before: ({ document, node }) => {
          const field = document.createElement('div');
          field.className = 'operations-field';
          field.append(node('runtime-target'));
          document.createElement('label').append(node('runtime-allow-private'));
        },
      });
      configure(page);
      authorize(page, { target: 'https://ignored.example.com' });
      page.node('runtime-max-requests').value = '100';
      page.node('runtime-source-mode').value = 'source';
      page.node('runtime-source-mode').dispatchEvent(new Event('change'));
      assert.equal(page.node('runtime-max-requests').value, '40');
      assert.equal(page.node('runtime-target').disabled, true);
      assert.equal(named(page, 'request-context').length, 1);
      page.node('runtime-source-build').checked = true;
      page.node('runtime-source-url').value = 'https://github.com/acme/api';
      page.node('runtime-source-branch').value = 'main';
      page.node('runtime-source-anonymous').checked = true;
      await submitScan(page);
      const { body } = scanPosts(page)[0];
      assert.equal(body.target, 'http://127.0.0.1');
      assert.equal(body.authorization.allowPrivate, true);
      assert.equal(body.limits.maxRequests, 40);
      assert.deepEqual(body.source, {
        url: 'https://github.com/acme/api',
        branch: 'main',
        confirmBuild: true,
        anonymousConfirmed: true,
      });
    },
  );

  it(
    'Scenario: Given a published context with model keys, when a source-mode scan uses the open ' +
      'workspace, then only the workspace id leaves the page',
    async () => {
      const page = operationsPage({
        route: router([['/api/runtime/scans', response({ id: 'scan-1' })]]),
      });
      const settings = { provider: 'openai', apiKey: 'synthetic-model-key' };
      const detail = { settings, session: { id: 'ws-1', repoPath: '/repos/api' } };
      page.document.dispatchEvent(new DetailEvent('threatlint:context', { detail }));
      configure(page);
      authorize(page);
      page.node('runtime-source-mode').value = 'source';
      page.node('runtime-source-build').checked = true;
      page.node('runtime-source-workspace').checked = true;
      page.node('runtime-source-anonymous').checked = true;
      await submitScan(page);
      const { body } = scanPosts(page)[0];
      assert.deepEqual(body.source, {
        workspaceId: 'ws-1',
        confirmBuild: true,
        anonymousConfirmed: true,
      });
      assert.equal(
        JSON.stringify(page.requests.map(request => request.body)).includes('synthetic-model-key'),
        false,
      );
    },
  );
});

// --- Polling and paging: one poll at a time, and the latest page wins

const pollsOf = page =>
  page.requests.filter(request => request.url === '/api/runtime/scans/scan-1');
const scanState = status => response({ id: 'scan-1', status });
const timerDelays = page => [...page.timers.values()].map(timer => timer.ms);

/** Runs the one pending timer, as the clock would. */
function fireTimer(page) {
  const [[id, timer]] = [...page.timers];
  page.timers.delete(id);
  timer.callback();
}

/** A started scan-1 whose polls are each held until the test answers them, in order. */
async function pollingPage() {
  const answers = [];
  const page = operationsPage({
    route: router([
      ['/api/runtime/scans', response({ id: 'scan-1' })],
      [
        '/api/runtime/scans/scan-1',
        () => {
          const held = deferred();
          answers.push(held);
          return held.promise;
        },
      ],
      [/\/scan-1\/cancel$/, response({})],
    ]),
  });
  configure(page);
  authorize(page);
  await submitScan(page);
  return { page, answers };
}

/** A fetch answer that never arrives and rejects with AbortError once its signal is aborted. */
const abortable = request =>
  new Promise((_resolve, reject) => {
    request.init.signal.addEventListener('abort', () =>
      reject(new DOMException('The request was aborted.', 'AbortError')),
    );
  });

describe('Feature: the runtime scan is polled one request at a time', () => {
  it(
    'Scenario: Given a live answer, when it arrives, then exactly one 1200 ms timer is pending ' +
      'and the next request leaves only when it fires',
    async () => {
      const { page, answers } = await pollingPage();
      assert.equal(pollsOf(page).length, 1);
      answers[0].resolve(scanState('running'));
      await settle(6);
      assert.deepEqual(timerDelays(page), [1200]);
      assert.equal(pollsOf(page).length, 1);
      fireTimer(page);
      await settle(2);
      assert.equal(pollsOf(page).length, 2);
      assert.equal(page.timers.size, 0, 'nothing is scheduled while a poll is in flight');
    },
  );

  it(
    'Scenario: Given a poll a timer started, while it is in flight, then Refresh and the ' +
      'evidence handoff are disabled, and after a finished answer both are enabled',
    async () => {
      const { page, answers } = await pollingPage();
      answers[0].resolve(scanState('running'));
      await settle(6);
      assert.equal(page.node('runtime-refresh').disabled, false, 'enabled while waiting');
      fireTimer(page);
      await settle(2);
      assert.equal(page.node('runtime-refresh').disabled, true);
      assert.equal(page.node('runtime-review-evidence').disabled, true);
      answers[1].resolve(scanState('completed'));
      await settle(6);
      assert.equal(page.node('runtime-refresh').disabled, false);
      assert.equal(page.node('runtime-review-evidence').disabled, false);
      assert.equal(page.timers.size, 0);
    },
  );

  it('Scenario: Given a poll in flight, when Refresh is clicked anyway, then no request is sent', async () => {
    const { page } = await pollingPage();
    assert.equal(page.node('runtime-refresh').disabled, true);
    page.node('runtime-refresh').dispatchEvent(new Event('click'));
    await settle(2);
    assert.equal(pollsOf(page).length, 1);
  });

  it(
    'Scenario: Given polling paused by an error, when Refresh is clicked, then exactly one ' +
      'request is sent',
    async () => {
      const { page, answers } = await pollingPage();
      answers[0].resolve(response({}, { status: 500 }));
      await settle(6);
      assert.match(statusOf(page).text, /^Scan state could not be refreshed\. Automatic polling/);
      assert.equal(page.timers.size, 0);
      page.node('runtime-refresh').click();
      await settle(2);
      assert.equal(pollsOf(page).length, 2);
      assert.equal(page.node('runtime-refresh').disabled, true);
    },
  );

  it(
    'Scenario: Given a live scan, when the page is hidden and then restored from the ' +
      'back/forward cache, then the timer is gone and only the persisted pageshow polls',
    async () => {
      const { page, answers } = await pollingPage();
      answers[0].resolve(scanState('running'));
      await settle(6);
      page.window.dispatchEvent(new Event('pagehide'));
      assert.equal(page.timers.size, 0);
      page.window.dispatchEvent(new Event('pageshow'));
      await settle(2);
      assert.equal(pollsOf(page).length, 1, 'a fresh pageshow does not poll');
      const restored = new Event('pageshow');
      restored.persisted = true;
      page.window.dispatchEvent(restored);
      await settle(2);
      assert.equal(pollsOf(page).length, 2);
    },
  );

  it(
    'Scenario: Given a live scan waiting for its next poll, when Stop is clicked, then one ' +
      'refresh follows the cancel request and the waiting timer is cleared',
    async () => {
      const { page, answers } = await pollingPage();
      answers[0].resolve(scanState('running'));
      await settle(6);
      assert.equal(page.timers.size, 1);
      page.node('runtime-cancel').click();
      await settle(6);
      const urls = page.requests.map(request => request.url);
      assert.deepEqual(urls.slice(-2), [
        '/api/runtime/scans/scan-1/cancel',
        '/api/runtime/scans/scan-1',
      ]);
      assert.equal(pollsOf(page).length, 2);
      assert.equal(page.timers.size, 0);
    },
  );
});

describe('Feature: repository and branch lists load more pages', () => {
  const PAGE_ONE = [
    { id: 'a', name: 'alpha', fullName: 'acme/alpha', defaultBranch: 'main' },
    { id: 'b', name: 'beta', fullName: 'acme/beta' },
  ];
  const repositoryPages = (...extra) =>
    sourcesPage([
      ...extra,
      [/c1\/repositories\?search=&page=1$/, response({ repositories: PAGE_ONE, hasMore: true })],
    ]);
  const pageOf = (page, part) => page.requests.filter(request => request.url.includes(part));

  it(
    'Scenario: Given more repositories, when More is clicked, then page 2 is requested, items ' +
      'are merged by id and the next page number comes from the payload',
    async () => {
      const page = repositoryPages(
        [
          /c1\/repositories\?search=&page=2$/,
          response({
            repositories: [
              { id: 'b', name: 'beta-2', fullName: 'acme/beta' },
              { id: 'c', name: 'gamma', fullName: 'acme/gamma' },
            ],
            page: 5,
            hasMore: true,
          }),
        ],
        [/c1\/repositories\?search=&page=6$/, response({ repositories: [], hasMore: false })],
      );
      await settle(8);
      assert.equal(page.node('scm-repositories-more').hidden, false);
      page.node('scm-repositories-more').click();
      await settle(6);
      assert.deepEqual(repositoryNames(page), ['alpha', 'beta-2', 'gamma']);
      assert.equal(page.node('scm-repository-count').textContent, '3 LOADED');
      page.node('scm-repositories-more').click();
      await settle(6);
      assert.equal(pageOf(page, '/c1/repositories?search=&page=6').length, 1);
      assert.equal(page.node('scm-repositories-more').hidden, true);
    },
  );

  it(
    'Scenario: Given a repository page loading, when More is clicked again, then no request is ' +
      'sent; and during a new search More is hidden',
    async () => {
      const slow = deferred();
      const page = repositoryPages(
        [/c1\/repositories\?search=&page=2$/, () => slow.promise],
        [/c1\/repositories\?search=api&page=1$/, () => deferred().promise],
      );
      await settle(8);
      page.node('scm-repositories-more').click();
      await settle(2);
      assert.equal(page.node('scm-repositories-more').disabled, true);
      page.node('scm-repositories-more').dispatchEvent(new Event('click'));
      await settle(2);
      assert.equal(pageOf(page, '&page=2').length, 1);
      slow.resolve(response({ repositories: [], hasMore: true }));
      await settle(6);
      assert.equal(page.node('scm-repositories-more').hidden, false);
      page.node('scm-repository-search').value = 'api';
      page
        .node('scm-repository-search-form')
        .dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(2);
      assert.equal(pageOf(page, 'search=api&page=1').length, 1);
      assert.equal(page.node('scm-repositories-more').hidden, true);
      assert.equal(page.node('scm-repository-count').textContent, 'LOADING…');
    },
  );

  it(
    'Scenario: Given more branches, when More branches is clicked, then names are merged in ' +
      'order and the chosen branch stays selected',
    async () => {
      const page = repositoryPages(
        [
          /repositoryId=a&page=1$/,
          response({ branches: [{ name: 'main' }, { name: 'dev' }], hasMore: true }),
        ],
        [/repositoryId=a&page=2$/, response({ branches: [{ name: 'dev' }, { name: 'feature' }] })],
      );
      await settle(8);
      page.node('scm-repositories').querySelectorAll('.scm-repository-select')[0].click();
      await settle(6);
      assert.equal(page.node('scm-branch').value, 'main');
      page.node('scm-branch').value = 'dev';
      page.node('scm-branch').dispatchEvent(new Event('change'));
      page.node('scm-branches-more').click();
      await settle(6);
      assert.equal(pageOf(page, 'repositoryId=a&page=2').length, 1);
      assert.deepEqual(branchNames(page), ['main', 'dev', 'feature']);
      assert.equal(page.node('scm-branch').value, 'dev');
      assert.equal(page.node('scm-branches-more').hidden, true);
    },
  );

  it(
    'Scenario: Given repository and branch pages in flight, when the page is hidden and both ' +
      'reject with AbortError, then the lists stop looking busy and the status is unchanged',
    async () => {
      const page = repositoryPages(
        [/c1\/repositories\?search=&page=2$/, abortable],
        [/repositoryId=a&page=1$/, response({ branches: [{ name: 'main' }], hasMore: true })],
        [/repositoryId=a&page=2$/, abortable],
      );
      await settle(8);
      page.node('scm-repositories').querySelectorAll('.scm-repository-select')[0].click();
      await settle(6);
      page.node('scm-repositories-more').click();
      page.node('scm-branches-more').click();
      await settle(2);
      assert.equal(page.node('scm-repositories').getAttribute('aria-busy'), 'true');
      assert.equal(page.node('scm-branches-more').disabled, true);
      const before = statusOf(page, 'scm-status');
      page.window.dispatchEvent(new Event('pagehide'));
      await settle(6);
      assert.equal(page.node('scm-repositories').getAttribute('aria-busy'), 'false');
      const pill = page.node('scm-repository-count');
      assert.equal(pill.classList.contains('is-running'), false);
      assert.equal(pill.textContent, '2 LOADED');
      assert.equal(page.node('scm-repositories-more').disabled, false);
      assert.equal(page.node('scm-branches-more').disabled, false);
      assert.equal(page.node('scm-branch').disabled, false);
      assert.deepEqual(statusOf(page, 'scm-status'), before);
      assert.equal(before.text, 'Loading repository branches…');
    },
  );
});

// --- Start-up, lifecycle and the cross-page wiring

const listingsOf = page =>
  page.requests.filter(
    request => request.url === '/api/scm/connections' && request.method === 'GET',
  );
const EMPTY_SOURCES = [
  ['/api/management/connections', response({ connections: [] })],
  ['/api/scm/connections', response([])],
];

describe('Feature: the Operations pages initialize once, on a page that has both views', () => {
  it(
    'Scenario: Given index.html ids without #view-runtime, when the script loads, then nothing ' +
      'is wired, yet window.ThreatlintSources is frozen with only activateSaved and savedNotUsed',
    async () => {
      const page = operationsPage({
        ids: IDS.filter(entry => entry.id !== 'view-runtime'),
        sourcesVisible: true,
        route: router(EMPTY_SOURCES),
      });
      await settle(4);
      page.node('scm-refresh-connections').click();
      await settle(4);
      assert.deepEqual(page.requests, []);
      assert.equal(page.node('runtime-scan-form').dataset.operationsReady, undefined);
      assert.equal(page.observers.length, 0);
      assert.equal(Object.isFrozen(page.window.ThreatlintSources), true);
      assert.deepEqual(Object.keys(page.window.ThreatlintSources), [
        'activateSaved',
        'savedNotUsed',
      ]);
    },
  );

  it(
    'Scenario: Given the scripts evaluated twice in one page, when Refresh is clicked, then the ' +
      'form is marked ready, one observer watches the views and one click sends one listing',
    async () => {
      const page = operationsPage({ twice: true, route: router(EMPTY_SOURCES) });
      await settle(2);
      assert.deepEqual(page.requests, []);
      assert.equal(page.node('runtime-scan-form').dataset.operationsReady, 'true');
      assert.equal(page.observers.length, 1);
      page.node('scm-refresh-connections').click();
      await settle(6);
      assert.deepEqual(
        page.requests.map(request => request.url),
        ['/api/management/connections', '/api/scm/connections'],
      );
    },
  );

  it(
    'Scenario: Given the scripts evaluated twice and the first instance holding source pages and ' +
      'a poll, when the page is hidden, then all three requests are aborted and the token cleared',
    async () => {
      const hold = deferred();
      const repositories = [{ id: 'r1', name: 'api', fullName: 'acme/api', defaultBranch: 'main' }];
      let repositoryCalls = 0;
      const page = operationsPage({
        twice: true,
        sourcesVisible: true,
        route: router([
          ['/api/management/connections', response({ connections: [] })],
          ['/api/scm/connections', response(LIVE)],
          [
            /repositories\?/,
            () => (repositoryCalls++ ? hold.promise : response({ repositories, hasMore: true })),
          ],
          [/branches\?/, () => hold.promise],
          ['/api/runtime/scans', response({ id: 'scan-1' })],
          ['/api/runtime/scans/scan-1', () => hold.promise],
        ]),
      });
      await settle(8);
      page.node('scm-repositories').querySelectorAll('.scm-repository-select')[0].click();
      page.node('scm-repositories-more').click();
      configure(page, { auth: 'bearer', fields: { token: 'tkn' } });
      authorize(page);
      await submitScan(page);
      chooseAuth(page, 'basic', { username: 'typed-user', password: 'typed-pass' });
      page.node('scm-token').value = 'typed-token';
      page.window.dispatchEvent(new Event('pagehide'));
      for (const part of [
        '/repositories?search=&page=2',
        '/branches?',
        '/api/runtime/scans/scan-1',
      ]) {
        const request = page.requests.find(item => item.url.includes(part));
        assert.equal(request.init.signal.aborted, true, part);
      }
      assert.equal(page.node('scm-token').value, '');
      assert.equal(page.node('runtime-auth-username').value, '');
      assert.equal(page.node('runtime-auth-password').value, '');
    },
  );

  it(
    'Scenario: Given a document still loading, when threatlint:context arrives before ' +
      'DOMContentLoaded, then nothing is wired until then and a later source-mode scan uses ' +
      'that workspace',
    async () => {
      const page = operationsPage({
        readyState: 'loading',
        route: router([['/api/runtime/scans', response({ id: 'scan-1' })]]),
      });
      const detail = { session: { id: 'ws-early', repoPath: '/repos/api' } };
      page.document.dispatchEvent(new DetailEvent('threatlint:context', { detail }));
      assert.equal(page.node('runtime-scan-form').dataset.operationsReady, undefined);
      assert.equal(page.observers.length, 0);
      page.document.dispatchEvent(new Event('DOMContentLoaded'));
      assert.equal(page.node('runtime-scan-form').dataset.operationsReady, 'true');
      configure(page);
      authorize(page);
      page.node('runtime-source-mode').value = 'source';
      page.node('runtime-source-build').checked = true;
      page.node('runtime-source-workspace').checked = true;
      page.node('runtime-source-anonymous').checked = true;
      await submitScan(page);
      assert.equal(scanPosts(page)[0].body.source.workspaceId, 'ws-early');
    },
  );

  it(
    'Scenario: Given workspace A and then workspace B published, when a source-mode scan uses ' +
      "the open workspace, then B's id is sent",
    async () => {
      const page = operationsPage({
        route: router([['/api/runtime/scans', response({ id: 'scan-1' })]]),
      });
      for (const id of ['ws-a', 'ws-b']) {
        const detail = { session: { id, repoPath: `/repos/${id}` } };
        page.document.dispatchEvent(new DetailEvent('threatlint:context', { detail }));
      }
      configure(page);
      authorize(page);
      page.node('runtime-source-mode').value = 'source';
      page.node('runtime-source-build').checked = true;
      page.node('runtime-source-workspace').checked = true;
      page.node('runtime-source-anonymous').checked = true;
      await submitScan(page);
      assert.equal(scanPosts(page)[0].body.source.workspaceId, 'ws-b');
    },
  );
});

describe('Feature: the Sources page lists its connections when it is first shown', () => {
  it(
    'Scenario: Given Sources hidden at load, when it is shown and the observer fires twice, ' +
      'then one listing is sent; showing it again or showing Runtime sends nothing more',
    async () => {
      const fresh = operationsPage({ route: router(EMPTY_SOURCES) });
      await settle(4);
      assert.deepEqual(fresh.requests, [], 'a hidden Sources page sends nothing at load');
      const [observer] = fresh.observers;
      assert.deepEqual(plain(observer.targets), [
        ['view-sources', { attributes: true, attributeFilter: ['hidden', 'class'] }],
        ['view-runtime', { attributes: true, attributeFilter: ['hidden', 'class'] }],
      ]);
      fresh.node('view-sources').hidden = false;
      observer.callback();
      observer.callback();
      await settle(6);
      assert.equal(listingsOf(fresh).length, 1);
      observer.callback();
      await settle(4);
      fresh.node('view-sources').hidden = true;
      fresh.node('view-runtime').hidden = false;
      observer.callback();
      await settle(4);
      assert.deepEqual(
        fresh.requests.map(request => request.url),
        ['/api/management/connections', '/api/scm/connections'],
      );
    },
  );

  it(
    'Scenario: Given a listed Sources page, when source-activated names live-2, then one more ' +
      'listing is sent and live-2 is selected and browsed',
    async () => {
      let listing = 0;
      const live = [
        { id: 'live-1', provider: 'github', account: 'acme' },
        { id: 'live-2', provider: 'gitlab', account: 'gitlab.com' },
      ];
      const page = operationsPage({
        sourcesVisible: true,
        route: router([
          ['/api/management/connections', response({ connections: [] })],
          ['/api/scm/connections', () => response(listing++ ? live : live.slice(0, 1))],
          [/\/repositories\?/, response({ repositories: [], hasMore: false })],
        ]),
      });
      await settle(10);
      page.document.dispatchEvent(
        new DetailEvent('threatlint:source-activated', { detail: { connectionId: 'live-2' } }),
      );
      await settle(10);
      assert.equal(listingsOf(page).length, 2);
      const selected = page.node('scm-connections').querySelector('.selected strong');
      assert.equal(selected.textContent, 'GitLab');
      assert.ok(page.requests.some(request => request.url.includes('/live-2/repositories?')));
    },
  );

  it(
    'Scenario: Given a listed live connection, when its disconnect button is clicked, then one ' +
      'DELETE is sent for it, its row goes, and the next one is selected and browsed',
    async () => {
      const page = sourcesPage([['/api/scm/connections/c1', response(null, { status: 204 })]]);
      await settle(8);
      page.node('scm-connections').children[0].querySelector('.icon-button').click();
      await settle(8);
      const deletes = page.requests.filter(request => request.method === 'DELETE');
      assert.deepEqual(
        deletes.map(request => request.url),
        ['/api/scm/connections/c1'],
      );
      const rows = page.node('scm-connections').children;
      assert.deepEqual(
        rows.map(row => [row.className, row.querySelector('strong').textContent]),
        [['scm-connection selected', 'GitLab']],
      );
      // The disconnect sentence is shown, then replaced by the next connection's listing.
      assert.deepEqual(statusOf(page, 'scm-status'), {
        text: 'No repositories matched. Try a different search or connection.',
        error: false,
      });
      assert.ok(page.requests.some(request => request.url.includes('/c2/repositories?')));
    },
  );

  it(
    'Scenario: Given the Sources page, when GitHub App settings is chosen, then settings-open ' +
      'asks for the github-app section, whose connect sub-card is in Settings → Integrations',
    () => {
      const page = operationsPage();
      page.node('scm-github-app-settings').click();
      assert.deepEqual(
        named(page, 'settings-open').map(([, detail]) => plain(detail)),
        [{ section: 'github-app' }],
      );
    },
  );
});

/** Records threatlint:navigate and threatlint:ask, in the order they are dispatched. */
function handoffs(page) {
  const seen = [];
  for (const name of ['navigate', 'ask']) {
    page.document.addEventListener(`threatlint:${name}`, event =>
      seen.push([name, plain(event.detail)]),
    );
  }
  return seen;
}

describe('Feature: a finished scan is handed to Ask Threatlint', () => {
  it(
    'Scenario: Given a finished real scan, when Ask is clicked, then navigate to chat goes ' +
      'first and ask carries the scan context and the fixed question',
    async () => {
      const page = runtimePage({ target: 'https://staging.example.com/app' });
      const seen = handoffs(page);
      configure(page);
      authorize(page);
      await submitScan(page);
      page.node('runtime-ask').click();
      assert.deepEqual(seen, [
        ['navigate', { view: 'chat' }],
        [
          'ask',
          {
            context: {
              type: 'scan',
              scanId: 'scan-1',
              label: 'Runtime scan · https://staging.example.com/app',
            },
            question: 'Which runtime finding is most serious, and which source file causes it?',
          },
        ],
      ]);
    },
  );

  it('Scenario: Given a demonstration, when Ask is triggered anyway, then nothing is dispatched', async () => {
    const page = operationsPage({
      route: router([['/api/examples/runtime', response({ scan: { id: 'd', status: 'done' } })]]),
    });
    const seen = handoffs(page);
    page.node('runtime-demo').click();
    await settle(4);
    assert.equal(page.node('runtime-ask').disabled, true);
    page.node('runtime-ask').dispatchEvent(new Event('click'));
    assert.deepEqual(seen, []);
  });
});

const RENDER_SCAN = {
  status: 'completed',
  target: 'https://staging.example.com/app',
  nodes: [
    { id: 't1', kind: 'target', status: 'observed', label: 'Scope <img src=x>' },
    { id: 'i1', kind: 'identity', status: 'observed', label: 'Viewer' },
    { id: 'r1', kind: 'request', status: 'observed', label: 'GET /admin', detail: 'd'.repeat(120) },
    { id: 'x1', kind: 'request', status: 'blocked', label: 'GET /health' },
    { id: 's1', kind: 'response', status: 'failed', label: 'HTTP 200' },
    {
      id: 'f1',
      kind: 'finding',
      status: 'observed',
      label: 'Admin open',
      evidence: { path: '/admin' },
    },
    { id: 'm1', kind: 'impact', status: 'pending', label: 'Data exposure' },
    { id: 'z1', kind: 'unknown-kind', label: 'Dropped' },
  ],
  edges: [
    { from: 't1', to: 'i1' },
    { from: 'i1', to: 'r1', label: 'uses <b>' },
    { from: 'r1', to: 's1' },
    { from: 's1', to: 'f1' },
    { from: 'f1', to: 'm1' },
    { from: 'x1', to: 'nowhere' },
  ],
  events: [{ message: 'Probe <b>sent</b>', detail: { step: 1 } }, 'Plain event', { label: 'T' }],
  findings: [
    { title: 'Admin <script>x</script>', severity: 'high', description: 'Anonymous 200' },
    'A bare finding',
  ],
  requests: [
    { identity: { label: 'viewer' }, path: '/admin', statusCode: 403, durationMs: 12 },
    { profile: 'anon', url: '/', status: 200 },
  ],
  coverage: { pathsTested: 2, untested_paths: ['/x'], skipped: null },
};

const texts = nodes => [...nodes].map(node => node.textContent);
/** The stage sections as [heading, [[card class, label]...] or the empty-stage text]. */
function stages(page) {
  return page.node('runtime-graph-stages').children.map(section => {
    const cards = [...section.querySelectorAll('.runtime-node')];
    return [
      section.querySelector('h3').textContent,
      cards.length
        ? cards.map(card => [card.className, card.querySelector('strong').textContent])
        : section.querySelector('.runtime-stage-empty').textContent,
    ];
  });
}
/** The node inspector: title, pill, the chain as [class, text] and the connections. */
function inspector(page) {
  const detail = page.node('runtime-node-detail');
  return {
    eyebrow: detail.querySelector('.eyebrow').textContent,
    title: detail.querySelector('h3').textContent,
    pill: detail.querySelector('.operations-pill').textContent,
    evidence: texts(detail.querySelectorAll('pre')),
    labels: texts(detail.querySelectorAll('.runtime-node-link-label')),
    chain: [...detail.querySelectorAll('.runtime-chain-path li')].map(li => [
      li.className,
      li.textContent,
    ]),
    links: texts(detail.querySelectorAll('.runtime-node-links li')),
  };
}

describe('Feature: a finished scan renders runner evidence as text', () => {
  async function renderedPage() {
    const page = runtimePage(RENDER_SCAN);
    configure(page);
    authorize(page);
    await submitScan(page);
    return page;
  }
  const cardOf = (page, id) =>
    [...page.node('runtime-graph-stages').querySelectorAll('.runtime-node')].find(
      card => card.dataset.runtimeNodeId === id,
    );

  it(
    'Scenario: Given a finished scan with nodes in every stage, edges, events, findings, ' +
      'requests and coverage, when it renders, then each section shows the runner values as text',
    async () => {
      const page = await renderedPage();
      assert.deepEqual(
        [page.node('runtime-scan-status').textContent, page.node('runtime-scan-status').className],
        ['COMPLETED', 'operations-pill'],
      );
      assert.equal(
        page.node('runtime-target-summary').textContent,
        'https://staging.example.com/app · Start time not supplied',
      );
      assert.deepEqual(
        ['requests', 'responses', 'denied', 'findings'].map(
          name => page.node(`runtime-metric-${name}`).textContent,
        ),
        ['2', '2', '1', '2'],
      );
      assert.deepEqual(stages(page), [
        ['01Scope & authority', [['runtime-node is-observed', 'Scope <img src=x>']]],
        ['02Identity', [['runtime-node is-observed in-chain', 'Viewer']]],
        [
          '03Entrypoint',
          [
            ['runtime-node is-observed in-chain', 'GET /admin'],
            ['runtime-node is-blocked out-of-chain', 'GET /health'],
          ],
        ],
        ['04Response / control', [['runtime-node is-failed in-chain', 'HTTP 200']]],
        ['05Finding observation', [['runtime-node is-observed in-chain', 'Admin open']]],
        [
          '06Impact hypothesis',
          [['runtime-node is-pending is-hypothesis in-chain', 'Data exposure']],
        ],
      ]);
      const long = cardOf(page, 'r1');
      assert.equal(long.querySelector('small').textContent, `${'d'.repeat(110)}…`);
      assert.equal(
        cardOf(page, 'm1').getAttribute('aria-label'),
        'Impact hypothesis · Data exposure · impact hypothesis, not validated',
      );
      assert.deepEqual(inspector(page), {
        eyebrow: 'NODE INSPECTOR',
        title: 'Scope <img src=x>',
        pill: 'TARGET / OBSERVED',
        evidence: [],
        labels: ['FULL ATTACK CHAIN', 'RUNNER-RETURNED CONNECTIONS'],
        chain: [
          ['is-observed current', 'Scope & authorityScope <img src=x>'],
          ['is-observed', 'IdentityViewer'],
          ['is-observed', 'EntrypointGET /admin'],
          ['is-failed', 'Response / controlHTTP 200'],
          ['is-observed', 'Finding observationAdmin open'],
          ['is-pending', 'Impact hypothesisData exposure'],
        ],
        links: ['→ Viewer'],
      });
      assert.equal(page.node('runtime-event-count').textContent, '3 RETURNED');
      assert.deepEqual(
        page
          .node('runtime-events')
          .children.map(row => [
            row.className,
            row.querySelector('p').textContent,
            row.querySelector('pre')?.textContent ?? null,
          ]),
        [
          ['runtime-event', 'Probe <b>sent</b>', '{\n  "step": 1\n}'],
          ['runtime-event', 'Plain event', null],
          ['runtime-event', 'T', null],
        ],
      );
      assert.equal(page.node('runtime-findings-count').textContent, '2');
      assert.deepEqual(
        page
          .node('runtime-findings')
          .children.map(card => [
            card.querySelector('h3').textContent,
            card.querySelector('.runtime-finding-severity').textContent,
            [...card.querySelectorAll('p')].map(p => p.textContent),
          ]),
        [
          [
            'Admin <script>x</script>',
            'HIGH',
            [
              'Anonymous 200',
              'Runner-returned observation. Not an independently confirmed exploit.',
            ],
          ],
          [
            'Returned observation',
            'REVIEW',
            [
              'A bare finding',
              'Runner-returned observation. Not an independently confirmed exploit.',
            ],
          ],
        ],
      );
      assert.deepEqual(
        page
          .node('runtime-requests')
          .children.map(row => row.children.map(cell => [cell.className, cell.textContent])),
        [
          [
            ['', 'viewer'],
            ['', '/admin'],
            ['http-denied', '403'],
            ['', '12 ms'],
          ],
          [
            ['', 'anon'],
            ['', '/'],
            ['', '200'],
            ['', '—'],
          ],
        ],
      );
      assert.equal(
        page.node('runtime-request-summary').textContent,
        '2 returned request records. A denial or success status alone does not prove correct ' +
          'authorization.',
      );
      assert.deepEqual(
        [...page.node('runtime-coverage').querySelectorAll('.runtime-coverage-pair')].map(pair => [
          pair.querySelector('dt').textContent,
          pair.querySelector('dd').textContent,
        ]),
        [
          ['paths Tested', '2'],
          ['untested paths', '[\n  "/x"\n]'],
          ['skipped', 'Not supplied'],
        ],
      );
      for (const id of ['runtime-graph-stages', 'runtime-node-detail', 'runtime-findings']) {
        const markup = [...page.node(id).querySelectorAll('img, script')];
        assert.deepEqual(
          markup.map(node => node.localName),
          [],
          `${id} holds no element made from runner text`,
        );
      }
    },
  );

  it(
    'Scenario: Given the rendered scan, when the finding node is selected, then the inspector ' +
      'shows its evidence, the full attack chain in stage order and both connections',
    async () => {
      const page = await renderedPage();
      cardOf(page, 'f1').click();
      assert.deepEqual(inspector(page), {
        eyebrow: 'NODE INSPECTOR',
        title: 'Admin open',
        pill: 'FINDING / OBSERVED',
        evidence: ['{\n  "path": "/admin"\n}'],
        labels: ['FULL ATTACK CHAIN', 'RUNNER-RETURNED CONNECTIONS'],
        chain: [
          ['is-observed', 'Scope & authorityScope <img src=x>'],
          ['is-observed', 'IdentityViewer'],
          ['is-observed', 'EntrypointGET /admin'],
          ['is-failed', 'Response / controlHTTP 200'],
          ['is-observed current', 'Finding observationAdmin open'],
          ['is-pending', 'Impact hypothesisData exposure'],
        ],
        links: ['← HTTP 200', '→ Data exposure'],
      });
      assert.deepEqual(
        stages(page)
          .flatMap(([, cards]) => cards)
          .map(([className, label]) => [label, className.split(' ').at(-1)]),
        [
          ['Scope <img src=x>', 'in-chain'],
          ['Viewer', 'in-chain'],
          ['GET /admin', 'in-chain'],
          ['GET /health', 'out-of-chain'],
          ['HTTP 200', 'in-chain'],
          ['Admin open', 'is-observed'],
          ['Data exposure', 'in-chain'],
        ],
      );
      cardOf(page, 'x1').click();
      assert.deepEqual(inspector(page).chain, []);
      assert.deepEqual(inspector(page).labels, []);
    },
  );

  it(
    'Scenario: Given the rendered scan, when Attack chain only is ticked, then only the ' +
      'ancestors and descendants of findings stay, and unticking restores every node',
    async () => {
      const page = await renderedPage();
      const labels = () =>
        stages(page).flatMap(([, cards]) =>
          typeof cards === 'string' ? [] : cards.map(([, label]) => label),
        );
      page.node('runtime-chain-only').checked = true;
      page.node('runtime-chain-only').dispatchEvent(new Event('change'));
      assert.deepEqual(labels(), [
        'Scope <img src=x>',
        'Viewer',
        'GET /admin',
        'HTTP 200',
        'Admin open',
        'Data exposure',
      ]);
      page.node('runtime-chain-only').checked = false;
      page.node('runtime-chain-only').dispatchEvent(new Event('change'));
      assert.equal(labels().length, 7);
    },
  );
});

describe('Feature: export links, Stop and graph edges on the runtime page', () => {
  const route = status =>
    router([
      ['/api/runtime/scans', response({ id: 'scan-1' })],
      ['/api/runtime/scans/scan-1', () => response({ id: 'scan-1', status })],
      [/\/scan-1\/cancel$/, () => deferred().promise],
    ]);
  const exportLinks = page =>
    ['json', 'md', 'html'].map(format => {
      const link = page.node(`runtime-export-${format}`);
      const click = new Event('click', { cancelable: true });
      link.dispatchEvent(click);
      return {
        href: link.getAttribute('href'),
        download: link.download,
        referrerPolicy: link.referrerPolicy,
        disabled: link.getAttribute('aria-disabled'),
        tabIndex: link.tabIndex,
        prevented: click.defaultPrevented,
      };
    });

  it(
    'Scenario: Given a finished scan, when the export links are read and clicked, then each ' +
      'has a profile-scoped href, a download name and no referrer, and the click goes through',
    async () => {
      const page = operationsPage({ route: route('completed'), profile: { url: u => `/c/a${u}` } });
      configure(page);
      authorize(page);
      await submitScan(page);
      assert.deepEqual(
        exportLinks(page),
        ['json', 'md', 'html'].map(format => ({
          href: `/c/a/api/runtime/scans/scan-1/export?format=${format}`,
          download: `runtime-evidence.${format}`,
          referrerPolicy: 'no-referrer',
          disabled: 'false',
          tabIndex: 0,
          prevented: false,
        })),
      );
    },
  );

  it(
    'Scenario: Given a running scan, when the export links are read and clicked, then none has ' +
      'an href and each click is prevented',
    async () => {
      const page = operationsPage({ route: route('running') });
      configure(page);
      authorize(page);
      await submitScan(page);
      for (const link of exportLinks(page)) {
        assert.deepEqual(
          [link.href, link.disabled, link.tabIndex, link.prevented],
          [null, 'true', -1, true],
        );
      }
    },
  );

  it(
    'Scenario: Given a running scan, when Stop is clicked, then one cancel POST is sent and ' +
      'Stop stays disabled while it is pending',
    async () => {
      const page = operationsPage({ route: route('running') });
      configure(page);
      authorize(page);
      await submitScan(page);
      assert.equal(page.node('runtime-cancel').disabled, false);
      page.node('runtime-cancel').click();
      page.node('runtime-cancel').dispatchEvent(new Event('click'));
      await settle(4);
      const cancels = page.requests.filter(request => request.url.endsWith('/cancel'));
      assert.deepEqual(
        cancels.map(request => [request.method, request.body]),
        [['POST', {}]],
      );
      assert.equal(page.node('runtime-cancel').disabled, true);
      assert.equal(statusOf(page).text.startsWith('Requesting a stop.'), true);
    },
  );

  it(
    'Scenario: Given a ResizeObserver, when the page loads and the window is resized twice, then ' +
      'the graph board is observed and exactly one edge frame is requested',
    () => {
      const page = operationsPage({ resizeObserver: true });
      assert.deepEqual(
        page.resized.map(entry => entry.id),
        ['runtime-graph-board'],
      );
      assert.equal(page.frames.length, 1, 'the first render asks for one frame');
      page.frames[0]();
      page.window.dispatchEvent(new Event('resize'));
      page.window.dispatchEvent(new Event('resize'));
      assert.equal(page.frames.length, 2);
      page.frames[1]();
      page.resized[0].callback();
      assert.equal(page.frames.length, 3);
    },
  );
});

describe('Feature: manual browser sign-in refusals', () => {
  /** A browser-session form; `start` answers the sign-in start request. */
  function signInPage(start = response({ id: 'b-1', mode: 'interactive' })) {
    const page = operationsPage({
      route: router([
        ['/api/runtime/auth/browser/start', start],
        [
          '/api/runtime/auth/browser/b-1/finish',
          response({ id: 'sess-9', type: 'browser-session' }),
        ],
        ['/api/runtime/scans', response({ id: 'scan-1' })],
      ]),
      before: ({ document, node }) => {
        const field = document.createElement('div');
        field.className = 'operations-field';
        field.append(node('runtime-target'));
        document.createElement('label').append(node('runtime-allow-private'));
      },
    });
    configure(page, { auth: 'browser-session' });
    authorize(page);
    return page;
  }
  const browserRequests = page =>
    page.requests.filter(request => request.url.includes('/browser/'));
  const chooseSourceMode = page => {
    page.node('runtime-source-mode').value = 'source';
    page.node('runtime-source-mode').dispatchEvent(new Event('change'));
  };

  it(
    'Scenario: Given the authorization box unchecked, when sign-in is started anyway, then the ' +
      'refusal is shown at #runtime-authorized and nothing is sent',
    async () => {
      const page = signInPage();
      page.node('runtime-authorized').checked = false;
      page.node('runtime-authorized').dispatchEvent(new Event('change'));
      assert.equal(page.node('runtime-browser-start').disabled, true);
      page.node('runtime-browser-start').dispatchEvent(new Event('click'));
      await settle(4);
      assert.deepEqual(browserRequests(page), []);
      assert.deepEqual(statusOf(page), {
        text: 'Explicitly authorize this target and scope before continuing.',
        error: true,
      });
      assert.equal(focusedId(page), 'runtime-authorized');
    },
  );

  const UNAVAILABLE =
    'Interactive sign-in is unavailable on this runner. Use imported cookies or an explicit ' +
    'token / header instead.';
  const FAILED =
    'The runner could not open a sign-in browser. Check local browser automation availability ' +
    'or use another explicit authentication method.';
  for (const [status, body, expected] of [
    [501, {}, UNAVAILABLE],
    [503, { error: 'busy' }, UNAVAILABLE],
    [500, { code: 'SCM_PRIVATE_HOST', error: 'raw' }, FAILED],
    [400, { code: 'SCM_TIMEOUT' }, FAILED],
  ]) {
    it(
      `Scenario: Given sign-in start answered ${status} ${JSON.stringify(body)}, when it fails, ` +
        'then the browser status gives the fixed sentence for that status',
      async () => {
        const page = signInPage(response(body, { status }));
        page.node('runtime-browser-start').click();
        await settle(4);
        assert.equal(page.node('runtime-browser-status').textContent, expected);
        assert.deepEqual(statusOf(page), {
          text:
            'Manual browser sign-in could not be started. No authentication bypass or automatic ' +
            'SSO fallback was attempted.',
          error: true,
        });
        assert.equal(page.node('runtime-browser-finish').disabled, true);
      },
    );
  }

  it(
    'Scenario: Given a started sign-in, when source mode is chosen and Finish is clicked, then ' +
      'the scope refusal is shown at #runtime-browser-start and no finish request is sent',
    async () => {
      const page = signInPage();
      page.node('runtime-browser-start').click();
      await settle(4);
      chooseSourceMode(page);
      page.node('runtime-browser-finish').click();
      await settle(4);
      assert.deepEqual(
        browserRequests(page).map(request => request.url),
        ['/api/runtime/auth/browser/start'],
      );
      assert.deepEqual(statusOf(page), {
        text: 'The target changed. Start a new manual sign-in for this scope.',
        error: true,
      });
      assert.equal(focusedId(page), 'runtime-browser-start');
    },
  );

  // Pinned defect: the form checks the scope from the target field, the scan from the scope it
  // sends, so in source mode the form keeps a session that a scan then refuses.
  it(
    'Scenario: Given a finished sign-in, when source mode is chosen and the paths are edited, ' +
      'then the form keeps the session but the scan refuses it',
    async () => {
      const page = signInPage();
      page.node('runtime-browser-start').click();
      await settle(4);
      page.node('runtime-browser-finish').click();
      await settle(4);
      const ready = page.node('runtime-browser-status').textContent;
      assert.match(ready, /^Cookie session ready in runner memory\./);
      chooseSourceMode(page);
      page.node('runtime-paths').value = '["/", "/admin"]';
      page.node('runtime-paths').dispatchEvent(new Event('input'));
      assert.equal(page.node('runtime-browser-status').textContent, ready, 'the session is kept');
      page.node('runtime-authorized').checked = true;
      page.node('runtime-authorized').dispatchEvent(new Event('change'));
      assert.equal(page.node('runtime-start').disabled, false);
      page.node('runtime-source-build').checked = true;
      page.node('runtime-source-url').value = 'https://github.com/acme/api';
      await submitScan(page);
      assert.deepEqual(scanPosts(page), []);
      assert.deepEqual(statusOf(page), {
        text: 'Finish manual browser sign-in for this exact target and authorization first.',
        error: true,
      });
      assert.equal(focusedId(page), 'runtime-browser-start');
    },
  );
});

describe('Feature: the runtime auth fields and additional roles', () => {
  it(
    'Scenario: Given four additional roles, when a fifth is added, then it is refused and the ' +
      'list stays at four',
    () => {
      const page = operationsPage();
      for (let index = 0; index < 4; index++) page.node('runtime-add-role').click();
      assert.equal(page.node('runtime-roles').children.length, 4);
      const last = page.node('runtime-roles').children[3].querySelector('[data-role="label"]');
      assert.equal(page.document.activeElement, last, 'the new role label has focus');
      page.node('runtime-add-role').click();
      assert.equal(page.node('runtime-roles').children.length, 4);
      assert.deepEqual(statusOf(page), {
        text: 'Compare at most four additional roles.',
        error: true,
      });
    },
  );

  it(
    'Scenario: Given an authorized form, when the auth type changes, then none unchecks the ' +
      'anonymous comparison and browser-session without a ready session disables Start',
    () => {
      const page = operationsPage();
      configure(page, { auth: 'bearer' });
      authorize(page);
      page.node('runtime-compare-anonymous').checked = true;
      assert.equal(page.node('runtime-browser-auth').hidden, true);
      chooseAuth(page, 'none');
      assert.equal(page.node('runtime-compare-anonymous').checked, false);
      assert.equal(page.node('runtime-compare-anonymous').disabled, true);
      assert.equal(page.node('runtime-start').disabled, false);
      chooseAuth(page, 'browser-session');
      assert.equal(page.node('runtime-browser-auth').hidden, false);
      assert.equal(page.node('runtime-start').disabled, true);
      chooseAuth(page, 'bearer');
      assert.equal(page.node('runtime-browser-auth').hidden, true);
      assert.equal(page.node('runtime-start').disabled, false);
      assert.equal(page.node('runtime-compare-anonymous').disabled, false);
    },
  );
});
