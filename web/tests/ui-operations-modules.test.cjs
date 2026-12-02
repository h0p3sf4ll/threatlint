'use strict';

// Specifications for the scripts the Sources and Runtime pages are split into: where index.html
// loads them, and what each one exposes.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  idsFromIndexHtml,
  loadPublicScript,
  loadWithKernel,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { OPERATIONS_SCRIPTS, loadOperations } = require('./helpers/operations-scripts.cjs');

/** A page with index.html's ids and only `files` loaded; `fetch` answers every request. */
function pageWith(files, fetch = async () => response({})) {
  const document = createDocument({ ids: idsFromIndexHtml() });
  const window = {};
  const context = { document, window, fetch, URL };
  for (const file of files) loadPublicScript(file, context);
  return { document, window, context };
}

/** The same-origin scripts of index.html as [src, attributes], in document order. */
function indexScripts() {
  return [...publicSource('index.html').matchAll(/<script\b([^>]*)><\/script>/g)].map(match => [
    /src="([^"]+)"/.exec(match[1])?.[1],
    match[1],
  ]);
}

describe('Feature: index.html loads the Operations scripts in one group', () => {
  it('Scenario: Given index.html, when its scripts are read, then the Operations scripts appear once each, deferred, in OPERATIONS_SCRIPTS order, right after one another and ending with /operations.js', () => {
    const scripts = indexScripts();
    const order = scripts.map(([src]) => src);
    const first = order.indexOf(`/${OPERATIONS_SCRIPTS[0]}`);
    assert.ok(first >= 0, `/${OPERATIONS_SCRIPTS[0]} is loaded`);
    assert.deepEqual(
      order.slice(first, first + OPERATIONS_SCRIPTS.length),
      OPERATIONS_SCRIPTS.map(name => `/${name}`),
    );
    assert.equal(OPERATIONS_SCRIPTS.at(-1), 'operations.js');
    for (const name of OPERATIONS_SCRIPTS) {
      assert.equal(order.filter(src => src === `/${name}`).length, 1, name);
      assert.match(scripts[order.indexOf(`/${name}`)][1], /\sdefer\b/, name);
    }
  });

  it('Scenario: Given index.html, when its scripts are read, then every Operations script loads after the kernel, poller-pager.js and app.js, and before review-source.js and two-shell.js, which read window.ThreatlintSources', () => {
    const order = indexScripts().map(([src]) => src);
    for (const name of OPERATIONS_SCRIPTS) {
      const at = order.indexOf(`/${name}`);
      for (const before of ['/ui-kernel.js', '/poller-pager.js', '/app.js'])
        assert.ok(order.indexOf(before) < at, `${before} loads before /${name}`);
      for (const after of ['/review-source.js', '/two-shell.js'])
        assert.ok(order.indexOf(after) > at, `${after} loads after /${name}`);
    }
  });
});

describe('Feature: operations-shared.js is the one home of what both pages share', () => {
  it('Scenario: Given operations-shared.js loaded alone, when window.ThreatlintOperationsShared is read, then it is frozen with exactly the shared helpers', () => {
    const { window } = pageWith(['operations-shared.js']);
    const shared = window.ThreatlintOperationsShared;
    assert.equal(Object.isFrozen(shared), true);
    assert.deepEqual(Object.keys(shared), [
      'SOURCE_ERRORS',
      'InputError',
      'status',
      'localError',
      'api',
      'idOf',
      'text',
      'redactText',
    ]);
  });

  it('Scenario: Given redactText, when credential labels, schemes and URLs pass through it, then each is redacted as the evidence scenarios pin', () => {
    const { redactText } = pageWith(['operations-shared.js']).window.ThreatlintOperationsShared;
    assert.deepEqual(
      [
        'Authorization: Bearer synthetic.jwt.value',
        'sent Basic dXNlcjpwYXNz to the target',
        'password=hunter2, next',
        'see https://u:p@h.example/x?q=1#f done',
        'https://[',
        'x'.repeat(40000),
      ].map(value => redactText(value).slice(0, 60)),
      [
        'Authorization: [redacted]',
        'sent Basic [redacted] to the target',
        'password: [redacted], next',
        'see https://h.example/x done',
        '[redacted URL]',
        'x'.repeat(60),
      ],
    );
    assert.equal(redactText('x'.repeat(40000)).length, 32000);
  });

  it('Scenario: Given an InputError for a field, when localError shows it, then the status line holds its message with the error class and the field has focus; any other error shows the fallback', () => {
    const { document, window } = pageWith(['operations-shared.js']);
    const { InputError, localError } = window.ThreatlintOperationsShared;
    localError(new InputError('Fix this.', 'runtime-target'), 'runtime-status', 'Fallback.');
    assert.equal(document.getElementById('runtime-status').textContent, 'Fix this.');
    assert.equal(document.getElementById('runtime-status').classList.contains('error'), true);
    assert.equal(document.activeElement, document.getElementById('runtime-target'));
    localError(new Error('raw detail'), 'runtime-status', 'Fallback.');
    assert.equal(document.getElementById('runtime-status').textContent, 'Fallback.');
  });
});

/** A page with the kernel, poller-pager.js and `files` loaded; requests are recorded. */
function modulePage(files, route = () => response({ connections: [] })) {
  const document = createDocument({ ids: idsFromIndexHtml() });
  const requests = [];
  const context = {
    document,
    window: new EventTarget(),
    fetch: async (url, init = {}) => {
      requests.push({ url, method: init.method, signal: init.signal });
      return route(url);
    },
    CustomEvent: DetailEvent,
    URL,
    URLSearchParams,
    AbortController,
    TextEncoder,
    setTimeout: () => 0,
    clearTimeout() {},
  };
  loadWithKernel('poller-pager.js', context);
  for (const file of files) loadWithKernel(file, context);
  return { document, window: context.window, requests, node: id => document.getElementById(id) };
}

describe('Feature: sources-page.js is the Sources page and wires nothing until asked', () => {
  it('Scenario: Given sources-page.js loaded without operations.js, when the page settles and Refresh is clicked, then nothing is sent, ThreatlintSources is frozen with only activateSaved and ThreatlintSourcesPage is frozen with exactly its five functions', async () => {
    const page = modulePage(['operations-shared.js', 'sources-page.js']);
    await settle(2);
    page.node('scm-refresh-connections').click();
    await settle(2);
    assert.deepEqual(page.requests, []);
    assert.equal(Object.isFrozen(page.window.ThreatlintSources), true);
    assert.deepEqual(Object.keys(page.window.ThreatlintSources), ['activateSaved']);
    assert.equal(Object.isFrozen(page.window.ThreatlintSourcesPage), true);
    assert.deepEqual(Object.keys(page.window.ThreatlintSourcesPage), [
      'wire',
      'providerChanged',
      'syncSourceControls',
      'listOnce',
      'pageHidden',
    ]);
  });

  it('Scenario: Given sources-page.js without operations-shared.js, when it loads, then it throws nothing and defines neither namespace', () => {
    const page = modulePage(['sources-page.js']);
    assert.equal(page.window.ThreatlintSources, undefined);
    assert.equal(page.window.ThreatlintSourcesPage, undefined);
  });

  it('Scenario: Given Sources not yet listed, when listOnce runs twice while the first listing is in flight, then one listing is sent', async () => {
    const page = modulePage(['operations-shared.js', 'sources-page.js'], url =>
      url === '/api/scm/connections' ? response([]) : response({ connections: [] }),
    );
    page.window.ThreatlintSourcesPage.listOnce();
    page.window.ThreatlintSourcesPage.listOnce();
    await settle(8);
    page.window.ThreatlintSourcesPage.listOnce();
    await settle(4);
    assert.deepEqual(
      page.requests.map(request => request.url),
      ['/api/management/connections', '/api/scm/connections'],
    );
  });

  it('Scenario: Given a pending listing and a typed token, when pageHidden runs, then the token field is empty', () => {
    const page = modulePage(
      ['operations-shared.js', 'sources-page.js'],
      () => new Promise(() => {}),
    );
    page.window.ThreatlintSourcesPage.wire();
    page.node('scm-token').value = 'typed-token';
    page.window.ThreatlintSourcesPage.pageHidden();
    assert.equal(page.node('scm-token').value, '');
  });
});

/** runtime-request.js created on a module page, with a recorded seam. */
function requestPage(type = 'none') {
  const page = modulePage(['operations-shared.js', 'runtime-request.js']);
  page.node('runtime-auth-type').value = type;
  const session = { browser: { id: 'b-1', scope: 'old', ready: true }, forgotten: 0 };
  const changed = [];
  const request = page.window.ThreatlintRuntimeRequest.create({
    browser: () => session.browser,
    forgetBrowser: () => {
      session.forgotten += 1;
    },
    changed: () => changed.push(page.node('runtime-auth-type').value),
  });
  return { ...page, request, session, changed };
}

describe('Feature: runtime-request.js builds the scan request through create', () => {
  it('Scenario: Given runtime-request.js loaded, when create is called, then the namespace holds only create, the instance is frozen with exactly its eight functions, and a second create is refused', () => {
    const { window, request } = requestPage();
    assert.equal(Object.isFrozen(window.ThreatlintRuntimeRequest), true);
    assert.deepEqual(Object.keys(window.ThreatlintRuntimeRequest), ['create']);
    assert.equal(Object.isFrozen(request), true);
    assert.deepEqual(Object.keys(request), [
      'renderAuthFields',
      'configureWebAuthentication',
      'clearAuthInputs',
      'authorization',
      'browserScope',
      'scanRequest',
      'addRole',
      'clearRoleSecrets',
    ]);
    assert.throws(
      () => window.ThreatlintRuntimeRequest.create({}),
      /runtime-request\.js is already created\./,
    );
  });

  it('Scenario: Given runtime-request.js without operations-shared.js, when it loads, then it throws nothing and defines no namespace', () => {
    assert.equal(modulePage(['runtime-request.js']).window.ThreatlintRuntimeRequest, undefined);
  });

  it('Scenario: Given the authorization box unchecked, when scanRequest runs, then it throws the shared InputError naming #runtime-authorized', () => {
    const { window, request } = requestPage();
    const { InputError } = window.ThreatlintOperationsShared;
    assert.throws(
      () => request.scanRequest(),
      error =>
        error instanceof InputError &&
        error.field === 'runtime-authorized' &&
        error.message === 'Explicitly authorize this target and scope before continuing.',
    );
  });

  for (const type of ['none', 'bearer', 'browser-session']) {
    it(`Scenario: Given the auth type ${type}, when renderAuthFields runs, then the Runtime page is told once and the manual sign-in box shows only for browser-session`, () => {
      const page = requestPage(type);
      page.request.renderAuthFields();
      assert.deepEqual(page.changed, [type]);
      assert.equal(page.node('runtime-browser-auth').hidden, type !== 'browser-session');
    });
  }

  it('Scenario: Given typed auth inputs, when clearAuthInputs runs, then the inputs are empty, the browser session is forgotten and the fixed sentence is shown; with false the session is kept', () => {
    const page = requestPage('basic');
    page.request.renderAuthFields();
    page.node('runtime-auth-username').value = 'user';
    page.node('runtime-auth-password').value = 'pass';
    page.request.clearAuthInputs(false);
    assert.deepEqual(
      [page.node('runtime-auth-username').value, page.node('runtime-auth-password').value],
      ['', ''],
    );
    assert.equal(page.session.forgotten, 0);
    page.request.clearAuthInputs();
    assert.equal(page.session.forgotten, 1);
    assert.equal(
      page.node('runtime-browser-status').textContent,
      'Browser session cleared from this form. Runner-held sessions expire separately; close ' +
        'any sign-in window you no longer need.',
    );
  });
});

describe('Feature: runtime-request.js sees the manual browser session only through browser()', () => {
  function sessionForm() {
    const page = requestPage('browser-session');
    const fields = {
      'runtime-target': 'https://staging.example.com',
      'runtime-authorization-reason': 'Change 42',
      'runtime-paths': '["/"]',
      'runtime-assertions': '',
      'runtime-max-requests': '20',
      'runtime-timeout': '10000',
      'runtime-delay': '150',
    };
    for (const [id, value] of Object.entries(fields)) page.node(id).value = value;
    page.node('runtime-authorized').checked = true;
    page.request.renderAuthFields();
    return page;
  }

  it('Scenario: Given a ready session for exactly this scope, when scanRequest runs, then the auth carries only its id', () => {
    const page = sessionForm();
    page.session.browser = {
      id: 'b1',
      ready: true,
      scope: page.request.browserScope(page.request.authorization()),
    };
    assert.deepEqual(JSON.parse(JSON.stringify(page.request.scanRequest().auth)), {
      type: 'browser-session',
      sessionId: 'b1',
    });
  });

  for (const [what, browser] of [
    ['a session for another scope', { id: 'b1', ready: true, scope: '["other"]' }],
    ['a session not yet finished', null],
  ]) {
    it(`Scenario: Given ${what}, when scanRequest runs, then it refuses at #runtime-browser-start`, () => {
      const page = sessionForm();
      page.session.browser = browser;
      assert.throws(
        () => page.request.scanRequest(),
        error =>
          error.field === 'runtime-browser-start' &&
          error.message ===
            'Finish manual browser sign-in for this exact target and authorization first.',
      );
    });
  }

  it('Scenario: Given a scope, when browserScope builds its key, then it is the JSON of target, private access and reason', () => {
    const { request } = requestPage();
    const scope = {
      target: 'https://a.example/',
      authorization: { allowPrivate: false, reason: 'r' },
    };
    assert.equal(request.browserScope(scope), '["https://a.example/",false,"r"]');
  });
});

describe('Feature: runtime-scan.js is the Runtime page and wires nothing until operations.js creates it', () => {
  const fakeRequest = () =>
    Object.fromEntries(
      [
        'authorization',
        'browserScope',
        'scanRequest',
        'clearAuthInputs',
        'clearRoleSecrets',
        'renderAuthFields',
        'addRole',
      ].map(name => [name, () => {}]),
    );

  it('Scenario: Given runtime-scan.js loaded without operations.js, when the demonstration is clicked, then nothing is sent; create returns the frozen eight functions once and refuses a second call', async () => {
    const page = modulePage(['operations-shared.js', 'runtime-scan.js']);
    page.node('runtime-demo').click();
    await settle(2);
    assert.deepEqual(page.requests, []);
    assert.equal(Object.isFrozen(page.window.ThreatlintRuntimeScan), true);
    assert.deepEqual(Object.keys(page.window.ThreatlintRuntimeScan), ['create']);
    const scan = page.window.ThreatlintRuntimeScan.create({ request: fakeRequest() });
    assert.equal(Object.isFrozen(scan), true);
    assert.deepEqual(Object.keys(scan), [
      'wire',
      'renderScan',
      'scheduleEdges',
      'stopPolling',
      'pageShown',
      'browser',
      'forgetBrowser',
      'syncRuntimeControls',
    ]);
    assert.throws(
      () => page.window.ThreatlintRuntimeScan.create({ request: fakeRequest() }),
      /runtime-scan\.js is already created\./,
    );
  });

  it('Scenario: Given runtime-scan.js without operations-shared.js, when it loads, then it throws nothing and defines no namespace', () => {
    assert.equal(modulePage(['runtime-scan.js']).window.ThreatlintRuntimeScan, undefined);
  });

  it('Scenario: Given a created Runtime page, when the form has no session, then browser() is null, and forgetBrowser keeps it null', () => {
    const page = modulePage(['operations-shared.js', 'runtime-scan.js']);
    const scan = page.window.ThreatlintRuntimeScan.create({ request: fakeRequest() });
    assert.equal(scan.browser(), null);
    scan.forgetBrowser();
    assert.equal(scan.browser(), null);
  });
});

describe('Feature: operations.js composes the pages and fails in one place when a module is missing', () => {
  for (const file of OPERATIONS_SCRIPTS.slice(0, -1)) {
    it(`Scenario: Given ${file} missing from the page, when operations.js loads, then it throws one error naming every missing namespace's script, marks nothing ready and wires nothing`, async () => {
      const document = createDocument({ ids: idsFromIndexHtml() });
      const requests = [];
      const observers = [];
      const context = {
        document,
        window: new EventTarget(),
        fetch: async url => {
          requests.push(url);
          return response([]);
        },
        CustomEvent: DetailEvent,
        URL,
        URLSearchParams,
        AbortController,
        TextEncoder,
        MutationObserver: class {
          constructor() {
            observers.push(this);
          }
          observe() {}
        },
        requestAnimationFrame: () => 1,
        setTimeout: () => 0,
        clearTimeout() {},
      };
      loadWithKernel('poller-pager.js', context);
      const expected =
        file === 'operations-shared.js' ? OPERATIONS_SCRIPTS.slice(0, -1).join(', ') : file;
      assert.throws(
        () => loadOperations(context, { skip: [file] }),
        error =>
          error.message === `The Sources and Runtime pages did not start. Missing: ${expected}.`,
      );
      document.getElementById('scm-refresh-connections').click();
      document.getElementById('runtime-demo').click();
      await settle(2);
      assert.deepEqual(requests, []);
      assert.equal(document.getElementById('runtime-scan-form').dataset.operationsReady, undefined);
      assert.equal(observers.length, 0);
    });
  }
});

/**
 * The kernel, poller-pager.js and the Operations scripts run as the page runs them, each in its
 * turn, except the files in `without`, which stand for files that did not load. A script that
 * throws while it loads stops only itself, as in a browser: its error is kept in `thrown`. Each
 * view holds one child that stands for its content.
 */
function pageWithout(without) {
  const document = createDocument({ ids: idsFromIndexHtml() });
  const requests = [];
  const observers = [];
  const errors = [];
  const thrown = [];
  const content = {};
  for (const id of ['view-sources', 'view-runtime']) {
    content[id] = document.createElement('div');
    document.getElementById(id).append(content[id]);
  }
  const context = {
    document,
    window: new EventTarget(),
    fetch: async url => {
      requests.push(url);
      return response([]);
    },
    CustomEvent: DetailEvent,
    URL,
    URLSearchParams,
    AbortController,
    TextEncoder,
    MutationObserver: class {
      constructor() {
        observers.push(this);
      }
      observe() {}
    },
    requestAnimationFrame: () => 1,
    setTimeout: () => 0,
    clearTimeout() {},
    console: { error: (...items) => errors.push(items.join(' ')) },
  };
  for (const name of ['ui-kernel.js', 'poller-pager.js', ...OPERATIONS_SCRIPTS]) {
    if (without.includes(name)) continue;
    try {
      loadPublicScript(name, context);
    } catch (error) {
      thrown.push([name, error]);
    }
  }
  return { document, requests, observers, errors, thrown, content };
}

describe('Feature: what the Sources and Runtime pages do today when a script they read does not load', () => {
  const NEED_POLLER = ['sources-page.js', 'runtime-scan.js'];
  const NEED_KERNEL = ['sources-page.js', 'runtime-request.js', 'runtime-scan.js'];
  for (const [missing, failing] of [
    ['poller-pager.js', NEED_POLLER],
    ['ui-kernel.js', NEED_KERNEL],
  ]) {
    it(`Scenario: Given ${missing} did not load, when the Operations scripts run, then the scripts that read it throw as they load, operations.js throws one error naming those scripts, nothing is requested, observed or marked ready, and both views keep their content with no notice`, async () => {
      const page = pageWithout([missing]);
      const throwers = page.thrown.map(([name]) => name);
      assert.deepEqual(throwers, [...failing, 'operations.js']);
      for (const [, error] of page.thrown.slice(0, -1)) assert.equal(error.name, 'TypeError');
      assert.equal(
        page.thrown.at(-1)[1].message,
        `The Sources and Runtime pages did not start. Missing: ${failing.join(', ')}.`,
      );
      assert.deepEqual(page.errors, []);
      page.document.getElementById('scm-refresh-connections').click();
      await settle(2);
      assert.deepEqual(page.requests, []);
      assert.equal(page.observers.length, 0);
      assert.equal(
        page.document.getElementById('runtime-scan-form').dataset.operationsReady,
        undefined,
      );
      for (const id of ['view-sources', 'view-runtime']) {
        const view = page.document.getElementById(id);
        assert.deepEqual(view.children, [page.content[id]], id);
        assert.equal(page.content[id].hidden, false, id);
      }
    });
  }

  it('Scenario: Given operations-shared.js did not load, when the Operations scripts run, then nothing throws as it loads, operations.js throws one error naming all four scripts, and both views keep their content with no notice', () => {
    const page = pageWithout(['operations-shared.js']);
    assert.deepEqual(
      page.thrown.map(([name]) => name),
      ['operations.js'],
    );
    assert.equal(
      page.thrown[0][1].message,
      'The Sources and Runtime pages did not start. Missing: operations-shared.js, ' +
        'sources-page.js, runtime-request.js, runtime-scan.js.',
    );
    for (const id of ['view-sources', 'view-runtime']) {
      assert.deepEqual(page.document.getElementById(id).children, [page.content[id]], id);
    }
  });
});
