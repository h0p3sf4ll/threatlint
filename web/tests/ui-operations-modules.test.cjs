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
const { OPERATIONS_SCRIPTS } = require('./helpers/operations-scripts.cjs');

/** A page with index.html's ids and only `files` loaded; `fetch` answers every request. */
function pageWith(files, fetch = async () => response({})) {
  const document = createDocument({ ids: idsFromIndexHtml() });
  const window = {};
  const context = { document, window, fetch, URL };
  for (const file of files) loadPublicScript(file, context);
  return { document, window, context };
}

/** The src of each same-origin script of index.html, in document order. */
function indexScripts() {
  return [...publicSource('index.html').matchAll(/<script\b([^>]*)><\/script>/g)].map(
    match => /src="([^"]+)"/.exec(match[1])?.[1],
  );
}

describe('Feature: index.html loads the Operations scripts in one group', () => {
  it('Scenario: Given index.html, when its scripts are read, then the Operations scripts appear once each in OPERATIONS_SCRIPTS order, right after one another and ending with /operations.js', () => {
    const order = indexScripts();
    const first = order.indexOf(`/${OPERATIONS_SCRIPTS[0]}`);
    assert.ok(first >= 0, `/${OPERATIONS_SCRIPTS[0]} is loaded`);
    assert.deepEqual(
      order.slice(first, first + OPERATIONS_SCRIPTS.length),
      OPERATIONS_SCRIPTS.map(name => `/${name}`),
    );
    assert.equal(OPERATIONS_SCRIPTS.at(-1), 'operations.js');
    for (const name of OPERATIONS_SCRIPTS)
      assert.equal(order.filter(src => src === `/${name}`).length, 1, name);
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

  // The label, scheme, URL and length rows are pinned through the evidence hand-off in
  // ui-operations-invariants.test.cjs; only the unparseable URL is pinned here.
  it('Scenario: Given redactText, when an unparseable URL passes through it, then it is redacted whole', () => {
    const { redactText } = pageWith(['operations-shared.js']).window.ThreatlintOperationsShared;
    assert.equal(redactText('https://['), '[redacted URL]');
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
  it('Scenario: Given sources-page.js loaded without operations.js, when the page settles and Refresh is clicked, then nothing is sent, ThreatlintSources is frozen with only activateSaved and savedNotUsed and ThreatlintSourcesPage is frozen with exactly its five functions', async () => {
    const page = modulePage(['operations-shared.js', 'sources-page.js']);
    await settle(2);
    page.node('scm-refresh-connections').click();
    await settle(2);
    assert.deepEqual(page.requests, []);
    assert.equal(Object.isFrozen(page.window.ThreatlintSources), true);
    assert.deepEqual(Object.keys(page.window.ThreatlintSources), ['activateSaved', 'savedNotUsed']);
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

  it('Scenario: Given Sources shown while nobody was signed in, when somebody signs in, then the refused listing is asked again, and so is one that was answered before a later sign-in', async () => {
    let signedIn = false;
    const page = modulePage(['operations-shared.js', 'sources-page.js'], url => {
      if (url !== '/api/scm/connections') return response({ connections: [] });
      return signedIn ? response([]) : response({ error: 'Sign in first.' }, { status: 403 });
    });
    const listings = () => page.requests.filter(({ url }) => url === '/api/scm/connections').length;
    const signIn = async () => {
      page.document.dispatchEvent(new DetailEvent('threatlint:signed-in'));
      await settle(8);
    };
    page.window.ThreatlintSourcesPage.wire();
    page.window.ThreatlintSourcesPage.listOnce();
    await settle(8);
    signedIn = true;
    await signIn();
    assert.equal(listings(), 2);
    await signIn();
    assert.equal(listings(), 3);
    // Not shown: nothing is asked, or connected, before the page shows again.
    page.node('view-sources').hidden = true;
    await signIn();
    assert.equal(listings(), 3);
    page.window.ThreatlintSourcesPage.listOnce();
    await settle(8);
    assert.equal(listings(), 4);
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

// The sentence each view shows in place of its content when the pages do not start.
const OPERATIONS_UNAVAILABLE =
  'The Sources and Runtime pages did not start: reload the page to try again.';

describe('Feature: operations.js composes the pages and fails visibly, once, when a script they read is missing', () => {
  const MODULES = OPERATIONS_SCRIPTS.slice(0, -1);
  const cases = [
    // [what did not load, the scripts that throw as they load, what the console error names]
    // operations.js writes one console error; a script that reads the missing file as it loads
    // throws its own load error first, so the console holds those too. This page loads only the
    // Operations scripts: in a browser the other readers (scan-import.js and two-shell.js read
    // poller-pager.js; fpreview-run.js and the feature scripts read the kernel) add theirs.
    ...MODULES.map(file => [file, [], [file]]),
    ['poller-pager.js', ['sources-page.js', 'runtime-scan.js'], ['poller-pager.js']],
    // operations.js reads no kernel (only the scripts that use it may), so it names the
    // modules that read it and defined nothing.
    [
      'ui-kernel.js',
      ['sources-page.js', 'runtime-request.js', 'runtime-scan.js'],
      ['sources-page.js', 'runtime-request.js', 'runtime-scan.js'],
    ],
  ];
  for (const [missing, throwers, named] of cases) {
    const consoleSays = throwers.length
      ? `${throwers.join(', ')} throw their own load errors, operations.js writes one console error naming ${named.join(', ')}`
      : `one console error from operations.js names ${named.join(', ')}`;
    it(`Scenario: Given ${missing} did not load, when the Operations scripts run, then ${consoleSays}, nothing is requested, observed or marked ready, and both views hide their content behind one fixed sentence`, async () => {
      const page = pageWithout([missing]);
      assert.deepEqual(
        page.thrown.map(([name]) => name),
        throwers,
      );
      for (const [, error] of page.thrown) assert.equal(error.name, 'TypeError');
      assert.deepEqual(page.errors, [
        `The Sources and Runtime pages did not start. Missing: ${named.join(', ')}.`,
      ]);
      page.document.getElementById('scm-refresh-connections').click();
      page.document.getElementById('runtime-demo').click();
      await settle(2);
      assert.deepEqual(page.requests, []);
      assert.equal(page.observers.length, 0);
      assert.equal(
        page.document.getElementById('runtime-scan-form').dataset.operationsReady,
        undefined,
      );
      for (const id of ['view-sources', 'view-runtime']) {
        const [content, notice, ...rest] = page.document.getElementById(id).children;
        assert.equal(content, page.content[id], id);
        assert.deepEqual(rest, [], id);
        assert.equal(content.hidden, true, id);
        assert.equal(notice.tagName, 'P', id);
        assert.equal(notice.className, 'form-error', id);
        assert.equal(notice.getAttribute('role'), 'alert', id);
        assert.equal(notice.hidden, false, id);
        assert.equal(notice.textContent, OPERATIONS_UNAVAILABLE, id);
      }
    });
  }

  it('Scenario: Given every script loaded, when the Operations scripts run, then nothing is written to the console and neither view shows the sentence', () => {
    const page = pageWithout([]);
    assert.deepEqual(page.thrown, []);
    assert.deepEqual(page.errors, []);
    assert.equal(page.document.getElementById('runtime-scan-form').dataset.operationsReady, 'true');
    for (const id of ['view-sources', 'view-runtime']) {
      assert.deepEqual(page.document.getElementById(id).children, [page.content[id]], id);
    }
  });
});
