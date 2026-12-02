'use strict';

// Every script index.html loads, run in head order into one fake page: none may throw while it
// loads. The head-order pins are static; this one catches at run time a script listed before a
// script it reads at load, or a binding read before it is made (a temporal dead zone).

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  idsFromIndexHtml,
  loadPublicScript,
  publicSource,
  settle,
} = require('./helpers/dom.cjs');

/** The same-origin scripts of index.html in head order, without the vendored ones. */
function headScripts() {
  return [...publicSource('index.html').matchAll(/<script src="\/([^"]+)"/g)]
    .map(match => match[1])
    .filter(file => !file.startsWith('vendor/'));
}

// Two gaps of the fake DOM, filled for this test only: a selector it cannot match (two-shell.js's
// :not()) finds nothing instead of throwing, and a form has elements.namedItem. This test is
// about load order; every other error still fails it.
const tolerant = query => selector => {
  try {
    return query(selector);
  } catch (error) {
    if (String(error.message).startsWith('Unsupported selector for the fake DOM')) return [];
    throw error;
  }
};
class LoadElement extends FakeElement {
  querySelectorAll(selector) {
    return tolerant(super.querySelectorAll.bind(this))(selector);
  }

  get elements() {
    return { namedItem: name => this.querySelector(`[name="${name}"]`) };
  }
}

/**
 * One page with every static element, storage, and a server that never answers: each script
 * runs everything it does at load, and nothing it would do after a response.
 */
function page() {
  const document = createDocument({
    ids: idsFromIndexHtml(),
    autoCreate: true,
    Element: LoadElement,
  });
  document.querySelectorAll = tolerant(document.querySelectorAll.bind(document));
  const pending = () => new Promise(() => {});
  const window = new EventTarget();
  const errors = [];
  const storage = createStorage();
  Object.assign(window, {
    location: { protocol: 'http:', host: 'workbench.test', hash: '', pathname: '/', search: '' },
    localStorage: storage,
    sessionStorage: createStorage(),
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    scrollTo() {},
  });
  window.window = window;
  const globals = {
    document,
    window,
    localStorage: storage,
    sessionStorage: window.sessionStorage,
    location: window.location,
    history: { replaceState() {} },
    navigator: { userAgent: 'fake', clipboard: { writeText: pending } },
    fetch: pending,
    URL,
    URLSearchParams,
    Blob,
    TextEncoder,
    AbortController,
    Event,
    EventTarget,
    CustomEvent: DetailEvent,
    FormData: class FormData {},
    FileReader: class FileReader {},
    WebSocket: function WebSocket() {
      return Object.assign(new EventTarget(), { send() {}, close() {}, readyState: 0 });
    },
    MutationObserver: class MutationObserver {
      observe() {}
      disconnect() {}
    },
    setTimeout: () => 0,
    clearTimeout() {},
    setInterval: () => 0,
    clearInterval() {},
    requestAnimationFrame: () => 0,
    matchMedia: window.matchMedia,
    confirm: () => false,
    console: { error: (...args) => errors.push(args.join(' ')), log() {}, warn() {}, info() {} },
  };
  // As in a browser, the page's globals are also properties of window.
  for (const [name, value] of Object.entries(globals)) if (name !== 'window') window[name] = value;
  return { globals, errors };
}

describe('Feature: the scripts of index.html load in head order without throwing', () => {
  it('Scenario: Given every same-origin script of index.html when each runs in head order in one fake page then none throws at load, none rejects and none reports an error', async t => {
    const scripts = headScripts();
    assert.ok(scripts.length > 20, 'index.html lists its scripts');
    const rejections = [];
    const onRejection = reason => rejections.push(reason);
    process.on('unhandledRejection', onRejection);
    t.after(() => process.off('unhandledRejection', onRejection));
    const { globals, errors } = page();
    let context = globals;
    for (const file of scripts) {
      assert.doesNotThrow(() => {
        context = loadPublicScript(file, context);
      }, file);
    }
    await settle(10);
    assert.deepEqual(
      rejections.map(reason => String(reason?.stack || reason)),
      [],
    );
    assert.deepEqual(errors, []);
  });
});
