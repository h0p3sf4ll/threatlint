'use strict';

/**
 * The page's side of the per-launch secret under `npm start` (public/launch-secret.js, with
 * public/web-profile.js), run in a vm the way index.html loads them: the window is the global
 * object, launch-secret.js first. The server's side is in launch-secret.test.cjs.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { startWorkbench } = require('./helpers/workbench.cjs');

const PUBLIC = path.join(__dirname, '..', 'public');
const read = file => fs.readFileSync(path.join(PUBLIC, file), 'utf8');
const launchScript = new vm.Script(read('launch-secret.js'), { filename: 'launch-secret.js' });
const profileScript = new vm.Script(read('web-profile.js'), { filename: 'web-profile.js' });

const ORIGIN = 'http://127.0.0.1:3000';
const STORAGE_KEY = 'threatlint.launch';
const value = () => crypto.randomBytes(32).toString('base64url');
// The texts of plan section 6.6.
const REQUIRED_TEXT =
  'Open the link printed where you started Threatlint (npm start), or choose Copy launch link in a Threatlint tab that is already open. This page cannot reach the Workbench without it.';
const USED_TEXT =
  'This launch link was already used or has expired. Press Enter where you started Threatlint for a new one, or choose Copy launch link in an open Threatlint tab.';
const COPIED_TEXT = 'Launch link copied. It works once.';

function storage(initial = {}) {
  const values = new Map(Object.entries(initial));
  return {
    getItem: key => values.get(key) ?? null,
    setItem: (key, item) => values.set(key, String(item)),
    removeItem: key => values.delete(key),
  };
}

function response(status, body, type = 'application/json') {
  const make = () => ({
    status,
    ok: status >= 200 && status < 300,
    headers: { get: name => (name.toLowerCase() === 'content-type' ? type : null) },
    json: async () => (typeof body === 'string' ? JSON.parse(body) : body),
    clone: make,
  });
  return make();
}

/** A small element: attributes, children, listeners, and closest() for the link listener. */
function element(tagName, properties = {}) {
  const attributes = new Map();
  const listeners = {};
  const node = {
    tagName: tagName.toUpperCase(),
    children: [],
    parent: null,
    textContent: '',
    hidden: false,
    disabled: false,
    inert: false,
    className: '',
    setAttribute: (name, item) => attributes.set(name, String(item)),
    getAttribute: name => (attributes.has(name) ? attributes.get(name) : null),
    append: (...nodes) => {
      for (const child of nodes) {
        child.parent = node;
        node.children.push(child);
      }
    },
    remove: () => {
      if (!node.parent) return;
      node.parent.children.splice(node.parent.children.indexOf(node), 1);
      node.parent = null;
    },
    get firstChild() {
      return node.children[0] || null;
    },
    addEventListener: (type, listener) => {
      (listeners[type] ||= []).push(listener);
    },
    async click() {
      for (const listener of listeners.click || []) await listener({ target: node });
    },
    closest: selector => {
      assert.equal(selector, 'a[href]');
      for (let at = node; at; at = at.parent)
        if (at.tagName === 'A' && at.getAttribute('href') !== null) return at;
      return null;
    },
    ...properties,
  };
  return node;
}

/**
 * Loads launch-secret.js (and web-profile.js unless profile: false) into a fresh page. answer(url,
 * options) is the server; hash and stored are the fragment and this tab's saved secret.
 */
function page({
  answer = async () => response(404, { error: 'Unknown API route' }),
  hash = '',
  stored = null,
  desktop = false,
  profile = true,
  clipboard = { writeText: async () => {} },
  hostname = '127.0.0.1',
} = {}) {
  const calls = { fetch: [], replaced: [], reloads: 0, opened: [], order: [] };
  const listeners = {};
  const session = storage(stored ? { [STORAGE_KEY]: stored } : {});
  const body = element('body', { classList: { add: () => {} } });
  const main = element('main');
  body.append(main);
  const elements = {
    'copy-launch-link': element('button', { hidden: true }),
    'copy-launch-link-status': element('span'),
  };
  const location = {
    protocol: 'http:',
    hostname,
    host: `${hostname}:3000`,
    origin: `http://${hostname}:3000`,
    pathname: '/',
    search: '',
    hash,
    get href() {
      return `${this.origin}${this.pathname}${this.search}${this.hash}`;
    },
    reload: () => {
      calls.reloads += 1;
    },
    replace: target => calls.order.push(`replace:${target}`),
  };
  const document = {
    readyState: 'interactive',
    body,
    getElementById: id => elements[id] || null,
    createElement: tag => element(tag),
    addEventListener: (type, listener, capture) => {
      (listeners[`document:${type}`] ||= []).push({ listener, capture });
    },
  };
  const history = {
    state: null,
    replaceState: (_state, _title, url) => {
      calls.order.push('replaceState');
      calls.replaced.push(url);
      const next = new URL(url, location.href);
      location.pathname = next.pathname;
      location.search = next.search;
      location.hash = next.hash;
    },
  };
  const context = vm.createContext({
    document,
    location,
    history,
    URL,
    URLSearchParams,
    Headers,
    navigator: { clipboard },
    sessionStorage: session,
    localStorage: storage(),
    setInterval: () => 1,
    BroadcastChannel: class {
      addEventListener() {}
      postMessage() {}
    },
    console,
  });
  // As in a browser: the window is the global object, so the bare name fetch is window.fetch.
  context.window = context;
  context.fetch = async (url, options = {}) => {
    const target = typeof url === 'string' ? url : url.url;
    calls.order.push(`fetch:${target}`);
    calls.fetch.push({ url: target, options, headers: new Headers(options?.headers) });
    return answer(target, options);
  };
  context.open = (url, ...rest) => {
    calls.opened.push([url, ...rest]);
    return null;
  };
  context.addEventListener = (type, listener) => {
    (listeners[`window:${type}`] ||= []).push(listener);
  };
  if (desktop) context.threatlintDesktop = { version: '1.0' };
  const nativeFetch = context.fetch;
  launchScript.runInContext(context);
  if (profile) profileScript.runInContext(context);
  return {
    context,
    calls,
    listeners,
    session,
    body,
    main,
    elements,
    location,
    nativeFetch,
    launch: context.ThreatlintLaunch,
    profile: context.ThreatlintProfile,
    /** The message panel the page shows, or null. */
    get message() {
      const panel = body.children.find(child => child.className === 'launch-required');
      return panel ? panel.firstChild.textContent : null;
    },
    /** Dispatches a capturing document event of `type` on `target`. */
    dispatch(type, target) {
      for (const { listener, capture } of listeners[`document:${type}`] || []) {
        assert.equal(capture, true, `${type} is heard while capturing`);
        listener({ target });
      }
    },
  };
}

/** The server of a local Workbench: an HTML shell for /auth/session, JSON elsewhere. */
function localServer(routes = {}) {
  return async (url, options) => {
    const route = new URL(url, ORIGIN).pathname;
    if (route === '/auth/session') return response(200, '<!doctype html>', 'text/html');
    if (Object.hasOwn(routes, route)) return routes[route](url, options);
    return response(200, { configured: false, state: 'off' });
  };
}

describe('Feature: the page exchanges a launch link once and forgets the token at once', () => {
  it('Scenario: Given #launch=<token>, when the page loads, then the fragment is scrubbed before any request, POST /api/launch is made once with the token, and the secret is kept in sessionStorage', async () => {
    const token = value();
    const secret = value();
    const loaded = page({
      hash: `#launch=${token}`,
      answer: localServer({ '/api/launch': async () => response(200, { secret }) }),
    });
    // At once: before the exchange settles, and before any other script runs.
    assert.equal(loaded.location.hash, '');
    assert.deepEqual(loaded.calls.replaced, ['/']);
    assert.equal(loaded.calls.order[0], 'replaceState');
    await loaded.launch.ready;
    const exchanges = loaded.calls.fetch.filter(call => call.url === '/api/launch');
    assert.equal(exchanges.length, 1);
    assert.equal(exchanges[0].options.method, 'POST');
    assert.equal(exchanges[0].headers.get('x-threatlint-launch-token'), token);
    assert.equal(exchanges[0].headers.get('x-threatlint-launch'), null);
    assert.equal(loaded.session.getItem(STORAGE_KEY), secret);
    await loaded.profile.ready;
    const status = loaded.calls.fetch.find(call => call.url === '/api/shared-library');
    assert.equal(status.headers.get('x-threatlint-launch'), secret);
    assert.equal(loaded.message, null);
    // The token is in no request but the exchange, and nowhere in this tab's storage.
    for (const call of loaded.calls.fetch.filter(item => item.url !== '/api/launch')) {
      assert.equal(JSON.stringify([...call.headers]).includes(token), false, call.url);
      assert.equal(call.url.includes(token), false);
    }
    assert.equal(JSON.stringify([...loaded.calls.replaced]).includes(token), false);
  });

  it('Scenario: Given a fragment without launch=, when the page loads, then it is left alone and nothing is sent', async () => {
    for (const hash of ['#settings', '#access_token=x&token_type=bearer', '#reports']) {
      const loaded = page({ hash, profile: false, answer: localServer() });
      await loaded.launch.ready;
      assert.equal(loaded.location.hash, hash);
      assert.deepEqual(loaded.calls.replaced, []);
      assert.deepEqual(loaded.calls.fetch, []);
      assert.equal(loaded.session.getItem(STORAGE_KEY), null);
    }
  });

  it('Scenario: Given a malformed launch token, when the page loads, then the fragment is scrubbed and nothing is sent', async () => {
    const loaded = page({ hash: '#launch=short', profile: false, answer: localServer() });
    await loaded.launch.ready;
    assert.equal(loaded.location.hash, '');
    assert.deepEqual(loaded.calls.fetch, []);
  });

  it('Scenario: Given a launch link that was already used, when the page loads, then it says so and the Workbench does not start', async () => {
    const loaded = page({
      hash: `#launch=${value()}`,
      answer: localServer({
        '/api/launch': async () =>
          response(403, { error: 'This launch link was already used.', code: 'launch_token_used' }),
        '/api/shared-library': async () =>
          response(403, {
            error: 'This Workbench needs its launch link.',
            code: 'launch_secret_required',
          }),
      }),
    });
    await assert.rejects(loaded.profile.ready, { message: USED_TEXT });
    assert.equal(loaded.message, USED_TEXT);
    assert.equal(loaded.main.inert, true, 'the page behind the message cannot be used');
    assert.equal(loaded.session.getItem(STORAGE_KEY), null);
  });

  it('Scenario: Given no launch link and no secret, when the first API answer is 403 launch_secret_required, then the page says how to get the link and the Workbench does not start', async () => {
    const loaded = page({
      answer: localServer({
        '/api/shared-library': async () =>
          response(403, {
            error: 'This Workbench needs its launch link.',
            code: 'launch_secret_required',
          }),
      }),
    });
    await assert.rejects(loaded.profile.ready, { message: REQUIRED_TEXT });
    assert.equal(loaded.message, REQUIRED_TEXT);
    assert.equal(loaded.elements['copy-launch-link'].hidden, true);
  });

  it('Scenario: Given a secret from an earlier launch, when the server refuses it, then it is forgotten and the page says how to get a new link', async () => {
    const loaded = page({
      stored: value(),
      answer: localServer({
        '/api/shared-library': async () =>
          response(403, { error: 'x', code: 'launch_secret_required' }),
      }),
    });
    await assert.rejects(loaded.profile.ready, { message: REQUIRED_TEXT });
    assert.equal(loaded.session.getItem(STORAGE_KEY), null);
  });

  it("Scenario: Given this tab's saved secret, when the page reloads without a fragment, then it is used without an exchange", async () => {
    const secret = value();
    const loaded = page({ stored: secret, answer: localServer() });
    await loaded.profile.ready;
    assert.equal(
      loaded.calls.fetch.some(call => call.url === '/api/launch'),
      false,
    );
    const status = loaded.calls.fetch.find(call => call.url === '/api/shared-library');
    assert.equal(status.headers.get('x-threatlint-launch'), secret);
  });

  it('Scenario: Given an open tab, when a new launch link is pasted into it (only the fragment changes), then it is exchanged, scrubbed and the page starts again', async () => {
    const secret = value();
    const loaded = page({
      stored: value(),
      answer: localServer({ '/api/launch': async () => response(200, { secret }) }),
    });
    await loaded.profile.ready;
    loaded.location.hash = `#launch=${value()}`;
    for (const listener of loaded.listeners['window:hashchange']) listener({});
    assert.equal(loaded.location.hash, '');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(loaded.session.getItem(STORAGE_KEY), secret);
    assert.equal(loaded.calls.reloads, 1);
    loaded.location.hash = '#settings';
    for (const listener of loaded.listeners['window:hashchange']) listener({});
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(loaded.calls.reloads, 1, 'another fragment changes nothing');
  });
});

const REFUSAL = { error: 'This Workbench needs its launch link.', code: 'launch_secret_required' };
const settle = () => new Promise(resolve => setImmediate(resolve));
/** A promise and the function that settles it, to hold an answer until a test lets it go. */
function held() {
  let release;
  const promise = new Promise(resolve => {
    release = resolve;
  });
  return { promise, release };
}
/** Fires the window's hashchange listeners, as a launch link pasted into the address bar does. */
function hashchange(loaded, hash) {
  loaded.location.hash = hash;
  for (const listener of loaded.listeners['window:hashchange'] || []) listener({});
}

describe('Feature: a refusal says this tab needs its launch link only when it is about what the tab holds now', () => {
  it('Scenario: Given a launch link whose exchange is still under way, when a request sent without the secret is refused before or after the exchange ends, then nothing is shown and the secret the exchange brings is kept', async () => {
    const secret = value();
    for (const refusalArrives of ['before', 'after']) {
      const exchange = held();
      const refusal = held();
      const loaded = page({
        hash: `#launch=${value()}`,
        profile: false,
        answer: localServer({
          '/api/launch': async () => {
            await exchange.promise;
            return response(200, { secret });
          },
          '/api/config': async (_url, options) => {
            if (new Headers(options?.headers).get('x-threatlint-launch') === secret)
              return response(200, { configured: true });
            await refusal.promise;
            return response(403, REFUSAL);
          },
        }),
      });
      // A page script that does not wait for ThreatlintLaunch.ready.
      const early = loaded.context.fetch('/api/config');
      if (refusalArrives === 'before') {
        refusal.release();
        assert.equal((await early).status, 403);
        exchange.release();
        await loaded.launch.ready;
      } else {
        exchange.release();
        await loaded.launch.ready;
        refusal.release();
        assert.equal((await early).status, 403);
      }
      assert.equal(loaded.message, null, refusalArrives);
      assert.equal(loaded.launch.blocked, null, refusalArrives);
      assert.equal(loaded.session.getItem(STORAGE_KEY), secret, refusalArrives);
      assert.equal((await loaded.context.fetch('/api/config')).status, 200, refusalArrives);
    }
  });

  it('Scenario: Given a request sent with an earlier secret, when its refusal arrives after this tab got a new one from a pasted link, then the new secret is kept and nothing is shown', async () => {
    const next = value();
    const refusal = held();
    const loaded = page({
      stored: value(),
      profile: false,
      answer: localServer({
        '/api/launch': async () => response(200, { secret: next }),
        '/api/reports': async () => {
          await refusal.promise;
          return response(403, REFUSAL);
        },
      }),
    });
    const stale = loaded.context.fetch('/api/reports');
    hashchange(loaded, `#launch=${value()}`);
    await settle();
    assert.equal(loaded.session.getItem(STORAGE_KEY), next);
    refusal.release();
    assert.equal((await stale).status, 403);
    assert.equal(loaded.session.getItem(STORAGE_KEY), next);
    assert.equal(loaded.message, null);
  });

  it('Scenario: Given the message is shown, when a launch link pasted into the tab is exchanged after all, then the message goes and the page behind works again, and what was inert before stays inert', async () => {
    const loaded = page({
      profile: false,
      answer: localServer({
        '/api/launch': async () => response(200, { secret: value() }),
        '/api/library': async () => response(403, REFUSAL),
      }),
    });
    const dialog = element('dialog', { inert: true });
    loaded.body.append(dialog);
    await loaded.launch.ready;
    await loaded.context.fetch('/api/library');
    assert.equal(loaded.message, REQUIRED_TEXT);
    assert.equal(loaded.main.inert, true);
    hashchange(loaded, `#launch=${value()}`);
    await settle();
    assert.equal(loaded.message, null);
    assert.equal(loaded.launch.blocked, null);
    assert.equal(loaded.main.inert, false);
    assert.equal(dialog.inert, true, 'the page made it inert itself');
    assert.equal(loaded.calls.reloads, 1, 'and the page starts again with the secret');
  });
});

describe('Feature: an open tab finds out when npm start was started again', () => {
  it('Scenario: Given a tab whose WebSocket closed without opening, when it asks check(), then a working secret answers true, no answer at all answers true, and a refused secret shows the message and answers false', async () => {
    const secret = value();
    let mode = 'working';
    const loaded = page({
      stored: secret,
      profile: false,
      answer: localServer({
        '/api/access': async () => {
          if (mode === 'down') throw new TypeError('Failed to fetch');
          return mode === 'working' ? response(200, { local: true }) : response(403, REFUSAL);
        },
      }),
    });
    await loaded.launch.ready;
    assert.equal(await loaded.launch.check(), true);
    const probe = loaded.calls.fetch.at(-1);
    assert.equal(probe.url, '/api/access');
    assert.equal(probe.headers.get('x-threatlint-launch'), secret);
    mode = 'down';
    assert.equal(await loaded.launch.check(), true, 'it may be starting again: keep trying');
    assert.equal(loaded.message, null);
    mode = 'refused';
    assert.equal(await loaded.launch.check(), false);
    assert.equal(loaded.message, REQUIRED_TEXT);
    assert.equal(loaded.session.getItem(STORAGE_KEY), null);
    const asked = loaded.calls.fetch.length;
    assert.equal(await loaded.launch.check(), false, 'once it says so, it stops asking');
    assert.equal(loaded.calls.fetch.length, asked);
  });

  it('Scenario: Given the desktop, when check() is asked, then it answers true without a request', async () => {
    const loaded = page({ desktop: true, profile: false });
    assert.equal(await loaded.launch.check(), true);
    assert.deepEqual(loaded.calls.fetch, []);
  });
});

describe('Feature: the web portal never takes part', () => {
  it('Scenario: Given a page served from a host that is not a loopback name, when it loads with #launch=, then nothing is wrapped, heard, scrubbed or sent', async () => {
    const hash = `#launch=${value()}`;
    const loaded = page({
      hostname: 'threatlint.example.com',
      hash,
      profile: false,
      stored: value(),
    });
    assert.equal(loaded.context.fetch, loaded.nativeFetch);
    assert.deepEqual(Object.keys(loaded.listeners), []);
    await loaded.launch.ready;
    assert.equal(loaded.location.hash, hash);
    assert.deepEqual(loaded.calls.replaced, []);
    assert.equal(loaded.launch.withLaunch('/api/x'), '/api/x');
    assert.equal(await loaded.launch.check(), true);
    loaded.context.open('/api/x');
    assert.deepEqual(loaded.calls.opened, [['/api/x']]);
    assert.deepEqual(loaded.calls.fetch, []);
  });

  it('Scenario: Given the web portal on a loopback name, when its identity has resolved and a #launch= fragment arrives, then nothing is sent and the fragment stays', async () => {
    const loaded = page({
      answer: async url =>
        new URL(url, ORIGIN).pathname === '/auth/session'
          ? response(200, { web: true, user: { id: 'alice', email: 'alice@example.com' } })
          : response(200, {}),
    });
    await loaded.profile.ready;
    const before = loaded.calls.fetch.length;
    const hash = `#launch=${value()}`;
    hashchange(loaded, hash);
    await settle();
    assert.deepEqual(loaded.calls.fetch.slice(before), []);
    assert.equal(loaded.location.hash, hash);
    assert.equal(loaded.calls.reloads, 0);
  });
});

describe('Feature: the profile hooks carry the secret in local mode only', () => {
  it('Scenario: Given a secret in local mode, when profile.url and profile.fetch are used, then API URLs get launch= and same-origin requests get the header', async () => {
    const secret = value();
    const loaded = page({ stored: secret, answer: localServer() });
    await loaded.profile.ready;
    const { profile } = loaded;
    assert.equal(
      profile.url('/api/metrics/export?source=report'),
      `/api/metrics/export?source=report&launch=${secret}`,
    );
    assert.equal(profile.url('/API/x'), `/API/x?launch=${secret}`);
    assert.equal(profile.url('/vendor/marked.js'), '/vendor/marked.js');
    assert.equal(profile.url('https://example.com/api/x'), 'https://example.com/api/x');
    await profile.fetch('/api/config', { method: 'POST', headers: { 'Content-Type': 'x' } });
    const call = loaded.calls.fetch.at(-1);
    assert.equal(call.headers.get('x-threatlint-launch'), secret);
    assert.equal(call.headers.get('content-type'), 'x');
  });

  it('Scenario: Given the web portal, when its identity resolves, then the launch helpers are disabled and nothing carries a launch value', async () => {
    const stored = value();
    const loaded = page({
      stored,
      answer: async url =>
        new URL(url, ORIGIN).pathname === '/auth/session'
          ? response(200, { web: true, user: { id: 'alice', email: 'alice@example.com' } })
          : response(403, { error: 'Forbidden', code: 'launch_secret_required' }),
    });
    await loaded.profile.ready;
    assert.equal(loaded.profile.web, true);
    assert.equal(loaded.launch.withLaunch('/api/x'), '/api/x');
    assert.equal(loaded.profile.url('/api/x'), '/api/x?_profile=alice');
    await loaded.profile.fetch('/api/config');
    assert.equal(loaded.calls.fetch.at(-1).headers.get('x-threatlint-launch'), null);
    assert.equal(loaded.calls.fetch.at(-1).headers.get('x-threatlint-profile'), 'alice');
    await loaded.context.fetch('/api/other');
    assert.equal(loaded.message, null, 'the web portal never shows the launch message');
    assert.equal(loaded.launch.blocked, null);
  });

  it('Scenario: Given the desktop, when the page loads, then launch-secret.js changes nothing: no wrapper, no listener, no exchange', async () => {
    const loaded = page({
      desktop: true,
      profile: false,
      hash: `#launch=${value()}`,
      stored: value(),
    });
    assert.equal(loaded.context.fetch, loaded.nativeFetch);
    assert.deepEqual(Object.keys(loaded.listeners), []);
    await loaded.launch.ready;
    assert.deepEqual(loaded.calls.fetch, []);
    assert.equal(loaded.launch.withLaunch('/api/x'), '/api/x');
    assert.equal(loaded.launch.withHeader('/api/x', undefined), undefined);
  });
});

describe('Feature: the wrappers carry the secret where the hooks cannot', () => {
  const secret = value();
  const loadedWithSecret = () => page({ stored: secret, profile: false, answer: localServer() });

  it('Scenario: Given a bare fetch, when it is a same-origin API request or a POST, then it gets the header; a static GET or another origin never does', async () => {
    const loaded = loadedWithSecret();
    await loaded.context.fetch('/api/library/reports');
    assert.equal(loaded.calls.fetch.at(-1).headers.get('x-threatlint-launch'), secret);
    await loaded.context.fetch(`${ORIGIN}/API/x`);
    assert.equal(loaded.calls.fetch.at(-1).headers.get('x-threatlint-launch'), secret);
    await loaded.context.fetch('/auth/session', { method: 'post' });
    assert.equal(loaded.calls.fetch.at(-1).headers.get('x-threatlint-launch'), secret);
    await loaded.context.fetch(`${ORIGIN}/auth/session`);
    assert.equal(loaded.calls.fetch.at(-1).headers.get('x-threatlint-launch'), null);
    await loaded.context.fetch('/vendor/marked.js', { method: 'HEAD' });
    assert.equal(loaded.calls.fetch.at(-1).headers.get('x-threatlint-launch'), null);
    for (const url of ['https://example.com/api/x', 'http://127.0.0.1:3001/api/x']) {
      await loaded.context.fetch(url, { headers: { Accept: 'x' } });
      assert.equal(loaded.calls.fetch.at(-1).headers.get('x-threatlint-launch'), null, url);
      assert.equal(loaded.calls.fetch.at(-1).headers.get('accept'), 'x');
    }
  });

  it('Scenario: Given a link to an /api/ path, when it is clicked, middle-clicked or opened from its menu, then launch= is added first; other links are left alone', () => {
    const loaded = loadedWithSecret();
    for (const type of ['click', 'auxclick', 'contextmenu']) {
      const link = element('a');
      link.setAttribute('href', '/api/metrics/export');
      const label = element('span');
      link.append(label);
      loaded.dispatch(type, label);
      assert.equal(link.getAttribute('href'), `/api/metrics/export?launch=${secret}`, type);
    }
    for (const href of ['#settings', 'https://example.com/api/x', '/media/intro.mp4', 'blob:x']) {
      const link = element('a');
      link.setAttribute('href', href);
      loaded.dispatch('click', link);
      assert.equal(link.getAttribute('href'), href);
    }
  });

  it('Scenario: Given window.open, when it opens an /api/ path, then launch= is added; another URL is opened as given', () => {
    const loaded = loadedWithSecret();
    loaded.context.open('/api/report/s/a/t/pdf', '_blank', 'noopener');
    loaded.context.open('https://example.com/advisory', '_blank');
    assert.deepEqual(loaded.calls.opened, [
      [`/api/report/s/a/t/pdf?launch=${secret}`, '_blank', 'noopener'],
      ['https://example.com/advisory', '_blank'],
    ]);
  });

  it('Scenario: Given the socket URL, when it goes through withLaunch, then this Workbench gets launch= and another host does not', () => {
    const loaded = loadedWithSecret();
    assert.equal(
      loaded.launch.withLaunch('ws://127.0.0.1:3000/'),
      `ws://127.0.0.1:3000/?launch=${secret}`,
    );
    assert.equal(loaded.launch.withLaunch('ws://127.0.0.1:3001/'), 'ws://127.0.0.1:3001/');
    // app.js builds the socket URL through withLaunch (a browser cannot give a WebSocket a header).
    assert.match(
      read('app.js'),
      /new WebSocket\(window\.ThreatlintLaunch\?\.withLaunch\?\.\(address\) \?\? address\)/,
    );
  });

  it('Scenario: Given no secret, when anything is requested, then nothing is added', () => {
    const loaded = page({ profile: false, answer: localServer() });
    assert.equal(loaded.launch.withLaunch('/api/x'), '/api/x');
    const options = { method: 'POST' };
    assert.equal(loaded.launch.withHeader('/api/x', options), options);
  });
});

describe('Feature: Copy launch link', () => {
  it('Scenario: Given a tab with the secret, when Copy launch link is chosen, then a new link is asked for with the secret and copied, and the page says it works once', async () => {
    const secret = value();
    const link = `${ORIGIN}/#launch=${value()}`;
    const copied = [];
    const loaded = page({
      stored: secret,
      profile: false,
      clipboard: { writeText: async text => copied.push(text) },
      answer: localServer({ '/api/launch/link': async () => response(200, { link }) }),
    });
    await loaded.launch.ready;
    const button = loaded.elements['copy-launch-link'];
    assert.equal(button.hidden, false);
    await button.click();
    await new Promise(resolve => setImmediate(resolve));
    const call = loaded.calls.fetch.find(item => item.url === '/api/launch/link');
    assert.equal(call.options.method, 'POST');
    assert.equal(call.headers.get('x-threatlint-launch'), secret);
    assert.deepEqual(copied, [link]);
    assert.equal(loaded.elements['copy-launch-link-status'].textContent, COPIED_TEXT);
  });

  it('Scenario: Given a clipboard that refuses, when Copy launch link is chosen, then the link itself is shown to copy by hand', async () => {
    const link = `${ORIGIN}/#launch=${value()}`;
    const loaded = page({
      stored: value(),
      profile: false,
      clipboard: {
        writeText: async () => {
          throw new Error('denied');
        },
      },
      answer: localServer({ '/api/launch/link': async () => response(200, { link }) }),
    });
    await loaded.launch.ready;
    await loaded.elements['copy-launch-link'].click();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(loaded.elements['copy-launch-link-status'].textContent, link);
  });

  it('Scenario: Given a tab without a secret, or the desktop, then Copy launch link stays hidden', async () => {
    for (const options of [{}, { desktop: true, stored: value() }]) {
      const loaded = page({ ...options, profile: false, answer: localServer() });
      await loaded.launch.ready;
      assert.equal(loaded.elements['copy-launch-link'].hidden, true);
    }
  });
});

/** Each /api/ GET navigation or download a script builds, by file, and URLs of the kinds it builds. */
const NAVIGATIONS = {
  'insights.js': [['/api/metrics/export', '/api/metrics/export?source=report']],
  'runtime-scan.js': [['/api/runtime/scans/scan-1/export?format=json']],
  'sidekick.js': [['/api/sidekick/runs/run-1/workbook'], ['/api/sidekick/runs/run-2/workbook']],
  'web-profile.js': [['/api/metrics/export']],
  'workbench-reports.js': [
    ['/api/library/reports/r-1/download?format=md', '/api/report/s-1/threat-modeler/1/onepager'],
    ['/api/report/s-1/threat-modeler/1/md', '/api/report/s-1/threat-modeler/1/pdf'],
    ['/api/report/s-1/threat-modeler/1/docx', '/api/report/s-1/threat-modeler/1/onepager'],
  ],
};
const STATIC_LINKS = ['/api/metrics/export'];
const PROFILE_URL = /(?:ThreatlintProfile\?\.url\?\.\(|profile\?\.url\?\.\(|profile\.url\()/g;
/**
 * Every place a page script sets where the browser goes or loads from without a fetch: a link, a
 * navigation, window.open, an image or script source, a socket. None can carry a header, so one
 * that can be an /api/ URL must go through profile.url or ThreatlintLaunch.withLaunch.
 */
const SINK =
  /\.href\s*=(?!=)|\bhref:|\.setAttribute\(\s*['"]href['"]|\blocation\.(?:assign|replace)\(|\b(?:window|document)\.location\s*=(?!=)|\bwindow\.open\(|\.src\s*=(?!=)|\bsrc:|\bnew\s+(?:WebSocket|EventSource|Worker)\(/;
const WRAPPED = /ThreatlintProfile\?\.url\?\.\(|profile\?\.url\?\.\(|profile\.url\(|withLaunch/;
/**
 * The sinks, by file, that do not go through either, each read and found never to be an /api/ URL:
 * blob: downloads, '#', checked https links, /media/ and /vendor/ files, the sign-in pages,
 * launch-secret.js's own link rewrite, and shared-library.js's GitHub start link
 * (/auth/github/start/<id>, a route before the launch guard that needs no secret).
 */
const OTHER_SINKS = {
  'app.js': 3,
  'auth0-client.js': 1,
  'codex-login.js': 1,
  'finding-intelligence.js': 1,
  'fpreview-run.js': 2,
  'insights.js': 2,
  'launch-secret.js': 1,
  'login.js': 4,
  'management-github-access.js': 1,
  'management-members.js': 1,
  'management.js': 2,
  'scan-import.js': 2,
  'scanners.js': 1,
  'shared-library.js': 1,
  'sidekick.js': 1,
  'sources-page.js': 1,
  'two-shell.js': 1,
  'web-profile.js': 3,
  'workbench-false-positives.js': 1,
};

describe('Feature: every /api/ navigation and download carries the secret', () => {
  it('Scenario: Given the page scripts and index.html, when their navigation call sites are counted, then they are exactly the pinned list', () => {
    const sites = {};
    for (const file of fs.readdirSync(PUBLIC).filter(name => name.endsWith('.js'))) {
      const count = (read(file).match(PROFILE_URL) || []).length;
      if (count) sites[file] = count;
    }
    const pinned = Object.fromEntries(
      Object.entries(NAVIGATIONS).map(([file, list]) => [file, list.length]),
    );
    assert.deepEqual(
      sites,
      pinned,
      'a navigation or download call site was added or removed: pin it here with its URLs',
    );
    const links = [...read('index.html').matchAll(/href="(\/api\/[^"]*)"/gi)].map(
      match => match[1],
    );
    assert.deepEqual(links, STATIC_LINKS);
  });

  it('Scenario: Given the page scripts, when every link, navigation, window.open, source and socket they set is found, then those that skip profile.url and withLaunch are exactly the reviewed list and none names /api', () => {
    const other = {};
    const named = [];
    for (const file of fs.readdirSync(PUBLIC).filter(name => name.endsWith('.js'))) {
      const lines = read(file).split('\n');
      lines.forEach((line, index) => {
        if (!SINK.test(line)) return;
        // A wrapped value may sit on the statement's next line.
        if (WRAPPED.test(`${line}\n${lines[index + 1] || ''}`)) return;
        other[file] = (other[file] || 0) + 1;
        if (/\/api\b/i.test(line)) named.push(`${file}:${index + 1}`);
      });
      // A link or source written into markup by a script.
      for (const match of read(file).matchAll(/(?:href|src|action)=\\?["'`]\/api/gi))
        named.push(`${file}: ${match[0]}`);
    }
    assert.deepEqual(named, [], 'an /api/ URL that no header or launch= can reach');
    assert.deepEqual(
      other,
      OTHER_SINKS,
      'a link, navigation, window.open, source or socket was added or removed: when it can be an /api/ URL, build it with profile.url (or ThreatlintLaunch.withLaunch); otherwise pin the new count here',
    );
  });

  it('Scenario: Given a secret, when each call site URL goes through profile.url and is requested, then it carries launch= and is never refused 403', async t => {
    const secret = value();
    const harness = await startWorkbench(t, { launchSecret: secret });
    const loaded = page({ stored: secret, answer: localServer() });
    await loaded.profile.ready;
    const urls = [...Object.values(NAVIGATIONS).flat(2), ...STATIC_LINKS];
    for (const url of urls) {
      const plain = await fetch(harness.base + url);
      assert.equal(plain.status, 403, `${url} needs the secret`);
      const carried = loaded.profile.url(url);
      assert.match(carried, new RegExp(`[?&]launch=${secret}$`), url);
      const answer = await fetch(harness.base + carried, { redirect: 'manual' });
      assert.notEqual(answer.status, 403, `${carried} answered 403`);
    }
    // A static link clicked in the page gets the same.
    const link = element('a');
    link.setAttribute('href', STATIC_LINKS[0]);
    loaded.dispatch('click', link);
    assert.notEqual((await fetch(harness.base + link.getAttribute('href'))).status, 403);
  });
});
