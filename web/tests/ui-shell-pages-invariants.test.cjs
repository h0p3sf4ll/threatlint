'use strict';

// Characterisation pins for the shell's companion pages and scripts: chat.js rendering and its
// use of the shared context, web-profile.js rechecks, the script policy of index.html and
// login.html, the login assets the web gateway serves before sign-in, and the desktop
// fingerprint that must notice a new public script.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  idsFromIndexHtml,
  loadPublicScript,
  loadWithKernel,
  plain,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');

const SESSION_KEY = 'synthetic-session-key-91c2';
const SANITIZE_CONFIG = {
  USE_PROFILES: { html: true },
  FORBID_TAGS: [
    'img',
    'style',
    'form',
    'input',
    'button',
    'iframe',
    'object',
    'audio',
    'video',
    'source',
    'track',
    'dialog',
    'textarea',
    'select',
    'datalist',
    'option',
    'optgroup',
    'details',
    'summary',
    'rp',
    'canvas',
    'meter',
    'progress',
    'template',
    'marquee',
    'font',
    'small',
    'sub',
    'sup',
    'nobr',
  ],
  FORBID_ATTR: [
    'style',
    'srcset',
    'background',
    'hidden',
    'popover',
    'popovertarget',
    'popovertargetaction',
    'open',
    'for',
    'headers',
    'color',
    'bgcolor',
    'role',
    'inert',
    'tabindex',
  ],
  ALLOW_ARIA_ATTR: false,
  SANITIZE_NAMED_PROPS: true,
};
const SANITISED_LINKS = [
  '<p>',
  '<a href="https://docs.example.test/fix">https</a>',
  '<a href="#finding-1">fragment</a>',
  '<a href="http://plain.example.test/">http</a>',
  '<a href="javascript:alert(1)">script</a>',
  '<a href="/api/report/r1/md">relative</a>',
  '</p>',
].join('');

// Stands in for the browser's parser: anchors in sanitised markup become child elements.
class MarkupElement extends FakeElement {
  get innerHTML() {
    return super.innerHTML;
  }

  set innerHTML(value) {
    super.innerHTML = value;
    for (const [, attributes, text] of String(value).matchAll(/<a\b([^>]*)>([^<]*)<\/a>/g)) {
      const anchor = this.ownerDocument.createElement('a');
      const href = /\shref="([^"]*)"/.exec(attributes);
      if (href) anchor.setAttribute('href', href[1]);
      anchor.textContent = text;
      this.append(anchor);
    }
  }
}

describe('Feature: chat answers are sanitised and questions carry the shared settings', () => {
  function chatPage({ markdown, fetch = async () => response([]) } = {}) {
    const document = createDocument({
      ids: idsFromIndexHtml(),
      autoCreate: true,
      Element: MarkupElement,
      allowInnerHTML: Boolean(markdown),
    });
    const node = id => document.getElementById(id);
    const sent = [];
    const socket = { readyState: 1, send: data => sent.push(JSON.parse(data)) };
    const window = new EventTarget();
    Object.assign(window, markdown);
    const globals = {
      document,
      window,
      fetch,
      URL,
      CustomEvent: DetailEvent,
      Event,
      console,
      ...markdown,
    };
    loadWithKernel('chat.js', globals);
    const emit = (name, detail) => document.dispatchEvent(new DetailEvent(name, { detail }));
    emit('threatlint:context', {
      session: { id: 's1', repoPath: '/repos/app' },
      ready: true,
      connected: true,
      socket,
      settings: { provider: 'openai', model: 'fixture-model', openaiApiKey: SESSION_KEY },
      models: { chat: 'fixture-model' },
    });
    const ask = question => {
      node('chat-input').value = question;
      node('chat-form').dispatchEvent(new Event('submit', { cancelable: true }));
    };
    const assistantBody = () =>
      node('chat-messages')
        .querySelectorAll('.chat-message.assistant')
        .at(-1)
        .querySelector('.chat-body');
    // The context and a completed answer start conversation fetches; drain lets them settle.
    const drain = () => settle(5);
    return { document, node, sent, emit, ask, assistantBody, drain };
  }

  function sanitiser() {
    const calls = { parse: [], sanitize: [] };
    const markdown = {
      marked: {
        parse: (text, options) => {
          calls.parse.push({ text, options });
          return `<p>${text}</p>`;
        },
      },
      DOMPurify: {
        sanitize: (html, config) => {
          calls.sanitize.push({ html, config });
          return SANITISED_LINKS;
        },
      },
    };
    return { calls, markdown };
  }

  it(
    'Scenario: Given a question, when it is sent, then the runner message spreads the ' +
      'context settings, session API key included, onto the socket',
    async () => {
      const page = chatPage();
      page.ask('Where is the SQL built?');
      assert.equal(page.sent.length, 1);
      assert.deepEqual(plain(page.sent[0]), {
        action: 'chat',
        provider: 'openai',
        model: 'fixture-model',
        openaiApiKey: SESSION_KEY,
        sessionId: 's1',
        question: 'Where is the SQL built?',
        context: { type: 'workspace' },
      });
      await page.drain();
    },
  );

  it(
    'Scenario: Given marked and DOMPurify, when an answer completes, then it is sanitised ' +
      'with the shell forbid lists and only https links survive',
    async () => {
      const { calls, markdown } = sanitiser();
      const page = chatPage({ markdown });
      page.ask('How do I fix it?');
      page.emit('threatlint:chat-event', {
        type: 'chat_complete',
        conversationId: 'c1',
        message: { content: '# Answer' },
      });
      const body = page.assistantBody();
      // The empty placeholder of the streaming reply is rendered first, then the answer.
      assert.deepEqual(plain(calls.parse.map(call => call.text)), ['', '# Answer']);
      assert.deepEqual(plain(calls.parse.at(-1).options), { gfm: true, breaks: false });
      for (const call of calls.sanitize) assert.deepEqual(plain(call.config), SANITIZE_CONFIG);
      // A fresh configuration object on every call: nothing a sanitizer keeps can be shared.
      assert.notEqual(calls.sanitize[0].config, calls.sanitize[1].config);
      assert.equal(calls.sanitize.at(-1).html, '<p># Answer</p>');
      const anchors = Object.fromEntries(
        body.querySelectorAll('a').map(anchor => [anchor.textContent, anchor]),
      );
      assert.equal(anchors.https.getAttribute('href'), 'https://docs.example.test/fix');
      assert.equal(anchors.https.target, '_blank');
      assert.equal(anchors.https.rel, 'noopener noreferrer');
      // Unlike the report reader, chat drops in-page fragments too.
      for (const name of ['fragment', 'http', 'script', 'relative']) {
        assert.equal(anchors[name].getAttribute('href'), null, name);
        assert.equal(anchors[name].target, '', name);
        assert.equal(anchors[name].rel, '', name);
      }
      await page.drain();
    },
  );

  it(
    'Scenario: Given streamed chunks with markup and no sanitiser, when they arrive, ' +
      'then the answer is shown as text',
    async () => {
      const page = chatPage();
      page.ask('Explain');
      const hostile = '<img src=x onerror=alert(1)>';
      page.emit('threatlint:chat-event', { type: 'chat_chunk', text: hostile });
      assert.equal(page.assistantBody().textContent, hostile);
      page.emit('threatlint:chat-event', {
        type: 'chat_complete',
        conversationId: 'c1',
        message: { content: hostile },
      });
      assert.equal(page.assistantBody().textContent, hostile);
      await page.drain();
    },
  );

  // The class each saved message gets from the role the server stores with it.
  const ROLE_CLASSES = {
    user: 'chat-message user',
    assistant: 'chat-message assistant',
    // Any other role names no class.
    'assistant hidden': 'chat-message',
    toast: 'chat-message',
  };

  it(
    'Scenario: Given a saved conversation whose messages carry each role of ROLE_CLASSES, ' +
      'when it is opened, then each message has exactly the class the table holds',
    async () => {
      const roles = Object.keys(ROLE_CLASSES);
      const messages = roles.map((role, index) => ({ role, content: `message ${index}` }));
      const fetch = async url =>
        String(url).startsWith('/api/conversations?')
          ? response([{ id: 't1', title: 'Saved', messageCount: messages.length }])
          : String(url) === '/api/conversations/t1'
            ? response({ id: 't1', messages })
            : response([]);
      const page = chatPage({ fetch });
      await page.drain();
      page.node('chat-thread-list').querySelector('.chat-thread-open').click();
      await page.drain();
      const items = page.node('chat-messages').querySelectorAll('.chat-message');
      const classes = Object.fromEntries(
        items.map(item => [
          roles[Number(/message (\d+)/.exec(item.textContent)[1])],
          item.className,
        ]),
      );
      assert.deepEqual(classes, ROLE_CLASSES);
    },
  );
});

describe('Feature: a web profile is rechecked on focus, visibility, a timer and 409', () => {
  async function webProfile() {
    const checks = [];
    const intervals = [];
    const navigations = [];
    let sessionStatus = 200;
    const json = body => ({
      ok: true,
      status: 200,
      headers: { get: name => (name.toLowerCase() === 'content-type' ? 'application/json' : null) },
      json: async () => body,
    });
    const user = { id: 'alice', email: 'alice@example.test', displayName: 'Alice' };
    const fetch = async (url, options = {}) => {
      if (url === '/auth/session') {
        checks.push(options.cache);
        if (sessionStatus === 401) return { ok: false, status: 401, headers: { get: () => null } };
        return json({ web: true, user, role: 'member' });
      }
      if (String(url).endsWith('/conflict')) {
        return { ok: false, status: 409, json: async () => ({}) };
      }
      return json({});
    };
    const window = new EventTarget();
    Object.assign(window, { localStorage: createStorage(), sessionStorage: createStorage() });
    const document = createDocument({ readyState: 'loading' });
    document.hidden = false;
    const origin = 'https://app.threatlint.test';
    const globals = {
      window,
      document,
      fetch,
      URL,
      Headers,
      location: {
        origin,
        pathname: '/',
        hash: '',
        href: `${origin}/`,
        replace: target => navigations.push(target),
        reload() {},
      },
      setInterval: (callback, delay) => intervals.push({ callback, delay }),
      BroadcastChannel: class {
        addEventListener() {}
        postMessage() {}
      },
    };
    loadPublicScript('web-profile.js', globals);
    await window.ThreatlintProfile.ready;
    return {
      window,
      document,
      checks,
      intervals,
      navigations,
      profile: window.ThreatlintProfile,
      expire: () => {
        sessionStatus = 401;
      },
    };
  }

  it(
    'Scenario: Given a signed-in web profile, when the tab regains focus or becomes visible, ' +
      'then the session is rechecked, but not while it stays hidden',
    async () => {
      const page = await webProfile();
      assert.equal(page.checks.length, 1);
      page.window.dispatchEvent(new Event('focus'));
      await settle(3);
      assert.equal(page.checks.length, 2);
      page.document.dispatchEvent(new Event('visibilitychange'));
      await settle(3);
      assert.equal(page.checks.length, 3);
      page.document.hidden = true;
      page.document.dispatchEvent(new Event('visibilitychange'));
      await settle(3);
      assert.equal(page.checks.length, 3);
      assert.ok(page.checks.every(cache => cache === 'no-store'));
    },
  );

  it(
    'Scenario: Given a signed-in web profile, when the 60 second timer fires after expiry, ' +
      'then the session is rechecked and the page goes to login',
    async () => {
      const page = await webProfile();
      assert.deepEqual(
        page.intervals.map(interval => interval.delay),
        [60_000],
      );
      page.expire();
      page.intervals[0].callback();
      await settle(3);
      assert.equal(page.checks.length, 2);
      assert.deepEqual(page.navigations, ['/login']);
    },
  );

  it(
    'Scenario: Given a signed-in web profile, when an API call answers 409, ' +
      'then the session is rechecked, while other answers are not',
    async () => {
      const page = await webProfile();
      await page.profile.fetch('/api/sessions');
      await settle(3);
      assert.equal(page.checks.length, 1);
      const conflict = await page.profile.fetch('/api/session/s1/conflict');
      await settle(3);
      assert.equal(conflict.status, 409);
      assert.equal(page.checks.length, 2);
    },
  );
});

describe('Feature: pages load only deferred same-origin scripts, the profile first', () => {
  const SCRIPT = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  const scripts = page =>
    [...publicSource(page).matchAll(SCRIPT)].map(([, attributes, body]) => ({
      src: /\ssrc="([^"]*)"/i.exec(attributes)?.[1] ?? null,
      deferred: /\sdefer(?:\s|=|$)/i.test(attributes),
      body,
    }));

  for (const page of ['index.html', 'login.html']) {
    it(
      `Scenario: Given ${page}, when its scripts are listed, ` +
        'then each is an empty, deferred tag loading a root-relative same-origin file',
      () => {
        const listed = scripts(page);
        assert.ok(listed.length > 0);
        for (const script of listed) {
          assert.match(script.src ?? '', /^\/(?![/\\])[\w./-]+\.js$/, JSON.stringify(script));
          assert.equal(script.deferred, true, script.src);
          assert.equal(script.body.trim(), '', script.src);
        }
      },
    );
  }

  it(
    'Scenario: Given index.html, when its script order is read, then the profile, the ' +
      'sanitiser, the shell helpers and every shell module (workbench-*.js) run before app.js',
    () => {
      const order = scripts('index.html').map(script => script.src);
      const app = order.indexOf('/app.js');
      assert.ok(app > 0);
      const modules = fs
        .readdirSync(path.join(__dirname, '..', 'public'))
        .filter(name => /^workbench-[a-z-]+\.js$/.test(name))
        .map(name => `/${name}`);
      const before = [
        '/auth0-client.js',
        '/web-profile.js',
        '/vendor/marked.js',
        '/vendor/purify.js',
        '/fpreview-run.js',
        '/activity-log.js',
        '/platform-controls.js',
        ...modules,
      ];
      for (const src of before) {
        const index = order.indexOf(src);
        assert.ok(index >= 0 && index < app, `${src} loads before /app.js`);
      }
    },
  );
});

describe('Feature: the web gateway serves every login asset before sign-in', () => {
  const { createWebApp } = require('../web-server.cjs');

  function get(port, host, pathname) {
    const options = { host: '127.0.0.1', port, path: pathname, headers: { Host: host } };
    return new Promise((resolve, reject) => {
      const request = http.get(options, reply => {
        reply.resume();
        reply.once('end', () => resolve(reply.statusCode));
      });
      request.on('error', reject);
    });
  }

  it(
    'Scenario: Given a visitor without a session, when login.html assets are requested, ' +
      'then each one is served',
    async t => {
      const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-ui-shell-'));
      const origin = 'http://127.0.0.1:3000';
      const auth0 = {
        domain: 'tenant.auth0.test',
        clientId: 'fixture-client',
        audience: 'https://threatlint.dev/api',
      };
      const auth0Fetch = async () => {
        throw new Error('This test must not reach the identity provider');
      };
      const web = createWebApp({ directory, origin, mode: 'process', auth0, auth0Fetch });
      t.after(async () => {
        await web.close();
        fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
      });
      await new Promise(resolve => web.server.listen(0, '127.0.0.1', resolve));
      const { port } = web.server.address();
      const host = new URL(origin).host;
      const html = publicSource('login.html');
      const assets = [...html.matchAll(/<(?:script|link)\b[^>]*\s(?:src|href)="(\/[^"]*)"/gi)].map(
        match => match[1],
      );
      assert.ok(assets.includes('/login.js') && assets.includes('/auth0-client.js'));
      for (const asset of assets) assert.equal(await get(port, host, asset), 200, asset);
    },
  );
});

describe('Feature: the desktop fingerprint covers web/public', () => {
  it(
    'Scenario: Given a staged tree, when a public script is added or changed, ' +
      'then the fingerprint changes, and it is stable otherwise',
    t => {
      const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-ui-shell-fingerprint-'));
      // desktop-sync also hashes ../src/threatlint, so stage web/ inside the temporary root.
      const root = path.join(temporary, 'web');
      const cleanup = { recursive: true, force: true, maxRetries: 20, retryDelay: 250 };
      t.after(() => fs.rmSync(temporary, cleanup));
      const write = (relative, text) => {
        const target = path.join(root, ...relative.split('/'));
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, text);
      };
      const script = fs.readFileSync(path.join(__dirname, '..', 'scripts', 'desktop-sync.cjs'));
      write('scripts/desktop-sync.cjs', script);
      write('package.json', JSON.stringify({ version: '1.0.0' }));
      write('public/app.js', "'use strict';\n");
      const current = () => {
        const entry = path.join(root, 'scripts', 'desktop-sync.cjs');
        const run = spawnSync(process.execPath, [entry, 'current'], {
          cwd: root,
          encoding: 'utf8',
        });
        assert.equal(run.status, 0, run.stderr);
        return JSON.parse(run.stdout).fingerprint;
      };
      const first = current();
      assert.equal(current(), first);
      write('public/new-feature.js', "'use strict';\n");
      const added = current();
      assert.notEqual(added, first);
      write('public/new-feature.js', "'use strict';\n// changed\n");
      assert.notEqual(current(), added);
    },
  );
});
