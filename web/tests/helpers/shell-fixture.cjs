'use strict';

// The Workbench shell boot fixture, shared by the ui-shell-*-invariants suites: bootShell boots the
// real, unmodified web/public/app.js against the fake DOM, a recording fetch and a fake WebSocket.
// Moved verbatim from ui-shell-invariants.test.cjs.

const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  descendants,
  idsFromIndexHtml,
  loadWithKernel,
  settle,
} = require('./dom.cjs');

const PROVIDERS = [
  'lmstudio',
  'claude',
  'claude-code',
  'bedrock',
  'daybreak',
  'daybreak-bedrock',
  'openai',
  'gemini',
  'codex',
  'copilot',
];
const AGENT_IDS = [
  'appsec-threat-modeler',
  'appsec-secrets-scanner',
  'appsec-dependency-auditor',
  'appsec-code-reviewer',
  'appsec-fp-reviewer',
  'appsec-runtime-reviewer',
];
const AGENTS = AGENT_IDS.map(id => ({
  id,
  label: id,
  category: 'Analysis',
  initials: 'TL',
  description: '',
  deliverable: '',
  inputHint: '',
  skills: [],
}));

// innerHTML stays guarded unless a scenario opts in. When it does, anchors in the markup become
// real child elements, standing in for the browser's parser, so the link pass has nodes to judge.
class ShellElement extends FakeElement {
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

class FakeSocket extends EventTarget {
  constructor(url, sockets) {
    super();
    this.url = url;
    this.sent = [];
    this.readyState = 0;
    sockets.push(this);
  }

  send(data) {
    this.sent.push(JSON.parse(data));
  }

  open() {
    this.readyState = 1;
    this.dispatchEvent(new Event('open'));
  }

  receive(event) {
    const data = typeof event === 'string' ? event : JSON.stringify(event);
    this.dispatchEvent(new MessageEvent('message', { data }));
  }

  close() {
    this.readyState = 3;
    this.dispatchEvent(new Event('close'));
  }
}

function reply(body, { status = 200, headers = {} } = {}) {
  const pairs = Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value]);
  const lower = new Map(pairs);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: name => lower.get(name.toLowerCase()) ?? null },
    json: async () => body,
  };
}

function defaultRoute(request, options) {
  const path = request.url.split('?')[0];
  const sessions = options.sessions || [];
  if (path === '/api/model-preferences') {
    const stored = options.preferences ?? null;
    return reply({ preferences: request.method === 'PUT' ? request.body : stored });
  }
  if (path === '/api/agents') return reply(AGENTS);
  if (path === '/api/skills') return reply([]);
  if (path === '/api/config') {
    return reply({ providers: { 'claude-code': true }, semgrepAgents: [], ...options.config });
  }
  if (path === '/api/servicenow/settings' && request.method === 'GET') {
    return reply(options.snowSaved || {});
  }
  if (path === '/api/sessions') return reply(sessions);
  if (/^\/api\/session\/[^/]+\/reports$/.test(path)) return reply(options.reports || []);
  const session = /^\/api\/session\/([^/]+)$/.exec(path);
  if (session) return reply(sessions.find(item => item.id === session[1]) || {});
  if (path === '/api/models') {
    return reply({ models: [{ id: 'fixture-model', name: 'fixture-model' }], source: 'session' });
  }
  if (path === '/api/setup/status') return reply({ items: [] });
  if (path === '/api/intelligence/overview') return reply({ revisionFindings: [] });
  return reply({});
}

/** Static markup app.js queries by selector rather than by id. */
function addPageMarkup(document) {
  for (const provider of PROVIDERS) {
    const radio = document.createElement('input');
    radio.type = 'radio';
    radio.name = 'provider';
    radio.value = provider;
    document.body.append(radio);
  }
  const manual = document.createElement('details');
  manual.className = 'model-manual';
  manual.append(document.createElement('summary'));
  const readerBody = document.createElement('div');
  readerBody.className = 'report-reader-body';
  document.body.append(manual, readerBody);
  const submit = document.createElement('button');
  submit.type = 'submit';
  document.getElementById('settings-form').append(submit);
  const personal = document.createElement('option');
  personal.value = 'personal';
  document.getElementById('ado-auth-mode').append(personal);
  document.getElementById('api-key-label').append(document.createTextNode('API key '));
}

/**
 * Boots app.js as the page would and waits for initialize() to finish.
 *
 * options: preferences (what the server returns), sessions, lastSession, reports, config,
 * snowSaved, profile ({ review, company, id } for a web profile), desktop, hash, protocol,
 * route (request => reply | undefined), confirm (answer), markdown ({ marked, DOMPurify }),
 * allowInnerHTML, hidden, stored (entries already in localStorage), profileStored (entries
 * already in the profile's own storage, kept apart from localStorage). profile.storage replaces
 * the profile's storage outright.
 */
async function bootShell(options = {}) {
  const document = createDocument({
    ids: idsFromIndexHtml(),
    autoCreate: true,
    Element: ShellElement,
    allowInnerHTML: options.allowInnerHTML === true,
  });
  document.hidden = options.hidden === true;
  addPageMarkup(document);
  const node = id => document.getElementById(id);
  const entries = new Map(options.stored || []);
  const profileEntries = options.profileStored ? new Map(options.profileStored) : entries;
  const viaProfile = [];
  if (options.lastSession) entries.set('threatlint.last-session.v2', options.lastSession);
  const requests = [];
  const sockets = [];
  const timers = [];
  const replaced = [];
  const errors = [];
  const confirmations = [];
  const frames = [];
  const fetch = async (url, init = {}) => {
    const method = init.method || 'GET';
    let body = init.body;
    try {
      body = body === undefined ? undefined : JSON.parse(body);
    } catch {
      /* keep the raw body */
    }
    const request = { url: String(url), method, body, headers: init.headers };
    requests.push(request);
    return options.route?.(request) || defaultRoute(request, options);
  };
  const location = {
    protocol: options.protocol || 'http:',
    host: 'workbench.test',
    hash: options.hash || '',
    replace: target => replaced.push(target),
  };
  const confirm = message => {
    confirmations.push(message);
    return options.confirm === true;
  };
  const window = new EventTarget();
  const control = () => document.createElement('div');
  Object.assign(window, {
    confirm,
    scrollTo() {},
    threatlintDesktop: options.desktop,
    ThreatlintPlatformControls: {
      batchControls: control,
      reviewOptions: () => ({}),
      setLocked() {},
      workerControl: control,
    },
    ...options.markdown,
  });
  let profile;
  if (options.profile) {
    profile = {
      ready: Promise.resolve(),
      web: true,
      user: { id: options.profile.id || 'profile-1', company: options.profile.company || null },
      role: options.profile.review === false ? 'viewer' : 'member',
      permissions: { read: true, review: options.profile.review !== false, manageFindings: true },
      storage: options.profile.storage || createStorage(profileEntries),
      url: url => url,
      fetch: (url, init) => {
        viaProfile.push(String(url));
        return fetch(url, init);
      },
      checks: 0,
      async check() {
        profile.checks += 1;
        return true;
      },
      loginPath: options.profile.noLoginPath ? undefined : () => '/c/acme/login',
    };
    window.ThreatlintProfile = profile;
  }
  const globals = {
    document,
    window,
    localStorage: createStorage(entries),
    fetch,
    URL,
    Blob,
    TextEncoder,
    Event,
    CustomEvent: DetailEvent,
    Option: function Option(text, value) {
      const option = document.createElement('option');
      option.textContent = text;
      option.value = value;
      return option;
    },
    WebSocket: function WebSocket(url) {
      return new FakeSocket(url, sockets);
    },
    setTimeout: (callback, delay) => timers.push({ callback, delay }),
    clearTimeout() {},
    requestAnimationFrame: callback => frames.push(callback),
    location,
    history: { replaceState: (_state, _title, url) => replaced.push(url) },
    confirm,
    console: { error: (...args) => errors.push(args.join(' ')), log() {}, warn() {} },
    ...options.markdown,
  };
  // The kernel runs with activity-log.js, before the snapshot, as index.html loads it before app.js:
  // "defined no global" below still speaks of app.js alone.
  const context = loadWithKernel('activity-log.js', globals);
  const globalsBefore = Object.keys(context).sort();
  const windowBefore = Object.keys(window).sort();
  loadWithKernel('app.js', context);
  await settle(25);
  const events = name => {
    const seen = [];
    document.addEventListener(name, event => seen.push(event.detail));
    return seen;
  };
  const after = since => requests.slice(since);
  const reconnects = () => timers.filter(timer => timer.delay === 3000);
  return {
    document,
    window,
    context,
    node,
    entries,
    requests,
    sockets,
    timers,
    replaced,
    errors,
    confirmations,
    frames,
    location,
    profile,
    globalsBefore,
    windowBefore,
    events,
    after,
    reconnects,
    profileEntries,
    viaProfile,
    toast: () => node('toast').textContent,
    flush: () => settle(25),
    emit: (name, detail) => document.dispatchEvent(new DetailEvent(name, { detail })),
    submit: id => node(id).dispatchEvent(new Event('submit', { cancelable: true })),
  };
}

function buttonIn(container, text) {
  const found = descendants(container, item => item.localName === 'button').filter(
    item => item.textContent === text,
  );
  assert.equal(found.length, 1, `exactly one "${text}" button`);
  return found[0];
}

const posts = (f, url) => f.requests.filter(item => item.url === url && item.method !== 'GET');

module.exports = {
  AGENTS,
  AGENT_IDS,
  FakeSocket,
  PROVIDERS,
  ShellElement,
  addPageMarkup,
  bootShell,
  buttonIn,
  defaultRoute,
  posts,
  reply,
};
