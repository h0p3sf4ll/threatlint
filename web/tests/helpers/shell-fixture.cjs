'use strict';

// The Workbench shell boot fixture, shared by the ui-shell-*-invariants suites: bootShell boots the
// real, unmodified web/public/app.js against the fake DOM, a recording fetch and a fake WebSocket.
// Moved verbatim from ui-shell-invariants.test.cjs.

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const vm = require('node:vm');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  descendants,
  idsFromIndexHtml,
  settle,
} = require('./dom.cjs');
const { loadShell } = require('./shell-loader.cjs');
const { AGENT_ALIASES } = require('../../lib/agents.cjs');

// The choices of the own model's setup in Settings (model-settings.js), in the order of index.html.
const RADIOS = [
  ...['signin', 'key', 'local'].map(way => ['model-way', way]),
  ...['claude-code', 'codex', 'copilot'].map(id => ['model-connection', id]),
  ...['anthropic', 'openai', 'gemini', 'grok', 'bedrock', 'foundry'].map(id => [
    'model-connection',
    id,
  ]),
  ...['yes', 'no'].map(answer => ['model-family', answer]),
];
const AGENT_IDS = [
  'appsec-threat-modeler',
  'appsec-secrets-scanner',
  'appsec-dependency-auditor',
  'appsec-code-reviewer',
  'appsec-findings-reviewer',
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

  // bootShell({ record: true }) hears every registration through the document's onListen.
  addEventListener(type, listener, options) {
    this.ownerDocument?.onListen?.(this, type, listener);
    return super.addEventListener(type, listener, options);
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

  addEventListener(type, listener, options) {
    this.onListen?.(this, type, listener);
    return super.addEventListener(type, listener, options);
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
    return reply({
      providers: { 'claude-code': true },
      semgrepAgents: [],
      agentAliases: AGENT_ALIASES,
      ...options.config,
    });
  }
  if (path === '/api/servicenow/settings' && request.method === 'GET') {
    return reply(options.snowSaved || {});
  }
  if (path === '/api/sessions') return reply(sessions);
  if (/^\/api\/session\/[^/]+\/reports$/.test(path)) return reply(options.reports || []);
  const library = libraryAnswer(path, options.library);
  if (library) return reply(library);
  const session = /^\/api\/session\/([^/]+)$/.exec(path);
  if (session) return reply(sessions.find(item => item.id === session[1]) || {});
  if (path === '/api/models') {
    return reply({ models: [{ id: 'fixture-model', name: 'fixture-model' }], source: 'session' });
  }
  if (path === '/api/setup/status') return reply({ items: [] });
  if (path === '/api/intelligence/overview') return reply({ revisionFindings: [] });
  return reply({});
}

/**
 * The report library's answers (GET /api/library/facets, /findings and /reports) from
 * options.library = { reports, findings, facets, unpublished }: every row on one page, whatever
 * the query, facets counted from the rows unless given, and the reports answer's unpublished
 * notice ([] unless given, as the desktop always answers). A test that filters or pages answers
 * through its own route. Any other path: null.
 */
function libraryAnswer(path, library = {}) {
  const reports = library.reports || [];
  const findings = library.findings || [];
  if (path === '/api/library/facets') {
    return (
      library.facets || {
        reports: reports.length,
        findings: findings.length,
        mine: {
          reports: reports.filter(report => report.mine).length,
          findings: findings.filter(finding => finding.report?.mine).length,
        },
        severity: {},
        disposition: {},
        source: {},
      }
    );
  }
  if (path === '/api/library/findings') {
    return { findings, total: findings.length, offset: 0, limit: 50 };
  }
  if (path === '/api/library/reports') {
    const unpublished = library.unpublished || [];
    return { reports, total: reports.length, offset: 0, limit: 50, unpublished };
  }
  return null;
}

/** Static markup app.js queries by selector rather than by id. */
function addPageMarkup(document) {
  for (const [name, value] of RADIOS) {
    const radio = document.createElement('input');
    radio.type = 'radio';
    radio.name = name;
    radio.value = value;
    document.body.append(radio);
  }
  const readerBody = document.createElement('div');
  readerBody.className = 'report-reader-body';
  document.body.append(readerBody);
  addSelectorBoundControls(document);
}

/**
 * A few of each control app.js binds by a selector loop rather than by id, shaped as index.html
 * has them: two nav items ([data-view]), a view card ([data-go-view]) and the close buttons of
 * two dialogs (.close-dialog). With record, each appears in f.listeners() as
 * e.g. "button.icon-button.close-dialog:0 click".
 */
function addSelectorBoundControls(document) {
  const nav = document.createElement('nav');
  for (const view of ['workbench', 'reports']) {
    const item = document.createElement('button');
    item.className = 'nav-item';
    item.setAttribute('data-view', view);
    nav.append(item);
  }
  const card = document.createElement('button');
  card.className = 'workflow-card';
  card.type = 'button';
  card.setAttribute('data-go-view', 'sk-triage');
  document.body.append(nav, card);
  for (const id of ['report-dialog', 'fp-action-dialog']) {
    const close = document.createElement('button');
    close.className = 'icon-button close-dialog';
    close.type = 'button';
    document.getElementById(id).append(close);
  }
}

/**
 * Boots app.js as the page would and waits for initialize() to finish.
 *
 * options: preferences (what the server returns), sessions, lastSession, reports (the open
 * workspace's), library ({ reports, findings, facets } for /api/library/*), config,
 * snowSaved, profile ({ review, company, id } for a web profile), desktop, hash, protocol,
 * route (request => reply | undefined), confirm (answer), markdown ({ marked, DOMPurify }),
 * allowInnerHTML, hidden, stored (entries already in localStorage), profileStored (entries
 * already in the profile's own storage, kept apart from localStorage). profile.storage replaces
 * the profile's storage outright, and profile.ready replaces the resolved ready promise.
 * localStorageThrows makes reading the localStorage global throw, as blocked site data does.
 * record lists every listener app.js registers on the document, the window, the socket and the
 * elements of the page (not on elements a renderer is still building): f.registrations, and
 * f.listeners() grouped by "target type" in registration order. A target is document, window,
 * socket, #id, or for an element without an id its tag, classes and name with its index among
 * the elements of that description (input[name=provider]:0).
 * f.timeline lists every request as "METHOD url" and every socket opened as "WS url", in order.
 * without lists shell modules (workbench-*.js) that stand for files that did not load; helpers
 * lists more helper scripts to load beside activity-log.js (scanner-run.js, say, for a test that
 * follows a review set's view).
 * beforeShell(window) runs after the helpers and before the shell modules and app.js, for a test
 * that stands in for a helper that did not load or a module of another shape.
 * seam loads app.js with `module` defined, so it exports { createWorkbench, boot } (f.workbench),
 * and then calls createWorkbench(context).start() itself instead of letting the page boot.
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
  const intervals = [];
  const replaced = [];
  const errors = [];
  const confirmations = [];
  const frames = [];
  const timeline = [];
  const registrations = [];
  const fetch = async (url, init = {}) => {
    const method = init.method || 'GET';
    timeline.push(`${method} ${url}`);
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
      ready: options.profile.ready ?? Promise.resolve(),
      web: options.profile.web !== false,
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
      organization: options.profile.organization ?? null,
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
      timeline.push(`WS ${url}`);
      const socket = new FakeSocket(url, sockets);
      socket.onListen = document.onListen;
      return socket;
    },
    setTimeout: (callback, delay) => timers.push({ callback, delay }),
    setInterval: (callback, delay) => intervals.push({ callback, delay }),
    clearTimeout() {},
    requestAnimationFrame: callback => frames.push(callback),
    location,
    history: { replaceState: (_state, _title, url) => replaced.push(url) },
    confirm,
    console: { error: (...args) => errors.push(args.join(' ')), log() {}, warn() {} },
    ...options.markdown,
  };
  if (options.record) recordListeners(document, window, registrations);
  // The kernel runs with activity-log.js, before the snapshots, as index.html loads it before the
  // shell: "defined no global" speaks of the shell scripts alone (the workbench modules and app.js).
  let globalsBefore;
  let windowBefore;
  const { context, workbench } = loadShell(globals, {
    helpers: ['activity-log.js', ...(options.helpers || [])],
    without: options.without,
    exports: options.seam === true || options.seam === 'load',
    onShell: page => {
      options.beforeShell?.(window);
      if (options.localStorageThrows) {
        // A getter on the sandbox object is not seen through the context, so it is defined inside.
        vm.runInContext(
          "Object.defineProperty(globalThis, 'localStorage', { enumerable: true, get() { " +
            "throw new Error('synthetic: browser storage is blocked'); } });",
          page,
        );
      }
      globalsBefore = Object.keys(page).sort();
      windowBefore = Object.keys(window).sort();
      registrations.length = 0;
    },
  });
  // seam: app.js exports instead of booting, and the fixture creates and starts the Workbench
  // ('load' only loads it, for a test that calls the exports itself).
  if (workbench && options.seam !== 'load') workbench.createWorkbench(context).start();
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
    intervals,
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
    workbench,
    timeline,
    registrations,
    listeners: () => groupListeners(registrations),
    toast: () => node('toast').textContent,
    flush: () => settle(25),
    emit: (name, detail) => document.dispatchEvent(new DetailEvent(name, { detail })),
    submit: id => node(id).dispatchEvent(new Event('submit', { cancelable: true })),
  };
}

/**
 * A handler as the listener golden names it: its function name, or for an anonymous function
 * "<anonymous " plus the first 8 hex digits of the SHA-256 of its source with all whitespace and
 * any comma before a closing bracket removed, so swapping two anonymous handlers fails the golden
 * while a verbatim move, re-indented and rewrapped by Prettier, keeps it.
 */
function handlerName(listener) {
  if (listener?.name) return listener.name;
  if (typeof listener !== 'function') return '';
  const source = String(listener)
    .replace(/\s+/g, '')
    .replace(/,(?=[)\]}])/g, '');
  return `<anonymous ${createHash('sha256').update(source).digest('hex').slice(0, 8)}>`;
}

/** Sends every registration on the page to `registrations` as { target, type, handler }. */
function recordListeners(document, window, registrations) {
  const seen = new Map();
  const describe = target => {
    if (target === document) return 'document';
    if (target === window) return 'window';
    if (target instanceof FakeSocket) return 'socket';
    let root = target;
    while (root.parentNode) root = root.parentNode;
    if (!document.holds(root)) return null;
    if (target.id) return `#${target.id}`;
    const classes = String(target.className || '')
      .split(/\s+/)
      .filter(Boolean)
      .map(name => `.${name}`)
      .join('');
    const name = target.getAttribute('name');
    const description = `${target.localName}${classes}${name ? `[name=${name}]` : ''}`;
    if (!seen.has(description)) seen.set(description, []);
    const same = seen.get(description);
    if (!same.includes(target)) same.push(target);
    return `${description}:${same.indexOf(target)}`;
  };
  const record = (target, type, listener) => {
    const where = describe(target);
    if (where) registrations.push({ target: where, type, handler: handlerName(listener) });
  };
  document.onListen = record;
  for (const target of [document, window]) {
    const own = target.addEventListener;
    target.addEventListener = function addEventListener(type, listener, options) {
      record(target, type, listener);
      return own.call(this, type, listener, options);
    };
  }
}

/** { "target type": [handler name or "", ...] } in registration order. */
function groupListeners(registrations) {
  const groups = {};
  for (const { target, type, handler } of registrations) {
    (groups[`${target} ${type}`] ||= []).push(handler);
  }
  return groups;
}

// How each provider is reached in the own model's setup: the way to connect, the service, and what
// tells the providers of one service apart.
const SETUPS = {
  lmstudio: { way: 'local' },
  claude: { way: 'key', connection: 'anthropic' },
  'claude-code': { way: 'signin', connection: 'claude-code' },
  bedrock: { way: 'key', connection: 'bedrock', model: 'us.anthropic.claude-fixture' },
  'foundry-claude': { way: 'key', connection: 'foundry', family: 'yes' },
  daybreak: { way: 'key', connection: 'openai', select: 'daybreak' },
  'daybreak-bedrock': { way: 'key', connection: 'bedrock', select: 'daybreak-bedrock' },
  openai: { way: 'key', connection: 'openai' },
  gemini: { way: 'key', connection: 'gemini' },
  grok: { way: 'key', connection: 'grok' },
  'bedrock-models': { way: 'key', connection: 'bedrock', family: 'no' },
  foundry: { way: 'key', connection: 'foundry', family: 'no' },
  codex: { way: 'signin', connection: 'codex' },
  copilot: { way: 'signin', connection: 'copilot' },
};

/** Picks one choice of a radio group as the page does: only that radio checked, then its change. */
function pick(f, name, value) {
  const radios = [...f.document.querySelectorAll(`input[name=${name}]`)];
  for (const radio of radios) radio.checked = radio.value === value;
  radios.find(radio => radio.value === value).dispatchEvent(new Event('change'));
}

/** Opens Settings and the setup of the own model, and chooses `provider` with `model` in it. */
async function chooseProvider(f, provider, model = 'fixture-model') {
  if (!f.node('own-model-rest').hidden) {
    f.emit('threatlint:navigate', { view: 'settings' });
    await f.flush();
    f.node('own-model-change').click();
  }
  const { way, connection, select, family, model: named = model } = SETUPS[provider];
  pick(f, 'model-way', way);
  if (connection) pick(f, 'model-connection', connection);
  if (select) {
    f.node('model-id').value = '';
    f.node('model-select').value = select;
    f.node('model-select').dispatchEvent(new Event('change'));
  } else {
    f.node('model-id').value = named;
    f.node('model-id').dispatchEvent(new Event('input'));
  }
  if (family) pick(f, 'model-family', family);
  await f.flush();
}

/** Types `key` into the setup and presses its Use button. */
async function useOwnModel(f, key = '') {
  f.node('api-key').value = key;
  f.submit('settings-form');
  await f.flush();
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
  ShellElement,
  addPageMarkup,
  bootShell,
  buttonIn,
  chooseProvider,
  defaultRoute,
  handlerName,
  pick,
  posts,
  reply,
  useOwnModel,
};
