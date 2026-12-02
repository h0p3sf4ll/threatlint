'use strict';

// Characterisation pins for the Workbench shell (web/public/app.js). Every scenario boots the real,
// unmodified script against the fake DOM, a recording fetch and a fake WebSocket, and drives it
// only through the page: DOM events, document events and runner messages. No closure name or
// source line is relied on, so the pins survive the planned split of app.js.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  descendants,
  idsFromIndexHtml,
  loadWithKernel,
  plain,
  settle,
} = require('./helpers/dom.cjs');
const { EFFORT_LEVELS } = require('../lib/effort.cjs');
const {
  MODEL_PROVIDERS,
  SESSION_KEY_FIELDS,
  modelProvider,
} = require('../lib/model-providers.cjs');
const { rowsFor } = require('./helpers/hostile-urls.cjs');

const MB = 1024 * 1024;
const MASK = '\u2022'.repeat(12);
const SESSION_KEY = 'synthetic-session-key-7f3a';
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
  ],
  ALLOW_ARIA_ATTR: false,
  SANITIZE_NAMED_PROPS: true,
};
// What a sanitiser could hand back: anchors of every scheme the shell has to judge.
const SANITISED_LINKS = [
  '<p>',
  '<a href="https://docs.example.test/fix">https</a>',
  '<a href="#finding-1">fragment</a>',
  '<a href="http://plain.example.test/">http</a>',
  '<a href="javascript:alert(1)">script</a>',
  '<a href="/api/report/r1/md">relative</a>',
  '<a href="file:///etc/passwd">file</a>',
  '<a href="//cdn.example.test/x">protocol-relative</a>',
  '</p>',
].join('');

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

describe('Feature: report markdown is sanitised and its links are judged', () => {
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
  const report = { id: 'r1', label: 'Threat model', markdown: '# Report', findings: [] };
  const route = request => (request.url === '/api/report/r1/json' ? reply(report) : undefined);

  it(
    'Scenario: Given marked and DOMPurify, when a report opens, ' +
      'then the shell passes its fixed forbid lists and judges every link',
    async () => {
      const { calls, markdown } = sanitiser();
      const f = await bootShell({ markdown, route, allowInnerHTML: true });
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r1/json' });
      await f.flush();
      const parsed = [{ text: '# Report', options: { gfm: true, breaks: false } }];
      assert.deepEqual(plain(calls.parse), parsed);
      assert.equal(calls.sanitize.length, 1);
      assert.deepEqual(plain(calls.sanitize[0].config), SANITIZE_CONFIG);
      assert.equal(calls.sanitize[0].html, '<p># Report</p>');
      const anchors = Object.fromEntries(
        f
          .node('report-markdown')
          .querySelectorAll('a')
          .map(anchor => [anchor.textContent, anchor]),
      );
      assert.equal(anchors.https.getAttribute('href'), 'https://docs.example.test/fix');
      assert.equal(anchors.https.target, '_blank');
      assert.equal(anchors.https.rel, 'noopener noreferrer');
      // In the report reader an in-page fragment stays a link, without a new window.
      assert.equal(anchors.fragment.getAttribute('href'), '#finding-1');
      assert.equal(anchors.fragment.target, '');
      assert.equal(anchors.fragment.rel, '');
      for (const name of ['http', 'script', 'relative', 'file', 'protocol-relative']) {
        assert.equal(anchors[name].getAttribute('href'), null, `${name} link loses its href`);
        assert.equal(anchors[name].target, '');
      }
    },
  );

  it(
    'Scenario: Given no sanitiser on the page, when a report with markup opens, ' +
      'then the markdown is shown as plain text and never as HTML',
    async () => {
      const hostile = '<img src=x onerror=alert(1)> **bold**';
      const route = request =>
        request.url === '/api/report/r2/json'
          ? reply({ id: 'r2', label: 'Hostile', markdown: hostile, findings: [] })
          : undefined;
      // The fake DOM throws on any innerHTML write here, so passing proves the text path ran.
      const f = await bootShell({ route });
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r2/json' });
      await f.flush();
      assert.equal(f.node('report-markdown').textContent, hostile);
      assert.equal(f.node('report-dialog').open, true);
    },
  );
});

describe('Feature: organisation help in the ServiceNow settings comes from /api/config', () => {
  const PARAMETERS = {
    region: 'us-west-2',
    clientIdParameter: '/team/snow/client-id',
    clientSecretParameter: '/team/snow/client-secret',
    parameterStoreUrl: 'https://us-west-2.console.aws.amazon.com/systems-manager/parameters',
  };
  async function accessNote(servicenow) {
    const f = await bootShell({ config: { servicenow } });
    f.emit('threatlint:settings-open', { section: 'servicenow' });
    await f.flush();
    const note = f.node('snow-access-note');
    const links = note.querySelectorAll('a');
    return { f, note, links: Object.fromEntries(links.map(link => [link.textContent, link])) };
  }
  const INTRO =
    'To triage ServiceNow application vulnerable items (AVITs), enter your instance URL and ' +
    'OAuth client ID and secret.';

  it(
    'Scenario: Given both parameters and an https single sign-on URL, when Settings opens, ' +
      'then the note names the region, links single sign-on and Parameter Store in a new window ' +
      'without a referrer, and the read button is enabled',
    async () => {
      const ssoUrl = 'https://acme.awsapps.com/start';
      const { f, note, links } = await accessNote({ ...PARAMETERS, ssoUrl });
      assert.equal(
        note.textContent,
        `${INTRO} They are stored in AWS Parameter Store (us-west-2): sign in through single ` +
          'sign-on and request access if you do not have it, then copy /team/snow/client-id and ' +
          '/team/snow/client-secret from Parameter Store, or read them with your signed-in AWS CLI.',
      );
      assert.deepEqual(Object.keys(links), ['single sign-on', 'Parameter Store']);
      assert.equal(links['single sign-on'].getAttribute('href'), ssoUrl);
      assert.equal(links['Parameter Store'].getAttribute('href'), PARAMETERS.parameterStoreUrl);
      for (const link of Object.values(links)) {
        assert.equal(link.target, '_blank');
        assert.equal(link.rel, 'noopener noreferrer');
      }
      assert.deepEqual(
        note.querySelectorAll('code').map(code => code.textContent),
        ['/team/snow/client-id', '/team/snow/client-secret'],
      );
      assert.equal(f.node('snow-read-parameters').disabled, false);
    },
  );

  it(
    'Scenario: Given both parameters and no single sign-on URL, when Settings opens, then only ' +
      'Parameter Store is linked',
    async () => {
      const { note, links } = await accessNote({ ...PARAMETERS, ssoUrl: '' });
      assert.deepEqual(Object.keys(links), ['Parameter Store']);
      assert.doesNotMatch(note.textContent, /single sign-on/);
    },
  );

  it(
    'Scenario: Given no parameters, when Settings opens, then the note is the introduction ' +
      'alone, with no link, and the read button is disabled',
    async () => {
      const { f, note, links } = await accessNote({ ssoUrl: 'https://acme.awsapps.com/start' });
      assert.equal(note.textContent, INTRO);
      assert.deepEqual(Object.keys(links), []);
      assert.equal(f.node('snow-read-parameters').disabled, true);
    },
  );

  it(
    'Scenario: Given a javascript: single sign-on URL and a Parameter Store URL with a ' +
      'password, when Settings opens, then both labels are plain text in the same sentence and ' +
      'the note holds no link',
    async () => {
      const { note, links } = await accessNote({
        ...PARAMETERS,
        ssoUrl: 'javascript:alert(1)',
        parameterStoreUrl: 'https://user:pw@us-west-2.console.aws.amazon.com/',
      });
      assert.deepEqual(Object.keys(links), []);
      assert.match(note.textContent, /sign in through single sign-on and request access/);
      assert.match(note.textContent, /from Parameter Store, or read them/);
    },
  );

  it(
    'Scenario: Given every row of the hostile-URL table as the single sign-on URL, when ' +
      'Settings opens, then single sign-on links to exactly the https column, normalized, and ' +
      'is plain text where the column refuses',
    async () => {
      for (const row of rowsFor('https')) {
        const { links } = await accessNote({ ...PARAMETERS, ssoUrl: row.value });
        const link = links['single sign-on'];
        if (!row.https || !row.value) {
          assert.equal(link, undefined, row.name);
          continue;
        }
        assert.equal(link.getAttribute('href'), row.https, row.name);
        assert.equal(link.target, '_blank', row.name);
        assert.equal(link.rel, 'noopener noreferrer', row.name);
      }
    },
  );
});

describe('Feature: only report URLs open in the report reader', () => {
  it(
    'Scenario: Given previewUrls outside /api/report/, when open-report arrives, ' +
      'then nothing is fetched and the reader stays closed',
    async () => {
      const f = await bootShell();
      const since = f.requests.length;
      const refused = [
        'https://evil.test/api/report/r1/json',
        '//evil.test/api/report/r1/json',
        '/api/reports/r1/json',
        'api/report/r1/json',
        '/API/report/r1/json',
        ' /api/report/r1/json',
        undefined,
        null,
        42,
        { toString: () => '/api/report/r1/json' },
      ];
      for (const previewUrl of refused) f.emit('threatlint:open-report', { previewUrl });
      f.emit('threatlint:open-report', undefined);
      await f.flush();
      assert.deepEqual(f.after(since), []);
      assert.equal(f.node('report-dialog').open, undefined);
    },
  );

  it(
    'Scenario: Given a /api/report/ previewUrl, when open-report arrives, ' +
      'then exactly that URL is requested and the Findings view opens',
    async () => {
      const f = await bootShell();
      const since = f.requests.length;
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r1/json' });
      await f.flush();
      assert.deepEqual(
        f.after(since).map(item => item.url),
        ['/api/report/r1/json'],
      );
      assert.equal(f.node('report-dialog').open, true);
      assert.equal(f.replaced.at(-1), '#reports');
    },
  );

  it(
    'Scenario: Given a previewUrl with dot segments after the prefix, when it arrives, ' +
      'then nothing is fetched, because fetch would resolve it to /api/sessions',
    async () => {
      const f = await bootShell();
      const since = f.requests.length;
      f.emit('threatlint:open-report', { previewUrl: '/api/report/../sessions' });
      await f.flush();
      assert.deepEqual(f.after(since), []);
      assert.equal(f.node('report-dialog').open, undefined);
    },
  );

  // previewUrl -> the path the URL parser (and so fetch) resolves it to.
  const BACKSLASH = String.fromCharCode(0x5c);

  it(
    'Scenario: Given previewUrls that a URL parser resolves to another host (two slashes, ' +
      'slash and backslash, a tab or a new line between the slashes, three slashes), when ' +
      'each arrives, then nothing is requested, because only a literal /api/report/ prefix is',
    async () => {
      const TAB = String.fromCharCode(9);
      const NEWLINE = String.fromCharCode(10);
      const elsewhere = [
        '//evil.example/api/report/r1/json',
        `/${BACKSLASH}evil.example/api/report/r1/json`,
        `/${TAB}/evil.example/api/report/r1/json`,
        `/${NEWLINE}/evil.example/api/report/r1/json`,
        `${BACKSLASH}${BACKSLASH}evil.example/api/report/r1/json`,
        '///evil.example/api/report/r1/json',
      ];
      for (const previewUrl of elsewhere) {
        const f = await bootShell();
        const since = f.requests.length;
        f.emit('threatlint:open-report', { previewUrl });
        await f.flush();
        assert.deepEqual(f.after(since), [], previewUrl);
        assert.equal(f.node('report-dialog').open, undefined, previewUrl);
      }
    },
  );
  const PREFIXED = [
    ['/api/report/%2e%2e/sessions', '/api/sessions'],
    ['/api/report/%2E%2E/sessions', '/api/sessions'],
    ['/api/report/.%2e/sessions', '/api/sessions'],
    [`/api/report/..${BACKSLASH}sessions`, '/api/sessions'],
    [`/api/report/r1${BACKSLASH}..${BACKSLASH}..${BACKSLASH}sessions`, '/api/sessions'],
    ['/api/report/r1/../../sessions', '/api/sessions'],
    ['/api/report/..%2fsessions', '/api/report/..%2fsessions'],
    ['/api/report/..%5csessions', '/api/report/..%5csessions'],
    ['/api/report//sessions', '/api/report//sessions'],
    ['/api/report/./r1/json', '/api/report/r1/json'],
    ['/api/report/r1/../r2/json', '/api/report/r2/json'],
  ];

  it(
    'Scenario: Given previewUrls with encoded dot segments, backslashes, a second slash or ' +
      'dot segments that stay inside the route, when each arrives, then one the URL parser ' +
      'resolves inside /api/report/ is requested unchanged, and one it resolves outside is not ' +
      'requested and the reader stays closed',
    async () => {
      for (const [previewUrl, resolved] of PREFIXED) {
        const f = await bootShell();
        const since = f.requests.length;
        f.emit('threatlint:open-report', { previewUrl });
        await f.flush();
        const inside = resolved.startsWith('/api/report/');
        assert.deepEqual(
          f.after(since).map(item => item.url),
          inside ? [previewUrl] : [],
          previewUrl,
        );
        if (!inside) assert.equal(f.node('report-dialog').open, undefined, previewUrl);
      }
    },
  );
});

describe('Feature: attached findings are bounded by type, emptiness and encoded size', () => {
  const REFUSAL = 'Choose a nonempty SARIF, JSON, Markdown, or text file up to 5 MB.';
  const IDLE = 'idle-label';

  const opened = { sessions: [{ id: 's1', repoPath: '/repos/app' }], lastSession: 's1' };

  it(
    'Scenario: Given attachments the shell must refuse, when each arrives as evidence, ' +
      'then a refusal toast names the limits and nothing is attached',
    async () => {
      const f = await bootShell(opened);
      const refused = [
        { name: 'scan.exe', content: 'findings' },
        { name: 'scan.sarif.js', content: 'findings' },
        { name: 'scan', content: 'findings' },
        { name: 'empty.json', content: '' },
        { name: 'blank.md', content: ' \n\t ' },
        { name: 'large.txt', content: 'a'.repeat(5 * MB + 1) },
        // 2.5M two-byte characters: under the limit in characters, over it in UTF-8 bytes.
        { name: 'wide.md', content: '\u00e9'.repeat(2.5 * MB + 1) },
      ];
      for (const attachment of refused) {
        f.node('attachment-name').textContent = IDLE;
        f.node('toast').textContent = '';
        f.emit('threatlint:runtime-evidence', attachment);
        assert.equal(f.toast(), REFUSAL, attachment.name);
        assert.equal(f.node('attachment-name').textContent, IDLE, attachment.name);
      }
    },
  );

  for (const [workspace, options] of [
    ['no open workspace', {}],
    ['an open workspace', opened],
  ]) {
    it(
      `Scenario: Given ${workspace}, when refused runtime evidence arrives, then only the ` +
        'refusal shows and the attachment, pipeline and view are unchanged',
      async () => {
        const f = await bootShell(options);
        const views = f.events('threatlint:view');
        f.node('attachment-name').textContent = IDLE;
        f.emit('threatlint:runtime-evidence', { name: 'scan.exe', content: 'findings' });
        assert.equal(f.toast(), REFUSAL);
        assert.equal(f.node('attachment-name').textContent, IDLE);
        assert.equal(f.node('pipeline-count').textContent, '3');
        assert.deepEqual(views, []);
      },
    );
  }

  it(
    'Scenario: Given no open workspace, when valid runtime evidence arrives, ' +
      'then it is attached, the runtime reviewer is chosen and the toast says so',
    async () => {
      const f = await bootShell();
      const views = f.events('threatlint:view');
      f.emit('threatlint:runtime-evidence', { name: 'runtime-evidence.json', content: '{}' });
      assert.equal(f.node('attachment-name').textContent, 'runtime-evidence.json');
      assert.equal(f.node('pipeline-count').textContent, '1');
      assert.match(f.toast(), /^Runtime evidence attached\. Open the repository/);
      assert.deepEqual(
        views.map(detail => detail.view),
        ['workbench'],
      );
    },
  );

  it(
    'Scenario: Given the desktop picker returns nothing, when findings are attached, ' +
      'then no toast shows and the attachment and pipeline are unchanged',
    async () => {
      let picks = 0;
      const selectFindings = async () => {
        picks += 1;
        return null;
      };
      const f = await bootShell({ ...opened, desktop: { version: '1.0.0', selectFindings } });
      f.node('attachment-name').textContent = IDLE;
      f.node('toast').textContent = '';
      f.node('attach-findings').click();
      await f.flush();
      assert.equal(picks, 1);
      assert.equal(f.toast(), '');
      assert.equal(f.node('attachment-name').textContent, IDLE);
      assert.equal(f.node('pipeline-count').textContent, '3');
    },
  );

  it(
    'Scenario: Given attachments at the limits, when each arrives as evidence, ' +
      'then it is attached under its own name',
    async () => {
      const f = await bootShell(opened);
      const accepted = [
        { name: 'limit.txt', content: 'a'.repeat(5 * MB) },
        { name: 'SCAN.SARIF', content: '{}' },
        { name: 'notes.Md', content: 'x' },
        { name: 'data.json', content: '[]' },
      ];
      for (const attachment of accepted) {
        f.emit('threatlint:runtime-evidence', attachment);
        assert.equal(f.node('attachment-name').textContent, attachment.name);
        assert.equal(f.node('remove-attachment').classList.contains('hidden'), false);
        assert.notEqual(f.toast(), REFUSAL);
      }
    },
  );

  it(
    'Scenario: Given a picked file over 5 MB, when the file input changes, ' +
      'then it is refused before its content is read',
    async () => {
      const f = await bootShell();
      let reads = 0;
      const input = f.node('findings-file');
      const text = async () => {
        reads += 1;
        return '{}';
      };
      input.files = [{ name: 'big.json', size: 5 * MB + 1, text }];
      input.value = 'C:\\fakepath\\big.json';
      input.dispatchEvent(new Event('change'));
      await f.flush();
      assert.equal(reads, 0);
      assert.equal(f.toast(), 'The attachment exceeds 5 MB.');
      assert.equal(input.value, '');
    },
  );
});

describe('Feature: the ServiceNow instance is an HTTPS origin before it is saved', () => {
  const ERROR = 'Use the HTTPS ServiceNow instance URL, e.g. https://<instance>.service-now.com';

  async function saveWith(f, instance, fields = {}) {
    const { clientId = 'fixture-client', secret = 'fixture-secret' } = fields;
    f.node('snow-instance').value = instance;
    f.node('snow-client-id').value = clientId;
    f.node('snow-client-secret').value = secret;
    f.node('servicenow-error').textContent = '';
    f.submit('servicenow-form');
    await f.flush();
  }

  it(
    'Scenario: Given instance URLs that are not a bare HTTPS origin, when saved, ' +
      'then the form refuses them and nothing is posted',
    async () => {
      const f = await bootShell();
      const refused = [
        'http://acme.service-now.com',
        'https://user:pw@acme.service-now.com',
        'https://acme.service-now.com/now/nav',
        'https://acme.service-now.com/?sysparm=1',
        'https://acme.service-now.com/#frag',
        'acme.service-now.com',
        'javascript:alert(1)',
        'ftp://acme.service-now.com',
        'https://:pw@acme.service-now.com',
      ];
      for (const instance of refused) {
        await saveWith(f, instance);
        assert.equal(f.node('servicenow-error').textContent, ERROR, instance);
      }
      assert.deepEqual(posts(f, '/api/servicenow/settings'), []);
    },
  );

  it(
    'Scenario: Given an HTTPS origin, when saved, then only its origin is posted ' +
      'and the cached preferences never hold the secret',
    async () => {
      const f = await bootShell();
      await saveWith(f, '  https://ACME.service-now.com/  ', { secret: 'synthetic-snow-secret' });
      await saveWith(f, 'https://acme.service-now.com:8443');
      const sent = posts(f, '/api/servicenow/settings').map(item => item.body);
      assert.deepEqual(
        sent.map(body => body.instance),
        ['https://acme.service-now.com', 'https://acme.service-now.com:8443'],
      );
      assert.equal(sent[0].clientSecret, 'synthetic-snow-secret');
      const cached = f.entries.get('threatlint.preferences.v2');
      assert.match(cached, /"snowInstance":"https:\/\/acme\.service-now\.com:8443"/);
      assert.doesNotMatch(cached, /synthetic-snow-secret|fixture-secret|fixture-client/);
    },
  );

  it(
    'Scenario: Given the mask in the secret field, when saved, then the mask is never sent ' +
      'and it counts as a secret only when one is already saved',
    async () => {
      const saved = await bootShell({
        snowSaved: {
          instance: 'https://acme.service-now.com',
          clientId: 'fixture-client',
          hasSecret: true,
        },
      });
      await saveWith(saved, 'https://acme.service-now.com', { secret: MASK });
      const [kept] = posts(saved, '/api/servicenow/settings');
      assert.equal(Object.hasOwn(kept.body, 'clientSecret'), false);
      assert.doesNotMatch(JSON.stringify(kept.body), /\u2022/);
      const unsaved = await bootShell();
      await saveWith(unsaved, 'https://acme.service-now.com', { secret: MASK });
      assert.equal(
        unsaved.node('servicenow-error').textContent,
        'ServiceNow needs the instance URL, client ID, and client secret together.',
      );
      assert.deepEqual(posts(unsaved, '/api/servicenow/settings'), []);
    },
  );

  it(
    'Scenario: Given the mask or nothing in the Semgrep token field, when saved, ' +
      'then no token is posted, while a typed token is',
    async () => {
      const f = await bootShell();
      for (const token of [MASK, '', '   ']) {
        f.node('semgrep-token').value = token;
        f.submit('semgrep-form');
        await f.flush();
        assert.equal(f.toast(), 'The saved Semgrep token is unchanged.');
      }
      assert.deepEqual(posts(f, '/api/semgrep/settings'), []);
      f.node('semgrep-token').value = 'synthetic-semgrep-token';
      f.submit('semgrep-form');
      await f.flush();
      assert.deepEqual(
        posts(f, '/api/semgrep/settings').map(item => item.body),
        [{ token: 'synthetic-semgrep-token' }],
      );
    },
  );
});

describe('Feature: an expired web session sends the user back to sign in', () => {
  const expired = headers => request =>
    request.url === '/api/model-preferences'
      ? reply({ error: 'Sign in required' }, { status: 401, headers })
      : undefined;

  it(
    'Scenario: Given a web profile, when an API answers 401 with x-threatlint-auth required, ' +
      'then the page is replaced by the company login path',
    async () => {
      const f = await bootShell({
        profile: { company: { slug: 'acme', name: 'Acme' } },
        route: expired({ 'X-Threatlint-Auth': 'required' }),
      });
      assert.deepEqual(
        f.replaced.filter(url => !url.startsWith('#')),
        ['/c/acme/login'],
      );
      assert.match(f.toast(), /Your session expired\. Sign in to continue\./);
    },
  );

  it(
    'Scenario: Given a profile without loginPath, when the session expires, ' +
      'then the page goes to /login',
    async () => {
      const f = await bootShell({
        profile: { noLoginPath: true },
        route: expired({ 'x-threatlint-auth': 'required' }),
      });
      assert.deepEqual(
        f.replaced.filter(url => !url.startsWith('#')),
        ['/login'],
      );
    },
  );

  it(
    'Scenario: Given a 401 without the auth header, or the desktop build, when it arrives, ' +
      'then the page stays and shows the server error',
    async () => {
      const withoutHeader = await bootShell({ profile: {}, route: expired({}) });
      const desktop = await bootShell({ route: expired({ 'x-threatlint-auth': 'required' }) });
      for (const f of [withoutHeader, desktop]) {
        assert.deepEqual(
          f.replaced.filter(url => !url.startsWith('#')),
          [],
        );
        assert.equal(f.toast(), 'Saved model preferences could not be restored: Sign in required');
      }
    },
  );

  it(
    'Scenario: Given a web profile, when the runner socket closes, ' +
      'then the profile is rechecked',
    async () => {
      const f = await bootShell({ profile: {} });
      assert.equal(f.profile.checks, 0);
      f.sockets[0].open();
      f.sockets[0].close();
      assert.equal(f.profile.checks, 1);
    },
  );
});

describe('Feature: the hash router and settings sections accept only their own names', () => {
  it(
    'Scenario: Given view names that are not in the title table, when navigate arrives, ' +
      'then no view changes and the address is untouched',
    async () => {
      const f = await bootShell();
      const views = f.events('threatlint:view');
      const before = f.replaced.length;
      f.node('breadcrumb-title').textContent = 'unchanged';
      const names = [
        '__proto__',
        'constructor',
        'hasOwnProperty',
        'toString',
        'valueOf',
        'nope',
        '',
        'Settings',
        'view-settings',
      ];
      for (const view of names) f.emit('threatlint:navigate', { view });
      assert.deepEqual(views, []);
      assert.equal(f.replaced.length, before);
      assert.equal(f.node('breadcrumb-title').textContent, 'unchanged');
    },
  );

  it(
    'Scenario: Given known and aliased views, when navigate arrives, ' +
      'then the view, its title and the hash follow',
    async () => {
      const f = await bootShell();
      const views = f.events('threatlint:view');
      const sources = f.events('threatlint:triage-source');
      f.emit('threatlint:navigate', { view: 'reports' });
      assert.equal(f.node('breadcrumb-title').textContent, 'Findings');
      f.emit('threatlint:navigate', { view: 'sonarreview' });
      assert.deepEqual(plain(sources), [{ source: 'sonar' }]);
      assert.deepEqual(plain(views), [{ view: 'reports' }, { view: 'fpreview' }]);
      assert.deepEqual(f.replaced.slice(-2), ['#reports', '#fpreview']);
    },
  );

  it(
    'Scenario: Given a deep link to a prototype key, when the page boots, ' +
      'then no view is shown and the address is not rewritten',
    async () => {
      const hostile = await bootShell({ hash: '#constructor' });
      assert.deepEqual(hostile.replaced, []);
      const plainBoot = await bootShell();
      assert.deepEqual(plainBoot.replaced, ['#workbench']);
    },
  );

  it(
    'Scenario: Given settings sections, when settings-open arrives, then an unknown section ' +
      'scrolls to the model card while its raw name is still announced',
    async () => {
      const f = await bootShell();
      const announced = f.events('threatlint:settings-section');
      f.emit('threatlint:settings-open', { section: '__proto__' });
      assert.equal(f.node('settings-model').scrolled, true);
      assert.equal(f.node('settings-__proto__').scrolled, undefined);
      f.emit('threatlint:settings-open', { section: 'servicenow' });
      assert.equal(f.node('settings-servicenow').scrolled, true);
      assert.deepEqual(plain(announced), [{ section: '__proto__' }, { section: 'servicenow' }]);
    },
  );

  it(
    'Scenario: Given runner events named after prototype keys, when they arrive, ' +
      'then they are ignored, while a real error is logged',
    async () => {
      const f = await bootShell();
      const chat = f.events('threatlint:chat-event');
      const socket = f.sockets[0];
      socket.open();
      for (const type of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'nope']) {
        socket.receive({ type, message: 'should not show' });
      }
      assert.deepEqual(chat, []);
      assert.equal(f.node('activity-log').children.length, 0);
      assert.deepEqual(f.errors, []);
      socket.receive('{not json');
      assert.equal(f.errors.length, 1);
      assert.match(f.errors[0], /^Invalid runner event/);
      socket.receive({ type: 'error', message: 'Runner refused' });
      assert.equal(f.node('activity-log').textContent, 'Runner refused');
    },
  );
});

describe('Feature: session keys reach the shared context but no global and no storage', () => {
  const GEMINI_KEY = 'synthetic-gemini-key-91c2';
  const openai = { provider: 'openai', models: { openai: 'fixture-model' } };

  async function openSettings(options) {
    const f = await bootShell(options);
    f.emit('threatlint:navigate', { view: 'settings' });
    await f.flush();
    return f;
  }

  async function saveKey(f, key) {
    f.node('model-id').value = 'fixture-model';
    f.node('api-key').value = key;
    f.submit('settings-form');
    await f.flush();
  }

  // Picks a provider as the radio group does: only that radio checked, then its change event.
  async function chooseProvider(f, provider) {
    const radios = f.document.querySelectorAll('input[name=provider]');
    for (const radio of radios) radio.checked = radio.value === provider;
    radios.find(radio => radio.value === provider).dispatchEvent(new Event('change'));
    await f.flush();
  }

  async function savedOpenAiKey(options = {}) {
    const f = await openSettings({ preferences: openai, ...options });
    await saveKey(f, SESSION_KEY);
    return f;
  }

  it(
    'Scenario: Given Claude Code or Codex is chosen in Settings, when the fields update, then ' +
      'the API key field and its label carry the hidden class, and for Claude they do not',
    async () => {
      const f = await openSettings({ preferences: openai });
      const hidden = () =>
        ['api-key', 'api-key-label'].map(id => f.node(id).classList.contains('hidden'));
      for (const [provider, expected] of [
        ['claude-code', [true, true]],
        ['claude', [false, false]],
        ['codex', [true, true]],
        ['openai', [false, false]],
      ]) {
        await chooseProvider(f, provider);
        assert.deepEqual(hidden(), expected, provider);
      }
    },
  );

  it(
    'Scenario: Given a session API key, when context is requested, then the snapshot is ' +
      'frozen only at the top and carries the selected provider key and the socket',
    async () => {
      const f = await savedOpenAiKey();
      const contexts = f.events('threatlint:context');
      f.emit('threatlint:request-context');
      assert.equal(contexts.length, 1);
      const [snapshot] = contexts;
      assert.equal(Object.isFrozen(snapshot), true);
      assert.equal(Object.isFrozen(snapshot.settings), false);
      assert.equal(snapshot.settings.provider, 'openai');
      assert.equal(snapshot.settings.openaiApiKey, SESSION_KEY);
      for (const other of ['apiKey', 'geminiApiKey', 'copilotToken', 'bedrockApiKey']) {
        assert.equal(snapshot.settings[other], undefined, other);
      }
      assert.equal(snapshot.socket, f.sockets[0]);
    },
  );

  it(
    'Scenario: Given keys saved for Gemini and OpenAI, when context is requested for each, ' +
      "then the snapshot carries only the selected provider's key",
    async () => {
      const preferences = {
        provider: 'gemini',
        models: { gemini: 'fixture-model', openai: 'fixture-model' },
      };
      const f = await openSettings({ preferences });
      await saveKey(f, GEMINI_KEY);
      await chooseProvider(f, 'openai');
      await saveKey(f, SESSION_KEY);
      const contexts = f.events('threatlint:context');
      f.emit('threatlint:request-context');
      const asOpenAi = contexts.at(-1).settings;
      assert.equal(asOpenAi.provider, 'openai');
      assert.equal(asOpenAi.openaiApiKey, SESSION_KEY);
      assert.equal(asOpenAi.geminiApiKey, undefined);
      assert.doesNotMatch(JSON.stringify(asOpenAi), new RegExp(GEMINI_KEY));
      await chooseProvider(f, 'gemini');
      // The Gemini key was kept in memory while OpenAI was selected.
      assert.equal(f.node('api-key').value, GEMINI_KEY);
      f.submit('settings-form');
      await f.flush();
      f.emit('threatlint:request-context');
      const asGemini = contexts.at(-1).settings;
      assert.equal(asGemini.provider, 'gemini');
      assert.equal(asGemini.geminiApiKey, GEMINI_KEY);
      assert.equal(asGemini.openaiApiKey, undefined);
      assert.doesNotMatch(JSON.stringify(asGemini), new RegExp(SESSION_KEY));
    },
  );

  it(
    'Scenario: Given a context listener, when a session key is saved, then the context is ' +
      'republished with the new key without anyone requesting it',
    async () => {
      const f = await openSettings({ preferences: openai });
      const contexts = f.events('threatlint:context');
      await saveKey(f, SESSION_KEY);
      assert.ok(contexts.length > 0, 'saving published a context');
      assert.equal(contexts.at(-1).settings.openaiApiKey, SESSION_KEY);
    },
  );

  it(
    'Scenario: Given a session API key, when the shell has booted and saved settings, then it ' +
      'defined no global and the key is in no global, storage, request, console or log',
    async () => {
      const f = await savedOpenAiKey();
      assert.deepEqual(Object.keys(f.context).sort(), f.globalsBefore);
      assert.deepEqual(Object.keys(f.window).sort(), f.windowBefore);
      assert.ok(f.windowBefore.includes('ThreatlintKernel'), 'the snapshot follows the kernel');
      for (const name of Object.keys(f.window)) {
        let text = '';
        try {
          text = JSON.stringify(f.window[name]) || '';
        } catch {
          /* not serialisable, so not a data holder */
        }
        assert.doesNotMatch(text, new RegExp(SESSION_KEY), name);
      }
      assert.doesNotMatch(JSON.stringify([...f.entries]), new RegExp(SESSION_KEY));
      assert.doesNotMatch(JSON.stringify(f.requests), new RegExp(SESSION_KEY));
      assert.doesNotMatch(JSON.stringify(f.errors), new RegExp(SESSION_KEY));
      assert.doesNotMatch(f.node('activity-log').textContent, new RegExp(SESSION_KEY));
      assert.doesNotMatch(f.toast(), new RegExp(SESSION_KEY));
    },
  );

  it(
    'Scenario: Given a web profile and a typed key, when models are listed, then the key is ' +
      'posted once, to the relative /api/models, through the profile fetch',
    async () => {
      const f = await openSettings({ preferences: openai, profile: {} });
      f.node('api-key').value = SESSION_KEY;
      f.node('discover-models').click();
      await f.flush();
      const carrying = f.requests.filter(item =>
        JSON.stringify(item.body ?? '').includes(SESSION_KEY),
      );
      assert.deepEqual(
        carrying.map(item => [item.method, item.url]),
        [['POST', '/api/models']],
      );
      assert.deepEqual(carrying[0].body, { provider: 'openai', key: SESSION_KEY });
      assert.deepEqual(
        f.viaProfile,
        f.requests.map(item => item.url),
        'no request bypassed it',
      );
    },
  );
});

// The browser keeps its own copies of the server's model-provider lists. These scenarios compare
// what the page does with the server registries by value, through the fake DOM.
describe("Feature: the Settings model form follows the server's model-provider registry", () => {
  const EFFORT_LABELS = {
    low: 'Low',
    medium: 'Medium',
    high: 'High',
    xhigh: 'Extra high',
    max: 'Max',
  };

  async function chooseProvider(f, provider) {
    const radios = f.document.querySelectorAll('input[name=provider]');
    for (const radio of radios) radio.checked = radio.value === provider;
    radios.find(radio => radio.value === provider).dispatchEvent(new Event('change'));
    await f.flush();
  }

  it(
    'Scenario: Given each registered model provider, when its radio is chosen in Settings, then ' +
      '#model-effort offers Provider default and exactly the efforts lib/effort.cjs accepts',
    async () => {
      const f = await bootShell();
      f.emit('threatlint:navigate', { view: 'settings' });
      await f.flush();
      assert.deepEqual([...PROVIDERS].sort(), [...MODEL_PROVIDERS].sort(), 'one radio each');
      for (const provider of MODEL_PROVIDERS) {
        await chooseProvider(f, provider);
        const options = f.node('model-effort').children.map(item => [item.value, item.textContent]);
        assert.deepEqual(
          options,
          [
            ['', 'Provider default'],
            ...EFFORT_LEVELS[provider].map(level => [level, EFFORT_LABELS[level]]),
          ],
          provider,
        );
        assert.equal(f.node('effort-picker').classList.contains('hidden'), false, provider);
      }
    },
  );

  for (const provider of MODEL_PROVIDERS) {
    const field = modelProvider(provider).sessionKeyField;
    it(
      `Scenario: Given ${provider} and a typed session key, when Settings are saved and ` +
        `context is requested, then ${field ? `only ${field} carries the key` : 'no key field is set'}`,
      async () => {
        const preferences = { provider, models: { [provider]: 'fixture-model' } };
        const f = await bootShell({ preferences });
        f.emit('threatlint:navigate', { view: 'settings' });
        await f.flush();
        f.node('model-id').value = 'fixture-model';
        f.node('api-key').value = SESSION_KEY;
        f.submit('settings-form');
        await f.flush();
        assert.equal(f.node('settings-error').textContent, '', 'the settings were saved');
        const contexts = f.events('threatlint:context');
        f.emit('threatlint:request-context');
        const { settings } = contexts.at(-1);
        assert.equal(settings.provider, provider);
        const carrying = SESSION_KEY_FIELDS.filter(name => settings[name] !== undefined);
        assert.deepEqual(carrying, field ? [field] : []);
        if (field) assert.equal(settings[field], SESSION_KEY);
        const others = Object.entries(settings).filter(([name]) => name !== field);
        assert.doesNotMatch(JSON.stringify(Object.fromEntries(others)), new RegExp(SESSION_KEY));
      },
    );
  }

  it(
    'Scenario: Given saved preferences naming each registered provider or an unknown one, when ' +
      'the page boots, then a registered provider is kept and gitlab, constructor and __proto__ ' +
      'fall back to lmstudio',
    async () => {
      const cases = [
        ...MODEL_PROVIDERS.map(provider => [provider, provider]),
        ['gitlab', 'lmstudio'],
        ['constructor', 'lmstudio'],
        ['__proto__', 'lmstudio'],
      ];
      for (const [saved, expected] of cases) {
        const f = await bootShell({ preferences: { provider: saved, models: {} } });
        const cached = JSON.parse(f.entries.get('threatlint.preferences.v2'));
        assert.equal(cached.provider, expected, saved);
        f.emit('threatlint:navigate', { view: 'settings' });
        await f.flush();
        const checked = f.document.querySelectorAll('input[name=provider]').filter(r => r.checked);
        assert.deepEqual(
          checked.map(radio => radio.value),
          [expected],
          saved,
        );
      }
    },
  );

  it(
    'Scenario: Given saved models and efforts in any order, when the page caches them and ' +
      'Settings are saved, then models and efforts serialize in the order pinned today',
    async () => {
      const preferences = {
        provider: 'openai',
        models: { gemini: 'g', openai: 'fixture-model' },
        efforts: { gemini: 'low', openai: 'high', claude: 'max' },
      };
      const f = await bootShell({ preferences });
      const models = {
        lmstudio: '',
        claude: '',
        'claude-code': '',
        bedrock: '',
        daybreak: 'gpt-6-sol',
        'daybreak-bedrock': 'openai.gpt-daybreak-blue-5.6-sol',
        openai: 'fixture-model',
        gemini: 'g',
        codex: '',
        copilot: '',
      };
      const restored = { claude: 'max', openai: 'high', gemini: 'low' };
      const tail = {
        codexDaybreak: false,
        bedrockRegion: '',
        lmstudioUrl: 'http://localhost:1234/v1',
      };
      assert.equal(
        f.entries.get('threatlint.preferences.v2'),
        JSON.stringify({
          provider: 'openai',
          models,
          efforts: restored,
          ...tail,
          snowInstance: '',
        }),
      );
      f.emit('threatlint:navigate', { view: 'settings' });
      await f.flush();
      await chooseProvider(f, 'copilot');
      f.node('model-id').value = 'fixture-model';
      f.node('model-effort').value = 'low';
      f.submit('settings-form');
      await f.flush();
      const saved = { ...models, copilot: 'fixture-model' };
      const efforts = { ...restored, copilot: 'low' };
      const [put] = posts(f, '/api/model-preferences');
      assert.equal(
        JSON.stringify(put.body),
        JSON.stringify({ provider: 'copilot', models: saved, efforts, ...tail }),
      );
      assert.equal(
        f.entries.get('threatlint.preferences.v2'),
        JSON.stringify({ provider: 'copilot', models: saved, efforts, ...tail, snowInstance: '' }),
      );
    },
  );
});

describe("Feature: boot retires the old UI's secret-bearing browser keys", () => {
  const LEGACY_KEYS = [
    'tl_apikey',
    'tl_openai_apikey',
    'tl-settings',
    'threatlint-settings',
    'apiKey',
    'openaiApiKey',
    'anthropicApiKey',
    'tl_api_key',
    'tl_openai_key',
    'tlApiKey',
  ];
  const legacy = LEGACY_KEYS.map(key => [key, 'synthetic-legacy-secret']);

  it(
    'Scenario: Given legacy keys in browser storage, when the shell boots without a web ' +
      'profile, then every one is removed and other entries are kept',
    async () => {
      const f = await bootShell({ stored: [...legacy, ['threatlint.asked', '1']] });
      assert.deepEqual(
        LEGACY_KEYS.filter(key => f.entries.has(key)),
        [],
      );
      assert.equal(f.entries.get('threatlint.asked'), '1');
    },
  );

  // web-profile.js scopes profile.storage to threatlint.profile.<id>.<key>, while the old UI
  // wrote these names unscoped, so a web profile must purge both stores.
  it(
    'Scenario: Given legacy keys in the profile storage and in plain localStorage, when a web ' +
      'profile boots, then both stores are purged and other entries are kept',
    async () => {
      const kept = ['threatlint.asked', '1'];
      const f = await bootShell({
        profile: {},
        stored: [...legacy, kept],
        profileStored: [...legacy, kept],
      });
      assert.deepEqual(
        LEGACY_KEYS.filter(key => f.profileEntries.has(key)),
        [],
      );
      assert.deepEqual(
        LEGACY_KEYS.filter(key => f.entries.has(key)),
        [],
      );
      assert.equal(f.profileEntries.get('threatlint.asked'), '1');
      assert.equal(f.entries.get('threatlint.asked'), '1');
    },
  );

  it(
    'Scenario: Given a web profile whose storage refuses removal, when it boots, then the ' +
      'legacy keys in plain localStorage are still purged',
    async () => {
      const refusing = {
        getItem: () => null,
        setItem() {},
        removeItem() {
          throw new Error('Profile is still loading.');
        },
      };
      const f = await bootShell({ profile: { storage: refusing }, stored: legacy });
      assert.deepEqual(
        LEGACY_KEYS.filter(key => f.entries.has(key)),
        [],
      );
    },
  );
});

describe('Feature: a viewer never opens the runner socket or starts a review', () => {
  it(
    'Scenario: Given a web profile without review permission, when the shell boots, ' +
      'then no socket opens and the run controls stay locked',
    async () => {
      const f = await bootShell({ profile: { review: false } });
      assert.equal(f.sockets.length, 0);
      assert.equal(f.node('connection-status').textContent, 'Viewer access');
      assert.equal(f.node('start-run').disabled, true);
      assert.match(f.node('run-summary').textContent, /^Viewer access/);
      f.emit('threatlint:configure-review', { agents: ['appsec-code-reviewer'] });
      assert.equal(f.toast(), 'Your role cannot run reviews.');
      assert.equal(f.node('pipeline-count').textContent, '3');
    },
  );

  it(
    'Scenario: Given a reviewer, when configure-review arrives, then the specialists change ' +
      'and the socket URL carries the encoded profile id',
    async () => {
      const f = await bootShell({ profile: { id: 'user|1' }, protocol: 'https:' });
      const urls = f.sockets.map(socket => socket.url);
      assert.deepEqual(urls, ['wss://workbench.test/?profile=user%7C1']);
      f.emit('threatlint:configure-review', { agents: ['appsec-code-reviewer'] });
      assert.equal(f.node('pipeline-count').textContent, '1');
    },
  );

  it(
    'Scenario: Given configure-review details without known specialists, when they arrive, ' +
      'then each is refused and the pipeline is unchanged',
    async () => {
      const f = await bootShell({ profile: {} });
      for (const detail of [
        undefined,
        { agents: 'appsec-code-reviewer' },
        { agents: [] },
        { agents: ['appsec-code-reviewer', 'not-an-agent'] },
        { agents: ['__proto__'] },
      ]) {
        f.node('toast').textContent = '';
        f.emit('threatlint:configure-review', detail);
        assert.equal(f.toast(), 'Choose an available specialist.', JSON.stringify(detail));
      }
      assert.equal(f.node('pipeline-count').textContent, '3');
    },
  );
});

describe('Feature: the runner socket protocol around page exit and reconnects', () => {
  const session = { id: 's1', repoPath: '/repos/payments-api' };
  const options = {
    preferences: { provider: 'claude-code', models: {} },
    sessions: [session],
    lastSession: 's1',
  };

  it(
    'Scenario: Given a running pipeline, when the page unloads, then a cancel is sent ' +
      'and the closing socket does not reconnect',
    async () => {
      const f = await bootShell(options);
      const socket = f.sockets[0];
      socket.open();
      f.node('start-run').click();
      await f.flush();
      assert.deepEqual(
        socket.sent.map(item => item.action),
        ['avit_batch_attach', 'run_pipeline'],
      );
      f.window.dispatchEvent(new Event('beforeunload'));
      assert.deepEqual(socket.sent.at(-1), { action: 'cancel' });
      socket.close();
      assert.deepEqual(f.reconnects(), []);
    },
  );

  it(
    'Scenario: Given only a finding-triage batch running, when the page unloads, ' +
      'then nothing is sent and the batch continues on the Workbench',
    async () => {
      const f = await bootShell(options);
      const socket = f.sockets[0];
      socket.open();
      socket.receive({ type: 'fp_run_start', execution: { maxConcurrency: 2 } });
      assert.equal(f.node('fpreview-cancel').classList.contains('hidden'), false);
      f.window.dispatchEvent(new Event('beforeunload'));
      assert.deepEqual(socket.sent, [{ action: 'avit_batch_attach' }]);
    },
  );

  it(
    'Scenario: Given an unexpected close, when the reconnect fires, ' +
      'then the new socket attaches to the triage batch and is republished',
    async () => {
      const f = await bootShell(options);
      const contexts = f.events('threatlint:context');
      f.sockets[0].open();
      f.sockets[0].close();
      assert.equal(contexts.at(-1).connected, false);
      assert.equal(f.reconnects().length, 1);
      f.reconnects()[0].callback();
      assert.equal(f.sockets.length, 2);
      assert.equal(f.sockets[1].url, 'ws://workbench.test/');
      f.sockets[1].open();
      assert.deepEqual(f.sockets[1].sent, [{ action: 'avit_batch_attach' }]);
      // Consumers such as chat.js send on context.socket, so they must be handed the new one.
      assert.equal(contexts.at(-1).socket, f.sockets[1]);
      assert.equal(contexts.at(-1).connected, true);
    },
  );
});

describe('Feature: streamed agent output is text-only, bounded and written synchronously', () => {
  it(
    'Scenario: Given a hidden tab, when text chunks arrive, then they are in the log ' +
      'before any frame runs, as text, and the stream node stays bounded',
    async () => {
      const f = await bootShell({ hidden: true });
      const socket = f.sockets[0];
      socket.open();
      const markup = '<img src=x onerror=alert(1)>';
      socket.receive({ type: 'text_chunk', agentId: 'appsec-threat-modeler', text: markup });
      assert.match(f.node('activity-log').textContent, /<img src=x onerror=alert\(1\)>$/);
      const text = 'a'.repeat(60_000);
      const chunk = { type: 'text_chunk', agentId: 'appsec-threat-modeler', text };
      for (let index = 0; index < 3; index++) socket.receive(chunk);
      const stream = f.node('activity-log').lastElementChild;
      assert.ok(
        stream.textContent.length <= 100_000,
        `stream is ${stream.textContent.length} long`,
      );
      assert.match(stream.textContent, /\[Earlier output omitted\]/);
      assert.deepEqual(f.frames, []);
    },
  );
});

describe('Feature: destructive actions wait for the user to confirm', () => {
  const session = { id: 's1', repoPath: '/repos/payments-api' };
  const savedReport = {
    id: 'r1',
    sessionId: 's1',
    label: 'Threat model',
    title: 'Threat model',
    timestamp: '2026-01-01T00:00:00.000Z',
    findings: [],
    previewUrl: '/api/report/r1/json',
    mdUrl: '/api/report/r1/md',
  };

  it(
    'Scenario: Given a saved report, when Delete is declined and then accepted, ' +
      'then the DELETE is sent only after the confirmation',
    async () => {
      for (const confirm of [false, true]) {
        const reports = [savedReport];
        const f = await bootShell({ sessions: [session], lastSession: 's1', reports, confirm });
        buttonIn(f.node('report-list'), 'Delete…').click();
        await f.flush();
        assert.equal(f.confirmations.length, 1);
        const deletes = f.requests.filter(item => item.method === 'DELETE').map(item => item.url);
        assert.deepEqual(deletes, confirm ? ['/api/session/s1/reports/r1'] : []);
      }
    },
  );

  it(
    'Scenario: Given saved GitHub App and Azure DevOps PAT settings, when removal is declined ' +
      'and then accepted, then each DELETE is sent only after its confirmation',
    async () => {
      const route = request =>
        request.url === '/api/ado/settings' && request.method === 'GET'
          ? reply({ organizations: [{ name: 'contoso', source: 'config' }], hasPat: true })
          : undefined;
      for (const confirm of [false, true]) {
        const f = await bootShell({ route, confirm });
        f.emit('threatlint:navigate', { view: 'settings' });
        await f.flush();
        f.node('github-remove').click();
        buttonIn(f.node('ado-organizations'), 'Remove').click();
        await f.flush();
        assert.equal(f.confirmations.length, 2);
        const deletes = f.requests.filter(item => item.method === 'DELETE').map(item => item.url);
        const removed = ['/api/github/settings', '/api/ado/settings/contoso'];
        assert.deepEqual(deletes, confirm ? removed : []);
      }
    },
  );

  it(
    'Scenario: Given false-positive findings, when scanner tuning, closing the AVIT and ' +
      'ignoring Semgrep matches are declined, then none of them is posted',
    async () => {
      const falsePositive = { severity: 'LOW', disposition: 'FALSE POSITIVE', confidence: 'HIGH' };
      const fpReport = {
        id: 'r2',
        sessionId: 's1',
        agentId: 'appsec-fp-reviewer',
        label: 'FP review',
        markdown: '# FP',
        findings: [
          {
            ...falsePositive,
            id: 'FP-1',
            title: 'Trivy noise',
            body:
              '**Scanner origin**: trivy\n**Scanner target**: ' +
              '{"rule":"CVE-2026-0001","path":"package-lock.json"}',
          },
          {
            ...falsePositive,
            id: 'FP-2',
            title: 'Semgrep noise',
            evidence: ['src/app.js:12'],
            body:
              '**Scanner origin**: semgrep\n' +
              'Original finding: AVIT0000001; js.lang.rule-id; src/app.js:12',
          },
        ],
      };
      const match = { id: 7, rule: 'js.lang.rule-id', path: 'src/app.js', line: 12 };
      const answers = {
        '/api/report/r2/json': fpReport,
        '/api/semgrep/false-positive/matches': {
          matches: [match],
          deployment: { slug: 'acme', name: 'Acme' },
        },
        '/api/servicenow/close-false-positive': { attachments: [], closed: true },
        '/api/semgrep/false-positive/ignore': { triaged: 1 },
      };
      const route = request =>
        Object.hasOwn(answers, request.url) ? reply(answers[request.url]) : undefined;
      const snowSaved = {
        instance: 'https://acme.service-now.com',
        clientId: 'fixture-client',
        hasSecret: true,
      };
      const guarded = [
        '/api/triage/scanner-tuning',
        '/api/servicenow/close-false-positive',
        '/api/semgrep/false-positive/ignore',
      ];
      for (const confirm of [false, true]) {
        const opened = { sessions: [session], lastSession: 's1' };
        const f = await bootShell({ ...opened, route, snowSaved, confirm });
        f.emit('threatlint:open-report', { previewUrl: '/api/report/r2/json' });
        await f.flush();
        const findings = f.node('report-findings');
        buttonIn(findings, 'Tune source scanner…').click();
        await f.flush();
        buttonIn(findings, 'Close FP & tune Semgrep…').click();
        f.node('fp-close-avit').click();
        await f.flush();
        f.node('fp-semgrep-find').click();
        await f.flush();
        f.node('fp-ignore-semgrep').click();
        await f.flush();
        assert.equal(f.confirmations.length, 3);
        assert.match(f.confirmations[0], /CVE-2026-0001 in package-lock\.json/);
        const sent = guarded.filter(url => posts(f, url).length);
        assert.deepEqual(sent, confirm ? guarded : []);
      }
    },
  );
});

describe('Feature: repository names and the open-repository shortcut suit every platform', () => {
  it(
    'Scenario: Given Windows and POSIX repository paths, when the workspace opens, ' +
      'then its label is the last path segment',
    async () => {
      const cases = [
        ['C:\\Users\\dev\\payments-api', 'payments-api'],
        ['/srv/repos/ledger/', 'ledger'],
        ['D:/mixed\\style/repo', 'repo'],
      ];
      for (const [repoPath, label] of cases) {
        const f = await bootShell({ sessions: [{ id: 's1', repoPath }], lastSession: 's1' });
        assert.equal(f.node('workspace-label').textContent, label, repoPath);
        assert.equal(f.node('workspace-label').title, repoPath);
      }
    },
  );

  it(
    'Scenario: Given the web build, when Ctrl+O or Cmd+O is pressed, then the repository ' +
      'dialog opens, unless another dialog is open or no modifier is held',
    async () => {
      const press = (f, init) => {
        const event = new Event('keydown', { cancelable: true });
        Object.assign(event, { metaKey: false, ctrlKey: false, ...init });
        f.document.dispatchEvent(event);
        return event.defaultPrevented;
      };
      for (const init of [
        { ctrlKey: true, key: 'O' },
        { metaKey: true, key: 'o' },
      ]) {
        const f = await bootShell();
        assert.equal(press(f, init), true);
        assert.equal(f.node('repository-dialog').open, true);
      }
      const plainKey = await bootShell();
      assert.equal(press(plainKey, { key: 'o' }), false);
      assert.equal(plainKey.node('repository-dialog').open, undefined);
      const busy = await bootShell();
      busy.node('detail-dialog').open = true;
      assert.equal(press(busy, { ctrlKey: true, key: 'o' }), false);
      assert.equal(busy.node('repository-dialog').open, undefined);
    },
  );

  it(
    'Scenario: Given the desktop build, when the shortcut is pressed, ' +
      'then the native picker is used instead of the dialog',
    async () => {
      let picks = 0;
      const selectRepository = async () => {
        picks += 1;
        return null;
      };
      const f = await bootShell({ desktop: { version: '1.0.0', selectRepository } });
      const event = new Event('keydown', { cancelable: true });
      Object.assign(event, { ctrlKey: true, key: 'o' });
      f.document.dispatchEvent(event);
      await f.flush();
      assert.equal(picks, 1);
      assert.equal(f.node('repository-dialog').open, undefined);
    },
  );
});

// These pins back the claims in web/tests/ui-events.json (repeats, boot order, detail shapes).
describe('Feature: the shell publishes context on request and on every agent event', () => {
  const session = { id: 's1', repoPath: '/repos/payments-api' };
  const options = {
    preferences: { provider: 'claude-code', models: {} },
    sessions: [session],
    lastSession: 's1',
  };

  it(
    'Scenario: Given a booted shell, when request-context is dispatched twice with nothing ' +
      'changed, then each listener receives two distinct snapshots with equal content',
    async () => {
      const f = await bootShell(options);
      const contexts = f.events('threatlint:context');
      f.emit('threatlint:request-context');
      f.emit('threatlint:request-context');
      assert.equal(contexts.length, 2);
      const [first, second] = contexts;
      assert.notEqual(first, second);
      assert.notEqual(first.settings, second.settings);
      assert.equal(first.socket, f.sockets[0]);
      assert.equal(second.socket, first.socket);
      assert.deepEqual({ ...first, socket: null }, { ...second, socket: null });
    },
  );

  it(
    'Scenario: Given a running pipeline, when agent events arrive, then start, skip and error ' +
      'publish one context at once, a chunk none, and complete one now and one after its reports',
    async () => {
      const f = await bootShell(options);
      const socket = f.sockets[0];
      socket.open();
      f.node('start-run').click();
      await f.flush();
      const contexts = f.events('threatlint:context');
      const published = event => {
        const before = contexts.length;
        socket.receive(event);
        return contexts.length - before;
      };
      const agentId = 'appsec-threat-modeler';
      assert.equal(published({ type: 'agent_start', agentId, label: 'Threat model' }), 1);
      assert.equal(published({ type: 'text_chunk', agentId, text: 'partial output' }), 0);
      const skipped = { type: 'agent_skipped', agentId: 'appsec-secrets-scanner', reason: 'none' };
      assert.equal(published(skipped), 1);
      const failed = { type: 'agent_error', agentId: 'appsec-code-reviewer', message: 'Refused' };
      assert.equal(published(failed), 1);
      const before = contexts.length;
      const since = f.requests.length;
      socket.receive({ type: 'agent_complete', agentId, label: 'Threat model' });
      assert.equal(contexts.length - before, 1, 'one context synchronously');
      await f.flush();
      assert.deepEqual(
        f.after(since).map(item => item.url),
        ['/api/session/s1/reports'],
      );
      assert.equal(contexts.length - before, 2, 'a second once the reports request resolves');
    },
  );

  it(
    'Scenario: Given the workbench view showing, when navigate to workbench arrives twice, ' +
      'then threatlint:view fires each time',
    async () => {
      const f = await bootShell();
      assert.equal(f.replaced.at(-1), '#workbench');
      const views = f.events('threatlint:view');
      f.emit('threatlint:navigate', { view: 'workbench' });
      f.emit('threatlint:navigate', { view: 'workbench' });
      assert.deepEqual(plain(views), [{ view: 'workbench' }, { view: 'workbench' }]);
    },
  );
});

describe('Feature: the shell answers context requests only once its listeners are wired', () => {
  async function heldBoot() {
    let release;
    const held = new Promise(resolve => {
      release = resolve;
    });
    const route = request =>
      request.url === '/api/model-preferences' && request.method === 'GET' ? held : undefined;
    const f = await bootShell({ route });
    const contexts = f.events('threatlint:context');
    let firstAfter = null;
    f.document.addEventListener('threatlint:context', () => {
      firstAfter ??= f.requests.map(item => item.url);
    });
    f.emit('threatlint:request-context');
    return { f, contexts, release, firstAfter: () => firstAfter };
  }

  for (const [outcome, answer] of [
    ['succeeds', () => reply({ preferences: null })],
    ['fails', () => reply({ error: 'Preferences store offline' }, { status: 503 })],
  ]) {
    it(
      `Scenario: Given /api/model-preferences still pending, when request-context is sent, then ` +
        `no context arrives; when the request ${outcome}, then the first render publishes it`,
      async () => {
        const { f, contexts, release, firstAfter } = await heldBoot();
        assert.deepEqual(
          f.requests.map(item => item.url),
          ['/api/model-preferences'],
        );
        assert.equal(contexts.length, 0, 'nothing answers before the shell is wired');
        release(answer());
        await f.flush();
        assert.ok(contexts.length > 0);
        // The first context comes from the shell's own first render, before the agents load.
        assert.deepEqual(firstAfter(), ['/api/model-preferences']);
        const answered = contexts.length;
        f.emit('threatlint:request-context');
        assert.equal(contexts.length, answered + 1);
      },
    );
  }
});

describe('Feature: the shell acts on handoffs from other views', () => {
  const sessions = [
    { id: 's1', repoPath: '/repos/payments-api' },
    { id: 's2', repoPath: '/repos/orders-api' },
  ];
  const options = {
    preferences: { provider: 'claude-code', models: {} },
    sessions,
    lastSession: 's1',
  };

  async function runningShell() {
    const f = await bootShell(options);
    f.sockets[0].open();
    f.node('start-run').click();
    await f.flush();
    return f;
  }

  it(
    'Scenario: Given a running review, when workspace or review-targets arrives, then each is ' +
      'refused with its toast and no session is opened',
    async () => {
      const f = await runningShell();
      const since = f.requests.length;
      f.emit('threatlint:workspace', { sessionId: 's2', repoPath: '/repos/orders-api' });
      await f.flush();
      assert.equal(f.toast(), 'Stop the current review before changing workspace.');
      f.emit('threatlint:review-targets', { sessionIds: ['s2'], replace: true });
      await f.flush();
      assert.equal(f.toast(), 'Stop the current review before changing repositories.');
      assert.deepEqual(f.after(since), []);
    },
  );

  it(
    'Scenario: Given an idle shell, when workspace arrives, then sessions are refreshed, the ' +
      'session opens, the Workbench shows and the toast names the handed-off path',
    async () => {
      const f = await bootShell(options);
      const since = f.requests.length;
      f.emit('threatlint:workspace', { sessionId: 's2', repoPath: 'C:\\work\\checkout-7' });
      await f.flush();
      const urls = f.after(since).map(item => item.url);
      assert.deepEqual(urls.slice(0, 2), ['/api/sessions', '/api/session/s2']);
      assert.equal(f.node('workspace-label').textContent, 'orders-api');
      assert.equal(f.replaced.at(-1), '#workbench');
      assert.equal(f.toast(), 'checkout-7 checked out and ready for review.');
    },
  );

  it(
    'Scenario: Given an idle shell, when review-targets arrives with non-string ids and ' +
      'replace false, then only string ids are kept and they replace the selection',
    async () => {
      const f = await bootShell(options);
      const contexts = f.events('threatlint:context');
      f.emit('threatlint:review-targets', { sessionIds: ['s2', 7, null, 's2'], replace: false });
      await f.flush();
      assert.deepEqual(plain(contexts.at(-1).targets.map(target => target.id)), ['s2']);
      assert.equal(f.node('workspace-label').textContent, 'orders-api');
    },
  );

  it(
    'Scenario: Given a booted shell, when asked arrives, then threatlint.asked is stored ' +
      'and the context is republished',
    async () => {
      const f = await bootShell();
      const contexts = f.events('threatlint:context');
      f.emit('threatlint:asked');
      assert.equal(f.entries.get('threatlint.asked'), '1');
      assert.equal(contexts.length, 1);
    },
  );

  it(
    'Scenario: Given loaded credentials, when credentials-loaded arrives, then the config and ' +
      'the saved ServiceNow settings are requested again',
    async () => {
      const f = await bootShell();
      const since = f.requests.length;
      f.emit('threatlint:credentials-loaded', { keys: ['OPENAI_API_KEY'] });
      await f.flush();
      assert.deepEqual(
        f
          .after(since)
          .slice(0, 2)
          .map(item => [item.method, item.url]),
        [
          ['GET', '/api/config'],
          ['GET', '/api/servicenow/settings'],
        ],
      );
    },
  );

  it(
    'Scenario: Given the web build, when choose-repository arrives as a document event, ' +
      'then the repository dialog opens',
    async () => {
      const f = await bootShell();
      f.emit('threatlint:choose-repository', { add: true });
      await f.flush();
      assert.equal(f.node('repository-dialog').open, true);
    },
  );

  it(
    'Scenario: Given the desktop build, when the menu sends its IPC choose-repository, then ' +
      'the native picker opens directly and no document event is dispatched',
    async () => {
      let picks = 0;
      let fromMenu;
      const desktop = {
        version: '1.0.0',
        selectRepository: async () => {
          picks += 1;
          return null;
        },
        onChooseRepository: callback => {
          fromMenu = callback;
        },
      };
      const f = await bootShell({ desktop });
      const events = f.events('threatlint:choose-repository');
      fromMenu();
      await f.flush();
      assert.equal(picks, 1);
      assert.deepEqual(events, []);
    },
  );
});

describe('Feature: the report reader hands findings to other views', () => {
  const session = { id: 's1', repoPath: '/repos/payments-api' };
  const finding = {
    id: 'F-1',
    title: 'SQL injection',
    severity: 'HIGH',
    disposition: 'OPEN',
    confidence: 'HIGH',
  };
  const report = { id: 'r3', sessionId: 's1', label: 'Code review', markdown: '# CR' };
  const route = request =>
    request.url === '/api/report/r3/json' ? reply({ ...report, findings: [finding] }) : undefined;

  async function openReport() {
    const f = await bootShell({ sessions: [session], lastSession: 's1', route });
    f.emit('threatlint:open-report', { previewUrl: '/api/report/r3/json' });
    await f.flush();
    return f;
  }

  it(
    'Scenario: Given an open report, when a ticket is created for a finding, then ' +
      'ticket-create carries the report, session and finding ids',
    async () => {
      const f = await openReport();
      const tickets = f.events('threatlint:ticket-create');
      buttonIn(f.node('report-findings'), 'Create tracker ticket…').click();
      assert.deepEqual(plain(tickets), [{ reportId: 'r3', sessionId: 's1', findingId: 'F-1' }]);
    },
  );

  it(
    'Scenario: Given an open report, when Ask how to fix is chosen, then the chat view opens ' +
      'and ask carries the finding context and the question',
    async () => {
      const f = await openReport();
      const asks = f.events('threatlint:ask');
      buttonIn(f.node('report-findings'), '✦ Ask how to fix this').click();
      assert.equal(f.replaced.at(-1), '#chat');
      assert.deepEqual(plain(asks), [
        {
          context: {
            type: 'finding',
            reportId: 'r3',
            findingId: 'F-1',
            label: 'F-1 · SQL injection',
          },
          question: 'How do I fix F-1 in this codebase? Show the change and a regression test.',
        },
      ]);
    },
  );

  it(
    'Scenario: Given a saved report, when its deletion is confirmed, then report-deleted ' +
      'carries only the report id',
    async () => {
      const saved = { ...report, id: 'r1', title: 'Code review', findings: [] };
      const f = await bootShell({
        sessions: [session],
        lastSession: 's1',
        reports: [saved],
        confirm: true,
      });
      const deleted = f.events('threatlint:report-deleted');
      buttonIn(f.node('report-list'), 'Delete…').click();
      await f.flush();
      assert.deepEqual(plain(deleted), [{ reportId: 'r1' }]);
    },
  );
});

describe('Feature: app.js classes built from server values, as they are today', () => {
  // The server parses a report's severities to CRITICAL, HIGH, MEDIUM, LOW, INFO or UNSPECIFIED
  // (web/lib/reports.cjs), but app.js puts whatever a saved report holds into the badge's class.
  const BADGES = {
    HIGH: 'severity-badge severity-HIGH',
    UNSPECIFIED: 'severity-badge severity-UNSPECIFIED',
    // Defect, pinned as it is today: app.js is held by the app split; the fix is listed.
    'LOW hidden': 'severity-badge severity-LOW hidden',
  };

  it(
    'Scenario: Given a report whose findings carry each severity of BADGES, when the reader ' +
      'lists them, then each badge has exactly the class the table holds',
    async () => {
      const severities = Object.keys(BADGES);
      const findings = severities.map((severity, index) => ({
        id: `F-${index}`,
        title: 'finding',
        severity,
        body: '',
      }));
      const report = { id: 'r3', label: 'Report', markdown: '', findings };
      const route = request => (request.url === '/api/report/r3/json' ? reply(report) : undefined);
      const f = await bootShell({ route });
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r3/json' });
      await f.flush();
      const badges = f.node('report-findings').querySelectorAll('.severity-badge');
      const classes = Object.fromEntries(badges.map(badge => [badge.textContent, badge.className]));
      assert.deepEqual(classes, BADGES);
    },
  );

  // finishRun gives every agent still running the run's final status, which the
  // pipeline_complete event names, and renderPipeline puts it into the item's class.
  const ITEMS = {
    error: 'pipeline-item error',
    // Defect, pinned as it is today: app.js is held by the app split; the fix is listed.
    'error hidden': 'pipeline-item error hidden',
  };

  for (const [status, expected] of Object.entries(ITEMS)) {
    it(`Scenario: Given the default pipeline with every agent started, when pipeline_complete arrives with status '${status}', then each pipeline item's class is '${expected}'`, async () => {
      const f = await bootShell();
      const socket = f.sockets[0];
      socket.open();
      const started = f.node('pipeline-list').querySelectorAll('li');
      assert.ok(started.length > 0, 'the default pipeline is listed');
      for (const item of started) {
        socket.receive({ type: 'agent_start', agentId: item.dataset.agentId, label: 'Agent' });
      }
      socket.receive({ type: 'pipeline_complete', status });
      const items = f.node('pipeline-list').querySelectorAll('li');
      assert.equal(items.length, started.length);
      for (const item of items) assert.equal(item.className, expected);
    });
  }
});
