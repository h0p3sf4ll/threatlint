'use strict';

// Characterization tests for the Management and Settings flows of web/public/management.js that
// the sibling suites leave unpinned: settings navigation, the document events, access effects,
// members, connections, tickets and import, the AVIT browser, sync and the inbox. Each runs the
// real script in the fake DOM against a profile transport that records every request.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  loadPublicScript,
  plain,
  response,
  settle,
} = require('./helpers/dom.cjs');

const ADMIN = { manageFindings: true, manageSettings: true, review: true, manageMembers: true };
const ANALYST = { review: true, manageFindings: true, manageSettings: false };
const VIEWER = { review: false, manageFindings: false, manageSettings: false };
const CATEGORIES = ['general', 'integrations', 'scanners', 'access', 'aws'];
const CREATED_BY_SCRIPT = ['management-source-role-notice', 'management-role-notice'];

async function until(predicate, turns = 60) {
  for (let turn = 0; turn < turns; turn++) {
    if (predicate()) return;
    await settle();
  }
  assert.fail('the expected state was never reached');
}

class FormAwareElement extends FakeElement {
  get elements() {
    return { namedItem: name => this.querySelector(`[name="${name}"]`) };
  }

  reset() {
    this.resets = (this.resets || 0) + 1;
  }
}

function child(document, parent, tag, attributes = {}, text) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  if (text !== undefined) element.textContent = text;
  parent.append(element);
  return element;
}

/** The Metrics AVIT filter form that management.js clones. */
function aggregateForm(document) {
  const form = document.register('avit-aggregate-form', 'form');
  const scm = child(document, child(document, form, 'label'), 'select', { name: 'scm' });
  child(document, scm, 'option', { value: 'github' }, 'GitHub');
  child(document, scm, 'option', { value: 'ado' }, 'Azure DevOps');
  for (const field of ['organization', 'project', 'repository', 'branch']) {
    child(document, child(document, form, 'label'), 'input', {
      name: field,
      id: `avit-${field}`,
      list: `avit-sg-${field}`,
    });
    child(document, form, 'datalist', { id: `avit-sg-${field}` });
  }
  child(document, child(document, form, 'label'), 'input', { name: 'state' });
  child(document, form, 'button', { type: 'submit' }, 'Load summary');
  child(document, form, 'p', { id: 'avit-aggregate-dirty' });
  child(document, form, 'button', { id: 'avit-aggregate-configure' });
  return form;
}

/**
 * The Management page as index.html builds it, with management.js loaded and waiting for the
 * profile. routes maps a URL to ({ body, requests, init }) => response; ready() releases the
 * profile and waits for the boot to finish.
 */
function page({
  access = { role: 'administrator', permissions: ADMIN },
  web = false,
  company = null,
  visible = false,
  routes = {},
  confirmAnswer = true,
} = {}) {
  const requests = [];
  const replaced = [];
  const confirms = [];
  const events = [];
  const listeners = new Map();
  const document = createDocument({ autoCreate: true, Element: FormAwareElement });
  // Elements the script creates itself are absent from index.html, so they are not handed out.
  const lookup = document.getElementById.bind(document);
  document.getElementById = id => {
    if (!CREATED_BY_SCRIPT.includes(id)) return lookup(id);
    document.autoCreate = false;
    try {
      return lookup(id);
    } finally {
      document.autoCreate = true;
    }
  };
  const addListener = document.addEventListener.bind(document);
  document.addEventListener = (name, listener, options) => {
    if (!listeners.has(name)) listeners.set(name, []);
    listeners.get(name).push(listener);
    return addListener(name, listener, options);
  };
  document.register('view-management').hidden = !visible;
  aggregateForm(document);
  const options = document.register('fixture-connection-options');
  options.className = 'management-connection-options';
  child(document, options, 'input', { id: 'management-connection-enabled', type: 'checkbox' });
  const sections = document.register('fixture-settings-sections');
  sections.className = 'settings-sections';
  child(document, sections, 'form', { id: 'settings-form' });
  child(document, sections, 'form', { id: 'settings-servicenow-form' });
  const sources = document.register('fixture-sources');
  child(document, sources, 'div', { id: 'scm-connection-entry' });
  const settings = document.register('fixture-settings');
  child(document, settings, 'div', { class: 'settings-layout' });
  const nav = document.register('fixture-settings-nav', 'nav');
  nav.className = 'settings-nav';
  for (const category of CATEGORIES) {
    child(document, nav, 'button', { 'data-settings-category': category }, category);
    child(document, document.body, 'section', { 'data-settings-panel': category });
  }
  child(document, document.body, 'button', { 'data-settings-category': 'billing' }, 'Billing');
  for (const name of ['toast', 'navigate', 'settings-open', 'source-activated']) {
    addListener(`threatlint:${name}`, event => events.push({ name, detail: plain(event.detail) }));
  }
  let ready;
  const transport = async (url, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : undefined;
    requests.push({ url, method: init.method || 'GET', body });
    const route = routes[url];
    if (route) return route({ body, requests, init });
    if (url === '/api/access') return response(access, access.status ? access : {});
    if (url === '/api/management/connections') return response({ connections: [], providers: [] });
    if (url === '/api/management/findings') return response({ findings: [] });
    if (url === '/api/management/issue-sources') return response({ sources: [], providers: [] });
    return response({});
  };
  const profile = {
    web,
    user: company ? { id: 'user-1', company } : null,
    ready: new Promise(resolve => {
      ready = resolve;
    }),
    fetch: transport,
    loginPath: () => (company ? `/c/${company.slug}/login` : '/login'),
  };
  const ask = message => {
    confirms.push(message);
    return confirmAnswer;
  };
  loadPublicScript('management.js', {
    document,
    window: { ThreatlintProfile: profile, confirm: ask },
    confirm: ask,
    fetch: () => {
      throw new Error('Unscoped transport must not be used');
    },
    location: { replace: target => replaced.push(target) },
    FormData: class {
      constructor(form) {
        this.entries = form
          .querySelectorAll('input, select')
          .map(input => [input.name, input.value]);
      }

      [Symbol.iterator]() {
        return this.entries[Symbol.iterator]();
      }
    },
    CustomEvent: DetailEvent,
    Event,
    URL,
    URLSearchParams,
    AbortController,
    setTimeout,
    clearTimeout,
    console,
  });
  const $ = id => document.getElementById(id);
  const panels = () =>
    document
      .querySelectorAll('[data-settings-panel]')
      .filter(panel => !panel.hidden)
      .map(panel => panel.dataset.settingsPanel);
  const since = count => requests.slice(count).map(request => request.url);
  const dispatch = (name, detail) => document.dispatchEvent(new DetailEvent(name, { detail }));
  const buttons = (id, label) =>
    $(id)
      .querySelectorAll('button')
      .filter(item => item.textContent === label);
  return {
    document,
    $,
    nav,
    requests,
    replaced,
    confirms,
    events,
    listeners,
    profile,
    panels,
    since,
    dispatch,
    buttons,
    ready: async () => {
      ready();
      await until(() => requests.some(request => request.url === '/api/access'));
      await settle(5);
    },
  };
}

/** A promise with its resolve function, to hold a response until the test releases it. */
function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

const connection = (id, kind = 'tracker', extra = {}) => ({
  id,
  name: `${id} name`,
  kind,
  provider: kind === 'scm' ? 'github' : 'jira',
  enabled: true,
  ...extra,
});

describe('Feature: settings sections pick one Settings category', () => {
  const cases = [
    ['aws', 'aws', []],
    ['integrations', 'integrations', ['/api/management/connections']],
    ['github', 'integrations', ['/api/management/connections']],
    ['access', 'access', ['/api/access']],
    ['servicenow', 'scanners', []],
    ['semgrep', 'scanners', []],
    ['ado', 'scanners', []],
    ['defectdojo', 'scanners', []],
    ['sonarqube', 'scanners', []],
    ['tracker-jira', 'scanners', []],
    ['tracker-anything', 'scanners', []],
    ['model', 'general', []],
    [undefined, 'general', []],
    [null, 'general', []],
    ['', 'general', []],
    ['constructor', 'general', []],
  ];

  it(
    'Scenario: Given each settings section, when settings-section arrives, then exactly its ' +
      'category panel shows, the nav marks it active and pressed, and only integrations and ' +
      'access load their data',
    async () => {
      const f = page();
      await f.ready();
      for (const [section, category, loads] of cases) {
        f.dispatch('threatlint:settings-section', { section });
        await settle(5);
        const label = String(section);
        assert.deepEqual(f.panels(), [category], label);
        const items = f.nav.querySelectorAll('[data-settings-category]');
        assert.deepEqual(
          items.filter(item => item.classList.contains('active')).map(item => item.textContent),
          [category],
          label,
        );
        assert.deepEqual(
          items.map(item => item.getAttribute('aria-pressed')),
          CATEGORIES.map(name => String(name === category)),
          label,
        );
        const before = f.requests.length;
        f.dispatch('threatlint:settings-section', { section });
        assert.deepEqual(f.since(before), loads, label);
        await settle(5);
      }
    },
  );

  it(
    'Scenario: Given the Settings nav, when a category button or one with an unknown value is ' +
      'clicked, then that category shows, and the unknown one shows general',
    async () => {
      const f = page();
      await f.ready();
      assert.deepEqual(f.panels(), ['general'], 'the boot shows general');
      f.nav.querySelectorAll('[data-settings-category="scanners"]')[0].click();
      assert.deepEqual(f.panels(), ['scanners']);
      f.document.querySelectorAll('[data-settings-category="billing"]')[0].click();
      assert.deepEqual(f.panels(), ['general']);
      const before = f.requests.length;
      f.nav.querySelectorAll('[data-settings-category="access"]')[0].click();
      assert.deepEqual(f.since(before), ['/api/access']);
      await settle(5);
    },
  );

  it(
    'Scenario: Given a settings section that is truthy but not a string, when the listener ' +
      'runs, then it throws a TypeError and the category stays as it was',
    async () => {
      const f = page();
      await f.ready();
      f.dispatch('threatlint:settings-section', { section: 'aws' });
      const [listener] = f.listeners.get('threatlint:settings-section');
      for (const section of [42, {}, ['aws']]) {
        // The script runs in its own realm, so its TypeError is matched by name.
        assert.throws(() => listener({ detail: { section } }), { name: 'TypeError' });
        assert.deepEqual(f.panels(), ['aws']);
      }
    },
  );
});

describe('Feature: the document events drive Management and Settings', () => {
  const ACCESS = { role: 'administrator', permissions: ADMIN };

  it(
    'Scenario: Given the Management view is shown, when the view event arrives, then it ' +
      'requests connections, findings, issue sources and access in that order, and renders ' +
      'connections and the inbox again only once all four have answered',
    async () => {
      const held = deferred();
      let hold = false;
      const findings = ['alpha', 'beta'].map(word => ({
        id: word,
        externalId: word.toUpperCase(),
        title: `${word} issue`,
        connectionId: 'jira-1',
        provider: 'jira',
        state: 'Open',
      }));
      const f = page({
        routes: {
          '/api/access': () =>
            hold ? held.promise.then(() => response(ACCESS)) : response(ACCESS),
          '/api/management/connections': () =>
            response({ connections: [connection('jira-1'), connection('gh-1', 'scm')] }),
          '/api/management/findings': () => response({ findings }),
        },
      });
      await f.ready();
      hold = true;
      const before = f.requests.length;
      f.dispatch('threatlint:view', { view: 'management' });
      assert.deepEqual(f.since(before), [
        '/api/management/connections',
        '/api/management/findings',
        '/api/management/issue-sources',
        '/api/access',
      ]);
      const cards = () => f.$('management-connections').querySelectorAll('article').length;
      const titles = () => f.$('management-findings').querySelectorAll('h3').length;
      await until(() => cards() === 2 && titles() === 2);
      f.$('management-connection-kind').value = 'scm';
      f.$('management-search').value = 'beta';
      await settle(5);
      assert.equal(cards(), 2, 'nothing renders again before access answers');
      assert.equal(titles(), 2);
      held.resolve();
      await until(() => cards() === 1);
      assert.equal(titles(), 1);
      assert.match(f.$('management-findings').textContent, /BETA · beta issue/);
    },
  );

  it(
    'Scenario: Given a chosen Settings category, when the settings view event arrives, then ' +
      'that category shows again and access is requested again; another view sends nothing',
    async () => {
      const f = page();
      await f.ready();
      f.nav.querySelectorAll('[data-settings-category="aws"]')[0].click();
      for (const panel of f.document.querySelectorAll('[data-settings-panel]'))
        panel.hidden = false;
      let before = f.requests.length;
      f.dispatch('threatlint:view', { view: 'settings' });
      assert.deepEqual(f.panels(), ['aws']);
      assert.deepEqual(f.since(before), ['/api/access']);
      await settle(5);
      before = f.requests.length;
      f.dispatch('threatlint:view', { view: 'workbench' });
      await settle(5);
      assert.deepEqual(f.since(before), []);
    },
  );

  const sessions = [
    { id: 's1', repoPath: '/work/one', reportCount: 1 },
    { id: 's2', repoPath: '/work/two', reportCount: 1 },
  ];
  const reports = [
    { id: 'r0', title: 'Zero', timestamp: 0, findings: [{ id: 'F-0', title: 'zero' }] },
    {
      id: 'r1',
      title: 'One',
      timestamp: 0,
      findings: [
        { id: 'F-0', title: 'first' },
        {
          id: 'F-1',
          title: 'second',
          severity: 'HIGH',
          disposition: 'TRUE POSITIVE',
          evidence: ['e1', 'e2', 'e3'],
        },
      ],
    },
  ];
  const ticketRoutes = () => ({
    '/api/management/connections': () =>
      response({ connections: [connection('jira-1', 'tracker', { isDefault: true })] }),
    '/api/sessions': () => response(sessions),
    '/api/session/s1/reports': () => response(reports),
    '/api/session/s2/reports': () => response(reports),
  });

  it(
    'Scenario: Given a finding handed over by ticket-create, when it arrives, then connections ' +
      'load first and the create dialog opens with its workspace, report and finding chosen',
    async () => {
      const f = page({ routes: ticketRoutes() });
      await f.ready();
      const before = f.requests.length;
      f.dispatch('threatlint:ticket-create', { reportId: 'r1', sessionId: 's2', findingId: 'F-1' });
      await until(() => f.$('management-ticket-finding').value === 'F-1');
      assert.deepEqual(f.since(before), [
        '/api/management/connections',
        '/api/sessions',
        '/api/session/s2/reports',
      ]);
      assert.equal(f.$('management-ticket-dialog').open, true);
      assert.equal(f.$('management-ticket-title').textContent, 'Create a ticket');
      assert.equal(f.$('management-ticket-tracker').value, 'jira-1');
      assert.equal(f.$('management-ticket-workspace').value, 's2');
      assert.equal(f.$('management-ticket-report').value, 'r1');
      assert.equal(f.$('management-ticket-preview').textContent, 'HIGH · TRUE POSITIVE · e1 · e2');
    },
  );

  it(
    'Scenario: Given a context event naming a workspace, when a ticket is created from the ' +
      'inbox, then that workspace is chosen, and after a context without a session the first is',
    async () => {
      const f = page({ routes: ticketRoutes() });
      await f.ready();
      f.dispatch('threatlint:context', { session: { id: 's2' } });
      f.$('management-create').click();
      await until(() => f.$('management-ticket-finding').children.length > 0);
      assert.equal(f.$('management-ticket-workspace').value, 's2');
      f.dispatch('threatlint:context', { session: null });
      f.$('management-create').click();
      await until(() => f.$('management-ticket-finding').children.length > 0);
      assert.equal(f.$('management-ticket-workspace').value, 's1');
    },
  );
});

describe('Feature: access shapes the Sources entry, the role notices and the pull controls', () => {
  const REVIEW_NOTICE =
    'You can choose your review model. Ask an administrator to change shared integrations or ' +
    'saved service credentials.';
  const VIEWER_NOTICE =
    'Viewer access can read these settings. Ask an administrator to change organization ' +
    'configuration.';
  const SOURCE_NOTICE =
    'Viewer access allows reading saved findings and reports. Ask an administrator to enable ' +
    'reviews or source access.';
  const roles = [
    ['administrator', ADMIN, REVIEW_NOTICE],
    ['analyst', ANALYST, REVIEW_NOTICE],
    ['viewer', VIEWER, VIEWER_NOTICE],
  ];

  for (const [role, permissions, text] of roles) {
    it(
      `Scenario: Given an ${role}, when access loads, then the Sources entry, the source and ` +
        'role notices, the role label, the viewer class and the pull controls follow the ' +
        'permissions, and each notice is inserted once',
      async () => {
        const f = page({ access: { role, permissions } });
        await f.ready();
        const entry = f.$('scm-connection-entry');
        assert.equal(entry.inert, !permissions.review);
        const source = f.$('management-source-role-notice');
        assert.equal(entry.previousElementSibling, source);
        assert.equal(source.className, 'management-role-notice');
        assert.equal(source.hidden, permissions.review);
        assert.equal(source.textContent, SOURCE_NOTICE);
        const notice = f.$('management-role-notice');
        const layout = f.document.querySelector('.settings-layout');
        assert.equal(layout.previousElementSibling, notice);
        assert.equal(notice.hidden, permissions.manageSettings);
        assert.equal(notice.textContent, text);
        assert.equal(f.$('management-current-role').textContent, role);
        assert.equal(f.document.body.classList.contains('management-viewer'), !permissions.review);
        assert.equal(f.$('management-pull-state').disabled, !permissions.manageFindings);
        assert.equal(f.$('management-pull-refresh').disabled, false);
        f.dispatch('threatlint:view', { view: 'settings' });
        await settle(5);
        for (const id of ['management-source-role-notice', 'management-role-notice']) {
          const copies = f.document
            .querySelectorAll('.management-role-notice')
            .filter(item => item.id === id);
          assert.equal(copies.length, 1, id);
        }
      },
    );
  }

  it(
    'Scenario: Given a company workspace and a personal one, when access loads, then the ' +
      'scope texts name the company or the personal workspace',
    async () => {
      const company = page({ company: { name: 'Acme', slug: 'acme' } });
      await company.ready();
      assert.equal(
        company.$('management-scope').textContent,
        'Shared with Acme. Administrators manage connections; analysts can work with findings.',
      );
      assert.equal(
        company.$('management-access-scope').textContent,
        'Roles apply within Acme. Access is enforced by the server.',
      );
      const personal = page();
      await personal.ready();
      assert.equal(
        personal.$('management-scope').textContent,
        'Connections are saved in your workspace. Add separate named connections for each team ' +
          'or account.',
      );
      assert.equal(
        personal.$('management-access-scope').textContent,
        'This is your personal workspace. You have administrator access.',
      );
    },
  );
});
