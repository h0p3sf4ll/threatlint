'use strict';

// Characterization tests for the Management and Settings flows of web/public/management*.js that
// the sibling suites leave unpinned: settings navigation, the document events, access effects,
// members, connections, tickets and import, the AVIT browser, sync and the inbox. Each runs the
// real script in the fake DOM against a profile transport that records every request.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  plain,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { loadManagementPage } = require('./helpers/management.cjs');

const ADMIN = { manageFindings: true, manageSettings: true, review: true, manageMembers: true };
const ANALYST = { review: true, manageFindings: true, manageSettings: false };
const VIEWER = { review: false, manageFindings: false, manageSettings: false };
const CATEGORIES = ['general', 'integrations', 'access'];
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
  timers = { setTimeout, clearTimeout },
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
  for (const name of [
    'toast',
    'navigate',
    'settings-open',
    'source-activated',
    'integration-connected',
  ]) {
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
  loadManagementPage({
    document,
    window: { ThreatlintProfile: profile, confirm: ask },
    confirm: ask,
    fetch: () => {
      throw new Error('Unscoped transport must not be used');
    },
    location: { replace: target => replaced.push(target) },
    FormData: class {
      constructor(form) {
        this.entries = [...form.querySelectorAll('input, select')].map(input => [
          input.name,
          input.value,
        ]);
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
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    console,
  });
  const $ = id => document.getElementById(id);
  const panels = () =>
    [...document.querySelectorAll('[data-settings-panel]')]
      .filter(panel => !panel.hidden)
      .map(panel => panel.dataset.settingsPanel);
  const since = count => requests.slice(count).map(request => request.url);
  const dispatch = (name, detail) => document.dispatchEvent(new DetailEvent(name, { detail }));
  const buttons = (id, label) =>
    [...$(id).querySelectorAll('button')].filter(item => item.textContent === label);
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
  const connections = ['/api/management/connections'];
  // The aws and scanners pages, and every section of an integration they or the tracker cards
  // held, now open Integrations.
  const cases = [
    ['aws', 'integrations', connections],
    ['scanners', 'integrations', connections],
    ['integrations', 'integrations', connections],
    ['github', 'integrations', connections],
    ['github-app', 'integrations', connections],
    ['access', 'access', ['/api/access']],
    ['servicenow', 'integrations', connections],
    ['semgrep', 'integrations', connections],
    ['ado', 'integrations', connections],
    ['defectdojo', 'integrations', connections],
    ['sonarqube', 'integrations', connections],
    ['jira', 'integrations', connections],
    ['azure-devops', 'integrations', connections],
    ['tracker-jira', 'integrations', connections],
    ['tracker-anything', 'integrations', connections],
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
        const items = [...f.nav.querySelectorAll('[data-settings-category]')];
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
      f.nav.querySelectorAll('[data-settings-category="integrations"]')[0].click();
      assert.deepEqual(f.panels(), ['integrations']);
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
      f.dispatch('threatlint:settings-section', { section: 'access' });
      const [listener] = f.listeners.get('threatlint:settings-section');
      for (const section of [42, {}, ['access']]) {
        // The script runs in its own realm, so its TypeError is matched by name.
        assert.throws(() => listener({ detail: { section } }), { name: 'TypeError' });
        assert.deepEqual(f.panels(), ['access']);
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
      f.$('management-search').value = 'beta';
      await settle(5);
      assert.equal(titles(), 2, 'nothing renders again before access answers');
      held.resolve();
      await until(() => titles() === 1);
      assert.equal(cards(), 2);
      assert.match(f.$('management-findings').textContent, /BETA · beta issue/);
    },
  );

  it(
    'Scenario: Given a chosen Settings category, when the settings view event arrives, then ' +
      'that category shows again and access is requested again; another view sends nothing',
    async () => {
      const f = page();
      await f.ready();
      f.nav.querySelectorAll('[data-settings-category="integrations"]')[0].click();
      await settle(5);
      for (const panel of f.document.querySelectorAll('[data-settings-panel]'))
        panel.hidden = false;
      let before = f.requests.length;
      f.dispatch('threatlint:view', { view: 'settings' });
      assert.deepEqual(f.panels(), ['integrations']);
      assert.deepEqual(f.since(before), ['/api/management/connections', '/api/access']);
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
    'Scenario: Given findings handed over by ticket-push, when they are pushed, then the reader ' +
      'selection is preselected, each finding is posted on its own to the create route with its ' +
      'result shown, and a second push of every finding stops at the first 403 or 429',
    async () => {
      let refuse = null;
      const f = page({
        routes: {
          ...ticketRoutes(),
          '/api/management/findings/create': ({ body }) =>
            refuse
              ? response({ error: refuse.error }, { status: refuse.status })
              : body.findingId === 'F-0'
                ? response({ finding: { externalId: 'SEC-1' }, existing: true })
                : response({ finding: { externalId: 'SEC-2' } }),
        },
      });
      await f.ready();
      const toasts = () => f.events.filter(event => event.name === 'toast');
      const rows = () => {
        const preview = f.$('management-ticket-preview');
        return [...preview.querySelectorAll('input')].map((input, index) => [
          input.value,
          input.checked,
          preview.querySelectorAll('span.subtle')[index].textContent,
        ]);
      };
      const push = async findingIds => {
        f.dispatch('threatlint:ticket-push', { reportId: 'r1', sessionId: 's2', findingIds });
        await until(() => rows().length === 2 && rows().every(row => row[2] === ''));
      };
      const submit = () =>
        f.$('management-ticket-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await push(['F-1']);
      assert.equal(f.$('management-ticket-title').textContent, 'Push findings to a tracker');
      assert.equal(f.$('management-ticket-submit').textContent, 'Push findings');
      assert.equal(f.$('management-ticket-finding').hidden, true);
      assert.equal(f.$('management-ticket-finding').required, false);
      assert.equal(f.$('management-ticket-tracker').value, 'jira-1');
      assert.deepEqual(rows(), [
        ['F-0', false, ''],
        ['F-1', true, ''],
      ]);
      f.$('management-ticket-preview').querySelectorAll('input')[0].checked = true;
      let before = f.requests.length;
      submit();
      await until(() => toasts().length === 1);
      assert.deepEqual(
        f.requests.slice(before, before + 2).map(request => [request.url, plain(request.body)]),
        ['F-0', 'F-1'].map(findingId => [
          '/api/management/findings/create',
          { reportId: 'r1', findingId, connectionId: 'jira-1' },
        ]),
      );
      assert.deepEqual(rows(), [
        ['F-0', false, ' · already pushed as SEC-1'],
        ['F-1', false, ' · created as SEC-2'],
      ]);
      assert.equal(
        f.$('management-ticket-note').textContent,
        '1 created · 1 already pushed · 0 failed',
      );
      for (const [status, error, advice] of [
        [403, 'Permission denied.', 'Check the tracker token and your role'],
        [429, 'Rate limited.', 'Wait for the rate limit to reset'],
      ]) {
        refuse = { status, error };
        f.$('management-ticket-error').textContent = '';
        await push([]);
        assert.deepEqual(
          rows().map(row => row[1]),
          [true, true],
        );
        before = f.requests.length;
        submit();
        await until(() => f.$('management-ticket-error').textContent.startsWith('Pushing stopped'));
        assert.ok(f.$('management-ticket-error').textContent.includes(advice), status);
        assert.deepEqual(
          f.since(before).filter(url => url === '/api/management/findings/create'),
          ['/api/management/findings/create'],
        );
        assert.deepEqual(
          rows().map(row => row[2]),
          [` · failed: ${error}`, ' · not pushed'],
        );
      }
      assert.equal(toasts().length, 1);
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
    'You can choose your own preferences. Ask an administrator to change the rest of these settings.';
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
      `Scenario: Given ${role === 'viewer' ? 'a' : 'an'} ${role}, when access loads, then the Sources entry, the source and ` +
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
          const copies = [...f.document.querySelectorAll('.management-role-notice')].filter(
            item => item.id === id,
          );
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

describe('Feature: organization members are listed, changed, removed and invited', () => {
  const ACME = { name: 'Acme', slug: 'acme' };
  const ROLES = ['administrator', 'analyst', 'viewer'];
  const bob = { subject: 'auth0|bob', displayName: 'Bob', email: 'bob@acme.test', role: 'analyst' };
  const carol = { userId: 'u-2', email: 'carol@acme.test', role: 'viewer', blocked: true };
  const access = (members = [bob, carol]) => ({
    role: 'administrator',
    permissions: ADMIN,
    members,
    roles: ROLES,
  });
  const rows = f => [...f.$('management-members').querySelectorAll('.management-member')];
  const toasts = f => f.events.filter(event => event.name === 'toast').map(event => event.detail);

  it(
    'Scenario: Given a personal workspace or a member without manageMembers, when access ' +
      'loads, then only a note is shown',
    async () => {
      const personal = page({ access: access() });
      await personal.ready();
      assert.equal(personal.$('management-members').children.length, 0);
      assert.equal(
        personal.$('management-members-note').textContent,
        'Your personal workspace belongs to you. Use Workspaces to open an organization.',
      );
      const analyst = page({
        company: ACME,
        access: { ...access(), role: 'analyst', permissions: ANALYST },
      });
      await analyst.ready();
      assert.equal(analyst.$('management-members').children.length, 0);
      assert.equal(
        analyst.$('management-members-note').textContent,
        'Ask an administrator to change organization access.',
      );
    },
  );

  it(
    'Scenario: Given an active and a blocked member, when the list renders, then each shows ' +
      'its name, role choice and actions, and the blocked one offers Restore access with a note',
    async () => {
      const nameless = [
        { subject: 'auth0|dan', role: 'viewer' },
        { userId: 'u-4', role: 'viewer' },
      ];
      const f = page({ company: ACME, access: access([bob, carol, ...nameless]) });
      await f.ready();
      assert.match(f.$('management-members-note').textContent, /^All organization members/);
      assert.equal(f.$('management-members').children[0].textContent, 'Organization members (4)');
      const [active, blocked, ...others] = rows(f);
      assert.deepEqual(
        others.map(row => row.querySelector('select').getAttribute('aria-label')),
        ['Role for auth0|dan', 'Role for u-4'],
      );
      assert.deepEqual(
        [...active.querySelectorAll('button')].map(item => item.textContent),
        ['Save role', 'Remove access'],
      );
      assert.equal(active.querySelector('select').getAttribute('aria-label'), 'Role for Bob');
      assert.equal(active.querySelector('select').value, 'analyst');
      assert.deepEqual(
        active.querySelector('select').children.map(item => item.value),
        ROLES,
      );
      assert.deepEqual(
        [...blocked.querySelectorAll('button')].map(item => item.textContent),
        ['Restore access'],
      );
      assert.match(blocked.textContent, /Access removed\. Restore access explicitly/);
      assert.equal(
        blocked.querySelector('select').getAttribute('aria-label'),
        'Role for carol@acme.test',
      );
    },
  );

  it(
    'Scenario: Given a member with a subject and one with a user id, when each role is saved, ' +
      'then the post names the subject or the user id, access reloads and a success toast is sent',
    async () => {
      const f = page({
        company: ACME,
        access: access(),
        routes: { '/api/access/members': () => response({ ok: true }) },
      });
      await f.ready();
      const [active] = rows(f);
      active.querySelector('select').value = 'viewer';
      let before = f.requests.length;
      active.querySelectorAll('button')[0].click();
      await until(() => toasts(f).length === 1);
      assert.deepEqual(
        plain(f.requests.slice(before).map(({ url, method, body }) => ({ url, method, body }))),
        [
          {
            url: '/api/access/members',
            method: 'POST',
            body: { subject: 'auth0|bob', role: 'viewer' },
          },
          { url: '/api/access', method: 'GET' },
          { url: '/api/access/invitations', method: 'GET' },
        ],
      );
      assert.deepEqual(toasts(f), [{ message: 'Member role updated.', error: false }]);
      before = f.requests.length;
      rows(f)[1].querySelectorAll('button')[0].click();
      await until(() => toasts(f).length === 2);
      assert.deepEqual(plain(f.requests[before].body), { userId: 'u-2', role: 'viewer' });
    },
  );

  it(
    'Scenario: Given a removal that succeeds and one that fails, when each is confirmed, then ' +
      'the success reloads access with a toast and the failure shows its message and re-enables ' +
      'the button',
    async () => {
      let refuse = false;
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          '/api/access/members/auth0%7Cbob': () =>
            refuse ? response({ error: 'Last administrator.' }, { status: 409 }) : response({}),
        },
      });
      await f.ready();
      let before = f.requests.length;
      f.buttons('management-members', 'Remove access')[0].click();
      await until(() => toasts(f).length === 1);
      assert.deepEqual(f.since(before), [
        '/api/access/members/auth0%7Cbob',
        '/api/access',
        '/api/access/invitations',
      ]);
      assert.deepEqual(toasts(f), [{ message: 'Organization access removed.', error: false }]);
      refuse = true;
      before = f.requests.length;
      const remove = f.buttons('management-members', 'Remove access')[0];
      remove.click();
      await until(() => f.$('management-access-error').textContent === 'Last administrator.');
      assert.deepEqual(f.since(before), ['/api/access/members/auth0%7Cbob']);
      assert.equal(remove.disabled, false);
      assert.equal(toasts(f).length, 1);
    },
  );

  const HELP =
    "We'll email an invitation from support@threatlint.dev. They can join with GitHub, Apple or " +
    "your single sign-on. If the account they use has a different email address, you'll be " +
    'asked to approve it.';
  const EXPIRES = '2026-12-25T14:00:00.000Z';
  const dana = {
    id: '11111111-1111-4111-8111-111111111111',
    email: 'dana@acme.test',
    role: 'viewer',
    status: 'pending',
    expiresAt: EXPIRES,
  };
  const erin = {
    id: '22222222-2222-4222-8222-222222222222',
    email: 'erin@acme.test',
    role: 'analyst',
    status: 'awaiting_approval',
    expiresAt: EXPIRES,
    claimedBy: {
      subject: 'github|42',
      provider: 'github',
      displayName: 'Erin',
      email: 'erin@home.test',
      emailVerified: false,
    },
  };
  const LIST = '/api/access/invitations';
  const path = (item, action = '') => `${LIST}/${item.id}${action}`;
  function inviteForm(f) {
    const form = f.$('management-members').querySelector('.management-invite-member');
    const [email] = [...form.querySelectorAll('input')];
    const [role] = [...form.querySelectorAll('select')];
    const [send] = [...form.querySelectorAll('button')];
    return { form, email, role, send };
  }
  const pendingRows = f => [
    ...f.$('management-members').querySelectorAll('.management-invitation'),
  ];
  const pendingNote = f =>
    f.$('management-members').querySelector('.management-invitations').querySelectorAll('p')[0];
  const labels = row => [...row.querySelectorAll('button')].map(item => item.textContent);
  const lines = row => [...row.querySelectorAll('span')].map(item => item.textContent);

  it(
    'Scenario: Given an administrator of a company, when access loads, then the invite form ' +
      'shows its help text and defaults to viewer, and the pending list loads after the members',
    async () => {
      const f = page({ company: ACME, access: access() });
      await f.ready();
      await until(() => pendingNote(f).textContent === 'No pending invitations.');
      const form = inviteForm(f);
      assert.equal(form.form.getAttribute('aria-label'), 'Invite a member');
      assert.equal(form.form.querySelector('h3').textContent, 'Invite a member');
      assert.equal(form.form.querySelector('p').textContent, HELP);
      assert.equal(form.form.querySelector('label').textContent, 'Email address');
      assert.equal(form.email.type, 'email');
      assert.equal(form.role.value, 'viewer');
      assert.deepEqual(
        form.role.children.map(item => item.value),
        ROLES,
      );
      assert.equal(form.send.textContent, 'Send invitation');
      assert.equal(
        f.$('management-members').querySelector('.management-invitations h3').textContent,
        'Pending invitations',
      );
      assert.deepEqual(
        f.requests.map(request => request.url).filter(url => url.startsWith('/api/access')),
        ['/api/access', LIST],
      );
      assert.equal(
        f.requests.some(request => request.url.startsWith('/api/access/candidates')),
        false,
        'no account lookup remains',
      );
    },
  );

  it(
    'Scenario: Given an email and a role, when the invitation is sent, then the post carries ' +
      'the trimmed email and the role, a toast names the email, the field clears and the ' +
      'pending list reloads',
    async () => {
      let sent = false;
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          [LIST]: ({ init }) => {
            if (init.method === 'POST') {
              sent = true;
              return response({ invitation: dana }, { status: 201 });
            }
            return response({ invitations: sent ? [dana] : [] });
          },
        },
      });
      await f.ready();
      const form = inviteForm(f);
      form.email.value = ' dana@acme.test ';
      form.role.value = 'analyst';
      const before = f.requests.length;
      form.form.dispatchEvent(new Event('submit', { cancelable: true }));
      await until(() => toasts(f).length === 1);
      await until(() => pendingRows(f).length === 1);
      assert.deepEqual(
        plain(f.requests.slice(before).map(({ url, method, body }) => ({ url, method, body }))),
        [
          { url: LIST, method: 'POST', body: { email: 'dana@acme.test', role: 'analyst' } },
          { url: LIST, method: 'GET' },
        ],
      );
      assert.deepEqual(toasts(f), [
        { message: 'Invitation sent to dana@acme.test.', error: false },
      ]);
      assert.equal(form.email.value, '');
      assert.equal(form.send.disabled, false);
      assert.equal(pendingNote(f).textContent, '');
    },
  );

  it(
    'Scenario: Given an invitation the server refuses, when it is sent, then its message is ' +
      'shown, the email stays and Send is enabled again',
    async () => {
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          [LIST]: ({ init }) =>
            init.method === 'POST'
              ? response(
                  { error: 'An invitation to this email address is already pending.' },
                  { status: 409 },
                )
              : response({ invitations: [] }),
        },
      });
      await f.ready();
      const form = inviteForm(f);
      form.email.value = 'dana@acme.test';
      form.send.click();
      await until(() => f.$('management-access-error').textContent !== '');
      assert.equal(
        f.$('management-access-error').textContent,
        'An invitation to this email address is already pending.',
      );
      assert.equal(form.email.value, 'dana@acme.test');
      assert.equal(form.send.disabled, false);
      assert.deepEqual(toasts(f), []);
    },
  );

  it(
    'Scenario: Given a pending invitation and one awaiting approval, when the list renders, ' +
      'then the pending one offers Resend and Revoke and the other names the account that ' +
      'opened the link and offers Approve and Decline',
    async () => {
      const f = page({
        company: ACME,
        access: access(),
        routes: { [LIST]: () => response({ invitations: [dana, erin] }) },
      });
      await f.ready();
      await until(() => pendingRows(f).length === 2);
      const [pending, held] = pendingRows(f);
      const expires = `Expires ${new Date(EXPIRES).toLocaleDateString()}`;
      assert.equal(pending.querySelector('strong').textContent, 'dana@acme.test');
      assert.deepEqual(lines(pending), [`viewer · ${expires}`, 'Waiting for them to accept.']);
      assert.deepEqual(labels(pending), ['Resend', 'Revoke']);
      assert.equal(held.querySelector('strong').textContent, 'erin@acme.test');
      assert.deepEqual(lines(held), [
        `analyst · ${expires}`,
        'Accepted by GitHub account erin@home.test (Erin)',
        'This email address is not verified.',
      ]);
      assert.deepEqual(labels(held), ['Approve', 'Decline']);
      assert.equal(rows(f).length, 2, 'invitation rows are not counted as members');
    },
  );

  it(
    'Scenario: Given claims without an email, by single sign-on, with a verified email or by a ' +
      'removed account, when they render, then the account line says no email or SSO, only an ' +
      'unverified email is flagged and a removed account says approval restores it',
    async () => {
      const claim = (id, claimedBy) => ({
        ...erin,
        id: `3333333${id}-3333-4333-8333-333333333333`,
        claimedBy: { subject: `x|${id}`, ...claimedBy },
      });
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          [LIST]: () =>
            response({
              invitations: [
                claim(1, { provider: 'apple', emailVerified: false }),
                claim(2, { provider: 'samlp', email: 'erin@acme.test', emailVerified: true }),
                claim(3, {
                  provider: 'google-oauth2',
                  email: 'erin@acme.test',
                  emailVerified: true,
                }),
                claim(4, {
                  provider: 'github',
                  email: 'erin@acme.test',
                  emailVerified: true,
                  previouslyRemoved: true,
                }),
              ],
            }),
        },
      });
      await f.ready();
      await until(() => pendingRows(f).length === 4);
      const [none, sso, retired, removed] = pendingRows(f);
      assert.deepEqual(lines(none).slice(1), ['Accepted by Apple account no email']);
      assert.deepEqual(lines(sso).slice(1), ['Accepted by SSO account erin@acme.test']);
      // Google sign-in was removed, so a google-oauth2 claim is not named as Google.
      assert.deepEqual(lines(retired).slice(1), ['Accepted by SSO account erin@acme.test']);
      assert.deepEqual(lines(removed).slice(1), [
        'Accepted by GitHub account erin@acme.test',
        'This account was removed before. Approving it restores its access.',
      ]);
    },
  );

  it(
    'Scenario: Given a pending invitation, when it is resent and then revoked, then each ' +
      'calls its route, sends its toast and reloads the list, and Revoke asks first',
    async () => {
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          [LIST]: () => response({ invitations: [dana] }),
          [path(dana, '/resend')]: () => response({ invitation: dana }),
          [path(dana)]: () => response({ invitation: { ...dana, status: 'revoked' } }),
        },
      });
      await f.ready();
      await until(() => pendingRows(f).length === 1);
      let before = f.requests.length;
      f.buttons('management-members', 'Resend')[0].click();
      await until(() => toasts(f).length === 1);
      await settle(5);
      assert.deepEqual(
        plain(f.requests.slice(before).map(({ url, method }) => ({ url, method }))),
        [
          { url: path(dana, '/resend'), method: 'POST' },
          { url: LIST, method: 'GET' },
        ],
      );
      assert.deepEqual(toasts(f), [
        { message: 'Invitation sent again to dana@acme.test.', error: false },
      ]);
      before = f.requests.length;
      f.buttons('management-members', 'Revoke')[0].click();
      await until(() => toasts(f).length === 2);
      await settle(5);
      assert.deepEqual(f.confirms, [
        'Revoke the invitation to dana@acme.test? The link in their email will stop working.',
      ]);
      assert.deepEqual(
        plain(f.requests.slice(before).map(({ url, method }) => ({ url, method }))),
        [
          { url: path(dana), method: 'DELETE' },
          { url: LIST, method: 'GET' },
        ],
      );
      assert.equal(toasts(f)[1].message, 'Invitation revoked.');
    },
  );

  it(
    'Scenario: Given Revoke and Decline are not confirmed, when they are pressed, then nothing ' +
      'is sent',
    async () => {
      const f = page({
        company: ACME,
        access: access(),
        confirmAnswer: false,
        routes: { [LIST]: () => response({ invitations: [dana, erin] }) },
      });
      await f.ready();
      await until(() => pendingRows(f).length === 2);
      const before = f.requests.length;
      f.buttons('management-members', 'Revoke')[0].click();
      f.buttons('management-members', 'Decline')[0].click();
      await settle(5);
      assert.equal(f.confirms.length, 2);
      assert.deepEqual(f.since(before), []);
    },
  );

  it(
    'Scenario: Given an invitation awaiting approval, when it is approved, then the post names ' +
      'the account shown, access and the list reload and a toast confirms it',
    async () => {
      let approved = false;
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          [LIST]: () => response({ invitations: approved ? [] : [erin] }),
          [path(erin, '/approve')]: () => {
            approved = true;
            return response({ invitation: { ...erin, status: 'accepted' } });
          },
        },
      });
      await f.ready();
      await until(() => pendingRows(f).length === 1);
      const before = f.requests.length;
      f.buttons('management-members', 'Approve')[0].click();
      await until(() => toasts(f).length === 1);
      await until(() => pendingNote(f).textContent === 'No pending invitations.');
      assert.deepEqual(
        plain(f.requests.slice(before).map(({ url, method, body }) => ({ url, method, body }))),
        [
          { url: path(erin, '/approve'), method: 'POST', body: { subject: 'github|42' } },
          { url: '/api/access', method: 'GET' },
          { url: LIST, method: 'GET' },
        ],
      );
      assert.deepEqual(f.confirms, []);
      assert.deepEqual(toasts(f), [
        { message: 'Account approved. It has joined this organization.', error: false },
      ]);
    },
  );

  it(
    'Scenario: Given an invitation awaiting approval, when it is declined and when an approval ' +
      'is refused, then decline asks first and names the account, and a refusal shows its ' +
      'message and re-enables Approve',
    async () => {
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          [LIST]: () => response({ invitations: [erin] }),
          [path(erin, '/approve')]: () =>
            response(
              { error: 'The account waiting for approval changed. Reload and check it again.' },
              { status: 409 },
            ),
          [path(erin, '/decline')]: () => response({ invitation: { ...erin, status: 'declined' } }),
        },
      });
      await f.ready();
      await until(() => pendingRows(f).length === 1);
      const approve = f.buttons('management-members', 'Approve')[0];
      approve.click();
      await until(() => f.$('management-access-error').textContent !== '');
      assert.equal(
        f.$('management-access-error').textContent,
        'The account waiting for approval changed. Reload and check it again.',
      );
      assert.equal(approve.disabled, false);
      const before = f.requests.length;
      f.buttons('management-members', 'Decline')[0].click();
      await until(() => toasts(f).length === 1);
      await settle(5);
      assert.deepEqual(f.confirms, [
        "Decline this account for erin@acme.test? The invitation will stop working and they won't get access.",
      ]);
      assert.deepEqual(
        plain(f.requests.slice(before).map(({ url, method, body }) => ({ url, method, body }))),
        [
          { url: path(erin, '/decline'), method: 'POST', body: { subject: 'github|42' } },
          { url: LIST, method: 'GET' },
        ],
      );
      assert.deepEqual(toasts(f), [{ message: 'Invitation declined.', error: false }]);
    },
  );

  it(
    'Scenario: Given a pending list still loading when an invitation is sent, when the ' +
      'earlier answer arrives last, then it is ignored and the newer list stays',
    async () => {
      const held = deferred();
      let calls = 0;
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          [LIST]: ({ init }) => {
            if (init.method === 'POST') return response({ invitation: erin }, { status: 201 });
            calls++;
            return calls === 1
              ? held.promise.then(() => response({ invitations: [dana] }))
              : response({ invitations: [erin] });
          },
        },
      });
      await f.ready();
      const form = inviteForm(f);
      form.email.value = 'erin@acme.test';
      form.send.click();
      await until(() => pendingRows(f).length === 1);
      held.resolve();
      await settle(10);
      assert.equal(calls, 2);
      assert.equal(pendingRows(f).length, 1);
      assert.equal(pendingRows(f)[0].querySelector('strong').textContent, 'erin@acme.test');
    },
  );

  it(
    'Scenario: Given the pending list cannot load, when access loads, then its error is shown ' +
      'and no invitation rows appear',
    async () => {
      const f = page({
        company: ACME,
        access: access(),
        routes: {
          [LIST]: () => response({ error: 'Invitations are unavailable.' }, { status: 503 }),
        },
      });
      await f.ready();
      await until(() => f.$('management-access-error').textContent !== '');
      assert.equal(f.$('management-access-error').textContent, 'Invitations are unavailable.');
      assert.equal(pendingNote(f).textContent, '');
      assert.equal(pendingRows(f).length, 0);
    },
  );
});

describe('Feature: Integrations rows connect, and saved connections are activated, tested and edited', () => {
  const tracker = connection('jira-1', 'tracker', { baseUrl: 'https://jira.example' });
  const scm = connection('gh-1', 'scm');
  const disabled = connection('gh-2', 'scm', { enabled: false });
  const toasts = f => f.events.filter(event => event.name === 'toast').map(event => event.detail);

  async function integrations(options = {}, extraRoutes = {}) {
    const list = options.connections || [tracker, scm, disabled];
    const f = page({
      ...options,
      routes: {
        '/api/management/connections': ({ init }) =>
          init.method === 'POST' ? response({ ok: true }) : response({ connections: list }),
        ...extraRoutes,
      },
    });
    await f.ready();
    f.dispatch('threatlint:settings-section', { section: 'integrations' });
    await until(() => f.$('management-connections').children.length > 0);
    const card = id =>
      [...f.$('management-connections').querySelectorAll('article')].find(
        item => item.querySelector('strong').textContent === `${id} name`,
      );
    const action = (id, label) =>
      [...card(id).querySelectorAll('button')].find(item => item.textContent === label);
    return { f, card, action };
  }

  it(
    'Scenario: Given an enabled source-control connection, when Use in Connect source succeeds, ' +
      'then it posts activate, shows Sources, announces the live connection and toasts; a ' +
      'disabled one cannot be used',
    async () => {
      const { f, action } = await integrations(
        {},
        {
          '/api/management/connections/gh-1/activate': () =>
            response({ connection: { id: 'live-1' } }),
        },
      );
      assert.equal(action('gh-2', 'Use in Connect source').disabled, true);
      assert.equal(action('jira-1', 'Use in Connect source'), undefined);
      const use = action('gh-1', 'Use in Connect source');
      assert.equal(use.disabled, false);
      const before = f.requests.length;
      use.click();
      await until(() => toasts(f).length === 1);
      assert.deepEqual(plain(f.requests[before]), {
        url: '/api/management/connections/gh-1/activate',
        method: 'POST',
        body: {},
      });
      assert.deepEqual(f.events, [
        { name: 'navigate', detail: { view: 'sources' } },
        { name: 'source-activated', detail: { connectionId: 'live-1' } },
        {
          name: 'toast',
          detail: { message: 'gh-1 name is ready in Connect source.', error: false },
        },
      ]);
      assert.equal(use.disabled, false);
    },
  );

  it(
    'Scenario: Given a viewer or a failing activation, when the connections render or the ' +
      'activation fails, then a viewer cannot use it and a failure toasts the error only',
    async () => {
      const viewer = await integrations({ access: { role: 'viewer', permissions: VIEWER } });
      assert.equal(viewer.action('gh-1', 'Use in Connect source').disabled, true);
      assert.equal(viewer.action('gh-1', 'Test').disabled, true);
      const { f, action } = await integrations(
        {},
        {
          '/api/management/connections/gh-1/activate': () =>
            response({ error: 'Token expired.' }, { status: 400 }),
        },
      );
      action('gh-1', 'Use in Connect source').click();
      await until(() => toasts(f).length === 1);
      assert.deepEqual(f.events, [
        { name: 'toast', detail: { message: 'Token expired.', error: true } },
      ]);
    },
  );

  it(
    'Scenario: Given a connection test that succeeds and one that fails, when Test is clicked, ' +
      'then each toasts its result and the button unlocks again',
    async () => {
      let fail = false;
      const { f, action } = await integrations(
        {},
        {
          '/api/management/connections/jira-1/test': () =>
            fail ? response({ error: 'Unauthorized.' }, { status: 401 }) : response({ ok: true }),
        },
      );
      const test = action('jira-1', 'Test');
      test.click();
      await until(() => toasts(f).length === 1);
      fail = true;
      test.click();
      await until(() => toasts(f).length === 2);
      assert.deepEqual(toasts(f), [
        { message: 'jira-1 name connected successfully.', error: false },
        { message: 'Unauthorized.', error: true },
      ]);
      assert.equal(test.disabled, false);
      assert.deepEqual(
        plain(
          f.requests.filter(request => request.url.endsWith('/test')).map(request => request.body),
        ),
        [{}, {}],
      );
    },
  );

  it(
    'Scenario: Given saved connections, when the Integrations render, then each group lists its ' +
      'rows, a provider with enabled connections says Connected (counting only the enabled ' +
      'ones) and offers Manage, which shows and hides all its connections, and one without ' +
      'offers Connect',
    async () => {
      const { f } = await integrations();
      const groups = [...f.$('management-connections').querySelectorAll('section')];
      assert.deepEqual(
        groups.map(group => [
          group.querySelector('h3').textContent,
          [...group.querySelectorAll('li')].map(item => item.dataset.integration),
        ]),
        [
          [
            'Issue trackers',
            [
              'azure-boards',
              'jira',
              'github-issues',
              'defectdojo',
              'defectdojo-tracker',
              'servicenow',
            ],
          ],
          [
            'Source control',
            [
              'github',
              'github-enterprise-cloud',
              'github-enterprise-server',
              'github-app',
              'azure-devops',
              'gitlab',
              'bitbucket',
            ],
          ],
          ['Scanning and code analysis', ['sonarqube', 'semgrep']],
        ],
      );
      const row = id =>
        [...f.$('management-connections').querySelectorAll('li')].find(
          item => item.dataset.integration === id,
        );
      const state = id => [
        row(id).querySelector('.integration-status').textContent,
        row(id).querySelector('.integration-row-actions button').textContent,
      ];
      assert.deepEqual(state('jira'), ['Connected', 'Manage']);
      // gh-2 is disabled: it is listed under the row but not counted.
      assert.deepEqual(state('github'), ['Connected', 'Manage']);
      assert.deepEqual(state('azure-boards'), ['Not connected', 'Connect']);
      assert.deepEqual(state('servicenow'), ['Not connected', 'Connect']);
      const details = row('github').querySelector('.integration-connections');
      assert.equal(details.hidden, true);
      assert.deepEqual(
        [...details.querySelectorAll('strong')].map(item => item.textContent),
        ['gh-1 name', 'gh-2 name'],
      );
      const manage = row('github').querySelector('.integration-row-actions button');
      manage.click();
      assert.equal(details.hidden, false);
      assert.equal(manage.getAttribute('aria-expanded'), 'true');
      manage.click();
      assert.equal(details.hidden, true);
      assert.equal(manage.getAttribute('aria-expanded'), 'false');
      assert.equal(row('azure-boards').querySelector('.integration-connections'), null);
    },
  );

  it(
    'Scenario: Given the Jira row, when Connect is clicked, then the connection dialog opens ' +
      'for Jira alone with its provider locked, named after it and requiring a token; Edit keeps ' +
      'the saved provider locked',
    async () => {
      const { f, action } = await integrations({ connections: [scm] });
      const connect = [...f.$('management-connections').querySelectorAll('li')]
        .find(item => item.dataset.integration === 'jira')
        .querySelector('.integration-row-actions button');
      assert.equal(connect.textContent, 'Connect');
      assert.equal(connect.getAttribute('aria-label'), 'Connect Jira');
      connect.click();
      assert.equal(f.$('management-connection-dialog').open, true);
      assert.equal(f.$('management-connection-title').textContent, 'Connect Jira Cloud');
      assert.equal(f.$('management-save-connection').textContent, 'Connect');
      const select = f.$('management-connection-provider');
      assert.deepEqual(
        select.children.map(group => [group.label, group.children.map(item => item.value)]),
        [['Issue trackers', ['jira']]],
      );
      assert.equal(select.value, 'jira');
      assert.equal(select.disabled, true);
      assert.equal(f.$('management-connection-name').value, 'Jira Cloud');
      assert.equal(f.$('management-connection-token').required, true);
      action('gh-1', 'Edit').click();
      assert.equal(f.$('management-connection-title').textContent, 'Edit gh-1 name');
      assert.equal(f.$('management-save-connection').textContent, 'Save and reconnect');
      assert.deepEqual(
        select.children.map(group => [group.label, group.children.map(item => item.value)]),
        [['Source control', ['github']]],
      );
      assert.equal(select.disabled, true);
      assert.equal(f.$('management-connection-name').value, 'gh-1 name');
    },
  );

  it(
    'Scenario: Given a new Jira connection, when Connect is clicked, then the connect post ' +
      'carries the trimmed fields and token, the dialog closes, the Jira row is connected and ' +
      'shows the saved connection, and the toast names Jira; a refused connect keeps the dialog ' +
      'open with the message and changes nothing',
    async () => {
      let refuse = false;
      const saved = connection('jira-new', 'tracker', { name: 'Team Jira' });
      const { f } = await integrations(
        { connections: [] },
        {
          '/api/management/connections/connect': () =>
            refuse
              ? response({ error: 'Azure Boards refused the token.' }, { status: 403 })
              : response({ connection: saved, connections: [saved] }),
        },
      );
      const row = id =>
        [...f.$('management-connections').querySelectorAll('li')].find(
          item => item.dataset.integration === id,
        );
      row('jira').querySelector('.integration-row-actions button').click();
      f.$('management-connection-name').value = '  Team Jira ';
      const fields = [...f.$('management-connection-fields').querySelectorAll('input')];
      assert.deepEqual(
        fields.map(input => [input.name, input.type, input.required]),
        [
          ['baseUrl', 'url', true],
          ['username', 'email', true],
          ['project', 'text', true],
          ['issueType', 'text', true],
          ['closeTransitionId', 'text', false],
          ['triageQuery', 'text', false],
        ],
      );
      for (const input of fields) input.value = ` ${input.name}-value `;
      f.$('management-connection-token').value = ' secret-token ';
      const before = f.requests.length;
      f.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await until(() => toasts(f).length === 1);
      assert.deepEqual(plain(f.requests.slice(before)), [
        {
          url: '/api/management/connections/connect',
          method: 'POST',
          body: {
            name: 'Team Jira',
            provider: 'jira',
            kind: 'tracker',
            enabled: true,
            isDefault: false,
            baseUrl: 'baseUrl-value',
            username: 'username-value',
            project: 'project-value',
            issueType: 'issueType-value',
            closeTransitionId: 'closeTransitionId-value',
            triageQuery: 'triageQuery-value',
            token: 'secret-token',
          },
        },
      ]);
      assert.equal(f.$('management-connection-dialog').open, false);
      assert.equal(f.$('management-connection-token').value, '');
      assert.deepEqual(
        f.events.filter(event => event.name === 'integration-connected'),
        [{ name: 'integration-connected', detail: { integration: 'jira', connection: true } }],
      );
      assert.deepEqual(toasts(f), [{ message: 'Jira connected.', error: false }]);
      assert.equal(row('jira').querySelector('.integration-status').textContent, 'Connected');
      assert.equal(row('jira').querySelector('.integration-connections').hidden, false);
      assert.equal(row('jira').querySelector('article strong').textContent, 'Team Jira');

      refuse = true;
      row('azure-boards').querySelector('.integration-row-actions button').click();
      f.$('management-connection-token').value = 'typed';
      f.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await until(
        () => f.$('management-connection-error').textContent === 'Azure Boards refused the token.',
      );
      assert.equal(f.$('management-connection-dialog').open, true);
      assert.equal(f.$('management-connection-token').value, 'typed');
      assert.equal(f.$('management-save-connection').disabled, false);
      assert.equal(toasts(f).length, 1);
      assert.deepEqual(
        [...f.$('management-connections').querySelectorAll('li')]
          .filter(item => item.querySelector('.integration-status').textContent !== 'Not connected')
          .map(item => item.dataset.integration),
        ['jira'],
      );
    },
  );

  it(
    'Scenario: Given trackers that only the connections request returns, when the integrations ' +
      'load, then the inbox tracker filter lists them',
    async () => {
      const { f } = await integrations();
      await until(() => f.$('management-tracker-filter').children.length === 2);
      assert.deepEqual(
        f.$('management-tracker-filter').children.map(item => [item.value, item.textContent]),
        [
          ['', 'All sources'],
          ['jira-1', 'jira-1 name'],
        ],
      );
    },
  );

  it(
    'Scenario: Given an analyst, when a Connect button is clicked or the form is submitted, ' +
      'then the buttons are disabled, no dialog opens and nothing is posted',
    async () => {
      const { f } = await integrations({ access: { role: 'analyst', permissions: ANALYST } });
      const connect = [
        ...f.$('management-connections').querySelectorAll('.integration-row-actions button'),
      ];
      assert.equal(connect.length, 15);
      assert.equal(
        connect.every(item => item.disabled),
        true,
      );
      for (const item of connect) item.click();
      assert.equal(f.$('management-connection-dialog').open, undefined);
      assert.equal(f.$('integration-connect-dialog').open, undefined);
      // A provider is chosen, so only the permission check stands between the submit and a post.
      f.$('management-connection-provider').value = 'jira';
      const before = f.requests.length;
      f.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(5);
      assert.deepEqual(f.since(before), []);
      assert.equal(f.$('management-connection-error').textContent, '');
    },
  );
});

describe('Feature: tickets are created, closed and imported from Management', () => {
  const toasts = f => f.events.filter(event => event.name === 'toast').map(event => event.detail);
  const connections = [
    connection('jira-1', 'tracker', { isDefault: true }),
    connection('jira-off', 'tracker', { enabled: false }),
    connection('snow', 'tracker', { pullOnly: true }),
    connection('gh-1', 'scm'),
  ];
  const open = {
    id: 'saved-1',
    externalId: 'SEC-7',
    reviewReference: 'https://jira.example/browse/SEC-7',
    title: 'Open issue',
    connectionId: 'jira-1',
    provider: 'jira',
    state: 'Open',
  };
  const sessions = [
    { id: 's1', repoPath: '/work/one', reportCount: 1 },
    { id: 's2', repoPath: '/work/two', reportCount: 1 },
  ];
  const reports = [
    {
      id: 'r-review',
      title: 'Review',
      timestamp: 0,
      agentId: 'appsec-code-reviewer',
      findings: [{ id: 'F-1', title: 'one', disposition: 'TRUE POSITIVE' }],
    },
    {
      id: 'r-fp',
      title: 'FP',
      timestamp: 0,
      agentId: 'appsec-findings-reviewer',
      findings: [
        { id: 'F-2', title: 'unverified', disposition: 'FALSE POSITIVE', unverified: true },
        { id: 'F-3', title: 'verified', disposition: 'FALSE POSITIVE' },
        { id: 'F-4', title: 'real', disposition: 'TRUE POSITIVE' },
      ],
    },
  ];
  function ticketPage(options = {}, routes = {}) {
    return page({
      visible: true,
      ...options,
      routes: {
        '/api/management/connections': () => response({ connections }),
        '/api/management/findings': () => response({ findings: [open], connections }),
        '/api/sessions': () => response(sessions),
        '/api/session/s1/reports': () => response(reports),
        '/api/session/s2/reports': () => response(reports),
        ...routes,
      },
    });
  }
  const values = select => select.children.map(item => item.value);
  const submit = f =>
    f.$('management-ticket-form').dispatchEvent(new Event('submit', { cancelable: true }));

  it(
    'Scenario: Given saved trackers and reports, when a ticket is created, then only enabled ' +
      'trackers that create tickets are offered and the post names the report, finding and ' +
      'tracker before the inbox reloads',
    async () => {
      const f = ticketPage({}, { '/api/management/findings/create': () => response({ ok: true }) });
      await f.ready();
      await until(() => f.$('management-findings').querySelectorAll('h3').length === 1);
      f.$('management-create').click();
      await until(() => f.$('management-ticket-finding').value === 'F-1');
      assert.equal(f.$('management-ticket-title').textContent, 'Create a ticket');
      assert.equal(f.$('management-ticket-eyebrow').textContent, 'FINDING TO TICKET');
      assert.equal(f.$('management-ticket-tracker-row').hidden, false);
      assert.equal(f.$('management-close-confirm-row').hidden, true);
      assert.equal(f.$('management-ticket-submit').textContent, 'Create ticket');
      assert.deepEqual(
        f.$('management-ticket-tracker').children.map(item => item.textContent),
        ['Choose an issue tracker', 'jira-1 name · Jira Cloud · default'],
      );
      assert.equal(f.$('management-ticket-tracker').value, 'jira-1');
      assert.deepEqual(values(f.$('management-ticket-report')), ['', 'r-review', 'r-fp']);
      const before = f.requests.length;
      submit(f);
      await until(() => toasts(f).length === 1);
      assert.deepEqual(plain(f.requests.slice(before)), [
        {
          url: '/api/management/findings/create',
          method: 'POST',
          body: { reportId: 'r-review', findingId: 'F-1', connectionId: 'jira-1' },
        },
        { url: '/api/management/findings', method: 'GET' },
      ]);
      assert.equal(f.$('management-ticket-dialog').open, false);
      assert.deepEqual(toasts(f), [
        { message: 'Ticket created and linked to the finding.', error: false },
      ]);
    },
  );

  it(
    'Scenario: Given an open inbox issue, when it is closed as a false positive, then only ' +
      'false-positive reviews and verified false positives are offered and the close post ' +
      'carries the confirmation',
    async () => {
      const f = ticketPage(
        {},
        { '/api/management/findings/saved-1/close': () => response({ ok: true }) },
      );
      await f.ready();
      await until(() => f.buttons('management-findings', 'Close as false positive').length === 1);
      f.buttons('management-findings', 'Close as false positive')[0].click();
      await until(() => f.$('management-ticket-finding').value === 'F-3');
      assert.equal(f.$('management-ticket-title').textContent, 'Close SEC-7 as false positive');
      assert.equal(f.$('management-ticket-eyebrow').textContent, 'EVIDENCE-BACKED CLOSURE');
      assert.match(
        f.$('management-ticket-description').textContent,
        /must name https:\/\/jira\.example\/browse\/SEC-7 or the full ticket URL/,
      );
      assert.equal(f.$('management-ticket-tracker-row').hidden, true);
      assert.equal(f.$('management-close-confirm-row').hidden, false);
      assert.equal(f.$('management-ticket-submit').textContent, 'Confirm false-positive closure');
      assert.deepEqual(values(f.$('management-ticket-report')), ['', 'r-fp']);
      assert.deepEqual(values(f.$('management-ticket-finding')), ['', 'F-3']);
      f.$('management-close-confirm').checked = true;
      const before = f.requests.length;
      submit(f);
      await until(() => toasts(f).length === 1);
      assert.deepEqual(plain(f.requests[before]), {
        url: '/api/management/findings/saved-1/close',
        method: 'POST',
        body: { reportId: 'r-fp', findingId: 'F-3', confirm: true },
      });
      assert.deepEqual(toasts(f), [
        { message: 'False-positive closure confirmed by the tracker.', error: false },
      ]);
    },
  );

  it(
    'Scenario: Given reports requested for a workspace, when the workspace changes before they ' +
      'arrive, then they are ignored; a refused ticket shows its message and keeps the dialog',
    async () => {
      const held = deferred();
      const f = ticketPage(
        {},
        {
          '/api/session/s2/reports': () => held.promise.then(() => response(reports)),
          '/api/management/findings/create': () =>
            response({ error: 'Tracker unavailable.' }, { status: 502 }),
        },
      );
      await f.ready();
      f.$('management-create').click();
      await until(() => f.$('management-ticket-finding').value === 'F-1');
      f.$('management-ticket-workspace').value = 's2';
      f.$('management-ticket-workspace').dispatchEvent(new Event('change'));
      f.$('management-ticket-workspace').value = 's1';
      held.resolve();
      await settle(10);
      assert.deepEqual(
        f.$('management-ticket-report').children.map(item => item.textContent),
        ['Loading reports…'],
      );
      f.$('management-ticket-report').replaceChildren();
      f.$('management-ticket-workspace').dispatchEvent(new Event('change'));
      await until(() => f.$('management-ticket-finding').value === 'F-1');
      submit(f);
      await until(() => f.$('management-ticket-error').textContent === 'Tracker unavailable.');
      assert.equal(f.$('management-ticket-dialog').open, true);
      assert.equal(f.$('management-ticket-submit').disabled, false);
    },
  );

  it(
    'Scenario: Given the create dialog, when another report and then another finding are ' +
      'chosen, then the findings follow the report and the preview follows the finding',
    async () => {
      const f = ticketPage();
      await f.ready();
      f.$('management-create').click();
      await until(() => f.$('management-ticket-finding').value === 'F-1');
      f.$('management-ticket-report').value = 'r-fp';
      f.$('management-ticket-report').dispatchEvent(new Event('change'));
      assert.deepEqual(values(f.$('management-ticket-finding')), ['', 'F-2', 'F-3', 'F-4']);
      assert.equal(f.$('management-ticket-finding').value, 'F-2');
      assert.equal(f.$('management-ticket-preview').textContent, 'FALSE POSITIVE');
      f.$('management-ticket-finding').value = 'F-4';
      f.$('management-ticket-finding').dispatchEvent(new Event('change'));
      assert.equal(f.$('management-ticket-preview').textContent, 'TRUE POSITIVE');
    },
  );

  it(
    'Scenario: Given ticket ids to import, when the import partly fails and then succeeds, ' +
      'then the failures are listed in the dialog, and a full success closes it with a toast',
    async () => {
      let partial = true;
      const f = ticketPage(
        {},
        {
          '/api/management/findings/import': () =>
            response(
              partial
                ? {
                    findings: [{}],
                    errors: [
                      { id: 'SEC-9', error: 'Not found' },
                      { id: 'X', error: 'Denied' },
                    ],
                  }
                : { findings: [{}, {}] },
            ),
        },
      );
      await f.ready();
      await until(() => f.$('management-findings').querySelectorAll('h3').length === 1);
      f.$('management-import').click();
      assert.equal(f.$('management-import-dialog').open, true);
      assert.equal(f.$('management-import-form').resets, 1);
      assert.deepEqual(values(f.$('management-import-tracker')), ['', 'jira-1']);
      f.$('management-import-ids').value = 'SEC-9, X';
      let before = f.requests.length;
      f.$('management-import-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await until(() => f.$('management-import-error').textContent !== '');
      assert.deepEqual(plain(f.requests.slice(before)), [
        {
          url: '/api/management/findings/import',
          method: 'POST',
          body: { connectionId: 'jira-1', ids: 'SEC-9, X' },
        },
        { url: '/api/management/findings', method: 'GET' },
      ]);
      assert.equal(
        f.$('management-import-error').textContent,
        '1 imported. SEC-9: Not found · X: Denied',
      );
      assert.equal(f.$('management-import-dialog').open, true);
      partial = false;
      before = f.requests.length;
      f.$('management-import-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await until(() => toasts(f).length === 1);
      assert.equal(f.$('management-import-dialog').open, false);
      assert.deepEqual(toasts(f), [{ message: 'Tickets imported.', error: false }]);
      assert.equal(f.$('management-import-submit').disabled, false);
    },
  );

  it(
    'Scenario: Given a viewer, when Import, Create ticket or a ticket submit is tried, then no ' +
      'dialog opens and nothing is posted',
    async () => {
      const f = ticketPage({ access: { role: 'viewer', permissions: VIEWER } });
      await f.ready();
      await settle(5);
      f.$('management-import').click();
      f.$('management-create').click();
      await settle(5);
      assert.equal(f.$('management-import-dialog').open, undefined);
      assert.equal(f.$('management-ticket-dialog').open, undefined);
      const before = f.requests.length;
      submit(f);
      await settle(5);
      assert.deepEqual(f.since(before), []);
    },
  );
});

describe('Feature: a ticket dialog left open after access drops posts nothing', () => {
  it(
    'Scenario: Given an open create-ticket dialog, when access reloads as a viewer and the ' +
      'form is submitted, then nothing is posted',
    async () => {
      let permissions = ADMIN;
      const f = page({
        routes: {
          '/api/access': () => response({ role: 'administrator', permissions }),
          '/api/management/connections': () =>
            response({ connections: [connection('jira-1', 'tracker', { isDefault: true })] }),
          '/api/sessions': () => response([{ id: 's1', repoPath: '/w/one', reportCount: 1 }]),
          '/api/session/s1/reports': () =>
            response([{ id: 'r1', timestamp: 0, findings: [{ id: 'F-1', title: 'one' }] }]),
        },
      });
      await f.ready();
      f.dispatch('threatlint:ticket-create', {});
      await until(() => f.$('management-ticket-finding').value === 'F-1');
      permissions = VIEWER;
      f.dispatch('threatlint:view', { view: 'settings' });
      await settle(5);
      const before = f.requests.length;
      f.$('management-ticket-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(5);
      assert.deepEqual(f.since(before), []);
    },
  );
});

describe('Feature: the ServiceNow AVIT browser loads, pages, refuses and suggests', () => {
  const ITEMS = '/api/trackers/servicenow-avit/items';
  const item = (id, extra = {}) => ({
    id,
    number: `AVIT${id}`,
    title: `title ${id}`,
    url: `https://sn.example/${id}`,
    ...extra,
  });

  async function avitPage(routes = {}, options = {}) {
    const f = page({ ...options, routes });
    await f.ready();
    const form = f.$('management-avit-form');
    const field = name => form.elements.namedItem(name);
    const submit = () => form.dispatchEvent(new Event('submit', { cancelable: true }));
    const rows = () => [...f.$('management-avits').querySelectorAll('article')];
    const posts = () => f.requests.filter(request => request.url === ITEMS);
    return { f, form, field, submit, rows, posts };
  }

  it(
    'Scenario: Given typed filters, when AVITs load, then the post carries the trimmed ' +
      'non-empty filters without project for a non-Azure scm at offset 0, and the rows render ' +
      'as text with only https links',
    async () => {
      const a = await avitPage({
        [ITEMS]: () =>
          response({
            items: [
              item('1', {
                title: '<img src=x>',
                organization: 'acme',
                repository: 'repo',
                riskRating: 'High',
                state: 'Open',
              }),
              item('2', { url: 'javascript:alert(1)' }),
            ],
            filters: { scm: 'github' },
            nextOffset: 2,
          }),
      });
      assert.equal(a.form.querySelector('[type="submit"]').textContent, 'Load AVITs');
      assert.equal(
        a.f.$('management-avit-aggregate-dirty').textContent,
        'Filters apply to AVIT records in ServiceNow.',
      );
      a.field('scm').value = 'github';
      a.field('organization').value = ' acme ';
      a.field('project').value = 'left-over';
      a.field('repository').value = 'repo';
      a.field('state').value = ' 101 ';
      a.submit();
      await until(() => a.rows().length === 2);
      assert.deepEqual(plain(a.posts()[0].body), {
        filters: { scm: 'github', organization: 'acme', repository: 'repo', state: '101' },
        offset: 0,
      });
      const [first, second] = a.rows().map(row => row.querySelector('h3').children[0]);
      assert.equal(first.tagName, 'A');
      assert.equal(first.href, 'https://sn.example/1');
      assert.equal(first.textContent, 'AVIT1 · <img src=x>');
      assert.equal(second.tagName, 'SPAN');
      assert.equal(a.rows()[0].querySelectorAll('p')[0].textContent, 'acme / repo');
      assert.equal(a.rows()[0].querySelectorAll('p')[1].textContent, 'High · Open');
      assert.equal(
        a.f.$('management-avit-status').textContent,
        '2 AVITs loaded · more records available.',
      );
      assert.equal(a.f.$('management-avits-more').hidden, false);
      assert.equal(a.f.$('management-avits-more').disabled, false);
      assert.equal(
        a.f.$('management-avit-aggregate-dirty').textContent,
        'Showing AVITs for the last loaded filters.',
      );
    },
  );

  it(
    'Scenario: Given a loaded first page, when Load more is clicked, then it posts the filters ' +
      'the server echoed at the next offset, drops project for a non-Azure scm, and appends the ' +
      'rows deduplicated by id',
    async () => {
      let page2 = false;
      const a = await avitPage({
        [ITEMS]: () =>
          response(
            page2
              ? {
                  items: [item('2', { title: 'updated' }), item('3')],
                  filters: {},
                  nextOffset: null,
                }
              : {
                  items: [item('1'), item('2')],
                  filters: { scm: 'github', project: 'echoed', state: '101' },
                  nextOffset: 2,
                },
          ),
      });
      a.submit();
      await until(() => a.rows().length === 2);
      page2 = true;
      a.f.$('management-avits-more').click();
      await until(() => a.rows().length === 3);
      assert.deepEqual(plain(a.posts()[1].body), {
        filters: { scm: 'github', state: '101' },
        offset: 2,
      });
      assert.deepEqual(
        a.rows().map(row => row.querySelector('h3').textContent),
        ['AVIT1 · title 1', 'AVIT2 · updated', 'AVIT3 · title 3'],
      );
      assert.equal(a.f.$('management-avit-status').textContent, '3 AVITs loaded.');
      assert.equal(a.f.$('management-avits-more').hidden, true);
      const before = a.posts().length;
      a.f.$('management-avits-more').disabled = false;
      a.f.$('management-avits-more').click();
      await settle(5);
      assert.equal(a.posts().length, before, 'no more pages, no request');
    },
  );

  it('Scenario: Given an Azure DevOps echo, when Load more is clicked, then project is kept', async () => {
    const a = await avitPage({
      [ITEMS]: ({ body }) =>
        response({
          items: [item(String(body.offset + 1))],
          filters: { scm: 'ado', project: 'web' },
          nextOffset: body.offset + 1,
        }),
    });
    a.submit();
    await until(() => a.rows().length === 1);
    a.f.$('management-avits-more').click();
    await until(() => a.rows().length === 2);
    assert.deepEqual(plain(a.posts()[1].body.filters), { scm: 'ado', project: 'web' });
  });

  it(
    'Scenario: Given a request in flight, when it is pending and then fails, then the filter ' +
      'inputs are locked while it runs, and the failure keeps the rows with its message',
    async () => {
      let fail = false;
      const held = deferred();
      const a = await avitPage({
        [ITEMS]: () =>
          fail
            ? held.promise.then(() => response({ error: 'ServiceNow timed out' }, { status: 504 }))
            : response({ items: [item('1')], filters: {}, nextOffset: null }),
      });
      a.submit();
      await until(() => a.rows().length === 1);
      fail = true;
      a.submit();
      assert.equal(a.f.$('management-avit-status').textContent, 'Loading AVITs from ServiceNow…');
      assert.equal(
        [...a.form.querySelectorAll('input, select')].every(input => input.disabled),
        true,
      );
      assert.equal(a.form.querySelector('[type="submit"]').disabled, true);
      assert.equal(a.f.$('management-avits-more').disabled, true);
      a.submit();
      assert.equal(a.posts().length, 2, 'a second load is refused while one runs');
      held.resolve();
      await until(() => a.f.$('management-avit-error').textContent !== '');
      assert.equal(
        a.f.$('management-avit-error').textContent,
        'ServiceNow timed out. Previously loaded AVITs remain visible.',
      );
      assert.equal(a.f.$('management-avit-status').textContent, 'AVIT refresh failed.');
      assert.equal(a.rows().length, 1);
      assert.equal(
        [...a.form.querySelectorAll('input, select')].some(input => input.disabled),
        false,
      );
      assert.equal(a.form.querySelector('[type="submit"]').disabled, false);
    },
  );

  it(
    'Scenario: Given a ServiceNow pull in flight, when AVITs are loaded, then nothing is ' +
      'requested; and editing the filters marks them changed, locks Load more and clears the ' +
      'pull results',
    async () => {
      const held = deferred();
      const snow = {
        id: 'servicenow-avit',
        name: 'ServiceNow',
        kind: 'tracker',
        provider: 'servicenow-avit',
        available: true,
        credentialSource: 'servicenow-settings',
        pullOnly: true,
      };
      const a = await avitPage(
        {
          '/api/management/issue-sources': () => response({ sources: [snow], providers: [] }),
          '/api/management/findings/pull': ({ body }) =>
            held.promise.then(() =>
              response({
                sources: body.sources.map(source => ({
                  connectionId: source.connectionId,
                  imported: 1,
                })),
              }),
            ),
          [ITEMS]: () => response({ items: [item('1')], filters: {}, nextOffset: 1 }),
        },
        { visible: true },
      );
      await until(() => a.f.$('management-pull-all').disabled === false);
      a.f.$('management-pull-all').click();
      a.f.$('management-pull-start').click();
      await settle(2);
      a.submit();
      await settle(5);
      assert.equal(a.posts().length, 0);
      held.resolve();
      await until(() => /Pull finished/.test(a.f.$('management-pull-status').textContent));
      assert.equal(a.f.$('management-pull-results').children.length, 1);
      a.submit();
      await until(() => a.rows().length === 1);
      assert.equal(a.f.$('management-avits-more').disabled, false);
      a.field('organization').dispatchEvent(new Event('input', { bubbles: true }));
      assert.equal(a.f.$('management-avits-more').disabled, true);
      assert.equal(
        a.f.$('management-avit-aggregate-dirty').textContent,
        'Filters changed. Load AVITs to update the records.',
      );
      assert.equal(a.f.$('management-pull-results').children.length, 0);
      assert.equal(
        a.f.$('management-pull-status').textContent,
        'Sources or filters changed. Pull selected sources to refresh the inbox.',
      );
      a.f.$('management-avits-more').disabled = false;
      a.f.$('management-avits-more').click();
      await settle(5);
      assert.equal(a.posts().length, 1, 'changed filters are never paged');
    },
  );

  it(
    'Scenario: Given the suggestion fields, when one gains focus or is typed into, then it asks ' +
      'for its own values with the other non-empty fields, keeps only the newest answer, waits ' +
      'for typing to pause, and empties its list on an error',
    async () => {
      const VALUES = '/api/trackers/servicenow-avit/context-values';
      const answers = [];
      // A recording timer: the typing pause is fired by the test, not waited for.
      const pending = new Map();
      let nextTimer = 0;
      const timers = {
        setTimeout: (callback, delay) => {
          pending.set(++nextTimer, { callback, delay });
          return nextTimer;
        },
        clearTimeout: id => pending.delete(id),
      };
      const a = await avitPage({}, { timers });
      a.f.profile.fetch = (original => async (url, init) => {
        if (!url.startsWith(VALUES)) return original(url, init);
        a.f.requests.push({ url, method: 'GET' });
        const next = answers.shift();
        return next ? next() : response({ values: [] });
      })(a.f.profile.fetch);
      const list = () =>
        a.f.$('management-avit-sg-organization').children.map(option => option.value);
      a.field('scm').value = 'github';
      a.field('organization').value = ' ac ';
      a.field('repository').value = 'repo';
      const slow = deferred();
      answers.push(
        () => slow.promise.then(() => response({ values: ['old'] })),
        () => response({ values: ['acme', 'acorn'] }),
      );
      a.field('organization').dispatchEvent(new Event('focus'));
      a.field('organization').dispatchEvent(new Event('focus'));
      await until(() => list().length === 2);
      slow.resolve();
      await settle(5);
      assert.deepEqual(list(), ['acme', 'acorn']);
      const asked = a.f.requests.filter(request => request.url.startsWith(VALUES));
      assert.deepEqual(
        asked.map(request => request.url),
        [
          `${VALUES}?field=organization&q=ac&scm=github&repository=repo`,
          `${VALUES}?field=organization&q=ac&scm=github&repository=repo`,
        ],
      );
      const before = new Set(pending.keys());
      a.field('organization').dispatchEvent(new Event('input'));
      a.field('organization').dispatchEvent(new Event('input'));
      const typed = [...pending].filter(([id]) => !before.has(id)).map(([, timer]) => timer);
      assert.deepEqual(
        typed.map(timer => timer.delay),
        [250],
        'the second keystroke restarts the one pause',
      );
      await settle(5);
      assert.equal(a.f.requests.filter(request => request.url.startsWith(VALUES)).length, 2);
      answers.push(() => response({ error: 'down' }, { status: 502 }));
      typed[0].callback();
      await settle(5);
      assert.equal(a.f.requests.filter(request => request.url.startsWith(VALUES)).length, 3);
      assert.deepEqual(list(), []);
    },
  );

  it(
    'Scenario: Given the AVIT form, when the scm changes, Configure is clicked or the pull ' +
      'note asks for the filters, then project shows only for Azure DevOps, Settings opens at ' +
      'servicenow and the AVIT title scrolls into view',
    async () => {
      const a = await avitPage({});
      const label = a.field('project').closest('label');
      assert.equal(label.hidden, true);
      a.field('scm').value = 'ado';
      a.field('scm').dispatchEvent(new Event('change'));
      assert.equal(label.hidden, false);
      a.field('project').value = 'web';
      a.field('scm').value = 'github';
      a.field('scm').dispatchEvent(new Event('change'));
      assert.equal(label.hidden, true);
      assert.equal(a.field('project').value, '');
      a.f.$('management-avit-aggregate-configure').click();
      assert.deepEqual(a.f.events, [{ name: 'settings-open', detail: { section: 'servicenow' } }]);
      const scrolls = [];
      a.f.$('management-avits-title').scrollIntoView = options => scrolls.push(plain(options));
      a.f.$('management-pull-snow-filters').click();
      assert.deepEqual(scrolls, [{ behavior: 'smooth', block: 'start' }]);
    },
  );
});

describe('Feature: Sync reads ticket status page by page', () => {
  const SYNC = '/api/management/findings/sync';
  const syncs = f => f.requests.filter(request => request.url === SYNC);

  it(
    'Scenario: Given a tracker that always has another page, when Sync runs, then it stops ' +
      'after 100 pages, says more tickets remain, and reloads the inbox',
    async () => {
      const f = page({
        routes: { [SYNC]: () => response({ findings: [{}], nextCursor: 'next', total: 500 }) },
      });
      await f.ready();
      f.$('management-sync').click();
      await until(() => /Sync finished/.test(f.$('management-sync-status').textContent), 2000);
      assert.equal(syncs(f).length, 100);
      assert.deepEqual(plain(syncs(f)[0].body), {});
      assert.deepEqual(plain(syncs(f)[1].body), { cursor: 'next' });
      assert.equal(f.requests.at(-1).url, '/api/management/findings');
      assert.equal(
        f.$('management-sync-status').textContent,
        'Sync finished with 1 ticket requiring attention. Successful updates are shown.',
      );
      assert.equal(
        f.$('management-findings-error').textContent,
        'Sync: More tickets remain. Run sync again to continue.',
      );
    },
  );

  it(
    'Scenario: Given pages that skip read-only ServiceNow records and report ticket errors, ' +
      'when Sync runs for one tracker, then the largest skip count is reported once and every ' +
      'error is listed',
    async () => {
      const pages = [
        { findings: [{}, {}], skippedReadOnly: 2, nextCursor: 'a', total: 5 },
        {
          findings: [{}],
          skippedReadOnly: 5,
          nextCursor: 'b',
          errors: [{ id: 'SEC-1', error: 'Gone' }],
        },
        { findings: [], skippedReadOnly: 3, errors: [{ error: 'Denied' }, { id: 'SEC-3' }] },
      ];
      const held = deferred();
      const f = page({
        routes: {
          [SYNC]: ({ requests }) => {
            const index = requests.filter(request => request.url === SYNC).length - 1;
            const answer = response(pages[index]);
            return index === 1 ? held.promise.then(() => answer) : answer;
          },
        },
      });
      await f.ready();
      f.$('management-tracker-filter').value = 'jira-1';
      f.$('management-sync').click();
      assert.equal(f.$('management-sync').disabled, true);
      await until(() => syncs(f).length === 2);
      assert.equal(f.$('management-sync-status').textContent, 'Synced 2 tickets of 5…');
      held.resolve();
      await until(() => !f.$('management-sync').disabled);
      assert.deepEqual(
        syncs(f).map(request => plain(request.body)),
        [
          { connectionId: 'jira-1' },
          { connectionId: 'jira-1', cursor: 'a' },
          { connectionId: 'jira-1', cursor: 'b' },
        ],
      );
      assert.equal(
        f.$('management-sync-status').textContent,
        'Sync finished with 3 tickets requiring attention. Successful updates are shown. 5 ' +
          'ServiceNow AVIT records are refreshed with Pull issues.',
      );
      assert.equal(
        f.$('management-findings-error').textContent,
        'SEC-1: Gone · Ticket: Denied · SEC-3: Could not sync',
      );
    },
  );

  it(
    'Scenario: Given a viewer and a failing sync, when Sync runs, then the viewer ends with the ' +
      'button locked, and a failure clears the status and shows its message',
    async () => {
      const viewer = page({
        access: { role: 'viewer', permissions: VIEWER },
        routes: { [SYNC]: () => response({ findings: [] }) },
      });
      await viewer.ready();
      viewer.$('management-sync').click();
      await until(
        () =>
          viewer.$('management-sync-status').textContent !== 'Reading the latest ticket status…',
      );
      await settle(5);
      assert.equal(viewer.$('management-sync-status').textContent, 'Ticket status is up to date.');
      assert.equal(viewer.$('management-sync').disabled, true);
      const f = page({
        routes: { [SYNC]: () => response({ error: 'Tracker down.' }, { status: 502 }) },
      });
      await f.ready();
      f.$('management-sync').click();
      await until(() => f.$('management-findings-error').textContent === 'Tracker down.');
      assert.equal(f.$('management-sync-status').textContent, '');
      assert.equal(f.$('management-sync').disabled, false);
    },
  );
});

describe('Feature: the issue inbox counts, filters and offers closure', () => {
  const connections = [
    connection('jira-1', 'tracker', { name: 'Team Jira' }),
    connection('jira-off', 'tracker', { name: 'Old Jira', enabled: false }),
    connection('snow-1', 'tracker', { name: 'Snow', provider: 'servicenow-avit', pullOnly: true }),
    connection('servicenow-avit', 'tracker', { name: 'Alias' }),
  ];
  const finding = (id, extra = {}) => ({
    id,
    externalId: id,
    title: `${id} title`,
    connectionId: 'jira-1',
    provider: 'jira',
    state: 'Open',
    ...extra,
  });
  const findings = [
    finding('OPEN-1', {
      issueType: 'Bug',
      severity: 'HIGH',
      findingId: 'F-9',
      generated: true,
      updatedAt: '2026-05-01T12:00:00Z',
    }),
    finding('DONE-2', { state: 'Done', connectionId: 'jira-off' }),
    finding('FP-3', { disposition: 'False positive' }),
    finding('RES-4', { disposition: 'RESOLVED', connectionId: 'gone' }),
    finding('OFF-5', { connectionId: 'jira-off', severity: 'UNSPECIFIED' }),
    finding('SNOW-6', { connectionId: 'snow-1', provider: 'github-issues' }),
  ];
  async function inbox(list = findings, options = {}) {
    const f = page({
      visible: true,
      ...options,
      routes: {
        '/api/management/connections': () => response({ connections }),
        '/api/management/findings': () => response({ findings: list, connections }),
      },
    });
    await f.ready();
    await until(() => f.$('management-count-total').textContent === String(list.length));
    const ids = () =>
      [...f.$('management-findings').querySelectorAll('h3')].map(
        title => title.textContent.split(' · ')[0],
      );
    const filter = (id, value, event) => {
      f.$(id).value = value;
      f.$(id).dispatchEvent(new Event(event));
    };
    return { f, ids, filter };
  }

  it(
    'Scenario: Given saved issues in every state, when the inbox renders, then the counts, the ' +
      'rows in order, their source line and badges, and the closure buttons follow each issue',
    async () => {
      const { f, ids } = await inbox();
      assert.equal(f.$('management-count-total').textContent, '6');
      assert.equal(f.$('management-count-open').textContent, '3');
      assert.equal(f.$('management-count-fp').textContent, '1');
      assert.deepEqual(ids(), ['OPEN-1', 'DONE-2', 'FP-3', 'RES-4', 'OFF-5', 'SNOW-6']);
      const rows = [...f.$('management-findings').querySelectorAll('article')];
      assert.equal(
        rows[0].querySelector('p').textContent,
        'Team Jira · Jira Cloud · F-9 · Created by Threatlint',
      );
      assert.deepEqual(
        rows[0]
          .querySelector('.management-finding-meta')
          .children.map(item => [item.className, item.textContent]),
        [
          ['management-badge', 'Open'],
          ['management-badge muted', 'Bug'],
          ['management-severity severity-high', 'HIGH'],
          ['small subtle', `Updated ${new Date('2026-05-01T12:00:00Z').toLocaleDateString()}`],
        ],
      );
      assert.equal(rows[2].querySelector('.management-badge').textContent, 'False positive');
      assert.equal(
        rows[3].querySelector('p').textContent,
        'Removed connection · Jira Cloud · Read from source',
      );
      assert.equal(rows[4].querySelector('.management-finding-meta').children.length, 1);
      const close = rows.map(row => {
        const button = row.querySelector('button');
        return button ? [button.textContent, button.disabled] : null;
      });
      assert.deepEqual(close, [
        ['Close as false positive', false],
        null,
        null,
        null,
        ['Close as false positive', true],
        null,
      ]);
    },
  );

  // [the issue's severity, the class of its severity badge]. The badge's text is the severity. A
  // severity outside the known five, in any case, names severity-unspecified.
  const SEVERITY_BADGES = [
    ['CRITICAL', 'management-severity severity-critical'],
    ['HIGH', 'management-severity severity-high'],
    ['MEDIUM', 'management-severity severity-medium'],
    ['LOW', 'management-severity severity-low'],
    ['INFO', 'management-severity severity-info'],
    ['Critical', 'management-severity severity-critical'],
    ['low hidden', 'management-severity severity-unspecified'],
    ['Highest', 'management-severity severity-unspecified'],
    ['INFORMATIONAL', 'management-severity severity-unspecified'],
  ];
  it(
    'Scenario: Given issues whose severities are each of SEVERITY_BADGES, when the inbox ' +
      'renders, then each severity badge has exactly the class the table holds and the ' +
      'severity as its text',
    async () => {
      const list = SEVERITY_BADGES.map(([severity], index) =>
        finding(`SEV-${index}`, { severity }),
      );
      const { f } = await inbox(list);
      const badges = [...f.$('management-findings').querySelectorAll('article')].map(row =>
        row.querySelector('.management-severity'),
      );
      assert.deepEqual(
        badges.map(badge => [badge.textContent, badge.className]),
        SEVERITY_BADGES,
      );
    },
  );

  it(
    'Scenario: Given the search, tracker and state filters, when each is used, then only the ' +
      'matching rows show, in their saved order',
    async () => {
      const { f, ids, filter } = await inbox();
      assert.deepEqual(
        f.$('management-tracker-filter').children.map(item => item.value),
        ['', 'jira-1', 'jira-off', 'snow-1'],
      );
      filter('management-search', '  OLD JIRA ', 'input');
      assert.deepEqual(ids(), ['DONE-2', 'OFF-5']);
      filter('management-search', 'bug', 'input');
      assert.deepEqual(ids(), ['OPEN-1']);
      filter('management-search', 'f-9', 'input');
      assert.deepEqual(ids(), ['OPEN-1']);
      filter('management-search', 'github-issues', 'input');
      assert.deepEqual(ids(), ['SNOW-6']);
      filter('management-search', '', 'input');
      filter('management-tracker-filter', 'jira-off', 'change');
      assert.deepEqual(ids(), ['DONE-2', 'OFF-5']);
      filter('management-tracker-filter', '', 'change');
      filter('management-state-filter', 'open', 'change');
      assert.deepEqual(ids(), ['OPEN-1', 'OFF-5', 'SNOW-6']);
      filter('management-state-filter', 'closed', 'change');
      assert.deepEqual(ids(), ['DONE-2', 'FP-3', 'RES-4']);
      filter('management-state-filter', 'false-positive', 'change');
      assert.deepEqual(ids(), ['FP-3']);
      filter('management-search', 'nothing matches', 'input');
      assert.deepEqual(ids(), ['No issues match these filters.']);
      assert.match(
        f.$('management-findings').textContent,
        /Try another source, status, or search term\.$/,
      );
      assert.equal(f.$('management-findings').querySelectorAll('button').length, 0);
    },
  );

  it(
    'Scenario: Given a chosen tracker filter, when the inbox reloads, then the choice is kept ' +
      'while that tracker exists and cleared once it is gone',
    async () => {
      let list = connections;
      const f = page({
        visible: true,
        routes: {
          '/api/management/findings': () => response({ findings, connections: list }),
        },
      });
      await f.ready();
      await until(() => f.$('management-tracker-filter').children.length === 4);
      f.$('management-tracker-filter').value = 'jira-off';
      f.$('management-refresh').click();
      await settle(5);
      assert.equal(f.$('management-tracker-filter').value, 'jira-off');
      list = connections.filter(item => item.id !== 'jira-off');
      f.$('management-refresh').click();
      await until(() => f.$('management-tracker-filter').children.length === 3);
      assert.equal(f.$('management-tracker-filter').value, '');
    },
  );

  it(
    'Scenario: Given an empty inbox, when Manage integrations or Configure is clicked, then ' +
      'Settings is shown first and the integrations category opens and loads connections',
    async () => {
      const { f } = await inbox([]);
      assert.match(f.$('management-findings').textContent, /^Your issue inbox is ready\./);
      const seen = [];
      f.document.addEventListener('threatlint:navigate', () => seen.push(f.panels()));
      let before = f.requests.length;
      f.buttons('management-findings', 'Manage integrations')[0].click();
      assert.deepEqual(f.panels(), ['integrations']);
      assert.deepEqual(f.since(before), ['/api/management/connections']);
      await settle(5);
      f.nav.querySelectorAll('[data-settings-category="general"]')[0].click();
      before = f.requests.length;
      f.$('management-configure').click();
      assert.deepEqual(f.panels(), ['integrations']);
      assert.deepEqual(f.since(before), ['/api/management/connections']);
      assert.deepEqual(seen, [['general'], ['general']]);
      assert.deepEqual(
        f.events.filter(event => event.name === 'navigate'),
        [
          { name: 'navigate', detail: { view: 'settings' } },
          { name: 'navigate', detail: { view: 'settings' } },
        ],
      );
    },
  );
});
