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
const CATEGORIES = ['general', 'integrations', 'scanners', 'access', 'aws'];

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
