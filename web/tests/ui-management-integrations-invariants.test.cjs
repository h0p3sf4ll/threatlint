'use strict';

// Characterization tests for the Integrations part of the Settings page
// (web/public/management-integrations.js, wired by management.js): the connect sub-card that shows
// one integration's form, the row status that threatlint:integration-status and
// threatlint:integration-connected keep in step, the Settings sections that open a sub-card, and
// the Secret source control beside each secret input. Each runs the real Management scripts in the
// fake DOM against a profile transport that records every request.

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
const CATEGORIES = ['general', 'integrations', 'access'];
// The single-configuration forms of the connect sub-card, as index.html has them.
const FORMS = ['github-form', 'ado-form', 'servicenow-form', 'dojo-form', 'sonar-form'];
// The secret inputs that carry a Secret source control in these fixtures.
const SECRETS = ['snow-client-secret', 'dojo-token', 'management-connection-token'];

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

  reset() {}
}

function child(document, parent, tag, attributes = {}, text) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  if (text !== undefined) element.textContent = text;
  parent.append(element);
  return element;
}

/** The Metrics AVIT filter form that management.js clones when it boots. */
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

/** A secret input with its Secret source control, shaped as index.html has them. */
function secretField(document, parent, id) {
  const select = child(document, parent, 'select', { id: `${id}-source` });
  select.className = 'secret-source-select';
  child(document, select, 'option', { value: 'value' }, 'Enter the secret');
  child(document, select, 'option', { value: 'parameter' }, 'AWS Parameter Store');
  select.value = 'value';
  const value = child(document, parent, 'div', { id: `${id}-value` });
  child(document, value, 'input', { id, type: 'password' });
  const reference = child(document, parent, 'div', { id: `${id}-reference` });
  reference.hidden = true;
  for (const suffix of ['parameter', 'profile', 'region']) {
    child(document, reference, 'input', { id: `${id}-${suffix}` });
  }
  return select;
}

/**
 * The Settings page with the Management scripts loaded and waiting for the profile. routes maps a
 * URL to ({ body }) => response; ready() releases the profile and waits for the boot to finish.
 */
function page({ permissions = ADMIN, web = false, routes = {} } = {}) {
  const requests = [];
  const events = [];
  const document = createDocument({ autoCreate: true, Element: FormAwareElement });
  document.register('view-management').hidden = true;
  aggregateForm(document);
  const sections = document.register('fixture-settings-sections');
  sections.className = 'settings-sections';
  child(document, sections, 'form', { id: 'settings-form' });
  const nav = document.register('fixture-settings-nav', 'nav');
  nav.className = 'settings-nav';
  for (const category of CATEGORIES) {
    child(document, nav, 'button', { 'data-settings-category': category }, category);
    child(document, document.body, 'section', { 'data-settings-panel': category });
  }
  const body = document.register('integration-connect-body');
  for (const id of FORMS) {
    const form = child(document, body, 'form', { id });
    form.hidden = true;
    child(document, form, 'p', { id: `${id}-alert`, role: 'alert' }, 'An earlier error');
    if (id === 'servicenow-form') secretField(document, form, 'snow-client-secret');
    if (id === 'dojo-form') secretField(document, form, 'dojo-token');
    child(document, form, 'button', { type: 'submit' }, 'Connect');
  }
  secretField(document, document.register('management-connection-dialog'), SECRETS[2]);
  for (const name of ['toast', 'integration-connected']) {
    document.addEventListener(`threatlint:${name}`, event =>
      events.push({ name, detail: plain(event.detail) }),
    );
  }
  let ready;
  const transport = async (url, init = {}) => {
    const sent = init.body ? JSON.parse(init.body) : undefined;
    requests.push({ url, method: init.method || 'GET', body: sent });
    if (routes[url]) return routes[url]({ body: sent });
    if (url === '/api/access') return response({ role: 'member', permissions });
    if (url === '/api/management/connections') return response({ connections: [], providers: [] });
    if (url === '/api/management/findings') return response({ findings: [] });
    if (url === '/api/management/issue-sources') return response({ sources: [], providers: [] });
    return response({});
  };
  const profile = {
    web,
    user: null,
    ready: new Promise(resolve => {
      ready = resolve;
    }),
    fetch: transport,
    loginPath: () => '/login',
  };
  loadManagementPage({
    document,
    window: { ThreatlintProfile: profile, confirm: () => true },
    confirm: () => true,
    fetch: () => {
      throw new Error('Unscoped transport must not be used');
    },
    location: { replace: () => {} },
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
  const dispatch = (name, detail) => document.dispatchEvent(new DetailEvent(name, { detail }));
  const row = id =>
    $('management-connections')
      .querySelectorAll('li')
      .find(item => item.dataset.integration === id);
  const status = id => [
    row(id).querySelector('.integration-status').textContent,
    row(id).querySelector('.integration-row-actions button').textContent,
  ];
  const shownForms = () =>
    $('integration-connect-body')
      .querySelectorAll('form')
      .filter(form => !form.hidden)
      .map(form => form.id);
  const panels = () =>
    document
      .querySelectorAll('[data-settings-panel]')
      .filter(panel => !panel.hidden)
      .map(panel => panel.dataset.settingsPanel);
  const toasts = () => events.filter(event => event.name === 'toast').map(event => event.detail);
  return {
    document,
    $,
    requests,
    events,
    dispatch,
    row,
    status,
    shownForms,
    panels,
    toasts,
    ready: async () => {
      ready();
      await until(() => requests.some(request => request.url === '/api/access'));
      await settle(5);
      dispatch('threatlint:settings-section', { section: 'integrations' });
      await until(() => $('management-connections').querySelectorAll('li').length > 0);
    },
  };
}

describe('Feature: the connect sub-card shows the chosen integration alone', () => {
  it(
    'Scenario: Given the ServiceNow row, when Connect is clicked, then the sub-card shows only ' +
      'the ServiceNow form, clears its earlier error, and is named after its group and row',
    async () => {
      const f = page();
      await f.ready();
      assert.deepEqual(f.status('servicenow'), ['Not connected', 'Connect']);
      f.row('servicenow').querySelector('.integration-row-actions button').click();
      assert.equal(f.$('integration-connect-dialog').open, true);
      assert.deepEqual(f.shownForms(), ['servicenow-form']);
      assert.equal(f.$('servicenow-form-alert').textContent, '');
      assert.equal(f.$('dojo-form-alert').textContent, 'An earlier error');
      assert.equal(
        f.$('integration-connect-eyebrow').textContent,
        'VULNERABILITY AND TICKET SOURCES',
      );
      assert.equal(f.$('integration-connect-title').textContent, 'Connect ServiceNow AVIT');
      assert.equal(
        f.$('servicenow-form').querySelector('button[type="submit"]').textContent,
        'Connect',
      );
    },
  );

  it(
    'Scenario: Given a saved SonarQube configuration, when its status arrives and Manage is ' +
      'clicked, then the row says Connected and the sub-card offers to save and reconnect',
    async () => {
      const f = page();
      await f.ready();
      f.dispatch('threatlint:integration-status', { integration: 'sonarqube', connected: true });
      assert.deepEqual(f.status('sonarqube'), ['Connected', 'Manage']);
      f.row('sonarqube').querySelector('.integration-row-actions button').click();
      assert.deepEqual(f.shownForms(), ['sonar-form']);
      assert.equal(f.$('integration-connect-title').textContent, 'Manage SonarQube / SonarCloud');
      assert.equal(
        f.$('sonar-form').querySelector('button[type="submit"]').textContent,
        'Save and reconnect',
      );
      f.dispatch('threatlint:integration-status', { integration: 'sonarqube', connected: false });
      assert.deepEqual(f.status('sonarqube'), ['Not connected', 'Connect']);
    },
  );

  it(
    'Scenario: Given an analyst without the settings permission, when the rows render and a ' +
      'section is opened, then every Connect is disabled and no sub-card opens',
    async () => {
      const f = page({ permissions: ANALYST });
      await f.ready();
      assert.equal(
        f.row('servicenow').querySelector('.integration-row-actions button').disabled,
        true,
      );
      f.dispatch('threatlint:settings-section', { section: 'servicenow' });
      assert.equal(f.$('integration-connect-dialog').open, undefined);
      assert.equal(f.$('management-connection-dialog').open, undefined);
    },
  );
});

describe('Feature: integration events keep the rows in step', () => {
  it(
    'Scenario: Given the open DefectDojo sub-card, when integration-connected arrives for it, ' +
      'then the sub-card closes, the row says Connected and a toast names the integration',
    async () => {
      const f = page();
      await f.ready();
      f.row('defectdojo').querySelector('.integration-row-actions button').click();
      assert.equal(f.$('integration-connect-dialog').open, true);
      f.dispatch('threatlint:integration-connected', { integration: 'defectdojo' });
      assert.equal(f.$('integration-connect-dialog').open, false);
      assert.deepEqual(f.status('defectdojo'), ['Connected', 'Manage']);
      assert.deepEqual(f.toasts(), [{ message: 'DefectDojo connected.', error: false }]);
    },
  );

  it(
    'Scenario: Given an integration outside the catalogue, when integration-connected arrives ' +
      'with it, then no row changes, nothing closes and no toast shows',
    async () => {
      const f = page();
      await f.ready();
      f.row('semgrep').querySelector('.integration-row-actions button').click();
      const before = f.$('management-connections').textContent;
      for (const integration of ['__proto__', 'constructor', 'ftp', '', 42, null]) {
        f.dispatch('threatlint:integration-connected', { integration });
      }
      f.dispatch('threatlint:integration-connected', null);
      assert.equal(f.$('integration-connect-dialog').open, true);
      assert.equal(f.$('management-connections').textContent, before);
      assert.deepEqual(f.toasts(), []);
    },
  );

  it(
    'Scenario: Given a status for an unknown integration or a saved-connection provider, when ' +
      'integration-status arrives, then it is ignored',
    async () => {
      const f = page();
      await f.ready();
      const before = f.$('management-connections').textContent;
      for (const integration of ['__proto__', 'toString', 'unknown', 'jira', 'github']) {
        f.dispatch('threatlint:integration-status', { integration, connected: true });
      }
      f.dispatch('threatlint:integration-status', null);
      assert.equal(f.$('management-connections').textContent, before);
      assert.deepEqual(f.status('jira'), ['Not connected', 'Connect']);
      assert.deepEqual(f.status('github'), ['Not connected', 'Connect']);
    },
  );
});

describe('Feature: old Settings links land on Integrations', () => {
  it(
    'Scenario: Given the aws and scanners sections, when each is opened, then Integrations ' +
      'shows and no sub-card opens',
    async () => {
      const f = page();
      await f.ready();
      for (const section of ['aws', 'scanners', 'integrations']) {
        f.dispatch('threatlint:settings-section', { section });
        assert.deepEqual(f.panels(), ['integrations'], section);
      }
      assert.equal(f.$('integration-connect-dialog').open, undefined);
      assert.equal(f.$('management-connection-dialog').open, undefined);
    },
  );

  it(
    'Scenario: Given a section that names one integration, when it is opened, then ' +
      'Integrations shows with that integration sub-card open',
    async () => {
      const cases = [
        ['servicenow', 'servicenow-form'],
        ['github', 'github-form'],
        ['github-app', 'github-form'],
        ['ado', 'ado-form'],
        ['defectdojo', 'dojo-form'],
        ['sonarqube', 'sonar-form'],
      ];
      for (const [section, form] of cases) {
        const f = page();
        await f.ready();
        f.dispatch('threatlint:settings-section', { section });
        assert.deepEqual(f.panels(), ['integrations'], section);
        assert.deepEqual(f.shownForms(), [form], section);
      }
      const trackers = page();
      await trackers.ready();
      trackers.dispatch('threatlint:settings-section', { section: 'tracker-jira' });
      assert.deepEqual(trackers.panels(), ['integrations']);
      assert.equal(trackers.$('management-connection-dialog').open, true);
      assert.equal(trackers.$('management-connection-provider').value, 'jira');
      assert.equal(trackers.$('management-connection-provider').disabled, true);
    },
  );
});

describe('Feature: a secret can come from AWS Parameter Store, and only its name is sent', () => {
  it(
    'Scenario: Given the Secret source control, when Parameter Store is chosen and chosen back, ' +
      'then the secret input hides and is cleared, the parameter is required, and back again ' +
      'the secret input returns',
    async () => {
      const f = page();
      await f.ready();
      const select = f.$('snow-client-secret-source');
      f.$('snow-client-secret').value = 'typed-secret';
      select.value = 'parameter';
      select.dispatchEvent(new Event('change'));
      assert.equal(f.$('snow-client-secret-value').hidden, true);
      assert.equal(f.$('snow-client-secret-reference').hidden, false);
      assert.equal(f.$('snow-client-secret-parameter').required, true);
      assert.equal(f.$('snow-client-secret').value, '');
      select.value = 'value';
      select.dispatchEvent(new Event('change'));
      assert.equal(f.$('snow-client-secret-value').hidden, false);
      assert.equal(f.$('snow-client-secret-reference').hidden, true);
      assert.equal(f.$('snow-client-secret-parameter').required, false);
    },
  );

  it(
    'Scenario: Given a Jira connection whose token comes from Parameter Store, when Connect is ' +
      'clicked, then the post names the parameter, profile and region and carries no token; a ' +
      'blank parameter posts nothing',
    async () => {
      const saved = { id: 'jira-1', name: 'Jira', kind: 'tracker', provider: 'jira' };
      const f = page({
        routes: {
          '/api/management/connections/connect': () =>
            response({ connection: saved, connections: [saved] }),
        },
      });
      await f.ready();
      f.row('jira').querySelector('.integration-row-actions button').click();
      for (const input of f.$('management-connection-fields').querySelectorAll('input')) {
        input.value = 'value';
      }
      const select = f.$('management-connection-token-source');
      select.value = 'parameter';
      select.dispatchEvent(new Event('change'));
      f.$('management-connection-token').value = 'typed-but-hidden';
      const before = f.requests.length;
      f.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await until(() => f.$('management-connection-error').textContent !== '');
      assert.equal(
        f.$('management-connection-error').textContent,
        'Enter the AWS Parameter Store parameter name or ARN of the token.',
      );
      assert.deepEqual(f.requests.slice(before), []);
      f.$('management-connection-token-parameter').value = ' /team/jira/token ';
      f.$('management-connection-token-profile').value = ' sso ';
      f.$('management-connection-token-region').value = 'us-west-2';
      f.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await until(() => f.requests.length > before);
      const [post] = plain(f.requests.slice(before));
      assert.equal(post.url, '/api/management/connections/connect');
      assert.deepEqual(post.body.tokenParameter, {
        parameter: '/team/jira/token',
        profile: 'sso',
        region: 'us-west-2',
      });
      assert.equal(Object.hasOwn(post.body, 'token'), false);
      assert.equal(JSON.stringify(f.requests).includes('typed-but-hidden'), false);
    },
  );

  it(
    'Scenario: Given typed secrets and a chosen Parameter Store source, when the sub-card and ' +
      'the connection dialog close, then every secret input is empty and each source is back ' +
      'to typing the secret',
    async () => {
      const f = page();
      await f.ready();
      f.row('servicenow').querySelector('.integration-row-actions button').click();
      f.$('snow-client-secret').value = 'typed-secret';
      f.$('dojo-token').value = 'typed-token';
      for (const id of ['dojo-token', 'management-connection-token']) {
        f.$(`${id}-source`).value = 'parameter';
        f.$(`${id}-source`).dispatchEvent(new Event('change'));
        f.$(`${id}-parameter`).value = '/team/secret';
      }
      f.$('management-connection-token-source').value = 'parameter';
      f.$('integration-connect-dialog').close();
      f.$('integration-connect-dialog').dispatchEvent(new Event('close'));
      f.$('management-connection-dialog').dispatchEvent(new Event('close'));
      for (const id of SECRETS) {
        assert.equal(f.$(id).value, '', id);
        assert.equal(f.$(`${id}-source`).value, 'value', id);
        assert.equal(f.$(`${id}-parameter`).value, '', id);
        assert.equal(f.$(`${id}-reference`).hidden, true, id);
      }
    },
  );

  it(
    'Scenario: Given a hosted workspace, when the page loads, then no Secret source control is ' +
      'offered, since its server refuses Parameter Store',
    async () => {
      const hosted = page({ web: true });
      await hosted.ready();
      const local = page();
      await local.ready();
      for (const id of SECRETS) {
        assert.equal(hosted.$(`${id}-source`).hidden, true, id);
        assert.notEqual(local.$(`${id}-source`).hidden, true, id);
      }
    },
  );
});
