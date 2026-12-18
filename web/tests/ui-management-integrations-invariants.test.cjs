'use strict';

// Characterization tests for the Integrations part of the Settings page
// (web/public/management-integrations.js, wired by management.js): the connect sub-card that shows
// one integration's form, the row status that threatlint:integration-status and
// threatlint:integration-connected keep in step, the Settings sections that open a sub-card, and
// the Secret source control beside each secret input. Each runs the real Management scripts in the
// fake DOM against a profile transport that records every request.

const fs = require('node:fs');
const path = require('node:path');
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

const DOCS = path.join(__dirname, '..', '..', 'docs');
const ADMIN = { manageFindings: true, manageSettings: true, review: true, manageMembers: true };
const ANALYST = { review: true, manageFindings: true, manageSettings: false };
const CATEGORIES = ['general', 'integrations', 'access'];
// The single-configuration forms of the connect sub-card, as index.html has them.
const FORMS = ['servicenow-form', 'dojo-form', 'sonar-form'];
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
  // The sub-card holds the forms, so what is typed into them reaches its listeners.
  const body = document.register('integration-connect-body');
  document.register('integration-connect-dialog', 'dialog').append(body);
  for (const id of FORMS) {
    const form = child(document, body, 'form', { id });
    form.hidden = true;
    child(document, form, 'p', { id: `${id}-alert`, role: 'alert' }, 'An earlier error');
    if (id === 'servicenow-form') secretField(document, form, 'snow-client-secret');
    if (id === 'dojo-form') {
      child(document, form, 'input', { id: 'dojo-url', type: 'url' });
      secretField(document, form, 'dojo-token');
    }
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
    setTimeout,
    clearTimeout,
    console,
  });
  const $ = id => document.getElementById(id);
  const dispatch = (name, detail) => document.dispatchEvent(new DetailEvent(name, { detail }));
  const row = id =>
    [...$('management-connections').querySelectorAll('li')].find(
      item => item.dataset.integration === id,
    );
  const status = id => [
    row(id).querySelector('.integration-status').textContent,
    row(id).querySelector('.integration-row-actions button').textContent,
  ];
  const shownForms = () =>
    [...$('integration-connect-body').querySelectorAll('form')]
      .filter(form => !form.hidden)
      .map(form => form.id);
  const panels = () =>
    [...document.querySelectorAll('[data-settings-panel]')]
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
      assert.equal(f.$('integration-connect-eyebrow').textContent, 'ISSUE TRACKERS');
      assert.equal(f.$('integration-connect-title').textContent, 'Connect ServiceNow AVR');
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
      await until(() => trackers.$('management-connection-dialog').open === true);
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
    'Scenario: Given a hosted workspace, when the page loads and the GitHub App dialog builds ' +
      'its private key, then no Secret source control is offered, since its server refuses ' +
      'Parameter Store',
    async () => {
      const hosted = page({ web: true });
      await hosted.ready();
      const local = page();
      await local.ready();
      for (const f of [hosted, local])
        f.row('github-app').querySelector('.integration-row-actions button').click();
      for (const id of [...SECRETS, 'management-connection-privateKey']) {
        assert.equal(hosted.$(`${id}-source`).hidden, true, id);
        assert.notEqual(local.$(`${id}-source`).hidden, true, id);
      }
    },
  );
});

/** A saved connection as GET /api/management/connections lists it. */
function saved(provider, overrides = {}) {
  const kind = ['jira', 'azure-boards', 'github-issues'].includes(provider) ? 'tracker' : 'scm';
  return {
    id: `${provider}-1`,
    name: `${provider} prod`,
    provider,
    kind,
    enabled: true,
    ...overrides,
  };
}

/**
 * A connections route that lists nothing until hold() is called; after that each load waits for
 * release(), which lists connections, so a deep link arrives before its saved connections do.
 */
function heldConnections(connections) {
  let held = false;
  let release;
  const gate = new Promise(resolve => {
    release = resolve;
  });
  return {
    hold: () => {
      held = true;
    },
    release: () => release(),
    route: async () => {
      if (held) await gate;
      return response({ connections: held ? connections : [], providers: [] });
    },
  };
}

describe('Feature: a link to a connected provider shows its saved connections', () => {
  it(
    'Scenario: Given a provider with a saved connection that is still loading, when a section ' +
      'names it, then no blank connect dialog opens and its row shows its connections, scrolled ' +
      'into view with the focus on Manage',
    async () => {
      const cases = [
        ['tracker-jira', 'jira'],
        ['jira', 'jira'],
        ['github-issues', 'github-issues'],
        ['tracker-github', 'github-issues'],
        ['azure-boards', 'azure-boards'],
        ['tracker-azure-devops', 'azure-boards'],
        ['azure-devops', 'azure-devops'],
        ['ado', 'azure-devops'],
        ['github', 'github-app'],
        ['github-app', 'github-app'],
        ['github-enterprise-cloud', 'github-enterprise-cloud'],
        ['github-enterprise-server', 'github-enterprise-server'],
        ['gitlab', 'gitlab'],
        // A row may hold several providers: a Bitbucket Data Center connection is listed under
        // the Bitbucket row.
        ['bitbucket', 'bitbucket', 'bitbucket-server'],
      ];
      for (const [section, row, provider = row] of cases) {
        const connections = heldConnections([saved(provider)]);
        const f = page({ routes: { '/api/management/connections': connections.route } });
        await f.ready();
        connections.hold();
        f.dispatch('threatlint:settings-section', { section });
        await settle(5);
        assert.equal(f.$('management-connection-dialog').open, undefined, section);
        connections.release();
        await until(() => f.row(row).querySelector('.integration-connections') !== null);
        await settle(5);
        const manage = f.row(row).querySelector('.integration-row-actions button');
        assert.equal(f.$('management-connection-dialog').open, undefined, section);
        assert.deepEqual(f.status(row), ['Connected', 'Manage'], section);
        assert.equal(f.$(`integration-connections-${row}`).hidden, false, section);
        assert.equal(manage.getAttribute('aria-expanded'), 'true', section);
        assert.equal(f.row(row).scrolled, true, section);
        assert.equal(f.document.activeElement, manage, section);
      }
    },
  );

  it(
    'Scenario: Given a provider with no saved connection, when a section names it, then the ' +
      'connect dialog opens for it once the connections have loaded',
    async () => {
      const connections = heldConnections([saved('github-issues')]);
      const f = page({ routes: { '/api/management/connections': connections.route } });
      await f.ready();
      connections.hold();
      f.dispatch('threatlint:settings-section', { section: 'tracker-jira' });
      await settle(5);
      assert.equal(f.$('management-connection-dialog').open, undefined);
      connections.release();
      await until(() => f.$('management-connection-dialog').open === true);
      assert.equal(f.$('management-connection-provider').value, 'jira');
      assert.equal(f.$('management-connection-id').value, '');
    },
  );
});

describe('Feature: only enabled connections count as connected', () => {
  it(
    'Scenario: Given a provider whose only connection is disabled and one with an enabled and a ' +
      'disabled connection, when the rows render, then the first offers Connect with its ' +
      'disabled connection in view and the second counts one connection',
    async () => {
      const connections = [
        saved('jira', { enabled: false }),
        saved('github-issues'),
        saved('github-issues', { id: 'github-issues-2', name: 'old', enabled: false }),
      ];
      const f = page({
        routes: {
          '/api/management/connections': () => response({ connections, providers: [] }),
        },
      });
      await f.ready();
      await until(() => f.row('jira').querySelector('.integration-connections') !== null);
      assert.deepEqual(f.status('jira'), ['Not connected', 'Connect']);
      const jira = f.$('integration-connections-jira');
      assert.equal(jira.hidden, false);
      assert.deepEqual(
        [...jira.querySelectorAll('.management-badge')].map(badge => badge.textContent),
        ['Disabled'],
      );
      assert.equal(jira.querySelector('.integration-connect-another'), null);
      assert.deepEqual(f.status('github-issues'), ['Connected', 'Manage']);
      assert.deepEqual(
        [
          ...f
            .$('integration-connections-github-issues')
            .querySelectorAll('.management-connection .management-badge'),
        ].map(badge => badge.textContent),
        ['Enabled', 'Disabled'],
      );
      f.row('jira').querySelector('.integration-row-actions button').click();
      assert.equal(f.$('management-connection-dialog').open, true);
      assert.equal(f.$('management-connection-provider').value, 'jira');
    },
  );
});

describe('Feature: the open sub-card keeps up with its integration status', () => {
  it(
    'Scenario: Given a deep link that opens DefectDojo before its status loads, when the status ' +
      'says it is connected, then the sub-card is renamed Manage and offers to save and reconnect',
    async () => {
      const f = page();
      await f.ready();
      f.dispatch('threatlint:settings-section', { section: 'defectdojo' });
      assert.equal(f.$('integration-connect-title').textContent, 'Connect DefectDojo');
      f.dispatch('threatlint:integration-status', { integration: 'defectdojo', connected: true });
      assert.equal(f.$('integration-connect-title').textContent, 'Manage DefectDojo');
      assert.equal(
        f.$('dojo-form').querySelector('button[type="submit"]').textContent,
        'Save and reconnect',
      );
      f.dispatch('threatlint:integration-status', { integration: 'semgrep', connected: true });
      assert.equal(f.$('integration-connect-title').textContent, 'Manage DefectDojo');
    },
  );

  it(
    'Scenario: Given a URL typed into the open DefectDojo sub-card, when its settings load fills ' +
      'the form and announces the status, then the typed URL stays; once the sub-card closes, ' +
      'the next load fills it again',
    async () => {
      const f = page();
      await f.ready();
      f.row('defectdojo').querySelector('.integration-row-actions button').click();
      const url = f.$('dojo-url');
      url.value = 'https://typed.example';
      url.dispatchEvent(new Event('input', { bubbles: true }));
      const token = f.$('dojo-token');
      token.value = 'typed-token';
      token.dispatchEvent(new Event('input', { bubbles: true }));
      url.value = 'https://saved.example';
      token.value = '';
      f.dispatch('threatlint:integration-status', { integration: 'defectdojo', connected: true });
      assert.equal(url.value, 'https://typed.example');
      // A secret input is never kept, so it is not put back either.
      assert.equal(token.value, '');
      f.$('integration-connect-dialog').close();
      f.$('integration-connect-dialog').dispatchEvent(new Event('close'));
      f.row('defectdojo').querySelector('.integration-row-actions button').click();
      url.value = 'https://saved.example';
      f.dispatch('threatlint:integration-status', { integration: 'defectdojo', connected: true });
      assert.equal(url.value, 'https://saved.example');
    },
  );
});

describe('Feature: the keyboard focus survives the rows being rebuilt', () => {
  it(
    'Scenario: Given the focus on a row button, when another integration status arrives, then ' +
      'the focus is on the same row new button',
    async () => {
      const f = page();
      await f.ready();
      f.row('semgrep').querySelector('.integration-row-actions button').focus();
      f.dispatch('threatlint:integration-status', { integration: 'sonarqube', connected: true });
      const button = f.row('semgrep').querySelector('.integration-row-actions button');
      assert.equal(f.document.activeElement, button);
      assert.equal(f.$('management-connections').contains(button), true);
    },
  );

  it(
    'Scenario: Given a DefectDojo connect from its row, when it succeeds, then the focus is on ' +
      'the row new Manage button',
    async () => {
      const f = page();
      await f.ready();
      const opener = f.row('defectdojo').querySelector('.integration-row-actions button');
      opener.click();
      // The browser hands the focus back to the opener when the sub-card closes.
      opener.focus();
      f.dispatch('threatlint:integration-connected', { integration: 'defectdojo' });
      const manage = f.row('defectdojo').querySelector('.integration-row-actions button');
      assert.notEqual(manage, opener);
      assert.equal(manage.textContent, 'Manage');
      assert.equal(f.document.activeElement, manage);
    },
  );

  it(
    'Scenario: Given a Jira connect from its row, when the server saves it, then the focus is on ' +
      'the row Manage button with its connections shown',
    async () => {
      const connection = saved('jira');
      const f = page({
        routes: {
          '/api/management/connections/connect': () =>
            response({ connection, connections: [connection] }),
        },
      });
      await f.ready();
      const opener = f.row('jira').querySelector('.integration-row-actions button');
      opener.click();
      opener.focus();
      for (const input of f.$('management-connection-fields').querySelectorAll('input')) {
        input.value = 'value';
      }
      f.$('management-connection-token').value = 'typed-token';
      f.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await until(() => f.status('jira')[1] === 'Manage');
      const manage = f.row('jira').querySelector('.integration-row-actions button');
      assert.equal(f.document.activeElement, manage);
      assert.equal(f.$('integration-connections-jira').hidden, false);
    },
  );
});

describe('Feature: settings the CLI saved are imported only when asked, on a local Workbench', () => {
  // guide: the user guide that tells people to choose the control, by its visible label.
  for (const [row, source, listed, imported, guide] of [
    ['azure-devops', 'ado', ['your-organization'], ['your-organization'], null],
    ['github-app', 'github-app', [{ name: 'App 12345' }], [], 'github-app.md'],
  ]) {
    it(
      `Scenario: Given ${source} settings the CLI saved, when Integrations loads locally and ` +
        'Import is chosen, then the row offers Import, which posts once, reloads the ' +
        'connections, toasts the result and is gone; a hosted workspace is never asked',
      async () => {
        const url = `/api/management/connections/import/${source}`;
        let done = false;
        const routes = {
          [url]: ({ body }) => {
            if (!body) return response({ items: done ? [] : listed });
            done = true;
            return response({ imported });
          },
        };
        const hosted = page({ web: true, routes });
        await hosted.ready();
        await settle(5);
        assert.equal(
          hosted.requests.some(request =>
            request.url.startsWith('/api/management/connections/import'),
          ),
          false,
        );
        const f = page({ routes });
        await f.ready();
        const offered = () => f.row(row).querySelector('.integration-import');
        await until(offered);
        assert.equal(offered().textContent, 'Import');
        if (guide)
          assert.match(
            fs.readFileSync(path.join(DOCS, guide), 'utf8'),
            /\*\*Import\*\* on the row/,
          );
        const before = f.requests.length;
        offered().click();
        await until(() => f.toasts().length === 1);
        assert.deepEqual(
          plain(f.requests.slice(before)).map(request => [
            request.method,
            request.url,
            request.body,
          ]),
          [
            ['POST', url, {}],
            ['GET', '/api/management/connections', undefined],
          ],
        );
        assert.deepEqual(f.toasts(), [
          {
            message: imported.length
              ? 'Imported your-organization.'
              : 'GitHub App settings imported.',
            error: false,
          },
        ]);
        assert.equal(offered(), null);
      },
    );
  }
});
