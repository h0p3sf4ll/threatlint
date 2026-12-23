'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  descendants,
  plain,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { loadManagementPage } = require('./helpers/management.cjs');

const ADMIN = { manageFindings: true, manageSettings: true, review: true, manageMembers: true };

// A copy of the helper in the sibling invariants files; shared helpers are not edited here.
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

/** The Metrics AVIT filter form that management.js clones, already typed into. */
function aggregateForm(document) {
  const form = document.register('avit-aggregate-form', 'form');
  const scm = child(document, child(document, form, 'label'), 'select', { name: 'scm' });
  child(document, scm, 'option', { value: 'github' }, 'GitHub');
  child(document, scm, 'option', { value: 'ado' }, 'Azure DevOps');
  for (const field of ['organization', 'project', 'repository', 'branch']) {
    const input = child(document, child(document, form, 'label'), 'input', {
      name: field,
      id: `avit-${field}`,
      list: `avit-sg-${field}`,
    });
    input.value = `typed-${field}`;
    const list = child(document, form, 'datalist', { id: `avit-sg-${field}` });
    child(document, list, 'option', { value: `stale-${field}` });
  }
  const submit = child(document, form, 'button', { type: 'submit' }, 'Load summary');
  submit.disabled = true;
  child(document, form, 'p', { id: 'avit-aggregate-dirty' });
  child(document, form, 'button', { id: 'avit-aggregate-configure' });
  return form;
}

function management({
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
  const document = createDocument({ autoCreate: true, Element: FormAwareElement });
  document.register('view-management').hidden = !visible;
  const original = aggregateForm(document);
  const options = document.register('fixture-connection-options');
  options.className = 'management-connection-options';
  child(document, options, 'input', { id: 'management-connection-enabled', type: 'checkbox' });
  const sections = document.register('fixture-settings-sections');
  sections.className = 'settings-sections';
  child(document, sections, 'form', { id: 'settings-form' });
  child(document, sections, 'form', { id: 'shared-library-form' });
  child(document, sections, 'form', { id: 'settings-servicenow-form' });
  document.register('fixture-admin', 'button').setAttribute('data-management-admin', '');
  document.register('fixture-write', 'button').setAttribute('data-management-write', '');
  let ready;
  const transport = async (url, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : undefined;
    requests.push({ url, method: init.method || 'GET', body, headers: init.headers });
    const route = routes[url];
    if (route) return route({ body, requests });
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
  const window = { ThreatlintProfile: profile, confirm: ask };
  loadManagementPage({
    document,
    window,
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
    setTimeout,
    clearTimeout,
    console,
  });
  const $ = id => document.getElementById(id);
  const booted = () => requests.some(request => request.url === '/api/access');
  return {
    document,
    $,
    requests,
    replaced,
    confirms,
    original,
    profile,
    booted,
    ready: async () => {
      ready();
      await until(booted);
      await settle(5);
    },
  };
}

const tracker = id => ({
  id,
  name: `${id} source`,
  kind: 'tracker',
  provider: 'github-issues',
  available: true,
  enabled: true,
});

describe('Feature: management boots after the profile and loads access first', () => {
  it('Scenario: Given the profile is not ready when the page boots then no request is made', async () => {
    const page = management({ visible: true });
    await settle(5);
    assert.equal(page.requests.length, 0);
    await page.ready();
    await until(() => page.requests.length >= 4);
    assert.equal(page.requests[0].url, '/api/access');
    assert.deepEqual(
      page.requests
        .slice(1, 4)
        .map(request => request.url)
        .sort(),
      ['/api/management/connections', '/api/management/findings', '/api/management/issue-sources'],
    );
  });

  it(
    'Scenario: Given the profile fetch is replaced after boot when a request is made then ' +
      'the new transport is used',
    async () => {
      const page = management();
      await page.ready();
      const later = [];
      const previous = page.profile.fetch;
      page.profile.fetch = async (url, init) => {
        later.push(url);
        return previous(url, init);
      };
      page.$('management-refresh').click();
      await until(() => later.length > 0);
      assert.deepEqual(later, ['/api/management/findings']);
    },
  );
});

describe('Feature: permission gating fails closed', () => {
  it(
    'Scenario: Given the access request fails when the page boots then every gated control ' +
      'is locked',
    async () => {
      const page = management({ access: { status: 500, error: 'Access unavailable' } });
      await page.ready();
      assert.equal(page.$('fixture-admin').disabled, true);
      assert.equal(page.$('fixture-write').disabled, true);
      assert.equal(page.$('settings-form').inert, true);
      assert.equal(page.$('settings-servicenow-form').inert, true);
      for (const id of ['runtime-scan-form', 'chat-form', 'fpreview-form', 'scanimport-form']) {
        assert.equal(page.$(id).inert, true, id);
      }
      assert.equal(page.$('management-current-role').textContent, 'Unavailable');
      assert.equal(page.document.body.classList.contains('management-viewer'), true);
      assert.equal(page.$('management-access-error').textContent, 'Access unavailable');
    },
  );

  it(
    'Scenario: Given an analyst when access loads then only review and finding controls ' +
      'unlock',
    async () => {
      const permissions = { read: true, review: true, manageFindings: true, manageSettings: false };
      const page = management({ access: { role: 'analyst', permissions } });
      await page.ready();
      assert.equal(page.$('fixture-admin').disabled, true);
      assert.equal(page.$('fixture-write').disabled, false);
      assert.equal(page.$('settings-form').inert, false);
      assert.equal(page.$('settings-servicenow-form').inert, true);
      assert.equal(page.$('runtime-scan-form').inert, false);
    },
  );

  it('Scenario: Given an analyst or a viewer, when access loads, then the Team library card stays theirs to use: they can sign out', async () => {
    for (const role of ['analyst', 'viewer']) {
      const permissions = { read: true, review: role === 'analyst', manageSettings: false };
      const page = management({ access: { role, permissions } });
      await page.ready();
      const card = page.$('shared-library-form');
      assert.equal(card.inert, false, role);
      assert.equal(card.classList.contains('management-readonly'), false, role);
    }
  });
});

describe('Feature: the shared AVIT filter form is cloned clean', () => {
  it(
    'Scenario: Given typed Metrics filters when management boots then the clone is reset ' +
      'and its suggestions emptied',
    async () => {
      const page = management();
      await page.ready();
      const clone = page.$('management-avit-form');
      assert.notEqual(clone, page.original);
      assert.equal(clone.resets, 1);
      assert.equal(page.original.resets, undefined);
      for (const list of clone.querySelectorAll('datalist')) {
        assert.equal(list.children.length, 0);
        assert.match(list.id, /^management-avit-sg-/);
      }
      for (const input of clone.querySelectorAll('[list]')) {
        assert.match(input.getAttribute('list'), /^management-avit-sg-/);
      }
      const originalLists = [...page.original.querySelectorAll('datalist')];
      assert.equal(
        originalLists.every(list => list.children.length === 1),
        true,
      );
    },
  );
});

/**
 * A fetch result that also carries response headers. The shared response() in helpers/dom.cjs has
 * none, and adding them there would change every suite.
 */
function withHeaders(data, init, headers) {
  const lower = Object.fromEntries(
    Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value]),
  );
  return { ...response(data, init), headers: { get: name => lower[name.toLowerCase()] ?? null } };
}

async function pullWith(status, options = {}) {
  const sources = Array.from({ length: 11 }, (_, index) => tracker(`source-${index}`));
  const failure = { error: 'Sign in again.' };
  const page = management({
    ...options,
    routes: {
      '/api/management/issue-sources': () => response({ sources, providers: [] }),
      '/api/management/findings/pull': () =>
        options.headers
          ? withHeaders(failure, { status }, options.headers)
          : response(failure, { status }),
    },
  });
  await page.ready();
  page.$('management-pull-refresh').click();
  await until(
    () =>
      page.$('management-pull-start').disabled === false ||
      page.$('management-pull-all').disabled === false,
  );
  page.$('management-pull-all').click();
  const before = page.requests.length;
  page.$('management-pull-start').click();
  await until(() => /account changed/.test(page.$('management-pull-status').textContent));
  return { page, after: page.requests.slice(before) };
}

describe('Feature: an expired session stops an issue pull', () => {
  it(
    'Scenario: Given a 401 on the first batch when pulling 11 sources then later batches and ' +
      'the inbox refresh are skipped',
    async () => {
      const { page, after } = await pullWith(401);
      assert.deepEqual(
        after.map(request => request.url),
        ['/api/management/findings/pull'],
      );
      assert.equal(after[0].body.sources.length, 10);
      assert.deepEqual(page.replaced, []);
    },
  );

  it('Scenario: Given a web profile when a pull gets 401 then the page goes to /login', async () => {
    const { page, after } = await pullWith(401, { web: true });
    assert.equal(after.length, 1);
    assert.deepEqual(page.replaced, ['/login']);
  });

  // Defect, pinned as it is today, and an open question: app.js navigates only when
  // X-Threatlint-Auth is "required" and otherwise stays on the page with the message, while
  // Management navigates on every 401 (now to the company login page). Whether to keep this,
  // match the shell, or have the gateway send the header is a product decision not taken here.
  it(
    'Scenario: Given a company web profile and no auth header when a pull gets 401 then the ' +
      'page still goes to the company login page',
    async () => {
      const company = { name: 'Acme', slug: 'acme' };
      const { page } = await pullWith(401, { web: true, company });
      assert.deepEqual(page.replaced, ['/c/acme/login']);
    },
  );

  it(
    'Scenario: Given a company web profile and the auth header when a pull gets 401 then the ' +
      'page goes to the company login page, as app.js does',
    async () => {
      const company = { name: 'Acme', slug: 'acme' };
      const headers = { 'X-Threatlint-Auth': 'required' };
      const { page, after } = await pullWith(401, { web: true, company, headers });
      assert.deepEqual(page.replaced, ['/c/acme/login']);
      assert.equal(after.length, 1, 'the pull still stops at the first batch');
    },
  );

  // Defect, pinned as it is today, and an open question: the gateway's membership-revoked 401
  // carries no auth header, so app.js would stay on the page, while Management still navigates
  // (now to the company login page). Keep, match the shell, or send the header: undecided.
  it(
    'Scenario: Given a company web profile when the access request gets the membership-revoked ' +
      '401 then the page goes to the company login page and the message is shown',
    async () => {
      const message = 'Your company membership changed. Sign in again.';
      const page = management({
        web: true,
        company: { name: 'Acme', slug: 'acme' },
        access: { status: 401, error: message },
      });
      await page.ready();
      assert.deepEqual(page.replaced, ['/c/acme/login']);
      assert.equal(page.$('management-access-error').textContent, message);
    },
  );

  it(
    'Scenario: Given an administrator who removes their own access when the server answers ' +
      'signedOut then the page goes to /login',
    async () => {
      const member = { subject: 'auth0|me', displayName: 'Me', role: 'administrator' };
      const access = {
        role: 'administrator',
        permissions: ADMIN,
        members: [member],
        roles: ['administrator', 'analyst', 'viewer'],
      };
      const page = management({
        web: true,
        access,
        company: { name: 'Acme', slug: 'acme' },
        routes: { '/api/access/members/auth0%7Cme': () => response({ signedOut: true }) },
      });
      await page.ready();
      [...page.$('management-members').querySelectorAll('button')]
        .find(item => item.textContent === 'Remove access')
        .click();
      await until(() => page.replaced.length > 0);
      assert.deepEqual(page.replaced, ['/login']);
    },
  );
});

const JIRA = {
  id: 'jira-1',
  name: 'Team Jira',
  kind: 'tracker',
  provider: 'jira',
  enabled: true,
  hasToken: true,
  token: 'leaked-secret',
  baseUrl: 'https://acme.example',
};

/**
 * The connections route listing one saved connection. The server describes Jira only, so every
 * other provider comes from the page's fallback list, as when the server lists none.
 */
function connectionRoutes(connection = JIRA, extra = {}) {
  const providers = [
    {
      id: 'jira',
      label: 'Jira',
      kind: 'tracker',
      fields: [
        { name: 'baseUrl', label: 'Site', type: 'url' },
        { name: 'token', label: 'Token', type: 'password' },
      ],
    },
  ];
  return {
    '/api/management/connections': () => response({ connections: [connection], providers }),
    ...extra,
  };
}

async function integrations(options = {}, connection = JIRA, extra = {}) {
  const page = management({ ...options, routes: connectionRoutes(connection, extra) });
  await page.ready();
  page.document.dispatchEvent(
    new DetailEvent('threatlint:settings-section', { detail: { section: 'integrations' } }),
  );
  await until(() => page.$('management-connections').querySelectorAll('button').length > 0);
  const find = label =>
    [...page.$('management-connections').querySelectorAll('button')].find(
      item => item.textContent === label,
    );
  return { page, find };
}

/** Opens the connect dialog of a catalogue row from its Connect button. */
function connectRow(page, row) {
  [...page.$('management-connections').querySelectorAll('li')]
    .find(item => item.dataset.integration === row)
    .querySelector('.integration-row-actions button')
    .click();
}

/** Chooses a select's option and tells its listeners, as the browser does. */
function choose(control, value) {
  control.value = value;
  control.dispatchEvent(new Event('change'));
}

function submitConnection(page) {
  page.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
}

/** The names of the fields the dialog rendered, hidden ones included, in order. */
function fieldNames(page) {
  return [...page.$('management-connection-fields').querySelectorAll('input, select')].map(
    control => control.name,
  );
}

/** The names of the secrets the dialog rendered: the static token row, then the built ones. */
function secretNames(page) {
  const row = page.$('management-connection-token-row');
  const token = !row.hidden || row.dataset.whenField ? ['token'] : [];
  return token.concat(
    [...page.$('management-connection-secrets').querySelectorAll('.secret-field')].map(
      wrap => wrap.dataset.secret,
    ),
  );
}

// One saved connection per secret: each is saved, and its public row says so but never holds it.
/** The row that connects a provider, where its id names another row (defectdojo is also the scanner row). */
const ROW_OF = Object.freeze({ defectdojo: 'defectdojo-tracker' });

const SAVED_SECRETS = [
  { secret: 'token', note: 'management-token-note', connection: JIRA, fields: ['baseUrl'] },
  {
    secret: 'password',
    note: 'management-connection-password-note',
    connection: {
      id: 'ado-1',
      name: 'Team Azure DevOps',
      kind: 'scm',
      provider: 'azure-devops',
      enabled: true,
      organization: 'your-organization',
      signIn: 'entra-password',
      username: 'name@example.com',
      tenantId: 'organizations',
      clientId: '00000000-0000-0000-0000-000000000000',
      hasPassword: true,
      password: 'leaked-secret',
    },
    fields: ['organization', 'signIn', 'username', 'tenantId', 'clientId'],
  },
  {
    secret: 'privateKey',
    note: 'management-connection-privateKey-note',
    connection: {
      id: 'app-1',
      name: 'Team App',
      kind: 'scm',
      provider: 'github-app',
      enabled: true,
      appId: '12345',
      installationId: '67890',
      hasPrivateKey: true,
      privateKey: 'leaked-secret',
    },
    fields: ['appId', 'installationId', 'baseUrl'],
  },
];
const secretControl = (page, secret) =>
  page.$(secret === 'token' ? 'management-connection-token' : `management-connection-${secret}`);

describe('Feature: saved connection secrets are never echoed', () => {
  for (const { secret, note, connection, fields } of SAVED_SECRETS) {
    it(`Scenario: Given a connection with a saved ${secret} when edited then no field holds it`, async () => {
      const { page, find } = await integrations({}, connection);
      find('Edit').click();
      assert.equal(page.$('management-connection-dialog').open, true);
      assert.equal(secretControl(page, secret).value, '');
      assert.equal(secretControl(page, secret).required, false);
      assert.deepEqual(fieldNames(page), fields);
      const controls = descendants(page.$('management-connection-fields'), element =>
        ['INPUT', 'SELECT', 'TEXTAREA'].includes(element.tagName),
      );
      assert.equal(
        controls.some(control => control.value === 'leaked-secret'),
        false,
      );
      assert.match(page.$(note).textContent, / is saved\. Leave this field empty to keep it/);
    });

    it(`Scenario: Given a typed ${secret} when the dialog closes then the field is cleared`, async () => {
      const { page, find } = await integrations({}, connection);
      find('Edit').click();
      secretControl(page, secret).value = 'typed-replacement';
      page.$('management-connection-dialog').dispatchEvent(new Event('close'));
      assert.equal(secretControl(page, secret).value, '');
    });

    it(`Scenario: Given an empty ${secret} field when an edit is saved then no secret is sent`, async () => {
      const { page, find } = await integrations({}, connection);
      find('Edit').click();
      submitConnection(page);
      await until(() => page.requests.some(request => request.method === 'POST'));
      const save = page.requests.find(request => request.method === 'POST');
      assert.equal(save.url, '/api/management/connections/connect');
      assert.equal(save.body.id, connection.id);
      for (const name of ['token', 'password', 'privateKey'])
        for (const key of [name, `${name}Parameter`])
          assert.equal(Object.hasOwn(save.body, key), false, key);
    });
  }
});

describe('Feature: the connection dialog renders the fields and secrets its provider describes', () => {
  for (const source of ['typed', 'parameter']) {
    it(
      `Scenario: Given the Azure DevOps sub-card, when Sign-in type is Username and password ` +
        `with a ${source} password, then username, tenant ID, client ID, password and the MFA ` +
        'warning show, the token row is hidden, and Connect posts the sign-in fields and the ' +
        'password as given, with no token and no hidden field',
      async () => {
        const { page } = await integrations({}, { ...JIRA, id: 'jira-x' });
        connectRow(page, 'azure-devops');
        const wrap = name =>
          [...page.$('management-connection-fields').querySelectorAll('.management-field')].find(
            item => item.dataset.field === name,
          );
        const password = [
          ...page.$('management-connection-secrets').querySelectorAll('.secret-field'),
        ].find(item => item.dataset.secret === 'password');
        const entra = ['username', 'tenantId', 'clientId'];
        assert.equal(page.$('management-field-signIn').value, 'pat');
        assert.deepEqual(
          entra.map(name => wrap(name).hidden),
          [true, true, true],
        );
        assert.equal(password.hidden, true);
        assert.equal(page.$('management-connection-token-row').hidden, false);
        assert.equal(page.$('management-connection-token').required, true);
        choose(page.$('management-field-signIn'), 'entra-password');
        assert.deepEqual(
          entra.map(name => [wrap(name).hidden, page.$(`management-field-${name}`).disabled]),
          [
            [false, false],
            [false, false],
            [false, false],
          ],
        );
        assert.equal(password.hidden, false);
        assert.match(
          password.querySelector('.field-warning').textContent,
          /multi-factor authentication/,
        );
        assert.equal(page.$('management-connection-token-row').hidden, true);
        assert.equal(page.$('management-connection-token').required, false);
        assert.equal(page.$('management-connection-password').required, true);
        page.$('management-field-organization').value = ' your-organization ';
        page.$('management-field-username').value = 'name@example.com';
        page.$('management-field-tenantId').value = 'organizations';
        page.$('management-field-clientId').value = '00000000-0000-0000-0000-000000000000';
        page.$('management-connection-token').value = 'hidden-token';
        if (source === 'typed') page.$('management-connection-password').value = ' pass word ';
        else {
          choose(page.$('management-connection-password-source'), 'parameter');
          page.$('management-connection-password-parameter').value = ' /your-team/ado/password ';
        }
        submitConnection(page);
        await until(() => page.requests.some(request => request.method === 'POST'));
        const save = plain(page.requests.find(request => request.method === 'POST'));
        assert.deepEqual(save.body, {
          name: 'Azure DevOps',
          provider: 'azure-devops',
          kind: 'scm',
          enabled: true,
          isDefault: false,
          organization: 'your-organization',
          signIn: 'entra-password',
          username: 'name@example.com',
          tenantId: 'organizations',
          clientId: '00000000-0000-0000-0000-000000000000',
          ...(source === 'typed'
            ? { password: ' pass word ' }
            : { passwordParameter: { parameter: '/your-team/ado/password' } }),
        });
        assert.equal(JSON.stringify(page.requests).includes('hidden-token'), false);
      },
    );
  }

  it(
    'Scenario: Given the Bitbucket row, when Hosting is Data Center, then the URL field ' +
      'replaces workspace and email, the post names bitbucket-server and the Bitbucket row ' +
      'shows it; on Edit the Hosting select is locked',
    async () => {
      const saved = {
        id: 'bb-1',
        name: 'Bitbucket Data Center',
        kind: 'scm',
        provider: 'bitbucket-server',
        enabled: true,
        hasToken: true,
        baseUrl: 'https://bitbucket.example.com',
      };
      const { page } = await integrations(
        {},
        { ...JIRA, id: 'jira-x' },
        {
          '/api/management/connections/connect': () =>
            response({ connection: saved, connections: [saved] }),
        },
      );
      const toasts = [];
      page.document.addEventListener('threatlint:toast', event => toasts.push(event.detail));
      connectRow(page, 'bitbucket');
      const select = page.$('management-connection-provider');
      assert.deepEqual(
        select.children[0].children.map(item => [item.value, item.textContent]),
        [
          ['bitbucket', 'Bitbucket Cloud'],
          ['bitbucket-server', 'Bitbucket Data Center'],
        ],
      );
      assert.equal(select.disabled, false);
      assert.equal(page.$('management-connection-provider-label').textContent, 'Hosting');
      assert.equal(page.$('management-connection-title').textContent, 'Connect Bitbucket Cloud');
      assert.deepEqual(fieldNames(page), ['organization', 'email']);
      choose(select, 'bitbucket-server');
      assert.deepEqual(fieldNames(page), ['baseUrl']);
      assert.equal(
        page.$('management-connection-title').textContent,
        'Connect Bitbucket Data Center',
      );
      assert.equal(page.$('management-connection-name').value, 'Bitbucket Data Center');
      assert.equal(
        page.$('management-connection-default-label').textContent,
        'Use as the default Bitbucket Data Center connection',
      );
      assert.equal(page.$('management-connection-token-label').textContent, 'HTTP access token');
      page.$('management-field-baseUrl').value = 'https://bitbucket.example.com';
      page.$('management-connection-token').value = 'typed-token';
      submitConnection(page);
      await until(() => toasts.length === 1);
      const save = plain(page.requests.find(request => request.method === 'POST'));
      assert.deepEqual(
        [save.body.provider, save.body.baseUrl, save.body.token, Object.hasOwn(save.body, 'email')],
        ['bitbucket-server', 'https://bitbucket.example.com', 'typed-token', false],
      );
      assert.deepEqual(plain(toasts), [{ message: 'Bitbucket connected.', error: false }]);
      assert.equal(page.$('integration-connections-bitbucket').hidden, false);
      [...page.$('integration-connections-bitbucket').querySelectorAll('button')]
        .find(item => item.textContent === 'Edit')
        .click();
      assert.deepEqual(
        select.children[0].children.map(item => item.value),
        ['bitbucket-server'],
      );
      assert.equal(select.disabled, true);
      assert.equal(page.$('management-connection-provider-label').textContent, 'Provider');
    },
  );

  for (const answer of ['the connections', 'nothing']) {
    it(
      `Scenario: Given an enabled non-default connection, when Set default is chosen and the ` +
        `server answers with ${answer}, then POST /connections/:id/default is sent and the card ` +
        'reads Default; the default and a disabled connection offer no Set default',
      async () => {
        const github = (id, extra) => ({
          id,
          name: `${id} name`,
          kind: 'scm',
          provider: 'github',
          enabled: true,
          ...extra,
        });
        let listed = [
          github('gh-1', { isDefault: true }),
          github('gh-2'),
          github('gh-3', { enabled: false }),
        ];
        const page = management({
          routes: {
            '/api/management/connections': () => response({ connections: listed, providers: [] }),
            '/api/management/connections/gh-2/default': () => {
              listed = [github('gh-1'), github('gh-2', { isDefault: true }), listed[2]];
              return response(answer === 'nothing' ? { ok: true } : { connections: listed });
            },
          },
        });
        await page.ready();
        page.document.dispatchEvent(
          new DetailEvent('threatlint:settings-section', { detail: { section: 'integrations' } }),
        );
        const card = id =>
          [...page.$('management-connections').querySelectorAll('article')].find(
            item => item.querySelector('strong').textContent === `${id} name`,
          );
        const offers = id =>
          [...card(id).querySelectorAll('button')].some(item => item.textContent === 'Set default');
        await until(() => card('gh-2'));
        assert.deepEqual(['gh-1', 'gh-2', 'gh-3'].map(offers), [false, true, false]);
        const toasts = [];
        page.document.addEventListener('threatlint:toast', event => toasts.push(event.detail));
        [...card('gh-2').querySelectorAll('button')]
          .find(item => item.textContent === 'Set default')
          .click();
        await until(() => toasts.length === 1);
        const post = plain(page.requests.find(request => request.url.endsWith('/default')));
        assert.deepEqual(
          [post.url, post.method, post.body],
          ['/api/management/connections/gh-2/default', 'POST', {}],
        );
        assert.deepEqual(plain(toasts), [
          { message: 'gh-2 name is now the default GitHub connection.', error: false },
        ]);
        assert.equal(card('gh-2').querySelector('.management-badge').textContent, 'Default');
        assert.deepEqual(['gh-1', 'gh-2', 'gh-3'].map(offers), [true, false, false]);
      },
    );
  }

  it(
    'Scenario: Given the server lists no providers, when the connect dialog opens for each ' +
      'provider the server registry publishes, then it renders exactly that provider field and ' +
      'secret names, so the fallback list mirrors the registry',
    async () => {
      const { PROVIDERS } = require('../lib/trackers/registry.cjs');
      const published = PROVIDERS.filter(item => !item.credentialSource && !item.pullOnly);
      const page = management();
      await page.ready();
      page.document.dispatchEvent(
        new DetailEvent('threatlint:settings-section', { detail: { section: 'integrations' } }),
      );
      await until(() => page.$('management-connections').querySelectorAll('li').length > 0);
      const rows = [...page.$('management-connections').querySelectorAll('li')].map(
        item => item.dataset.integration,
      );
      const rendered = [];
      for (const provider of published) {
        connectRow(
          page,
          ROW_OF[provider.id] ??
            (rows.includes(provider.id) ? provider.id : provider.id.split('-')[0]),
        );
        const select = page.$('management-connection-provider');
        if (select.value !== provider.id) choose(select, provider.id);
        rendered.push([provider.id, fieldNames(page), secretNames(page)]);
      }
      assert.deepEqual(
        rendered,
        published.map(provider => [
          provider.id,
          provider.fields.map(field => field.name),
          (provider.secrets ?? [{ name: 'token' }]).map(secret => secret.name),
        ]),
      );
    },
  );
});

const HOSTILE = '<img src=x onerror=alert(1)>';

describe('Feature: issue inbox and connection text stays text', () => {
  const connection = {
    id: 'jira-1',
    name: HOSTILE,
    kind: 'tracker',
    provider: 'jira',
    enabled: true,
    baseUrl: `https://acme.example/${HOSTILE}`,
  };
  const finding = (externalId, url) => ({
    id: externalId,
    externalId,
    title: HOSTILE,
    url,
    connectionId: 'jira-1',
    provider: 'jira',
    state: 'Open',
    issueType: HOSTILE,
  });
  const findings = [
    finding('ISSUE-1', 'https://acme.example/browse/ISSUE-1'),
    finding('ISSUE-2', 'javascript:alert(1)'),
    finding('ISSUE-3', 'http://acme.example/browse/ISSUE-3'),
    finding('ISSUE-4', 'https://user:secret@acme.example/browse/ISSUE-4'),
  ];
  const routes = {
    '/api/management/connections': () =>
      response({
        connections: [connection],
        providers: [{ id: 'jira', label: 'Jira', kind: 'tracker', fields: [] }],
      }),
    '/api/management/findings': () => response({ findings }),
  };

  it(
    'Scenario: Given hostile issue titles when the inbox renders then they are text and only ' +
      'the https link is offered',
    async () => {
      const page = management({ routes, visible: true });
      await page.ready();
      await until(() => page.$('management-findings').querySelectorAll('h3').length === 4);
      const inbox = page.$('management-findings');
      const titles = [...inbox.querySelectorAll('h3')].map(title => title.children[0]);
      assert.deepEqual(
        titles.map(title => title.tagName),
        ['A', 'SPAN', 'SPAN', 'SPAN'],
      );
      assert.deepEqual(
        titles.map(title => title.textContent),
        ['ISSUE-1', 'ISSUE-2', 'ISSUE-3', 'ISSUE-4'].map(id => `${id} · ${HOSTILE}`),
      );
      assert.equal(titles[0].href, 'https://acme.example/browse/ISSUE-1');
      assert.equal(titles[0].rel, 'noopener noreferrer');
      assert.equal(inbox.textContent.includes(`${HOSTILE} · Jira`), true);
      assert.equal(descendants(inbox, element => element.tagName === 'IMG').length, 0);
    },
  );

  it('Scenario: Given a hostile connection name when integrations render then it is text', async () => {
    const page = management({ routes });
    await page.ready();
    page.document.dispatchEvent(
      new DetailEvent('threatlint:settings-section', { detail: { section: 'integrations' } }),
    );
    await until(() => page.$('management-connections').querySelectorAll('strong').length > 0);
    const list = page.$('management-connections');
    assert.equal(list.querySelector('article strong').textContent, HOSTILE);
    assert.equal(
      list.querySelector('.management-connection-scope').textContent,
      `https://acme.example/${HOSTILE}`,
    );
    assert.equal(descendants(list, element => element.tagName === 'IMG').length, 0);
  });
});

describe('Feature: destructive management actions ask first', () => {
  it(
    'Scenario: Given the confirmation is declined when a connection is removed then nothing ' +
      'is deleted',
    async () => {
      const { page, find } = await integrations({ confirmAnswer: false });
      find('Remove').click();
      await settle(3);
      assert.match(page.confirms[0], /^Remove Team Jira\?/);
      assert.equal(
        page.requests.some(request => request.method === 'DELETE'),
        false,
      );
    },
  );

  it(
    'Scenario: Given the confirmation is accepted when a connection is removed then it is ' +
      'deleted',
    async () => {
      const { page, find } = await integrations();
      find('Remove').click();
      await until(() => page.requests.some(request => request.method === 'DELETE'));
      const removal = page.requests.find(request => request.method === 'DELETE');
      assert.equal(removal.url, '/api/management/connections/jira-1');
    },
  );

  for (const accepted of [false, true]) {
    it(
      `Scenario: Given the confirmation is ${accepted ? 'accepted' : 'declined'} when a ` +
        `member is removed then the deletion is ${accepted ? 'sent' : 'not sent'}`,
      async () => {
        const member = { subject: 'auth0|bob', displayName: 'Bob', role: 'analyst' };
        const access = {
          role: 'administrator',
          permissions: ADMIN,
          members: [member],
          roles: ['administrator', 'analyst', 'viewer'],
        };
        const company = { name: 'Acme', slug: 'acme' };
        const page = management({ access, company, confirmAnswer: accepted });
        await page.ready();
        const remove = [...page.$('management-members').querySelectorAll('button')].find(
          item => item.textContent === 'Remove access',
        );
        remove.click();
        await settle(5);
        assert.match(page.confirms[0], /^Remove Bob from Acme\?/);
        const deletions = page.requests.filter(request => request.method === 'DELETE');
        assert.deepEqual(
          deletions.map(request => request.url),
          accepted ? ['/api/access/members/auth0%7Cbob'] : [],
        );
      },
    );
  }
});

describe('Feature: management sends error false with a success toast', () => {
  it(
    'Scenario: Given a connection removal that succeeds and one that fails, when each toast ' +
      'is sent, then the success detail is { message, error: false } and the failure detail ' +
      '{ message, error: true }',
    async () => {
      let refuse = false;
      const page = management({
        routes: {
          ...connectionRoutes(),
          '/api/management/connections/jira-1': () =>
            refuse
              ? response({ error: 'Disable it instead.' }, { status: 409 })
              : response({ ok: true }),
        },
      });
      await page.ready();
      const details = [];
      page.document.addEventListener('threatlint:toast', event => details.push(event.detail));
      page.document.dispatchEvent(
        new DetailEvent('threatlint:settings-section', { detail: { section: 'integrations' } }),
      );
      const remove = () =>
        [...page.$('management-connections').querySelectorAll('button')].find(
          item => item.textContent === 'Remove',
        );
      await until(() => remove());
      remove().click();
      await until(() => details.length === 1);
      refuse = true;
      await until(() => remove() && !remove().disabled);
      remove().click();
      await until(() => details.length === 2);
      assert.deepEqual(
        details.map(detail => Object.keys(detail)),
        [
          ['message', 'error'],
          ['message', 'error'],
        ],
      );
      assert.deepEqual(plain(details), [
        { message: 'Connection removed.', error: false },
        { message: 'Disable it instead.', error: true },
      ]);
    },
  );
});

describe('Feature: workspace labels read Windows and POSIX paths', () => {
  it(
    'Scenario: Given saved sessions on both path styles when a ticket is created then each ' +
      'shows its last two segments',
    async () => {
      const sessions = [
        { id: 's1', repoPath: 'C:\\Users\\dev\\repos\\shop', reportCount: 1 },
        { id: 's2', repoPath: '/home/dev/work/api/', reportCount: 2 },
        { id: 's3', repoPath: '/home/dev/empty', reportCount: 0 },
      ];
      const page = management({
        routes: {
          '/api/sessions': () => response(sessions),
          '/api/session/s1/reports': () => response([]),
        },
      });
      await page.ready();
      page.$('management-create').click();
      await until(() => page.$('management-ticket-workspace').children.length > 1);
      const labels = page
        .$('management-ticket-workspace')
        .children.map(option => option.textContent);
      assert.deepEqual(labels, ['Choose a report workspace', 'repos/shop', 'work/api']);
    },
  );
});

// These pins back web/tests/ui-events.json: settings-section also arrives straight from
// insights.js, without the shell's section allowlist in front of it.
describe('Feature: management maps settings sections and opens tickets from events', () => {
  it(
    'Scenario: Given settings-section sent directly, when each section arrives, then it picks ' +
      'its category and an unknown section falls back to general',
    async () => {
      const page = management();
      await page.ready();
      const categories = ['general', 'integrations', 'access'];
      const panels = categories.map(category =>
        child(page.document, page.document.body, 'div', { 'data-settings-panel': category }),
      );
      const shown = () =>
        panels.filter(panel => !panel.hidden).map(panel => panel.dataset.settingsPanel);
      const cases = [
        ['tracker-github', 'integrations'],
        ['servicenow', 'integrations'],
        ['github', 'integrations'],
        ['aws', 'integrations'],
        ['scanners', 'integrations'],
        ['access', 'access'],
        ['__proto__', 'general'],
        ['model', 'general'],
      ];
      for (const [section, category] of cases) {
        page.document.dispatchEvent(
          new DetailEvent('threatlint:settings-section', { detail: { section } }),
        );
        assert.deepEqual(shown(), [category], section);
      }
    },
  );

  it(
    'Scenario: Given a finding in a report, when ticket-create arrives, then connections are ' +
      'loaded and the create-ticket dialog opens',
    async () => {
      const page = management();
      await page.ready();
      const since = page.requests.length;
      page.document.dispatchEvent(
        new DetailEvent('threatlint:ticket-create', {
          detail: { reportId: 'r1', sessionId: 's1', findingId: 'F-1' },
        }),
      );
      await until(() => page.$('management-ticket-title').textContent === 'Create a ticket');
      assert.equal(page.requests[since].url, '/api/management/connections');
    },
  );
});
