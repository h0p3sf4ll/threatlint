'use strict';

// Specifications for the composition of the Management page: management.js registers
// createManagement(env, parts) on window.ThreatlintManagement, and its page entry calls it once,
// after the profile is ready, with the page's own globals as env.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const acorn = require('acorn');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  loadPublicScript,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { loadManagementPage, managementScripts } = require('./helpers/management.cjs');

const HANDLE = [
  'boot',
  'state',
  'issuePull',
  'loadIssueSources',
  'loadFindings',
  'loadAccess',
  'pullIssues',
  'invalidateIssuePull',
  'renderFindings',
  'renderConnections',
  'trackerConnections',
  'openConnection',
  'openTicket',
  'pullRequests',
  'safeLink',
  'syncFindings',
];
const ADMIN = { manageFindings: true, manageSettings: true, review: true };
// What window.ThreatlintManagement holds once every Management script has run, sorted.
const PARTS = [
  'createAccessPanel',
  'createConnections',
  'createGithubAccessPanel',
  'createIntegrations',
  'createManagement',
  'createMembersPanel',
  'createModelPanel',
  'createOrganizationPanel',
  'createPullRequests',
  'createTicketDialogs',
];

class FormAwareElement extends FakeElement {
  get elements() {
    return { namedItem: name => this.querySelector(`[name="${name}"]`) };
  }
}

/**
 * A page document: every id is handed out except those in `absent`. It counts document
 * listeners and clones of the Metrics AVIT form, and holds that form with the fields the clone
 * reads.
 */
function pageDocument({ absent = [], visible = true } = {}) {
  const document = createDocument({ autoCreate: true, Element: FormAwareElement });
  const lookup = document.getElementById.bind(document);
  document.getElementById = id => (absent.includes(id) ? null : lookup(id));
  const listeners = [];
  const add = document.addEventListener.bind(document);
  document.addEventListener = (name, ...rest) => {
    listeners.push(name);
    return add(name, ...rest);
  };
  document.register('view-management').hidden = !visible;
  const form = document.register('avit-aggregate-form', 'form');
  const clones = [];
  const clone = form.cloneNode.bind(form);
  form.cloneNode = deep => {
    const copy = clone(deep);
    clones.push(copy);
    return copy;
  };
  for (const name of ['scm', 'organization', 'project', 'repository', 'branch']) {
    const label = document.createElement('label');
    const input = document.createElement(name === 'scm' ? 'select' : 'input');
    input.setAttribute('name', name);
    label.append(input);
    form.append(label);
  }
  for (const [tag, attributes] of [
    ['button', { type: 'submit' }],
    ['p', { id: 'avit-aggregate-dirty' }],
    ['button', { id: 'avit-aggregate-configure' }],
  ]) {
    const element = document.createElement(tag);
    for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
    form.append(element);
  }
  return { document, listeners, clones };
}

/** A profile whose transport records each request; ready never settles unless given. */
function profileWith(requests, ready = new Promise(() => {})) {
  return {
    ready,
    user: null,
    fetch: async url => {
      requests.push(url);
      if (url === '/api/access') return response({ role: 'administrator', permissions: ADMIN });
      if (url === '/api/management/connections') return response({ connections: [] });
      if (url === '/api/management/findings') return response({ findings: [] });
      if (url === '/api/management/issue-sources') return response({ sources: [] });
      return response({});
    },
  };
}

const unscoped = () => {
  throw new Error('Unscoped transport must not be used');
};

/** Loads management.js into a page whose globals are `page`, as index.html runs it. */
function load(page) {
  const globals = {
    location: { replace() {} },
    confirm: () => true,
    fetch: unscoped,
    FormData: class {
      [Symbol.iterator]() {
        return [][Symbol.iterator]();
      }
    },
    CustomEvent: DetailEvent,
    URL,
    URLSearchParams,
    AbortController,
    setTimeout,
    clearTimeout,
    console,
    ...page,
  };
  loadManagementPage(globals);
  return globals;
}

/** env as the page entry builds it, from a page's globals and the kernel it loaded. */
const envOf = globals => ({
  document: globals.document,
  window: globals.window,
  location: globals.location,
  confirm: globals.confirm,
  FormData: globals.FormData,
  CustomEvent: globals.CustomEvent,
  setTimeout: globals.setTimeout,
  clearTimeout: globals.clearTimeout,
  node: globals.window.ThreatlintKernel.el,
  checkedHttpsUrl: globals.window.ThreatlintKernel.checkedHttpsUrl,
  modelName: globals.window.ThreatlintKernel.modelName,
});

describe('Feature: management.js registers createManagement and freezes its namespace', () => {
  it('Scenario: Given the page scripts have run, when the namespace is read, then it is frozen and holds createManagement and the factories of the parts', () => {
    const requests = [];
    const { document } = pageDocument();
    const window = { ThreatlintProfile: profileWith(requests) };
    load({ document, window });
    assert.equal(Object.isFrozen(window.ThreatlintManagement), true);
    assert.equal(typeof window.ThreatlintManagement.createManagement, 'function');
    assert.deepEqual(Object.keys(window.ThreatlintManagement).sort(), PARTS);
  });
});

describe('Feature: createManagement builds the page without side effects', () => {
  it('Scenario: Given a fake env, when createManagement is called, then no request is sent, the AVIT form is not cloned, and the handle exposes boot and the fifteen names the pull tests read', () => {
    const requests = [];
    const page = pageDocument();
    const window = { ThreatlintProfile: profileWith(requests) };
    const globals = load({ document: page.document, window });
    const before = page.listeners.length;
    const handle = window.ThreatlintManagement.createManagement(
      envOf(globals),
      window.ThreatlintManagement,
    );
    assert.deepEqual(requests, []);
    assert.equal(page.clones.length, 0);
    assert.deepEqual(Object.keys(handle), HANDLE);
    assert.deepEqual(page.listeners.slice(before), [
      'threatlint:member-changed',
      'threatlint:view',
      'threatlint:signed-in',
      'threatlint:settings-section',
      'threatlint:context',
      'threatlint:ticket-create',
      'threatlint:ticket-push',
      'threatlint:integration-status',
      'threatlint:integration-connected',
    ]);
  });

  it('Scenario: Given env whose document and window are not the page globals, when the page is created and booted, then only env is used', async () => {
    const requests = [];
    const global = pageDocument({ absent: ['view-management'] });
    const globals = load({
      document: global.document,
      window: { ThreatlintProfile: { ready: Promise.resolve(), fetch: unscoped } },
    });
    const own = pageDocument();
    const env = {
      ...envOf(globals),
      document: own.document,
      window: { ThreatlintProfile: profileWith(requests) },
    };
    const handle = globals.window.ThreatlintManagement.createManagement(
      env,
      globals.window.ThreatlintManagement,
    );
    await handle.boot();
    assert.deepEqual(global.listeners, []);
    assert.equal(own.listeners.includes('threatlint:view'), true);
    assert.equal(own.clones.length, 1);
    assert.equal(requests[0], '/api/access');
  });

  it('Scenario: Given env whose node is a spy around the kernel el and whose window has no kernel, when the page is booted with a connection, findings and an issue source, then the root and the parts build every element with that spy and with nothing else', async () => {
    const requests = [];
    const page = pageDocument();
    const globals = load({
      document: page.document,
      window: { ThreatlintProfile: { ready: new Promise(() => {}), fetch: unscoped } },
    });
    const { el, checkedHttpsUrl } = globals.window.ThreatlintKernel;
    const { document } = page;
    // Every element the page creates is created by the spy, or by the fake document handing out
    // a stand-in for an id; anything else is a local helper that management.js must not have.
    let inside = 0;
    let outside = 0;
    const built = [];
    const node = (...args) => {
      inside += 1;
      try {
        const element = el(...args);
        built.push(element);
        return element;
      } finally {
        inside -= 1;
      }
    };
    const create = document.createElement.bind(document);
    document.createElement = tag => {
      if (!inside) outside += 1;
      return create(tag);
    };
    const register = document.register.bind(document);
    document.register = (...args) => {
      inside += 1;
      try {
        return register(...args);
      } finally {
        inside -= 1;
      }
    };
    const profile = {
      ready: Promise.resolve(),
      user: null,
      fetch: async url => {
        requests.push(url);
        if (url === '/api/access') return response({ role: 'administrator', permissions: ADMIN });
        if (url === '/api/management/connections') {
          return response({
            connections: [{ id: 'jira-1', kind: 'tracker', provider: 'jira', name: 'Jira' }],
          });
        }
        if (url === '/api/management/findings') {
          return response({
            findings: [
              { externalId: 'SEC-1', title: 'Safe', url: 'https://tracker.example/SEC-1' },
              { externalId: 'SEC-2', title: 'Hostile', url: 'javascript:alert(1)' },
            ],
          });
        }
        if (url === '/api/management/issue-sources') {
          return response({
            sources: [
              { id: 'jira-1', name: 'Jira', kind: 'tracker', provider: 'jira', available: true },
            ],
          });
        }
        return response({});
      },
    };
    const env = {
      ...envOf(globals),
      window: { ThreatlintProfile: profile },
      node,
      checkedHttpsUrl,
    };
    const handle = globals.window.ThreatlintManagement.createManagement(
      env,
      globals.window.ThreatlintManagement,
    );
    await handle.boot();
    await settle(5);
    assert.equal(requests.includes('/api/management/issue-sources'), true);
    assert.equal(outside, 0);
    const classes = built.map(element => element.className);
    assert.equal(classes.includes('management-connection'), true);
    assert.equal(classes.includes('management-finding'), true);
    assert.equal(classes.includes('management-pull-source'), true);
    // The findings render more than once while boot loads; each time only the safe link is one.
    const links = built.filter(element => element.tagName === 'A');
    assert.deepEqual([...new Set(links.map(link => link.href))], ['https://tracker.example/SEC-1']);
  });

  for (const visible of [true, false]) {
    it(`Scenario: Given a created handle and a ${visible ? 'visible' : 'hidden'} Management view, when boot runs, then access is requested first${visible ? ' and connections, findings and issue sources follow' : ' and nothing else'}`, async () => {
      const requests = [];
      const page = pageDocument({ visible });
      const window = { ThreatlintProfile: profileWith(requests) };
      const globals = load({ document: page.document, window });
      const handle = window.ThreatlintManagement.createManagement(
        envOf(globals),
        window.ThreatlintManagement,
      );
      await handle.boot();
      assert.equal(requests[0], '/api/access');
      assert.deepEqual(
        requests.slice(1),
        visible
          ? [
              '/api/management/connections',
              '/api/management/findings',
              '/api/management/issue-sources',
            ]
          : [],
      );
    });
  }
});

describe('Feature: the page entry creates Management once, after the profile', () => {
  it('Scenario: Given the Management view and a ready profile, when the script runs, then the page is created once and booted', async () => {
    const requests = [];
    const page = pageDocument();
    load({
      document: page.document,
      window: { ThreatlintProfile: profileWith(requests, Promise.resolve()) },
    });
    await settle(10);
    assert.equal(page.listeners.filter(name => name === 'threatlint:view').length, 1);
    assert.equal(page.clones.length, 1);
    assert.equal(requests.filter(url => url === '/api/access').length, 1);
  });

  it('Scenario: Given no Management view, when the script runs, then nothing is created and nothing is requested', async () => {
    const requests = [];
    const page = pageDocument({ absent: ['view-management'] });
    load({
      document: page.document,
      window: { ThreatlintProfile: profileWith(requests, Promise.resolve()) },
    });
    await settle(10);
    assert.deepEqual(page.listeners, []);
    assert.deepEqual(requests, []);
  });

  it('Scenario: Given a profile whose ready promise rejects, when the script runs, then nothing is created and nothing is requested', async () => {
    const requests = [];
    const page = pageDocument();
    load({
      document: page.document,
      window: { ThreatlintProfile: profileWith(requests, Promise.reject(new Error('signed out'))) },
    });
    await settle(10);
    assert.deepEqual(page.listeners, []);
    assert.deepEqual(requests, []);
  });
});

describe('Feature: the tests load the Management scripts as index.html does', () => {
  it('Scenario: Given index.html, when its Management scripts are listed, then they are its /management*.js tags in document order, and the loader runs the kernel before them', () => {
    const html = [
      '<script src="/ui-kernel.js" defer></script>',
      '<script src="/management-b.js" defer></script>',
      '<script src="/review-source.js" defer></script>',
      '<script src="/management.js" defer></script>',
      '<script src="/vendor/management-x.js" defer></script>',
    ].join('\n');
    assert.deepEqual(managementScripts(html), ['management-b.js', 'management.js']);
    assert.equal(managementScripts().at(-1), 'management.js');
    const { document } = pageDocument({ absent: ['view-management'] });
    const window = { ThreatlintProfile: profileWith([]) };
    load({ document, window });
    assert.equal(Object.isFrozen(window.ThreatlintKernel), true);
    assert.equal(typeof window.ThreatlintManagement.createManagement, 'function');
  });
});

describe('Feature: the Management parts are linted without browser globals', () => {
  it('Scenario: Given the ESLint configuration, when it is resolved for each Management part, then only window and the language built-ins are defined, while management.js keeps the browser globals', async () => {
    const path = require('node:path');
    const { ESLint } = require('eslint');
    const root = path.join(__dirname, '..', '..');
    const eslint = new ESLint({
      cwd: root,
      overrideConfigFile: path.join(root, 'eslint.config.cjs'),
    });
    for (const name of managementScripts().filter(file => file !== 'management.js')) {
      const config = await eslint.calculateConfigForFile(path.join(root, 'web', 'public', name));
      const { globals } = config.languageOptions;
      for (const global of ['document', 'fetch', 'confirm', 'location', 'setTimeout', 'console']) {
        assert.equal(globals[global], 'off', `${name}: ${global}`);
      }
      assert.equal(globals.window, 'readonly', name);
    }
    const composition = await eslint.calculateConfigForFile(
      path.join(root, 'web/public/management.js'),
    );
    assert.notEqual(composition.languageOptions.globals.document, 'off');
  });
});

/**
 * The helpers management.js passes to its parts, on a fake document: node is the kernel's el, as
 * the page entry passes it, and button and option are built on it as management.js builds them.
 */
function helpers(document) {
  const page = { document, window: {} };
  loadPublicScript('ui-kernel.js', page);
  const node = page.window.ThreatlintKernel.el;
  const button = (label, action, cls = 'button secondary small-button') => {
    const element = node('button', cls, label);
    element.type = 'button';
    element.addEventListener('click', () => action(element));
    return element;
  };
  const option = (value, label) => {
    const element = node('option', '', label);
    element.value = value;
    return element;
  };
  return { node, button, option };
}

/** The namespace the page scripts register, read from a page whose profile never gets ready. */
function namespace() {
  const { document } = pageDocument();
  const window = { ThreatlintProfile: profileWith([]) };
  load({ document, window });
  return window.ThreatlintManagement;
}

/** Runs the kernel and the Management scripts except `missing`, with console.error recorded. */
function loadWithout(missing, page) {
  const errors = [];
  const context = vm.createContext({
    location: { replace() {} },
    confirm: () => true,
    fetch: unscoped,
    FormData: class {},
    CustomEvent: DetailEvent,
    setTimeout,
    clearTimeout,
    console: { error: (...items) => errors.push(items.join(' ')) },
    ...page,
  });
  loadPublicScript('ui-kernel.js', context);
  for (const name of managementScripts()) {
    if (!missing.includes(name)) loadPublicScript(name, context);
  }
  return errors;
}

// The one sentence the Management view shows when the page entry does not start.
const UNAVAILABLE = 'Management did not start: reload the page to try again.';

/** Gives the Management view of `page` one visible child and returns it. */
function inboxOf(page) {
  const inbox = page.document.createElement('div');
  inbox.textContent = 'Inbox';
  page.document.getElementById('view-management').append(inbox);
  return inbox;
}

/** The view's former content is hidden and the fixed sentence follows it as an alert. */
function assertUnavailable(page, inbox) {
  const view = page.document.getElementById('view-management');
  const [first, notice, ...rest] = view.children;
  assert.equal(first, inbox);
  assert.deepEqual(rest, []);
  assert.equal(inbox.hidden, true);
  assert.equal(notice.tagName, 'P');
  assert.equal(notice.className, 'form-error');
  assert.equal(notice.getAttribute('role'), 'alert');
  assert.equal(notice.hidden, false);
  assert.equal(notice.textContent, UNAVAILABLE);
}

describe('Feature: the page entry refuses to start without every part', () => {
  // The factory each part script registers; a part not listed here fails the scenario.
  const FACTORIES = {
    'management-access.js': 'createAccessPanel',
    'management-members.js': 'createMembersPanel',
    'management-organization.js': 'createOrganizationPanel',
    'management-github-access.js': 'createGithubAccessPanel',
    'management-models.js': 'createModelPanel',
    'management-connections.js': 'createConnections',
    'management-integrations.js': 'createIntegrations',
    'management-tickets.js': 'createTicketDialogs',
    'management-pull-requests.js': 'createPullRequests',
  };
  const parts = managementScripts().filter(name => name !== 'management.js');

  for (const missing of parts.filter(name => Object.hasOwn(FACTORIES, name))) {
    it(`Scenario: Given a page whose ${missing} did not load, when management.js runs, then nothing is created, nothing is requested, one console error names the missing part and the Management view shows the fixed sentence in place of its content`, async () => {
      const requests = [];
      const page = pageDocument();
      const inbox = inboxOf(page);
      const errors = loadWithout([missing], {
        document: page.document,
        window: { ThreatlintProfile: profileWith(requests, Promise.resolve()) },
      });
      await settle(10);
      assert.deepEqual(page.listeners, []);
      assert.deepEqual(requests, []);
      assert.equal(page.clones.length, 0);
      assert.deepEqual(errors, [`Management did not start: ${FACTORIES[missing]} did not load.`]);
      assertUnavailable(page, inbox);
    });
  }

  it('Scenario: Given every part script that registers a factory, when listed, then each is named in the table above', () => {
    const registering = parts.filter(name =>
      /\.create[A-Z]\w* = function/.test(publicSource(name)),
    );
    assert.deepEqual(registering, Object.keys(FACTORIES));
  });

  it("Scenario: Given index.html and management.js, when the factories of the parts index.html loads are compared with the page entry's list of required names, then every part's factory is required and every required name is registered by a part index.html loads", () => {
    const registered = parts
      .map(name => ({
        name,
        factory: /\(window\.ThreatlintManagement \|\|= \{\}\)\.(create[A-Z]\w*) = function/.exec(
          publicSource(name),
        )?.[1],
      }))
      .filter(part => part.factory);
    const required = requiredParts();
    for (const { name, factory } of registered) {
      assert.ok(
        required.includes(factory),
        `index.html loads /${name}, which registers ${factory}, but management.js's page entry ` +
          'does not require it: add it to the list of names it checks before it starts',
      );
    }
    assert.deepEqual(required, registered.map(part => part.factory).sort());
  });
});

/**
 * The names management.js's page entry requires before it starts: the array literal whose
 * filter it binds to `missing`, read from the source with acorn, sorted.
 */
function requiredParts(source = publicSource('management.js')) {
  const lists = [];
  const visit = node => {
    if (node.type === 'VariableDeclarator' && node.id.name === 'missing') {
      lists.push(node.init?.callee?.object);
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === 'loc') continue;
      for (const child of [value].flat()) {
        if (child && typeof child.type === 'string') visit(child);
      }
    }
  };
  visit(acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script' }));
  assert.equal(lists.length, 1, 'management.js binds `missing` once');
  assert.equal(lists[0]?.type, 'ArrayExpression', '`missing` filters an array literal');
  return lists[0].elements.map(item => item.value).sort();
}

/**
 * Calls run, waits ten turns and returns the reasons of the unhandled rejections seen meanwhile.
 * The runner's own listeners are set aside for that time, so an expected rejection is recorded
 * instead of failing the scenario, and are restored afterwards.
 */
async function rejectionsDuring(run) {
  const seen = [];
  const previous = process.rawListeners('unhandledRejection');
  const record = reason => seen.push(reason);
  process.removeAllListeners('unhandledRejection');
  process.on('unhandledRejection', record);
  try {
    await run();
    await settle(10);
  } finally {
    process.off('unhandledRejection', record);
    for (const listener of previous) process.on('unhandledRejection', listener);
  }
  return seen;
}

/**
 * Runs the kernel and the Management scripts with the factory `name` replaced, just before
 * management.js runs, by one that throws `failure`, and returns what console.error received.
 */
function loadWithThrowing(name, failure, page) {
  const errors = [];
  const context = vm.createContext({
    location: { replace() {} },
    confirm: () => true,
    fetch: unscoped,
    FormData: class {},
    CustomEvent: DetailEvent,
    setTimeout,
    clearTimeout,
    console: { error: (...items) => errors.push(items.join(' ')) },
    ...page,
  });
  loadPublicScript('ui-kernel.js', context);
  for (const script of managementScripts()) {
    if (script === 'management.js') {
      context.window.ThreatlintManagement[name] = () => {
        throw failure;
      };
    }
    loadPublicScript(script, context);
  }
  return errors;
}

describe('Feature: a part whose factory throws while it is built', () => {
  for (const name of [
    'createAccessPanel',
    'createMembersPanel',
    'createTicketDialogs',
    'createOrganizationPanel',
    'createGithubAccessPanel',
    'createConnections',
    'createIntegrations',
    'createPullRequests',
  ]) {
    it(`Scenario: Given ${name} throws when built, when management.js runs with a ready profile, then nothing rejects, one console error carries the error, nothing is requested, no document listener is added, the AVIT form is not cloned, Refresh is not wired and the Management view shows the fixed sentence in place of its content`, async () => {
      const requests = [];
      const page = pageDocument();
      const inbox = inboxOf(page);
      const failure = new Error(`${name} failed`);
      let errors;
      const rejections = await rejectionsDuring(() => {
        errors = loadWithThrowing(name, failure, {
          document: page.document,
          window: { ThreatlintProfile: profileWith(requests, Promise.resolve()) },
        });
      });
      assert.deepEqual(rejections, []);
      assert.deepEqual(errors, [`Management did not start: ${failure}`]);
      assert.deepEqual(requests, []);
      assert.deepEqual(page.listeners, []);
      assert.equal(page.clones.length, 0);
      page.document.getElementById('management-refresh').click();
      await settle(5);
      assert.deepEqual(requests, []);
      assertUnavailable(page, inbox);
    });
  }
});

describe('Feature: createAccessPanel owns the role and the page gating', () => {
  function accessPanel(answer) {
    const { document, listeners } = pageDocument();
    const requests = [];
    const refreshes = [];
    const shown = [];
    const state = { access: null };
    const panel = namespace().createAccessPanel({
      $: id => document.getElementById(id),
      document,
      profile: { user: null },
      state,
      api: async path => {
        requests.push(path);
        return answer(path);
      },
      node: helpers(document).node,
      refreshPullControls: () => refreshes.push(true),
      showMembers: () => shown.push(state.access.role),
    });
    return { panel, document, listeners, requests, refreshes, shown, state };
  }
  const PERMISSIONS = ['review', 'manageFindings', 'manageSettings', 'manageMembers'];

  it('Scenario: Given its dependencies, when it is constructed, then it sends no request, renders nothing, adds no document listener and returns can, applyAccess, loadAccess and reason', () => {
    const f = accessPanel(() => ({}));
    assert.deepEqual(Object.keys(f.panel), ['can', 'applyAccess', 'loadAccess', 'reason']);
    assert.deepEqual(f.requests, []);
    assert.deepEqual(f.listeners, []);
    assert.deepEqual(f.refreshes, []);
    assert.deepEqual(f.shown, []);
  });

  it('Scenario: Given access has not loaded, when any permission is asked, then can answers false, prototype names included', () => {
    const f = accessPanel(() => ({}));
    for (const name of [...PERMISSIONS, '__proto__', 'constructor', 'toString']) {
      assert.equal(f.panel.can(name), false, name);
    }
  });

  it('Scenario: Given the access request fails, when access loads, then can stays false, the error is shown and the gating is not applied', async () => {
    const f = accessPanel(() => {
      throw new Error('Access unavailable');
    });
    await f.panel.loadAccess();
    assert.deepEqual(f.requests, ['/api/access']);
    for (const name of PERMISSIONS) assert.equal(f.panel.can(name), false, name);
    assert.equal(
      f.document.getElementById('management-access-error').textContent,
      'Access unavailable',
    );
    assert.deepEqual(f.refreshes, []);
  });

  it('Scenario: Given an analyst, when access loads, then review and findings are allowed, settings are not, and the injected pull refresh runs once', async () => {
    const f = accessPanel(() => ({
      role: 'analyst',
      permissions: { review: true, manageFindings: true, manageSettings: false },
    }));
    await f.panel.loadAccess();
    assert.equal(f.panel.can('review'), true);
    assert.equal(f.panel.can('manageFindings'), true);
    assert.equal(f.panel.can('manageSettings'), false);
    assert.equal(f.state.access.role, 'analyst');
    assert.deepEqual(f.refreshes, [true]);
  });
});

describe('Feature: each Management part registers one factory and takes window as a parameter', () => {
  /** The problems of one part script's source, as text. */
  function partProblems(name, source) {
    const acorn = require('acorn');
    const problems = [];
    const tree = acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script' });
    const statements = tree.body.filter(statement => !statement.directive);
    if (statements.length !== 1) problems.push(`${name} has ${statements.length} statements`);
    for (const statement of statements) {
      const assignment = statement.expression;
      const target = assignment?.left;
      const registry = target?.object;
      const factory = assignment?.right;
      const registers =
        assignment?.type === 'AssignmentExpression' &&
        assignment.operator === '=' &&
        registry?.type === 'AssignmentExpression' &&
        registry.operator === '||=' &&
        source.slice(registry.left.start, registry.left.end) === 'window.ThreatlintManagement' &&
        registry.right.type === 'ObjectExpression' &&
        registry.right.properties.length === 0 &&
        factory?.type === 'FunctionExpression' &&
        factory.id?.name === target.property.name &&
        factory.params.length === 1 &&
        factory.params[0].type === 'ObjectPattern';
      if (!registers) {
        problems.push(
          `${name} must only register (window.ThreatlintManagement ||= {}).f = function f({ ... })`,
        );
        continue;
      }
      const takesWindow = factory.params[0].properties.some(item => item.key?.name === 'window');
      const usesWindow = /\bwindow\b/.test(source.slice(factory.body.start, factory.body.end));
      if (usesWindow && !takesWindow) problems.push(`${name} uses window without taking it`);
    }
    return problems;
  }

  it('Scenario: Given each part script, when parsed, then it only registers one factory, and a factory that uses window takes it as a parameter', () => {
    const parts = managementScripts().filter(name => name !== 'management.js');
    assert.equal(parts.length, 9);
    for (const name of parts) assert.deepEqual(partProblems(name, publicSource(name)), [], name);
  });

  it('Scenario: Given synthetic parts that write a global, register twice or read window without taking it, when checked, then each is reported', () => {
    const register = body =>
      `'use strict';\n(window.ThreatlintManagement ||= {}).f = function f({ a }) {\n${body}\n};`;
    assert.match(partProblems('a.js', register('  return window.confirm;')).join(), /uses window/);
    assert.match(partProblems('b.js', "'use strict';\nwindow.f = 1;").join(), /must only register/);
    assert.match(partProblems('c.js', `${register('')}\nwindow.g = 1;`).join(), /2 statements/);
    assert.deepEqual(partProblems('d.js', register('  return a;')), []);
  });
});

/**
 * Constructs a part's factory with a spy for every function dependency and returns what it
 * called, the document listeners it added and what it returned.
 */
function construct(factory, values = {}, functions = []) {
  const { document, listeners } = pageDocument();
  const calls = [];
  const deps = { ...values, document, CustomEvent: DetailEvent };
  for (const name of functions) {
    deps[name] = (...args) => {
      calls.push(name);
      return name === '$' ? document.getElementById(args[0]) : undefined;
    };
  }
  const part = namespace()[factory](deps);
  return { part, calls, listeners };
}

describe('Feature: createConnections owns the saved connections and the connection dialog', () => {
  it('Scenario: Given its dependencies, when it is constructed, then it only looks up its three controls to wire them, sends no request, adds no document listener and returns the three functions the page calls', () => {
    const { part, calls, listeners } = construct(
      'createConnections',
      {
        state: { connections: [], providers: [] },
        fallbackProviders: [],
        organization: { mayChange: () => true, placed: path => path },
      },
      [
        '$',
        'confirm',
        'api',
        'node',
        'button',
        'option',
        'toast',
        'navigate',
        'can',
        'providerFor',
        'automaticServiceNow',
        'fillTrackerFilters',
        'renderConnections',
        'wireSecretSource',
      ],
    );
    assert.deepEqual(Object.keys(part), ['loadConnections', 'connectionCard', 'openConnection']);
    assert.deepEqual(calls, Array(3).fill('$'));
    assert.deepEqual(listeners, []);
  });
});

describe('Feature: createIntegrations owns the Integrations rows and the connect sub-card', () => {
  it('Scenario: Given its dependencies, when it is constructed, then it only looks up its two dialogs to wire them, sends no request, adds no document listener and returns the eight functions the page calls', () => {
    const { part, calls, listeners } = construct(
      'createIntegrations',
      { state: { connections: [], providers: [] }, profile: null },
      [
        '$',
        'api',
        'node',
        'toast',
        'can',
        'mayChange',
        'automaticServiceNow',
        'openConnection',
        'connectionCard',
        'connectionsLoaded',
        'reloadConnections',
      ],
    );
    assert.deepEqual(Object.keys(part), [
      'renderConnections',
      'providerControl',
      'openIntegration',
      'openSection',
      'integrationStatus',
      'integrationConnected',
      'wireSecretSource',
      'loadImports',
    ]);
    assert.deepEqual(calls, Array(2).fill('$'));
    assert.deepEqual(listeners, []);
  });
});

describe('Feature: createPullRequests owns Open pull request and the inbox selection bar', () => {
  it('Scenario: Given its dependencies, when it is constructed, then it only looks up its three bar controls to wire them, sends nothing, adds no document listener and returns what the page and the pull-request tests call', () => {
    const { part, calls, listeners } = construct(
      'createPullRequests',
      { state: { connections: [] } },
      ['$', 'confirm', 'node', 'button', 'can', 'isClosed', 'automaticServiceNow'],
    );
    assert.deepEqual(Object.keys(part), [
      'scmConnected',
      'eligible',
      'rowControls',
      'beginRender',
      'refreshSelection',
      'openPullRequests',
      'selected',
    ]);
    assert.deepEqual(calls, Array(3).fill('$'));
    assert.deepEqual(listeners, []);
  });
});

describe('Feature: createTicketDialogs owns the ticket and import dialogs', () => {
  it('Scenario: Given its dependencies, when it is constructed, then it only looks up its seven controls to wire them, sends no request, adds no document listener and returns what the page and the pull tests call', () => {
    const { part, calls, listeners } = construct(
      'createTicketDialogs',
      { state: { connections: [], reports: [], ticket: null, contextSession: null } },
      [
        '$',
        'api',
        'option',
        'toast',
        'can',
        'providerFor',
        'pullOnly',
        'automaticServiceNow',
        'loadFindings',
      ],
    );
    assert.deepEqual(Object.keys(part), ['trackerConnections', 'openTicket']);
    assert.deepEqual(calls, Array(7).fill('$'));
    assert.deepEqual(listeners, []);
  });
});
