'use strict';
const { describe, it, test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  FakeElement,
  createDocument,
  createStorage,
  idsFromHtml,
  loadPublicScript,
  plain,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');

const tick = settle;

// Local extension: the scenarios drive one control and wait for the page to finish reacting.
class LoginElement extends FakeElement {
  async trigger(type) {
    this.dispatchEvent(new Event(type, { cancelable: true }));
    await settle();
  }
}

const LOGIN_HTML = publicSource('login.html');
// Every sign-in button the page ships, in page order.
const IDENTITIES = [...LOGIN_HTML.matchAll(/data-identity="([^"]+)"/g)].map(match => match[1]);

// Stand-ins for login.html, nested like the page wherever login.js selects by structure.
function loginPage() {
  const document = createDocument({ ids: idsFromHtml(LOGIN_HTML), Element: LoginElement });
  const nodes = Object.fromEntries(document.nodes);
  const buttons = IDENTITIES.map(identity => {
    const button = document.createElement('button');
    button.dataset.identity = identity;
    // The page ships them hidden and disabled; login.js reveals the ones that are configured.
    button.hidden = true;
    button.disabled = true;
    return button;
  });
  nodes['identity-options'].append(...buttons);
  const create = nodes['organization-create'];
  create.append(nodes['organization-name'], nodes['organization-create-submit']);
  nodes['workspace-options'].append(
    nodes['workspace-description'],
    nodes['organization-list'],
    nodes['organization-create'],
    nodes['organizations-retry'],
    nodes['personal-workspace'],
    nodes['use-another-account'],
  );
  return { document, nodes };
}

// `signIn` and `opening` are promises a scenario settles itself, to hold the page while it works.
function setup({
  organizations = [],
  canCreate = true,
  callback = true,
  company,
  managementAvailable = true,
  failure = false,
  search = '',
  create,
  redirectFails = 0,
  storedDraft,
  enabledProviders = ['gitlab', 'github', 'sso'],
  signedIn = true,
  signIn,
  opening,
  anonymousSession = false,
  configCompany,
} = {}) {
  const { document, nodes } = loginPage();
  const navigations = [],
    openings = [],
    requests = [],
    values = new Map();
  const logins = [];
  if (storedDraft) values.set('threatlint.organization-create.v1', JSON.stringify(storedDraft));
  const user = anonymousSession
    ? { id: 'anonymous-profile', email: '', displayName: 'Anonymous user', anonymous: true }
    : {
        id: 'personal-profile',
        email: 'member@example.test',
        ...(company ? { company } : {}),
      };
  let creationCalls = 0;
  const auth = {
    initialize: async () => ({
      config: { enabledProviders, ...(configCompany ? { company: configCompany } : {}) },
    }),
    callbackPresent: () => callback,
    completeRedirect: async () => ({ user }),
    loginOrganization: async value => {
      openings.push(plain(value));
      if (opening) await opening;
      if (openings.length <= redirectFails) throw new Error('Sign-in interrupted');
    },
    login: async identity => {
      logins.push(identity);
      if (signIn) await signIn;
    },
    loginAnonymous: async () => {
      logins.push('anonymous');
      if (signIn) await signIn;
      return {
        user: { id: 'new-anonymous', email: '', displayName: 'Anonymous user', anonymous: true },
      };
    },
    logout: async () => {},
  };
  loadPublicScript('login.js', {
    window: { ThreatlintAuth: auth, sessionStorage: createStorage(values) },
    document,
    location: {
      search,
      replace: value => navigations.push(value),
      assign: value => navigations.push(value),
    },
    URLSearchParams,
    crypto,
    fetch: async (url, options = {}) => {
      requests.push({ url, options: plain(options) });
      if (url === '/auth/session' && !signedIn) return response({}, { status: 401 });
      if (url === '/auth/session') return { ok: true, status: 200, json: async () => ({ user }) };
      if (options.method === 'POST') {
        creationCalls++;
        if (create) return create(creationCalls, options);
        return {
          ok: true,
          json: async () => ({
            organization: { slug: 'created-org', name: 'Created', organizationId: 'org_created' },
          }),
        };
      }
      return {
        ok: !failure,
        status: failure ? 503 : 200,
        json: async () =>
          failure
            ? { error: 'Organization service unavailable' }
            : { organizations, canCreate, managementAvailable },
      };
    },
  });
  return { nodes, navigations, openings, requests, values, logins };
}
const acme = { slug: 'acme', name: 'Acme', organizationId: 'org_acme' };
const beta = { slug: 'beta', name: 'Beta', organizationId: 'org_beta' };

test('verified single membership opens the organization without a slug field or domain inference', async () => {
  const ui = setup({ organizations: [acme] });
  await tick();
  await tick();
  assert.deepEqual(ui.openings, [acme]);
  assert.equal(
    ui.requests.find(request => request.url === '/auth/organizations').options.headers[
      'X-Threatlint-Profile'
    ],
    'personal-profile',
  );
  assert.equal(ui.nodes['organization-create'].hidden, true);
  assert.deepEqual(ui.navigations, []);
});
test('multiple memberships require a deliberate choice; switching workspaces does not auto-pick one', async () => {
  const ui = setup({ organizations: [acme, beta] });
  await tick();
  await tick();
  assert.equal(ui.nodes['organization-list'].children.length, 2);
  assert.deepEqual(ui.openings, []);
  await ui.nodes['organization-list'].children[1].trigger('click');
  assert.deepEqual(ui.openings, [beta]);
  const single = setup({ organizations: [acme], callback: false, search: '?choose=1' });
  await tick();
  await tick();
  assert.deepEqual(single.openings, []);
});
test('no memberships offers organization creation or a personal workspace', async () => {
  const ui = setup();
  await tick();
  await tick();
  assert.equal(ui.nodes['organization-create'].hidden, false);
  assert.deepEqual(ui.openings, []);
  await ui.nodes['personal-workspace'].trigger('click');
  assert.deepEqual(ui.navigations, ['/']);
});
test('failed or unavailable membership discovery never masquerades as no membership or enables creation', async () => {
  for (const options of [{ failure: true }, { managementAvailable: false }]) {
    const ui = setup(options);
    await tick();
    await tick();
    assert.equal(ui.nodes['organization-create'].hidden, true);
    assert.equal(ui.nodes['organizations-retry'].hidden, false);
    assert.deepEqual(ui.openings, []);
    assert.deepEqual(ui.navigations, []);
    await ui.nodes['personal-workspace'].trigger('click');
    assert.deepEqual(ui.navigations, ['/']);
  }
});
test('a lost creation response is retried with the same idempotency key, then opens the verified org', async () => {
  const ui = setup({
    create: async count => ({
      ok: count > 1,
      json: async () => (count === 1 ? { error: 'Try again' } : { organization: acme }),
    }),
  });
  await tick();
  await tick();
  ui.nodes['organization-name'].value = 'Acme';
  await ui.nodes['organization-create'].trigger('submit');
  await ui.nodes['organization-create'].trigger('submit');
  const bodies = ui.requests
    .filter(r => r.options.method === 'POST')
    .map(r => JSON.parse(r.options.body));
  assert.equal(bodies.length, 2);
  assert.equal(bodies[0].idempotencyKey, bodies[1].idempotencyKey);
  assert.equal(bodies[0].name, 'Acme');
  assert.ok(
    ui.requests
      .filter(request => request.options.method === 'POST')
      .every(request => request.options.headers['X-Threatlint-Profile'] === 'personal-profile'),
  );
  assert.deepEqual(ui.openings, [acme]);
  assert.equal(ui.values.size, 0);
});

test('a successful creation followed by an interrupted sign-in exposes a workspace retry without creating again', async () => {
  const ui = setup({ redirectFails: 1 });
  await tick();
  await tick();
  ui.nodes['organization-name'].value = 'Acme';
  await ui.nodes['organization-create'].trigger('submit');
  assert.equal(ui.nodes['organization-create'].hidden, true);
  assert.match(ui.nodes['login-error'].textContent, /interrupted/);
  assert.equal(ui.nodes['organization-list'].children.length, 1);
  await ui.nodes['organization-list'].children[0].trigger('click');
  assert.equal(ui.openings.length, 2);
  assert.equal(ui.requests.filter(request => request.options.method === 'POST').length, 1);
});

test('an unfinished creation survives reload for the same profile without reusing another profile’s draft', async () => {
  const draft = {
    userId: 'personal-profile',
    name: 'Earlier Team',
    idempotencyKey: crypto.randomUUID(),
  };
  const ui = setup({ storedDraft: draft });
  await tick();
  await tick();
  assert.equal(ui.nodes['organization-name'].value, draft.name);
  await ui.nodes['organization-create'].trigger('submit');
  assert.equal(
    JSON.parse(ui.requests.find(request => request.options.method === 'POST').options.body)
      .idempotencyKey,
    draft.idempotencyKey,
  );
  const other = setup({ storedDraft: { ...draft, userId: 'different-profile' } });
  await tick();
  await tick();
  assert.equal(other.nodes['organization-name'].value, '');
});

describe('Feature: the sign-in page offers only what is configured and locks while it works', () => {
  const identity = (ui, name) =>
    ui.nodes['identity-options'].children.find(button => button.dataset.identity === name);
  const shown = ui => IDENTITIES.filter(name => !identity(ui, name).hidden);
  const enabled = ui => IDENTITIES.filter(name => !identity(ui, name).disabled);
  const busy = ui => ui.nodes['identity-options'].getAttribute('aria-busy');
  const text = (ui, id) => ui.nodes[id].textContent;
  async function signedOut(options) {
    const ui = setup({ callback: false, signedIn: false, ...options });
    await tick();
    await tick();
    return ui;
  }
  // click() respects the disabled attribute; trigger() gets past it, as a stale page could, so
  // the script's own guard is exercised as well.
  async function press(control) {
    control.click();
    await control.trigger('click');
  }

  it(
    'Scenario: Given only one provider is configured, when the page loads signed out, ' +
      'then only that provider can be used',
    async () => {
      assert.deepEqual(
        IDENTITIES,
        ['github', 'gitlab', 'apple', 'sso', 'anonymous'],
        'what login.html ships',
      );
      const ui = await signedOut({ enabledProviders: ['github'] });
      assert.deepEqual(shown(ui), ['github']);
      assert.deepEqual(enabled(ui), ['github']);
      assert.equal(busy(ui), 'false');
      assert.equal(text(ui, 'login-status'), '');
      assert.equal(text(ui, 'login-error'), '');
      for (const name of ['gitlab', 'apple', 'sso', 'anonymous']) await press(identity(ui, name));
      assert.deepEqual(ui.logins, [], 'a provider that is not configured never starts a sign-in');
      identity(ui, 'github').click();
      await tick();
      assert.deepEqual(ui.logins, ['github']);
    },
  );

  it(
    'Scenario: Given anonymous access is configured, when the page loads signed out, ' +
      'then the anonymous option shows below SSO with its note and opens a personal workspace',
    async () => {
      const ui = await signedOut({ enabledProviders: ['github', 'gitlab', 'sso', 'anonymous'] });
      assert.deepEqual(shown(ui), ['github', 'gitlab', 'sso', 'anonymous']);
      assert.equal(ui.nodes['anonymous-note'].hidden, false);
      identity(ui, 'anonymous').click();
      await tick();
      await tick();
      assert.deepEqual(ui.logins, ['anonymous']);
      assert.equal(text(ui, 'login-status'), 'Opening an anonymous workspace…');
      assert.deepEqual(ui.navigations, ['/']);
    },
  );

  it(
    'Scenario: Given anonymous access is not configured, or the page is a company entry point, ' +
      'then neither the anonymous option nor its note shows',
    async () => {
      const off = await signedOut({ enabledProviders: ['github', 'sso'] });
      assert.equal(identity(off, 'anonymous').hidden, true);
      assert.equal(off.nodes['anonymous-note'].hidden, true);
      const company = await signedOut({
        enabledProviders: ['github', 'sso', 'anonymous'],
        configCompany: { slug: 'acme', name: 'Acme', organizationId: 'org_acme' },
      });
      assert.deepEqual(shown(company), ['github', 'sso']);
      assert.equal(company.nodes['anonymous-note'].hidden, true);
      await press(identity(company, 'anonymous'));
      assert.deepEqual(company.logins, []);
    },
  );

  it(
    'Scenario: Given an anonymous workspace in this browser, when the sign-in page loads, ' +
      'then it offers the sign-in options and the anonymous option returns to that workspace',
    async () => {
      const ui = setup({
        callback: false,
        anonymousSession: true,
        enabledProviders: ['github', 'gitlab', 'anonymous'],
      });
      await tick();
      await tick();
      assert.deepEqual(shown(ui), ['github', 'gitlab', 'anonymous']);
      assert.equal(
        ui.requests.some(request => request.url === '/auth/organizations'),
        false,
        'an anonymous workspace has no organizations to look up',
      );
      identity(ui, 'anonymous').click();
      await tick();
      assert.deepEqual(ui.logins, [], 'no second anonymous workspace replaces the first');
      assert.deepEqual(ui.navigations, ['/']);
    },
  );

  it(
    'Scenario: Given different provider mixes, when the page loads signed out, ' +
      'then the divider shows only between SSO and a social provider',
    async () => {
      const divider = ui => ui.nodes['identity-sso-divider'].hidden;
      const mixed = await signedOut({ enabledProviders: ['gitlab', 'sso'] });
      assert.deepEqual(shown(mixed), ['gitlab', 'sso']);
      assert.equal(divider(mixed), false);
      assert.equal(divider(await signedOut({ enabledProviders: ['sso'] })), true);
      assert.equal(divider(await signedOut({ enabledProviders: ['github'] })), true);
      const none = await signedOut({ enabledProviders: [] });
      assert.match(text(none, 'login-error'), /Sign-in is not configured/);
      assert.deepEqual(shown(none), []);
      assert.deepEqual(enabled(none), []);
      assert.deepEqual(none.requests, [], 'an unconfigured page does not go on to check a session');
    },
  );

  it(
    'Scenario: Given a sign-in that is still opening, when the visitor presses again, ' +
      'then every provider stays locked until it fails',
    async () => {
      const signIn = Promise.withResolvers();
      const ui = await signedOut({ signIn: signIn.promise });
      assert.deepEqual(enabled(ui), ['github', 'gitlab', 'sso']);
      identity(ui, 'github').click();
      await tick();
      assert.deepEqual(enabled(ui), []);
      assert.equal(busy(ui), 'true');
      assert.equal(text(ui, 'login-status'), 'Opening secure sign-in…');
      await press(identity(ui, 'gitlab'));
      await press(identity(ui, 'github'));
      assert.deepEqual(ui.logins, ['github']);
      signIn.reject(new Error('The sign-in window was closed.'));
      await tick();
      assert.equal(text(ui, 'login-error'), 'The sign-in window was closed.');
      assert.equal(text(ui, 'login-status'), '');
      assert.equal(busy(ui), 'false');
      assert.deepEqual(enabled(ui), ['github', 'gitlab', 'sso'], 'apple is not configured');
    },
  );

  it(
    'Scenario: Given several workspaces, when one is being opened, ' +
      'then every workspace control stays locked until it fails',
    async () => {
      const opening = Promise.withResolvers();
      const ui = setup({ organizations: [acme, beta], opening: opening.promise });
      await tick();
      await tick();
      const choices = ui.nodes['organization-list'].children;
      const fixed = [
        'organization-create-submit',
        'organizations-retry',
        'personal-workspace',
        'use-another-account',
      ];
      const controls = [...choices, ...fixed.map(id => ui.nodes[id])];
      const locked = () => controls.map(control => control.disabled);
      assert.equal(choices.length, 2);
      assert.deepEqual(
        locked(),
        controls.map(() => false),
      );
      choices[0].click();
      await tick();
      assert.deepEqual(ui.openings, [acme]);
      assert.deepEqual(
        locked(),
        controls.map(() => true),
      );
      assert.equal(text(ui, 'login-status'), 'Opening Acme…');
      for (const control of [choices[1], ...controls.slice(3)]) await press(control);
      assert.deepEqual(ui.openings, [acme], 'a second workspace cannot be opened meanwhile');
      assert.deepEqual(ui.navigations, []);
      assert.equal(
        ui.requests.some(request => request.url === '/auth/logout'),
        false,
      );
      opening.reject(new Error('Sign-in interrupted'));
      await tick();
      assert.match(text(ui, 'login-error'), /interrupted/);
      assert.deepEqual(
        locked(),
        controls.map(() => false),
      );
      ui.nodes['personal-workspace'].click();
      assert.deepEqual(ui.navigations, ['/']);
    },
  );
});
