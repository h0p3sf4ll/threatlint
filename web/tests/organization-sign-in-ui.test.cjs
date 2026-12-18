'use strict';

// The desktop's organization sign-in on the page (web/public/organization-sign-in.js): Settings ›
// Organization in each state of GET /api/organization-sign-in, the sign-in in the browser and the
// status read again while it is open, the organization chooser (opening the only organization on
// its own, as login.js does, but never after an organization refused the account), sign-out, and
// the header identity. Every scenario runs the real script against the fake DOM, with the browser's
// focus rules for disabled controls, the local server answered from a table in the shapes the
// contract gives lib/routes/organization-sign-in.cjs, and the timers held by the test
// (helpers/settings-page.cjs, shared with shared-library-ui).

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { DetailEvent, plain, response, settle } = require('./helpers/dom.cjs');
const { settingsPage } = require('./helpers/settings-page.cjs');

const ACME = { slug: 'acme', name: 'Acme', organizationId: 'org_Acme' };
const GLOBEX = { slug: 'globex', name: 'Globex', organizationId: 'org_Globex' };
const ALICE = { displayName: 'Alice', email: 'alice@example.com' };
const DENIED =
  'That account isn’t a member of this organization. Use your own workspace, or ask an administrator to invite you.';
const UNREACHABLE = 'The gateway could not be reached. Check your connection and try again.';
const unreachable = () =>
  response({ error: UNREACHABLE, code: 'gateway_unavailable' }, { status: 503 });

/** A status answer of GET /api/organization-sign-in: signed out by default. */
function status(overrides = {}) {
  return {
    configured: true,
    state: 'signed_out',
    user: null,
    company: null,
    role: null,
    permissions: null,
    notice: null,
    protection: null,
    ...overrides,
  };
}
const SIGNED_IN = status({
  state: 'signed_in',
  user: ALICE,
  company: { slug: ACME.slug, name: ACME.name },
  role: 'administrator',
  protection: 'safeStorage',
});
const PERSONAL = status({ state: 'signed_in', user: ALICE, protection: 'safeStorage' });
const PENDING = status({ state: 'pending' });
const organizations = list => response({ organizations: list, managementAvailable: true });

/**
 * The page with organization-sign-in.js loaded (helpers/settings-page.cjs). `first` is what
 * ThreatlintProfile.organizationSignIn holds (web-profile.js read it at start); `table` answers
 * requests by "METHOD url"; `profile` adds to the profile (web, organization, user).
 */
async function page({ first = status(), table = {}, profile = {} } = {}) {
  const p = await settingsPage({
    script: 'organization-sign-in.js',
    profile: { web: false, organization: false, organizationSignIn: first, ...profile },
    table,
    turns: 8,
  });
  return Object.assign(p, {
    // The latest status check the page asked for, run as its timer would.
    tick: async () => {
      const timer = p.timers.pop();
      assert.ok(timer, 'a status check is waiting');
      assert.equal(timer.ms, 2000);
      timer.callback();
      await settle(10);
    },
  });
}

const SECTIONS = [
  'organization-sign-in-setup',
  'organization-sign-in-providers',
  'organization-sign-in-pending',
  'organization-sign-in-member',
  'organization-sign-in-chooser',
  'organization-sign-in-account',
];
const visible = p => SECTIONS.filter(id => p.shown(id));

const PROVIDER_IDS = ['github', 'apple', 'sso'].map(name => `organization-sign-in-${name}`);

describe('Feature: Settings › Organization shows what the local server says about the sign-in', () => {
  for (const [what, options] of [
    ['the web portal', { profile: { web: true } }],
    ['a Workbench without the status (a browser, or an older desktop server)', { first: null }],
  ]) {
    it(`Scenario: Given ${what}, when the page loads, then the section leaves the settings for good and nothing is requested`, async () => {
      const p = await page(options);
      assert.equal(p.node('organization-sign-in-form').hidden, true);
      assert.equal(p.node('organization-sign-in-form').hasAttribute('data-settings-panel'), false);
      assert.deepEqual(p.requests, []);
    });
  }

  it('Scenario: Given the gateway offers no desktop sign-in, when the page loads, then only the note that it is not available shows', async () => {
    const p = await page({ first: { configured: false, state: 'off' } });
    assert.deepEqual(visible(p), ['organization-sign-in-setup']);
    assert.equal(p.shown('organization-sign-in-lead'), false);
  });

  it('Scenario: Given signed out, when the page loads, then every provider is offered, nothing is focused and nothing is requested', async () => {
    const p = await page();
    assert.deepEqual(visible(p), ['organization-sign-in-providers']);
    assert.deepEqual(
      PROVIDER_IDS.filter(id => p.shown(id)),
      PROVIDER_IDS,
    );
    assert.equal(p.document.activeElement, null);
    assert.deepEqual(p.requests, []);
    assert.deepEqual(p.timers, []);
  });

  it('Scenario: Given a status naming the enabled providers, when the page loads, then only those are offered', async () => {
    const p = await page({ first: status({ providers: ['sso', 'unknown'] }) });
    assert.deepEqual(
      PROVIDER_IDS.filter(id => p.shown(id)),
      ['organization-sign-in-sso'],
    );
  });

  for (const [what, first, line] of [
    ['refused by an organization', status({ notice: 'organization-denied' }), DENIED],
    [
      'an expired sign-in',
      status({ state: 'expired', user: ALICE }),
      'Your organization sign-in has ended. Sign in again to continue.',
    ],
    [
      'a saved sign-in that cannot be read',
      status({ state: 'unreadable' }),
      'The saved organization sign-in could not be read on this computer. Sign in again.',
    ],
    ['an unknown notice', status({ notice: 'Some <b>server</b> text' }), ''],
  ]) {
    it(`Scenario: Given ${what}, when the page loads, then the providers are offered and the status line says ${line ? 'why' : 'nothing'}`, async () => {
      const p = await page({ first });
      assert.deepEqual(visible(p), ['organization-sign-in-providers']);
      assert.equal(p.node('organization-sign-in-status').textContent, line);
    });
  }

  for (const [what, first, identity, file] of [
    [
      'an organization',
      SIGNED_IN,
      'Signed in as Alice (alice@example.com) · Acme, administrator',
      false,
    ],
    [
      'a personal account kept in a file',
      { ...PERSONAL, protection: 'file' },
      'Signed in as Alice (alice@example.com) · Personal workspace',
      true,
    ],
  ]) {
    it(`Scenario: Given ${what}, when the page loads, then the identity, Choose organization and Sign out show${file ? ', with the storage caveat' : ''}`, async () => {
      const p = await page({ first });
      assert.deepEqual(visible(p), ['organization-sign-in-member', 'organization-sign-in-account']);
      assert.equal(p.node('organization-sign-in-identity').textContent, identity);
      assert.equal(p.shown('organization-sign-in-protection'), file);
    });
  }
});

describe('Feature: signing in opens the browser and the page follows it until it ends', () => {
  it('Scenario: Given signed out, when GitHub is chosen, then the start names the provider, the waiting step shows with Cancel focused, and the status is read again in 2 s', async () => {
    const p = await page({ table: { 'POST /api/organization-sign-in/start': response(PENDING) } });
    await p.press('organization-sign-in-github');
    assert.deepEqual(p.posted('/api/organization-sign-in/start').body, { provider: 'github' });
    assert.deepEqual(visible(p), ['organization-sign-in-pending']);
    assert.equal(p.document.activeElement, p.node('organization-sign-in-cancel'));
    assert.equal(
      p.node('organization-sign-in-status').textContent,
      'Opening sign-in in your browser…',
    );
    assert.equal(p.timers.at(-1).ms, 2000);
  });

  it('Scenario: Given the start fails, when a provider is chosen, then the error shows and the provider keeps the focus', async () => {
    const p = await page({ table: { 'POST /api/organization-sign-in/start': unreachable() } });
    await p.press('organization-sign-in-sso');
    assert.equal(p.node('organization-sign-in-error').textContent, UNREACHABLE);
    assert.equal(p.node('organization-sign-in-status').textContent, '');
    assert.equal(p.document.activeElement, p.node('organization-sign-in-sso'));
    assert.deepEqual(visible(p), ['organization-sign-in-providers']);
  });

  it('Scenario: Given the browser is open, when Cancel is chosen, then the cancel is posted and the providers come back with the first focused', async () => {
    const p = await page({
      first: PENDING,
      table: { 'POST /api/organization-sign-in/cancel': response(status()) },
    });
    await p.press('organization-sign-in-cancel');
    assert.ok(p.posted('/api/organization-sign-in/cancel'));
    assert.deepEqual(visible(p), ['organization-sign-in-providers']);
    assert.equal(p.node('organization-sign-in-status').textContent, 'Sign-in cancelled.');
    assert.equal(p.document.activeElement, p.node('organization-sign-in-github'));
  });

  it('Scenario: Given the browser is open, when the status still waits or cannot be read, then it is read again, and when it ends in an organization the page reloads', async () => {
    const p = await page({
      first: PENDING,
      table: {
        'GET /api/organization-sign-in': [response(PENDING), unreachable(), response(SIGNED_IN)],
      },
    });
    await p.tick();
    assert.equal(p.reloads, 0);
    await p.tick();
    assert.equal(p.reloads, 0);
    await p.tick();
    assert.equal(p.reloads, 1);
    assert.deepEqual(p.timers, []);
  });

  it('Scenario: Given a personal sign-in ends with exactly one organization, when the status is read, then that organization opens on its own in the browser', async () => {
    const p = await page({
      first: PENDING,
      table: {
        'GET /api/organization-sign-in': response(PERSONAL),
        'GET /api/organization-sign-in/organizations': organizations([ACME]),
        'POST /api/organization-sign-in/organization': response(PENDING),
      },
    });
    await p.tick();
    assert.deepEqual(p.posted('/api/organization-sign-in/organization').body, {
      organizationId: 'org_Acme',
    });
    assert.deepEqual(visible(p), ['organization-sign-in-pending']);
    assert.equal(
      p.node('organization-sign-in-status').textContent,
      'Opening Acme in your browser…',
    );
    assert.equal(p.document.activeElement, p.node('organization-sign-in-cancel'));
    assert.equal(p.reloads, 0);
    assert.equal(p.timers.length, 1, 'the organization sign-in is followed in turn');
  });

  for (const [what, list] of [
    ['none', []],
    ['two', [ACME, GLOBEX]],
  ]) {
    it(`Scenario: Given a personal sign-in ends with ${what} organizations, when the status is read, then none opens and the page reloads`, async () => {
      const p = await page({
        first: PENDING,
        table: {
          'GET /api/organization-sign-in': response(PERSONAL),
          'GET /api/organization-sign-in/organizations': organizations(list),
        },
      });
      await p.tick();
      assert.equal(p.posted('/api/organization-sign-in/organization'), undefined);
      assert.equal(p.reloads, 1);
    });
  }

  it('Scenario: Given an organization refused the account on this page, when a personal sign-in then ends with one organization, then it does not open on its own', async () => {
    const p = await page({
      first: PENDING,
      table: {
        'GET /api/organization-sign-in': [
          response(status({ notice: 'organization-denied' })),
          response(PERSONAL),
        ],
        'POST /api/organization-sign-in/start': response(PENDING),
        'GET /api/organization-sign-in/organizations': organizations([ACME]),
      },
    });
    await p.tick();
    assert.deepEqual(visible(p), ['organization-sign-in-providers']);
    assert.equal(p.node('organization-sign-in-status').textContent, DENIED);
    await p.click('organization-sign-in-github');
    await p.tick();
    assert.equal(p.posted('/api/organization-sign-in/organization'), undefined);
    assert.equal(p.reloads, 1);
  });
});

describe('Feature: a signed-in account chooses its organization and signs out', () => {
  it('Scenario: Given signed in, when Choose organization is chosen, then the list shows every organization, focused, and choosing one opens it in the browser', async () => {
    const p = await page({
      first: SIGNED_IN,
      table: {
        'GET /api/organization-sign-in/organizations': organizations([ACME, GLOBEX]),
        'POST /api/organization-sign-in/organization': response(PENDING),
      },
    });
    await p.press('organization-sign-in-choose');
    assert.equal(p.shown('organization-sign-in-chooser'), true);
    assert.equal(p.document.activeElement, p.node('organization-sign-in-chooser'));
    const buttons = p.node('organization-sign-in-list').querySelectorAll('button');
    assert.deepEqual(
      buttons.map(button => button.textContent),
      ['Acme', 'Globex'],
    );
    buttons[1].click();
    await settle(8);
    assert.deepEqual(plain(p.posted('/api/organization-sign-in/organization').body), {
      organizationId: 'org_Globex',
    });
    assert.deepEqual(visible(p), ['organization-sign-in-pending']);
  });

  for (const [what, reply, error] of [
    ['no organization', organizations([]), ''],
    [
      'discovery unavailable',
      response({ organizations: [], managementAvailable: false }),
      'Organization discovery is unavailable. Try again or continue with your personal workspace.',
    ],
    [
      'a list that is not one',
      response({ organizations: 'acme' }),
      'Your organization list could not be verified. Try again.',
    ],
    ['an unreachable gateway', unreachable(), UNREACHABLE],
  ]) {
    it(`Scenario: Given ${what}, when Choose organization is chosen, then ${error ? 'the error shows and Choose organization keeps the focus' : 'the chooser says how to join one'}`, async () => {
      const p = await page({
        first: SIGNED_IN,
        table: { 'GET /api/organization-sign-in/organizations': reply },
      });
      await p.press('organization-sign-in-choose');
      assert.equal(p.node('organization-sign-in-error').textContent, error);
      if (error) {
        assert.equal(p.shown('organization-sign-in-chooser'), false);
        assert.equal(p.document.activeElement, p.node('organization-sign-in-choose'));
      } else
        assert.match(
          p.node('organization-sign-in-chooser-note').textContent,
          /Accept an invitation on the web/,
        );
    });
  }

  it('Scenario: Given a personal sign-in, when Settings opens, then its organizations are listed without opening one', async () => {
    const p = await page({
      first: PERSONAL,
      table: { 'GET /api/organization-sign-in/organizations': organizations([ACME]) },
    });
    p.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'settings' } }));
    await settle(8);
    assert.equal(p.shown('organization-sign-in-chooser'), true);
    assert.equal(p.posted('/api/organization-sign-in/organization'), undefined);
    // An organization sign-in is not asked again.
    const q = await page({ first: SIGNED_IN });
    q.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'settings' } }));
    await settle(8);
    assert.deepEqual(q.requests, []);
  });

  it('Scenario: Given signed in, when Sign out is chosen, then the sign-out is posted and the page reloads; when it fails, the error shows and Sign out keeps the focus', async () => {
    const p = await page({
      first: SIGNED_IN,
      table: { 'POST /api/organization-sign-in/sign-out': response(status()) },
    });
    await p.press('organization-sign-in-sign-out');
    assert.ok(p.posted('/api/organization-sign-in/sign-out'));
    assert.equal(p.reloads, 1);
    const q = await page({
      first: SIGNED_IN,
      table: { 'POST /api/organization-sign-in/sign-out': unreachable() },
    });
    await q.press('organization-sign-in-sign-out');
    assert.equal(q.node('organization-sign-in-error').textContent, UNREACHABLE);
    assert.equal(q.document.activeElement, q.node('organization-sign-in-sign-out'));
    assert.equal(q.reloads, 0);
  });
});

describe('Feature: the header names the account signed in to an organization', () => {
  const signedIn = {
    organization: true,
    user: { ...ALICE, company: { slug: ACME.slug, name: ACME.name } },
  };

  it('Scenario: Given an organization sign-in, when the page loads, then the header shows the organization and name, initials and Workspaces, which opens the chooser in Settings', async () => {
    const p = await page({
      first: SIGNED_IN,
      profile: signedIn,
      table: { 'GET /api/organization-sign-in/organizations': organizations([ACME, GLOBEX]) },
    });
    assert.equal(p.node('web-profile').hidden, false);
    assert.equal(p.node('web-profile-name').textContent, 'Acme · Alice');
    assert.equal(p.node('web-profile-name').title, 'alice@example.com · Acme (acme)');
    assert.equal(p.node('profile-avatar').textContent, 'AL');
    assert.equal(p.node('profile-avatar').getAttribute('aria-label'), 'alice@example.com');
    assert.equal(p.node('web-workspaces').hidden, false);
    assert.equal(p.document.body.classList.contains('web-workbench'), false);
    const opened = p.events('threatlint:settings-open');
    const click = new Event('click', { bubbles: true, cancelable: true });
    p.node('web-workspaces').dispatchEvent(click);
    await settle(8);
    assert.equal(click.defaultPrevented, true, 'the web sign-in page is not opened');
    assert.deepEqual(plain(opened), [{ section: 'organization-sign-in' }]);
    assert.equal(p.shown('organization-sign-in-chooser'), true);
  });

  it('Scenario: Given an organization sign-in, when the header Sign out is chosen, then the sign-out is posted and the page reloads; when it fails, the header says why and Sign out keeps the focus', async () => {
    const p = await page({
      first: SIGNED_IN,
      profile: signedIn,
      table: { 'POST /api/organization-sign-in/sign-out': response(status()) },
    });
    await p.click('web-signout');
    assert.ok(p.posted('/api/organization-sign-in/sign-out'));
    assert.equal(p.reloads, 1);
    const q = await page({
      first: SIGNED_IN,
      profile: signedIn,
      table: { 'POST /api/organization-sign-in/sign-out': unreachable() },
    });
    await q.press('web-signout');
    assert.equal(q.node('web-profile-error').textContent, UNREACHABLE);
    assert.equal(q.node('web-signout').disabled, false);
    assert.equal(q.document.activeElement, q.node('web-signout'));
  });

  it('Scenario: Given no organization sign-in, when the page loads, then the header keeps the local workspace', async () => {
    const p = await page();
    assert.equal(p.node('web-profile-name').textContent, '');
    assert.equal(p.node('profile-avatar').textContent, '');
  });
});
