'use strict';

// The organizations of a team library on the page (web/public/shared-organizations.js): the
// header's menu, the one dialog with its three parts, the line that says where results go, the notices
// in the page and in Settings, and the checks the page makes by itself. Every scenario runs the real kernel, shared-library.js and
// shared-organizations.js against the fake DOM, with the statuses GET /api/shared-library answers
// (lib/shared-library/organizations.cjs block()) and the local server answered from a table.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  descendants,
  idsFromIndexHtml,
  loadPublicScript,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');

const IDS = idsFromIndexHtml();
const PROJECT = 'abcdefghijklmnopqrst.supabase.co';
const STATUS = 'GET /api/shared-library';
const ROUTE = name => `POST /api/shared-library/organizations/${name}`;
const NOW = Date.parse('2026-12-20T10:00:00.000Z');
const MINUTE = 60_000;

const entry = (name, overrides = {}) => ({
  id: `org_${name.toLowerCase()}`,
  slug: name.toLowerCase(),
  name,
  role: 'analyst',
  accepted: true,
  opened: true,
  createdAt: '2026-12-01T09:00:00Z',
  addedAt: '2026-12-02T09:00:00Z',
  addedBy: { githubId: '583231', login: 'octocat' },
  ...overrides,
});
const ACME = entry('Acme');
const BETA = entry('Beta', { role: 'administrator' });
const INVITED = entry('Acme', { accepted: false, opened: false });
const activeOf = ({ id, slug, name, role, lasting = true, paused = false }) => ({
  ...{ id, slug, name, role, lasting, paused },
});

/** A status on a project with organizations: signed in, none open, nothing to show by itself. */
function status(organization = {}, overrides = {}) {
  const open = organization.active;
  return {
    configured: true,
    method: 'github',
    schema: '0004',
    project: PROJECT,
    state: 'signed_in',
    membership: 'none',
    person: { githubId: '1', login: 'alice-acme', name: 'Alice' },
    user: null,
    active: false,
    restricted: false,
    organization: {
      state: 'ready',
      screen: null,
      startRefused: null,
      list: [],
      canCreate: true,
      notNow: false,
      lost: null,
      waiting: [],
      githubAccess: null,
      githubRefused: [],
      paused: [],
      syncedAt: NOW,
      ...organization,
      active: open ? activeOf(open) : null,
    },
    ...overrides,
  };
}
const OPEN = (organization = {}) => status({ active: ACME, list: [ACME, BETA], ...organization });

/**
 * The page loaded with `first` as its status. `table` answers "METHOD url" (a reply, or a function
 * of the request). Unless the table says otherwise a refresh answers as the local server does: it
 * asks the project (state.status) for { check: true }, when its last answer is over 5 minutes old, or
 * for { now: true } when that was not asked in the last 15 seconds, else it gives that answer again. store is the window's sessionStorage; other the id of another
 * dialog that is open; early runs shared-organizations.js before shared-library.js; unread is a
 * page whose own first read of the status (web-profile.js) failed.
 */
async function page(
  first,
  {
    table = {},
    store = new Map(),
    other = '',
    web = false,
    early = false,
    unread = false,
    desktop = false,
    explanation = '',
  } = {},
) {
  const document = createDocument({ ids: IDS, focusRules: true });
  document.hidden = false;
  const node = id => document.getElementById(id);
  // The dialog's own elements, joined to it as in the markup.
  const markup = publicSource('index.html');
  const dialogMarkup = markup.slice(
    markup.indexOf('id="organization-dialog"'),
    markup.indexOf('</dialog>', markup.indexOf('id="organization-dialog"')),
  );
  for (const [, id] of dialogMarkup.matchAll(/<button[^>]*\bid="([^"]+)"/gu))
    node('organization-dialog').append(node(id));
  for (const id of ['organization-menu', 'organization-header', 'organization-lost'])
    node(id).hidden = true;
  // Two start forms of the page: each has a place for the line that says where results go.
  const fields = {};
  const places = ['scope', 'names'].map(name => {
    const place = document.createElement('p');
    place.className = 'results-line';
    place.setAttribute('data-organization-results', '');
    place.hidden = true;
    const form = document.createElement('form');
    for (const type of ['text', 'password']) {
      const field = Object.assign(document.createElement('input'), { type, value: '' });
      field.id = `${name}-${type}`;
      fields[field.id] = field;
      form.append(field);
    }
    form.append(place);
    document.body.append(form);
    return place;
  });
  document.querySelector = selector =>
    selector === 'dialog[open]'
      ? node('organization-dialog').open
        ? node('organization-dialog')
        : other
          ? node(other)
          : null
      : null;
  const state = { status: first, now: NOW };
  let served = first;
  let forced = -Infinity;
  const refreshed = body => {
    const force = body?.now === true && state.now - forced > 15_000;
    if (force) forced = state.now;
    const at = served?.organization?.syncedAt;
    if (body?.check === true) served = state.status;
    else if (force || !at || state.now - at > 5 * MINUTE)
      served = {
        ...state.status,
        organization: state.status.organization && {
          ...state.status.organization,
          syncedAt: state.now,
        },
      };
    return response(served);
  };
  const toasts = [];
  document.addEventListener('threatlint:toast', event => toasts.push(event.detail.message));
  const requests = [];
  const timers = [];
  const confirmations = [];
  let reloads = 0;
  let uuids = 0;
  const fetch = async (url, init = {}) => {
    const request = {
      name: `${init.method || 'GET'} ${url}`,
      body: init.body === undefined ? undefined : JSON.parse(init.body),
    };
    requests.push(request);
    const own = table[request.name];
    if (own !== undefined) return typeof own === 'function' ? own(request) : own;
    if (request.name === ROUTE('refresh')) return refreshed(request.body);
    if (request.name === STATUS) {
      served = state.status;
      return response(served);
    }
    return response({ error: `unexpected ${request.name}` }, { status: 404 });
  };
  const window = Object.assign(new EventTarget(), {
    ThreatlintProfile: {
      web,
      ready: Promise.resolve(),
      sharedLibrary: unread ? null : first,
      person: unread ? null : (first?.person ?? null),
      organization: unread ? null : (first?.organization?.active ?? null),
      explanation,
      fetch,
    },
    ...(desktop ? { threatlintDesktop: {} } : {}),
    navigator: {},
    crypto: { randomUUID: () => `00000000-0000-4000-8000-00000000000${(uuids += 1)}` },
    sessionStorage: {
      getItem: key => store.get(key) ?? null,
      setItem: (key, value) => store.set(key, String(value)),
      removeItem: key => store.delete(key),
    },
    confirm: message => {
      confirmations.push(message);
      return state.confirm !== false;
    },
  });
  const globals = {
    document,
    window,
    fetch: () => assert.fail('the unbound global fetch was used'),
    CustomEvent: DetailEvent,
    Event,
    Date: class extends Date {
      static now() {
        return state.now;
      }
    },
    location: {
      reload: () => {
        reloads += 1;
      },
    },
    setTimeout: (callback, ms) => {
      const timer = { callback, ms };
      timers.push(timer);
      return timer;
    },
    setInterval() {},
    clearTimeout: timer => {
      if (timers.includes(timer)) timers.splice(timers.indexOf(timer), 1);
    },
  };
  const scripts = ['shared-library.js', 'shared-organizations.js'];
  for (const script of ['ui-kernel.js', ...(early ? scripts.toReversed() : scripts)])
    loadPublicScript(script, globals);
  await settle(8);
  const p = {
    state,
    document,
    window,
    node,
    requests,
    timers,
    confirmations,
    toasts,
    store,
    places,
    fields,
    reloads: () => reloads,
    names: () => requests.map(request => request.name),
    sent: name => requests.filter(request => request.name === name).map(request => request.body),
    text: id => node(id).textContent,
    shown: id => node(id).hidden === false,
    open: () => node('organization-dialog').open === true,
    parts: () =>
      ['invitation', 'choose', 'create'].filter(
        name => node(`organization-${name}`).hidden === false,
      ),
    click: async id => {
      node(id).click();
      await settle(8);
    },
    submit: async id => {
      node(id).dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(8);
    },
    key: async (key, target = document.activeElement) => {
      const event = Object.assign(new Event('keydown', { bubbles: true, cancelable: true }), {
        key,
      });
      target.dispatchEvent(event);
      await settle(3);
      return event;
    },
    items: () => descendants(node('organization-menu'), item => item.localName === 'button'),
    item: label =>
      p.items().find(item => item.textContent.startsWith(label)) ||
      assert.fail(`no menu item ${label}`),
    choices: () => node('organization-list').children,
    focus: async () => {
      window.dispatchEvent(new Event('focus'));
      await settle(8);
    },
    /** The shell says whether a review runs in this window. */
    review: async running => {
      document.dispatchEvent(new DetailEvent('threatlint:context', { detail: { running } }));
      await settle(8);
    },
    /** Opens the menu and chooses the line that starts with label. */
    choose: async label => {
      await p.click('organization-menu-button');
      p.item(label).click();
      await settle(8);
    },
    /** Runs the page's next check of the membership. */
    minute: async () => {
      const due = timers.filter(timer => timer.ms === MINUTE);
      for (const timer of due) timers.splice(timers.indexOf(timer), 1);
      for (const timer of due) await timer.callback();
      await settle(8);
      return due.length;
    },
  };
  return p;
}
const refused = (error, code, httpStatus = 409) =>
  response({ error, code }, { status: httpStatus });

describe('Feature: nothing of the organizations shows without them', () => {
  for (const [what, first, options] of [
    ['not configured', { configured: false, state: 'off' }],
    [
      'the email code',
      {
        configured: true,
        project: PROJECT,
        state: 'signed_in',
        active: true,
        user: { id: 'u', name: 'Alice', email: 'alice@example.com' },
        organization: { active: ACME, list: [ACME] },
      },
    ],
    ['a 0001 library', status({}, { schema: '0001', organization: undefined })],
    ['signed out', status({}, { state: 'signed_out', person: null, organization: undefined })],
    ['the web portal', OPEN(), { web: true }],
  ])
    it(`Scenario: Given ${what}, when the page loads, then there is no menu, dialog or notice, and nothing is asked`, async () => {
      const p = await page(first, options);
      assert.equal(p.shown('organization-header'), false);
      assert.equal(p.open(), false);
      assert.equal(p.node('organization-lost-text').textContent, '');
      await p.focus();
      assert.equal(await p.minute(), 0);
      assert.deepEqual(
        p.names().filter(name => name.includes('/organizations/')),
        [],
      );
      assert.equal(p.reloads(), 0);
    });

  it('Scenario: Given the markup, when a page without organizations loads, then the header’s item is hidden as a whole, so it takes no room there', () => {
    assert.match(
      publicSource('index.html'),
      /<span class="organization-menu" id="organization-header" hidden/u,
    );
  });
});

describe('Feature: it waits for shared-library.js to announce its status', () => {
  it('Scenario: Given this script runs first, when threatlint:shared-library-ready comes, then the menu shows, and a second announcement changes nothing', async () => {
    const p = await page(OPEN(), { early: true });
    assert.equal(p.text('organization-menu-button'), 'Acme ▾');
    p.document.dispatchEvent(new DetailEvent('threatlint:shared-library-ready'));
    await p.click('organization-menu-button');
    assert.equal(p.shown('organization-menu'), true, 'one click listener, so it stays open');
  });
});

describe('Feature: the header names the open organization and holds its menu', () => {
  for (const [what, first, label] of [
    ['Acme open', OPEN(), 'Acme ▾'],
    ['Acme open and the project not reachable', OPEN({ state: 'offline' }), 'Acme (offline) ▾'],
    ['"Not now"', status({ notNow: true, list: [ACME] }), 'No organization ▾'],
    ['a name with markup', OPEN({ active: { ...ACME, name: '<img onerror>' } }), '<img onerror> ▾'],
  ])
    it(`Scenario: Given ${what}, when the page loads, then the button says "${label}" as text`, async () => {
      const p = await page(first);
      const button = p.node('organization-menu-button');
      assert.equal(p.shown('organization-header'), true);
      assert.equal(button.textContent, label);
      assert.equal(
        button.children[0].textContent,
        label.replace(/ \(offline\)| ▾/gu, ''),
        'only the name is shortened',
      );
      assert.equal(descendants(button, item => item.localName === 'img').length, 0);
    });

  it('Scenario: Given Acme open and an invitation, when the menu opens, then it lists the organizations with the open one checked, and what can be done', async () => {
    const gamma = entry('Gamma', { accepted: false });
    const p = await page(OPEN({ list: [ACME, BETA, gamma] }));
    await p.click('organization-menu-button');
    assert.deepEqual(
      p.items().map(item => item.textContent),
      [
        'AcmeAnalyst',
        'BetaAdministrator',
        'GammaInvitation',
        'Create organization…',
        'Check for invitations…',
        'Work without an organization',
        'Leave Acme…',
        'Sign out',
      ],
    );
    assert.deepEqual(
      p.items().map(item => [item.getAttribute('role'), item.getAttribute('aria-checked')]),
      [
        ['menuitemradio', 'true'],
        ['menuitemradio', 'false'],
        ...Array.from({ length: 6 }, () => ['menuitem', null]),
      ],
    );
    assert.equal(p.node('organization-menu-button').getAttribute('aria-expanded'), 'true');
  });

  it('Scenario: Given no organization to create, open or leave, when the menu opens, then those lines are not there', async () => {
    const none = await page(status({ canCreate: false }));
    await none.click('organization-menu-button');
    assert.deepEqual(
      none.items().map(item => item.textContent),
      ['Check for invitations…', 'Sign out'],
    );
  });

  it('Scenario: Given the keyboard, when the menu is used, then the arrows move and wrap, Home and End jump, and Escape and Tab close it', async () => {
    const p = await page(OPEN());
    const button = p.node('organization-menu-button');
    button.focus();
    await p.key('ArrowDown');
    const focused = () => p.items().indexOf(p.document.activeElement);
    const last = p.items().length - 1;
    assert.equal(focused(), 0);
    for (const [key, at] of [
      ['ArrowDown', 1],
      ['ArrowUp', 0],
      ['ArrowUp', last],
      ['ArrowDown', 0],
      ['End', last],
      ['Home', 0],
    ]) {
      await p.key(key);
      assert.equal(focused(), at, key);
    }
    await p.key('Escape');
    assert.equal(p.shown('organization-menu'), false);
    assert.equal(p.document.activeElement, button);
    assert.equal(button.getAttribute('aria-expanded'), 'false');
    await p.key('ArrowUp');
    assert.equal(focused(), last, 'opened from the end');
    const tab = await p.key('Tab');
    assert.equal(p.shown('organization-menu'), false);
    assert.equal(tab.defaultPrevented, false, 'the focus moves on as always');
  });

  it('Scenario: Given the menu open, when something else is clicked, then it closes', async () => {
    const p = await page(OPEN());
    await p.click('organization-menu-button');
    p.node('main').dispatchEvent(new Event('pointerdown', { bubbles: true }));
    p.document.dispatchEvent(new Event('pointerdown'));
    assert.equal(p.shown('organization-menu'), false);
  });

  it('Scenario: Given Acme open, when Beta is chosen, then it is opened and the page loads again; when Acme is, then nothing is sent', async () => {
    const p = await page(OPEN(), { table: { [ROUTE('open')]: response(OPEN({ active: BETA })) } });
    await p.click('organization-menu-button');
    p.item('Acme').click();
    await settle(5);
    assert.deepEqual(p.sent(ROUTE('open')), []);
    await p.click('organization-menu-button');
    p.item('Beta').click();
    p.item('Beta').click();
    await settle(8);
    assert.deepEqual(p.sent(ROUTE('open')), [{ organization: BETA.id }], 'one request');
    assert.equal(p.reloads(), 1);
  });

  for (const [how, lasting, more] of [
    ['by invitation', true, ''],
    [
      'through GitHub',
      false,
      ' You joined through GitHub, and you do not get in that way again: someone there has to add you.',
    ],
  ])
    it(`Scenario: Given Leave Acme, joined ${how}, when it is confirmed, then the question says what stays, it is sent, and the page loads again; when not, then nothing is sent`, async () => {
      const p = await page(OPEN({ active: { ...ACME, lasting } }), {
        table: { [ROUTE('leave')]: response(status()) },
      });
      p.state.confirm = false;
      await p.click('organization-menu-button');
      p.item('Leave Acme…').click();
      await settle(5);
      assert.equal(
        p.confirmations[0],
        `Leave Acme? Everything made for it stays there, and you can no longer see or delete it. Reports that still wait on this computer are not delivered.${more}`,
      );
      assert.deepEqual(p.sent(ROUTE('leave')), []);
      p.state.confirm = true;
      await p.click('organization-menu-button');
      p.item('Leave Acme…').click();
      await settle(8);
      assert.deepEqual(p.sent(ROUTE('leave')), [{ organization: ACME.id }]);
      assert.equal(p.reloads(), 1);
    });

  it('Scenario: Given the only administrator, when leaving is refused, then the dialog says why, the status is read again, and nothing loads again', async () => {
    const reason = 'You are Acme’s only administrator. Make someone else an administrator first.';
    const p = await page(OPEN(), { table: { [ROUTE('leave')]: refused(reason, 'last_admin') } });
    await p.click('organization-menu-button');
    p.item('Leave Acme…').click();
    await settle(8);
    assert.equal(p.open(), true);
    assert.equal(p.text('organization-title'), 'You did not leave Acme');
    assert.equal(p.text('organization-error'), reason);
    assert.deepEqual(p.parts(), []);
    assert.equal(p.names().at(-1), STATUS);
    assert.equal(p.reloads(), 0);
    assert.equal(p.node('organization-menu-button').disabled, false);
  });

  it('Scenario: Given a refusal of a choice in the menu, when its dialog closes, then the header button has the focus again', async () => {
    const p = await page(OPEN(), { table: { [ROUTE('open')]: refused('No.', 'not_member', 403) } });
    let before;
    const opened = p.node('organization-dialog').showModal;
    p.node('organization-dialog').showModal = function showModal() {
      // A browser gives the focus back to what had it when the dialog opened.
      before = p.document.activeElement;
      return opened.call(this);
    };
    await p.choose('Beta');
    assert.equal(p.text('organization-title'), 'Beta was not opened');
    assert.equal(
      p.node('organization-dialog').getAttribute('aria-describedby'),
      'organization-error',
    );
    assert.equal(before?.id, 'organization-menu-button');
  });

  it('Scenario: Given a choice in the menu, when it takes a while, then a message says what is happening', async () => {
    const p = await page(OPEN(), { table: { [ROUTE('open')]: () => new Promise(() => {}) } });
    await p.choose('Beta');
    assert.deepEqual(p.toasts, ['Opening Beta…']);
    assert.equal(p.open(), false);
  });

  it('Scenario: Given the menu open, when the organizations go (a sign-in started in another window), then it closes', async () => {
    const p = await page(OPEN());
    await p.click('organization-menu-button');
    p.state.status = status({}, { state: 'signing_in', organization: undefined });
    await p.minute();
    assert.equal(p.shown('organization-menu'), false);
    assert.equal(p.shown('organization-header'), false);
    assert.equal(p.reloads(), 0, 'nothing is decided during a sign-in');
  });

  for (const [what, desktop, then] of [
    ['npm start', false, 'the page loads again'],
    ['the desktop', true, 'its login page shows over the page as it is'],
  ])
    it(`Scenario: Given ${what}, when Sign out is chosen, then the sign-in ends and ${then}`, async () => {
      const out = status({}, { state: 'signed_out', person: null, organization: undefined });
      const p = await page(OPEN(), {
        desktop,
        table: { 'POST /api/shared-library/sign-out': response(out) },
      });
      await p.click('organization-menu-button');
      p.state.status = out;
      p.item('Sign out').click();
      await settle(8);
      assert.deepEqual(p.sent('POST /api/shared-library/sign-out'), [{}]);
      assert.equal(p.reloads(), desktop ? 0 : 1);
      assert.equal(p.node('desktop-login').open === true, desktop);
      if (desktop) assert.equal(p.text('desktop-login-status'), 'You are signed out.');
      assert.equal(p.open(), false);
    });
});

describe('Feature: the dialog opens by itself on what the status asks for', () => {
  for (const [screen, list, title] of [
    ['invitation', [INVITED], 'Join Acme?'],
    ['choose', [ACME, BETA], 'Choose your organization'],
    ['create', [], 'Create your organization'],
  ])
    it(`Scenario: Given the screen ${screen}, when the page loads, then only that part shows, and no key can press its buttons`, async () => {
      const p = await page(status({ screen, list }));
      assert.equal(p.open(), true);
      assert.deepEqual(p.parts(), [screen]);
      assert.equal(p.text('organization-title'), title);
      assert.equal(p.text('organization-not-now'), 'Not now');
      assert.equal(p.document.activeElement?.id, 'organization-title');
      assert.equal(
        p.node('organization-dialog').getAttribute('aria-describedby'),
        screen === 'invitation' ? 'organization-invitation-text' : null,
      );
    });

  it('Scenario: Given Create organization, when it is chosen from the menu, then the name can be typed at once', async () => {
    const p = await page(OPEN());
    await p.choose('Create organization…');
    assert.deepEqual(p.parts(), ['create']);
    assert.equal(p.document.activeElement?.id, 'organization-name');
  });

  it('Scenario: Given the dialog open, when the status has no organizations any more, then it closes', async () => {
    const p = await page(status({ screen: 'choose', list: [ACME] }));
    p.state.status = status({}, { state: 'signing_in', organization: undefined });
    p.state.now += 6 * MINUTE;
    await p.focus();
    assert.equal(p.open(), false);
  });

  it('Scenario: Given a page that was loaded signed out, when a sign-in ends on it, then nothing opens before it loads again', async () => {
    const p = await page(
      status({}, { state: 'signed_out', person: null, organization: undefined }),
    );
    p.state.status = status({ screen: 'choose', list: [ACME] });
    await p.window.ThreatlintSharedLibrary.api('/api/shared-library');
    await settle(8);
    assert.equal(p.shown('organization-header'), true);
    assert.equal(p.open(), false);
  });

  it('Scenario: Given "Not now" was chosen before, when the list is opened from Settings, then the button only closes it', async () => {
    const p = await page(status({ notNow: true, list: [ACME] }));
    await p.click('shared-library-choose-organization');
    assert.deepEqual(p.parts(), ['choose']);
    assert.equal(p.text('organization-not-now'), 'Close');
    await p.click('organization-not-now');
    assert.equal(p.open(), false);
    assert.deepEqual(p.sent(ROUTE('not-now')), []);
  });

  it('Scenario: Given the person closed it with Escape, when statuses keep coming, then it stays closed on this page and nothing was answered', async () => {
    const p = await page(status({ screen: 'choose', list: [ACME] }));
    p.node('organization-dialog').close();
    p.state.now += 6 * MINUTE;
    await p.focus();
    assert.equal(p.open(), false);
    assert.deepEqual(p.sent(ROUTE('not-now')), []);
    assert.equal(p.reloads(), 0);
  });

  it('Scenario: Given a GitHub sign-in dialog open, when the status asks for a screen, then nothing opens over it', async () => {
    const p = await page(status({ screen: 'choose', list: [ACME] }), {
      other: 'github-confirm-dialog',
    });
    assert.equal(p.open(), false);
  });

  it('Scenario: Given no screen, an organization open or a lost one, when the page loads, then nothing opens', async () => {
    for (const first of [
      OPEN(),
      status({ notNow: true, list: [ACME] }),
      status({ lost: { id: BETA.id, name: 'Beta' }, list: [ACME] }),
      status({ state: 'checking', syncedAt: null }),
    ]) {
      const p = await page(first);
      assert.equal(p.open(), false);
    }
  });

  it('Scenario: Given an invitation found while the page is open, when the window takes the focus, then it shows', async () => {
    const p = await page(status({ notNow: true }));
    p.state.status = status({ notNow: true, screen: 'invitation', list: [INVITED] });
    p.state.now += 6 * MINUTE;
    await p.focus();
    assert.deepEqual(p.parts(), ['invitation']);
    assert.equal(p.open(), true);
    assert.equal(p.text('organization-not-now'), 'Not now', 'a new invitation is answered');
  });
});

describe('Feature: an invitation is accepted, declined or left for later', () => {
  const first = (invitation = INVITED, more = {}) =>
    status({ screen: 'invitation', list: [invitation], ...more });
  const created = new Date('2026-12-01T09:00:00Z').toLocaleDateString(undefined, {
    day: 'numeric',
    month: 'long',
    year: 'numeric',
  });

  for (const [what, invitation, said] of [
    [
      'who added the person',
      INVITED,
      `@octocat added you to Acme as Analyst. Acme was created on ${created} (acme).`,
    ],
    [
      'nobody known',
      { ...INVITED, addedBy: null, role: 'viewer' },
      `You were added to Acme as Viewer. Acme was created on ${created} (acme).`,
    ],
    [
      'a person without a username',
      { ...INVITED, addedBy: { githubId: '583231', login: '' }, createdAt: null, slug: null },
      'GitHub account 583231 added you to Acme as Analyst.',
    ],
    [
      'a name with markup',
      { ...INVITED, name: '<img onerror>', createdAt: null, role: 'administrator' },
      '@octocat added you to <img onerror> as Administrator.',
    ],
  ])
    it(`Scenario: Given ${what}, when the invitation shows, then it says so as text`, async () => {
      const p = await page(first(invitation));
      const line = p.node('organization-invitation-text');
      assert.equal(line.textContent, said);
      assert.equal(descendants(line, item => item.localName === 'img').length, 0);
    });

  it('Scenario: Given an invitation, when Accept is clicked twice, then one request is sent, every button is off meanwhile, and the page loads again', async () => {
    let answer;
    const p = await page(first(), {
      table: { [ROUTE('accept')]: () => new Promise(resolve => (answer = resolve)) },
    });
    p.node('organization-accept').click();
    p.node('organization-accept').click();
    await settle(3);
    for (const id of ['organization-accept', 'organization-decline', 'organization-not-now'])
      assert.equal(p.node(id).disabled, true, id);
    assert.equal(p.node('organization-menu-button').disabled, true);
    assert.equal(p.text('organization-message'), 'Joining Acme…');
    assert.equal(p.document.activeElement?.id, 'organization-title', 'the focus stays inside');
    const cancel = new Event('cancel', { cancelable: true });
    p.node('organization-dialog').dispatchEvent(cancel);
    assert.equal(cancel.defaultPrevented, true, 'Escape waits for the answer');
    answer(response(OPEN()));
    await settle(8);
    assert.deepEqual(p.sent(ROUTE('accept')), [{ organization: ACME.id }]);
    assert.equal(p.reloads(), 1);
  });

  it('Scenario: Given a refused step, when it is answered, then the reason shows, the status is read again and the buttons work', async () => {
    const p = await page(first(), {
      table: { [ROUTE('accept')]: refused('This invitation has ended.', 'not_member') },
    });
    await p.click('organization-accept');
    assert.equal(p.text('organization-error'), 'This invitation has ended.');
    assert.equal(p.text('organization-message'), '', 'nothing is in progress');
    assert.equal(p.names().at(-1), STATUS);
    assert.equal(p.node('organization-accept').disabled, false);
    assert.equal(p.reloads(), 0);
    // It ended for good: the dialog goes on, and still says why.
    p.state.status = status({ screen: 'create' });
    await p.click('organization-accept');
    assert.deepEqual(p.parts(), ['create']);
    assert.equal(p.text('organization-error'), 'This invitation has ended.');
  });

  it('Scenario: Given Decline, when it is confirmed, then it is sent, nothing loads again, and the next screen shows', async () => {
    const p = await page(first(), {
      table: { [ROUTE('decline')]: response(status({ screen: 'choose', list: [BETA] })) },
    });
    p.state.confirm = false;
    await p.click('organization-decline');
    assert.match(p.confirmations[0], /^Decline the invitation to Acme\?/);
    assert.deepEqual(p.sent(ROUTE('decline')), []);
    p.state.confirm = true;
    await p.click('organization-decline');
    assert.deepEqual(p.sent(ROUTE('decline')), [{ organization: ACME.id }]);
    assert.equal(p.reloads(), 0);
    assert.deepEqual(p.parts(), ['choose']);
  });

  it('Scenario: Given two invitations, when one is picked from the list, then that one is accepted', async () => {
    const gamma = entry('Gamma', { accepted: false, addedAt: '2026-12-05T09:00:00Z' });
    const p = await page(first(INVITED, { list: [INVITED, gamma] }), {
      table: { [ROUTE('accept')]: response(OPEN()) },
    });
    assert.equal(p.text('organization-title'), 'Join Gamma?', 'the last one first');
    await p.click('organization-invitation-others');
    assert.deepEqual(
      p.choices().map(item => item.textContent),
      ['AcmeInvitation', 'GammaInvitation'],
    );
    p.choices()[0].click();
    await settle(3);
    assert.equal(p.text('organization-title'), 'Join Acme?');
    await p.click('organization-accept');
    assert.deepEqual(p.sent(ROUTE('accept')), [{ organization: ACME.id }]);
  });

  it('Scenario: Given Not now, when it is chosen, then it is saved and the page loads again', async () => {
    const p = await page(first(), {
      table: { [ROUTE('not-now')]: response(status({ notNow: true })) },
    });
    await p.click('organization-not-now');
    assert.deepEqual(p.sent(ROUTE('not-now')), [{}]);
    assert.equal(p.reloads(), 1);
  });

  it('Scenario: Given an organization open, when an invitation is looked at from the menu, then the button only closes it: it never closes the open organization', async () => {
    const gamma = entry('Gamma', { accepted: false });
    const p = await page(OPEN({ list: [ACME, gamma] }));
    await p.click('organization-menu-button');
    p.item('Gamma').click();
    await settle(3);
    assert.deepEqual(p.parts(), ['invitation']);
    assert.equal(p.text('organization-not-now'), 'Close');
    await p.click('organization-not-now');
    assert.equal(p.open(), false);
    assert.deepEqual(p.sent(ROUTE('not-now')), []);
  });
});

describe('Feature: an organization is created once, however often it is tried', () => {
  it('Scenario: Given a failure, when the same name is sent again, then the request id is the same, and another name gets a new one', async () => {
    let answer = refused('The team library cannot be reached.', 'library_unavailable', 503);
    const p = await page(status({ screen: 'create' }), {
      table: { [ROUTE('create')]: () => answer },
    });
    const name = p.node('organization-name');
    name.value = ' Acme ';
    await p.submit('organization-create');
    assert.equal(p.text('organization-error'), 'The team library cannot be reached.');
    assert.equal(p.document.activeElement, name);
    assert.equal(name.value, ' Acme ', 'what was typed stays');
    await p.submit('organization-create');
    name.value = 'Beta';
    answer = response(status({ active: BETA, list: [BETA] }));
    await p.submit('organization-create');
    const [one, two, three] = p.sent(ROUTE('create'));
    assert.deepEqual([one.name, two.name, three.name], ['Acme', 'Acme', 'Beta']);
    assert.equal(one.request, two.request);
    assert.notEqual(two.request, three.request);
    assert.equal(p.reloads(), 1);
  });

  it('Scenario: Given no name or one that is too long, when Create is pressed, then it says so and nothing is sent', async () => {
    const p = await page(status({ screen: 'create' }));
    await p.submit('organization-create');
    assert.equal(p.text('organization-error'), 'Enter a name for your organization.');
    p.node('organization-name').value = 'x'.repeat(81);
    await p.submit('organization-create');
    assert.equal(p.text('organization-error'), 'Use a name of at most 80 characters.');
    // A woman technologist: two emoji and an invisible joiner between them.
    for (const name of ['Acme \u{1F469}\u200D\u{1F4BB}', 'Ac\u202Eme']) {
      p.node('organization-name').value = name;
      await p.submit('organization-create');
      assert.match(p.text('organization-error'), /^This name contains a character that cannot/);
    }
    assert.deepEqual(p.sent(ROUTE('create')), []);
  });
});

describe('Feature: the page says where results go, and asks nothing', () => {
  const LINE = 'Results go to Acme. Everyone in Acme sees them.';
  const WITHOUT = 'Work without an organization';
  const lines = p => p.places.map(place => (place.hidden ? null : place.textContent));

  it('Scenario: Given the markup, when its start controls are listed, then each one that starts work of an organization has the place for the line in its form, and the rest are the known ones', () => {
    const markup = publicSource('index.html');
    // Their results are kept outside the Report library until a later slice (S2, S11a, S11b).
    const LATER = [
      'fpreview-start',
      'runtime-browser-start',
      'runtime-start',
      'security-scan-start',
    ];
    const OTHER = ['management-pull-start', 'shared-library-github-start'];
    const starts = [...markup.matchAll(/<button\b[^>]*\bid="([^"]*\bstart\b[^"]*)"/gu)];
    const places = [];
    for (const { 1: id, index } of starts) {
      if (LATER.includes(id) || OTHER.includes(id)) continue;
      const from = Math.max(
        markup.lastIndexOf('<form', index),
        markup.lastIndexOf('<section', index),
      );
      const to = Math.min(
        ...['</form>', '</section>'].map(end => markup.indexOf(end, index)).filter(at => at > 0),
      );
      assert.match(
        markup.slice(from, to),
        /<p class="results-line" data-organization-results hidden><\/p>/u,
        id,
      );
      places.push(id);
    }
    assert.deepEqual(places.toSorted(), ['scanimport-start', 'start-run', 'twoshell-start']);
    assert.deepEqual(
      starts.map(match => match[1]).toSorted(),
      [...places, ...LATER, ...OTHER].toSorted(),
      'a new start control: give it the line and startsFor(), or list it',
    );
    assert.match(
      markup.slice(markup.indexOf('id="activity-title"'), markup.indexOf('id="activity-empty"')),
      /<p class="results-line" id="organization-running" hidden><\/p>/u,
    );
  });

  it('Scenario: Given Acme open, when the page loads, then every start control says it with the way out, and nothing opens by itself', async () => {
    const p = await page(OPEN(), {
      table: { [ROUTE('not-now')]: response(status({ notNow: true })) },
    });
    assert.deepEqual(lines(p), Array(2).fill(`${LINE} ${WITHOUT}`));
    assert.equal(p.open(), false);
    assert.equal(p.shown('organization-joined'), false);
    assert.equal(p.shown('organization-running'), false);
    p.state.confirm = false;
    p.places[1].querySelector('button').click();
    await settle(8);
    assert.deepEqual(p.sent(ROUTE('not-now')), [], 'what is entered in the form is kept');
    p.state.confirm = true;
    p.places[1].querySelector('button').click();
    await settle(8);
    assert.deepEqual(
      p.confirmations,
      Array(2).fill(`${WITHOUT}? The page loads again, and what you entered in it is lost.`),
    );
    assert.deepEqual(p.sent(ROUTE('not-now')), [{}]);
    assert.equal(p.reloads(), 1);
  });

  it('Scenario: Given text in a start form, when "Work without an organization" is chosen in the menu or in the notice after an invitation, then it asks first there too', async () => {
    for (const joined of [false, true]) {
      const store = new Map(joined ? [['threatlint.organization-joined', ACME.id]] : []);
      const p = await page(OPEN(), { store });
      const choose = () => (joined ? p.click('organization-joined-without') : p.choose(WITHOUT));
      p.fields['scope-text'].value = 'the refund flow';
      p.state.confirm = false;
      await choose();
      assert.equal(p.confirmations.length, 1);
      assert.deepEqual(p.sent(ROUTE('not-now')), []);
      p.state.confirm = true;
      await choose();
      assert.deepEqual(p.sent(ROUTE('not-now')), [{}]);
    }
  });

  it('Scenario: Given no organization open, one where nothing may be started, one the line at the top speaks of, and a name with markup, when the page loads, then there is no line, the server’s own, none again, and text', async () => {
    assert.deepEqual(lines(await page(status({ notNow: true, list: [ACME] }))), [null, null]);
    const startRefused = 'You may not start anything in Acme.';
    const refused = await page(OPEN({ startRefused }));
    assert.equal(lines(refused)[0], `${startRefused} ${WITHOUT}`);
    const viewer = await page(OPEN({ startRefused }), { explanation: startRefused });
    assert.deepEqual(lines(viewer), [null, null], 'role-controls.js says it once, at the top');
    const markup = await page(OPEN({ active: { ...ACME, name: '<img onerror>' } }));
    assert.match(lines(markup)[0], /^Results go to <img onerror>\. Everyone in <img onerror> sees/);
    assert.equal(descendants(markup.places[0], item => item.localName === 'img').length, 0);
  });

  it('Scenario: Given a review that runs, when another organization or none is opened meanwhile, then the running view still names the one it started in, and the start controls the open one', async () => {
    const p = await page(OPEN(), {
      table: { [ROUTE('not-now')]: response(status({ notNow: true })) },
    });
    await p.review(true);
    const running = () => p.text('organization-running');
    assert.equal(running(), LINE, 'closing the organization changes nothing for it');
    p.state.status = OPEN({ active: BETA });
    await p.minute();
    assert.match(running(), /^Results go to Acme\./);
    assert.match(lines(p)[0], /^Results go to Beta\./);
    await p.choose(WITHOUT);
    assert.equal(running(), LINE);
    assert.deepEqual(lines(p), [null, null]);
    await p.review(false);
    assert.equal(p.shown('organization-running'), false);
    const none = await page(status({ notNow: true, list: [ACME] }));
    await none.review(true);
    assert.equal(none.shown('organization-running'), false, 'the person’s own work');
  });

  it('Scenario: Given an accepted invitation, when the page has loaded for it, then it says once where results go, until it is closed', async () => {
    const store = new Map();
    const p = await page(status({ screen: 'invitation', list: [INVITED] }), {
      store,
      table: { [ROUTE('accept')]: response(OPEN()) },
    });
    await p.click('organization-accept');
    assert.equal(p.reloads(), 1);
    const next = await page(OPEN(), { store });
    assert.equal(next.shown('organization-joined'), true);
    assert.equal(next.text('organization-joined-text'), LINE);
    await next.click('organization-joined-close');
    assert.equal(next.shown('organization-joined'), false);
    assert.equal((await page(OPEN(), { store })).shown('organization-joined'), false, 'only once');
  });
});

describe('Feature: reports that wait to be delivered', () => {
  const waiting = [
    { id: ACME.id, name: 'Acme', count: 1, reason: 'suspended' },
    { id: BETA.id, name: 'Beta', count: 3, reason: 'offline' },
    { id: 'org_gone', name: null, count: 1, reason: 'not_member' },
  ];
  const SAID =
    '1 report for Acme waits on this computer: Acme is suspended by the library owner. ' +
    '3 reports for Beta wait on this computer: Beta cannot be reached. ' +
    '1 report for an organization you are not in waits on this computer: you no longer have access there.';

  it('Scenario: Given reports for three organizations, when the page loads, then the menu counts them, and its line and Settings say for which and why', async () => {
    const p = await page(OPEN({ waiting }));
    assert.equal(p.text('shared-library-waiting'), SAID);
    await p.choose('5 reports are waiting to be delivered');
    assert.equal(p.open(), true);
    assert.equal(p.text('organization-title'), '5 reports are waiting to be delivered');
    assert.equal(p.text('organization-message'), SAID);
    assert.equal(p.text('organization-not-now'), 'Close');
  });

  it('Scenario: Given each reason, when one report waits, then it is said in words; an unknown one counts as on its way', async () => {
    for (const [reason, why] of [
      ['paused', 'GitHub could not confirm that you are still a member of Acme'],
      ['viewer', 'you are a viewer in Acme now'],
      ['full', 'the library of Acme is full, or your own limit is reached'],
      ['refused', 'refused by the library of Acme. The Report library says why'],
      ['sending', 'the next delivery is due soon'],
      ['constructor', 'the next delivery is due soon'],
    ]) {
      const p = await page(OPEN({ waiting: [{ id: ACME.id, name: 'Acme', count: 1, reason }] }));
      assert.equal(
        p.text('shared-library-waiting'),
        `1 report for Acme waits on this computer: ${why}.`,
      );
    }
  });

  it('Scenario: Given nothing waits, when the menu opens, then neither it nor Settings says anything', async () => {
    const p = await page(OPEN());
    assert.equal(p.shown('shared-library-waiting'), false);
    await p.click('organization-menu-button');
    assert.equal(
      p.items().some(item => item.textContent.includes('waiting')),
      false,
    );
  });
});

describe('Feature: lost access is said, and nothing opens by itself', () => {
  it('Scenario: Given a lost organization, when the page loads, then the page and Settings say so and offer the others', async () => {
    const p = await page(status({ lost: { id: ACME.id, name: 'Acme' }, list: [BETA] }));
    const said = 'You no longer have access to Acme. What you made for it stays there.';
    assert.equal(p.shown('organization-lost'), true);
    assert.equal(p.text('organization-lost-text'), said);
    assert.equal(p.text('shared-library-lost'), said);
    assert.equal(p.open(), false);
    await p.click('organization-lost-choose');
    assert.deepEqual(p.parts(), ['choose']);
    assert.equal(p.text('organization-lost-not-now'), 'Not now');
  });

  it('Scenario: Given a lost organization without a name, and nothing else to choose, when the page loads, then it says "this organization", whom to ask, and only Close is offered', async () => {
    const p = await page(status({ lost: { id: ACME.id, name: null }, canCreate: false }), {
      table: { [ROUTE('not-now')]: response(status({ notNow: true })) },
    });
    assert.match(p.text('organization-lost-text'), /access to this organization\./);
    assert.match(
      p.text('organization-lost-text'),
      /To get access again, ask an administrator of this organization\.$/,
    );
    assert.equal(p.shown('organization-lost-choose'), false);
    assert.equal(p.text('organization-lost-not-now'), 'Close');
    await p.click('organization-lost-not-now');
    assert.deepEqual(p.sent(ROUTE('not-now')), [{}]);
    assert.equal(p.reloads(), 1);
  });
});

describe('Feature: Check for invitations', () => {
  it('Scenario: Given nothing new, when it is checked, then it says that a new sign-in may find one, and Sign in again starts it', async () => {
    const started = status({}, { state: 'signing_in', organization: undefined });
    const p = await page(OPEN(), {
      table: { 'POST /api/shared-library/sign-in': response(started) },
    });
    p.state.now += MINUTE;
    await p.choose('Check for invitations…');
    assert.equal(p.text('organization-title'), 'Check for invitations');
    assert.deepEqual(p.sent(ROUTE('refresh')), [{ now: true }]);
    assert.equal(
      p.text('organization-message'),
      'Nothing new yet. If someone invited your GitHub username, sign in with GitHub again to pick it up.',
    );
    assert.equal(p.shown('organization-sign-in-again'), true);
    await p.click('organization-sign-in-again');
    assert.equal(p.open(), false);
    assert.equal(p.sent('POST /api/shared-library/sign-in').length, 1);
    assert.equal(p.reloads(), 0);
  });

  it('Scenario: Given a check a moment ago, when it is checked again, then the page does not claim that it asked: it says when the list was read; after 15 seconds it asks', async () => {
    const p = await page(OPEN());
    await p.choose('Check for invitations…');
    assert.match(p.text('organization-message'), /^Nothing new yet\./);
    p.state.status = OPEN({ list: [ACME, entry('Gamma', { accepted: false })] });
    p.state.now += 10_000;
    await p.choose('Check for invitations…');
    const at = new Date(NOW).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
    assert.equal(
      p.text('organization-message'),
      `Your invitations were last read at ${at}, and they are read at most every 15 seconds. Try again in a moment, or sign in with GitHub again to check now.`,
    );
    assert.equal(p.shown('organization-sign-in-again'), true);
    p.state.now += 6_000;
    await p.choose('Check for invitations…');
    assert.equal(p.text('organization-title'), 'Join Gamma?');
  });

  it('Scenario: Given an invitation, when it is checked from the create screen, then it shows', async () => {
    const p = await page(status({ screen: 'create' }));
    p.state.status = status({ screen: 'invitation', list: [INVITED] });
    await p.click('organization-create-check');
    assert.deepEqual(p.parts(), ['invitation']);
    assert.equal(p.text('organization-title'), 'Join Acme?');
  });

  it('Scenario: Given a project that cannot be reached, when it is checked, then it says so', async () => {
    const p = await page(status({ screen: 'create' }));
    p.state.status = status({ state: 'offline' });
    await p.click('organization-create-check');
    assert.match(p.text('organization-message'), /cannot be reached right now/);
    assert.equal(p.shown('organization-sign-in-again'), false);
  });
});

describe('Feature: an organization that comes from GitHub may be missing or paused, and the page says why', () => {
  const PAUSED = { ...ACME, lasting: false, paused: true };
  const REFUSED =
    'GitHub could not confirm that you are still a member of Acme. Try again shortly.';
  const paused = more =>
    OPEN({
      ...{ active: PAUSED, list: [PAUSED, BETA], githubAccess: 'unavailable' },
      ...{ paused: [{ id: ACME.id, name: 'Acme' }], startRefused: REFUSED, ...more },
    });
  const UNASKED =
    'GitHub could not be asked just now, so an organization you are in through GitHub may be missing here.';
  const STILL = 'GitHub still does not answer. Try again in a few minutes.';

  it('Scenario: Given the open organization is paused, when Try again is chosen, then GitHub is asked at once; the notice stays with a reason until the membership is confirmed, when its model is read again, and nothing counts as lost', async () => {
    const p = await page(paused());
    let modelReads = 0;
    p.document.addEventListener('threatlint:organization-model', () => modelReads++);
    assert.equal(p.text('organization-paused-text'), REFUSED);
    assert.equal(p.text('organization-lost-text'), '');
    assert.equal(p.open(), false);
    await p.click('organization-menu-button');
    assert.equal(p.item('Acme').textContent, 'AcmePaused');
    p.state.now += MINUTE;
    await p.click('organization-paused-again');
    assert.deepEqual(p.sent(ROUTE('refresh')), [{ now: true }]);
    assert.equal(p.toasts.at(-1), STILL);
    p.state.now += 5_000;
    await p.click('organization-paused-again');
    assert.match(p.toasts.at(-1), /^GitHub was asked a moment ago\./);
    assert.equal(modelReads, 0);
    p.state.status = OPEN({ githubAccess: 'ok' });
    p.state.now += MINUTE;
    p.node('organization-paused-again').focus();
    await p.click('organization-paused-again');
    assert.equal(p.shown('organization-paused'), false);
    assert.equal(modelReads, 1);
    assert.equal(p.document.activeElement, p.node('main'));
    assert.equal(p.reloads(), 0);
  });

  for (const [what, first, part, title, said] of [
    [
      'no organization while GitHub could not be asked',
      { screen: 'create', githubAccess: 'unavailable' },
      ...['create', 'Create your organization', UNASKED],
    ],
    [
      'only paused memberships, on a computer that knew none of them',
      {
        screen: 'choose',
        paused: ['Acme', '<b>Beta</b>', 'Gamma, Ltd'].map(entry),
        canCreate: false,
      },
      ...['choose', 'No organization can be opened now'],
      'GitHub could not confirm that you are still a member of Acme, <b>Beta</b> and Gamma, Ltd. You can go on there once it does.',
    ],
  ])
    it(`Scenario: Given ${what}, when the page loads, then the dialog says so, and Try again asks until the organization is there to be opened`, async () => {
      const p = await page(status(first));
      assert.deepEqual(p.parts(), [part]);
      assert.equal(p.text('organization-title'), title);
      assert.equal(p.text('organization-github-text'), said);
      p.state.status = status(first);
      p.state.now += MINUTE;
      await p.click('organization-github-again');
      assert.equal(p.text('organization-message'), STILL);
      p.state.status = status({ screen: 'choose', list: [ACME], githubAccess: 'ok' });
      p.state.now += MINUTE;
      await p.click('organization-github-again');
      assert.deepEqual(p.sent(ROUTE('refresh')).slice(-2), [{ now: true }, { now: true }]);
      assert.deepEqual(p.parts(), ['choose']);
      assert.equal(p.text('organization-title'), 'Choose your organization');
      assert.equal(p.shown('organization-github'), false);
      assert.equal(p.choices().length, 1);
    });

  it('Scenario: Given only a paused membership and "Not now", when Settings offers to choose, then the list shows with the reason, and not the form for a new organization', async () => {
    const p = await page(status({ notNow: true, paused: [entry('Acme')] }));
    assert.equal(p.open(), false);
    assert.equal(p.text('shared-library-choose-organization'), 'Choose an organization…');
    await p.click('shared-library-choose-organization');
    assert.deepEqual(p.parts(), ['choose']);
    assert.match(p.text('organization-github-text'), /still a member of Acme\./);
  });

  it('Scenario: Given GitHub answers, or the project has no such access, when the dialog opens, then nothing is said of GitHub', async () => {
    for (const githubAccess of ['ok', 'absent', null]) {
      const p = await page(status({ screen: 'create', githubAccess }));
      assert.equal(p.shown('organization-github'), false);
    }
  });

  it('Scenario: Given GitHub confirmed the person and an organization did not take them, when the dialog opens or invitations are checked, then it says why, with a new sign-in to go on with', async () => {
    const refused = { githubAccess: 'ok', githubRefused: ['full', 'invited'] };
    const said =
      /^An organization is open to you through GitHub, but it has no free place\. .* Sign in with GitHub again to answer the invitation\.$/;
    const none = await page(status({ screen: 'create', ...refused }));
    assert.match(none.text('organization-github-text'), said);
    none.state.now += MINUTE;
    await none.click('organization-github-again');
    assert.match(none.text('organization-message'), /^Nothing new yet\./);
    const open = await page(OPEN(refused));
    open.state.now += MINUTE;
    await open.choose('Check for invitations…');
    assert.match(open.text('organization-message'), said);
    for (const p of [none, open]) assert.equal(p.shown('organization-sign-in-again'), true);
  });

  it('Scenario: Given GitHub cannot be asked, when invitations are checked from the menu, then it says that an organization may be missing', async () => {
    const p = await page(OPEN({ githubAccess: 'unavailable' }));
    p.state.now += MINUTE;
    await p.choose('Check for invitations…');
    assert.equal(p.text('organization-message'), UNASKED);
  });

  it('Scenario: Given a paused organization that is not open, when the list shows, then it is marked there', async () => {
    const p = await page(paused({ active: null, startRefused: null, screen: 'choose' }));
    assert.deepEqual(
      p.choices().map(item => item.textContent),
      ['AcmeAnalyst · paused', 'BetaAdministrator'],
    );
    assert.equal(p.shown('organization-paused'), false);
  });
});

describe('Feature: the page checks by itself, and loads again only for another organization', () => {
  it('Scenario: Given a sync 4 or 6 minutes ago, when the window takes the focus, then only the older one asks again', async () => {
    const p = await page(OPEN());
    p.state.now += 4 * MINUTE;
    await p.focus();
    assert.deepEqual(p.sent(ROUTE('refresh')), []);
    p.state.now += 2 * MINUTE;
    await p.focus();
    assert.deepEqual(p.sent(ROUTE('refresh')), [{}]);
  });

  it('Scenario: Given a page loaded before the project answered, when it loads, then it asks at once', async () => {
    const p = await page(status({ state: 'checking', syncedAt: null }));
    assert.deepEqual(p.sent(ROUTE('refresh')), [{}]);
  });

  it('Scenario: Given Acme open, when minutes pass, then the membership is checked while the page is visible, and not while it is hidden', async () => {
    const p = await page(OPEN());
    assert.equal(await p.minute(), 1);
    assert.equal(await p.minute(), 1);
    assert.deepEqual(p.sent(ROUTE('refresh')), [{ check: true }, { check: true }]);
    p.document.hidden = true;
    p.document.dispatchEvent(new Event('visibilitychange'));
    assert.equal(await p.minute(), 0);
    p.document.hidden = false;
    p.document.dispatchEvent(new Event('visibilitychange'));
    assert.equal(await p.minute(), 1);
  });

  it('Scenario: Given no organization open, when another window opens one, then the page finds out at its next check or focus from the local server alone, and loads again', async () => {
    for (const ask of ['minute', 'focus']) {
      const p = await page(status({ notNow: true, list: [ACME] }));
      const asked = p.requests.length;
      await p[ask]();
      assert.equal(p.reloads(), 0);
      p.state.status = OPEN();
      await p[ask]();
      assert.deepEqual(p.names().slice(asked), [STATUS, STATUS], ask);
      assert.equal(p.reloads(), 1, ask);
    }
  });

  it('Scenario: Given Acme open, when another window opens Beta or none, then the page finds out as it takes the focus, without asking the project', async () => {
    for (const other of [OPEN({ active: BETA }), status({ notNow: true, list: [ACME] })]) {
      const p = await page(OPEN());
      p.state.status = other;
      await p.focus();
      assert.deepEqual(p.names(), [STATUS]);
      assert.equal(p.reloads(), 1);
    }
  });

  it('Scenario: Given two tabs, when Beta is opened in one, then the other loads again at its next check, and the page it becomes does not', async () => {
    const other = await page(OPEN());
    other.state.status = OPEN({ active: BETA });
    await other.minute();
    assert.equal(other.reloads(), 1);
    await other.focus();
    assert.equal(other.reloads(), 1, 'once');
    const next = await page(OPEN({ active: BETA }));
    await next.minute();
    assert.equal(next.reloads(), 0);
  });

  it('Scenario: Given text in a start form, when the page loads again by itself, then the next page has the text again, once, and says what is open now; a password is not kept', async () => {
    for (const [first, then, said] of [
      [OPEN(), OPEN({ active: BETA }), 'Beta is open now'],
      [OPEN(), status({ notNow: true, list: [ACME] }), 'No organization is open now'],
      [status({ notNow: true, list: [ACME] }), OPEN(), 'Acme is open now'],
    ]) {
      const store = new Map();
      const p = await page(first, { store });
      p.fields['scope-text'].value = 'the refund flow';
      p.fields['scope-password'].value = 'synthetic-secret';
      p.state.status = then;
      await p.focus();
      assert.equal(p.reloads(), 1);
      assert.doesNotMatch(JSON.stringify([...store]), /synthetic-secret/);
      const next = await page(then, { store });
      assert.equal(next.fields['scope-text'].value, 'the refund flow');
      assert.equal(next.shown('organization-joined'), true);
      assert.equal(
        next.text('organization-joined-text'),
        `${said}, so this page has loaded again. What you had typed is still here.`,
      );
      assert.equal(next.shown('organization-joined-without'), Boolean(then.organization.active));
      await next.click('organization-joined-close');
      assert.equal(next.shown('organization-joined'), false);
      next.fields['scope-text'].value = '';
      await next.review(false);
      assert.equal(next.fields['scope-text'].value, '', 'what the person clears stays cleared');
      const later = await page(then, { store });
      assert.equal(later.fields['scope-text'].value, '');
      assert.equal(later.shown('organization-joined'), false, 'only once');
    }
  });

  it('Scenario: Given text in a form that a script builds after the page has loaded, when the shell says anything, then the text is written back then', async () => {
    const note = { typed: { 'late-text': '123, 124' }, changed: true };
    const p = await page(OPEN(), {
      store: new Map([['threatlint.organization-changed', JSON.stringify(note)]]),
    });
    const late = Object.assign(p.document.createElement('input'), { type: 'text', value: '' });
    late.id = 'late-text';
    p.places[0].parentNode.append(late);
    await p.review(false);
    assert.equal(late.value, '123, 124');
  });

  it('Scenario: Given text in a start form, when another person signed in elsewhere, or the person switches here, then the next page has nothing of it', async () => {
    const bob = { ...OPEN({ active: BETA }), person: { githubId: '2', login: 'bob', name: '' } };
    for (const step of [
      async p => {
        p.state.status = bob;
        await p.minute();
      },
      p => p.choose('Sign out'),
    ]) {
      const out = status({}, { state: 'signed_out', person: null, organization: undefined });
      const p = await page(OPEN(), {
        table: { 'POST /api/shared-library/sign-out': response(out) },
      });
      p.fields['scope-text'].value = 'the refund flow';
      await step(p);
      assert.equal(p.reloads(), 1);
      assert.deepEqual([...p.store], []);
    }
  });

  it('Scenario: Given the project had not answered when the page was loaded, when it says that it has organizations, then the page finds out at its next check or focus, without a reload', async () => {
    const unknown = status({}, { schema: null, organization: undefined });
    for (const ask of ['minute', 'focus']) {
      const p = await page(unknown);
      await p[ask]();
      assert.equal(p.shown('organization-header'), false);
      p.state.status = status({ notNow: true, list: [ACME] });
      await p[ask]();
      assert.deepEqual(p.names(), [STATUS, STATUS], ask);
      assert.equal(p.window.ThreatlintSharedLibrary.status().schema, '0004', ask);
      assert.equal(p.shown('organization-header'), true, ask);
      assert.equal(p.reloads(), 0, ask);
    }
  });

  it('Scenario: Given access lost, when the check finds it, then the page loads again and the new page says so', async () => {
    const p = await page(OPEN());
    const lost = status({ lost: { id: ACME.id, name: 'Acme' }, list: [BETA] });
    p.state.status = lost;
    await p.minute();
    assert.equal(p.reloads(), 1);
    const next = await page(lost, { store: p.store });
    assert.equal(next.shown('organization-lost'), true);
    assert.equal(next.shown('organization-joined'), false, 'said once');
    assert.equal(next.reloads(), 0);
  });

  it('Scenario: Given any other change of the status, when a check answers, then the page does not load again', async () => {
    const p = await page(OPEN());
    for (const change of [
      { state: 'offline' },
      { waiting: [{ id: ACME.id, name: 'Acme', count: 2, reason: 'offline' }] },
      { active: { ...ACME, name: 'Acme Ltd' } },
      { list: [ACME] },
    ]) {
      p.state.status = OPEN(change);
      await p.minute();
    }
    assert.equal(p.reloads(), 0);
    assert.equal(p.text('organization-menu-button'), 'Acme ▾');
  });

  it('Scenario: Given another role in the open organization, when a check answers, then the page loads again, once, so that it offers what the role may do', async () => {
    const p = await page(OPEN());
    p.state.status = OPEN({ active: { ...ACME, role: 'viewer' } });
    await p.minute();
    assert.equal(p.reloads(), 1);
  });

  it('Scenario: Given a check that fails, when the next minute comes, then it is tried again and nothing is said', async () => {
    const p = await page(OPEN(), { table: { [ROUTE('refresh')]: refused('No.', 'x', 500) } });
    await p.minute();
    assert.equal(await p.minute(), 1);
    assert.equal(p.open(), false);
    assert.equal(p.reloads(), 0);
  });

  it('Scenario: Given two tabs, when the person signs out in one, then the other’s refused check reads the status and the page loads again', async () => {
    const out = status({}, { state: 'signed_out', person: null, organization: undefined });
    for (const ask of ['minute', 'focus']) {
      const p = await page(OPEN(), {
        table: { [ROUTE('refresh')]: refused('Signed out: sign in again.', 'not_signed_in') },
      });
      p.state.status = out;
      p.state.now += 6 * MINUTE;
      await p[ask]();
      assert.equal(p.names().at(-1), STATUS);
      assert.equal(p.reloads(), 1, ask);
    }
    const next = await page(out);
    assert.equal(next.reloads(), 0);
  });

  it('Scenario: Given an old answer, or no organization open, when the page loads, then it asks at once; a fresh answer with one open is enough', async () => {
    for (const [first, asked] of [
      [OPEN({ syncedAt: NOW - 6 * MINUTE }), 1],
      [status({ notNow: true, list: [ACME] }), 1],
      [OPEN(), 0],
    ]) {
      const p = await page(first);
      assert.equal(p.sent(ROUTE('refresh')).length, asked);
    }
  });

  it('Scenario: Given a refresh that is not answered yet, when the window takes the focus again, then no second one is sent', async () => {
    const p = await page(OPEN(), { table: { [ROUTE('refresh')]: () => new Promise(() => {}) } });
    p.state.now += 6 * MINUTE;
    await p.focus();
    await p.focus();
    assert.equal(p.sent(ROUTE('refresh')).length, 1);
  });

  it('Scenario: Given another person signed in elsewhere with the same organization open, when the check finds it, then the page loads again once', async () => {
    const p = await page(OPEN());
    const bob = { ...OPEN(), person: { githubId: '2', login: 'bob-acme', name: 'Bob' } };
    p.state.status = bob;
    await p.minute();
    assert.equal(p.reloads(), 1);
    const next = await page(bob);
    await next.minute();
    assert.equal(next.reloads(), 0);
  });

  it('Scenario: Given a page that could not read its status, when the status names Acme, then it loads again once in this window, and again only after a page that could', async () => {
    const store = new Map();
    assert.equal((await page(OPEN(), { store, unread: true })).reloads(), 1);
    const again = await page(OPEN(), { store, unread: true });
    await again.minute();
    assert.equal(again.reloads(), 0, 'no loop');
    assert.equal((await page(OPEN(), { store })).reloads(), 0);
    assert.equal((await page(OPEN(), { store, unread: true })).reloads(), 1);
    assert.equal((await page(status(), { unread: true })).reloads(), 0, 'nothing is missing');
  });
});

describe('Feature: a page that loads again never stops a review that runs in it', () => {
  const HELD = 'A review is running in this window, so the page loads again when the review ends.';

  it('Scenario: Given a review running, when another window opens Beta, then the page says so and loads again once the review ends', async () => {
    const p = await page(OPEN());
    await p.review(true);
    p.state.status = OPEN({ active: BETA });
    await p.minute();
    await p.minute();
    assert.equal(p.reloads(), 0);
    assert.equal(p.shown('organization-held'), true);
    assert.equal(p.text('organization-held-text'), `Beta is open now. ${HELD}`);
    assert.equal(p.open(), false, 'nothing opens over the review');
    await p.review(true);
    assert.equal(p.reloads(), 0);
    await p.review(false);
    await p.review(false);
    assert.equal(p.reloads(), 1);
  });

  it('Scenario: Given a review running, when the person switches, signs out or leaves, then it is done, the page works on, and it loads again at the end', async () => {
    const out = status({}, { state: 'signed_out', person: null, organization: undefined });
    for (const [label, name, answer, now] of [
      ['Beta', ROUTE('open'), OPEN({ active: BETA }), 'Beta is open now. '],
      ['Leave Acme…', ROUTE('leave'), status(), 'No organization is open now. '],
      ['Sign out', 'POST /api/shared-library/sign-out', out, 'You are signed out now. '],
    ]) {
      const p = await page(OPEN(), { table: { [name]: response(answer) } });
      assert.equal(p.shown('organization-held'), false);
      await p.review(true);
      await p.choose(label);
      assert.equal(p.sent(name).length, 1);
      assert.equal(p.reloads(), 0, label);
      assert.equal(p.text('organization-held-text'), now + HELD);
      assert.equal(p.node('organization-menu-button').disabled, false);
      await p.review(false);
      assert.equal(p.reloads(), 1, label);
    }
  });

  it('Scenario: Given an answer in the dialog while a review runs, when it is saved, then the dialog closes; and the page can be loaded at once', async () => {
    const p = await page(status({ screen: 'invitation', list: [INVITED] }), {
      table: { [ROUTE('accept')]: response(OPEN()) },
    });
    await p.review(true);
    await p.click('organization-accept');
    assert.equal(p.open(), false);
    assert.equal(p.text('organization-held-text'), `Acme is open now. ${HELD}`);
    await p.choose('Create organization…');
    assert.equal(p.open(), true, 'the page works on');
    p.node('organization-dialog').close();
    await p.click('organization-held-load');
    assert.equal(p.reloads(), 1);
  });
});

describe('Feature: a refused start is read before the page loads again', () => {
  const refuse = async p => {
    p.document.dispatchEvent(new DetailEvent('threatlint:start-refused'));
    await settle(8);
  };

  it('Scenario: Given Beta was opened in another window, when a start is refused here, then the page says so and waits for the person, and the next page has the text', async () => {
    const store = new Map();
    const p = await page(OPEN(), { store });
    p.fields['scope-text'].value = 'the refund flow';
    p.state.status = OPEN({ active: BETA });
    await refuse(p);
    await p.focus();
    await p.minute();
    await p.review(false);
    assert.equal(p.reloads(), 0);
    assert.equal(p.shown('organization-held'), true);
    assert.equal(
      p.text('organization-held-text'),
      'Beta is open now. Nothing was started. What you typed stays when the page loads again.',
    );
    assert.equal(p.text('organization-held-load'), 'Load the page again');
    await p.click('organization-held-load');
    assert.equal(p.reloads(), 1);
    const next = await page(OPEN({ active: BETA }), { store });
    assert.equal(next.fields['scope-text'].value, 'the refund flow');
    assert.match(next.text('organization-joined-text'), /^Beta is open now, so this page/);
  });

  it('Scenario: Given the page waits after a refused start, when a review runs in it or the person switches in it, then it loads again at the end of that', async () => {
    const p = await page(OPEN());
    p.state.status = OPEN({ active: BETA });
    await refuse(p);
    await p.review(true);
    assert.match(p.text('organization-held-text'), /^Beta is open now\. A review is running/);
    assert.equal(p.text('organization-held-load'), 'Stop the review and load now');
    await p.review(false);
    assert.equal(p.reloads(), 1);
    const other = await page(OPEN(), { table: { [ROUTE('open')]: response(OPEN()) } });
    other.state.status = OPEN({ active: BETA });
    await refuse(other);
    await other.choose('Acme');
    assert.equal(other.reloads(), 1);
  });

  it('Scenario: Given nothing else is open, when a start is refused, then the status is read once and nothing is held', async () => {
    const unknown = status({}, { schema: null, organization: undefined });
    const p = await page(unknown);
    p.state.status = status({ notNow: true, list: [ACME] });
    const asked = p.requests.length;
    await refuse(p);
    assert.deepEqual(p.names().slice(asked), [STATUS]);
    assert.equal(p.shown('organization-held'), false);
    assert.equal(p.reloads(), 0);
    p.state.status = OPEN();
    await p.focus();
    assert.equal(p.reloads(), 1, 'a later change is one like any other');
  });
});
