'use strict';

// The desktop's team library on the page (web/public/shared-library.js): Settings › Team library
// in each state of GET /api/shared-library, the first-run banner, the header identity of a member,
// and the sign-in, consent, sync and sign-out steps with the focus each leaves. Every scenario runs
// the real script against the fake DOM, with the browser's focus rules for disabled controls, and
// the local server answered from a table in the shapes lib/routes/shared-library.cjs answers: a
// status for every step that worked, and { error, code } with a 4xx or 5xx for one that did not
// (403 not_member for a signed-in account that is not a member).

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  idsFromIndexHtml,
  loadPublicScript,
  plain,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { TEXTS: GITHUB_TEXTS } = require('../lib/shared-library/github-sign-in.cjs');
const { NOTICES: SESSION_NOTICES } = require('../lib/shared-library/session.cjs');

const IDS = idsFromIndexHtml();
const PROJECT = 'abcdefghijklmnopqrst.supabase.co';
const ALICE = {
  id: '6f1c2d3e-0000-4000-8000-000000000001',
  name: 'Alice',
  email: 'alice@example.com',
};
const LAST_SYNC = Date.parse('2026-12-14T10:05:00.000Z');
const CHECKING = 'Checking your membership of the library…';
const BACKUPS = `Shared reports are stored in the Supabase project ${PROJECT}. Deleted reports may remain in that project’s backups.`;
// What a step answers when the project could not be reached (lib/routes/shared-library.cjs).
const UNREACHABLE =
  'The shared library could not be reached. Check your connection and try again shortly.';
const unreachable = () =>
  response({ error: UNREACHABLE, code: 'library_unavailable' }, { status: 503 });

/** A status answer of GET /api/shared-library (section 6 of the design): signed out by default. */
function status(overrides = {}) {
  return {
    configured: true,
    project: PROJECT,
    state: 'signed_out',
    email: '',
    user: null,
    active: false,
    bannerDismissed: false,
    protection: 'safeStorage',
    ...overrides,
  };
}
const MEMBER = status({
  state: 'signed_in',
  email: ALICE.email,
  user: ALICE,
  active: true,
  lastSync: { at: LAST_SYNC, published: 3, unchanged: 9, refused: 1, failed: 0 },
});

/**
 * The page with shared-library.js loaded. `first` is what ThreatlintProfile.sharedLibrary holds
 * (web-profile.js read it at start); `table` answers requests by "METHOD url" (a reply, or a
 * function of the request); `web` makes the profile the web portal's; `desktop` puts the preload's
 * window.threatlintDesktop there (Electron, not npm start); `clipboard` is navigator.clipboard;
 * `now`, when given, is the page's clock (Date.now); `prepare` gets the document before the script loads.
 */
async function page({
  first = status(),
  table = {},
  web = false,
  ready = Promise.resolve(),
  desktop = false,
  clipboard,
  hidden = [],
  now = null,
  explanation = '',
  prepare,
} = {}) {
  const document = createDocument({ ids: IDS, focusRules: true });
  prepare?.(document);
  // The stand-ins do not read the markup's hidden attribute: these start hidden as the markup has them.
  for (const id of hidden) document.getElementById(id).hidden = true;
  // As desktop-start.js leaves the page: covered until the script knows what to show.
  document.documentElement = document.createElement('html');
  if (desktop) document.documentElement.setAttribute('data-starting', '');
  const requests = [];
  const timers = [];
  const intervals = [];
  const focused = [];
  let reloads = 0;
  const fetch = async (url, init = {}) => {
    const request = {
      url,
      method: init.method || 'GET',
      body: init.body === undefined ? undefined : JSON.parse(init.body),
      init,
    };
    requests.push(request);
    const reply = table[`${request.method} ${url}`];
    if (reply === undefined)
      return response({ error: `unexpected ${request.method} ${url}` }, { status: 404 });
    return typeof reply === 'function' ? reply(request) : reply;
  };
  const shared = first?.active === true;
  const profile = { web, shared, sharedLibrary: first, ready, fetch, explanation };
  const window = {
    ThreatlintProfile: profile,
    ...(desktop ? { threatlintDesktop: {} } : {}),
    navigator: clipboard ? { clipboard } : {},
    addEventListener: (type, listener) => {
      assert.equal(type, 'focus');
      focused.push(listener);
    },
  };
  // The seam's announcement for shared-organizations.js, which is not loaded here.
  const announced = [];
  document.addEventListener('threatlint:shared-library-ready', event => announced.push(event.type));
  loadPublicScript('shared-library.js', {
    document,
    window,
    fetch: () => assert.fail('the unbound global fetch was used'),
    ...(now
      ? {
          Date: class extends Date {
            static now() {
              return now();
            }
          },
        }
      : {}),
    CustomEvent: DetailEvent,
    location: {
      reload: () => {
        reloads += 1;
      },
    },
    setTimeout: (callback, ms) => timers.push({ callback, ms }),
    setInterval: (callback, ms) => intervals.push({ callback, ms }),
    clearTimeout() {},
  });
  await settle(5);
  const node = id => document.getElementById(id);
  return {
    document,
    window,
    announced,
    node,
    requests,
    timers,
    intervals,
    /** The window takes the focus: the desktop looks whether the sign-in still holds. */
    focusWindow: async () => {
      for (const listener of focused) listener();
      await settle(5);
    },
    get reloads() {
      return reloads;
    },
    asked: () => requests.map(request => `${request.method} ${request.url}`),
    shown: id => node(id).hidden === false,
    click: async id => {
      node(id).click();
      await settle(5);
    },
    // A keyboard user: the control takes the focus, then Enter or Space activates it.
    press: async id => {
      node(id).focus();
      node(id).click();
      await settle(5);
    },
    // Enter in a field of the form: the keydown and then, unless a handler cancelled it, the
    // browser's implicit submission, which clicks the form's default button (Sign in, its only
    // submit button). Answers the keydown event.
    enter: async id => {
      node(id).focus();
      const event = Object.assign(new Event('keydown', { bubbles: true, cancelable: true }), {
        key: 'Enter',
      });
      node(id).dispatchEvent(event);
      if (!event.defaultPrevented) node('shared-library-verify').click();
      await settle(5);
      return event;
    },
    events: name => {
      const seen = [];
      document.addEventListener(name, event => seen.push(event.detail));
      return seen;
    },
  };
}

const SECTIONS = [
  'shared-library-setup',
  'shared-library-sign-in',
  'shared-library-consent',
  'shared-library-member',
  'shared-library-remedy',
  'shared-library-account',
];
const visible = p => SECTIONS.filter(id => p.shown(id));

describe('Feature: Settings › Team library shows what the local server says about the library', () => {
  it('Scenario: Given no project configured, when the page loads, then only the setup help shows, naming the org.json keys and the environment variables', async () => {
    const p = await page({ first: { configured: false, state: 'off' } });
    assert.deepEqual(visible(p), ['shared-library-setup']);
    assert.equal(p.shown('shared-library-lead'), false, 'no sign-in is possible here');
    assert.equal(p.node('shared-library-config-error').textContent, '');
    assert.equal(p.shown('shared-library-banner'), false);
    assert.equal(p.shown('shared-library-privacy'), false);
    const markup = publicSource('index.html');
    for (const name of [
      'supabaseUrl',
      'supabasePublishableKey',
      'THREATLINT_SUPABASE_URL',
      'THREATLINT_SUPABASE_PUBLISHABLE_KEY',
    ])
      assert.match(markup, new RegExp(`<code>${name}</code>`), name);
  });

  it('Scenario: Given an invalid configuration, when the page loads, then the setup help shows with the error, and no banner', async () => {
    const configError =
      'THREATLINT_SUPABASE_PUBLISHABLE_KEY is a secret key; use the publishable key.';
    const p = await page({ first: { configured: false, configError } });
    assert.deepEqual(visible(p), ['shared-library-setup']);
    assert.equal(p.node('shared-library-config-error').textContent, configError);
    assert.equal(p.shown('shared-library-banner'), false);
  });

  it('Scenario: Given signed out, when the page loads, then the email and code fields, Send code, Sign in and Continue without signing in show, with the project host and the backups caveat', async () => {
    const p = await page();
    assert.deepEqual(visible(p), ['shared-library-sign-in']);
    assert.equal(p.shown('shared-library-lead'), true);
    assert.equal(
      p.node('shared-library-privacy').textContent,
      `Shared reports are stored in the Supabase project ${PROJECT}. Deleting one removes it from the library for every member, but copies may remain in that project’s backups.`,
    );
    assert.equal(p.shown('shared-library-privacy'), true);
    // No field takes the focus on load: the page does not move the reader.
    assert.equal(p.document.activeElement, null);
    const markup = publicSource('index.html');
    for (const id of ['shared-library-email', 'shared-library-code'])
      assert.match(markup, new RegExp(`<label for="${id}">`), `${id} is labelled`);
    assert.match(markup, /<label for="shared-library-code">Code from the email<\/label/);
    assert.match(
      markup,
      /id="shared-library-status"\s+class="[^"]*"\s+role="status"\s+aria-live="polite"/,
    );
  });

  it('Scenario: Given a code was sent, when the page loads, then the sign-in fields show with the email filled in', async () => {
    const p = await page({ first: status({ state: 'code_sent', email: ALICE.email }) });
    assert.deepEqual(visible(p), ['shared-library-sign-in']);
    assert.equal(p.node('shared-library-email').value, ALICE.email);
    assert.equal(p.shown('shared-library-banner'), false);
  });

  it('Scenario: Given a member signed in, when the page loads, then their name and email, the last sync, the left-out reports, Sync now and Sign out show', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({
          reports: [],
          total: 0,
          unpublished: [
            { id: 'r1', title: 'One', reason: 'Not published: too large.' },
            { id: 'r2', title: 'Two', reason: 'Not published: too large.' },
          ],
        }),
      },
    });
    assert.deepEqual(visible(p), ['shared-library-member', 'shared-library-account']);
    assert.equal(
      p.node('shared-library-identity').textContent,
      'Signed in as Alice (alice@example.com)',
    );
    const at = new Date(LAST_SYNC).toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    });
    assert.equal(
      p.node('shared-library-last-sync').textContent,
      `Last synced ${at}: 3 published, 9 unchanged, 1 refused, 0 failed.`,
    );
    assert.equal(p.shown('shared-library-unpublished'), true);
    assert.equal(
      p.node('shared-library-unpublished').textContent,
      '2 of your reports are not in the team library. Findings › Report library says why.',
    );
    assert.equal(p.shown('shared-library-sync'), true);
    assert.equal(p.shown('shared-library-sign-out'), true);
    assert.match(
      p.node('shared-library-privacy').textContent,
      /abcdefghijklmnopqrst\.supabase\.co/,
    );
  });

  it('Scenario: Given a member with nothing left out and no sync yet, when the page loads, then the count is hidden and the sync line says so', async () => {
    const p = await page({
      first: { ...MEMBER, lastSync: null },
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({
          reports: [],
          total: 0,
          unpublished: [],
        }),
      },
    });
    assert.equal(p.node('shared-library-last-sync').textContent, 'Not synced yet.');
    assert.equal(p.shown('shared-library-unpublished'), false);
  });

  it('Scenario: Given a member with one report not in the library and one not up to date there, when the page loads, then the count names both apart', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({
          reports: [],
          total: 0,
          unpublished: [
            { id: 'r1', title: 'One', reason: 'Not published: too large.' },
            { id: 'r2', title: 'Two', reason: 'Not updated: too large.' },
            { id: 'r3', title: 'Three', reason: 'Not updated yet: unreachable.' },
          ],
        }),
      },
    });
    assert.equal(
      p.node('shared-library-unpublished').textContent,
      '1 of your reports is not in the team library and 2 are not up to date there. Findings › Report library says why.',
    );
  });

  it('Scenario: Given a member whose only left-out report is an older version in the library, when the page loads, then the count says it is not up to date, not that it is missing', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({
          unpublished: [{ id: 'r2', title: 'Two', reason: 'Not updated: too large.' }],
        }),
      },
    });
    assert.equal(
      p.node('shared-library-unpublished').textContent,
      '1 of your reports is not up to date in the team library. Findings › Report library says why.',
    );
  });

  it('Scenario: Given a member with the most left-out reports the list names, when the page loads, then the count says at least that many', async () => {
    const unpublished = Array.from({ length: 20 }, (_, index) => ({
      id: `r${index}`,
      title: `Report ${index}`,
      reason: index % 2 ? 'Not updated: too large.' : 'Not published: too large.',
    }));
    const p = await page({
      first: MEMBER,
      table: { 'GET /api/library/reports?mine=1&limit=1': response({ unpublished }) },
    });
    assert.equal(
      p.node('shared-library-unpublished').textContent,
      'At least 20 of your reports are not in the team library or not up to date there. Findings › Report library says why.',
    );
  });

  it('Scenario: Given a member with reports saved before signing in that are not shared, when the page loads, then Settings says how many and offers Share them too', async () => {
    const p = await page({
      first: { ...MEMBER, unshared: 3 },
      table: { 'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }) },
    });
    assert.equal(p.shown('shared-library-unshared'), true);
    assert.equal(
      p.node('shared-library-unshared-text').textContent,
      '3 reports saved before you signed in are not shared.',
    );
    assert.match(
      publicSource('index.html'),
      /id="shared-library-share-unshared"\s+type="button"\s*>\s*Share them too\s*</,
    );
  });

  for (const [what, first] of [
    ['none left unshared', { ...MEMBER, unshared: 0 }],
    ['an older server that does not count them', MEMBER],
    [
      'the consent question still open',
      status({
        state: 'signed_in',
        user: ALICE,
        active: false,
        unshared: 4,
        consent: { needed: true, existing: 4 },
      }),
    ],
  ])
    it(`Scenario: Given ${what}, when the page loads, then no unshared count shows`, async () => {
      const p = await page({
        first,
        table: { 'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }) },
      });
      assert.equal(p.shown('shared-library-unshared'), false);
    });

  it('Scenario: Given the consent question unanswered, when the page loads, then it names the number of existing reports, with Share only new reports chosen', async () => {
    const p = await page({
      first: status({
        state: 'signed_in',
        user: ALICE,
        active: false,
        consent: { needed: true, existing: 12 },
      }),
    });
    assert.deepEqual(visible(p), ['shared-library-consent', 'shared-library-account']);
    assert.equal(
      p.node('shared-library-consent-question').textContent,
      'Also share your 12 existing reports with the team?',
    );
    assert.equal(p.node('shared-library-share-existing-label').textContent, 'Also share all 12');
    assert.equal(p.shown('shared-library-sync'), false);
    // The default is to share only new reports.
    assert.match(
      publicSource('index.html'),
      /id="shared-library-share-new"[^>]*\svalue="new"\s+checked\s*\/>/,
    );
  });

  it('Scenario: Given the consent question and no report on this computer, when the page loads, then it says what is shared from now on, with no choice to make', async () => {
    const p = await page({
      first: status({
        state: 'signed_in',
        user: ALICE,
        active: false,
        consent: { needed: true, existing: 0 },
      }),
    });
    assert.deepEqual(visible(p), ['shared-library-consent', 'shared-library-account']);
    assert.equal(
      p.node('shared-library-consent-question').textContent,
      'Every report you save from now on is shared with the team.',
    );
    assert.equal(p.shown('shared-library-consent-choices'), false);
    assert.equal(p.shown('shared-library-consent-save'), true);
    assert.doesNotMatch(p.node('shared-library-share-existing-label').textContent, /\b0\b/);
  });

  it('Scenario: Given the consent question with reports on this computer, when it shows after the zero case, then the choices show again', async () => {
    const p = await page({
      first: status({
        state: 'signed_in',
        user: ALICE,
        active: false,
        consent: { needed: true, existing: 0 },
      }),
      table: {
        'GET /api/shared-library': response(
          status({
            state: 'signed_in',
            user: ALICE,
            active: false,
            consent: { needed: true, existing: 2 },
          }),
        ),
      },
    });
    p.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'settings' } }));
    await settle(5);
    assert.equal(p.shown('shared-library-consent-choices'), true);
    assert.equal(p.node('shared-library-share-existing-label').textContent, 'Also share all 2');
  });

  it('Scenario: Given signed in but not a member, when the page loads, then the remedy and Sign out show', async () => {
    const p = await page({ first: status({ state: 'not_member', email: ALICE.email }) });
    assert.deepEqual(visible(p), ['shared-library-remedy', 'shared-library-account']);
    assert.equal(
      p.node('shared-library-remedy').textContent,
      'Signed in as alice@example.com, but you are not a member of this library yet. Ask the library owner to add you, then sign out and sign in again.',
    );
    assert.equal(p.shown('shared-library-sync'), false);
  });

  it('Scenario: Given a notice in the status, when the page loads, then the status line says it', async () => {
    const p = await page({ first: status({ notice: 'Signed out: sign in again.' }) });
    assert.equal(p.node('shared-library-status').textContent, 'Signed out: sign in again.');
  });

  it('Scenario: Given the profile could not read the status at start, when the page loads, then the section reads it itself', async () => {
    const p = await page({
      first: null,
      table: { 'GET /api/shared-library': response(status()) },
    });
    assert.deepEqual(p.asked(), ['GET /api/shared-library']);
    assert.deepEqual(visible(p), ['shared-library-sign-in']);
  });

  it('Scenario: Given the Settings view opens, when the view event arrives, then the status is read again from the local server', async () => {
    const p = await page({
      table: {
        'GET /api/shared-library': response(MEMBER),
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
      },
    });
    assert.deepEqual(p.asked(), []);
    p.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'settings' } }));
    await settle(5);
    assert.deepEqual(p.asked(), [
      'GET /api/shared-library',
      'GET /api/library/reports?mine=1&limit=1',
    ]);
    assert.deepEqual(visible(p), ['shared-library-member', 'shared-library-account']);
  });

  it('Scenario: Given the web portal, when the page loads, then the section leaves Settings and nothing is asked', async () => {
    const p = await page({ web: true });
    assert.equal(p.node('shared-library-form').hidden, true);
    assert.equal(p.node('shared-library-form').dataset.settingsPanel, undefined);
    assert.deepEqual(p.asked(), []);
    assert.equal(p.node('web-profile').hidden, false, 'the stand-in is untouched');
  });

  it('Scenario: Given a profile that failed to load, when the page loads, then nothing runs', async () => {
    const failed = Promise.reject(new Error('Your profile could not be loaded.'));
    failed.catch(() => {});
    const p = await page({ ready: failed });
    assert.deepEqual(p.asked(), []);
    assert.equal(p.node('shared-library-sign-in').hidden, false, 'the stand-in is untouched');
  });
});

describe('Feature: signing in with a code from email', () => {
  const signIn = (extra = {}) => ({
    'POST /api/shared-library/code': response(status({ state: 'code_sent', email: ALICE.email })),
    ...extra,
  });

  it('Scenario: Given an email, when Send code is chosen, then the code is requested, the status says where it went and the code field takes the focus', async () => {
    const p = await page({ table: signIn() });
    p.node('shared-library-email').value = ' alice@example.com ';
    await p.click('shared-library-send-code');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/code']);
    assert.deepEqual(p.requests[0].body, { email: 'alice@example.com' });
    assert.equal(
      p.node('shared-library-status').textContent,
      'A sign-in code is on its way to alice@example.com. Enter it below.',
    );
    assert.equal(p.document.activeElement, p.node('shared-library-code'));
    assert.equal(p.node('shared-library-send-code').disabled, false);
  });

  it('Scenario: Given no valid email, when Send code is chosen, then nothing is sent and the email field takes the focus with the error', async () => {
    const p = await page();
    p.node('shared-library-email').value = 'alice';
    await p.click('shared-library-send-code');
    assert.deepEqual(p.asked(), []);
    assert.equal(
      p.node('shared-library-error').textContent,
      'Enter the work email address the library owner added.',
    );
    assert.equal(p.document.activeElement, p.node('shared-library-email'));
  });

  it('Scenario: Given the server refuses the email, when Send code is chosen, then its text shows, the progress line goes and the email field takes the focus', async () => {
    const error =
      'alice@example.com has no account in this library. Ask the library owner to add you.';
    const p = await page({
      table: {
        'POST /api/shared-library/code': response({ error, code: 'otp_disabled' }, { status: 403 }),
      },
    });
    p.node('shared-library-email').value = 'alice@example.com';
    await p.press('shared-library-send-code');
    assert.equal(p.node('shared-library-error').textContent, error);
    assert.equal(p.node('shared-library-status').textContent, '', 'no "Sending a sign-in code…"');
    assert.equal(p.document.activeElement, p.node('shared-library-email'));
    assert.equal(p.node('shared-library-send-code').disabled, false);
  });

  it('Scenario: Given the form, when its markup is read, then Sign in is its only submit button, so Enter in any of its fields clicks Sign in unless a handler stops it', () => {
    const markup = publicSource('index.html');
    const form = markup.slice(
      markup.indexOf('id="shared-library-form"'),
      markup.indexOf('</form>', markup.indexOf('id="shared-library-form"')),
    );
    assert.deepEqual(
      [...form.matchAll(/<button[^>]*\bid="([^"]+)"[^>]*\btype="submit"/g)].map(match => match[1]),
      ['shared-library-verify'],
    );
    assert.equal((form.match(/type="submit"/g) || []).length, 1);
  });

  it('Scenario: Given an email and no code, when Enter is pressed in the email field, then a code is requested and Sign in is not clicked', async () => {
    const p = await page({ table: signIn() });
    p.node('shared-library-email').value = 'alice@example.com';
    const enter = await p.enter('shared-library-email');
    assert.equal(enter.defaultPrevented, true, 'the implicit submission is cancelled');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/code']);
    assert.equal(p.node('shared-library-error').textContent, '');
    assert.equal(p.document.activeElement, p.node('shared-library-code'));
  });

  it('Scenario: Given an email and a code typed in, when Enter is pressed in the email field, then it is left to submit the form, and Sign in verifies the code', async () => {
    const p = await page({ table: { 'POST /api/shared-library/verify': response(MEMBER) } });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '123456';
    const enter = await p.enter('shared-library-email');
    assert.equal(enter.defaultPrevented, false);
    assert.deepEqual(p.asked(), ['POST /api/shared-library/verify']);
    assert.equal(p.reloads, 1);
  });

  it('Scenario: Given another key, when it is pressed in the email field, then nothing is sent', async () => {
    const p = await page({ table: signIn() });
    p.node('shared-library-email').value = 'alice@example.com';
    const key = Object.assign(new Event('keydown', { bubbles: true, cancelable: true }), {
      key: 'a',
    });
    p.node('shared-library-email').dispatchEvent(key);
    await settle(5);
    assert.equal(key.defaultPrevented, false);
    assert.deepEqual(p.asked(), []);
  });

  it('Scenario: Given a code, when Sign in is chosen and the member has answered before, then the code is verified and the page reloads', async () => {
    const p = await page({
      table: signIn({ 'POST /api/shared-library/verify': response(MEMBER) }),
    });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '123 456';
    await p.click('shared-library-verify');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/verify']);
    assert.deepEqual(p.requests[0].body, { email: 'alice@example.com', code: '123456' });
    assert.equal(p.reloads, 1);
    assert.equal(p.node('shared-library-code').value, '');
  });

  it('Scenario: Given a code typed in, when Enter is pressed in the code field, then the code is verified', async () => {
    const p = await page({ table: { 'POST /api/shared-library/verify': response(MEMBER) } });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '12345678';
    await p.enter('shared-library-code');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/verify']);
    assert.equal(p.reloads, 1);
  });

  it('Scenario: Given a first sign-in to this library, when the code is verified, then the consent question shows with Share only new reports focused, and the page does not reload yet', async () => {
    const answer = status({
      state: 'signed_in',
      user: ALICE,
      active: false,
      consent: { needed: true, existing: 1 },
    });
    const p = await page({ table: { 'POST /api/shared-library/verify': response(answer) } });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '123456';
    await p.click('shared-library-verify');
    assert.equal(p.reloads, 0);
    assert.deepEqual(visible(p), ['shared-library-consent', 'shared-library-account']);
    assert.equal(
      p.node('shared-library-consent-question').textContent,
      'Also share your 1 existing report with the team?',
    );
    assert.equal(
      p.node('shared-library-share-existing-label').textContent,
      'Also share the existing report',
    );
    assert.equal(p.document.activeElement, p.node('shared-library-share-new'));
    assert.equal(
      p.node('shared-library-status').textContent,
      'Signed in. Choose which of your reports to share.',
    );
    assert.equal(p.shown('shared-library-banner'), false, 'the question is right here');
  });

  it('Scenario: Given a first sign-in and no report on this computer, when the code is verified, then Continue takes the focus and the status says what it does', async () => {
    const answer = status({
      state: 'signed_in',
      user: ALICE,
      active: false,
      consent: { needed: true, existing: 0 },
    });
    const p = await page({ table: { 'POST /api/shared-library/verify': response(answer) } });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '123456';
    await p.click('shared-library-verify');
    assert.equal(p.reloads, 0);
    assert.equal(p.document.activeElement, p.node('shared-library-consent-save'));
    assert.equal(
      p.node('shared-library-status').textContent,
      'Signed in. Choose Continue to share the reports you save from now on.',
    );
  });

  it('Scenario: Given an account that is not a member, when the code is verified and the server answers 403 not_member, then the status is read again and the remedy and Sign out show, with the remedy focused and no error repeated', async () => {
    const sentence =
      'Signed in as alice@example.com, but you are not a member of this library yet. Ask the library owner to add you.';
    const p = await page({
      table: {
        'POST /api/shared-library/verify': response(
          { error: sentence, code: 'not_member' },
          { status: 403 },
        ),
        'GET /api/shared-library': response(status({ state: 'not_member', email: ALICE.email })),
      },
    });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '123456';
    await p.press('shared-library-verify');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/verify', 'GET /api/shared-library']);
    assert.equal(p.reloads, 0);
    assert.deepEqual(visible(p), ['shared-library-remedy', 'shared-library-account']);
    assert.equal(p.document.activeElement, p.node('shared-library-remedy'));
    assert.equal(p.node('shared-library-status').textContent, '', 'no "Signing in…"');
    assert.equal(p.node('shared-library-error').textContent, '');
    assert.equal(p.node('shared-library-code').value, '');
    assert.match(p.node('shared-library-remedy').textContent, /sign out and sign in again/);
  });

  it('Scenario: Given an account that is not a member, when the status cannot be read after the 403, then the refusal shows and the code field takes the focus', async () => {
    const sentence =
      'Signed in as alice@example.com, but you are not a member of this library yet. Ask the library owner to add you.';
    const p = await page({
      table: {
        'POST /api/shared-library/verify': response(
          { error: sentence, code: 'not_member' },
          { status: 403 },
        ),
        'GET /api/shared-library': unreachable(),
      },
    });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '123456';
    await p.click('shared-library-verify');
    assert.equal(p.node('shared-library-error').textContent, sentence);
    assert.equal(p.document.activeElement, p.node('shared-library-code'));
    assert.equal(p.reloads, 0);
  });

  describe('the library could not confirm the membership right after the sign-in', () => {
    // What the server answers when its membership read failed after a good code (twice, a second
    // apart): signed in, no user, and the notice that the membership is being checked.
    const UNCONFIRMED = status({
      state: 'signed_in',
      email: ALICE.email,
      user: null,
      notice: CHECKING,
    });
    const CONSENT = status({
      state: 'signed_in',
      email: ALICE.email,
      user: ALICE,
      active: false,
      consent: { needed: true, existing: 3 },
    });
    async function signedInUnconfirmed(table = {}) {
      const p = await page({
        table: { 'POST /api/shared-library/verify': response(UNCONFIRMED), ...table },
      });
      p.node('shared-library-email').value = 'alice@example.com';
      p.node('shared-library-code').value = '123456';
      await p.click('shared-library-verify');
      return p;
    }
    /** Runs the latest timer, as its time comes. */
    async function tick(p) {
      p.timers.at(-1).callback();
      await settle(5);
    }

    it('Scenario: Given a good code and no membership answer yet, when Sign in is chosen, then nothing reloads, Settings says the membership is being checked and a check is due in 5 seconds', async () => {
      const p = await signedInUnconfirmed();
      assert.equal(p.reloads, 0);
      assert.equal(
        p.node('shared-library-status').textContent,
        `Signed in as alice@example.com. ${CHECKING}`,
      );
      assert.equal(p.node('shared-library-identity').textContent, `Signed in. ${CHECKING}`);
      assert.equal(p.node('shared-library-last-sync').textContent, '', 'no "Not synced yet."');
      assert.equal(p.shown('shared-library-sync'), false);
      assert.deepEqual(
        p.timers.map(timer => timer.ms),
        [5000],
      );
      assert.equal(p.node('web-profile-name').textContent, '', 'the header stays local');
    });

    it('Scenario: Given the membership is being checked, when the next read asks the consent question, then it shows with Share only new reports focused, and nothing reloads', async () => {
      const p = await signedInUnconfirmed({ 'GET /api/shared-library': response(CONSENT) });
      await tick(p);
      assert.deepEqual(p.asked(), ['POST /api/shared-library/verify', 'GET /api/shared-library']);
      assert.deepEqual(visible(p), ['shared-library-consent', 'shared-library-account']);
      assert.equal(p.document.activeElement, p.node('shared-library-share-new'));
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given the membership is being checked, when the next read says not a member, then the remedy shows and takes the focus', async () => {
      const p = await signedInUnconfirmed({
        'GET /api/shared-library': response(status({ state: 'not_member', email: ALICE.email })),
      });
      await tick(p);
      assert.deepEqual(visible(p), ['shared-library-remedy', 'shared-library-account']);
      assert.equal(p.document.activeElement, p.node('shared-library-remedy'));
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given the membership is being checked, when the next read says active (consent answered before), then the page reloads', async () => {
      const p = await signedInUnconfirmed({ 'GET /api/shared-library': response(MEMBER) });
      await tick(p);
      assert.equal(p.reloads, 1);
    });

    it('Scenario: Given the membership stays unconfirmed, when a minute of checks passes, then it stops after 12 reads and says to come back', async () => {
      const p = await signedInUnconfirmed({
        'GET /api/shared-library': response(UNCONFIRMED),
      });
      for (let read = 0; read < 12; read += 1) await tick(p);
      assert.equal(p.timers.length, 12, 'one timer per read, and none after the last');
      assert.equal(p.asked().filter(request => request === 'GET /api/shared-library').length, 12);
      assert.match(
        p.node('shared-library-status').textContent,
        /has not confirmed your membership yet.*open Settings again/,
      );
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given the membership is being checked, when a read fails, then the checks go on', async () => {
      let reads = 0;
      const p = await signedInUnconfirmed({
        'GET /api/shared-library': () => {
          reads += 1;
          return reads === 1 ? unreachable() : response(CONSENT);
        },
      });
      await tick(p);
      assert.equal(p.timers.length, 2);
      await tick(p);
      assert.deepEqual(visible(p), ['shared-library-consent', 'shared-library-account']);
    });

    it('Scenario: Given the membership is being checked, when the next read says the library signed this computer out, then the checks stop, the sign-in form shows and the status line says why', async () => {
      const p = await signedInUnconfirmed({
        'GET /api/shared-library': response(status({ notice: 'Signed out: sign in again.' })),
      });
      await tick(p);
      assert.equal(p.timers.length, 1, 'no further check');
      assert.deepEqual(visible(p), ['shared-library-sign-in']);
      assert.equal(p.node('shared-library-status').textContent, 'Signed out: sign in again.');
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given the membership is being checked, when the next read says signed out with no notice, then the checking line goes', async () => {
      const p = await signedInUnconfirmed({ 'GET /api/shared-library': response(status()) });
      await tick(p);
      assert.equal(p.timers.length, 1);
      assert.deepEqual(visible(p), ['shared-library-sign-in']);
      assert.equal(p.node('shared-library-status').textContent, '');
    });

    it('Scenario: Given the page loads unconfirmed with the server’s checking notice, then the identity says so once and the status line does not repeat it', async () => {
      const p = await page({ first: UNCONFIRMED });
      assert.deepEqual(visible(p), ['shared-library-member', 'shared-library-account']);
      assert.equal(p.node('shared-library-identity').textContent, `Signed in. ${CHECKING}`);
      assert.equal(p.node('shared-library-status').textContent, '');
      assert.equal(p.node('shared-library-last-sync').textContent, '');
    });
  });

  it('Scenario: Given a code that is not 6 to 10 digits, when Sign in is chosen, then nothing is sent and the code field takes the focus', async () => {
    for (const code of ['', '12345', '12345678901', '12a456']) {
      const p = await page();
      p.node('shared-library-email').value = 'alice@example.com';
      p.node('shared-library-code').value = code;
      await p.click('shared-library-verify');
      assert.deepEqual(p.asked(), [], code);
      assert.equal(
        p.node('shared-library-error').textContent,
        'Enter the 6 to 10 digit code from the email.',
      );
      assert.equal(p.document.activeElement, p.node('shared-library-code'));
    }
  });

  it('Scenario: Given an expired code, when Sign in is chosen, then the server text shows, the code field takes the focus and nothing reloads', async () => {
    const error =
      'The code is wrong or has expired, or a mail link scanner used it. Request a new code.';
    const p = await page({
      table: {
        'POST /api/shared-library/verify': response(
          { error, code: 'otp_expired' },
          { status: 400 },
        ),
      },
    });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '123456';
    await p.press('shared-library-verify');
    assert.equal(p.node('shared-library-error').textContent, error);
    assert.equal(p.node('shared-library-status').textContent, '', 'no "Signing in…"');
    assert.equal(p.document.activeElement, p.node('shared-library-code'));
    assert.equal(p.reloads, 0);
    assert.deepEqual(visible(p), ['shared-library-sign-in']);
  });

  it('Scenario: Given a request already on its way, when Send code is chosen again, then only one request is made', async () => {
    let release;
    const held = new Promise(resolve => {
      release = resolve;
    });
    const p = await page({ table: { 'POST /api/shared-library/code': () => held } });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-send-code').click();
    await settle(2);
    assert.equal(p.node('shared-library-send-code').disabled, true);
    p.node('shared-library-send-code').click();
    await settle(2);
    release(response(status({ state: 'code_sent', email: ALICE.email })));
    await settle(5);
    assert.deepEqual(p.asked(), ['POST /api/shared-library/code']);
  });
});

describe('Feature: the consent question, sync, sign-out and continuing without signing in', () => {
  const consenting = status({
    state: 'signed_in',
    user: ALICE,
    active: false,
    consent: { needed: true, existing: 12 },
  });

  it('Scenario: Given the consent question, when Continue is chosen with the default, then shareExisting false is posted and the page reloads', async () => {
    const p = await page({
      first: consenting,
      table: { 'POST /api/shared-library/consent': response({ ...MEMBER }) },
    });
    p.node('shared-library-share-new').checked = true;
    await p.click('shared-library-consent-save');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/consent']);
    assert.deepEqual(p.requests[0].body, { shareExisting: false });
    assert.equal(p.reloads, 1);
  });

  it('Scenario: Given the consent question, when Enter is pressed on Also share existing, then shareExisting true is posted, Sign in is not clicked and the page reloads', async () => {
    const p = await page({
      first: consenting,
      table: { 'POST /api/shared-library/consent': response(MEMBER) },
    });
    p.node('shared-library-share-existing').checked = true;
    const enter = await p.enter('shared-library-share-existing');
    assert.equal(enter.defaultPrevented, true, 'the implicit submission is cancelled');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/consent']);
    assert.deepEqual(p.requests[0].body, { shareExisting: true });
    assert.equal(p.node('shared-library-error').textContent, '');
    assert.equal(p.reloads, 1);
  });

  it('Scenario: Given the consent question, when Enter is pressed on Share only new reports, then shareExisting false is posted', async () => {
    const p = await page({
      first: consenting,
      table: { 'POST /api/shared-library/consent': response(MEMBER) },
    });
    p.node('shared-library-share-new').checked = true;
    await p.enter('shared-library-share-new');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/consent']);
    assert.deepEqual(p.requests[0].body, { shareExisting: false });
  });

  it('Scenario: Given the consent question and no report on this computer, when Continue is chosen, then shareExisting false is posted whatever was checked', async () => {
    const p = await page({
      first: { ...consenting, consent: { needed: true, existing: 0 } },
      table: { 'POST /api/shared-library/consent': response(MEMBER) },
    });
    p.node('shared-library-share-existing').checked = true;
    await p.click('shared-library-consent-save');
    assert.deepEqual(p.requests[0].body, { shareExisting: false });
    assert.equal(p.reloads, 1);
  });

  it('Scenario: Given the consent fails to save with no report on this computer, when Continue is chosen, then the error shows and Continue keeps the focus', async () => {
    const p = await page({
      first: { ...consenting, consent: { needed: true, existing: 0 } },
      table: {
        'POST /api/shared-library/consent': unreachable(),
      },
    });
    await p.press('shared-library-consent-save');
    assert.equal(p.node('shared-library-error').textContent, UNREACHABLE);
    assert.equal(p.document.activeElement, p.node('shared-library-consent-save'));
  });

  it('Scenario: Given a member with reports saved before signing in, when Share them too is chosen, then shareExisting true is posted and the page reloads', async () => {
    const p = await page({
      first: { ...MEMBER, unshared: 2 },
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
        'POST /api/shared-library/consent': response({ ...MEMBER, unshared: 0 }),
      },
    });
    await p.press('shared-library-share-unshared');
    assert.deepEqual(p.asked(), [
      'GET /api/library/reports?mine=1&limit=1',
      'POST /api/shared-library/consent',
    ]);
    assert.deepEqual(p.requests[1].body, { shareExisting: true });
    assert.equal(p.reloads, 1);
  });

  it('Scenario: Given sharing the earlier reports fails, when Share them too is chosen, then the error shows, the button keeps the focus and nothing reloads', async () => {
    const p = await page({
      first: { ...MEMBER, unshared: 2 },
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
        'POST /api/shared-library/consent': unreachable(),
      },
    });
    await p.press('shared-library-share-unshared');
    assert.equal(p.node('shared-library-error').textContent, UNREACHABLE);
    assert.equal(p.document.activeElement, p.node('shared-library-share-unshared'));
    assert.equal(p.reloads, 0);
  });

  it('Scenario: Given a member, when Sync now is chosen, then a pass starts, the status says so and the status is read again a little later', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
        'POST /api/shared-library/sync': response(MEMBER),
        'GET /api/shared-library': response({
          ...MEMBER,
          lastSync: { at: LAST_SYNC + 60_000, published: 4, unchanged: 9, refused: 0, failed: 0 },
        }),
      },
    });
    await p.press('shared-library-sync');
    assert.deepEqual(p.asked(), [
      'GET /api/library/reports?mine=1&limit=1',
      'POST /api/shared-library/sync',
    ]);
    assert.equal(
      p.document.activeElement,
      p.node('shared-library-sync'),
      'Sync now has the focus back once it works again',
    );
    assert.equal(
      p.node('shared-library-status').textContent,
      'Sync started. New and changed reports are shared in the background.',
    );
    assert.deepEqual(
      p.timers.map(timer => timer.ms),
      [5000],
    );
    p.timers[0].callback();
    await settle(5);
    assert.match(p.node('shared-library-last-sync').textContent, /4 published/);
  });

  it('Scenario: Given a member, when Sign out is chosen in Settings, then the sign-out is posted and the page reloads', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
        'POST /api/shared-library/sign-out': response(status()),
      },
    });
    await p.click('shared-library-sign-out');
    assert.ok(p.asked().includes('POST /api/shared-library/sign-out'));
    assert.equal(p.reloads, 1);
  });

  it('Scenario: Given Sync now fails, when it is chosen, then the error shows and Sync now keeps the focus', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
        'POST /api/shared-library/sync': unreachable(),
      },
    });
    await p.press('shared-library-sync');
    assert.equal(p.node('shared-library-error').textContent, UNREACHABLE);
    assert.equal(p.document.activeElement, p.node('shared-library-sync'));
  });

  it('Scenario: Given sign-out fails, when Sign out is chosen, then the error shows, Sign out keeps the focus and nothing reloads', async () => {
    const p = await page({
      first: status({ state: 'not_member', email: ALICE.email }),
      table: {
        'POST /api/shared-library/sign-out': unreachable(),
      },
    });
    await p.press('shared-library-sign-out');
    assert.equal(p.node('shared-library-error').textContent, UNREACHABLE);
    assert.equal(p.node('shared-library-status').textContent, '');
    assert.equal(p.document.activeElement, p.node('shared-library-sign-out'));
    assert.equal(p.reloads, 0);
  });

  it('Scenario: Given signed out, when Continue without signing in is chosen in Settings, then the dismissal is posted, the banner goes and the status says the reports stay here', async () => {
    const p = await page({
      table: { 'POST /api/shared-library/dismiss': response(status({ bannerDismissed: true })) },
    });
    assert.equal(p.shown('shared-library-banner'), true);
    await p.click('shared-library-skip');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/dismiss']);
    assert.equal(p.shown('shared-library-banner'), false);
    assert.equal(
      p.node('shared-library-status').textContent,
      'Threatlint keeps your reports on this computer. Sign in here whenever you want to share.',
    );
    assert.equal(p.reloads, 0);
  });
});

describe('Feature: the first-run banner offers sign-in to a configured, signed-out desktop', () => {
  it('Scenario: Given configured and signed out, when the page loads, then the banner names the project host and says deleted reports may remain in its backups', async () => {
    const p = await page();
    assert.equal(p.shown('shared-library-banner'), true);
    assert.equal(
      p.node('shared-library-banner-text').textContent,
      `Sign in to share findings and reports with your team. ${BACKUPS}`,
    );
    assert.equal(p.node('shared-library-banner-sign-in').textContent, 'Sign in');
    assert.equal(
      p.node('shared-library-banner-dismiss').textContent,
      'Continue without signing in',
    );
  });

  it('Scenario: Given the library signed this computer out, when the page loads, then the banner says so', async () => {
    const p = await page({ first: status({ notice: 'Signed out: sign in again.' }) });
    assert.equal(p.shown('shared-library-banner'), true);
    assert.equal(
      p.node('shared-library-banner-text').textContent,
      `Signed out of the team library: sign in again. ${BACKUPS}`,
    );
  });

  describe('a member who has not answered the consent question', () => {
    const consenting = status({
      state: 'signed_in',
      user: ALICE,
      active: false,
      bannerDismissed: true,
      consent: { needed: true, existing: 5 },
    });

    it('Scenario: Given the consent question unanswered, when the page loads, then the banner offers to finish signing in, even after the sign-in offer was dismissed', async () => {
      const p = await page({ first: consenting });
      assert.equal(p.shown('shared-library-banner'), true);
      assert.equal(
        p.node('shared-library-banner-text').textContent,
        `Finish signing in to the team library: choose which reports to share. ${BACKUPS}`,
      );
      assert.equal(p.node('shared-library-banner-sign-in').textContent, 'Choose reports');
      assert.equal(p.node('shared-library-banner-dismiss').textContent, 'Not now');
    });

    it('Scenario: Given that banner, when Choose reports is chosen, then Settings opens at the team library with Share only new reports focused', async () => {
      const p = await page({ first: consenting });
      const opened = p.events('threatlint:settings-open');
      await p.click('shared-library-banner-sign-in');
      assert.equal(opened.length, 1);
      assert.equal(p.document.activeElement, p.node('shared-library-share-new'));
      assert.equal(p.shown('shared-library-banner'), false);
    });

    it('Scenario: Given that banner, when Not now is chosen, then it closes for this page and nothing is posted', async () => {
      const p = await page({ first: consenting });
      await p.click('shared-library-banner-dismiss');
      assert.equal(p.shown('shared-library-banner'), false);
      assert.deepEqual(p.asked(), []);
      assert.equal(p.document.activeElement, p.node('main'));
    });
  });

  for (const [what, first] of [
    ['the banner was dismissed', status({ bannerDismissed: true })],
    // The Findings page says so (the library answers' notice); the banner stays dismissed.
    [
      'the banner was dismissed before the library signed this computer out',
      status({ bannerDismissed: true, notice: 'Signed out: sign in again.' }),
    ],
    ['a code was sent', status({ state: 'code_sent', email: ALICE.email })],
    ['a member is signed in', MEMBER],
    ['not configured', { configured: false, state: 'off' }],
  ]) {
    it(`Scenario: Given ${what}, when the page loads, then no banner shows`, async () => {
      const p = await page({
        first,
        table: { 'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }) },
      });
      assert.equal(p.shown('shared-library-banner'), false);
    });
  }

  it('Scenario: Given the banner, when Sign in is chosen, then Settings opens at the team library with the email field focused', async () => {
    const p = await page();
    const opened = p.events('threatlint:settings-open');
    await p.click('shared-library-banner-sign-in');
    assert.deepEqual(
      opened.map(detail => ({ ...detail })),
      [{ section: 'shared-library' }],
    );
    assert.equal(p.node('settings-shared-library').scrolled, true);
    assert.equal(p.document.activeElement, p.node('shared-library-email'));
    assert.equal(p.shown('shared-library-banner'), false);
    assert.deepEqual(p.asked(), []);
  });

  it('Scenario: Given the banner, when Continue without signing in is chosen, then the dismissal is posted, the banner goes and the focus moves to the page', async () => {
    const p = await page({
      table: { 'POST /api/shared-library/dismiss': response(status({ bannerDismissed: true })) },
    });
    await p.click('shared-library-banner-dismiss');
    assert.deepEqual(p.asked(), ['POST /api/shared-library/dismiss']);
    assert.equal(p.shown('shared-library-banner'), false);
    assert.equal(p.document.activeElement, p.node('main'));
  });

  it('Scenario: Given the dismissal fails, when Continue without signing in is chosen, then the banner still stays closed for this page', async () => {
    const p = await page({
      table: { 'POST /api/shared-library/dismiss': unreachable() },
    });
    await p.click('shared-library-banner-dismiss');
    assert.equal(p.shown('shared-library-banner'), false);
  });
});

describe('Feature: the header names a signed-in member', () => {
  it('Scenario: Given a member, when the page loads, then the header shows their name and initials, hides Workspaces, and Sign out posts the team sign-out and reloads', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
        'POST /api/shared-library/sign-out': response(status()),
      },
    });
    assert.equal(p.node('web-profile').hidden, false);
    assert.equal(p.node('web-profile-name').textContent, 'Alice');
    assert.equal(
      p.node('web-profile-name').title,
      `alice@example.com · team library at ${PROJECT}`,
    );
    assert.equal(p.node('web-workspaces').hidden, true);
    assert.equal(p.node('profile-avatar').textContent, 'AL');
    assert.equal(p.node('profile-avatar').getAttribute('aria-label'), 'alice@example.com');
    await p.click('web-signout');
    assert.ok(p.asked().includes('POST /api/shared-library/sign-out'));
    assert.equal(p.reloads, 1);
  });

  it('Scenario: Given the header sign-out fails, when Sign out is chosen, then the header says why, and Sign out works again with the focus', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
        'POST /api/shared-library/sign-out': unreachable(),
      },
    });
    await p.press('web-signout');
    assert.equal(p.node('web-profile-error').textContent, UNREACHABLE);
    assert.equal(p.node('web-signout').disabled, false);
    assert.equal(p.document.activeElement, p.node('web-signout'), 'Sign out keeps the focus');
    assert.equal(p.reloads, 0);
  });

  for (const [what, first] of [
    ['signed out', status()],
    ['not a member', status({ state: 'not_member', email: ALICE.email })],
    [
      'signed in with the consent question unanswered, so nothing is shared',
      status({
        state: 'signed_in',
        user: ALICE,
        active: false,
        consent: { needed: true, existing: 2 },
      }),
    ],
    [
      'signed in with the membership unconfirmed',
      status({ state: 'signed_in', email: ALICE.email, user: null, notice: CHECKING }),
    ],
  ]) {
    it(`Scenario: Given ${what}, when the page loads, then the header keeps the local workspace`, async () => {
      const p = await page({ first });
      assert.equal(p.node('web-profile-name').textContent, '');
      assert.equal(p.node('profile-avatar').textContent, '');
    });
  }

  it('Scenario: Given a member, when the page loads, then the web portal styling is never added', async () => {
    const p = await page({
      first: MEMBER,
      table: { 'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }) },
    });
    assert.equal(p.document.body.classList.contains('web-workbench'), false);
  });
});

// ── GitHub sign-in (status method 'github'; lib/shared-library/session.cjs githubStatus) ───────────

const OCTOCAT = { githubId: '583231', login: 'octocat', name: 'The Octocat' };
// The one-time local start link (lib/shared-library/github-sign-in.cjs startLink).
const LINK = 'http://127.0.0.1:4173/auth/github/start/AbCdEfGhIjKlMnOpQrStUv';
const OCTOCAT_MEMBER = {
  id: '6f1c2d3e-0000-4000-8000-000000000002',
  name: 'The Octocat',
  email: 'alice@example.com',
};
const WAITING = 'Finish signing in with GitHub in your browser…';
const RESTRICTED =
  'Reports already on this computer were saved before you signed in here and stay on this computer.';

/** A GitHub-mode status: signed out, welcomed, nobody stored, by default. */
function github(overrides = {}) {
  return status({
    method: 'github',
    schema: null,
    person: null,
    welcome: false,
    restricted: false,
    ...overrides,
  });
}
const signingIn = (signIn = {}, overrides = {}) =>
  github({
    state: 'signing_in',
    signIn: { expiresAt: Date.now() + 5 * 60 * 1000, opened: true, link: LINK, ...signIn },
    ...overrides,
  });
const confirming = (person = OCTOCAT, overrides = {}) =>
  github({
    state: 'confirming',
    confirm: { ...person, expiresAt: Date.now() + 2 * 60 * 1000 },
    ...overrides,
  });
const GITHUB_MEMBER = github({
  state: 'signed_in',
  schema: '0001',
  person: OCTOCAT,
  user: OCTOCAT_MEMBER,
  active: true,
  lastSync: { at: LAST_SYNC, published: 1, unchanged: 0, refused: 0, failed: 0 },
});
const UNPUBLISHED = { 'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }) };

const open = (p, id) => p.node(id).open === true;
// What index.html hides until a script shows it (checked against the markup below).
const HIDDEN_IN_MARKUP = ['web-signin', 'web-profile', 'shared-library-github'];
/** The person closes a dialog (Escape, or a click outside it): the browser closes it, then says so. */
async function closeByPerson(p, id) {
  p.node(id).close();
  p.node(id).dispatchEvent(new Event('close'));
  await settle(5);
}
/** The page's next read of the status while it follows a sign-in (every 1.5 s). */
async function follow(p) {
  const tick = p.timers.filter(timer => timer.ms === 1500).at(-1);
  assert.ok(tick, 'the page follows the sign-in');
  await tick.callback();
  await settle(5);
}
// How long Continue takes no click or key after the confirmation opens (shared-library.js).
const CONTINUE_HOLD_MS = 1000;
/** The confirmation's first second passes: the page frees Continue. */
async function afterHold(p) {
  const hold = p.timers.filter(timer => timer.ms === CONTINUE_HOLD_MS).at(-1);
  assert.ok(hold, 'Continue is held when the confirmation opens');
  hold.callback();
  await settle(5);
}
/** The answers of a page whose GitHub sign-in starts with `started` and then reads `then`. */
function signInTable(started, then = [], extra = {}) {
  const reads = [...then];
  return {
    'POST /api/shared-library/sign-in': response(started),
    'GET /api/shared-library': () => response(reads.length > 1 ? reads.shift() : reads[0]),
    ...extra,
  };
}

describe('Feature: GitHub sign-in on the page, only when the project signs in with GitHub', () => {
  describe('Rule: an email-code project and a build without a project see no change', () => {
    for (const [what, first] of [
      ['an email-code project, signed out', status()],
      ['an email-code project with a person in its status', status({ person: OCTOCAT })],
      ['no project', { configured: false, state: 'off' }],
    ])
      it(`Scenario: Given ${what}, when the page loads, then there is no welcome dialog, no header Sign in and no GitHub button`, async () => {
        const p = await page({ first, hidden: HIDDEN_IN_MARKUP });
        for (const id of ['welcome-dialog', 'github-sign-in-dialog', 'github-confirm-dialog'])
          assert.equal(p.node(id).open, undefined, `${id} is never touched`);
        assert.equal(p.shown('web-signin'), false);
        assert.equal(p.shown('shared-library-github'), false);
        assert.equal(p.shown('web-profile'), false);
        assert.deepEqual(p.asked(), []);
      });

    it('Scenario: Given index.html, when it is read, then the header Sign in, the profile and the GitHub button start hidden', () => {
      const markup = publicSource('index.html');
      for (const id of HIDDEN_IN_MARKUP)
        assert.match(markup, new RegExp(`id="${id}"[^>]*\\shidden\\b`), id);
    });

    it('Scenario: Given an email-code project, when the page loads, then the Team library lead still asks for the work email', async () => {
      const p = await page();
      assert.equal(p.shown('shared-library-sign-in'), true);
      assert.doesNotMatch(p.node('shared-library-lead').textContent, /GitHub/);
    });
  });

  describe('Rule: the welcome dialog shows once per project until it is answered', () => {
    it('Scenario: Given GitHub mode never welcomed, when the page loads, then the welcome dialog shows with Sign in with GitHub focused and names the project; the header offers Sign in and Settings the GitHub button', async () => {
      const p = await page({ first: github({ welcome: true }) });
      assert.equal(open(p, 'welcome-dialog'), true);
      assert.equal(p.document.activeElement, p.node('welcome-sign-in'));
      assert.equal(
        p.node('welcome-footnote').textContent,
        `Signing in opens GitHub in your browser. Your team’s reports are stored in the Supabase project ${PROJECT}.`,
      );
      assert.equal(p.shown('web-signin'), true);
      assert.equal(p.shown('web-profile'), false);
      assert.equal(p.shown('shared-library-github'), true);
      assert.equal(p.shown('shared-library-sign-in'), false, 'no email form');
      assert.equal(
        p.node('shared-library-lead').textContent,
        'Sign in with GitHub to work with your team: everyone in it sees the same findings and reports. Without signing in, everything stays on this computer.',
      );
      assert.equal(p.shown('shared-library-banner'), false, 'the welcome replaces the banner');
      const markup = publicSource('index.html');
      for (const words of [
        'Welcome to Threatlint',
        'Work with your team and see the same findings and reports.',
        'Continue without signing in',
        'Your reports stay on this computer.',
      ])
        assert.ok(markup.includes(words), words);
    });

    it('Scenario: Given GitHub mode already welcomed, when the page loads, then no welcome dialog shows and the header offers Sign in', async () => {
      const p = await page({ first: github() });
      assert.equal(p.node('welcome-dialog').open, undefined);
      assert.equal(p.shown('web-signin'), true);
    });

    it('Scenario: Given the welcome dialog, when Continue without signing in is chosen, then the answer is saved, the dialog closes and does not come back on this page', async () => {
      const p = await page({
        first: github({ welcome: true }),
        table: {
          'POST /api/shared-library/welcome': response(github()),
          // A later read that still says welcome (another tab): this page asked already.
          'GET /api/shared-library': response(github({ welcome: true })),
        },
      });
      await p.click('welcome-continue');
      assert.deepEqual(p.asked(), ['POST /api/shared-library/welcome']);
      assert.equal(open(p, 'welcome-dialog'), false);
      p.document.dispatchEvent(
        new DetailEvent('threatlint:view', { detail: { view: 'settings' } }),
      );
      await settle(5);
      assert.equal(open(p, 'welcome-dialog'), false);
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given the welcome dialog, when the person presses Escape, then it closes for this page only and nothing is saved', async () => {
      const p = await page({
        first: github({ welcome: true }),
        table: { 'GET /api/shared-library': response(github({ welcome: true })) },
      });
      await closeByPerson(p, 'welcome-dialog');
      p.document.dispatchEvent(
        new DetailEvent('threatlint:view', { detail: { view: 'settings' } }),
      );
      await settle(5);
      assert.equal(open(p, 'welcome-dialog'), false);
      assert.deepEqual(p.asked(), ['GET /api/shared-library']);
    });
  });

  describe('Rule: the desktop requires a sign-in, on its login page', () => {
    const covered = p => p.document.documentElement.hasAttribute('data-starting');
    const EMAIL_FOOTNOTE = `Shared reports are stored in the Supabase project ${PROJECT}.`;
    const GITHUB_FOOTNOTE = `Signing in opens GitHub in your browser. Your team’s reports are stored in the Supabase project ${PROJECT}.`;
    /** The parts of the login page that show, of the three ways on it has. */
    const parts = p =>
      ['desktop-login-sign-in', 'desktop-login-email', 'desktop-login-setup'].filter(p.shown);

    for (const [what, first, expected] of [
      [
        'a GitHub project',
        github({ welcome: true }),
        {
          lead: 'Sign in to work with your team.',
          shows: ['desktop-login-sign-in'],
          signIn: 'Continue with GitHub',
          focus: 'desktop-login-sign-in',
          footnote: GITHUB_FOOTNOTE,
        },
      ],
      [
        'a GitHub project whose sign-in the library ended',
        github({ notice: 'Signed out of the team library.' }),
        {
          shows: ['desktop-login-sign-in'],
          focus: 'desktop-login-sign-in',
          status: 'Signed out of the team library.',
        },
      ],
      [
        'an email-code project',
        status(),
        {
          lead: 'Sign in to work with your team.',
          shows: ['desktop-login-email'],
          focus: 'shared-library-email',
          footnote: EMAIL_FOOTNOTE,
        },
      ],
      [
        'no project',
        { configured: false, state: 'off' },
        {
          lead: 'This copy of Threatlint cannot sign in, because it has no team library project.',
          shows: ['desktop-login-setup'],
          focus: 'desktop-login-download',
          footnote: '',
        },
      ],
      [
        'a wrong configuration',
        { configured: false, configError: 'The key is a secret key.' },
        {
          lead: 'This copy of Threatlint cannot sign in, because its team library settings are not valid.',
          shows: ['desktop-login-setup'],
          error: 'The key is a secret key.',
        },
      ],
      [
        'a GitHub account that is not a member',
        github({ state: 'not_member', person: OCTOCAT }),
        {
          shows: ['desktop-login-sign-in'],
          signIn: 'Use another account',
          focus: 'desktop-login-sign-in',
          error:
            'Signed in as @octocat, but you are not a member of this team library yet. Ask the library owner to add you: Threatlint goes on by itself once they have.',
        },
      ],
      [
        'an email account that is not a member',
        status({ state: 'not_member', email: ALICE.email }),
        {
          shows: ['desktop-login-sign-in'],
          signIn: 'Use another account',
          focus: 'desktop-login-sign-in',
          error: `Signed in as ${ALICE.email}, but you are not a member of this library yet. Ask the library owner to add you: Threatlint goes on by itself once they have.`,
        },
      ],
    ])
      it(`Scenario: Given ${what}, when the desktop opens, then the login page shows, uncovered, with what to do next, and no other offer to sign in or to go on without`, async () => {
        const p = await page({ first, desktop: true });
        assert.equal(open(p, 'desktop-login'), true);
        assert.equal(covered(p), false);
        assert.equal(open(p, 'welcome-dialog'), false);
        assert.equal(p.shown('shared-library-banner'), false);
        assert.equal(p.shown('shared-library-skip'), false);
        assert.deepEqual(parts(p), expected.shows);
        if (expected.focus) assert.equal(p.document.activeElement, p.node(expected.focus));
        for (const [part, id] of [
          ['lead', 'desktop-login-description'],
          ['signIn', 'desktop-login-sign-in'],
          ['status', 'desktop-login-status'],
          ['error', 'desktop-login-error'],
          ['footnote', 'desktop-login-footnote'],
        ])
          if (expected[part] !== undefined)
            assert.equal(p.node(id).textContent, expected[part], part);
        if (first.configured === false)
          assert.equal(p.shown('desktop-login-latest'), !first.configError);
        assert.deepEqual(p.asked(), []);
      });

    it('Scenario: Given index.html, when its login page is read, then it has no way past it, and names the latest release and the settings an administrator gives', () => {
      const markup = publicSource('index.html');
      const start = markup.indexOf('id="desktop-login"');
      const login = markup.slice(start, markup.indexOf('</dialog>', start)).replace(/\s+/g, ' ');
      assert.doesNotMatch(login, /without signing in/i);
      assert.match(login, /^id="desktop-login"[^>]*closedby="none"/);
      assert.match(login, /releases\/tag\/desktop-latest"/);
      for (const name of ['supabaseUrl', 'supabasePublishableKey', 'supabaseSignIn'])
        assert.ok(login.includes(`<code>${name}</code>`), name);
    });

    for (const [what, options] of [
      ['somebody signed in', { first: GITHUB_MEMBER, table: UNPUBLISHED }],
      ['a member of an email-code library', { first: MEMBER, table: UNPUBLISHED }],
      [
        'a stored sign-in whose project cannot be reached',
        { first: status({ state: 'signed_in', email: ALICE.email, user: null, notice: CHECKING }) },
      ],
      [
        'somebody signed in on a project with organizations, with none open',
        {
          first: github({
            state: 'signed_in',
            schema: '0004',
            person: OCTOCAT,
            organization: { state: 'ready', list: [], active: null },
          }),
        },
      ],
      ['npm start signed out', { first: github(), desktop: false }],
    ])
      it(`Scenario: Given ${what}, when the page loads, then the Workbench shows at once`, async () => {
        const p = await page({ desktop: true, ...options });
        assert.equal(open(p, 'desktop-login'), false);
        assert.equal(covered(p), false);
      });

    for (const [what, options, error] of [
      [
        'the profile cannot be read',
        () => ({ ready: Promise.reject(new Error('no profile')) }),
        'no profile',
      ],
      ['the status cannot be read', () => ({ first: null }), null],
    ])
      it(`Scenario: Given ${what}, when the desktop opens, then the login page says so and offers to try again, which loads the page`, async () => {
        const p = await page({ desktop: true, ...options() });
        assert.equal(covered(p), false);
        assert.equal(open(p, 'desktop-login'), true);
        assert.equal(
          p.node('desktop-login-description').textContent,
          'Threatlint could not check whether you are signed in.',
        );
        if (error) assert.equal(p.node('desktop-login-error').textContent, error);
        else assert.notEqual(p.node('desktop-login-error').textContent, '');
        assert.equal(p.node('desktop-login-sign-in').textContent, 'Try again');
        await p.click('desktop-login-sign-in');
        assert.equal(p.reloads, 1);
      });

    it('Scenario: Given the login page, when it is closed any other way, then it opens again', async () => {
      const p = await page({ first: github(), desktop: true });
      await closeByPerson(p, 'desktop-login');
      assert.equal(open(p, 'desktop-login'), true);
    });

    it('Scenario: Given an email-code project, when the person sends a code, mistypes it and types it right, then all of it happens on the login page, and the page loads again signed in', async () => {
      const table = {
        'POST /api/shared-library/code': response(
          status({ state: 'code_sent', email: ALICE.email }),
        ),
        'POST /api/shared-library/verify': response(
          { error: 'That code is not right.' },
          { status: 400 },
        ),
      };
      const p = await page({ desktop: true, table });
      assert.equal(p.node('shared-library-sign-in').parentNode, p.node('desktop-login-email'));
      const submit = async () => {
        p.node('desktop-login-email').dispatchEvent(new Event('submit', { cancelable: true }));
        await settle(5);
      };
      await submit();
      assert.notEqual(p.node('desktop-login-error').textContent, '', 'an address is needed');
      assert.equal(p.document.activeElement, p.node('shared-library-email'));

      p.node('shared-library-email').value = ALICE.email;
      await submit();
      assert.equal(p.document.activeElement, p.node('shared-library-code'));
      assert.equal(p.node('desktop-login-error').textContent, '');
      assert.match(p.node('desktop-login-status').textContent, /alice@example\.com/);

      p.node('shared-library-code').value = '123456';
      await submit();
      assert.equal(p.node('desktop-login-error').textContent, 'That code is not right.');
      assert.equal(p.document.activeElement, p.node('shared-library-code'));
      assert.equal(open(p, 'desktop-login'), true);

      table['POST /api/shared-library/verify'] = response(MEMBER);
      p.node('shared-library-code').value = '654321';
      await submit();
      assert.deepEqual(p.asked(), [
        'POST /api/shared-library/code',
        'POST /api/shared-library/verify',
        'POST /api/shared-library/verify',
      ]);
      assert.equal(p.reloads, 1);
      assert.equal(
        open(p, 'desktop-login'),
        true,
        'nothing shows before the page has loaded again',
      );
    });

    it('Scenario: Given an email-code project, when a new member signs in on the login page, then it closes and Settings asks the consent question', async () => {
      const p = await page({
        desktop: true,
        table: {
          'POST /api/shared-library/verify': response(
            status({
              state: 'signed_in',
              user: ALICE,
              active: false,
              consent: { needed: true, existing: 2 },
            }),
          ),
        },
      });
      const opened = p.events('threatlint:settings-open');
      p.node('shared-library-email').value = ALICE.email;
      p.node('shared-library-code').value = '654321';
      await p.click('shared-library-verify');
      assert.equal(open(p, 'desktop-login'), false);
      assert.deepEqual(plain(opened), [{ section: 'shared-library' }]);
      assert.equal(p.document.activeElement, p.node('shared-library-share-new'));
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given an email account that is not a member, when Use another account is chosen, then the sign-in ends and the email field is there', async () => {
      const p = await page({
        first: status({ state: 'not_member', email: ALICE.email }),
        desktop: true,
        table: { 'POST /api/shared-library/sign-out': response(status()) },
      });
      await p.press('desktop-login-sign-in');
      assert.deepEqual(p.asked(), ['POST /api/shared-library/sign-out']);
      assert.deepEqual(parts(p), ['desktop-login-email']);
      assert.equal(p.node('desktop-login-error').textContent, '');
      assert.equal(p.document.activeElement, p.node('shared-library-email'));
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given a sign-in started on the login page, when it is cancelled, or fails and is closed, then the login page is still there with the focus', async () => {
      const table = {
        ...signInTable(signingIn()),
        'POST /api/shared-library/sign-in/cancel': response(github()),
      };
      const p = await page({ first: github(), desktop: true, table });
      const back = why => {
        assert.equal(open(p, 'github-sign-in-dialog'), false, why);
        assert.equal(open(p, 'desktop-login'), true, why);
        assert.equal(p.document.activeElement, p.node('desktop-login-sign-in'), why);
      };
      await p.click('desktop-login-sign-in');
      assert.equal(open(p, 'github-sign-in-dialog'), true);
      assert.equal(open(p, 'desktop-login'), true);
      await p.click('github-sign-in-cancel');
      back('Cancel');

      table['POST /api/shared-library/sign-in'] = unreachable();
      await p.click('desktop-login-sign-in');
      assert.equal(p.node('github-sign-in-error').textContent, UNREACHABLE);
      await closeByPerson(p, 'github-sign-in-dialog');
      back('Escape');

      await p.click('desktop-login-sign-in');
      assert.equal(p.node('github-sign-in-continue').textContent, 'Close');
      await p.click('github-sign-in-continue');
      back('Close');
      assert.equal(p.asked().includes('POST /api/shared-library/welcome'), false);
    });

    const SIGNED_OUT = github({ notice: 'Signed out of the team library.' });
    for (const [what, end] of [
      ['Sign out is chosen in the header', p => p.click('web-signout')],
      ['Sign out is chosen in Settings', p => p.click('shared-library-sign-out')],
      ['the library ends the sign-in and the window takes the focus', p => p.focusWindow()],
      [
        'the library ends the sign-in and a minute passes',
        async p => {
          const [check] = p.intervals;
          assert.equal(check.ms, 60_000);
          check.callback();
          await settle(5);
        },
      ],
    ])
      it(`Scenario: Given a page somebody is signed in on, when ${what}, then the login page comes back over the page as it is`, async () => {
        const p = await page({
          first: GITHUB_MEMBER,
          desktop: true,
          table: {
            ...UNPUBLISHED,
            'GET /api/shared-library': response(SIGNED_OUT),
            'POST /api/shared-library/sign-out': response(SIGNED_OUT),
          },
        });
        const login = p.node('desktop-login');
        const { showModal } = login;
        let shownWith;
        login.showModal = () => {
          shownWith = p.node('desktop-login-status').textContent;
          showModal.call(login);
        };
        await end(p);
        assert.equal(open(p, 'desktop-login'), true);
        assert.equal(p.node('desktop-login-status').textContent, SIGNED_OUT.notice);
        assert.equal(shownWith, '', 'a live region is filled once it shows, or it is not read out');
        assert.equal(p.document.activeElement, p.node('desktop-login-sign-in'));
        assert.equal(p.reloads, 0, 'running work and typed text stay');
      });

    for (const [who, next, reloads, focus] of [
      ['the same person', GITHUB_MEMBER, 0, 'main'],
      [
        'the same person, who has a question to answer',
        { ...GITHUB_MEMBER, active: false, consent: { needed: true, existing: 2 } },
        0,
        'shared-library-banner-sign-in',
      ],
      [
        'the same person, whose library changed',
        { ...GITHUB_MEMBER, schema: '0004', organization: { state: 'ready', list: [] } },
        1,
      ],
      ['somebody else', { ...GITHUB_MEMBER, person: { ...OCTOCAT, githubId: '42' } }, 1],
    ])
      it(`Scenario: Given a sign-in that ended on this page, when ${who} signs in, then the page ${reloads ? 'loads again before it shows anything' : 'goes on as it was, and its lists are read again'}`, async () => {
        const answers = [github(), next];
        const p = await page({
          first: GITHUB_MEMBER,
          desktop: true,
          prepare: document =>
            document
              .getElementById('desktop-login')
              .append(document.getElementById('desktop-login-sign-in')),
          table: { ...UNPUBLISHED, 'GET /api/shared-library': () => response(answers.shift()) },
        });
        const goesOn = p.events('threatlint:signed-in');
        await p.focusWindow();
        assert.equal(open(p, 'desktop-login'), true);
        await p.focusWindow();
        assert.equal(p.reloads, reloads);
        assert.equal(open(p, 'desktop-login'), reloads === 1);
        assert.equal(goesOn.length, reloads ? 0 : 1);
        if (focus) assert.equal(p.document.activeElement?.id, focus, 'the focus is not lost');
      });

    it('Scenario: Given a desktop whose first answer took so long that desktop-start.js said so, when the answer comes, then the message goes and the way on has the focus', async () => {
      for (const [first, focus] of [
        [github(), 'desktop-login-sign-in'],
        [status(), 'shared-library-email'],
      ]) {
        const p = await page({
          first,
          desktop: true,
          prepare: document => {
            document.getElementById('desktop-login').showModal();
            document.getElementById('desktop-login-error').textContent =
              'Threatlint did not start.';
          },
        });
        assert.equal(open(p, 'desktop-login'), true);
        assert.equal(p.node('desktop-login-error').textContent, '');
        assert.equal(p.document.activeElement, p.node(focus));
      }
    });

    it('Scenario: Given an account that is not a member, when the owner has added it, then the page goes on by itself', async () => {
      const p = await page({
        first: github({ state: 'not_member', person: OCTOCAT }),
        desktop: true,
        table: { 'GET /api/shared-library': response(GITHUB_MEMBER) },
      });
      await p.focusWindow();
      assert.equal(p.reloads, 1);
    });

    it('Scenario: Given somebody signed in, when the local server does not answer a check, then nothing changes', async () => {
      const p = await page({
        first: GITHUB_MEMBER,
        desktop: true,
        table: { ...UNPUBLISHED, 'GET /api/shared-library': unreachable() },
      });
      await p.focusWindow();
      assert.equal(open(p, 'desktop-login'), false);
      assert.equal(p.node('shared-library-error').textContent, '');
    });
  });

  describe('Rule: before the desktop knows what to show, its page is covered', () => {
    for (const [what, desktop, known] of [
      ['the desktop, whose page never learns who is signed in', true, false],
      ['the desktop, whose page learned it', true, true],
      ['a browser', false, false],
    ])
      it(`Scenario: Given ${what}, when desktop-start.js runs, then the page is ${desktop ? `covered, and after 10 seconds ${known ? 'left alone' : 'the login page says what happened'}` : 'left as it is'}`, () => {
        const attributes = new Set();
        const timers = [];
        const login = { open: false, showModal: () => (login.open = true) };
        const error = { textContent: '' };
        loadPublicScript('desktop-start.js', {
          document: {
            documentElement: {
              setAttribute: name => attributes.add(name),
              removeAttribute: name => attributes.delete(name),
              hasAttribute: name => attributes.has(name),
            },
            getElementById: id => ({ 'desktop-login': login, 'desktop-login-error': error })[id],
          },
          window: desktop ? { threatlintDesktop: {} } : {},
          setTimeout: (callback, ms) => timers.push({ callback, ms }),
        });
        assert.deepEqual([...attributes], desktop ? ['data-starting'] : []);
        assert.deepEqual(
          timers.map(timer => timer.ms),
          desktop ? [10_000] : [],
        );
        if (known) attributes.clear();
        for (const timer of timers) timer.callback();
        assert.equal(attributes.size, 0);
        assert.equal(login.open, desktop && !known);
        assert.equal(error.textContent !== '', desktop && !known);
      });
  });

  describe('Rule: while the person signs in in their browser, the page waits and offers the link where it must', () => {
    it('Scenario: Given the desktop opened the browser, when Continue with GitHub is chosen on the login page, then the waiting dialog shows with Cancel focused, following the sign-in every 1.5 s', async () => {
      const p = await page({
        first: github({ welcome: true }),
        desktop: true,
        table: signInTable(signingIn()),
      });
      await p.click('desktop-login-sign-in');
      assert.deepEqual(p.asked(), ['POST /api/shared-library/sign-in']);
      assert.equal(open(p, 'github-sign-in-dialog'), true);
      assert.equal(p.node('github-sign-in-lead').textContent, WAITING);
      assert.equal(p.shown('github-sign-in-note'), true);
      assert.ok(
        publicSource('index.html')
          .replace(/\s+/g, ' ')
          .includes('Threatlint continues when you return. This sign-in expires in 5 minutes.'),
      );
      assert.equal(p.shown('github-sign-in-unopened'), false);
      assert.equal(p.shown('github-sign-in-local'), false, 'Electron opens the browser itself');
      assert.equal(p.document.activeElement, p.node('github-sign-in-cancel'));
      assert.ok(p.timers.some(timer => timer.ms === 1500));
    });

    it('Scenario: Given the desktop could not open the browser, when the sign-in starts, then the start link shows in a read-only field, focused and selected, with how to copy it', async () => {
      const p = await page({
        first: github(),
        desktop: true,
        table: signInTable(signingIn({ opened: false })),
      });
      let selected = 0;
      p.node('github-sign-in-link').select = () => {
        selected += 1;
      };
      await p.click('web-signin');
      assert.equal(p.shown('github-sign-in-unopened'), true);
      assert.equal(p.node('github-sign-in-link').value, LINK);
      assert.equal(p.document.activeElement, p.node('github-sign-in-link'));
      assert.equal(selected, 1);
      const markup = publicSource('index.html');
      assert.match(markup, /<input\s+id="github-sign-in-link"\s+type="text"\s+readonly/);
      assert.ok(markup.includes('Press ⌘C (Mac) or Ctrl+C to copy it.'));
      assert.match(
        markup.replace(/\s+/g, ' '),
        /Threatlint could not open your browser\. Copy this link and open it in your browser:/,
      );
      // A later read (the same attempt) leaves the person's selection alone.
      await follow(p);
      assert.equal(selected, 1);
    });

    it('Scenario: Given npm start in a browser tab, when the sign-in starts, then Open GitHub sign-in opens the start link in a new tab, and Copy sign-in link copies it', async () => {
      const copied = [];
      const p = await page({
        first: github(),
        clipboard: { writeText: async value => copied.push(value) },
        table: signInTable(signingIn({ opened: false })),
      });
      await p.click('shared-library-github-start');
      assert.equal(p.shown('github-sign-in-local'), true);
      assert.equal(p.shown('github-sign-in-unopened'), false);
      assert.equal(p.node('github-sign-in-open').getAttribute('href'), LINK);
      assert.match(
        publicSource('index.html'),
        /id="github-sign-in-open"\s+target="_blank"\s+rel="noopener noreferrer"/,
      );
      assert.equal(p.document.activeElement, p.node('github-sign-in-open'));
      await p.click('github-sign-in-copy');
      assert.deepEqual(copied, [LINK]);
      assert.equal(p.node('github-sign-in-copied').textContent, 'Sign-in link copied.');
    });

    it('Scenario: Given npm start and no clipboard, when Copy sign-in link is chosen, then the link itself shows to copy by hand', async () => {
      const p = await page({
        first: github(),
        clipboard: {
          writeText: async () => {
            throw new Error('denied');
          },
        },
        table: signInTable(signingIn({ opened: false })),
      });
      await p.click('shared-library-github-start');
      await p.click('github-sign-in-copy');
      assert.equal(p.node('github-sign-in-copied').textContent, LINK);
    });

    it('Scenario: Given npm start, when the start link was used in the browser, then the link and its buttons go and Cancel takes the focus', async () => {
      const p = await page({
        first: github(),
        table: signInTable(signingIn({ opened: false }), [signingIn({ link: null })]),
      });
      await p.click('shared-library-github-start');
      await follow(p);
      assert.equal(p.shown('github-sign-in-local'), false);
      assert.equal(p.node('github-sign-in-open').getAttribute('href'), null);
      assert.equal(p.document.activeElement, p.node('github-sign-in-cancel'));
    });

    it('Scenario: Given a start link of another shape, when the sign-in starts, then it is never offered', async () => {
      const p = await page({
        first: github(),
        table: signInTable(signingIn({ link: 'https://github.com/login/oauth/authorize?x=1' })),
      });
      await p.click('shared-library-github-start');
      assert.equal(p.shown('github-sign-in-local'), false);
      assert.equal(p.node('github-sign-in-open').getAttribute('href'), null);
    });

    it('Scenario: Given the desktop opened the browser, when the start link is still unused 10 seconds later, then Open it again shows in the body with Cancel still focused, and it goes once the browser uses the link', async () => {
      let clock = Date.now();
      const p = await page({
        first: github(),
        desktop: true,
        now: () => clock,
        table: signInTable(signingIn(), [signingIn(), signingIn(), signingIn({ link: null })]),
      });
      await p.click('web-signin');
      assert.equal(p.node('github-sign-in-lead').getAttribute('tabindex'), null, 'not focusable');
      assert.equal(p.shown('github-sign-in-again'), false, 'not at once');
      clock += 9_000;
      await follow(p);
      assert.equal(p.shown('github-sign-in-again'), false, 'not within 10 seconds');
      clock += 1_000;
      await follow(p);
      assert.equal(p.shown('github-sign-in-again'), true);
      assert.equal(p.document.activeElement, p.node('github-sign-in-cancel'), 'the focus stays');
      assert.equal(
        p.node('github-sign-in-again-note').textContent,
        'Your browser has not opened the sign-in yet.',
      );
      // Said in the announcer too: a live region already in the dialog, outside the row that only
      // now shows, so a screen reader reads it out.
      assert.equal(
        p.node('github-sign-in-announce').textContent,
        'Your browser has not opened the sign-in yet.',
      );
      const markup = publicSource('index.html').replace(/\s+/g, ' ');
      const row = markup.slice(markup.indexOf('id="github-sign-in-again"'));
      assert.ok(
        row.indexOf('id="github-sign-in-announce"') > row.indexOf('</div>'),
        'the announcer is outside the row',
      );
      assert.match(
        markup,
        /class="github-sign-in-announce" id="github-sign-in-announce" role="status" aria-live="polite"/,
      );
      assert.match(
        markup,
        /id="github-sign-in-reopen" type="button" aria-describedby="github-sign-in-again-note"/,
      );
      await follow(p);
      assert.equal(p.shown('github-sign-in-again'), false, 'the browser used the link');
      assert.equal(p.node('github-sign-in-again-note').textContent, '');
      assert.equal(p.node('github-sign-in-announce').textContent, '');
      assert.equal(p.document.activeElement, p.node('github-sign-in-cancel'));
    });

    it('Scenario: Given Open it again, when a keyboard user chooses it, then the local server is asked to open the link, the note says it was sent, the focus stays on it, Cancel stays usable and the page goes on following the sign-in', async () => {
      let clock = Date.now();
      const p = await page({
        first: github(),
        desktop: true,
        now: () => clock,
        table: signInTable(signingIn(), [signingIn()], {
          'POST /api/shared-library/sign-in/open': response(signingIn()),
        }),
      });
      await p.click('web-signin');
      clock += 10_000;
      await follow(p);
      await p.press('github-sign-in-reopen');
      const request = p.requests.find(r => r.url === '/api/shared-library/sign-in/open');
      assert.equal(request?.method, 'POST');
      assert.deepEqual(request.body, {});
      assert.equal(p.node('github-sign-in-again-note').textContent, 'Sent to your browser again.');
      assert.equal(p.node('github-sign-in-announce').textContent, 'Sent to your browser again.');
      assert.equal(p.node('github-sign-in-reopen').disabled, false);
      assert.equal(p.node('github-sign-in-cancel').disabled, false);
      assert.equal(p.document.activeElement, p.node('github-sign-in-reopen'));
      assert.equal(open(p, 'github-sign-in-dialog'), true);
      const before = p.asked().length;
      await follow(p);
      assert.equal(p.asked().length, before + 1, 'still following');
      assert.equal(p.node('github-sign-in-again-note').textContent, 'Sent to your browser again.');
    });

    it('Scenario: Given Open it again, when the browser cannot be opened, then Open it again goes and the start link shows to copy, focused and selected', async () => {
      let clock = Date.now();
      let selected = 0;
      const p = await page({
        first: github(),
        desktop: true,
        now: () => clock,
        table: signInTable(signingIn(), [signingIn()], {
          'POST /api/shared-library/sign-in/open': response(signingIn({ opened: false })),
        }),
      });
      p.node('github-sign-in-link').select = () => {
        selected += 1;
      };
      await p.click('web-signin');
      clock += 10_000;
      await follow(p);
      await p.press('github-sign-in-reopen');
      assert.equal(p.shown('github-sign-in-again'), false);
      assert.equal(p.node('github-sign-in-again-note').textContent, '');
      assert.equal(p.shown('github-sign-in-unopened'), true);
      assert.equal(p.node('github-sign-in-link').value, LINK);
      assert.equal(p.document.activeElement, p.node('github-sign-in-link'));
      assert.equal(selected, 1);
    });

    it('Scenario: Given Open it again, when the local server refuses it, then its reason shows beside the button, which keeps the focus', async () => {
      let clock = Date.now();
      const p = await page({
        first: github(),
        desktop: true,
        now: () => clock,
        table: signInTable(signingIn(), [signingIn()], {
          'POST /api/shared-library/sign-in/open': response(
            { error: 'The team library cannot be reached.', code: 'library_unavailable' },
            { status: 503 },
          ),
        }),
      });
      await p.click('web-signin');
      clock += 10_000;
      await follow(p);
      await p.press('github-sign-in-reopen');
      assert.equal(
        p.node('github-sign-in-again-note').textContent,
        'The team library cannot be reached.',
      );
      assert.equal(p.shown('github-sign-in-again'), true);
      assert.equal(p.document.activeElement, p.node('github-sign-in-reopen'));
    });

    for (const [how, act] of [
      ['Cancel is chosen', p => p.click('github-sign-in-cancel')],
      ['the person presses Escape', p => closeByPerson(p, 'github-sign-in-dialog')],
    ])
      it(`Scenario: Given Open it again is still on its way, when ${how}, then the sign-in is cancelled, and the late answer opens nothing again`, async () => {
        let clock = Date.now();
        let answer;
        const p = await page({
          first: github(),
          desktop: true,
          now: () => clock,
          table: signInTable(signingIn(), [signingIn()], {
            'POST /api/shared-library/sign-in/open': () =>
              new Promise(resolve => {
                answer = () => resolve(response(signingIn()));
              }),
            'POST /api/shared-library/sign-in/cancel': response(github()),
          }),
        });
        await p.click('web-signin');
        clock += 10_000;
        await follow(p);
        await p.press('github-sign-in-reopen');
        assert.ok(answer, 'the request is on its way');
        assert.equal(p.node('github-sign-in-cancel').disabled, false, 'Cancel stays usable');
        await act(p);
        assert.ok(p.asked().includes('POST /api/shared-library/sign-in/cancel'));
        assert.equal(open(p, 'github-sign-in-dialog'), false);
        answer();
        await settle(5);
        assert.equal(open(p, 'github-sign-in-dialog'), false, 'the cancel stands');
        assert.notEqual(
          p.node('github-sign-in-again-note').textContent,
          'Sent to your browser again.',
          'the late answer writes nothing',
        );
        assert.equal(p.asked().filter(a => a.endsWith('/sign-in/cancel')).length, 1);
      });

    it('Scenario: Given Open it again was used in one sign-in, when the person cancels and starts another, then the row and its note go at once and the 10 seconds start again for the new link', async () => {
      const LINK2 = 'http://127.0.0.1:4173/auth/github/start/ZyXwVuTsRqPoNmLkJiHgFe';
      let clock = Date.now();
      let current = signingIn();
      const starts = [signingIn(), signingIn({ link: LINK2 })];
      const p = await page({
        first: github(),
        desktop: true,
        now: () => clock,
        table: {
          'POST /api/shared-library/sign-in': () => response(starts.shift()),
          'GET /api/shared-library': () => response(current),
          'POST /api/shared-library/sign-in/open': response(signingIn()),
          'POST /api/shared-library/sign-in/cancel': response(github()),
        },
      });
      await p.click('web-signin');
      clock += 30_000;
      await follow(p);
      await p.press('github-sign-in-reopen');
      assert.equal(p.node('github-sign-in-again-note').textContent, 'Sent to your browser again.');
      await p.click('github-sign-in-cancel');
      current = signingIn({ link: LINK2 });
      await p.click('web-signin');
      assert.equal(open(p, 'github-sign-in-dialog'), true);
      assert.equal(p.shown('github-sign-in-again'), false, 'not at once for the new link');
      assert.equal(p.node('github-sign-in-again-note').textContent, '');
      clock += 9_000;
      await follow(p);
      assert.equal(p.shown('github-sign-in-again'), false);
      clock += 1_000;
      await follow(p);
      assert.equal(p.shown('github-sign-in-again'), true);
      assert.equal(
        p.node('github-sign-in-again-note').textContent,
        'Your browser has not opened the sign-in yet.',
      );
    });

    it('Scenario: Given the focus is on Open it again, when the sign-in comes back and is being finished, then the focus goes to what the dialog says, not off it', async () => {
      let clock = Date.now();
      const p = await page({
        first: github(),
        desktop: true,
        now: () => clock,
        table: signInTable(signingIn(), [signingIn(), signingIn({ link: null, finishing: true })], {
          'POST /api/shared-library/sign-in/open': response(signingIn()),
        }),
      });
      await p.click('web-signin');
      clock += 10_000;
      await follow(p);
      await p.press('github-sign-in-reopen');
      await follow(p);
      assert.equal(p.shown('github-sign-in-again'), false);
      assert.equal(p.shown('github-sign-in-cancel'), false);
      assert.equal(p.document.activeElement, p.node('github-sign-in-lead'));
      assert.equal(p.node('github-sign-in-lead').getAttribute('tabindex'), '-1');
      assert.doesNotMatch(
        publicSource('index.html'),
        /id="github-sign-in-lead"[^>]*tabindex/,
        'focusable only while finishing',
      );
      assert.match(publicSource('styles.css'), /#github-sign-in-lead:focus \{\s*outline: none;/);
    });

    it('Scenario: Given the focus is on Open it again, when the browser then uses the link, then the focus goes to Cancel, not off the dialog', async () => {
      let clock = Date.now();
      const p = await page({
        first: github(),
        desktop: true,
        now: () => clock,
        table: signInTable(signingIn(), [signingIn(), signingIn({ link: null })], {
          'POST /api/shared-library/sign-in/open': response(signingIn()),
        }),
      });
      await p.click('web-signin');
      clock += 10_000;
      await follow(p);
      await p.press('github-sign-in-reopen');
      assert.equal(p.document.activeElement, p.node('github-sign-in-reopen'));
      await follow(p);
      assert.equal(p.shown('github-sign-in-again'), false);
      assert.equal(p.document.activeElement, p.node('github-sign-in-cancel'));
    });

    for (const [where, desktop] of [
      ['npm start in a browser tab', false],
      ['the desktop could not open the browser', true],
    ])
      it(`Scenario: Given ${where}, when the start link stays unused, then Open it again never shows: the link is already offered`, async () => {
        let clock = Date.now();
        const p = await page({
          first: github(),
          desktop,
          now: () => clock,
          table: signInTable(signingIn({ opened: false }), [signingIn({ opened: false })]),
        });
        await p.click('web-signin');
        clock += 60_000;
        await follow(p);
        assert.equal(p.shown('github-sign-in-again'), false);
        assert.equal(p.shown(desktop ? 'github-sign-in-unopened' : 'github-sign-in-local'), true);
      });

    it('Scenario: Given the sign-in is being finished, when the dialog shows, then it says so and cannot be cancelled', async () => {
      const p = await page({
        first: signingIn({ link: null, finishing: true }),
        desktop: true,
      });
      assert.equal(open(p, 'github-sign-in-dialog'), true);
      assert.equal(p.node('github-sign-in-lead').textContent, 'Finishing your sign-in…');
      assert.equal(p.shown('github-sign-in-cancel'), false);
      const escape = new Event('cancel', { cancelable: true });
      p.node('github-sign-in-dialog').dispatchEvent(escape);
      assert.equal(escape.defaultPrevented, true);
    });

    for (const [how, act] of [
      ['Cancel is chosen', p => p.click('github-sign-in-cancel')],
      ['the person presses Escape', p => closeByPerson(p, 'github-sign-in-dialog')],
    ])
      it(`Scenario: Given the waiting dialog, when ${how}, then the sign-in is cancelled, the dialog closes and the page stops following it`, async () => {
        const p = await page({
          first: github(),
          desktop: true,
          table: {
            ...signInTable(signingIn(), [signingIn()]),
            'POST /api/shared-library/sign-in/cancel': response(github()),
          },
        });
        await p.click('web-signin');
        const tick = p.timers.filter(timer => timer.ms === 1500).at(-1);
        await act(p);
        assert.equal(open(p, 'github-sign-in-dialog'), false);
        assert.ok(p.asked().includes('POST /api/shared-library/sign-in/cancel'));
        const before = p.asked().length;
        await tick.callback();
        await settle(5);
        assert.equal(p.asked().length, before, 'no read after Cancel');
        assert.equal(open(p, 'github-sign-in-dialog'), false);
      });
  });

  describe('Rule: "Continue as @login?" decides, with Not me focused', () => {
    it('Scenario: Given the browser sign-in exchanged, when the page reads the status, then the confirmation names the account, with Not me focused', async () => {
      const p = await page({
        first: github(),
        desktop: true,
        table: signInTable(signingIn(), [confirming()]),
      });
      await p.click('web-signin');
      await follow(p);
      assert.equal(open(p, 'github-sign-in-dialog'), false);
      assert.equal(open(p, 'github-confirm-dialog'), true);
      assert.equal(p.node('github-confirm-title').textContent, 'Continue as @octocat?');
      assert.equal(
        p.node('github-confirm-body').textContent,
        'GitHub signed you in as The Octocat (@octocat, GitHub account 583231). Continue only if this is your GitHub account.',
      );
      assert.equal(p.document.activeElement, p.node('github-confirm-not-me'));
    });

    it('Scenario: Given the confirmation has just replaced the waiting dialog, when Continue is clicked or pressed within its first second, then nothing is sent; after that second it confirms', async () => {
      const p = await page({
        first: github(),
        desktop: true,
        table: {
          ...signInTable(signingIn(), [confirming()]),
          'POST /api/shared-library/sign-in/confirm': response(GITHUB_MEMBER),
          ...UNPUBLISHED,
        },
      });
      await p.click('web-signin');
      await follow(p);
      assert.equal(open(p, 'github-confirm-dialog'), true);
      assert.equal(p.node('github-confirm-continue').disabled, true);
      // A click aimed at Cancel, or at the page, as the dialogs swap; then Tab and Enter onto it.
      await p.click('github-confirm-continue');
      await p.press('github-confirm-continue');
      assert.equal(p.asked().includes('POST /api/shared-library/sign-in/confirm'), false);
      assert.equal(p.document.activeElement, p.node('github-confirm-not-me'));
      assert.equal(p.reloads, 0);
      await follow(p);
      assert.equal(p.node('github-confirm-continue').disabled, true, 'a later read keeps it held');
      await afterHold(p);
      assert.equal(p.node('github-confirm-continue').disabled, false);
      await p.click('github-confirm-continue');
      const request = p.requests.find(r => r.url === '/api/shared-library/sign-in/confirm');
      assert.deepEqual(request.body, { accept: true });
      assert.equal(p.reloads, 1);
    });

    it('Scenario: Given a sign-in whose first answer is already the confirmation, when the step that started it ends within the first second, then Continue stays held', async () => {
      const p = await page({
        first: github(),
        desktop: true,
        table: signInTable(confirming(), [confirming()]),
      });
      await p.click('web-signin');
      assert.equal(open(p, 'github-confirm-dialog'), true);
      assert.equal(p.node('github-confirm-not-me').disabled, false, 'the step has ended');
      assert.equal(p.node('github-confirm-continue').disabled, true);
      await afterHold(p);
      assert.equal(p.node('github-confirm-continue').disabled, false);
    });

    it('Scenario: Given a confirmation answered Not me, when a new one opens, then its Continue is held again, and the first hold ending does not free it', async () => {
      const p = await page({
        first: confirming(),
        table: {
          'POST /api/shared-library/sign-in/confirm': response(
            github({ error: { code: 'not_me', message: 'Sign-in cancelled. Nothing was saved.' } }),
          ),
          ...signInTable(signingIn(), [confirming()]),
        },
        desktop: true,
      });
      const first = p.timers.filter(timer => timer.ms === CONTINUE_HOLD_MS).at(-1);
      await p.click('github-confirm-not-me');
      await p.click('github-sign-in-retry');
      await follow(p);
      assert.equal(open(p, 'github-confirm-dialog'), true);
      assert.equal(p.node('github-confirm-continue').disabled, true);
      first.callback();
      await settle(5);
      assert.equal(p.node('github-confirm-continue').disabled, true, 'only its own hold frees it');
      await afterHold(p);
      assert.equal(p.node('github-confirm-continue').disabled, false);
    });

    it('Scenario: Given index.html, when the footers are read, then Not me takes the place of Cancel on the right, and Continue is on the left', () => {
      const markup = publicSource('index.html');
      const footerOf = dialog => {
        const at = markup.indexOf(`id="${dialog}"`);
        const footer = markup.indexOf('class="dialog-footer"', at);
        return markup.slice(footer, markup.indexOf('</div>', footer));
      };
      const buttons = html => [...html.matchAll(/<button\b[^>]*\bid="([^"]+)"/g)].map(m => m[1]);
      assert.deepEqual(buttons(footerOf('github-sign-in-waiting')), ['github-sign-in-cancel']);
      assert.deepEqual(buttons(footerOf('github-confirm-dialog')), [
        'github-confirm-continue',
        'github-confirm-not-me',
      ]);
    });

    for (const [what, person, title, body] of [
      [
        'no login',
        { githubId: '583231', login: null, name: 'The Octocat' },
        'Continue as GitHub account 583231?',
        'GitHub signed you in as The Octocat (GitHub account 583231).',
      ],
      [
        'a company-managed username',
        { githubId: '583231', login: 'mona-cat_octo', name: 'Mona Cat' },
        'Continue as @mona-cat_octo?',
        'GitHub signed you in as Mona Cat (@mona-cat_octo, GitHub account 583231).',
      ],
      [
        'no name',
        { githubId: '583231', login: 'octocat', name: null },
        'Continue as @octocat?',
        'GitHub signed you in as @octocat (GitHub account 583231).',
      ],
      [
        'neither',
        { githubId: '583231', login: null, name: null },
        'Continue as GitHub account 583231?',
        'GitHub signed you in as GitHub account 583231.',
      ],
    ])
      it(`Scenario: Given a GitHub account with ${what}, when the confirmation shows, then it names the account by what it has`, async () => {
        const p = await page({ first: confirming(person) });
        assert.equal(p.node('github-confirm-title').textContent, title);
        assert.equal(
          p.node('github-confirm-body').textContent,
          `${body} Continue only if this is your GitHub account.`,
        );
      });

    it('Scenario: Given the confirmation, when Continue is chosen and the member has answered before, then the sign-in is kept and the page reloads', async () => {
      const p = await page({
        first: confirming(),
        table: {
          ...UNPUBLISHED,
          'POST /api/shared-library/sign-in/confirm': response(GITHUB_MEMBER),
        },
      });
      await afterHold(p);
      await p.click('github-confirm-continue');
      const request = p.requests.find(r => r.url === '/api/shared-library/sign-in/confirm');
      assert.deepEqual(request.body, { accept: true });
      assert.equal(p.reloads, 1);
    });

    it('Scenario: Given the confirmation, when Continue is chosen on a 0001 library, then Settings asks the consent question as @octocat, with the first choice focused', async () => {
      const opened = [];
      const answered = github({
        state: 'signed_in',
        schema: '0001',
        person: OCTOCAT,
        user: OCTOCAT_MEMBER,
        consent: { needed: true, existing: 2 },
      });
      const p = await page({
        first: confirming(),
        table: { 'POST /api/shared-library/sign-in/confirm': response(answered) },
      });
      p.document.addEventListener('threatlint:settings-open', event => opened.push(event.detail));
      await afterHold(p);
      await p.click('github-confirm-continue');
      assert.equal(open(p, 'github-confirm-dialog'), false);
      assert.deepEqual(plain(opened), [{ section: 'shared-library' }]);
      assert.equal(p.shown('shared-library-consent'), true);
      assert.equal(
        p.node('shared-library-consent-question').textContent,
        'Signed in as @octocat. Also share your 2 existing reports with the team?',
      );
      assert.equal(p.document.activeElement, p.node('shared-library-share-new'));
      assert.equal(p.reloads, 0);
      assert.equal(p.node('web-profile-name').textContent, '@octocat');
    });

    it('Scenario: Given the confirmation, when Continue is chosen and the account is not a member of the 0001 library, then Settings says so with the remedy focused', async () => {
      const answered = github({
        state: 'not_member',
        schema: '0001',
        person: OCTOCAT,
        user: null,
      });
      const p = await page({
        first: confirming(),
        table: { 'POST /api/shared-library/sign-in/confirm': response(answered) },
      });
      await afterHold(p);
      await p.click('github-confirm-continue');
      assert.equal(
        p.node('shared-library-remedy').textContent,
        'Signed in as @octocat, but you are not a member of this team library yet. Ask the library owner to add you.',
      );
      assert.equal(p.document.activeElement, p.node('shared-library-remedy'));
      assert.equal(p.shown('shared-library-account'), true, 'Sign out');
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given the confirmation, when Continue is chosen on a 0004 project, then the page reloads with no membership checks', async () => {
      const answered = github({
        state: 'signed_in',
        schema: '0004',
        membership: 'none',
        person: OCTOCAT,
        user: null,
      });
      const p = await page({
        first: confirming(),
        table: { 'POST /api/shared-library/sign-in/confirm': response(answered) },
      });
      await afterHold(p);
      await p.click('github-confirm-continue');
      assert.equal(p.reloads, 1);
      assert.equal(p.timers.filter(timer => timer.ms === 5000).length, 0);
    });

    it('Scenario: Given the confirmation, when Continue is chosen and the 0001 membership could not be read yet, then the page checks it again', async () => {
      const answered = github({
        state: 'signed_in',
        schema: '0001',
        person: OCTOCAT,
        user: null,
        notice: CHECKING,
      });
      const p = await page({
        first: confirming(),
        table: { 'POST /api/shared-library/sign-in/confirm': response(answered) },
      });
      await afterHold(p);
      await p.click('github-confirm-continue');
      assert.equal(p.reloads, 0);
      assert.equal(p.timers.filter(timer => timer.ms === 5000).length, 1);
      assert.equal(
        p.node('shared-library-status').textContent,
        `Signed in as @octocat. ${CHECKING}`,
      );
    });

    for (const [how, act] of [
      ['Not me is chosen', p => p.click('github-confirm-not-me')],
      ['the person presses Escape', p => closeByPerson(p, 'github-confirm-dialog')],
    ])
      it(`Scenario: Given the confirmation, when ${how}, then nothing is saved, and the dialog says so with Try again focused`, async () => {
        const p = await page({
          first: confirming(),
          table: {
            'POST /api/shared-library/sign-in/confirm': response(
              github({
                error: { code: 'not_me', message: 'Sign-in cancelled. Nothing was saved.' },
              }),
            ),
          },
        });
        await act(p);
        const request = p.requests.find(r => r.url === '/api/shared-library/sign-in/confirm');
        assert.deepEqual(request.body, { accept: false });
        assert.equal(open(p, 'github-confirm-dialog'), false);
        assert.equal(open(p, 'github-sign-in-dialog'), true);
        assert.equal(
          p.node('github-sign-in-error').textContent,
          'Sign-in cancelled. Nothing was saved.',
        );
        assert.equal(p.shown('github-sign-in-failed'), true);
        assert.equal(p.shown('github-sign-in-waiting'), false);
        assert.equal(p.document.activeElement, p.node('github-sign-in-retry'));
        assert.equal(p.node('welcome-dialog').open, undefined, 'no welcome over it');
      });

    it('Scenario: Given the confirmation not answered within 2 minutes, when the page reads the status, then it says the sign-in was not confirmed in time', async () => {
      const expired = github({
        welcome: true,
        error: {
          code: 'not_confirmed',
          message: 'The sign-in was not confirmed in time. Try again.',
        },
      });
      const p = await page({
        first: confirming(),
        table: { 'GET /api/shared-library': response(expired) },
      });
      await follow(p);
      assert.equal(open(p, 'github-confirm-dialog'), false);
      assert.equal(
        p.node('github-sign-in-error').textContent,
        'The sign-in was not confirmed in time. Try again.',
      );
      assert.equal(p.node('welcome-dialog').open, undefined);
    });

    it('Scenario: Given a sign-in whose time ran out without an answer from the local server, when the page would read again, then it stops and says the sign-in expired', async () => {
      const p = await page({
        first: signingIn({ expiresAt: Date.now() - 10_000 }),
        desktop: true,
      });
      await follow(p);
      assert.deepEqual(p.asked(), [], 'nothing more is read');
      assert.equal(p.node('github-sign-in-error').textContent, 'The sign-in expired. Try again.');
    });

    it('Scenario: Given Continue after the confirmation expired, when the server answers nothing_to_confirm, then the dialog says why from the status', async () => {
      const p = await page({
        first: confirming(),
        table: {
          'POST /api/shared-library/sign-in/confirm': response(
            {
              error:
                'There is no GitHub sign-in waiting to be confirmed. Start again in Threatlint.',
              code: 'nothing_to_confirm',
            },
            { status: 409 },
          ),
          'GET /api/shared-library': response(
            github({
              error: {
                code: 'not_confirmed',
                message: 'The sign-in was not confirmed in time. Try again.',
              },
            }),
          ),
        },
      });
      await afterHold(p);
      await p.click('github-confirm-continue');
      assert.equal(
        p.node('github-sign-in-error').textContent,
        'The sign-in was not confirmed in time. Try again.',
      );
      assert.equal(p.document.activeElement, p.node('github-sign-in-retry'));
    });

    it('Scenario: Given the confirmation in two tabs, when Not me is chosen here after the other tab chose Continue, then this tab follows that sign-in as it finishes and never says nothing was saved', async () => {
      const p = await page({
        first: confirming(),
        table: {
          // The first answer decides: Not me after Continue is answered with the sign-in finishing.
          'POST /api/shared-library/sign-in/confirm': response(
            signingIn({ link: null, finishing: true }),
          ),
          'GET /api/shared-library': response(GITHUB_MEMBER),
          ...UNPUBLISHED,
        },
      });
      await p.click('github-confirm-not-me');
      assert.deepEqual(p.requests.at(0).body, { accept: false });
      assert.equal(open(p, 'github-confirm-dialog'), false);
      assert.equal(open(p, 'github-sign-in-dialog'), true);
      assert.equal(p.shown('github-sign-in-failed'), false);
      assert.equal(p.node('github-sign-in-error').textContent, '');
      assert.equal(p.node('github-sign-in-lead').textContent, 'Finishing your sign-in…');
      await follow(p);
      assert.equal(p.reloads, 1, 'the stored sign-in goes on as a Continue here would');
    });

    for (const [what, answer] of [
      ['Not me', p => p.click('github-confirm-not-me')],
      [
        'Continue',
        async p => {
          await afterHold(p);
          await p.click('github-confirm-continue');
        },
      ],
    ])
      it(`Scenario: Given the other tab’s Continue already stored the sign-in, when ${what} is chosen here and nothing waits any more, then this tab follows the stored sign-in instead of an error`, async () => {
        const p = await page({
          first: confirming(),
          table: {
            'POST /api/shared-library/sign-in/confirm': response(
              {
                error:
                  'There is no GitHub sign-in waiting to be confirmed. Start again in Threatlint.',
                code: 'nothing_to_confirm',
              },
              { status: 409 },
            ),
            'GET /api/shared-library': response(GITHUB_MEMBER),
            ...UNPUBLISHED,
          },
        });
        await answer(p);
        assert.equal(open(p, 'github-confirm-dialog'), false);
        assert.equal(open(p, 'github-sign-in-dialog'), false, 'no dialog says it failed');
        assert.equal(p.node('github-sign-in-error').textContent, '');
        assert.equal(p.reloads, 1);
      });

    it('Scenario: Given someone else is signed in and nothing waits any more, when Not me is chosen, then the dialog says nothing was waiting: that sign-in is not the one asked about', async () => {
      const ALICE_GITHUB = { githubId: '1000001', login: 'alice-acme', name: 'Alice' };
      const p = await page({
        first: confirming(ALICE_GITHUB),
        table: {
          'POST /api/shared-library/sign-in/confirm': response(
            {
              error:
                'There is no GitHub sign-in waiting to be confirmed. Start again in Threatlint.',
              code: 'nothing_to_confirm',
            },
            { status: 409 },
          ),
          'GET /api/shared-library': response(GITHUB_MEMBER),
          ...UNPUBLISHED,
        },
      });
      await p.click('github-confirm-not-me');
      assert.equal(
        p.node('github-sign-in-error').textContent,
        'There is no GitHub sign-in waiting to be confirmed. Start again in Threatlint.',
      );
      assert.equal(p.document.activeElement, p.node('github-sign-in-retry'));
      assert.equal(p.reloads, 0);
    });

    it('Scenario: Given a Continue chosen late, when the local server is still finishing it after its deadline, then the page keeps following it and finishes the sign-in, never saying it expired', async () => {
      const p = await page({
        first: signingIn({ link: null, finishing: true, expiresAt: Date.now() - 10_000 }),
        desktop: true,
        table: { 'GET /api/shared-library': response(GITHUB_MEMBER), ...UNPUBLISHED },
      });
      await follow(p);
      assert.ok(p.asked().includes('GET /api/shared-library'), 'it read the status again');
      assert.equal(p.node('github-sign-in-error').textContent, '');
      assert.equal(p.reloads, 1);
    });

    it('Scenario: Given a sign-in being finished, when the local server stops answering, then the page stops 30 seconds after the last read that said it was finishing, and says it expired', async () => {
      let clock = Date.now();
      let reads = 0;
      const p = await page({
        first: signingIn({ link: null, finishing: true, expiresAt: clock - 10_000 }),
        desktop: true,
        now: () => clock,
        table: {
          'GET /api/shared-library': () => {
            reads += 1;
            return unreachable();
          },
        },
      });
      await follow(p);
      clock += 30_000;
      await follow(p);
      assert.equal(reads, 2, 'still following within the 30 seconds and their grace');
      assert.equal(p.node('github-sign-in-error').textContent, '');
      clock += 6_000;
      await follow(p);
      assert.equal(reads, 2, 'nothing more is read');
      assert.equal(p.node('github-sign-in-error').textContent, 'The sign-in expired. Try again.');
    });

    for (const [code, message] of [
      [
        'not_signed_in',
        'Your account can also sign in another way, so the library refuses it. Ask the library owner to remove the other sign-in method.',
      ],
      ['limit', 'The library is not accepting new people today. Try again tomorrow.'],
    ])
      it(`Scenario: Given the confirmation, when Continue is chosen and the project refuses the account (${code}), then the dialog says why, with Try again focused and Continue without signing in offered, and the page does not reload`, async () => {
        const p = await page({
          first: confirming(),
          table: {
            'POST /api/shared-library/sign-in/confirm': response(
              github({ state: 'signed_out', error: { code, message } }),
            ),
          },
        });
        await afterHold(p);
        await p.click('github-confirm-continue');
        assert.equal(open(p, 'github-confirm-dialog'), false);
        assert.equal(open(p, 'github-sign-in-dialog'), true);
        assert.equal(p.shown('github-sign-in-failed'), true);
        assert.equal(p.node('github-sign-in-error').textContent, message);
        assert.equal(p.document.activeElement, p.node('github-sign-in-retry'));
        assert.equal(p.shown('github-sign-in-continue'), true);
        assert.equal(p.reloads, 0);
      });

    it('Scenario: Given the confirmation, when Continue is chosen and the project could not say yet which library it runs, then the page checks the account again; once it finds a 0001 library, Settings asks the consent question', async () => {
      const unknown = github({
        state: 'signed_in',
        schema: null,
        person: OCTOCAT,
        user: null,
        notice: 'Checking your account…',
      });
      const asking = github({
        state: 'signed_in',
        schema: '0001',
        person: OCTOCAT,
        user: OCTOCAT_MEMBER,
        consent: { needed: true, existing: 1 },
      });
      const p = await page({
        first: confirming(),
        table: {
          'POST /api/shared-library/sign-in/confirm': response(unknown),
          'GET /api/shared-library': response(asking),
        },
      });
      await afterHold(p);
      await p.click('github-confirm-continue');
      assert.equal(p.reloads, 0);
      assert.equal(
        p.node('shared-library-status').textContent,
        'Signed in as @octocat. Checking your account…',
      );
      const check = p.timers.filter(timer => timer.ms === 5000);
      assert.equal(check.length, 1, 'the account is checked again');
      await check[0].callback();
      await settle(5);
      assert.equal(p.shown('shared-library-consent'), true);
      assert.equal(
        p.node('shared-library-consent-question').textContent,
        'Signed in as @octocat. Also share your 1 existing report with the team?',
      );
      assert.equal(p.document.activeElement, p.node('shared-library-share-new'));
    });

    it('Scenario: Given the account is being checked after Continue, when the check finds a 0004 project, then the page reloads as after a 0004 Continue', async () => {
      const p = await page({
        first: confirming(),
        table: {
          'POST /api/shared-library/sign-in/confirm': response(
            github({ state: 'signed_in', schema: null, person: OCTOCAT, user: null }),
          ),
          'GET /api/shared-library': response(
            github({
              state: 'signed_in',
              schema: '0004',
              membership: 'none',
              person: OCTOCAT,
              user: null,
            }),
          ),
        },
      });
      await afterHold(p);
      await p.click('github-confirm-continue');
      assert.equal(p.reloads, 0);
      await p.timers.filter(timer => timer.ms === 5000)[0].callback();
      await settle(5);
      assert.equal(p.reloads, 1);
    });

    it('Scenario: Given the texts the page says itself when the local server says nothing, when they are compared with the server’s, then each is the same text', () => {
      const source = publicSource('shared-library.js');
      const said = name => source.match(new RegExp(`const ${name} = '([^']*)';`))?.[1];
      assert.equal(said('EXPIRED'), GITHUB_TEXTS.expired);
      assert.equal(said('NOT_CONFIRMED_IN_TIME'), GITHUB_TEXTS.not_confirmed);
      assert.equal(said('NOT_ME'), GITHUB_TEXTS.not_me);
      assert.equal(said('CHECKING'), SESSION_NOTICES.checking);
      assert.equal(said('CHECKING_ACCOUNT'), SESSION_NOTICES.checkingAccount);
    });
  });

  describe('Rule: every error offers Try again and Continue without signing in', () => {
    const OFF = 'This team library does not offer GitHub sign-in yet. Ask the library owner.';

    it('Scenario: Given a project without GitHub sign-in, when Sign in with GitHub is chosen, then the dialog says so; Try again starts again', async () => {
      let starts = 0;
      const p = await page({
        first: github({ welcome: true }),
        desktop: true,
        table: {
          'POST /api/shared-library/sign-in': () =>
            ++starts === 1
              ? response({ error: OFF, code: 'github_off' }, { status: 409 })
              : response(signingIn()),
        },
      });
      await p.click('welcome-sign-in');
      assert.equal(p.node('github-sign-in-error').textContent, OFF);
      assert.equal(p.document.activeElement, p.node('github-sign-in-retry'));
      assert.equal(p.node('github-sign-in-retry').disabled, false);
      await p.click('github-sign-in-retry');
      assert.equal(starts, 2);
      assert.equal(p.shown('github-sign-in-waiting'), true);
      assert.equal(p.shown('github-sign-in-failed'), false);
      assert.equal(p.document.activeElement, p.node('github-sign-in-cancel'));
    });

    for (const [what, first, start] of [
      ['in a project never welcomed', { welcome: true }, 'welcome-sign-in'],
      [
        'after the library ended a sign-in with an organization open',
        { organizationEnded: true },
        'web-signin',
      ],
    ])
      it(`Scenario: Given an error ${what}, when Continue without signing in is chosen, then the choice is saved and the dialog closes`, async () => {
        const p = await page({
          first: github(first),
          table: {
            'POST /api/shared-library/sign-in': response(
              { error: OFF, code: 'github_off' },
              { status: 409 },
            ),
            'POST /api/shared-library/welcome': response(github()),
          },
        });
        await p.click(start);
        await p.click('github-sign-in-continue');
        assert.deepEqual(p.asked(), [
          'POST /api/shared-library/sign-in',
          'POST /api/shared-library/welcome',
        ]);
        assert.equal(open(p, 'github-sign-in-dialog'), false);
        assert.equal(open(p, 'welcome-dialog'), false);
      });

    it('Scenario: Given an error in a project already welcomed, when Continue without signing in is chosen, then the dialog only closes', async () => {
      const p = await page({
        first: github(),
        table: {
          'POST /api/shared-library/sign-in': unreachable(),
        },
      });
      await p.click('web-signin');
      assert.equal(p.node('github-sign-in-error').textContent, UNREACHABLE);
      await p.click('github-sign-in-continue');
      assert.deepEqual(p.asked(), ['POST /api/shared-library/sign-in']);
      assert.equal(open(p, 'github-sign-in-dialog'), false);
    });

    it('Scenario: Given the browser sign-in failed, when the page reads the status, then the dialog shows the reason', async () => {
      const cancelled = github({
        error: { code: 'cancelled', message: 'Sign-in was cancelled at GitHub.' },
      });
      const p = await page({
        first: github(),
        desktop: true,
        table: signInTable(signingIn(), [cancelled]),
      });
      await p.click('web-signin');
      await follow(p);
      assert.equal(p.node('github-sign-in-error').textContent, 'Sign-in was cancelled at GitHub.');
    });
  });

  describe('Rule: the header shows Sign in, or the GitHub account with Sign out', () => {
    it('Scenario: Given an active 0001 member, when the page loads, then the header names @octocat with the account and project as its tooltip, and Sign out has exactly one listener', async () => {
      const p = await page({
        first: GITHUB_MEMBER,
        table: {
          ...UNPUBLISHED,
          'GET /api/shared-library': response(GITHUB_MEMBER),
          'POST /api/shared-library/sign-out': response(github()),
        },
      });
      assert.equal(p.shown('web-profile'), true);
      assert.equal(p.shown('web-signin'), false);
      assert.equal(p.node('web-profile-name').textContent, '@octocat');
      assert.equal(
        p.node('web-profile-name').title,
        `The Octocat · GitHub account 583231 · Supabase project ${PROJECT}`,
      );
      assert.equal(p.node('web-workspaces').hidden, true);
      assert.equal(p.node('profile-avatar').textContent, 'OC');
      assert.equal(p.node('profile-avatar').getAttribute('aria-label'), '@octocat');
      // The header is shown again at every read of the status; Sign out still signs out once.
      for (let read = 0; read < 3; read++) {
        p.document.dispatchEvent(
          new DetailEvent('threatlint:view', { detail: { view: 'settings' } }),
        );
        await settle(5);
      }
      await p.click('web-signout');
      assert.equal(
        p.asked().filter(asked => asked === 'POST /api/shared-library/sign-out').length,
        1,
      );
      assert.equal(p.reloads, 1);
    });

    it('Scenario: Given an email-code member, when the page loads, then Sign out still has exactly one listener', async () => {
      const p = await page({
        first: MEMBER,
        table: {
          ...UNPUBLISHED,
          'GET /api/shared-library': response(MEMBER),
          'POST /api/shared-library/sign-out': response(status()),
        },
      });
      p.document.dispatchEvent(
        new DetailEvent('threatlint:view', { detail: { view: 'settings' } }),
      );
      await settle(5);
      await p.click('web-signout');
      assert.equal(
        p.asked().filter(asked => asked === 'POST /api/shared-library/sign-out').length,
        1,
      );
    });

    it('Scenario: Given GitHub mode signed out, when Sign in is chosen in the header, then the sign-in starts', async () => {
      const p = await page({ first: github(), desktop: true, table: signInTable(signingIn()) });
      assert.equal(p.shown('web-signin'), true);
      assert.equal(p.shown('web-profile'), false);
      await p.click('web-signin');
      assert.deepEqual(p.asked(), ['POST /api/shared-library/sign-in']);
      assert.equal(open(p, 'github-sign-in-dialog'), true);
    });

    it('Scenario: Given the web portal in GitHub mode, when the page loads, then nothing of the team library shows', async () => {
      const p = await page({
        first: github({ welcome: true }),
        web: true,
        hidden: HIDDEN_IN_MARKUP,
      });
      assert.equal(p.node('welcome-dialog').open, undefined);
      assert.equal(p.shown('web-signin'), false);
    });
  });

  describe('Rule: Settings › Team library says what the library makes of the GitHub account', () => {
    /** A status on a project with organizations; `organization` as organizations.cjs block() gives it. */
    const onOrganizations = (organization, overrides = {}) =>
      github({
        state: 'signed_in',
        schema: '0004',
        membership: 'none',
        person: OCTOCAT,
        user: null,
        ...(organization
          ? {
              organization: {
                state: 'ready',
                screen: null,
                active: null,
                list: [],
                canCreate: true,
                notNow: false,
                lost: null,
                ...organization,
              },
            }
          : {}),
        ...overrides,
      });
    const ACME = { id: 'org_acme', slug: 'acme', name: 'Acme', role: 'analyst' };

    it('Scenario: Given a GitHub sign-in on a 0004 project, when the page loads, then it says where the reports stay, once, with no sync and no membership checks', async () => {
      const p = await page({ first: onOrganizations(null) });
      assert.equal(
        p.node('shared-library-identity').textContent,
        'Signed in as @octocat. You are not using an organization, so your reports stay on this computer.',
      );
      assert.equal(p.shown('shared-library-lead'), false, 'nobody signed in is asked to sign in');
      assert.equal(p.node('shared-library-status').textContent, '', 'not said twice');
      assert.equal(p.node('shared-library-last-sync').textContent, '');
      assert.equal(p.shown('shared-library-sync'), false);
      assert.equal(p.shown('shared-library-account'), true);
      assert.equal(p.timers.length, 0, 'no membership checks');
      assert.equal(p.node('web-profile-name').textContent, '@octocat');
    });

    for (const [what, organization, said] of [
      [
        'no organization and none to create',
        { canCreate: false },
        'You are not in an organization yet. Ask an administrator to add you. Your reports stay on this computer.',
      ],
      [
        '"Not now"',
        { notNow: true, list: [{ ...ACME, accepted: true }] },
        'You are not using an organization, so your reports stay on this computer.',
      ],
      [
        'no organization while GitHub could not be asked',
        { canCreate: false, githubAccess: 'unavailable' },
        'GitHub could not be asked just now whether you are in an organization. To try again, choose Check for invitations in the menu at the top right. Your reports stay on this computer.',
      ],
      [
        'an organization that GitHub opens to them and that is full',
        { canCreate: false, githubRefused: ['full', 'toString'] },
        'An organization is open to you through GitHub, but it has no free place. Ask one of its administrators. Your reports stay on this computer.',
      ],
      [
        'an earlier reason while GitHub could not be asked',
        { canCreate: false, githubAccess: 'unavailable', githubRefused: ['full'] },
        'GitHub could not be asked just now whether you are in an organization. To try again, choose Check for invitations in the menu at the top right. An organization is open to you through GitHub, but it has no free place. Ask one of its administrators. Your reports stay on this computer.',
      ],
      [
        'only a paused membership',
        { canCreate: false, paused: [{ id: ACME.id, name: 'Acme' }] },
        'You are not using an organization, so your reports stay on this computer.',
      ],
      ['no answer of the project yet', { state: 'checking' }, 'Checking your organizations…'],
      ['Acme open', { active: ACME }, 'Results go to Acme. Everyone in Acme sees them.'],
      [
        'an organization where nothing may be started',
        { active: ACME, startRefused: 'You may not start anything in Acme.' },
        'You may not start anything in Acme.',
      ],
      [
        'an organization that cannot be reached',
        { active: ACME, state: 'offline' },
        'Results go to Acme. Everyone in Acme sees them. Acme cannot be reached right now.',
      ],
      [
        'a name with markup',
        { active: { ...ACME, name: '<img onerror>' } },
        'Results go to <img onerror>. Everyone in <img onerror> sees them.',
      ],
    ])
      it(`Scenario: Given ${what}, when the page loads, then Settings says what it means for this computer's reports, as text`, async () => {
        const p = await page({ first: onOrganizations(organization) });
        const line = p.node('shared-library-identity');
        assert.equal(line.textContent, `Signed in as @octocat. ${said}`);
        assert.equal(line.children.length, 0);
      });

    it('Scenario: Given a viewer, whose role the line at the top of the page explains, when Settings shows the Team library, then it does not say it again', async () => {
      const startRefused = 'You are a viewer in Acme: you can look at everything.';
      for (const [state, said] of [
        ['ready', 'Acme is open.'],
        ['offline', 'Acme is open. Acme cannot be reached right now.'],
      ]) {
        const first = onOrganizations({ active: ACME, startRefused, state });
        const p = await page({ first, explanation: startRefused });
        const line = p.node('shared-library-identity').textContent;
        assert.equal(line, `Signed in as @octocat. ${said}`);
      }
    });

    it('Scenario: Given an open organization, when the page loads, then Sync now, the last sync and the unpublished count show only where the person may publish', async () => {
      for (const [what, organization, publishes] of [
        ['an analyst', {}, true],
        ['a viewer', { active: { ...ACME, role: 'viewer' } }, false],
        ['suspended', { list: [{ ...ACME, accepted: true, suspended: true }] }, false],
        ['paused', { active: { ...ACME, paused: true } }, false],
      ]) {
        const p = await page({
          first: onOrganizations(
            { active: ACME, ...organization },
            {
              active: true,
              user: { id: '583231', name: 'The Octocat', email: '' },
              lastSync: MEMBER.lastSync,
            },
          ),
          table: {
            'GET /api/library/reports?mine=1&limit=1': response({
              reports: [],
              unpublished: [{ id: 'r1', title: 'One', reason: 'Too large' }],
            }),
          },
        });
        assert.equal(p.shown('shared-library-sync'), publishes, what);
        assert.equal(p.node('shared-library-last-sync').textContent !== '', publishes, what);
        assert.equal(p.shown('shared-library-unpublished'), publishes, what);
        if (publishes)
          assert.equal(
            p.node('shared-library-unpublished').textContent,
            '1 of your reports is not in Acme’s library. Findings › Report library says why.',
          );
      }
    });

    it('Scenario: Given an open organization, when its deliveries are looked at, then they are said to be done only while nothing waits for it, and Sync now speaks of deliveries, not of sharing', async () => {
      const member = { active: true, user: { id: '583231', name: 'The Octocat', email: '' } };
      const waits = id => [{ id, name: 'X', count: 1, reason: 'offline' }];
      const DONE = 'Everything made here for Acme is delivered.';
      for (const [waiting, said] of [
        [[], DONE],
        [waits('org_beta'), DONE],
        [waits(ACME.id), ''],
      ]) {
        const first = onOrganizations({ active: ACME, waiting }, member);
        const p = await page({
          first,
          table: { 'POST /api/shared-library/sync': response(first) },
        });
        assert.equal(p.node('shared-library-last-sync').textContent, said);
        assert.match(
          p.node('shared-library-privacy').textContent,
          /^Your team’s reports are stored/,
        );
        await p.click('shared-library-sync');
        assert.equal(
          p.node('shared-library-status').textContent,
          'Sync started. Reports that wait are delivered in the background.',
        );
      }
    });

    it('Scenario: Given the GitHub method, when the page loads, then the seam for shared-organizations.js is there and announced once, and with the email code it is not', async () => {
      const first = onOrganizations({ active: ACME });
      const later = onOrganizations({ active: null, notNow: true });
      const p = await page({
        first,
        table: {
          'POST /api/shared-library/organizations/not-now': response(later),
          'POST /api/shared-library/organizations/open': response(
            { error: 'Acme is not one of your organizations.', code: 'not_member' },
            { status: 409 },
          ),
        },
      });
      const seam = p.window.ThreatlintSharedLibrary;
      assert.equal(Object.isFrozen(seam), true);
      assert.deepEqual(Object.keys(seam).toSorted(), [
        'api',
        'closeDialog',
        'githubRefusals',
        'onStatus',
        'openDialog',
        'reload',
        'resultsLine',
        'signIn',
        'signOut',
        'status',
      ]);
      assert.deepEqual(plain(seam.status()), plain(first));
      assert.equal(seam.resultsLine(), 'Results go to Acme. Everyone in Acme sees them.');
      assert.deepEqual(p.announced, ['threatlint:shared-library-ready']);
      const told = [];
      const stop = seam.onStatus(value => told.push(value.organization.notNow));
      await seam.api('/api/shared-library/organizations/not-now', {});
      assert.equal(seam.status().organization.notNow, true, 'an answered status is shown');
      assert.equal(seam.resultsLine(), '');
      assert.match(p.node('shared-library-identity').textContent, /not using an organization/);
      assert.deepEqual(told, [true]);
      await assert.rejects(
        () => seam.api('/api/shared-library/organizations/open', { organization: 'org_acme' }),
        { message: 'Acme is not one of your organizations.', code: 'not_member', status: 409 },
      );
      stop();
      await seam.api('/api/shared-library/organizations/not-now', {});
      assert.deepEqual(told, [true]);
      assert.deepEqual(p.announced, ['threatlint:shared-library-ready']);

      const email = await page({ first: MEMBER });
      assert.equal(email.window.ThreatlintSharedLibrary, undefined);
      assert.deepEqual(email.announced, []);
    });

    it('Scenario: Given a GitHub sign-in whose project is not known yet, when the page loads, then it says the account is being checked', async () => {
      const p = await page({
        first: github({
          state: 'signed_in',
          schema: null,
          person: OCTOCAT,
          user: null,
          notice: 'Checking your account…',
        }),
      });
      assert.equal(
        p.node('shared-library-identity').textContent,
        'Signed in as @octocat (GitHub account 583231). Checking your account…',
      );
      assert.equal(p.node('shared-library-status').textContent, '');
    });

    it('Scenario: Given an active 0001 member, when the page loads, then Settings names the account and the last sync', async () => {
      const p = await page({ first: GITHUB_MEMBER, table: UNPUBLISHED });
      assert.equal(
        p.node('shared-library-identity').textContent,
        'Signed in as @octocat (GitHub account 583231)',
      );
      assert.match(p.node('shared-library-last-sync').textContent, /^Last synced /);
      assert.equal(p.shown('shared-library-sync'), true);
      assert.equal(p.shown('shared-library-github'), false);
    });

    it('Scenario: Given a GitHub account that is not a member of the 0001 library, when the page loads, then the remedy names it', async () => {
      const p = await page({
        first: github({ state: 'not_member', schema: '0001', person: OCTOCAT, user: null }),
      });
      assert.equal(
        p.node('shared-library-remedy').textContent,
        'Signed in as @octocat, but you are not a member of this team library yet. Ask the library owner to add you.',
      );
      assert.equal(p.shown('shared-library-account'), true);
    });
  });
});

describe('Feature: on a store someone else has used, only new reports can be shared', () => {
  const restricted = (overrides = {}) =>
    status({
      state: 'signed_in',
      email: ALICE.email,
      user: ALICE,
      active: false,
      restricted: true,
      // The local server counts no earlier report as the person's on a restricted store.
      consent: { needed: true, existing: 0 },
      ...overrides,
    });

  it('Scenario: Given an email-code member on a restricted store, when the consent question shows, then it offers only Share only new reports and says why', async () => {
    const p = await page({
      first: restricted(),
      table: { 'POST /api/shared-library/consent': response(MEMBER) },
    });
    assert.equal(p.shown('shared-library-consent'), true);
    assert.equal(p.shown('shared-library-consent-choices'), true);
    assert.equal(p.shown('shared-library-share-existing-choice'), false);
    assert.equal(p.node('shared-library-share-new').checked, true);
    assert.equal(p.node('shared-library-consent-question').textContent, RESTRICTED);
    p.node('shared-library-share-existing').checked = true;
    await p.click('shared-library-consent-save');
    const request = p.requests.find(r => r.url === '/api/shared-library/consent');
    assert.deepEqual(request.body, { shareExisting: false });
  });

  it('Scenario: Given a GitHub member on a restricted store, when the consent question shows, then it names the account first', async () => {
    const p = await page({
      first: github({
        state: 'signed_in',
        schema: '0001',
        person: OCTOCAT,
        user: OCTOCAT_MEMBER,
        restricted: true,
        consent: { needed: true, existing: 0 },
      }),
    });
    assert.equal(
      p.node('shared-library-consent-question').textContent,
      `Signed in as @octocat. ${RESTRICTED}`,
    );
    assert.equal(p.shown('shared-library-share-existing-choice'), false);
  });

  it('Scenario: Given an active member on a restricted store, when the page loads, then Share them too is never offered', async () => {
    const p = await page({
      first: { ...MEMBER, restricted: true, unshared: 0 },
      table: UNPUBLISHED,
    });
    assert.equal(p.shown('shared-library-unshared'), false);
  });

  it('Scenario: Given Share them too, when the store became restricted meanwhile, then the refusal shows and the status is read again', async () => {
    const REFUSED =
      'Reports saved on this computer before you signed in stay on this computer, because someone else has used Threatlint here.';
    const p = await page({
      first: { ...MEMBER, unshared: 2 },
      table: {
        ...UNPUBLISHED,
        'POST /api/shared-library/consent': response(
          { error: REFUSED, code: 'earlier_reports_not_yours' },
          { status: 409 },
        ),
        'GET /api/shared-library': response({ ...MEMBER, restricted: true, unshared: 0 }),
      },
    });
    assert.equal(p.shown('shared-library-unshared'), true);
    await p.click('shared-library-share-unshared');
    assert.equal(p.node('shared-library-error').textContent, REFUSED);
    assert.ok(p.asked().includes('GET /api/shared-library'));
    assert.equal(p.shown('shared-library-unshared'), false);
    assert.equal(p.reloads, 0);
  });
});
