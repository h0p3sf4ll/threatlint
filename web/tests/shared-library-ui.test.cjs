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
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');

const IDS = idsFromIndexHtml();
const PROJECT = 'abcdefghijklmnopqrst.supabase.co';
const ALICE = {
  id: '6f1c2d3e-0000-4000-8000-000000000001',
  name: 'Alice',
  email: 'alice@example.com',
};
const LAST_SYNC = Date.parse('2026-12-14T10:05:00.000Z');
const CHECKING = 'Checking your membership of the library…';
const BACKUPS = `Shared reports are stored in the Supabase project ${PROJECT}. Deleted reports may stay in that project and its backups.`;
const PRIVACY = `Shared reports are stored in the Supabase project ${PROJECT}. Deleting one hides it from every member, but that project and its backups may keep it.`;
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
 * function of the request); `web` makes the profile the web portal's.
 */
async function page({ first = status(), table = {}, web = false, ready = Promise.resolve() } = {}) {
  const document = createDocument({ ids: IDS, focusRules: true });
  const requests = [];
  const timers = [];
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
  const profile = { web, shared: first?.active === true, sharedLibrary: first, ready, fetch };
  loadPublicScript('shared-library.js', {
    document,
    window: { ThreatlintProfile: profile },
    fetch: () => assert.fail('the unbound global fetch was used'),
    CustomEvent: DetailEvent,
    location: {
      reload: () => {
        reloads += 1;
      },
    },
    setTimeout: (callback, ms) => timers.push({ callback, ms }),
    clearTimeout() {},
  });
  await settle(5);
  const node = id => document.getElementById(id);
  return {
    document,
    node,
    requests,
    timers,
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

  it('Scenario: Given signed out, when the page loads, then the email and code fields, Send code, Sign in and Continue without signing in show, with the project host and that the project and its backups may keep deleted reports', async () => {
    const p = await page();
    assert.deepEqual(visible(p), ['shared-library-sign-in']);
    assert.equal(p.shown('shared-library-lead'), true);
    assert.equal(p.node('shared-library-privacy').textContent, PRIVACY);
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
  it('Scenario: Given configured and signed out, when the page loads, then the banner names the project host and says deleted reports may stay in that project and its backups', async () => {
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
