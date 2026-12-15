'use strict';

// The desktop's team library on the page (web/public/shared-library.js): Settings › Team library
// in each state of GET /api/shared-library, the first-run banner, the header identity of a member,
// and the sign-in, consent, sync and sign-out steps with the focus each leaves. Every scenario runs
// the real script against the fake DOM, with the local server answered from a table.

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

/** A status answer of GET /api/shared-library (section 6 of the design): signed out by default. */
function status(overrides = {}) {
  return {
    configured: true,
    project: PROJECT,
    state: 'signed_out',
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
  const document = createDocument({ ids: IDS });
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
    submit: async () => {
      node('shared-library-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(5);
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
    assert.match(
      p.node('shared-library-privacy').textContent,
      new RegExp(PROJECT.replace(/\./g, '\\.')),
    );
    assert.match(p.node('shared-library-privacy').textContent, /backups/);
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

  it('Scenario: Given the server refuses the email, when Send code is chosen, then its text shows and the email field takes the focus', async () => {
    const error =
      'alice@example.com has no account in this library. Ask the library owner to add you.';
    const p = await page({
      table: {
        'POST /api/shared-library/code': response({ error, code: 'otp_disabled' }, { status: 400 }),
      },
    });
    p.node('shared-library-email').value = 'alice@example.com';
    await p.click('shared-library-send-code');
    assert.equal(p.node('shared-library-error').textContent, error);
    assert.equal(p.document.activeElement, p.node('shared-library-email'));
    assert.equal(p.node('shared-library-send-code').disabled, false);
  });

  it('Scenario: Given an email and no code, when the form is submitted with Enter, then a code is requested', async () => {
    const p = await page({ table: signIn() });
    p.node('shared-library-email').value = 'alice@example.com';
    await p.submit();
    assert.deepEqual(p.asked(), ['POST /api/shared-library/code']);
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

  it('Scenario: Given a code typed in, when the form is submitted with Enter, then the code is verified', async () => {
    const p = await page({ table: { 'POST /api/shared-library/verify': response(MEMBER) } });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '12345678';
    await p.submit();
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
  });

  it('Scenario: Given an account that is not a member, when the code is verified, then the remedy shows and takes the focus', async () => {
    const p = await page({
      table: {
        'POST /api/shared-library/verify': response(
          status({ state: 'not_member', email: ALICE.email }),
        ),
      },
    });
    p.node('shared-library-email').value = 'alice@example.com';
    p.node('shared-library-code').value = '123456';
    await p.click('shared-library-verify');
    assert.equal(p.reloads, 0);
    assert.deepEqual(visible(p), ['shared-library-remedy', 'shared-library-account']);
    assert.equal(p.document.activeElement, p.node('shared-library-remedy'));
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
    await p.click('shared-library-verify');
    assert.equal(p.node('shared-library-error').textContent, error);
    assert.equal(p.document.activeElement, p.node('shared-library-code'));
    assert.equal(p.reloads, 0);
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

  it('Scenario: Given the consent question, when Also share existing is chosen and the form is submitted, then shareExisting true is posted', async () => {
    const p = await page({
      first: consenting,
      table: { 'POST /api/shared-library/consent': response(MEMBER) },
    });
    p.node('shared-library-share-existing').checked = true;
    await p.submit();
    assert.deepEqual(p.requests[0].body, { shareExisting: true });
    assert.equal(p.reloads, 1);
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
    await p.click('shared-library-sync');
    assert.deepEqual(p.asked(), [
      'GET /api/library/reports?mine=1&limit=1',
      'POST /api/shared-library/sync',
    ]);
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

  it('Scenario: Given sign-out fails, when Sign out is chosen, then the error shows, Sign out keeps the focus and nothing reloads', async () => {
    const p = await page({
      first: status({ state: 'not_member', email: ALICE.email }),
      table: {
        'POST /api/shared-library/sign-out': response(
          { error: 'Could not sign out.' },
          { status: 503 },
        ),
      },
    });
    await p.click('shared-library-sign-out');
    assert.equal(p.node('shared-library-error').textContent, 'Could not sign out.');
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
  it('Scenario: Given configured and signed out, when the page loads, then the banner names the project host', async () => {
    const p = await page();
    assert.equal(p.shown('shared-library-banner'), true);
    assert.equal(
      p.node('shared-library-banner-text').textContent,
      `Sign in to share findings and reports with your team. Shared reports are stored in the Supabase project ${PROJECT}.`,
    );
  });

  for (const [what, first] of [
    ['the banner was dismissed', status({ bannerDismissed: true })],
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
      table: { 'POST /api/shared-library/dismiss': response({ error: 'boom' }, { status: 500 }) },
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

  it('Scenario: Given the header sign-out fails, when Sign out is chosen, then the header says why and Sign out works again', async () => {
    const p = await page({
      first: MEMBER,
      table: {
        'GET /api/library/reports?mine=1&limit=1': response({ unpublished: [] }),
        'POST /api/shared-library/sign-out': response(
          { error: 'Could not sign out.' },
          { status: 503 },
        ),
      },
    });
    await p.click('web-signout');
    assert.equal(p.node('web-profile-error').textContent, 'Could not sign out.');
    assert.equal(p.node('web-signout').disabled, false);
    assert.equal(p.reloads, 0);
  });

  for (const [what, first] of [
    ['signed out', status()],
    ['not a member', status({ state: 'not_member', email: ALICE.email })],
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
