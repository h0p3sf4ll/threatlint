'use strict';
/**
 * The GitHub sign-in to the team library in a real Chromium, on the real page, against the local
 * Supabase stub (helpers/supabase-auth-stub.cjs). The stub plays the person's browser at GitHub:
 * stub.browse() takes the one-time start link the page offers, signs in at the stub's /authorize as
 * octocat and arrives at the Workbench's callback, as a browser would. Nothing leaves 127.0.0.1:
 * the page's every other request is aborted, and the Workbench reaches the project only through the
 * stub's fetch.
 *
 *   1. npm start (a browser tab): the welcome dialog; Sign in with GitHub; the waiting dialog with
 *      Open GitHub sign-in; "Continue as @octocat?"; Not me; Continue without signing in, after
 *      which the welcome does not come back.
 *   2. The desktop window (the preload's bridge, a Workbench that requires a sign-in, and no opener
 *      here, so the page shows the start link to copy): the login page, with no way past it; Continue;
 *      the header names @octocat; the offer to create an organization, closed with Escape; the header,
 *      the organization menu, the chooser and the results line with short and long names, from 320 to
 *      1600 pixels wide; Sign out, which brings the login page back over the page as it was, and
 *      signing in again, which goes on with it.
 *   3. The desktop window where the browser opened: "Continue as @octocat?" replaces the waiting
 *      dialog when the page next reads the status. A click aimed at Cancel just as that happens
 *      lands on Not me, and Continue takes no click in its first second, so neither stores the
 *      sign-in. The page's clock is Playwright's here, so that second is held still while it clicks.
 *      Then a browser that came up without the link: 10 seconds on, Open it again shows inside the
 *      dialog (never over Cancel) and opens the link again; once the browser uses it, it goes.
 *   4. An email-code project: its fields are on the login page, and nothing of GitHub shows.
 */
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { browserLaunchOptions } = require('./helpers/browser.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { startSupabaseAuthStub, OCTOCAT, HOST } = require('./helpers/supabase-auth-stub.cjs');

// The stub's project has organizations, but answers none of them: the page says where reports stay.
const NO_ORGANIZATION = /^Signed in as @octocat\. .*[Yy]our reports stay on this computer\.$/;

/** A browser context whose requests reach only this Workbench (anything else is aborted). */
async function localContext(browser, origin, { desktop = false } = {}) {
  const context = await browser.newContext();
  const outside = [];
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    outside.push(url.origin);
    return route.abort();
  });
  if (desktop)
    // The desktop preload's bridge (desktop/preload.cjs), so the page runs as in the window.
    await context.addInitScript(() => {
      window.threatlintDesktop = Object.freeze({
        isDesktop: true,
        version: '1.0.0',
        selectRepository: async () => null,
        selectFindings: async () => null,
        onChooseRepository: () => () => {},
      });
    });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  return { context, page, errors, outside };
}

/** The visible text of a selector, spaces collapsed. */
const textOf = async (page, selector) =>
  (await page.locator(selector).textContent()).replace(/\s+/g, ' ').trim();

/** Waits until the dialog with this id is open (or closed). */
const dialog = (page, id, open = true) =>
  page.waitForFunction(([name, want]) => document.getElementById(name)?.open === want, [id, open], {
    timeout: 15_000,
  });

/**
 * Lays out what shared-organizations.js shows with `name` open, at every width: no two controls of
 * the header overlap, the menu is on screen, and no name pushes anything out of its box.
 */
async function organizationLayout(page, origin, name) {
  const entry = (number, more) => ({
    id: `org_${number}`,
    slug: `org-${number}`,
    role: 'analyst',
    accepted: true,
    ...more,
  });
  const open = entry(1, { name });
  const list = [open, entry(2, { name: 'Beta', accepted: false })];
  const routes = [`${origin}/api/shared-library`, `${origin}/api/shared-library/organizations/*`];
  const answer = async route => {
    const response = await route.fetch({ url: routes[0], method: 'GET', postData: undefined });
    const status = await response.json();
    status.organization = {
      state: 'ready',
      screen: null,
      active: open,
      list,
      canCreate: true,
      notNow: false,
      lost: null,
      waiting: [],
      syncedAt: Date.now(),
    };
    return route.fulfill({ response, json: status });
  };
  for (const url of routes) await page.route(url, answer);
  await page.setViewportSize({ width: 1360, height: 800 });
  // As after an accepted invitation, so that the notice of it is laid out too.
  await page.evaluate(() => sessionStorage.setItem('threatlint.organization-joined', 'org_1'));
  await page.reload();
  await page.locator('#organization-joined').waitFor({ state: 'visible' });
  assert.equal(
    await textOf(page, '#organization-joined-text'),
    `Results go to ${name}. Everyone in ${name} sees them.`,
  );
  for (const width of [
    1600, 1501, 1360, 1280, 1200, 1101, 1100, 1024, 960, 800, 741, 740, 640, 400, 320,
  ]) {
    await page.setViewportSize({ width, height: 800 });
    await page.locator('#organization-menu-button').click();
    const wrong = await page.evaluate(() => {
      const box = node => node.getBoundingClientRect();
      const node = id => document.getElementById(id);
      const found = [];
      const controls = [
        ...document.querySelectorAll('.topbar-actions button, .web-profile-name, .topbar .avatar'),
      ].filter(item => !node('organization-menu').contains(item) && item.getClientRects().length);
      for (const [at, one] of controls.entries())
        for (const two of controls.slice(at + 1)) {
          const [a, b] = [box(one), box(two)];
          if (
            Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 &&
            Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1
          )
            found.push(`${one.id || one.className} over ${two.id || two.className}`);
        }
      const menu = node('organization-menu');
      if (box(menu).left < 0 || box(menu).right > innerWidth) found.push('menu off screen');
      if (menu.scrollWidth > menu.clientWidth) found.push('menu wider than its box');
      const banner = node('organization-joined');
      if (banner.scrollWidth > banner.clientWidth) found.push('notice wider than its box');
      return found;
    });
    assert.deepEqual(wrong, [], `${name.slice(0, 20)} at ${width}`);
    await page.keyboard.press('Escape');
  }
  // The chooser, from the invitation of the list.
  await page.setViewportSize({ width: 1360, height: 800 });
  await page.locator('#organization-menu-button').click();
  await page.locator('#organization-menu button', { hasText: 'Beta' }).click();
  await page.locator('#organization-invitation-others').click();
  const [frame, ...notes] = await page.evaluate(() =>
    [
      document.getElementById('organization-dialog'),
      ...document.querySelectorAll('.organization-choice-note'),
    ].map(item => item.getBoundingClientRect().right),
  );
  assert.equal(notes.length, 2);
  assert.ok(Math.max(...notes) < frame, `the roles are inside the dialog: ${notes} < ${frame}`);
  assert.equal(
    await page.evaluate(() =>
      [...document.querySelectorAll('.organization-choice-name')].every(
        item => item.scrollWidth <= item.clientWidth,
      ),
    ),
    true,
    'no name runs over its role',
  );
  await page.keyboard.press('Escape');
  for (const url of routes) await page.unroute(url, answer);
}

(async () => {
  const stub = await startSupabaseAuthStub(null, { syncMe: '0004' });
  // Whether the desktop's opener opened the browser: not in steps 1 and 2, as when it could not.
  let opens = false;
  // The start links it was asked to open.
  const opened = [];
  const opener = async link => {
    opened.push(link);
    return opens;
  };
  const github = {
    env: { ...stub.env, THREATLINT_PROFILE_WORKER: undefined },
    integrations: { sharedLibrary: { fetchImpl: stub.fetchImpl, openExternal: opener } },
  };
  let harness = await startWorkbench(null, github);
  let origin = harness.base;
  // Started once the GitHub one is closed: each Workbench sets its own environment while it runs.
  let email = null;
  const browser = await chromium.launch(browserLaunchOptions());
  try {
    // 1. npm start: welcome, the waiting dialog's link, the confirmation, Not me.
    {
      const { context, page, errors, outside } = await localContext(browser, origin);
      await page.goto(origin);
      await dialog(page, 'welcome-dialog');
      assert.equal(
        await textOf(page, '#welcome-footnote'),
        `Signing in opens GitHub in your browser. Your team’s reports are stored in the Supabase project ${HOST}.`,
      );
      assert.equal(await page.locator('#shared-library-banner').isVisible(), false);
      await page.locator('#welcome-sign-in').click();
      await dialog(page, 'github-sign-in-dialog');
      await page.locator('#github-sign-in-open').waitFor({ state: 'visible' });
      assert.equal(
        await textOf(page, '#github-sign-in-lead'),
        'Finish signing in with GitHub in your browser…',
      );
      const link = await page.locator('#github-sign-in-open').getAttribute('href');
      assert.match(link, /^http:\/\/127\.0\.0\.1:\d+\/auth\/github\/start\/[A-Za-z0-9_-]{22}$/);
      assert.equal(await page.locator('#github-sign-in-open').getAttribute('target'), '_blank');
      const browsed = await stub.browse(link, { user: OCTOCAT });
      assert.equal(browsed.callback?.status, 200, 'the callback page answered');

      await dialog(page, 'github-confirm-dialog');
      assert.equal(await textOf(page, '#github-confirm-title'), 'Continue as @octocat?');
      assert.equal(
        await textOf(page, '#github-confirm-body'),
        'GitHub signed you in as The Octocat (@octocat, GitHub account 583231). Continue only if this is your GitHub account.',
      );
      assert.equal(
        await page.evaluate(() => document.activeElement?.id),
        'github-confirm-not-me',
        'Not me has the focus',
      );
      await page.locator('#github-confirm-not-me').click();
      await page.locator('#github-sign-in-failed').waitFor({ state: 'visible' });
      assert.equal(
        await textOf(page, '#github-sign-in-error'),
        'Sign-in cancelled. Nothing was saved.',
      );
      await page.locator('#github-sign-in-continue').click();
      await dialog(page, 'github-sign-in-dialog', false);
      const answered = await harness.api('/api/shared-library');
      assert.equal(answered.body.welcome, false, 'Continue without signing in was saved');
      assert.equal(answered.body.person, null, 'nothing was stored');
      await page.reload();
      await page.locator('#web-signin').waitFor({ state: 'visible' });
      assert.equal(
        await page.evaluate(() => document.getElementById('welcome-dialog').open),
        false,
      );
      assert.deepEqual(errors, []);
      assert.deepEqual(outside, []);
      await context.close();
    }

    // The desktop's Workbench requires a sign-in; npm start's, above, does not.
    await harness.close();
    harness = await startWorkbench(null, { ...github, requireSignIn: true });
    origin = harness.base;

    // 2. The desktop window: the login page, the start link to copy, Continue, the header, Sign out.
    {
      const { context, page, errors, outside } = await localContext(browser, origin, {
        desktop: true,
      });
      await page.goto(origin);
      await dialog(page, 'desktop-login');
      // It fills the window, nothing under it can be used, and Escape does not close it.
      assert.deepEqual(
        await page.evaluate(() => {
          const box = document.getElementById('desktop-login').getBoundingClientRect();
          const covers = [box.left, box.top, box.right - innerWidth, box.bottom - innerHeight];
          return [covers.every(gap => Math.abs(gap) < 1), document.activeElement?.id];
        }),
        [true, 'desktop-login-sign-in'],
      );
      for (let press = 0; press < 3; press++) await page.keyboard.press('Escape');
      await dialog(page, 'desktop-login');
      for (const [width, height] of [
        [1500, 980],
        [940, 680],
      ]) {
        await page.setViewportSize({ width, height });
        assert.equal(
          await page.evaluate(() => {
            const page = document.getElementById('desktop-login');
            const last = document.getElementById('desktop-login-footnote').getBoundingClientRect();
            return page.scrollWidth <= page.clientWidth && last.bottom <= innerHeight;
          }),
          true,
          `the login page fits ${width} by ${height}`,
        );
      }
      await page.locator('#desktop-login-sign-in').click();
      await dialog(page, 'github-sign-in-dialog');
      // No opener in this Workbench, as when Electron could not open the browser.
      const field = page.locator('#github-sign-in-link');
      await field.waitFor({ state: 'visible' });
      assert.equal(await page.locator('#github-sign-in-open').isVisible(), false);
      assert.equal(await field.getAttribute('readonly'), '');
      const link = await field.inputValue();
      const selected = await page.evaluate(() => {
        const input = document.getElementById('github-sign-in-link');
        return document.activeElement === input && input.selectionEnd - input.selectionStart;
      });
      assert.equal(selected, link.length, 'the link is focused and selected');
      await stub.browse(link, { user: OCTOCAT });
      await dialog(page, 'github-confirm-dialog');
      await Promise.all([
        page.waitForEvent('load'),
        page.locator('#github-confirm-continue').click(),
      ]);
      await page.locator('#web-profile').waitFor({ state: 'visible' });
      assert.equal(await textOf(page, '#web-profile-name'), '@octocat');
      assert.equal(
        await page.locator('#web-profile-name').getAttribute('title'),
        `The Octocat · GitHub account 583231 · Supabase project ${HOST}`,
      );
      assert.equal(await page.locator('#web-signin').isVisible(), false);
      assert.match(await page.locator('#shared-library-identity').textContent(), NO_ORGANIZATION);
      assert.equal(await textOf(page, '#organization-menu-button'), 'No organization ▾');
      // No organization yet: the page offers to create one, and Escape leaves that for later.
      await dialog(page, 'organization-dialog');
      assert.equal(await textOf(page, '#organization-title'), 'Create your organization');
      await page.keyboard.press('Escape');
      await dialog(page, 'organization-dialog', false);
      for (const name of [
        'Acme',
        'Acme Security Team',
        'Acme Research and Development Platform Security Engineering Group of the North',
        'Acme'.repeat(20),
      ]) {
        await organizationLayout(page, origin, name);
      }
      await page.setViewportSize({ width: 1280, height: 720 });
      await page.reload();
      await dialog(page, 'organization-dialog');
      await page.keyboard.press('Escape');
      // Signed out, the login page is back over the page, which has not loaded again.
      await page.evaluate(() => {
        window.sameLoad = true;
      });
      await page.locator('#web-signout').click();
      await dialog(page, 'desktop-login');
      assert.equal(await textOf(page, '#desktop-login-status'), 'You are signed out.');
      assert.equal(await page.locator('#web-profile').isVisible(), false);
      assert.equal((await harness.api('/api/shared-library')).body.person, null);
      assert.equal(
        (await harness.api('/api/session/local', { repoPath: __dirname })).body.code,
        'sign_in_required',
      );
      // The same person goes on where they were.
      await page.locator('#desktop-login-sign-in').click();
      await dialog(page, 'github-sign-in-dialog');
      await stub.browse((await harness.api('/api/shared-library')).body.signIn.link, {
        user: OCTOCAT,
      });
      await dialog(page, 'github-confirm-dialog');
      await page.locator('#github-confirm-continue').click();
      await dialog(page, 'desktop-login', false);
      assert.equal(await page.evaluate(() => window.sameLoad), true);
      assert.equal((await harness.api('/api/shared-library/sign-out', {})).status, 200);
      assert.deepEqual(errors, []);
      assert.deepEqual(outside, []);
      await context.close();
    }

    // 3. The desktop window where the browser opened: the confirmation as it replaces the waiting
    //    dialog.
    opens = true;
    {
      const { context, page, errors, outside } = await localContext(browser, origin, {
        desktop: true,
      });
      await context.clock.install();
      const startLink = async () => (await harness.api('/api/shared-library')).body.signIn.link;
      /** The page's clock stops; time moves on only by ms at a time, as the step says. */
      const holdStill = async () =>
        page.clock.pauseAt((await page.evaluate(() => Date.now())) + 100);
      /** The page's next read of the status (every 1.5 s), with its clock still stopped. */
      const nextRead = () => page.clock.runFor(1500);
      const centre = async selector => {
        const box = await page.locator(selector).boundingBox();
        return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
      };
      const hit = point => page.evaluate(({ x, y }) => document.elementFromPoint(x, y)?.id, point);
      await page.goto(origin);
      await page.locator('#desktop-login-sign-in').click();
      await dialog(page, 'github-sign-in-dialog');
      await page.locator('#github-sign-in-cancel').waitFor({ state: 'visible' });
      assert.equal(
        await page.locator('#github-sign-in-link').isVisible(),
        false,
        'nothing to copy',
      );
      const cancel = await centre('#github-sign-in-cancel');
      await holdStill();
      await stub.browse(await startLink(), { user: OCTOCAT });
      await nextRead();
      await dialog(page, 'github-confirm-dialog');
      // The click the person aimed at Cancel lands on Not me.
      assert.equal(await hit(cancel), 'github-confirm-not-me');
      await page.mouse.click(cancel.x, cancel.y);
      await page.locator('#github-sign-in-failed').waitFor({ state: 'visible' });
      assert.equal(
        await textOf(page, '#github-sign-in-error'),
        'Sign-in cancelled. Nothing was saved.',
      );
      let now = (await harness.api('/api/shared-library')).body;
      assert.equal(now.person, null, 'nothing was stored');
      assert.notEqual(now.state, 'signed_in');

      // Try again: within the confirmation's first second, Continue takes no click.
      await page.locator('#github-sign-in-retry').click();
      await page.locator('#github-sign-in-cancel').waitFor({ state: 'visible' });
      await stub.browse(await startLink(), { user: OCTOCAT });
      await nextRead();
      await dialog(page, 'github-confirm-dialog');
      const go = await centre('#github-confirm-continue');
      assert.equal(await hit(go), 'github-confirm-continue');
      assert.equal(await page.locator('#github-confirm-continue').isDisabled(), true);
      await page.mouse.click(go.x, go.y);
      now = (await harness.api('/api/shared-library')).body;
      assert.equal(now.state, 'confirming', 'still waiting for an answer');
      assert.equal(now.person, null, 'nothing was stored');
      assert.equal(
        await page.evaluate(() => document.getElementById('github-confirm-dialog').open),
        true,
      );
      await page.clock.runFor(1000);
      assert.equal(await page.locator('#github-confirm-continue').isEnabled(), true);
      await page.locator('#github-confirm-not-me').click();
      await page.locator('#github-sign-in-failed').waitFor({ state: 'visible' });
      await page.locator('#github-sign-in-continue').click();
      await dialog(page, 'github-sign-in-dialog', false);
      now = (await harness.api('/api/shared-library')).body;
      assert.equal(now.person, null);
      // Close goes back to the login page: there is no way past it.
      await dialog(page, 'desktop-login');
      assert.equal(await page.evaluate(() => document.activeElement?.id), 'desktop-login-sign-in');

      // A browser that came up without the link: Open it again, 10 seconds on, inside the dialog.
      await page.locator('#desktop-login-sign-in').click();
      await page.locator('#github-sign-in-cancel').waitFor({ state: 'visible' });
      assert.equal(await page.locator('#github-sign-in-reopen').isVisible(), false, 'not at once');
      const link = await startLink();
      const asked = opened.length;
      await page.clock.runFor(9_000);
      assert.equal(await page.locator('#github-sign-in-reopen').isVisible(), false);
      await page.clock.runFor(1_500);
      await page.locator('#github-sign-in-reopen').waitFor({ state: 'visible' });
      const inside = await page.evaluate(() => {
        const box = id => document.getElementById(id).getBoundingClientRect();
        const [frame, again, cancel] = [
          'github-sign-in-dialog',
          'github-sign-in-reopen',
          'github-sign-in-cancel',
        ].map(box);
        return (
          again.left >= frame.left &&
          again.right <= frame.right &&
          again.bottom <= cancel.top &&
          document.activeElement?.id === 'github-sign-in-cancel'
        );
      });
      assert.equal(inside, true, 'inside the dialog, above Cancel, which keeps the focus');
      const where = async () => page.locator('#github-sign-in-reopen').boundingBox();
      const before = await where();
      await page.locator('#github-sign-in-reopen').click();
      await page
        .locator('#github-sign-in-again-note')
        .filter({ hasText: 'Sent to your browser again.' })
        .waitFor();
      assert.deepEqual(opened.slice(asked), [link], 'the same start link, once more');
      const after = await where();
      assert.ok(
        Math.abs(after.x - before.x) < 1 && Math.abs(after.y - before.y) < 1,
        `Open it again stays where it was clicked: ${JSON.stringify({ before, after })}`,
      );
      await stub.browse(link, { user: OCTOCAT });
      await nextRead();
      await dialog(page, 'github-confirm-dialog');
      await page.locator('#github-confirm-not-me').click();
      await page.locator('#github-sign-in-failed').waitFor({ state: 'visible' });
      await page.locator('#github-sign-in-continue').click();
      await dialog(page, 'github-sign-in-dialog', false);
      assert.equal((await harness.api('/api/shared-library')).body.person, null);
      assert.deepEqual(errors, []);
      assert.deepEqual(outside, []);
      await context.close();
    }

    // 4. An email-code project: its fields are on the login page, and nothing of GitHub shows.
    await harness.close();
    email = await startWorkbench(null, {
      env: {
        ...stub.env,
        THREATLINT_SUPABASE_SIGN_IN: undefined,
        THREATLINT_PROFILE_WORKER: undefined,
      },
      integrations: { sharedLibrary: { fetchImpl: stub.fetchImpl } },
      requireSignIn: true,
    });
    {
      const { context, page, errors } = await localContext(browser, email.base, { desktop: true });
      await page.goto(email.base);
      await page.locator('#connection-status.online').waitFor();
      await dialog(page, 'desktop-login');
      await page.locator('#desktop-login #shared-library-email:focus').waitFor();
      assert.equal(await page.locator('#desktop-login-sign-in').isVisible(), false);
      assert.equal(await page.locator('#shared-library-skip').isVisible(), false);
      // Enter sends the code, and what comes of it is said on the login page.
      await page.keyboard.press('Enter');
      assert.equal(
        await textOf(page, '#desktop-login-error'),
        'Enter the work email address the library owner added.',
      );
      assert.equal(
        await page.evaluate(() => {
          const page = document.getElementById('desktop-login');
          return page.scrollWidth <= page.clientWidth;
        }),
        true,
        'the fields fit the window',
      );
      assert.equal(
        await page.evaluate(() => document.getElementById('welcome-dialog').open),
        false,
      );
      assert.equal(await page.locator('#web-signin').isVisible(), false);
      assert.deepEqual(errors, []);
      await context.close();
    }
    console.log(
      'PASS: GitHub sign-in in a real browser: the welcome, the desktop login page, the waiting dialog and its start link, "Continue as @octocat?" with Not me and Continue, a click aimed at Cancel landing on Not me, Continue held in its first second, Open it again for a browser that came up without the link, the header and Sign out; an email-code project has its fields on the login page.',
    );
  } finally {
    await browser.close();
    await harness.close();
    await email?.close();
    await stub.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
