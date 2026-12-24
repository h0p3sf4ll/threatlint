'use strict';
/**
 * The desktop's per-launch secret in a real Chromium, the network stack Electron uses. The desktop
 * window's only credential is the threatlint_launch cookie that main.cjs sets before it loads the
 * window (httpOnly, SameSite=Strict, a session cookie), and launch-secret.js does nothing there. CI
 * does not start Electron (tests/desktop-smoke.cjs, npm run test:desktop, is run by hand), so this
 * proves in CI that Chromium sends that cookie with every kind of request the window makes: page
 * fetches, POSTs, the WebSocket, a download link and window.open. The Workbench requires a sign-in, as
 * the desktop's does: before one the window comes online under its login page and starts nothing. The
 * sign-in is the local Supabase stub's (helpers/supabase-auth-stub.cjs). No model, scanner or network
 * calls.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');
const { browserLaunchOptions } = require('./helpers/browser.cjs');

const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-cookie-browser-'));
process.env.THREATLINT_HOME = path.join(temporary, 'config');
process.env.THREATLINT_STATE_DIR = path.join(temporary, 'unused-default');
process.env.CODEX_HOME = path.join(temporary, 'codex');
for (const key of [
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'AWS_BEARER_TOKEN_BEDROCK',
  'BEDROCK_API_KEY',
])
  delete process.env[key];
const { startSupabaseAuthStub, OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { createWorkbench } = require('../server.js');
const { saveReportFromPage } = require('./helpers/desktop-report.cjs');

const integrations = {
  credentialSources: async () => ({}),
  claudeCodeStatus: async () => ({ installed: false, loggedIn: false }),
  resolveKey: async () => ({ key: '', source: null }),
  fetchImpl: async () => {
    throw new Error('No external requests in the desktop cookie test');
  },
  semgrepVersion: async () => 'fixture',
  semgrepEngineStatus: async () => ({ engine: null, descriptor: 'Synthetic engine status' }),
  threatlintCli: async () => ({
    code: 0,
    stdout: JSON.stringify({ organizations: [] }),
    stderr: '',
  }),
  convertToPdf: async () => {},
};
const MARKDOWN = '# Synthetic desktop download\n\nNo material findings in this fixture.\n';

/** The text of a finished Playwright download. */
async function downloadedText(download) {
  assert.equal(await download.failure(), null);
  return fs.readFileSync(await download.path(), 'utf8');
}

(async () => {
  // As main.cjs makes it: 32 random bytes, given to the Workbench and to the window's cookie only.
  const launchSecret = crypto.randomBytes(32).toString('base64url');
  const stub = await startSupabaseAuthStub(null, { syncMe: '0004' });
  Object.assign(process.env, stub.env);
  const workbench = createWorkbench({
    storageDir: path.join(temporary, 'store'),
    integrations: {
      ...integrations,
      sharedLibrary: { fetchImpl: stub.fetchImpl, openExternal: async () => true },
    },
    launchSecret,
    requireSignIn: true,
    runProvider: async () => {
      throw new Error('The desktop cookie test runs no model');
    },
  });
  await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${workbench.server.address().port}`;
  const browser = await chromium.launch(browserLaunchOptions());
  try {
    const context = await browser.newContext({ acceptDownloads: true });
    // main.cjs: session.defaultSession.cookies.set({ url: origin, path: '/', name, value, httpOnly:
    // true, sameSite: 'strict' }), with no expirationDate.
    await context.addCookies([
      {
        name: 'threatlint_launch',
        value: launchSecret,
        url: origin,
        httpOnly: true,
        sameSite: 'Strict',
      },
    ]);
    // The desktop preload's bridge (desktop/preload.cjs), so the page runs as it does on the desktop.
    await context.addInitScript(() => {
      window.threatlintDesktop = Object.freeze({
        isDesktop: true,
        version: '1.0.0',
        selectRepository: async () => null,
        selectFindings: async () => null,
        onChooseRepository: () => () => {},
      });
    });
    const answers = [];
    context.on('response', response => {
      const { pathname } = new URL(response.url());
      if (pathname.toLowerCase().startsWith('/api')) answers.push([pathname, response.status()]);
    });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(origin);
    // Online needs API reads and the WebSocket, each carrying the cookie.
    await page.locator('#connection-status.online').waitFor();
    assert.equal(await page.locator('.launch-required').count(), 0);
    assert.equal(await page.evaluate(() => document.cookie.includes('threatlint_launch')), false);

    // Nobody is signed in: the login page is up, and the server answers no POST that starts work.
    await page.locator('#desktop-login[open]').waitFor();
    const repository = path.join(temporary, 'repository');
    fs.mkdirSync(repository);
    await assert.rejects(
      saveReportFromPage(page, { repoPath: repository, markdown: MARKDOWN }),
      /POST \/api\/session\/local answered 403/,
    );
    assert.deepEqual(
      answers.filter(([, status]) => status === 403),
      [['/api/session/local', 403]],
      'the page itself was refused nothing',
    );
    // Signed in from the login page, the window loads again without it.
    await page.locator('#desktop-login-sign-in').click();
    await page.locator('#github-sign-in-cancel').waitFor();
    const link = await page.evaluate(async () => {
      const response = await fetch('/api/shared-library');
      return (await response.json()).signIn.link;
    });
    await stub.browse(link, { user: OCTOCAT });
    await page.locator('#github-confirm-dialog[open]').waitFor();
    await Promise.all([
      page.waitForEvent('load'),
      page.locator('#github-confirm-continue').click(),
    ]);
    await page.locator('#connection-status.online').waitFor();
    assert.equal(await page.locator('#desktop-login[open]').count(), 0);
    answers.length = 0;

    // A POST from the page (a workspace, then a report saved over MCP), as the desktop smoke does.
    const report = await saveReportFromPage(page, { repoPath: repository, markdown: MARKDOWN });
    assert.match(report.mdUrl, /^\/api\/report\//);

    // A download link the page clicks (the report reader's ↓ Markdown).
    const [clicked] = await Promise.all([
      page.waitForEvent('download'),
      page.evaluate(url => {
        const link = document.createElement('a');
        link.href = url;
        link.download = '';
        document.body.append(link);
        link.click();
        link.remove();
      }, report.mdUrl),
    ]);
    assert.equal(await downloadedText(clicked), MARKDOWN);
    // window.open of the same report: Chromium opens a window whose request carries the cookie
    // (Electron's setWindowOpenHandler downloads it instead, with the secret as a header). Playwright
    // reports that download on the new window, or on the opener while the new one is not yet ready.
    const opened = new Promise(resolve => {
      page.once('download', resolve);
      context.once('page', popup => popup.once('download', resolve));
    });
    await page.evaluate(url => window.open(url, '_blank'), report.mdUrl);
    assert.equal(await downloadedText(await opened), MARKDOWN);

    const refused = answers.filter(([, status]) => status === 403);
    assert.deepEqual(refused, [], 'no request of the window was refused');
    assert.ok(answers.length > 1, `the window made API requests (${answers.length})`);

    // Any other program on this computer has no cookie: it is refused.
    const bare = await fetch(`${origin}/api/access`);
    assert.equal(bare.status, 403);
    assert.equal((await bare.json()).code, 'launch_secret_required');
    assert.deepEqual(errors, []);
    console.log(
      'PASS: with only the desktop launch cookie, the window comes online on its login page and starts nothing; signed in, it posts, downloads through a link and window.open, and page scripts cannot read it; without it, requests are refused.',
    );
  } finally {
    await browser.close();
    await workbench.close();
    await stub.close();
    fs.rmSync(temporary, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
