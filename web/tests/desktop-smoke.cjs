'use strict';
/**
 * Optional real-runtime smoke test. Uses installed Electron; no paid model calls.
 *
 * The app requires a sign-in, so it starts first with nobody signed in, on its login page, and then
 * with a stored email sign-in to a library that cannot be reached (.invalid never resolves), as a
 * member who starts it offline.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { _electron: electron } = require('playwright');
const { SKILL_MAP } = require('../lib/agents.cjs');
const { saveReportFromPage } = require('./helpers/desktop-report.cjs');

const LIBRARY = 'library.invalid';
/** <userData>/workbench/shared-library.json with a member signed in (lib/shared-library/session.cjs). */
function storeSignIn(userData) {
  fs.writeFileSync(
    path.join(userData, 'workbench', 'shared-library.json'),
    JSON.stringify({
      version: 2,
      project: LIBRARY,
      session: {
        protection: 'file',
        email: 'sam@example.com',
        userId: '11111111-1111-4111-8111-111111111111',
        refreshToken: 'synthetic-refresh-token',
        accessToken: 'synthetic-access-token',
        expiresAt: Date.now() + 24 * 60 * 60 * 1000,
        member: { name: 'Sam', email: 'sam@example.com' },
      },
    }),
  );
}

// Electron needs a display. Linux CI and SSH sessions have none unless run under xvfb-run.
const headlessLinux =
  process.platform === 'linux' && !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY;
if (headlessLinux)
  console.log('SKIP: desktop smoke test needs a display on Linux (run it with xvfb-run).');
else
  (async () => {
    const userData = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-test-'));
    const env = {
      ...process.env,
      THREATLINT_HOME: path.join(userData, 'config'),
      CODEX_HOME: path.join(userData, 'codex'),
      GH_CONFIG_DIR: path.join(userData, 'gh'),
      CLAUDE_CONFIG_DIR: path.join(userData, 'claude'),
      AWS_CONFIG_FILE: path.join(userData, 'aws-config'),
      AWS_SHARED_CREDENTIALS_FILE: path.join(userData, 'aws-credentials'),
      // Before the project that a release under test carries (org-config.cjs).
      THREATLINT_SUPABASE_URL: `https://${LIBRARY}`,
      THREATLINT_SUPABASE_ALLOWED_HOSTS: LIBRARY,
      THREATLINT_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_example',
      THREATLINT_SUPABASE_SIGN_IN: 'email',
    };
    for (const key of Object.keys(env)) {
      if (
        /^(?:THREATLINT_GITHUB_APP_|THREATLINT_ADO_|THREATLINT_SNOW_)/.test(key) ||
        /^(?:ELECTRON_RUN_AS_NODE|OPENAI_API_KEY|ANTHROPIC_API_KEY|BEDROCK_API_KEY|AWS_BEARER_TOKEN_BEDROCK|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|GH_TOKEN|GITHUB_TOKEN|GH_ENTERPRISE_TOKEN|GITHUB_ENTERPRISE_TOKEN|SEMGREP_APP_TOKEN)$/.test(
          key,
        )
      )
        delete env[key];
    }
    const executablePath = process.env.THREATLINT_DESKTOP_EXECUTABLE || require('electron');
    const args = [`--user-data-dir=${userData}`];
    if (!process.env.THREATLINT_DESKTOP_EXECUTABLE) args.unshift(path.resolve(__dirname, '..'));
    let application, reservedPort;
    const errors = [];
    /** The downloads the main process has finished (see will-download below), once `count` have. */
    async function finishedDownloads(count) {
      for (const deadline = Date.now() + 30_000; Date.now() < deadline;) {
        const finished = await application.evaluate(() =>
          globalThis.threatlintSmokeDownloads.filter(entry => entry.state !== null),
        );
        if (finished.length >= count) return finished;
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      throw new Error(`${count} downloads did not finish`);
    }
    async function launchWorkbench() {
      application = await electron.launch({ executablePath, args, env });
      assert.equal(
        fs.realpathSync(await application.evaluate(({ app }) => app.getPath('userData'))),
        fs.realpathSync(userData),
        'the test must use its isolated application profile',
      );
      // The first window is the launch splash; the workbench uses the local runner.
      let page;
      for (
        const deadline = Date.now() + 60_000;
        !page && Date.now() < deadline;
        await new Promise(resolve => setTimeout(resolve, 100))
      ) {
        page = application.windows().find(win => win.url().startsWith('http://127.0.0.1:'));
      }
      assert.ok(page, 'Workbench window did not open');
      page.on('pageerror', error => errors.push(error.message));
      await page.waitForSelector('#connection-status.online');
      if (process.env.THREATLINT_DESKTOP_EXECUTABLE) {
        assert.equal(
          await application.evaluate(
            ({ app }) => !app.isPackaged || process.env.PYTHONDONTWRITEBYTECODE === '1',
          ),
          true,
          'bundled Python must not write bytecode into signed resources',
        );
      }
      return page;
    }
    try {
      let page = await launchWorkbench();
      // Nobody is signed in: the login page, with the email field ready, and no way past it.
      await page.locator('#desktop-login[open]').waitFor();
      await page.locator('#desktop-login #shared-library-email:focus').waitFor();
      for (let press = 0; press < 3; press++) await page.keyboard.press('Escape');
      await page.locator('#desktop-login[open]').waitFor();
      assert.equal(await page.locator('#desktop-login #shared-library-skip').isVisible(), false);
      // The local server starts no work either.
      assert.deepEqual(
        await page.evaluate(async folder => {
          const response = await fetch('/api/session/local', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ repoPath: folder }),
          });
          return [response.status, (await response.json()).code];
        }, userData),
        [403, 'sign_in_required'],
      );
      await application.close();
      application = null;
      storeSignIn(userData);
      page = await launchWorkbench();
      assert.equal(await page.locator('#desktop-login[open]').count(), 0, 'signed in, offline');
      assert.equal(await page.locator('.agent-card').count(), Object.keys(SKILL_MAP).length);
      assert.equal(
        await page.locator('.skill-card').count(),
        new Set(Object.values(SKILL_MAP).flat()).size,
      );
      assert.equal(await page.evaluate(() => window.threatlintDesktop?.isDesktop), true);
      assert.equal(await page.evaluate(() => typeof require), 'undefined');
      await page.locator('[data-view=specialistreviews]').click();
      await page.locator('#specialistreviews-data-tab').click();
      await page.locator('[data-agent-id=appsec-ai-security-reviewer] button').click();
      assert.equal(await page.locator('#pipeline-list > *').count(), 1);
      assert.match(await page.locator('#pipeline-list').innerText(), /AI.*security/);
      await page.locator('#preview-example').click();
      await page.locator('#report-dialog[open]').waitFor();
      await page.locator('#report-tab-findings').click();
      assert.equal(await page.locator('.finding-card').count(), 2);
      const isolation = await application.evaluate(({ BrowserWindow }) => {
        const settings = BrowserWindow.getAllWindows()
          .find(win => win.webContents.getURL().startsWith('http://127.0.0.1:'))
          .webContents.getLastWebPreferences();
        return {
          sandbox: settings.sandbox,
          contextIsolation: settings.contextIsolation,
          nodeIntegration: settings.nodeIntegration,
        };
      });
      assert.deepEqual(isolation, {
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
      });
      // The per-launch secret (lib/launch-secret.cjs): the window was online above, so its fetches and
      // the WebSocket carried the cookie. It is a session cookie that page scripts cannot read, and a
      // request without it, from any other program on this computer, is refused.
      const workbenchOrigin = new URL(page.url()).origin;
      const launchCookies = await application.evaluate(
        ({ session }, url) =>
          session.defaultSession.cookies.get({ url, name: 'threatlint_launch' }),
        workbenchOrigin,
      );
      assert.equal(launchCookies.length, 1, 'the window has one launch cookie');
      assert.deepEqual(
        {
          httpOnly: launchCookies[0].httpOnly,
          sameSite: launchCookies[0].sameSite,
          session: launchCookies[0].session,
        },
        { httpOnly: true, sameSite: 'strict', session: true },
      );
      assert.equal(await page.evaluate(() => document.cookie.includes('threatlint_launch')), false);
      const withoutSecret = await fetch(`${workbenchOrigin}/api/access`);
      assert.equal(withoutSecret.status, 403);
      assert.equal((await withoutSecret.json()).code, 'launch_secret_required');
      // Downloads carry it too. A download link the page clicks sends the window's cookie; window.open
      // of a report reaches setWindowOpenHandler, whose downloadURL (a download no page starts) sends
      // the secret as a header. Each must save the report itself, not a refusal. The report is saved
      // by the page (helpers/desktop-report.cjs, which the CI smoke
      // desktop-launch-cookie-browser-smoke.cjs runs in Chromium): its POSTs carry the cookie as well.
      const repository = path.join(userData, 'repository');
      fs.mkdirSync(repository);
      const markdown = '# Synthetic desktop download\n\nNo material findings in this fixture.\n';
      const report = await saveReportFromPage(page, { repoPath: repository, markdown });
      const downloads = path.join(userData, 'downloads');
      fs.mkdirSync(downloads);
      await application.evaluate(({ session }, folder) => {
        const { join } = process.mainModule.require('node:path');
        const saved = (globalThis.threatlintSmokeDownloads = []);
        // A save path set here means no save dialog opens.
        session.defaultSession.on('will-download', (_event, item) => {
          const file = join(folder, `${saved.length + 1}.md`);
          const entry = { url: item.getURL(), file, state: null };
          saved.push(entry);
          item.setSavePath(entry.file);
          item.once('done', (_done, state) => {
            entry.state = state;
          });
        });
      }, downloads);
      await page.evaluate(url => {
        const link = document.createElement('a');
        link.href = url;
        link.download = '';
        document.body.append(link);
        link.click();
        link.remove();
      }, report.mdUrl);
      await finishedDownloads(1);
      await page.evaluate(url => window.open(url, '_blank'), report.mdUrl);
      const finished = await finishedDownloads(2);
      const reportUrl = `${workbenchOrigin}${report.mdUrl}`;
      assert.deepEqual(
        finished.map(entry => [entry.url, entry.state]),
        [
          [reportUrl, 'completed'],
          [reportUrl, 'completed'],
        ],
      );
      for (const entry of finished) assert.equal(fs.readFileSync(entry.file, 'utf8'), markdown);
      // The Anthropic and MCP SDKs load on first use, so a clean launch no longer proves they ship. Resolve them
      // from the app's own folder (app.asar when packaged) without loading them. The main module's filename is
      // the bare word "electron" in the main process, so the app path is the anchor.
      const unresolved = await application.evaluate(({ app }) => {
        const load = process.mainModule.require.bind(process.mainModule);
        const anchor = load('node:path').join(app.getAppPath(), 'package.json');
        const { resolve } = load('node:module').createRequire(anchor);
        return [
          '@anthropic-ai/sdk',
          '@modelcontextprotocol/sdk/server/mcp.js',
          '@modelcontextprotocol/sdk/server/streamableHttp.js',
          'zod',
        ].filter(specifier => {
          try {
            resolve(specifier);
            return false;
          } catch {
            return true;
          }
        });
      });
      assert.deepEqual(unresolved, [], 'the lazily loaded SDKs must resolve in the desktop build');
      await page.keyboard.press('Escape');
      await page.locator('#settings-button').click();
      await page.locator('input[name=provider][value=codex]').check();
      if (!(await page.locator('#model-id').isVisible()))
        await page.locator('.model-manual summary').click();
      await page.locator('#model-id').fill('fixture-desktop-model');
      await page.locator('#codex-daybreak').check();
      const saved = page.waitForResponse(
        response =>
          response.url().endsWith('/api/model-preferences') &&
          response.request().method() === 'PUT',
      );
      await page.locator('#settings-form button[type=submit]').click();
      assert.equal((await saved).status(), 200);
      await page.waitForFunction(() =>
        document.getElementById('toast').textContent.includes('saved for the next launch'),
      );
      const previousOrigin = new URL(page.url()).origin;
      const previousPort = Number(new URL(previousOrigin).port);
      // Commit the cookie store now (Chromium batches its writes for up to 30 seconds), so a launch
      // cookie that did reach the store is on disk for the check after the quit.
      await application.evaluate(({ session }) => session.defaultSession.cookies.flushStore());
      await application.close();
      application = null;
      // The launch cookie is a session cookie, so Chromium never writes it to the profile: after the
      // quit, none of the cookie store's files (at the top of the profile or under Network/, as the
      // Chromium version keeps them) holds a threatlint_launch row. Chromium creates the store when
      // it loads, so a profile without one means the store moved and this check would see nothing.
      const cookieFiles = ['Cookies', path.join('Network', 'Cookies')]
        .flatMap(store =>
          ['', '-journal', '-wal'].map(suffix => path.join(userData, store + suffix)),
        )
        .filter(file => fs.existsSync(file));
      assert.ok(
        cookieFiles.some(file => path.basename(file) === 'Cookies'),
        'the profile must have a cookie store (Cookies or Network/Cookies) to check',
      );
      for (const file of cookieFiles)
        assert.equal(
          fs.readFileSync(file).includes('threatlint_launch'),
          false,
          `${path.relative(userData, file)} must not hold the launch cookie after the quit`,
        );
      console.log(
        `Cookie store after the quit: ${cookieFiles.map(file => path.relative(userData, file)).join(', ')}; no threatlint_launch row.`,
      );
      // Reserve the old port so relaunch must use another localStorage origin.
      reservedPort = http.createServer();
      await new Promise((resolve, reject) => {
        reservedPort.once('error', reject);
        reservedPort.listen(previousPort, '127.0.0.1', resolve);
      });
      page = await launchWorkbench();
      assert.notEqual(new URL(page.url()).origin, previousOrigin);
      await page.locator('#settings-button').click();
      assert.equal(await page.locator('input[name=provider][value=codex]').isChecked(), true);
      assert.equal(await page.locator('#model-id').inputValue(), 'fixture-desktop-model');
      assert.equal(await page.locator('#codex-daybreak').isChecked(), true);
      assert.equal(await page.locator('#cloud-consent').count(), 0);
      assert.equal(await page.locator('#api-key').inputValue(), '');
      assert.deepEqual(errors, []);
      console.log(
        `PASS: Electron startup on the login page, with no work before a sign-in, startup with a stored sign-in and no connection, ${Object.keys(SKILL_MAP).length} agents, ${new Set(Object.values(SKILL_MAP).flat()).size} skills, report preview, sandbox, renderer isolation, the launch cookie and the refusal of requests without it, the cookie's absence from the profile after a quit, report downloads through a link and window.open, and saved model preferences across application relaunch on a different port.`,
      );
    } finally {
      if (application) await application.close();
      if (reservedPort) await new Promise(resolve => reservedPort.close(resolve));
      fs.rmSync(userData, { recursive: true, force: true });
    }
  })().catch(error => {
    console.error(error);
    process.exitCode = 1;
  });
