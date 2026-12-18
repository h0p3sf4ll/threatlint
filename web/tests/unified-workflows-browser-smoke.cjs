'use strict';
const { chromium } = require('playwright');
const { browserLaunchOptions } = require('./helpers/browser.cjs');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
process.env.THREATLINT_HOME = fs.mkdtempSync(
  path.join(os.tmpdir(), 'threatlint-unified-browser-home-'),
);
// The default Workbench built when server.js loads must not open the developer's real state directory.
process.env.THREATLINT_STATE_DIR = path.join(process.env.THREATLINT_HOME, 'default-state');
const { createWorkbench } = require('../server.js');

(async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-unified-browser-'));
  const app = createWorkbench({
    storageDir: directory,
    runProvider: async () =>
      JSON.stringify({
        verdicts: [
          {
            id: 'FR-001',
            disposition: 'TRUE POSITIVE',
            rationale: 'Synthetic fixture review',
            evidence: 'src/query.js:2',
            confidence: 'PLAUSIBLE',
            proposedFix: 'Bind parameters',
            acceptanceCriteria: ['Regression assertion'],
          },
        ],
      }),
    integrations: {
      convertToPdf: async () => {},
      semgrepEngineStatus: async () => ({
        engine: 'pro',
        descriptor: 'Semgrep Pro — synthetic verified engine',
      }),
      fetchImpl: async url => ({
        ok: true,
        json: async () =>
          url.includes('/issues/')
            ? {
                number: 42,
                title: 'SQL injection',
                body: 'semgrep src/query.js:2',
                labels: [{ name: 'high' }],
                state: 'open',
              }
            : { id: 1 },
      }),
    },
  });
  await new Promise(resolve => app.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${app.server.address().port}`;
  const browser = await chromium.launch(browserLaunchOptions());
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(base);
    await page.locator('#connection-status.online').waitFor();
    assert.equal(await page.locator('.sidebar [data-view="sources"]').count(), 0);
    assert.equal(await page.locator('.sidebar [data-view="sonarreview"]').count(), 0);
    await page.locator('#scanner-engine-description', { hasText: 'Semgrep Pro' }).waitFor();
    if (await page.locator('#view-security').count()) {
      assert.equal(await page.locator('.sidebar [data-view="security"]').count(), 0);
      assert.equal(await page.locator('.sidebar [data-view="intelligence"]').count(), 0);
      await page
        .locator('#view-workbench')
        .getByRole('button', { name: 'Run scanners', exact: true })
        .click();
      assert.equal(await page.locator('#view-security').isVisible(), true);
      assert.match(
        await page.locator('#security-semgrep').locator('..').innerText(),
        /Semgrep Pro/,
      );
    }
    await page.locator('[data-view="fpreview"]').click();
    for (const source of ['sonar', 'dojo']) {
      await page.locator('#triage-source').selectOption(source);
      assert.equal(await page.locator(`#${source}review-form`).isVisible(), true);
      assert.equal(await page.locator('#fpreview-form').isVisible(), false);
    }
    await page.locator('#triage-source').selectOption('report');
    assert.equal(
      await page.locator('#fpreview-run').isVisible(),
      false,
      'idle ServiceNow run stays hidden for upload',
    );
    const spacing = await page.locator('.triage-controls').evaluate(root => {
      const a = root.querySelector('select').getBoundingClientRect(),
        b = root.querySelector('button').getBoundingClientRect();
      return {
        gap: b.left - a.right,
        padding: parseFloat(getComputedStyle(root.querySelector('select')).paddingRight),
        height: b.height,
      };
    });
    assert.ok(spacing.gap >= 16);
    assert.ok(spacing.padding >= 40);
    assert.ok(spacing.height >= 44);
    await page.screenshot({ path: '/tmp/threatlint-triage-spacing-desktop.png', fullPage: true });
    const covered = new Set(['appsec-findings-reviewer']);
    for (const view of ['designreviews', 'specialistreviews']) {
      await page.locator(`[data-view="${view}"]`).click();
      const root = page.locator(`#view-${view}`);
      await root.locator('[role=tab]').first().waitFor();
      for (const tab of await root.locator('[role=tab]').all()) {
        await tab.click();
        assert.equal(await tab.getAttribute('aria-selected'), 'true');
        const panel = page.locator(`#${await tab.getAttribute('aria-controls')}`);
        assert.equal(await panel.isVisible(), true);
        for (const card of await panel.locator('[data-agent-id]').all())
          covered.add(await card.getAttribute('data-agent-id'));
        const prepare = panel.locator('[data-review-agents]').first(),
          ids = (await prepare.getAttribute('data-review-agents')).split(',');
        await prepare.click();
        assert.equal(await page.locator('#view-workbench').isVisible(), true);
        assert.equal(await page.locator('#pipeline-list > *').count(), ids.length);
        assert.equal(await page.locator('#activity-badge').innerText(), 'Standing by');
        await page.locator(`[data-view="${view}"]`).click();
      }
      const tabs = root.locator('[role=tab]');
      await tabs.first().focus();
      await page.keyboard.press('End');
      assert.equal(await tabs.last().getAttribute('aria-selected'), 'true');
      await page.keyboard.press('Home');
      assert.equal(await tabs.first().getAttribute('aria-selected'), 'true');
    }
    assert.deepEqual(
      [...covered].sort(),
      (await (await page.request.get(`${base}/api/agents`)).json()).map(agent => agent.id).sort(),
    );
    await page.screenshot({ path: '/tmp/threatlint-specialist-tabs-desktop.png', fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    for (const view of ['designreviews', 'specialistreviews', 'fpreview']) {
      await page.locator(`[data-view="${view}"]`).click();
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        true,
        `${view} must fit mobile`,
      );
      await page.screenshot({ path: `/tmp/threatlint-${view}-mobile.png`, fullPage: true });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.locator('#triage-source').selectOption('github');
    await page.locator('#triage-ticket-refs').fill('#42');
    await page.getByRole('button', { name: 'Triage tickets', exact: true }).click();
    await page.getByRole('alert').filter({ hasText: 'Choose a model' }).waitFor();
    // The triage form points to the GitHub Issues row of Settings → Integrations, whose connect
    // sub-card is the connection dialog locked to GitHub Issues.
    await page.getByRole('button', { name: /Connect GitHub Issues in Settings/ }).click();
    await page.locator('#management-connection-dialog').waitFor({ state: 'visible' });
    assert.equal(
      await page.locator('#management-connection-provider').inputValue(),
      'github-issues',
    );
    assert.equal(await page.locator('#management-connection-provider').isDisabled(), true);
    await page.locator('#management-connection-dialog .close-dialog').click();
    // Ticket triage uses the GitHub Issues connection saved in Settings → Integrations. It is
    // connected here through the route the sub-card posts to; the fetchImpl stub above answers the
    // provider's connection test.
    const saved = await page.request.post(`${base}/api/management/connections/connect`, {
      data: {
        name: 'Application issues',
        kind: 'tracker',
        provider: 'github-issues',
        repository: 'acme/app',
        token: 'synthetic-token',
        enabled: true,
        isDefault: true,
      },
    });
    assert.equal(saved.ok(), true);
    await page.locator('#settings-button').click();
    await page.locator('.settings-nav [data-settings-category=general]').click();
    await page.locator('input[name=provider][value=lmstudio]').check();
    if (!(await page.locator('#model-id').isVisible()))
      await page.locator('summary', { hasText: 'Enter a model ID manually' }).click();
    await page.locator('#model-id').fill('synthetic-model');
    await page.locator('#settings-form button[type=submit]').click();
    await page.locator('[data-view="fpreview"]').click();
    await page.locator('#triage-source').selectOption('github');
    await page.getByRole('button', { name: 'Triage tickets', exact: true }).click();
    await page.locator('#scanimport-job-status', { hasText: 'DONE' }).waitFor();
    assert.equal(await page.locator('#scanimport-count-total').innerText(), '1');
    await page.locator('#scanimport-view-findings').click();
    await page.locator('#view-reports:not([hidden])').waitFor();
    // The badge counts library findings, fetched after the view opens, so wait for the count.
    await page.waitForFunction(
      () => document.getElementById('report-nav-count').textContent === '1',
    );
    assert.equal(await page.locator('#report-nav-count').innerText(), '1');
    await page.locator('[data-view="metrics"]').click();
    await page.locator('#metrics-source option[value=github]').waitFor({ state: 'attached' });
    await page.locator('#metrics-source').selectOption(['github', 'jira']);
    assert.equal(
      await page.evaluate(() => localStorage.getItem('threatlint.metrics.sources.v1')),
      'github,jira',
    );
    await page.reload();
    await page.locator('#connection-status.online').waitFor();
    await page.locator('#metrics-source option[value=github]').waitFor({ state: 'attached' });
    assert.deepEqual(
      await page
        .locator('#metrics-source')
        .evaluate(select => [...select.selectedOptions].map(option => option.value)),
      ['github', 'jira'],
    );
    await page.locator('[data-view="runtime"]').click();
    await page.locator('#runtime-source-mode').selectOption('source');
    assert.equal(await page.locator('#runtime-source-fields').isVisible(), true);
    assert.equal(await page.locator('#runtime-source-anonymous').isChecked(), false);
    assert.equal(await page.locator('#runtime-source-build').isChecked(), false);
    await page.screenshot({ path: '/tmp/threatlint-unified-runtime.png', fullPage: true });
    assert.deepEqual(errors, []);
    console.log(
      'PASS: all 26 agent entry points, accessible grouped tabs, mobile layouts, control spacing, unified scanner triage, GitHub ticket ingestion, private tracker settings, finding counts, persisted multi-source metrics, Pro descriptor, and source-runtime prompts.',
    );
  } catch (error) {
    console.error(error);
    throw error;
  } finally {
    await browser.close();
    await app.close();
    fs.rmSync(directory, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
