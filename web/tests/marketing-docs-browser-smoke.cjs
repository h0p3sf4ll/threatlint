'use strict';
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');
const { browserLaunchOptions } = require('./helpers/browser.cjs');
const { createPreviewServer } = require('../../docs-site/scripts/preview.cjs');
(async () => {
  const server = createPreviewServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    browser = await chromium.launch(browserLaunchOptions());
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [],
      failed = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => {
      if (message.type() === 'error') errors.push(message.text());
    });
    page.on('response', response => {
      if (response.status() >= 400) failed.push(response.url());
    });
    await page.goto(base);
    assert.match(
      await page.locator('h1').innerText(),
      /Find the risk.*Explain the path.*Ship the fix/s,
    );
    await page.locator('.nav-links').getByRole('link', { name: 'Docs', exact: true }).click();
    await page.getByRole('heading', { level: 1, name: 'Threatlint documentation' }).waitFor();
    await page
      .locator('main')
      .getByRole('link', { name: 'MCP and headless workflows', exact: true })
      .click();
    await page.getByRole('heading', { level: 1, name: 'Threatlint MCP' }).waitFor();
    assert.match(await page.locator('main').innerText(), /list_findings/);
    await page.screenshot({
      path: path.join(os.tmpdir(), 'threatlint-docs-preview.png'),
      fullPage: false,
    });
    // Search: "/" opens it, a tool name leads to its section, and Enter goes there.
    await page.keyboard.press('/');
    const search = page.getByRole('dialog', { name: 'Search the docs' });
    await search.getByRole('searchbox').fill('start_scan');
    await search.locator('a[href$="/docs/mcp-tools/#start_scan"]').waitFor();
    await page.keyboard.press('Enter');
    await page.waitForURL(/\/docs\/mcp-tools\/#start_scan$/);
    assert.equal(await search.isVisible(), false);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(base + '/docs/');
    await page.getByRole('heading', { level: 1, name: 'Threatlint documentation' }).waitFor();
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1),
      false,
    );
    assert.deepEqual(errors, []);
    assert.deepEqual(failed, []);
    console.log(
      'PASS: unchanged marketing hero, Docs navigation, Docusaurus client routing under production CSP, MCP documentation, documentation search, and mobile layout.',
    );
  } finally {
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
