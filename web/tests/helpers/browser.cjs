'use strict';

const fs = require('node:fs');

const MAC_CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

/**
 * Chromium launch options for browser smoke tests on any OS: THREATLINT_BROWSER_EXECUTABLE when set, installed Google
 * Chrome on macOS when present, otherwise Playwright's bundled Chromium (`npx playwright install chromium`).
 */
function browserLaunchOptions(options = {}) {
  const executablePath =
    process.env.THREATLINT_BROWSER_EXECUTABLE ||
    (process.platform === 'darwin' && fs.existsSync(MAC_CHROME) ? MAC_CHROME : undefined);
  return { headless: true, ...options, ...(executablePath ? { executablePath } : {}) };
}

/** Chooses one tile of the own model's setup by its label: the radio itself is not drawn. */
const pickModelOption = (page, name, value) =>
  page.locator(`label:has(input[name=${name}][value="${value}"])`).click();

/**
 * Opens Settings > General and the setup of the own model, and makes the choices given: way is
 * signin, key or local, connection the service, model a model ID, family yes or no.
 */
async function setUpModel(page, { way, connection, model, family }) {
  await page.locator('#settings-button').click();
  await page.locator('.settings-nav [data-settings-category=general]').click();
  if (!(await page.locator('#own-model-setup').isVisible()))
    await page.locator('#own-model-change').click();
  await pickModelOption(page, 'model-way', way);
  if (connection) await pickModelOption(page, 'model-connection', connection);
  if (model !== undefined) {
    if (!(await page.locator('#model-id').isVisible()))
      await page.locator('#model-more summary').click();
    await page.locator('#model-id').fill(model);
  }
  if (family) await pickModelOption(page, 'model-family', family);
}

/** Presses Use in the setup, and waits until the page says that reviews use the model. */
async function useModel(page) {
  await page.locator('#use-own-model').click();
  await page.locator('#model-status', { hasText: 'Reviews now use' }).waitFor();
}

module.exports = { browserLaunchOptions, pickModelOption, setUpModel, useModel };
