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

module.exports = { browserLaunchOptions };
