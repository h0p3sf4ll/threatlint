'use strict';

/**
 * The Semgrep preflight: which Semgrep CLI is installed. servicenow.cjs re-exports semgrepVersion
 * and loads this file on first use; SEMGREP_AGENTS and SEMGREP_INSTALL stay in servicenow.cjs.
 */

const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const SEMGREP_TIMEOUT_MS = 30_000;

/** Installed Semgrep version, or null. Checked per call so a fresh install is picked up without restart. */
async function semgrepVersion() {
  try {
    const { stdout } = await execFileAsync('semgrep', ['--version'], {
      timeout: SEMGREP_TIMEOUT_MS,
      maxBuffer: 64 * 1024,
      windowsHide: true,
      env: { ...process.env, SEMGREP_SEND_METRICS: 'off' },
    });
    return stdout.trim().split('\n')[0] || null;
  } catch {
    return null;
  }
}

module.exports = { semgrepVersion };
