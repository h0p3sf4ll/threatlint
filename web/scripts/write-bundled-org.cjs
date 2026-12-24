'use strict';

/**
 * The release step that bundles the team library's project with the desktop app: it writes
 * build-assets/org.json (electron-builder copies it next to the app, and main.cjs points
 * THREATLINT_BUNDLED_ORG at it), or nothing at all.
 *
 *   node scripts/write-bundled-org.cjs [--require]
 *
 * It reads three values, which the workflows pass in env: and never in the command line:
 *   SIGN_IN       the repository variable THREATLINT_SUPABASE_SIGN_IN
 *   SUPABASE_URL  the repository variable THREATLINT_SUPABASE_URL
 *   SUPABASE_KEY  the Actions secret THREATLINT_SUPABASE_PUBLISHABLE_KEY
 *
 * The desktop app requires a sign-in, and every self-updating install takes the next release at its
 * next launch, so a release without a project would leave everybody at a login page they cannot get
 * past. So:
 * - SIGN_IN empty: with --require, as desktop-release.yml runs it, exit 1. Without it
 *   (desktop-build.yml, whose builds are never published) a notice, exit 0, no file. The URL and key
 *   are not read.
 * - SIGN_IN anything but github: exit 1. email is the default and needs no file.
 * - github with the URL or the key missing, a URL that is not a <project>.supabase.co origin, or a
 *   key that is not a publishable key (a secret key or any JWT, the anon key included): exit 1.
 *   THREATLINT_SUPABASE_ALLOWED_HOSTS is never honoured here: a release bundles only a Supabase
 *   project host.
 * - Valid: build-assets/org.json under the working folder (the workflows run it in web/) holds
 *   { supabaseUrl, supabasePublishableKey, supabaseSignIn: "github" }, and the host is printed.
 *
 * Messages are GitHub workflow commands (::notice::, ::error::). None echoes the URL or the key: a
 * value pasted into the wrong place (a secret key in a variable, say) must not reach a public log.
 */

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const fs = require('node:fs');
const path = require('node:path');
const { projectUrl, PUBLISHABLE_KEY } = require('../lib/shared-library/config.cjs');

const FILE = path.join('build-assets', 'org.json');
const MESSAGES = Object.freeze({
  unset:
    '::notice::THREATLINT_SUPABASE_SIGN_IN is not set; this build carries no team library project.',
  required:
    '::error::THREATLINT_SUPABASE_SIGN_IN is not set; set it to github so this release carries the team library project. Without one nobody could sign in to the app, which requires it.',
  method: '::error::THREATLINT_SUPABASE_SIGN_IN must be github, or unset.',
  missing:
    '::error::Set the variable THREATLINT_SUPABASE_URL and the secret THREATLINT_SUPABASE_PUBLISHABLE_KEY.',
  key: "::error::THREATLINT_SUPABASE_PUBLISHABLE_KEY must be the project's publishable key (sb_publishable_…).",
  usage: '::error::Usage: node scripts/write-bundled-org.cjs [--require]',
});
/** The one problem of projectUrl that names the host it read; said here without it. */
const NOT_A_PROJECT_HOST =
  'its host must be a Supabase project host (<project>.supabase.co); a release bundles no other host';

/**
 * The URL's problem as projectUrl words it, without its "Check …:" lead-in (it names the Workbench's
 * settings, not this step's) and without the host, the one part of the value it would repeat.
 */
function urlProblem(error) {
  if (/ is not a Supabase project host /.test(error)) return NOT_A_PROJECT_HOST;
  return error.replace(/^Check [^:]*: /, '').replace(/\.$/, '');
}

/**
 * Runs the step: { code, lines, file?, content? }. Writes the file only when every value is valid.
 * env holds SIGN_IN, SUPABASE_URL and SUPABASE_KEY; cwd is where build-assets/ goes.
 */
function writeBundledOrg({ argv = [], env = {}, cwd = process.cwd() } = {}) {
  const required = argv.includes('--require');
  if (argv.some(argument => argument !== '--require')) return { code: 1, lines: [MESSAGES.usage] };
  const method = String(env.SIGN_IN || '')
    .trim()
    .toLowerCase();
  if (!method)
    return required
      ? { code: 1, lines: [MESSAGES.required] }
      : { code: 0, lines: [MESSAGES.unset] };
  if (method !== 'github') return { code: 1, lines: [MESSAGES.method] };
  const url = String(env.SUPABASE_URL || '').trim();
  const key = String(env.SUPABASE_KEY || '').trim();
  if (!url || !key) return { code: 1, lines: [MESSAGES.missing] };
  // An empty environment: THREATLINT_SUPABASE_ALLOWED_HOSTS of the runner is never consulted.
  const project = projectUrl(url, {});
  if (project.error)
    return { code: 1, lines: [`::error::THREATLINT_SUPABASE_URL: ${urlProblem(project.error)}.`] };
  if (!PUBLISHABLE_KEY.test(key)) return { code: 1, lines: [MESSAGES.key] };
  const content = `${JSON.stringify({
    supabaseUrl: project.url,
    supabasePublishableKey: key,
    supabaseSignIn: 'github',
  })}\n`;
  const file = path.resolve(cwd, FILE);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
  return { code: 0, lines: [`Team library project: ${project.host}`], file, content };
}

if (require.main === module) {
  const result = writeBundledOrg({ argv: process.argv.slice(2), env: process.env });
  for (const line of result.lines) process.stdout.write(`${line}\n`);
  process.exitCode = result.code;
}

module.exports = { writeBundledOrg, FILE, MESSAGES };
