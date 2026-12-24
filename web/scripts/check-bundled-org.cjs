'use strict';

/**
 * The release step that asks the bundled team library's project whether people can sign in to it,
 * once write-bundled-org.cjs has written build-assets/org.json:
 *
 *   node scripts/check-bundled-org.cjs
 *
 * write-bundled-org.cjs checks only the shape of the values. A mistyped project, the key of another
 * one or a project without GitHub passes it, and every self-updating install would then open on a login
 * page that nobody gets past. So this reads the project's sign-in settings (GET /auth/v1/settings with
 * the publishable key, which holds no secret) and exits 1 unless:
 * - the project answers and takes the key;
 * - GitHub sign-in is on;
 * - new people may sign up. A library of members only (deploy/supabase/README.md, 0001) keeps sign-ups
 *   off on purpose: the repository variable THREATLINT_SUPABASE_MEMBERS_ONLY=1 (env MEMBERS_ONLY) says
 *   that it is meant.
 * A project that does not answer is asked three times.
 *
 * Messages are GitHub workflow commands (::error::). None echoes the URL, the key or the answer.
 */

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: wait } = require('node:timers/promises');
const { createSupabaseClient } = require('../lib/shared-library/client.cjs');
const { FILE } = require('./write-bundled-org.cjs');

const ATTEMPTS = 3;
const RETRY_MS = 5000;
const TIMEOUT_MS = 15_000;
/** SupabaseError kinds that say nothing about the values: ask again. */
const NO_ANSWER = new Set(['unavailable', 'rate_limited']);
const MESSAGES = Object.freeze({
  file: '::error::build-assets/org.json holds no team library project; run scripts/write-bundled-org.cjs --require first.',
  unreachable:
    '::error::The team library project did not answer. Check the variable THREATLINT_SUPABASE_URL, and that the project is not paused, then run the release again.',
  refused:
    '::error::The team library project refused the key. Check that the variable THREATLINT_SUPABASE_URL and the secret THREATLINT_SUPABASE_PUBLISHABLE_KEY are of the same project.',
  github:
    '::error::GitHub sign-in is off in the team library project, so nobody could sign in to the app. Turn it on under Authentication → Sign In / Providers.',
  signups:
    '::error::The team library project takes no new people, so only its existing members could sign in to the app. Turn on Allow new users to sign up, or set the variable THREATLINT_SUPABASE_MEMBERS_ONLY to 1 if that is meant.',
  ok: 'People can sign in to the team library project with GitHub.',
});

/** { url, key } of the org.json in cwd, or null. */
function projectOf(cwd) {
  try {
    const saved = JSON.parse(fs.readFileSync(path.resolve(cwd, FILE), 'utf8'));
    return saved.supabaseUrl && saved.supabasePublishableKey
      ? { url: saved.supabaseUrl, key: saved.supabasePublishableKey }
      : null;
  } catch {
    return null;
  }
}

/** The project's sign-in settings; a project that does not answer is asked again. */
async function settingsOf(client, pause) {
  for (let attempt = 1; ; attempt++)
    try {
      const { json } = await client.auth('/settings', { method: 'GET', timeout: TIMEOUT_MS });
      return json;
    } catch (error) {
      if (!NO_ANSWER.has(error?.kind) || attempt === ATTEMPTS) throw error;
      await pause(RETRY_MS);
    }
}

/** Runs the step: { code, lines }. env holds MEMBERS_ONLY; cwd is where build-assets/ is. */
async function checkBundledOrg({ env = {}, cwd = process.cwd(), fetchImpl, pause = wait } = {}) {
  const failed = line => ({ code: 1, lines: [line] });
  const project = projectOf(cwd);
  if (!project) return failed(MESSAGES.file);
  let settings;
  try {
    settings = await settingsOf(createSupabaseClient({ ...project, fetchImpl }), pause);
  } catch (error) {
    return failed(NO_ANSWER.has(error?.kind) ? MESSAGES.unreachable : MESSAGES.refused);
  }
  if (settings?.external?.github !== true) return failed(MESSAGES.github);
  if (settings.disable_signup !== false && String(env.MEMBERS_ONLY || '').trim() !== '1')
    return failed(MESSAGES.signups);
  return { code: 0, lines: [MESSAGES.ok] };
}

if (require.main === module)
  void checkBundledOrg({ env: process.env }).then(result => {
    for (const line of result.lines) process.stdout.write(`${line}\n`);
    process.exitCode = result.code;
  });

module.exports = { checkBundledOrg, MESSAGES };
