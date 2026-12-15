'use strict';

/**
 * Creates a Supabase Auth user in the team library's project (deploy/supabase/README.md) for each
 * person who signs in to the web gateway with GitHub or GitLab, when that provider verified their
 * email. The user is confirmed and has no password, as the README's "Add a member" step creates one.
 * It is never made a library member: the library owner still adds its threatlint_members row, so a
 * new user sees no shared report until the owner approves them.
 *
 * Off unless THREATLINT_SUPABASE_SECRET_KEY is set. That key bypasses row-level security, so only the
 * gateway holds it: profile workers get an allow-listed environment (profile-workers.cjs), and the
 * page, org.json and the desktop Workbench never see it. THREATLINT_SUPABASE_URL names the project and
 * is checked as the shared library checks it (shared-library/config.cjs).
 */
const { projectUrl, jwtRole } = require('./shared-library/config.cjs');

const SECRET_KEY_ENV = 'THREATLINT_SUPABASE_SECRET_KEY';
const URL_ENV = 'THREATLINT_SUPABASE_URL';
const SECRET_KEY = /^sb_secret_[A-Za-z0-9_-]{1,200}$/;
const EMAIL = /^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/;
// GoTrue's answers for an email that already has a user.
const EXISTING = new Set(['email_exists', 'user_already_exists']);

/**
 * null when THREATLINT_SUPABASE_SECRET_KEY is unset, else { url, key }. Throws when the key or the
 * project URL is not usable; the message names the setting, never the key.
 */
function supabaseUsersConfig(env = process.env) {
  const key = String(env[SECRET_KEY_ENV] || '').trim();
  if (!key) return null;
  if (!SECRET_KEY.test(key) && jwtRole(key) !== 'service_role')
    throw new Error(
      `${SECRET_KEY_ENV} must be the project's secret key (sb_secret_…) or its legacy service_role key`,
    );
  const value = String(env[URL_ENV] || '').trim();
  if (!value)
    throw new Error(
      `Set ${URL_ENV} to the team library's project URL as well as ${SECRET_KEY_ENV}`,
    );
  const project = projectUrl(value, env);
  if (project.error) throw new Error(project.error);
  return { url: project.url, key };
}

/** 'github' or 'gitlab' when a verified Auth0 subject signed in through that provider, else null. */
function signInProvider(subject, gitlabConnection) {
  if (typeof subject !== 'string') return null;
  if (subject.startsWith('github|')) return 'github';
  if (gitlabConnection && subject.startsWith(`oauth2|${gitlabConnection}|`)) return 'gitlab';
  return null;
}

function failure(reason) {
  return Object.assign(new Error(`The Supabase user could not be created (${reason})`), {
    code: 'supabase_user_failed',
    reason,
  });
}

/**
 * ensure({ subject, email, emailVerified }) answers 'created' or 'existing' once the project has a user
 * for that email, 'skipped' for a provider other than GitHub or GitLab, and 'unverified' when the email
 * is missing, malformed or not verified by the provider. It throws a supabase_user_failed error when
 * the project did not answer or refused. fetchImpl is the only way out to the network.
 */
function createSupabaseUsers({
  url,
  key,
  gitlabConnection,
  fetchImpl = globalThis.fetch,
  timeoutMs = 5000,
  signal,
}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('Supabase user creation needs fetch');
  const headers = { apikey: key, 'Content-Type': 'application/json', Accept: 'application/json' };
  // A legacy service_role JWT also goes in Authorization. A secret key is no JWT, and Supabase
  // refuses one there, so it travels in apikey alone.
  if (!SECRET_KEY.test(key)) headers.Authorization = `Bearer ${key}`;
  async function ensure({ subject, email, emailVerified }) {
    if (!signInProvider(subject, gitlabConnection)) return 'skipped';
    if (emailVerified !== true || typeof email !== 'string') return 'unverified';
    const address = email.trim().toLowerCase();
    if (address.length > 254 || !EMAIL.test(address)) return 'unverified';
    let response;
    try {
      response = await fetchImpl(`${url}/auth/v1/admin/users`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ email: address, email_confirm: true }),
        redirect: 'error',
        signal: AbortSignal.any([AbortSignal.timeout(timeoutMs), ...(signal ? [signal] : [])]),
      });
    } catch (error) {
      throw failure(error?.name === 'TimeoutError' ? 'timeout' : 'network');
    }
    if (response.ok) {
      await response.body?.cancel().catch(() => {});
      return 'created';
    }
    const body = await response.json().catch(() => null);
    if (response.status === 422 && EXISTING.has(body?.error_code)) return 'existing';
    throw failure(`HTTP ${response.status}`);
  }
  return Object.freeze({ ensure });
}

module.exports = { supabaseUsersConfig, createSupabaseUsers, signInProvider, SECRET_KEY_ENV };
