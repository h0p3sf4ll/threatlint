'use strict';

/**
 * The team's shared report library: which Supabase project the Workbench signs in to and publishes
 * to. Both values come from org-config.cjs (THREATLINT_SUPABASE_URL and
 * THREATLINT_SUPABASE_PUBLISHABLE_KEY, then ~/.threatlint/org.json supabaseUrl and
 * supabasePublishableKey, then the installer's bundled org.json). Neither is a setup-link setting,
 * so a link from a web page can never point the Workbench at another project.
 *
 * sharedLibraryConfig() answers:
 * - null when neither value is set: the shared library is off and the Workbench stays local;
 * - { url, key, host } when both are set and valid: url is the project's https origin, host its
 *   host name (what the person is told their reports go to);
 * - { error } when either is set but the pair is not valid. The text names the setting and the
 *   problem, never the key itself.
 *
 * The project must be https and an origin only (no path, query, fragment or credentials), on
 * <20-character project ref>.supabase.co or a host listed in THREATLINT_SUPABASE_ALLOWED_HOSTS
 * (comma separated; for a custom domain or a self-hosted project). The key must be a publishable
 * key (sb_publishable_…) or a legacy anon JWT: a secret key or a service_role JWT bypasses row-level
 * security, so a Workbench never runs with one.
 */
const { orgValue } = require('../org-config.cjs');

const URL_ENV = 'THREATLINT_SUPABASE_URL';
const KEY_ENV = 'THREATLINT_SUPABASE_PUBLISHABLE_KEY';
const ALLOWED_HOSTS_ENV = 'THREATLINT_SUPABASE_ALLOWED_HOSTS';
const PROJECT_HOST = /^[a-z0-9]{20}\.supabase\.co$/;
const PUBLISHABLE_KEY = /^sb_publishable_[A-Za-z0-9_-]{1,200}$/;
const JWT_PART = /^[A-Za-z0-9_-]+$/;
const URL_NAME = `the shared library URL (${URL_ENV} or supabaseUrl in org.json)`;
const KEY_NAME = `the shared library key (${KEY_ENV} or supabasePublishableKey in org.json)`;

/** One setting: its environment variable, else org.json (orgValue reads the process environment first). */
function setting(env, key, name) {
  return String(env[name] || '').trim() || orgValue(key);
}

/** The lower-case hosts (host or host:port) of THREATLINT_SUPABASE_ALLOWED_HOSTS. */
function allowedHosts(env) {
  return String(env[ALLOWED_HOSTS_ENV] || '')
    .split(',')
    .map(host => host.trim().toLowerCase())
    .filter(Boolean);
}

/** { url, host } of a valid project URL, or { error }. */
function projectUrl(value, env) {
  const refused = problem => ({ error: `Check ${URL_NAME}: ${problem}.` });
  if (/[\s?#]/.test(value) || value.length > 2000)
    return refused('it must be the project URL alone, such as https://<project>.supabase.co');
  let url;
  try {
    url = new URL(value);
  } catch {
    return refused('it is not a URL');
  }
  if (url.protocol !== 'https:') return refused('it must start with https://');
  if (url.username || url.password) return refused('it must not carry a user name or password');
  if (url.pathname !== '/' || url.search || url.hash)
    return refused('it must be the project URL alone, with no path');
  const host = url.host.toLowerCase();
  if (allowedHosts(env).includes(host)) return { url: url.origin, host };
  if (!url.port && PROJECT_HOST.test(url.hostname)) return { url: url.origin, host };
  return refused(
    `${url.hostname} is not a Supabase project host (<project>.supabase.co); list a custom domain in ${ALLOWED_HOSTS_ENV}`,
  );
}

/** The role claim of a three-part JWT, '' when it has none, or null when value is no JWT. */
function jwtRole(value) {
  const parts = value.split('.');
  if (parts.length !== 3 || !parts.every(part => JWT_PART.test(part))) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return claims && typeof claims === 'object' && typeof claims.role === 'string'
      ? claims.role
      : '';
  } catch {
    return null;
  }
}

/** null for a key the shared library may use, else the problem (never the key). */
function keyProblem(value) {
  if (PUBLISHABLE_KEY.test(value)) return null;
  if (value.startsWith('sb_secret_'))
    return 'it is a Supabase secret key, which bypasses row-level security. Use the publishable key of the project (sb_publishable_…) and rotate the secret key if it was shared';
  const role = jwtRole(value);
  if (role === 'anon') return null;
  if (role !== null) {
    const named = /^[a-z_]{1,40}$/.test(role) ? role : 'unknown';
    return `it is a ${named} key, not the anon key. Use the publishable key of the project (sb_publishable_…)${named === 'service_role' ? ' and rotate the service_role key if it was shared' : ''}`;
  }
  return 'it is not a Supabase publishable key (sb_publishable_…)';
}

/**
 * The shared library's project: null when it is not configured, { url, key, host } when it is, and
 * { error } when a value is set but the pair is not usable.
 */
function sharedLibraryConfig(env = process.env) {
  const url = setting(env, 'supabaseUrl', URL_ENV);
  const key = setting(env, 'supabasePublishableKey', KEY_ENV);
  if (!url && !key) return null;
  if (!url) return { error: `Set ${URL_NAME} as well as the key.` };
  if (!key) return { error: `Set ${KEY_NAME} as well as the URL.` };
  const project = projectUrl(url, env);
  if (project.error) return { error: project.error };
  const problem = keyProblem(key);
  if (problem) return { error: `Check ${KEY_NAME}: ${problem}.` };
  return { url: project.url, key, host: project.host };
}

module.exports = {
  sharedLibraryConfig,
  projectUrl,
  jwtRole,
  URL_ENV,
  KEY_ENV,
  ALLOWED_HOSTS_ENV,
};
