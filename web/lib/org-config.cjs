'use strict';

/**
 * Organization-specific settings (SSO portal, Parameter Store names, Semgrep deployment), shared with the
 * CLI's threatlint/org_config.py. Each value comes from its environment variable, then ~/.threatlint/org.json.
 * Nothing organization-specific is built in; an unset Parameter Store name means it is not read from there.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ENV = {
  orgParameter: 'THREATLINT_ORG_PARAMETER',
  awsRegion: 'THREATLINT_AWS_REGION',
  awsProfile: 'THREATLINT_AWS_PROFILE',
  ssoUrl: 'THREATLINT_AWS_SSO_PORTAL_URL',
  // Native sign-in (aws-sso.cjs): the IAM Identity Center portal and the role Threatlint should use.
  awsStartUrl: 'THREATLINT_AWS_START_URL',
  awsSsoRegion: 'THREATLINT_AWS_SSO_REGION',
  awsAccountId: 'THREATLINT_AWS_ACCOUNT_ID',
  awsRole: 'THREATLINT_AWS_ROLE',
  // Parameter Store folder, for example /threatlint: each integration key is read from <folder>/<KEY>.
  awsParameterPrefix: 'THREATLINT_AWS_PARAMETER_PREFIX',
  snowInstance: 'THREATLINT_SNOW_INSTANCE',
  snowClientIdParameter: 'THREATLINT_SNOW_CLIENT_ID_PARAMETER',
  snowClientSecretParameter: 'THREATLINT_SNOW_CLIENT_SECRET_PARAMETER',
  semgrepTokenParameter: 'THREATLINT_SEMGREP_TOKEN_PARAMETER',
  semgrepDeployment: 'THREATLINT_SEMGREP_DEPLOYMENT',
  adoPatParameter: 'THREATLINT_ADO_PAT_PARAMETER',
  adoOrganizations: 'THREATLINT_ADO_ORGANIZATIONS',
  githubAppPrivateKeyParameter: 'THREATLINT_GITHUB_APP_PRIVATE_KEY_PARAMETER',
  dojoTokenParameter: 'THREATLINT_DOJO_TOKEN_PARAMETER',
  sonarTokenParameter: 'THREATLINT_SONAR_TOKEN_PARAMETER',
  // Claude model policy (model-policy.cjs): scanning runs and chat/assistance defaults.
  scanModel: 'THREATLINT_SCAN_MODEL',
  generalModel: 'THREATLINT_GENERAL_MODEL',
  repoStore: 'THREATLINT_REPO_STORE',
  // The team's shared report library (shared-library/config.cjs): a Supabase project URL, its
  // publishable key and how members sign in to it (email or github). Never in SETTINGS, so a setup
  // link can neither point the Workbench at another project nor change how it signs in.
  supabaseUrl: 'THREATLINT_SUPABASE_URL',
  supabasePublishableKey: 'THREATLINT_SUPABASE_PUBLISHABLE_KEY',
  supabaseSignIn: 'THREATLINT_SUPABASE_SIGN_IN',
};

function orgPath() {
  return path.join(
    process.env.THREATLINT_HOME || path.join(os.homedir(), '.threatlint'),
    'org.json',
  );
}

function readJson(file) {
  try {
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    return saved && typeof saved === 'object' && !Array.isArray(saved) ? saved : {};
  } catch {
    return {};
  }
}

/** Settings an administrator built into the installer (THREATLINT_BUNDLED_ORG), below the user's own. */
function bundled() {
  return process.env.THREATLINT_BUNDLED_ORG ? readJson(process.env.THREATLINT_BUNDLED_ORG) : {};
}

/** The value this person or computer was given: the environment variable, then the user's org.json. */
function ownOrgValue(key) {
  if (process.env[ENV[key]]) return process.env[ENV[key]].trim();
  return String(readJson(orgPath())[key] || '').trim();
}

/** The value the installer carries. */
function bundledOrgValue(key) {
  return String(bundled()[key] || '').trim();
}

function orgValue(key) {
  return ownOrgValue(key) || bundledOrgValue(key);
}

/** Explicit KEY -> Parameter Store name bindings from org.json (installer or setup code). */
function orgParameters() {
  const map = { ...bundled().parameters, ...readJson(orgPath()).parameters };
  return map && typeof map === 'object' ? map : {};
}

const SETTINGS = {
  awsStartUrl: /^https:\/\/[a-z0-9-]+\.(?:awsapps\.com|app\.aws)\/start\/?$/i,
  awsSsoRegion: /^[a-z][a-z0-9]*(?:-[a-z0-9]+)+-\d+$/,
  awsRegion: /^[a-z][a-z0-9]*(?:-[a-z0-9]+)+-\d+$/,
  awsAccountId: /^\d{12}$/,
  awsRole: /^[\w+=,.@-]{1,64}$/,
  awsParameterPrefix: /^\/[A-Za-z0-9_.\/-]{1,200}$/,
};
const PARAMETER_NAME = /^\/[A-Za-z0-9_.\/-]{1,2047}$/;

/**
 * Decode an administrator's setup code (base64url JSON, optionally behind threatlint://setup?c=) into
 * validated, secret-free settings. It never carries a credential: only the portal, role and parameter names.
 */
function parseSetupCode(code, parameterKeys = []) {
  let text = String(code || '').trim();
  const link = text.match(/^threatlint:\/\/setup\?(?:.*&)?c=([^&\s]+)/i);
  if (link) text = link[1];
  let input;
  try {
    input = JSON.parse(Buffer.from(text, 'base64url').toString('utf8'));
  } catch {
    throw new Error('That setup code is not valid.');
  }
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new Error('That setup code is not valid.');
  const out = {};
  for (const [key, pattern] of Object.entries(SETTINGS)) {
    if (input[key] === undefined) continue;
    if (typeof input[key] !== 'string' || !pattern.test(input[key]))
      throw new Error(`The setup code has an invalid ${key}.`);
    out[key] = input[key];
  }
  if (input.parameters !== undefined) {
    const allowed = new Set(parameterKeys);
    if (
      !input.parameters ||
      typeof input.parameters !== 'object' ||
      Array.isArray(input.parameters)
    )
      throw new Error('The setup code has invalid parameters.');
    out.parameters = {};
    for (const [key, name] of Object.entries(input.parameters)) {
      if (!allowed.has(key) || typeof name !== 'string' || !PARAMETER_NAME.test(name))
        throw new Error('The setup code has an invalid parameter reference.');
      out.parameters[key] = name;
    }
  }
  if (!out.awsStartUrl || !out.awsSsoRegion)
    throw new Error('The setup code must include the company sign-in portal and its region.');
  return out;
}

/** Merge validated settings into the user's org.json (mode 0600), leaving unrelated keys alone. */
function saveOrgSettings(settings) {
  const file = orgPath();
  const merged = { ...readJson(file), ...settings };
  if (settings.parameters)
    merged.parameters = { ...readJson(file).parameters, ...settings.parameters };
  require('./private-folder.cjs').makePrivateFolder(path.dirname(file));
  fs.writeFileSync(file, JSON.stringify(merged, null, 2), { mode: 0o600 });
  return merged;
}

module.exports = {
  ENV,
  SETTINGS,
  orgPath,
  ownOrgValue,
  bundledOrgValue,
  orgValue,
  orgParameters,
  parseSetupCode,
  saveOrgSettings,
};
