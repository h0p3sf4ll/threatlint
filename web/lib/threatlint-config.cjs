'use strict';

/**
 * Saved ServiceNow connection in the shared Threatlint config, so the instance URL, client ID, and secret
 * are entered once. The file is ~/.threatlint/servicenow.json (%USERPROFILE%\.threatlint\servicenow.json on
 * Windows; THREATLINT_HOME overrides), created readable only by the current user, and read by both the
 * Workbench and the `threatlint` CLI. The secret never goes back to the browser: the UI only learns that
 * one is saved and shows it masked.
 *
 * Secrets at rest (secret-box.cjs): the client secret is saved sealed as encryptedClientSecret, bound to
 * the instance and client ID, and the Semgrep token as encryptedToken, bound to the deployment, under
 * the secrets.key beside them, which the CLI shares. A file an older build wrote with the plaintext
 * field is still read, never rewritten by a read; sealSavedServiceNow and sealSavedSemgrep (run at
 * Workbench start) seal it once. { secret: false } reads skip decryption, so the public views and the
 * instance-only readers work without the key.
 */

const fs = require('node:fs');
const path = require('node:path');
const { writeFileAtomic } = require('./atomic-file.cjs');
const secrets = require('./secret-box.cjs');

const SERVICENOW = 'servicenow';
const SEMGREP = 'semgrep';

function configPath() {
  return path.join(secrets.threatlintHome(), 'servicenow.json');
}

/** A string value of a saved record, else undefined (a binding leaves undefined out). */
function text(value) {
  return typeof value === 'string' ? value : undefined;
}

/** The parsed JSON object in file, or {} when it is missing, unreadable or not an object. */
function savedRecord(file) {
  try {
    const value = JSON.parse(fs.readFileSync(file, 'utf8'));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}

/** Whether a saved record holds field, sealed or as legacy plaintext (no decryption). */
function holds(record, field) {
  return !!text(record[secrets.sealedField(field)]) || !!text(record[field]);
}

function writeJson(file, value) {
  require('./private-folder.cjs').makePrivateFolder(path.dirname(file));
  writeFileAtomic(file, `${JSON.stringify(value, null, 2)}\n`);
}

/**
 * Rewrites file sealed when it still holds field in plaintext, through write (the store's own writer,
 * which seals values[field]); true when it did. A plaintext copy beside a sealed one is dropped and the
 * sealed one kept, as readSecret prefers it. Reads never write: only this pass and saves do.
 */
function sealPlaintext(file, field, write) {
  const record = savedRecord(file);
  if (!Object.hasOwn(record, field)) return false;
  const { [field]: plain, ...rest } = record;
  write(
    typeof plain === 'string' && plain && rest[secrets.sealedField(field)] === undefined
      ? { ...rest, [field]: plain }
      : rest,
  );
  return true;
}

const serviceNowSecret = record => ({
  box: secrets.homeSecretBox(),
  store: SERVICENOW,
  context: [
    ['instance', text(record.instance)],
    ['clientId', text(record.clientId)],
  ],
});

/**
 * The connection in use: each environment value over the saved one. With { environment: false }, the
 * saved file alone, so a save never copies an environment-provided secret into servicenow.json. The
 * saved secret is decrypted only when the environment brings none; with { secret: false } never, and
 * clientSecret is then the environment's or ''.
 */
function readServiceNow({ environment: fromEnvironment = true, secret = true } = {}) {
  const environment = fromEnvironment
    ? {
        instance: process.env.THREATLINT_SNOW_INSTANCE,
        clientId: process.env.THREATLINT_SNOW_CLIENT_ID,
        clientSecret: process.env.THREATLINT_SNOW_CLIENT_SECRET,
      }
    : { instance: '', clientId: '', clientSecret: '' };
  const saved = savedRecord(configPath());
  const savedSecret =
    secret && !environment.clientSecret
      ? secrets.readSecret(saved, 'clientSecret', serviceNowSecret(saved))
      : '';
  return {
    instance: String(environment.instance || saved.instance || ''),
    clientId: String(environment.clientId || saved.clientId || ''),
    clientSecret: String(environment.clientSecret || savedSecret || ''),
  };
}

/** Saves { instance, clientId, clientSecret } with the secret sealed (other fields as given). */
function writeServiceNow(values) {
  const { clientSecret, ...rest } = values;
  writeJson(
    configPath(),
    clientSecret
      ? secrets.sealInto(rest, 'clientSecret', clientSecret, serviceNowSecret(rest))
      : rest,
  );
}

/** What the settings page may see: never the secret itself, and no decryption. */
function publicServiceNow() {
  const saved = readServiceNow({ secret: false });
  return {
    instance: saved.instance,
    clientId: saved.clientId,
    hasSecret:
      !!process.env.THREATLINT_SNOW_CLIENT_SECRET ||
      holds(savedRecord(configPath()), 'clientSecret'),
    path: configPath(),
    ...(process.env.THREATLINT_SNOW_CLIENT_SECRET ? { fromEnvironment: true } : {}),
  };
}

function clearServiceNow() {
  try {
    fs.unlinkSync(configPath());
    return true;
  } catch {
    return false;
  }
}

/** Seals a servicenow.json an older build saved in plaintext; true when it was rewritten. */
function sealSavedServiceNow() {
  return sealPlaintext(configPath(), 'clientSecret', writeServiceNow);
}

// Semgrep API token, shared with `threatlint semgrep login`. A token the CLI put in the OS credential store
// ("storage": "keyring") is not readable here; the settings page can save one to the file instead.
function semgrepPath() {
  return path.join(path.dirname(configPath()), 'semgrep.json');
}
const semgrepSecret = record => ({
  box: secrets.homeSecretBox(),
  store: SEMGREP,
  context: [['deployment', text(record.deployment)]],
});
/** The saved token (decrypted unless { secret: false }), deployment and storage. */
function readSemgrep({ secret = true } = {}) {
  const value = savedRecord(semgrepPath());
  return {
    token: secret ? secrets.readSecret(value, 'token', semgrepSecret(value)) : '',
    deployment: String(value.deployment || ''),
    storage: String(value.storage || ''),
  };
}
/** Saves { token, deployment } to the file (storage "file") with the token sealed. */
function writeSemgrep(values) {
  const { token, ...rest } = values;
  const record = { ...rest, storage: 'file' };
  writeJson(
    semgrepPath(),
    token ? secrets.sealInto(record, 'token', token, semgrepSecret(record)) : record,
  );
}
function publicSemgrep() {
  const raw = savedRecord(semgrepPath());
  const saved = readSemgrep({ secret: false });
  const inFile = holds(raw, 'token');
  return {
    hasToken: !!process.env.SEMGREP_APP_TOKEN || inFile || saved.storage === 'keyring',
    inKeyring: saved.storage === 'keyring' && !inFile,
    deployment: process.env.THREATLINT_SEMGREP_DEPLOYMENT || saved.deployment,
    path: semgrepPath(),
    ...(process.env.SEMGREP_APP_TOKEN ? { fromEnvironment: true } : {}),
  };
}
/** Seals a semgrep.json an older build saved in plaintext; true when it was rewritten. */
function sealSavedSemgrep() {
  return sealPlaintext(semgrepPath(), 'token', writeSemgrep);
}

module.exports = {
  configPath,
  readServiceNow,
  writeServiceNow,
  publicServiceNow,
  clearServiceNow,
  sealSavedServiceNow,
  readSemgrep,
  writeSemgrep,
  publicSemgrep,
  sealSavedSemgrep,
  sealPlaintext,
};
