'use strict';

/**
 * Secrets at rest: one envelope, one key file per data directory, shared with the Python CLI
 * (src/threatlint/kernel/secret_box.py) and pinned for both by tests/fixtures/secret-box-vectors.json.
 *
 * Envelope: "tlsec1:" + standard padded base64 of iv[12] ‖ tag[16] ‖ ciphertext, AES-256-GCM. The key
 * is HKDF-SHA256(secrets.key, salt "", info "threatlint-secret-v1", 32 bytes); cursorKey() derives a
 * second key with info "threatlint-cursor-v1" for the registry's pull-cursor HMAC, so the raw key
 * serves no purpose directly. The associated data is the UTF-8 of the compact JSON array
 * ["threatlint-secret-v1", store, recordKey, field, [name, value]…] (binding): a ciphertext moved to
 * another store, record or field, or one whose bound destination was edited on disk, fails
 * authentication. A context pair is bound only when its value is present (not undefined or null);
 * every part must be a string without a lone surrogate, so both runtimes produce the same bytes.
 *
 * A sealed value lives in the sibling field encrypted<Field> (sealedField), and the plaintext field is
 * removed on the same write (sealInto), so a reader that knows only the plaintext name sees no secret
 * and fails closed. readSecret tries the sealed field, then a legacy plaintext string, then ''; it
 * never writes. Every failure to open (prefix, base64, length, tag, wrong key) throws one fixed
 * message that never holds the value or the associated data.
 *
 * Keys: secrets.key holds 32 raw bytes in the directory whose data it guards ($THREATLINT_HOME or
 * ~/.threatlint for the files the CLI shares; the Workbench state directory; each gateway scope
 * directory). It never goes through the documents adapter. A box loads its key on first use and
 * caches it. open() never creates a key: a missing one is the fixed missing-key error. seal() and
 * cursorKey() create it only when the caller's hasSealedData() says nothing sealed exists there, so
 * a lost key is reported, never silently replaced (which would orphan every saved secret). Creation
 * writes 32 random bytes to an exclusive 0600 "secrets.key.<random>.tmp", syncs it and publishes it
 * with a hard link, so a racing creator either wins or reads the winner's key; a volume without hard
 * links falls back to an exclusive create of secrets.key, and a reader that finds it still empty
 * waits 50 ms and reads it once more.
 *
 * API (the contract other modules code against):
 *   PREFIX, SEALED_FILES                         'tlsec1:'; the $THREATLINT_HOME files that may hold
 *                                                sealed values (literal, mirrored in secret_box.py)
 *   threatlintHome()                             $THREATLINT_HOME or ~/.threatlint, read per call
 *   sealedField(name)                            'token' -> 'encryptedToken'
 *   binding(store, recordKey, field, context)    associated-data Buffer; context = [[name, value]…]
 *   isSealed(value)                              a string that starts with PREFIX
 *   createSecretBox(directory, { hasSealedData }) { seal(text, aad), open(envelope, aad), cursorKey() }
 *   homeSecretBox()                              the box of threatlintHome(); hasSealedData scans
 *                                                SEALED_FILES for '"tlsec1:'
 *   readSecret(record, field, { box, store, recordKey, context })
 *   sealInto(record, field, secret, { box, store, recordKey, context })  a sealed copy of record
 *   MESSAGES                                     the fixed error sentences
 * Errors are plain Error objects with a fixed message; routes answer them as 500.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const PREFIX = 'tlsec1:';
const KEY_FILE = 'secrets.key';
const KEY_BYTES = 32;
const SECRET_INFO = 'threatlint-secret-v1';
const CURSOR_INFO = 'threatlint-cursor-v1';
const MAX_SECRET = 32768;
/** The $THREATLINT_HOME files a sealed value may live in. Literal: secret_box.py and the fixture repeat it. */
const SEALED_FILES = Object.freeze([
  'servicenow.json',
  'semgrep.json',
  'defectdojo.json',
  'sonarqube.json',
  'ado.json',
  'gitlab.json',
  'bitbucket.json',
  'tracker-github.json',
  'tracker-jira.json',
  'tracker-azure-devops.json',
]);
const MESSAGES = Object.freeze({
  undecryptable:
    'A saved secret could not be decrypted; it was left as saved. Sign in again to replace it.',
  missingKey:
    'The Threatlint secrets key (secrets.key) is missing; saved secrets were preserved. Restore the key or sign in again.',
  invalidKey: 'The Threatlint secrets key is invalid; saved secrets were preserved.',
});
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
/**
 * The codes with which a POSIX volume says it cannot make a hard link. Windows reports a
 * volume without hard links (FAT, some network shares) under several codes, EISDIR and
 * EINVAL among them, so there every code but EEXIST falls back to an exclusive create.
 */
const NO_LINK = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EXDEV']);

function cannotLink(code) {
  return process.platform === 'win32' ? code !== 'EEXIST' : NO_LINK.has(code);
}

function threatlintHome() {
  return process.env.THREATLINT_HOME || path.join(os.homedir(), '.threatlint');
}

function sealedField(name) {
  return `encrypted${name.charAt(0).toUpperCase()}${name.slice(1)}`;
}

function isSealed(value) {
  return typeof value === 'string' && value.startsWith(PREFIX);
}

function part(value) {
  if (typeof value !== 'string' || !value.isWellFormed())
    throw new TypeError('Each part of a secret binding must be text without lone surrogates.');
  return value;
}

/** The associated data: a context pair whose value is undefined or null is left out. */
function binding(store, recordKey, field, context = []) {
  const pairs = context
    .filter(([, value]) => value !== undefined && value !== null)
    .map(([name, value]) => [part(name), part(value)]);
  return Buffer.from(
    JSON.stringify([SECRET_INFO, part(store), part(recordKey), part(field), ...pairs]),
    'utf8',
  );
}

function derive(key, info) {
  return Buffer.from(crypto.hkdfSync('sha256', key, Buffer.alloc(0), info, KEY_BYTES));
}

/** The blocking wait readKey takes before it reads an empty key again; a seam, as Python's time.sleep is. */
const timing = {
  pause(milliseconds) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
  },
};

function readKey(file) {
  let key = fs.readFileSync(file);
  if (key.length === 0) {
    // A creator on the no-hard-link path has made the file but not written it yet.
    timing.pause(50);
    key = fs.readFileSync(file);
  }
  if (key.length !== KEY_BYTES) throw new Error(MESSAGES.invalidKey);
  return key;
}

function writeExclusive(file, bytes) {
  const descriptor = fs.openSync(file, 'wx', 0o600);
  try {
    fs.writeSync(descriptor, bytes);
    fs.fsyncSync(descriptor);
  } finally {
    fs.closeSync(descriptor);
  }
  if (process.platform !== 'win32') fs.chmodSync(file, 0o600);
}

/** Publishes 32 new random bytes as the directory's key, or keeps a racing creator's key. */
function createKey(directory, file) {
  const temporary = path.join(directory, `${KEY_FILE}.${crypto.randomUUID()}.tmp`);
  writeExclusive(temporary, crypto.randomBytes(KEY_BYTES));
  try {
    fs.linkSync(temporary, file);
  } catch (error) {
    if (error.code === 'EEXIST') return;
    if (!cannotLink(error.code)) throw error;
    try {
      writeExclusive(file, fs.readFileSync(temporary));
    } catch (fallback) {
      if (fallback.code !== 'EEXIST') throw fallback;
    }
  } finally {
    fs.rmSync(temporary, { force: true });
  }
}

function loadKey(directory, { create, hasSealedData }) {
  const file = path.join(directory, KEY_FILE);
  try {
    return readKey(file);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (!create || hasSealedData()) throw new Error(MESSAGES.missingKey);
  require('./private-folder.cjs').makePrivateFolder(directory);
  createKey(directory, file);
  return readKey(file);
}

/**
 * The box for one directory. hasSealedData() is consulted only when the key is missing and seal() or
 * cursorKey() would create it; true means a key was lost, so the fixed missing-key error is thrown.
 */
function createSecretBox(directory, { hasSealedData } = {}) {
  if (typeof hasSealedData !== 'function')
    throw new TypeError('createSecretBox needs a hasSealedData function');
  let raw = null;
  let keys = null;
  function key(create) {
    if (!raw) {
      raw = loadKey(directory, { create, hasSealedData });
      keys = { secret: derive(raw, SECRET_INFO), cursor: derive(raw, CURSOR_INFO) };
    }
    return keys;
  }
  function seal(text, aad) {
    if (typeof text !== 'string' || !text || text.length > MAX_SECRET || !text.isWellFormed())
      throw new TypeError(`A secret to save must be text of 1 to ${MAX_SECRET} characters.`);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key(true).secret, iv);
    cipher.setAAD(aad);
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    return PREFIX + Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
  }
  function open(envelope, aad) {
    if (!isSealed(envelope)) throw new Error(MESSAGES.undecryptable);
    const encoded = envelope.slice(PREFIX.length);
    if (!BASE64.test(encoded) || encoded.length % 4 !== 0) throw new Error(MESSAGES.undecryptable);
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.length < 29) throw new Error(MESSAGES.undecryptable);
    const { secret } = key(false);
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', secret, bytes.subarray(0, 12));
      decipher.setAAD(aad);
      decipher.setAuthTag(bytes.subarray(12, 28));
      return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString(
        'utf8',
      );
    } catch {
      throw new Error(MESSAGES.undecryptable);
    }
  }
  function cursorKey() {
    return key(true).cursor;
  }
  return { seal, open, cursorKey };
}

/** Whether any SEALED_FILES file in directory holds a sealed value (a substring scan; files are small). */
function homeHasSealedData(directory) {
  return SEALED_FILES.some(name => {
    try {
      return fs.readFileSync(path.join(directory, name), 'utf8').includes(`"${PREFIX}`);
    } catch {
      return false;
    }
  });
}

function homeSecretBox() {
  const directory = threatlintHome();
  return createSecretBox(directory, { hasSealedData: () => homeHasSealedData(directory) });
}

/** The record's secret: the opened encrypted<Field> when present, else a legacy plaintext string, else ''. */
function readSecret(record, field, { box, store, recordKey = '', context = [] }) {
  const sealed = record?.[sealedField(field)];
  if (sealed !== undefined && sealed !== null) {
    if (typeof sealed !== 'string') throw new Error(MESSAGES.undecryptable);
    return box.open(sealed, binding(store, recordKey, field, context));
  }
  const plain = record?.[field];
  return typeof plain === 'string' ? plain : '';
}

/** A copy of record with encrypted<Field> set to the sealed secret and the plaintext field removed. */
function sealInto(record, field, secret, { box, store, recordKey = '', context = [] }) {
  const { [field]: _plaintext, ...rest } = record;
  return {
    ...rest,
    [sealedField(field)]: box.seal(secret, binding(store, recordKey, field, context)),
  };
}

module.exports = {
  PREFIX,
  SEALED_FILES,
  MESSAGES,
  threatlintHome,
  sealedField,
  binding,
  isSealed,
  createSecretBox,
  homeSecretBox,
  readSecret,
  sealInto,
  timing,
};
