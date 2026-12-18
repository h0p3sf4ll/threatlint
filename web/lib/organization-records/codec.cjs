'use strict';

/**
 * Column-level encryption of the organization records (organization names, invited email addresses,
 * inviter and claimant names and emails), done on the gateway before a value is stored anywhere, as
 * integration-management.cjs encrypts tokens: AES-256-GCM with a random 12-byte IV, the 16-byte tag,
 * and the row and column the value belongs to as additional authenticated data, so a ciphertext
 * copied into another row or column does not open.
 *
 *   seal(text, binding)  'v1:<key id>:<base64 of iv | tag | ciphertext>'
 *   open(value, binding) the text, under the current key or any previous one (chosen by key id)
 *   emailIndex(email)    hex HMAC-SHA256 of the lower-cased email: a blind index for equality lookups
 *   emailIndexes(email)  the index under the current key and every previous key (during a rotation)
 *   sealedWith(value)    whether value is sealed with the current key
 *
 * The encryption and index keys are derived from the 32-byte secret with HKDF-SHA256, each for its
 * own purpose, and the key id is the first 8 hex digits of an HMAC of the secret. Nothing derived
 * from the secret other than the key id ever leaves the gateway. Errors never carry a value or a key.
 */
const crypto = require('node:crypto');

const SEALED = /^v1:([0-9a-f]{8}):([A-Za-z0-9+/]+={0,2})$/;

function derive(secret, purpose) {
  return Buffer.from(crypto.hkdfSync('sha256', secret, Buffer.alloc(0), purpose, 32));
}

function keyOf(secret) {
  if (!Buffer.isBuffer(secret) || secret.length !== 32)
    throw new TypeError('Organization records need a 32-byte encryption key');
  return Object.freeze({
    id: crypto.createHmac('sha256', secret).update('threatlint key id').digest('hex').slice(0, 8),
    encryption: derive(secret, 'threatlint-records-encryption-v1'),
    index: derive(secret, 'threatlint-records-email-index-v1'),
  });
}

function unreadable() {
  return new Error('An encrypted organization record could not be read');
}

function createRecordCodec({ key, previousKeys = [] } = {}) {
  const current = keyOf(key);
  const keys = new Map([[current.id, current]]);
  for (const secret of previousKeys) {
    const value = keyOf(secret);
    if (!keys.has(value.id)) keys.set(value.id, value);
  }

  function seal(text, binding) {
    if (typeof text !== 'string' || typeof binding !== 'string' || !binding)
      throw new TypeError('A text and its binding are required');
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', current.encryption, iv);
    cipher.setAAD(Buffer.from(binding, 'utf8'));
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    return `v1:${current.id}:${Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64')}`;
  }

  function open(value, binding) {
    const match = typeof value === 'string' ? SEALED.exec(value) : null;
    const entry = match && keys.get(match[1]);
    if (!entry) throw unreadable();
    const bytes = Buffer.from(match[2], 'base64');
    if (bytes.length < 28) throw unreadable();
    try {
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        entry.encryption,
        bytes.subarray(0, 12),
      );
      decipher.setAAD(Buffer.from(binding, 'utf8'));
      decipher.setAuthTag(bytes.subarray(12, 28));
      return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString(
        'utf8',
      );
    } catch {
      throw unreadable();
    }
  }

  const indexWith = (entry, email) =>
    crypto
      .createHmac('sha256', entry.index)
      .update(String(email).trim().toLowerCase(), 'utf8')
      .digest('hex');

  return Object.freeze({
    keyId: current.id,
    seal,
    open,
    emailIndex: email => indexWith(current, email),
    emailIndexes: email => [...keys.values()].map(entry => indexWith(entry, email)),
    sealedWith: value => typeof value === 'string' && value.startsWith(`v1:${current.id}:`),
  });
}

/** The additional authenticated data of a column of a row: '<table>.<column>:<row key>'. */
function binding(table, column, row) {
  return `threatlint_${table}.${column}:${row}`;
}

module.exports = { createRecordCodec, binding, SEALED };
