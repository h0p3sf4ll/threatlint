'use strict';

/**
 * Where the web gateway keeps its organizations and member invitations: the team library's Supabase
 * project (deploy/supabase/migrations/0002_threatlint_gateway_directory.sql), reached with the same
 * THREATLINT_SUPABASE_URL and THREATLINT_SUPABASE_SECRET_KEY as supabase-users.cjs, plus the key that
 * encrypts people's email addresses and names before they leave the gateway.
 *
 * organizationRecordsConfig(env) answers:
 * - null when the secret key is unset (supabaseUsersConfig is null): no Supabase project;
 * - { disabled } when the project is set but THREATLINT_SUPABASE_ENCRYPTION_KEY is not: Supabase user
 *   creation still works, invitations and organization creation do not (outside loopback development);
 * - { url, key, encryptionKey, previousKeys } when all are set.
 *
 * It throws, naming the setting and never its value, when the encryption key or a previous key is not
 * exactly 32 bytes in base64 or base64url (openssl rand -base64 32), or when previous keys are set
 * without a current one. Like the secret key, these keys belong to the gateway alone: profile workers
 * get an allow-listed environment (profile-workers.cjs).
 */
const { supabaseUsersConfig } = require('../supabase-users.cjs');

const ENCRYPTION_KEY_ENV = 'THREATLINT_SUPABASE_ENCRYPTION_KEY';
const PREVIOUS_KEYS_ENV = 'THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS';
const BASE64_KEY = /^[A-Za-z0-9+/_-]{43}=?$/;

/** The 32 bytes of value, else an error that names the setting. */
function keyBytes(value, name) {
  const bytes = BASE64_KEY.test(value) ? Buffer.from(value, 'base64') : Buffer.alloc(0);
  if (bytes.length !== 32)
    throw new Error(`${name} must be 32 random bytes in base64 (openssl rand -base64 32)`);
  return bytes;
}

/** { key, previousKeys }: key is null when THREATLINT_SUPABASE_ENCRYPTION_KEY is unset. */
function encryptionKeys(env = process.env) {
  const current = String(env[ENCRYPTION_KEY_ENV] || '').trim();
  const previous = String(env[PREVIOUS_KEYS_ENV] || '')
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);
  if (!current && previous.length)
    throw new Error(`Set ${ENCRYPTION_KEY_ENV} as well as ${PREVIOUS_KEYS_ENV}`);
  return {
    key: current ? keyBytes(current, ENCRYPTION_KEY_ENV) : null,
    previousKeys: previous.map(value => keyBytes(value, PREVIOUS_KEYS_ENV)),
  };
}

function organizationRecordsConfig(env = process.env) {
  const keys = encryptionKeys(env);
  const project = supabaseUsersConfig(env);
  if (!project) return null;
  if (!keys.key) return { disabled: `${ENCRYPTION_KEY_ENV} is not set` };
  return { ...project, encryptionKey: keys.key, previousKeys: keys.previousKeys };
}

module.exports = {
  organizationRecordsConfig,
  encryptionKeys,
  ENCRYPTION_KEY_ENV,
  PREVIOUS_KEYS_ENV,
};
