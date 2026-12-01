'use strict';

/**
 * One valid runtime authentication object per type in lib/runtime.cjs AUTH_TYPES. Scenarios that walk
 * every type read them from here, so a new type needs one fixture, not one per test file.
 */
const VALID_AUTH = {
  none: { type: 'none' },
  bearer: { type: 'bearer', token: 't' },
  basic: { type: 'basic', username: 'u', password: 'p' },
  'api-key': { type: 'api-key', name: 'X-Key', value: 'v', location: 'header' },
  headers: { type: 'headers', headers: { 'X-Test': '1' } },
  cookie: { type: 'cookie', cookie: 'a=b' },
  'oauth-client-credentials': {
    type: 'oauth-client-credentials',
    tokenUrl: 'https://id.example/token',
    clientId: 'c',
    clientSecret: 's',
  },
  'oauth-refresh-token': {
    type: 'oauth-refresh-token',
    tokenUrl: 'https://id.example/token',
    clientId: 'c',
    refreshToken: 'r',
  },
  'oauth-password': {
    type: 'oauth-password',
    tokenUrl: 'https://id.example/token',
    clientId: 'c',
    username: 'u',
    password: 'p',
  },
  'form-login': {
    type: 'form-login',
    loginUrl: 'https://app.example/login',
    username: 'u',
    password: 'p',
  },
  mtls: {
    type: 'mtls',
    cert: '-----BEGIN CERTIFICATE-----\nx',
    key: '-----BEGIN PRIVATE KEY-----\nx',
  },
  'browser-state': {
    type: 'browser-state',
    storageState: { cookies: [{ name: 's', value: 'v', domain: 'app.example' }] },
  },
  'browser-session': { type: 'browser-session', sessionId: '00000000-0000-4000-8000-000000000000' },
};

module.exports = { VALID_AUTH };
