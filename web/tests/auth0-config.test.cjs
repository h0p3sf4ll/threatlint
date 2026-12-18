'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  auth0Configuration,
  permittedSubject,
  recordedSubject,
} = require('../lib/auth0-config.cjs');
const origin = new URL('https://app.threatlint.dev');

test('public Auth0 configuration defaults to advertising GitHub only', () => {
  const config = auth0Configuration(origin, {}, {});
  assert.deepEqual(config.enabledProviders, ['github']);
  assert.deepEqual(config.connections, { apple: 'apple', github: 'github' });
  assert.equal(config.redirectUri, 'https://app.threatlint.dev/');
});

test('operators explicitly advertise configured social and enterprise providers without management credentials', () => {
  const config = auth0Configuration(
    origin,
    {},
    {
      AUTH0_ENABLED_PROVIDERS: 'github, apple,sso',
      AUTH0_GITHUB_CONNECTION: 'github-production',
    },
  );
  assert.deepEqual(config.enabledProviders, ['github', 'apple', 'sso']);
  assert.deepEqual(
    auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: 'github,sso,anonymous' })
      .enabledProviders,
    ['github', 'sso', 'anonymous'],
  );
  assert.equal('anonymous' in config.connections, false);
  assert.equal(config.connections.github, 'github-production');
  assert.deepEqual(auth0Configuration(origin, { enabledProviders: ['sso'] }, {}).enabledProviders, [
    'sso',
  ]);
});

test('unknown, empty and duplicate provider lists fail startup instead of advertising broken choices', () => {
  for (const value of [
    '',
    ' ',
    'github,',
    ',github',
    'github,github',
    'github,password',
    'GitHub',
    'x'.repeat(129),
  ]) {
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /AUTH0_ENABLED_PROVIDERS/,
    );
  }
  for (const enabledProviders of [[], ['github', 'github'], ['invalid'], 7, false]) {
    assert.throws(
      () => auth0Configuration(origin, { enabledProviders }, {}),
      /AUTH0_ENABLED_PROVIDERS/,
    );
  }
});

test('a provider list that still names Google or GitLab fails startup and says what to change', () => {
  for (const value of ['google', 'google,github', 'sso, google']) {
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /Google sign-in was removed: replace google with github in AUTH0_ENABLED_PROVIDERS/,
    );
  }
  for (const value of ['gitlab', 'github,gitlab,sso,anonymous'])
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /GitLab sign-in was removed: take gitlab out of AUTH0_ENABLED_PROVIDERS/,
    );
  assert.throws(
    () => auth0Configuration(origin, { enabledProviders: ['google'] }, {}),
    /Google sign-in was removed/,
  );
  assert.throws(
    () => auth0Configuration(origin, { enabledProviders: ['gitlab'] }, {}),
    /GitLab sign-in was removed/,
  );
});

test('Google subjects never sign in but saved ones stay readable; GitHub and custom social subjects sign in', () => {
  for (const subject of ['github|1', 'oauth2|example|12345', 'apple|1'])
    assert.equal(permittedSubject(subject), true, subject);
  assert.equal(permittedSubject('google-oauth2|alice'), false);
  assert.equal(recordedSubject('google-oauth2|alice'), true);
  for (const subject of ['github|1', 'apple|1'])
    assert.equal(recordedSubject(subject), true, subject);
  for (const subject of ['auth0|local', 'google-oauth2|', 'google-oauth2|a b', 'gitlab|1', ''])
    assert.equal(recordedSubject(subject), false, subject);
});
