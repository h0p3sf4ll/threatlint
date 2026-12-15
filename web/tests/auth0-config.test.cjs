'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  auth0Configuration,
  permittedSubject,
  recordedSubject,
} = require('../lib/auth0-config.cjs');
const origin = new URL('https://app.threatlint.dev');

test('public Auth0 configuration defaults to advertising GitLab only', () => {
  const config = auth0Configuration(origin, {}, {});
  assert.deepEqual(config.enabledProviders, ['gitlab']);
  assert.equal(config.connections.gitlab, 'gitlab');
  assert.equal('google' in config.connections, false);
  assert.equal(
    auth0Configuration(origin, {}, { AUTH0_GITLAB_CONNECTION: 'gitlab-self-managed' }).connections
      .gitlab,
    'gitlab-self-managed',
  );
  assert.equal(config.redirectUri, 'https://app.threatlint.dev/');
});

test('operators explicitly advertise configured social and enterprise providers without management credentials', () => {
  const config = auth0Configuration(
    origin,
    {},
    {
      AUTH0_ENABLED_PROVIDERS: 'gitlab, apple,github,sso',
      AUTH0_GITHUB_CONNECTION: 'github-production',
    },
  );
  assert.deepEqual(config.enabledProviders, ['gitlab', 'apple', 'github', 'sso']);
  assert.deepEqual(
    auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: 'github,gitlab,sso,anonymous' })
      .enabledProviders,
    ['github', 'gitlab', 'sso', 'anonymous'],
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
    'gitlab,',
    ',gitlab',
    'gitlab,gitlab',
    'gitlab,password',
    'GitLab',
    'x'.repeat(129),
  ]) {
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /AUTH0_ENABLED_PROVIDERS/,
    );
  }
  for (const enabledProviders of [[], ['gitlab', 'gitlab'], ['invalid'], 7, false]) {
    assert.throws(
      () => auth0Configuration(origin, { enabledProviders }, {}),
      /AUTH0_ENABLED_PROVIDERS/,
    );
  }
});

test('a provider list that still names Google fails startup and says what replaces it', () => {
  for (const value of ['google', 'google,github', 'sso, google']) {
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /Google sign-in was removed: replace google with gitlab in AUTH0_ENABLED_PROVIDERS/,
    );
  }
  assert.throws(
    () => auth0Configuration(origin, { enabledProviders: ['google'] }, {}),
    /Google sign-in was removed/,
  );
});

test('Google subjects never sign in but saved ones stay readable; GitLab custom social subjects sign in', () => {
  for (const subject of ['oauth2|gitlab|12345', 'oauth2|gitlab-self-managed|7', 'github|1'])
    assert.equal(permittedSubject(subject), true, subject);
  assert.equal(permittedSubject('google-oauth2|alice'), false);
  assert.equal(recordedSubject('google-oauth2|alice'), true);
  for (const subject of ['oauth2|gitlab|12345', 'apple|1'])
    assert.equal(recordedSubject(subject), true, subject);
  for (const subject of ['auth0|local', 'google-oauth2|', 'google-oauth2|a b', 'gitlab|1', ''])
    assert.equal(recordedSubject(subject), false, subject);
});
