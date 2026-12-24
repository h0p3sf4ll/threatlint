'use strict';

/**
 * Feature: the shared library's project comes only from configuration, and only a usable pair turns
 * it on (web/lib/shared-library/config.cjs).
 *
 * Each scenario passes its own environment object and points THREATLINT_HOME at a private folder, so
 * no developer's org.json is read.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it, beforeEach, after } = require('node:test');
const {
  sharedLibraryConfig,
  SIGN_IN_ENV,
  PROJECT_HOST,
  PUBLISHABLE_KEY,
} = require('../lib/shared-library/config.cjs');
const { ENV } = require('../lib/org-config.cjs');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-shared-config-'));
const OWN_KEYS = [
  'THREATLINT_HOME',
  'THREATLINT_BUNDLED_ORG',
  'THREATLINT_SUPABASE_URL',
  'THREATLINT_SUPABASE_PUBLISHABLE_KEY',
  'THREATLINT_SUPABASE_ALLOWED_HOSTS',
  'THREATLINT_SUPABASE_SIGN_IN',
];
const original = Object.fromEntries(OWN_KEYS.map(key => [key, process.env[key]]));
const URL_VALUE = 'https://abcdefghijklmnopqrst.supabase.co';
const KEY_VALUE = 'sb_publishable_example';
const HOST = 'abcdefghijklmnopqrst.supabase.co';
const jwt = claims =>
  [{ alg: 'HS256', typ: 'JWT' }, claims]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.') + '.c2lnbmF0dXJl';
const pair = (url, key, extra = {}) => ({
  THREATLINT_SUPABASE_URL: url,
  THREATLINT_SUPABASE_PUBLISHABLE_KEY: key,
  ...extra,
});

describe('Feature: the shared library project is configured, off, or refused with a reason', () => {
  beforeEach(() => {
    for (const key of OWN_KEYS) delete process.env[key];
    process.env.THREATLINT_HOME = home;
    fs.rmSync(path.join(home, 'org.json'), { force: true });
  });
  after(() => {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('Scenario: Given org-config when its environment names are read then the URL and key have their own variables and are no setup-link setting', () => {
    assert.equal(ENV.supabaseUrl, 'THREATLINT_SUPABASE_URL');
    assert.equal(ENV.supabasePublishableKey, 'THREATLINT_SUPABASE_PUBLISHABLE_KEY');
    const { parseSetupCode } = require('../lib/org-config.cjs');
    const code = Buffer.from(
      JSON.stringify({
        awsStartUrl: 'https://example.awsapps.com/start',
        awsSsoRegion: 'us-east-1',
        supabaseUrl: 'https://zzzzzzzzzzzzzzzzzzzz.supabase.co',
        supabasePublishableKey: KEY_VALUE,
      }),
    ).toString('base64url');
    const parsed = parseSetupCode(code);
    assert.equal(Object.hasOwn(parsed, 'supabaseUrl'), false);
    assert.equal(Object.hasOwn(parsed, 'supabasePublishableKey'), false);
  });

  it('Scenario: Given org-config when the sign-in method is named then it has its own variable and a setup link cannot set it', () => {
    assert.equal(ENV.supabaseSignIn, 'THREATLINT_SUPABASE_SIGN_IN');
    assert.equal(SIGN_IN_ENV, ENV.supabaseSignIn);
    const { parseSetupCode } = require('../lib/org-config.cjs');
    const code = Buffer.from(
      JSON.stringify({
        awsStartUrl: 'https://example.awsapps.com/start',
        awsSsoRegion: 'us-east-1',
        supabaseSignIn: 'github',
      }),
    ).toString('base64url');
    assert.equal(Object.hasOwn(parseSetupCode(code), 'supabaseSignIn'), false);
  });

  it('Scenario: Given the sign-in method in the environment, the home org.json or the bundled org.json when read then the environment wins, then the home file, then the bundled one for its own project only, and email is the default', () => {
    const bundledFile = path.join(home, 'bundled-org.json');
    try {
      assert.equal(sharedLibraryConfig(pair(URL_VALUE, KEY_VALUE)).signIn, 'email');
      const bundled = { url: URL_VALUE, key: KEY_VALUE, host: HOST, signIn: 'github' };
      fs.writeFileSync(
        bundledFile,
        JSON.stringify({
          supabaseUrl: URL_VALUE,
          supabasePublishableKey: KEY_VALUE,
          supabaseSignIn: 'github',
        }),
      );
      process.env.THREATLINT_BUNDLED_ORG = bundledFile;
      assert.deepEqual(sharedLibraryConfig({}), bundled);
      assert.deepEqual(sharedLibraryConfig(pair(`${URL_VALUE}/`, '')), bundled);
      // A project of the person's own takes neither the method nor the key of the bundled one.
      const own = 'https://zzzzzzzzzzzzzzzzzzzz.supabase.co';
      const answer = sharedLibraryConfig(pair(own, 'sb_publishable_own'));
      assert.deepEqual(
        [answer.url, answer.key, answer.signIn],
        [own, 'sb_publishable_own', 'email'],
      );
      assert.match(sharedLibraryConfig(pair(own, '')).error, /key/);
      fs.writeFileSync(path.join(home, 'org.json'), JSON.stringify({ supabaseSignIn: 'email' }));
      assert.equal(sharedLibraryConfig(pair(URL_VALUE, KEY_VALUE)).signIn, 'email');
      const env = pair(URL_VALUE, KEY_VALUE, { THREATLINT_SUPABASE_SIGN_IN: 'GitHub ' });
      assert.equal(sharedLibraryConfig(env).signIn, 'github', 'case and spaces do not matter');
    } finally {
      fs.rmSync(bundledFile, { force: true });
    }
  });

  it('Scenario: Given a sign-in method that is neither github nor email when read then the library is refused with the reason, and the value is not echoed', () => {
    for (const value of ['auth0', 'magic-link', 'githubSECRET']) {
      const answer = sharedLibraryConfig(
        pair(URL_VALUE, KEY_VALUE, { THREATLINT_SUPABASE_SIGN_IN: value }),
      );
      assert.deepEqual(answer, {
        error:
          'Check the sign-in method (THREATLINT_SUPABASE_SIGN_IN or supabaseSignIn in org.json): use github or email.',
      });
    }
    // Without a project the method alone turns nothing on.
    assert.equal(sharedLibraryConfig({ THREATLINT_SUPABASE_SIGN_IN: 'github' }), null);
  });

  it('Scenario: Given the release check when it validates a project then the same host and key rules are exported', () => {
    assert.equal(PROJECT_HOST.test('abcdefghijklmnopqrst.supabase.co'), true);
    assert.equal(PROJECT_HOST.test('abcdefghijklmnopqrst.supabase.co.example.com'), false);
    assert.equal(PROJECT_HOST.test('ABCDEFGHIJKLMNOPQRST.supabase.co'), false);
    assert.equal(PUBLISHABLE_KEY.test(KEY_VALUE), true);
    assert.equal(PUBLISHABLE_KEY.test('sb_secret_0123456789abcdef'), false);
    assert.equal(PUBLISHABLE_KEY.test('sb_publishable_has spaces'), false);
  });

  it('Scenario: Given neither value when the configuration is read then the shared library is off (null)', () => {
    assert.equal(sharedLibraryConfig({}), null);
    assert.equal(sharedLibraryConfig(pair('  ', '')), null);
  });

  it('Scenario: Given a project URL and a publishable key when read then the origin, key and host come back', () => {
    assert.deepEqual(sharedLibraryConfig(pair(URL_VALUE, KEY_VALUE)), {
      url: URL_VALUE,
      key: KEY_VALUE,
      host: 'abcdefghijklmnopqrst.supabase.co',
      signIn: 'email',
    });
    // A trailing slash is the same origin.
    assert.equal(sharedLibraryConfig(pair(`${URL_VALUE}/`, KEY_VALUE)).url, URL_VALUE);
  });

  it('Scenario: Given the values only in org.json when read then they are used, and the environment wins over the file', () => {
    fs.writeFileSync(
      path.join(home, 'org.json'),
      JSON.stringify({ supabaseUrl: URL_VALUE, supabasePublishableKey: KEY_VALUE }),
    );
    assert.equal(sharedLibraryConfig({}).host, 'abcdefghijklmnopqrst.supabase.co');
    const other = 'https://bbbbbbbbbbbbbbbbbbbb.supabase.co';
    assert.equal(
      sharedLibraryConfig({ THREATLINT_SUPABASE_URL: other }).host,
      'bbbbbbbbbbbbbbbbbbbb.supabase.co',
    );
  });

  it('Scenario: Given a legacy anon JWT when read then it is accepted', () => {
    const key = jwt({ role: 'anon', iss: 'supabase' });
    assert.equal(sharedLibraryConfig(pair(URL_VALUE, key)).key, key);
  });

  it('Scenario: Given only one of the two values when read then the error names the missing one', () => {
    assert.match(sharedLibraryConfig(pair(URL_VALUE, '')).error, /shared library key/);
    assert.match(sharedLibraryConfig(pair('', KEY_VALUE)).error, /shared library URL/);
  });

  it('Scenario: Given a URL that is not an https project origin when read then it is refused with the reason', () => {
    for (const [url, reason] of [
      ['http://abcdefghijklmnopqrst.supabase.co', /https:\/\//],
      ['https://user:pw@abcdefghijklmnopqrst.supabase.co', /user name or password/],
      [`${URL_VALUE}/rest/v1`, /no path/],
      [`${URL_VALUE}/?x=1`, /project URL alone/],
      [`${URL_VALUE}/#top`, /project URL alone/],
      [`${URL_VALUE}?`, /project URL alone/],
      [`${URL_VALUE} `.repeat(2), /project URL alone/],
      ['https://abcdefghijklmnopqrst.supabase.co.example.com', /not a Supabase project host/],
      ['https://short.supabase.co', /not a Supabase project host/],
      ['https://ABCDEFGHIJKLMNOPQRST.supabase.co:8443', /not a Supabase project host/],
      ['https://supabase.example.com', /THREATLINT_SUPABASE_ALLOWED_HOSTS/],
      ['not a url', /project URL alone|not a URL/],
    ]) {
      const answer = sharedLibraryConfig(pair(url, KEY_VALUE));
      assert.deepEqual(Object.keys(answer), ['error'], url);
      assert.match(answer.error, reason, url);
    }
  });

  it('Scenario: Given a custom domain listed in THREATLINT_SUPABASE_ALLOWED_HOSTS when read then it is accepted, port included', () => {
    const env = pair('https://Supabase.Example.com:8443', KEY_VALUE, {
      THREATLINT_SUPABASE_ALLOWED_HOSTS: 'other.example.com, supabase.example.com:8443',
    });
    assert.deepEqual(sharedLibraryConfig(env), {
      url: 'https://supabase.example.com:8443',
      key: KEY_VALUE,
      host: 'supabase.example.com:8443',
      signIn: 'email',
    });
  });

  it('Scenario: Given a secret key, a service_role or authenticated JWT, or any other text when read then it is refused, named, and never echoed', () => {
    for (const [key, reason] of [
      ['sb_secret_0123456789abcdefSECRET', /Supabase secret key.*bypasses row-level security/],
      [jwt({ role: 'service_role' }), /service_role key.*rotate the service_role key/],
      [jwt({ role: 'authenticated' }), /authenticated key, not the anon key/],
      [jwt({ role: 'Robert"); --' }), /unknown key, not the anon key/],
      [jwt({ sub: 'no-role' }), /key, not the anon key/],
      ['not-a-key-SECRETVALUE', /not a Supabase publishable key/],
      ['sb_publishable_has spaces', /not a Supabase publishable key/],
    ]) {
      const answer = sharedLibraryConfig(pair(URL_VALUE, key));
      assert.deepEqual(Object.keys(answer), ['error'], key);
      assert.match(answer.error, reason, key);
      assert.equal(answer.error.includes(key), false, 'the key is never echoed');
      assert.equal(/SECRET|c2lnbmF0dXJl/.test(answer.error), false, 'no part of the key is echoed');
    }
  });
});
