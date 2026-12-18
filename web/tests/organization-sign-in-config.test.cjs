'use strict';

/**
 * Feature: the gateway the desktop app signs in to comes only from configuration, and only an https
 * origin is used (web/lib/organization-sign-in/gateway-client.cjs gatewayConfig and gatewayOrigin).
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
  gatewayConfig,
  gatewayOrigin,
  DEFAULT_GATEWAY,
  URL_ENV,
} = require('../lib/organization-sign-in/gateway-client.cjs');
const { ENV, parseSetupCode } = require('../lib/org-config.cjs');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-gateway-config-'));
const OWN_KEYS = ['THREATLINT_HOME', 'THREATLINT_BUNDLED_ORG', URL_ENV];
const original = Object.fromEntries(OWN_KEYS.map(key => [key, process.env[key]]));
const saveOrg = values => fs.writeFileSync(path.join(home, 'org.json'), JSON.stringify(values));

describe('Feature: the desktop sign-in gateway is an https origin, or refused with a reason', () => {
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

  it('Scenario: Given org-config when its environment names are read then the gateway has its own variable and is no setup-link setting', () => {
    assert.equal(ENV.gatewayUrl, URL_ENV);
    const code = Buffer.from(
      JSON.stringify({
        awsStartUrl: 'https://example.awsapps.com/start',
        awsSsoRegion: 'us-east-1',
        gatewayUrl: 'https://other.example.test',
      }),
    ).toString('base64url');
    assert.equal(Object.hasOwn(parseSetupCode(code), 'gatewayUrl'), false);
  });

  it('Scenario: Given a gateway value when it is checked then only an https origin (http on a loopback host) is used, as its origin', () => {
    for (const [value, url] of [
      ['https://app.example.test', 'https://app.example.test'],
      ['https://app.example.test/', 'https://app.example.test'],
      ['https://APP.example.test:8443', 'https://app.example.test:8443'],
      ['http://127.0.0.1:4100', 'http://127.0.0.1:4100'],
      ['http://localhost:4100/', 'http://localhost:4100'],
      ['http://[::1]:4100', 'http://[::1]:4100'],
    ])
      assert.deepEqual(gatewayOrigin(value), { url }, value);
  });

  it('Scenario: Given a gateway value that is not an https origin when it is checked then it is refused, naming the setting and never the value', () => {
    for (const [value, problem] of [
      ['http://app.example.test', /must start with https/],
      ['ftp://app.example.test', /must start with https/],
      ['https://app.example.test/api', /with no path/],
      ['https://app.example.test/?next=1', /address alone/],
      ['https://app.example.test/#top', /address alone/],
      ['https://user:secret@app.example.test', /user name or password/],
      ['https://app.example.test /', /address alone/],
      ['app.example.test', /not a URL/],
      [`https://${'a'.repeat(2000)}.example.test`, /address alone/],
    ]) {
      const { url, error } = gatewayOrigin(value);
      assert.equal(url, undefined, value);
      assert.match(error, problem, value);
      assert.match(error, new RegExp(URL_ENV), value);
      assert.equal(error.includes('secret'), false, value);
    }
  });

  it('Scenario: Given the environment, org.json, the installer and nothing when the gateway is read then the environment wins, then org.json, then the installer, then the default', () => {
    assert.deepEqual(gatewayConfig({}), { url: DEFAULT_GATEWAY });
    assert.deepEqual(gatewayConfig({ [URL_ENV]: '   ' }), { url: DEFAULT_GATEWAY });
    const installer = path.join(home, 'installer-org.json');
    fs.writeFileSync(installer, JSON.stringify({ gatewayUrl: 'https://installer.example.test' }));
    process.env.THREATLINT_BUNDLED_ORG = installer;
    assert.deepEqual(gatewayConfig({}), { url: 'https://installer.example.test' });
    saveOrg({ gatewayUrl: 'https://saved.example.test/' });
    assert.deepEqual(gatewayConfig({}), { url: 'https://saved.example.test' });
    assert.deepEqual(gatewayConfig({ [URL_ENV]: ' https://env.example.test ' }), {
      url: 'https://env.example.test',
    });
    saveOrg({ gatewayUrl: 'http://saved.example.test' });
    assert.match(gatewayConfig({}).error, /must start with https/);
  });
});
