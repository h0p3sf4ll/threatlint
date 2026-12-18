'use strict';

/**
 * Specification of the gateway's origin policy (web/lib/gateway/origin-policy.cjs): which configured web
 * origins are accepted, and which requests the origin guard admits. Pure functions over plain request
 * objects; no server is started.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { webOrigin, originAllowed } = require('../lib/gateway/origin-policy.cjs');
const { LOOPBACK_HOSTS } = require('../lib/http.cjs');

const ORIGIN = new URL('http://127.0.0.1:4100');

function request({ method = 'GET', path = '/healthz', headers = {} } = {}) {
  return { method, path, headers: { host: '127.0.0.1:4100', ...headers } };
}

const NAVIGATION = {
  'sec-fetch-site': 'cross-site',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-dest': 'document',
};

describe('Feature: the one loopback set the gateway shares with the local runner', () => {
  it('Scenario: Given LOOPBACK_HOSTS from lib/http.cjs when it is read then it holds exactly 127.0.0.1, [::1] and localhost, the hosts on which the gateway allows plain HTTP and process mode', () => {
    assert.deepEqual([...LOOPBACK_HOSTS].sort(), ['127.0.0.1', '[::1]', 'localhost']);
    for (const host of LOOPBACK_HOSTS)
      assert.equal(webOrigin(`http://${host}:3000`).hostname, host);
    assert.throws(() => webOrigin('http://127.0.0.2:3000'), /require an HTTPS origin/);
  });
});

describe('Feature: the configured web origin', () => {
  it('Scenario: Given HTTPS or loopback HTTP origins when parsed then each is accepted as a URL', () => {
    for (const value of [
      'https://app.threatlint.dev',
      'https://app.threatlint.dev/',
      'http://127.0.0.1:3000',
      'http://localhost:3000',
      'http://[::1]:3000',
    ])
      assert.equal(webOrigin(value).href.replace(/\/$/, ''), value.replace(/\/$/, ''), value);
  });

  it('Scenario: Given origins with userinfo, a path, a query, a fragment or another scheme when parsed then each is refused with the configuration message', () => {
    for (const value of [
      'https://user@app.threatlint.dev',
      'https://user:secret@app.threatlint.dev',
      'https://app.threatlint.dev/workbench',
      'https://app.threatlint.dev/?a=1',
      'https://app.threatlint.dev/#top',
      'ftp://app.threatlint.dev',
      'javascript:alert(1)',
    ])
      assert.throws(
        () => webOrigin(value),
        /^Error: Set THREATLINT_WEB_ORIGIN to the externally visible HTTP\(S\) origin$/,
        value,
      );
  });

  it('Scenario: Given a public HTTP origin, including a look-alike of a loopback name, when parsed then HTTPS is required', () => {
    for (const value of [
      'http://app.threatlint.dev',
      'http://127.0.0.2:3000',
      'http://localhost.evil.example',
      'http://0.0.0.0:3000',
    ])
      assert.throws(
        () => webOrigin(value),
        /^Error: Public web deployments require an HTTPS origin$/,
        value,
      );
  });
});

describe('Feature: the origin guard admits only its own origin', () => {
  it('Scenario: Given a same-origin read without Origin, or with its own Origin, when guarded then it is admitted', () => {
    assert.equal(originAllowed(ORIGIN, request()), true);
    assert.equal(originAllowed(ORIGIN, request({ headers: { origin: ORIGIN.origin } })), true);
  });

  it('Scenario: Given a Host that differs only by letter case when guarded then it is admitted', () => {
    const named = new URL('http://localhost:4100');
    assert.equal(originAllowed(named, request({ headers: { host: 'LocalHost:4100' } })), true);
  });

  it('Scenario: Given foreign, look-alike, userinfo, other-port or missing Hosts when guarded then each is refused', () => {
    for (const host of [
      'evil.example:4100',
      '127.0.0.1:4100.evil.example',
      'user@127.0.0.1:4100',
      '127.0.0.1:4101',
      '127.0.0.1',
      undefined,
    ])
      assert.equal(originAllowed(ORIGIN, request({ headers: { host } })), false, String(host));
  });

  it('Scenario: Given foreign, null, look-alike or trailing-slash Origins when guarded then reads and mutations are refused', () => {
    for (const origin of [
      'https://evil.example',
      'null',
      'http://127.0.0.1:4100.evil.example',
      'https://127.0.0.1:4100',
      'http://127.0.0.1:4100/',
    ]) {
      assert.equal(originAllowed(ORIGIN, request({ headers: { origin } })), false, origin);
      assert.equal(
        originAllowed(ORIGIN, request({ method: 'POST', headers: { origin } }), true),
        false,
        origin,
      );
    }
  });

  it('Scenario: Given a mutation without Origin when guarded then it is refused, and with its own Origin admitted', () => {
    assert.equal(originAllowed(ORIGIN, request({ method: 'POST' }), true), false);
    assert.equal(
      originAllowed(ORIGIN, request({ method: 'POST', headers: { origin: ORIGIN.origin } }), true),
      true,
    );
  });

  it('Scenario: Given cross-site top-level document navigations to entry pages when guarded then they are admitted, and every other cross-site request is refused', () => {
    for (const path of [
      '/',
      '/login',
      '/login.html',
      '/invite',
      '/c/acme',
      '/c/acme/',
      '/c/acme/login',
    ])
      assert.equal(originAllowed(ORIGIN, request({ path, headers: NAVIGATION })), true, path);
    for (const [name, value] of [
      ['an API path', request({ path: '/healthz', headers: NAVIGATION })],
      ['a nested company path', request({ path: '/c/acme/x', headers: NAVIGATION })],
      ['a path under /invite', request({ path: '/invite/x', headers: NAVIGATION })],
      [
        'a fetch of /invite',
        request({ path: '/invite', headers: { 'sec-fetch-site': 'cross-site' } }),
      ],
      [
        'a frame',
        request({ path: '/login', headers: { ...NAVIGATION, 'sec-fetch-dest': 'iframe' } }),
      ],
      ['a fetch', request({ path: '/login', headers: { 'sec-fetch-site': 'cross-site' } })],
      ['a POST navigation', request({ method: 'POST', path: '/login', headers: NAVIGATION })],
    ])
      assert.equal(originAllowed(ORIGIN, value), false, name);
    assert.equal(
      originAllowed(
        ORIGIN,
        request({
          method: 'POST',
          path: '/login',
          headers: { ...NAVIGATION, origin: ORIGIN.origin },
        }),
        true,
      ),
      false,
      'a cross-site mutation is refused even with its own Origin',
    );
  });

  it('Scenario: Given an Authorization bearer and no Cookie (the desktop app) when guarded then Origin and Sec-Fetch are not required, but the Host still is; with a Cookie as well the browser rules apply', () => {
    const BEARER = { authorization: 'Bearer fixture-token' };
    for (const [name, value, mutation, admitted] of [
      ['a mutation without Origin', request({ method: 'POST', headers: BEARER }), true, true],
      [
        'a cross-site fetch',
        request({ headers: { ...BEARER, 'sec-fetch-site': 'cross-site' } }),
        false,
        true,
      ],
      [
        'another Host',
        request({ method: 'POST', headers: { ...BEARER, host: 'evil.example:4100' } }),
        true,
        false,
      ],
      [
        'a Cookie as well, a mutation without Origin',
        request({ method: 'POST', headers: { ...BEARER, cookie: 'threatlint_session=x' } }),
        true,
        false,
      ],
      [
        'a Cookie as well, cross-site',
        request({ headers: { ...BEARER, cookie: 'a=b', 'sec-fetch-site': 'cross-site' } }),
        false,
        false,
      ],
      [
        'Basic credentials, not a bearer',
        request({ method: 'POST', headers: { authorization: 'Basic eDp5' } }),
        true,
        false,
      ],
      [
        'an empty bearer',
        request({ method: 'POST', headers: { authorization: 'Bearer ' } }),
        true,
        false,
      ],
    ])
      assert.equal(originAllowed(ORIGIN, value, mutation), admitted, name);
  });
});
