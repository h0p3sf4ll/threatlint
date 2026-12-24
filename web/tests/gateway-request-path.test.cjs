'use strict';

/**
 * Specification of the one reading of a request's address (web/lib/gateway/request-path.cjs): which
 * targets are a plain path, and which are refused because two readers could understand them differently.
 * What the gateway does with a refused one, over real loopback requests, is in gateway-boundary-pins.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { requestPath, withoutParameter } = require('../lib/gateway/request-path.cjs');

const MEMBER = '/api/access/members/ad%7Cacme%7CACME%5Cbob%2Fx';

describe('Feature: one reading of a request path', () => {
  it('Scenario: Given ordinary addresses when they are read then the path and the query come back exactly as sent', () => {
    for (const [pathname, search] of [
      ['/', ''],
      ['/c/acme/', ''],
      ['/API/Agents/', ''],
      ['/api/agents', '?view=full&next=/a/../b%2f%5c//'],
      ['/api/sidekick/loadouts/Q3%20plan%20%2B%20caf%C3%A9', ''],
      ['/api/sidekick/loadouts/...', '?'],
      ['/api/trackers/github%7C100%25/sync', ''],
    ])
      assert.deepEqual(requestPath('GET', pathname + search), { pathname, search });
  });

  it('Scenario: Given an address that readers could understand differently when it is read then it is refused', () => {
    for (const target of [
      undefined,
      '',
      '*',
      'api/agents',
      'http://127.0.0.1/api/agents',
      '//',
      '//api/runtime/scans',
      '/api//runtime/scans',
      '/api/runtime/scans//',
      '/api/shared-library/../runtime/scans',
      '/api/shared-library/./x',
      '/api/shared-library/..',
      '/api/shared-library/%2e%2e/runtime/scans',
      '/api/shared-library/.%2E/runtime/scans',
      '/api/shared-library%2f..%2Fruntime/scans',
      '/api/shared-library\\..\\runtime\\scans',
      '/api/shared-library%5c..%5Cruntime',
      '/%61pi/runtime/scans',
      '/api/runtime/scan%73',
      '/api/runtime/scans%00',
      '/api/runtime/scans%0a',
      '/api/runtime/%',
      '/api/runtime/%ff',
      '/api/runtime/scans#/x',
      '/api/runtime/scans?a=1#x',
      '/api/runtime/scans\u00a0',
      '/api/runtime/ scans',
    ])
      assert.equal(requestPath('POST', target), null, String(target));
  });

  it('Scenario: Given the user ID of a directory account when its member is removed then the ID may hold an encoded slash or backslash, and on no other request', () => {
    assert.deepEqual(requestPath('DELETE', MEMBER), { pathname: MEMBER, search: '' });
    for (const [method, target] of [
      ['GET', MEMBER],
      ['POST', MEMBER],
      ['DELETE', `${MEMBER}/more`],
      ['DELETE', '/api/access/members/..'],
      ['DELETE', '/api/access/members/%2e%2e'],
      ['DELETE', '/api/access/invitations/a%2Fb'],
    ])
      assert.equal(requestPath(method, target), null, `${method} ${target}`);
  });

  it('Scenario: Given a query when one parameter is taken out then every value of it goes and the rest stays', () => {
    assert.equal(withoutParameter('?_profile=a&view=full&_profile=b', '_profile'), '?view=full');
    assert.equal(withoutParameter('?_profile=a', '_profile'), '');
    assert.equal(withoutParameter('', '_profile'), '');
  });
});
