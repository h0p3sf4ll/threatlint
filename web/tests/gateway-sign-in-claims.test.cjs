'use strict';

/**
 * Specification of signInClaimsAccepted (web/lib/gateway/account-routes.cjs), the gateway's own check of
 * Auth0 access-token claims after the SDK has verified the signature. Several rows here cannot be reached
 * over HTTP, because the SDK already refuses them (a foreign issuer), so this is the only place they are
 * pinned.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { signInClaimsAccepted } = require('../lib/gateway/account-routes.cjs');

const EXPECTED = { issuer: 'https://tenant.auth0.test/', clientId: 'fixture-client' };
const VALID = Object.freeze({
  iss: 'https://tenant.auth0.test/',
  sub: 'oauth2|example|alice',
  azp: 'fixture-client',
  exp: 1_900_000_000,
});

describe('Feature: the gateway accepts only interactive federated sign-in claims', () => {
  it('Scenario: Given the tenant issuer, the client as azp or as client_id alone, a federated subject and an integer expiry, then the claims are accepted', () => {
    assert.equal(signInClaimsAccepted(VALID, EXPECTED), true);
    const { azp: _azp, ...withoutAzp } = VALID;
    assert.equal(
      signInClaimsAccepted({ ...withoutAzp, client_id: 'fixture-client' }, EXPECTED),
      true,
    );
    assert.equal(
      signInClaimsAccepted({ ...VALID, client_id: 'fixture-client' }, EXPECTED),
      true,
      'azp and client_id may both name the client',
    );
    for (const sub of ['github|alice', 'apple|alice', 'samlp|acme|alice'])
      assert.equal(signInClaimsAccepted({ ...VALID, sub }, EXPECTED), true, sub);
  });

  it('Scenario: Given an issuer that is foreign, lacks its trailing slash, differs in case or is missing, then the claims are refused', () => {
    for (const iss of [
      'https://other-tenant.auth0.test/',
      'https://tenant.auth0.test',
      'https://TENANT.auth0.test/',
      'http://tenant.auth0.test/',
      undefined,
    ])
      assert.equal(signInClaimsAccepted({ ...VALID, iss }, EXPECTED), false, String(iss));
  });

  it('Scenario: Given another client, disagreeing azp and client_id, or no client at all, then the claims are refused', () => {
    const { azp: _azp, ...withoutAzp } = VALID;
    for (const [name, claims] of [
      ['another azp', { ...VALID, azp: 'other-client' }],
      ['client_id that disagrees with azp', { ...VALID, client_id: 'other-client' }],
      ['only another client_id', { ...withoutAzp, client_id: 'other-client' }],
      ['no client', withoutAzp],
    ])
      assert.equal(signInClaimsAccepted(claims, EXPECTED), false, name);
  });

  it('Scenario: Given the SPA and the desktop app (two Auth0 clients of one tenant), then each exchange accepts only its own client', () => {
    const DESKTOP = { ...EXPECTED, clientId: 'fixture-desktop-client' };
    for (const [name, claims, expected, accepted] of [
      [
        'the desktop client on the desktop exchange',
        { ...VALID, azp: 'fixture-desktop-client' },
        DESKTOP,
        true,
      ],
      [
        'the desktop client on the SPA exchange',
        { ...VALID, azp: 'fixture-desktop-client' },
        EXPECTED,
        false,
      ],
      ['the SPA client on the desktop exchange', VALID, DESKTOP, false],
      [
        'azp of one client and client_id of the other',
        { ...VALID, azp: 'fixture-desktop-client', client_id: 'fixture-client' },
        DESKTOP,
        false,
      ],
    ])
      assert.equal(signInClaimsAccepted(claims, expected), accepted, name);
  });

  it('Scenario: Given a database, machine or malformed subject, client credentials or a delegated actor, then the claims are refused', () => {
    for (const [name, claims] of [
      ['a database subject', { ...VALID, sub: 'auth0|database-user' }],
      ['a Google subject, whose sign-in was removed', { ...VALID, sub: 'google-oauth2|alice' }],
      ['a machine subject', { ...VALID, sub: 'fixture-client@clients' }],
      ['an empty subject', { ...VALID, sub: '' }],
      ['a subject with a space', { ...VALID, sub: 'github|alice smith' }],
      ['a numeric subject', { ...VALID, sub: 42 }],
      ['client credentials', { ...VALID, gty: 'client-credentials' }],
      ['a delegated actor', { ...VALID, act: { sub: 'github|boss' } }],
    ])
      assert.equal(signInClaimsAccepted(claims, EXPECTED), false, name);
  });

  it('Scenario: Given an expiry that is missing, fractional, a string or beyond safe integers, then the claims are refused', () => {
    for (const exp of [undefined, 1_900_000_000.5, '1900000000', Number.MAX_SAFE_INTEGER + 1, NaN])
      assert.equal(signInClaimsAccepted({ ...VALID, exp }, EXPECTED), false, String(exp));
  });
});
