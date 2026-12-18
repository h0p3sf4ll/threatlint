'use strict';

/**
 * Feature: tokens a desktop sign-in keeps at rest are sealed with the keychain's secretBox, or kept
 * plain without one, and a sealed record is never read or rewritten in a weaker form
 * (web/lib/sealed-tokens.cjs). The mechanism is tested here once; the sign-ins that use it
 * (shared-library-session, organization-sign-in-session) check only their wiring.
 *
 * The box is the shared fake (helpers/secret-box.cjs). Nothing touches a file or the network.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  PROTECTIONS,
  secretBoxOf,
  protectionOf,
  readable,
  sealTokens,
  openTokens,
} = require('../lib/sealed-tokens.cjs');
const { fakeBox } = require('./helpers/secret-box.cjs');

const PLAIN = Object.freeze({ refreshToken: 'refresh-1', accessToken: 'access-1' });

describe('Feature: which box and which protection', () => {
  it('Scenario: Given a value when it is offered as a box then only one with encrypt and decrypt is a box', () => {
    const box = fakeBox();
    assert.equal(secretBoxOf(box), box);
    for (const value of [null, undefined, {}, { encrypt() {} }, { decrypt() {} }, 'box'])
      assert.equal(secretBoxOf(value), null, String(value));
    assert.equal(protectionOf(box), 'safeStorage');
    assert.equal(protectionOf(null), 'file');
    assert.deepEqual([...PROTECTIONS], ['safeStorage', 'file']);
  });

  it('Scenario: Given each protection with and without a box when asked whether it is readable then a sealed record needs a box', () => {
    for (const [protection, box, expected] of [
      ['file', null, true],
      ['file', fakeBox(), true],
      ['safeStorage', fakeBox(), true],
      ['safeStorage', null, false],
      ['other', fakeBox(), false],
    ])
      assert.equal(readable(protection, box), expected, `${protection} ${Boolean(box)}`);
  });
});

describe('Feature: sealing and opening tokens', () => {
  it('Scenario: Given a box when tokens are sealed then only ciphertext is kept, in order, and opening them answers the plain tokens', async () => {
    const box = fakeBox();
    const sealed = await sealTokens(box, PLAIN);
    assert.equal(sealed.protection, 'safeStorage');
    assert.deepEqual(box.encrypted, ['refresh-1', 'access-1']);
    for (const value of Object.values(sealed.tokens)) assert.equal(value.includes('-1'), false);
    const opened = await openTokens(box, sealed.protection, sealed.tokens);
    assert.deepEqual(opened, { tokens: { ...PLAIN }, reEncrypt: false });
    assert.deepEqual(box.decrypted, ['refresh-1', 'access-1']);
  });

  it('Scenario: Given no box when tokens are sealed then they stay plain under protection file, and an empty token stays empty either way', async () => {
    assert.deepEqual(await sealTokens(null, PLAIN), { protection: 'file', tokens: { ...PLAIN } });
    const box = fakeBox();
    const sealed = await sealTokens(box, { refreshToken: 'refresh-1', accessToken: '' });
    assert.equal(sealed.tokens.accessToken, '');
    assert.deepEqual(box.encrypted, ['refresh-1']);
    const opened = await openTokens(box, 'safeStorage', sealed.tokens);
    assert.deepEqual(opened.tokens, { refreshToken: 'refresh-1', accessToken: '' });
    assert.deepEqual(await openTokens(null, 'file', PLAIN), {
      tokens: { ...PLAIN },
      reEncrypt: false,
    });
  });

  it('Scenario: Given a box whose key has rotated when tokens are opened then reEncrypt is answered', async () => {
    const box = fakeBox();
    const sealed = await sealTokens(box, PLAIN);
    box.rotate = true;
    assert.deepEqual(await openTokens(box, 'safeStorage', sealed.tokens), {
      tokens: { ...PLAIN },
      reEncrypt: true,
    });
  });

  it('Scenario: Given a broken box, no box for a sealed record, or a box that answers no text when used then it throws', async () => {
    const box = fakeBox();
    const sealed = await sealTokens(box, PLAIN);
    box.broken = true;
    await assert.rejects(openTokens(box, 'safeStorage', sealed.tokens), /cannot decrypt/);
    await assert.rejects(openTokens(null, 'safeStorage', sealed.tokens), TypeError);
    const silent = { encrypt: async () => undefined, decrypt: async () => ({}) };
    await assert.rejects(sealTokens(silent, PLAIN), /answered no ciphertext/);
    await assert.rejects(openTokens(silent, 'safeStorage', sealed.tokens), /answered no text/);
  });
});
