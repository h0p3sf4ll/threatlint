'use strict';

const { describe, it, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const {
  entraAccessToken,
  clearEntraTokens,
  AZURE_DEVOPS_SCOPE,
} = require('../lib/entra-signin.cjs');

// Every identifier, password and token below is synthetic; nothing reaches Microsoft Entra.
const ROW = Object.freeze({
  id: '00000000-0000-4000-8000-000000000001',
  tenantId: '11111111-2222-4333-8444-555555555555',
  clientId: '66666666-7777-4888-9999-000000000000',
  username: 'reviewer@example.com',
  password: 'synthetic password & more',
});
const NOW = 1_800_000_000_000;
const DESCRIPTION = 'AADSTS50076: synthetic description naming reviewer@example.com';
const answer = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const granted = (token = 'eyJ.synthetic.access-token', lifetime = 3600) =>
  answer({ token_type: 'Bearer', access_token: token, expires_in: lifetime });

/** A fetch stand-in recording { url, init, form } and answering with reply(callNumber). */
function entra(reply = () => granted()) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init, form: Object.fromEntries(new URLSearchParams(init.body)) });
    return reply(calls.length);
  };
  return { fetchImpl, calls };
}

describe('Feature: Azure DevOps password sign-in through Microsoft Entra', () => {
  beforeEach(() => clearEntraTokens());

  it('Scenario: Given an Entra password row, when a token is minted, then one form POST goes to the tenant token endpoint with the Azure DevOps scope and no refresh scope', async () => {
    const { fetchImpl, calls } = entra();
    const minted = await entraAccessToken(ROW, { fetchImpl, now: () => NOW });
    assert.deepEqual(minted, { token: 'eyJ.synthetic.access-token', expiresAt: NOW + 3_600_000 });
    assert.equal(calls.length, 1);
    const [{ url, init, form }] = calls;
    assert.equal(url, `https://login.microsoftonline.com/${ROW.tenantId}/oauth2/v2.0/token`);
    assert.equal(init.method, 'POST');
    assert.equal(init.redirect, 'error');
    assert.equal(init.headers['Content-Type'], 'application/x-www-form-urlencoded');
    assert.deepEqual(form, {
      client_id: ROW.clientId,
      scope: AZURE_DEVOPS_SCOPE,
      username: ROW.username,
      password: ROW.password,
      grant_type: 'password',
    });
    assert.equal(AZURE_DEVOPS_SCOPE, '499b84ac-1321-427f-aa17-267ca6975798/.default');
  });

  it('Scenario: Given a minted token, when asked again before and inside the five-minute margin, then the first reuses it and the second signs in again', async () => {
    const { fetchImpl, calls } = entra(call => granted(`eyJ.token-${call}`));
    let clock = NOW;
    const now = () => clock;
    const first = await entraAccessToken(ROW, { fetchImpl, now });
    clock = NOW + 3_600_000 - 301_000;
    assert.equal((await entraAccessToken(ROW, { fetchImpl, now })).token, first.token);
    assert.equal(calls.length, 1);
    clock = NOW + 3_600_000 - 299_000;
    assert.equal((await entraAccessToken(ROW, { fetchImpl, now })).token, 'eyJ.token-2');
    assert.equal(calls.length, 2);
  });

  it('Scenario: Given concurrent sign-ins for one row, when they run, then they share one request; clearing the row forgets its token', async () => {
    const { fetchImpl, calls } = entra(call => granted(`eyJ.token-${call}`));
    const now = () => NOW;
    const both = await Promise.all([
      entraAccessToken(ROW, { fetchImpl, now }),
      entraAccessToken(ROW, { fetchImpl, now }),
    ]);
    assert.equal(both[0].token, both[1].token);
    assert.equal(calls.length, 1);
    clearEntraTokens('another-row');
    await entraAccessToken(ROW, { fetchImpl, now });
    assert.equal(calls.length, 1);
    clearEntraTokens(ROW.id);
    assert.equal((await entraAccessToken(ROW, { fetchImpl, now })).token, 'eyJ.token-2');
  });

  for (const [codes, status, sentence, expectedStatus] of [
    [[50076], 400, /requires multi-factor authentication/, 400],
    [[50079], 400, /requires multi-factor authentication/, 400],
    [[50072], 400, /requires multi-factor authentication/, 400],
    [[50158], 400, /requires multi-factor authentication/, 400],
    [[53003], 400, /Conditional Access policy blocked/, 400],
    [[50126], 400, /rejected the username or password/, 400],
    [[50034], 400, /rejected the username or password/, 400],
    [[7000218], 401, /Allow public client flows/, 400],
    [[700016], 400, /client\) ID was not found/, 400],
    [[90002], 400, /directory \(tenant\) was not found/, 400],
    [[65001], 400, /administrator must grant/, 400],
    [[12345], 400, /^Microsoft Entra sign-in failed\.$/, 400],
    [undefined, 503, /^Microsoft Entra sign-in failed\.$/, 502],
  ])
    it(`Scenario: Given Entra answering ${status} with error_codes ${JSON.stringify(codes)}, when signing in, then HTTP ${expectedStatus} with a fixed sentence and no answer text`, async () => {
      const { fetchImpl } = entra(() =>
        answer(
          { error: 'invalid_grant', error_description: DESCRIPTION, error_codes: codes },
          status,
        ),
      );
      await assert.rejects(entraAccessToken(ROW, { fetchImpl, now: () => NOW }), error => {
        assert.match(error.message, sentence);
        assert.equal(error.status, expectedStatus);
        for (const secret of ['AADSTS', ROW.username, ROW.password, 'invalid_grant'])
          assert.equal(error.message.includes(secret), false, secret);
        return true;
      });
    });

  for (const [label, body] of [
    [
      'a token type other than Bearer',
      { token_type: 'pop', access_token: 'eyJ.x', expires_in: 3600 },
    ],
    ['a token with a space', { token_type: 'Bearer', access_token: 'eyJ x', expires_in: 3600 }],
    ['a lifetime under a minute', { token_type: 'Bearer', access_token: 'eyJ.x', expires_in: 30 }],
    ['no lifetime', { token_type: 'Bearer', access_token: 'eyJ.x' }],
  ])
    it(`Scenario: Given a success answer with ${label}, when signing in, then 502 and nothing is cached`, async () => {
      const { fetchImpl, calls } = entra(call => (call === 1 ? answer(body) : granted()));
      await assert.rejects(entraAccessToken(ROW, { fetchImpl, now: () => NOW }), { status: 502 });
      await entraAccessToken(ROW, { fetchImpl, now: () => NOW });
      assert.equal(calls.length, 2);
    });

  for (const [label, patch] of [
    ['a tenant that adds a path', { tenantId: 'example.com/../../evil.example' }],
    ['a tenant naming another host', { tenantId: 'evil.example@login.microsoftonline.com' }],
    ['a client ID that is not a GUID', { clientId: 'not-a-guid' }],
    ['an empty password', { password: '' }],
  ])
    it(`Scenario: Given ${label}, when signing in, then it is refused before any request`, async () => {
      const { fetchImpl, calls } = entra();
      await assert.rejects(entraAccessToken({ ...ROW, ...patch }, { fetchImpl, now: () => NOW }), {
        status: 400,
        message: 'Microsoft Entra sign-in failed.',
      });
      assert.deepEqual(calls, []);
    });

  for (const tenantId of ['organizations', 'example.onmicrosoft.com'])
    it(`Scenario: Given the tenant ${tenantId}, when signing in, then the request stays on login.microsoftonline.com`, async () => {
      const { fetchImpl, calls } = entra();
      await entraAccessToken({ ...ROW, tenantId }, { fetchImpl, now: () => NOW });
      assert.equal(new URL(calls[0].url).host, 'login.microsoftonline.com');
      assert.equal(new URL(calls[0].url).pathname, `/${tenantId}/oauth2/v2.0/token`);
    });

  it('Scenario: Given a network failure, when signing in, then 502 with the fixed sentence', async () => {
    await assert.rejects(
      entraAccessToken(ROW, {
        fetchImpl: async () => {
          throw new Error(`connect failed for ${ROW.username}`);
        },
      }),
      { status: 502, message: 'Microsoft Entra sign-in failed.' },
    );
  });
});
